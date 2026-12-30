//! Mihomo is linked only into its own session process.
#![deny(unsafe_op_in_unsafe_fn)]
mod bridge;
mod engine;
mod subscription;
use async_trait::async_trait;
use engine::{ClashCore, PolicyInput};
use pagalink_contracts::{wire::*, *};
use pagalink_transport::{Adapter, ClashRequest, Prompts, Tcp, Tunnel, Udp};
use pagalink_vpn_net::Gateway;
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::Instant,
};
use subscription::Subscription;

pub struct Mihomo;

fn policy_dir() -> Result<Arc<tempfile::TempDir>> {
    tempfile::Builder::new()
        .prefix("pagalink-rules-")
        .tempdir()
        .map(Arc::new)
        .map_err(|_| Fault::Storage)
}

#[async_trait]
impl Adapter for Mihomo {
    fn plugin(&self) -> PluginInfo {
        Protocol::Mihomo.plugin().info(env!("CARGO_PKG_VERSION"))
    }
    fn ipc_offer(&self) -> IpcOffer {
        IpcOffer::MIHOMO
    }
    async fn preview_clash(
        &self,
        config: Profile,
        link: Secret,
    ) -> Result<(ClashState, ClashCache)> {
        let source = config.clash_source().ok_or(Fault::InvalidProfile)?;
        let (_, doc) = Subscription::login(&config, link, &Prompts::channel().0).await?;
        let publication = engine::engine()
            .load(
                PolicyInput::Download { source, doc },
                policy_dir()?,
                true,
                None,
                false,
            )
            .await?;
        Ok((publication.state, publication.cache.ok_or(Fault::Protocol)?))
    }
    async fn check_gateway(
        &self,
        address: &GatewayAddress,
        pin: Option<[u8; 32]>,
        review: Option<pagalink_gateway_tls::Review>,
    ) -> Result<GatewayInfo> {
        Gateway::check(address, pin, review).await
    }
    async fn authenticate(
        &self,
        _id: SessionId,
        config: Profile,
        password: Secret,
        mut prompts: Prompts,
    ) -> Result<Arc<dyn Tunnel>> {
        let source = config.clash_source().ok_or(Fault::InvalidProfile)?;
        let (subscription, input, interval) = if let Some(cache) = prompts.clash_cache.take() {
            if cache.source() != source {
                return Err(Fault::Stale);
            }
            let interval = std::time::Duration::from_secs(u64::from(cache.hours()) * 3600);
            (
                Subscription::new(&config, password)?,
                PolicyInput::Cached(cache),
                interval,
            )
        } else {
            // Older hosts have no runtime cache transfer.
            let (subscription, doc) = Subscription::login(&config, password, &prompts).await?;
            let interval = doc.interval;
            (
                subscription,
                PolicyInput::Download { source, doc },
                interval,
            )
        };
        prompts.preparing().await?;
        let home = policy_dir()?;
        let core = engine::engine();
        let legacy = prompts.legacy_clash_routes;
        let publication = core
            .load(input, home.clone(), false, prompts.clash_defaults, legacy)
            .await?;
        Ok(Arc::new(Session {
            core,
            legacy,
            source,
            subscription,
            home,
            policy: Mutex::new(Policy {
                groups: group_index(source, &publication.state),
                state: publication.state,
                capture: publication.legacy_capture,
                due: Instant::now() + interval,
                cache: None,
                changed: false,
                pending: None,
                manual: vec![],
            }),
        }))
    }
}

struct Session {
    core: Arc<dyn ClashCore>,
    legacy: bool,
    source: Uuid,
    subscription: Subscription,
    home: Arc<tempfile::TempDir>,
    policy: Mutex<Policy>,
}

struct Policy {
    groups: HashMap<ClashGroupKey, String>,
    state: ClashState,
    capture: Vec<String>,
    due: Instant,
    cache: Option<ClashCache>,
    changed: bool,
    pending: Option<ClashChoice>,
    manual: Vec<Resource>,
}

fn group_index(source: Uuid, state: &ClashState) -> HashMap<ClashGroupKey, String> {
    state
        .group_names()
        .map(|name| (ClashGroupKey::new(source, name), name.to_owned()))
        .collect()
}

impl Policy {
    fn grants(&self) -> Grants {
        // New hosts own egress routing. Only IPC <=31 requests capture hints.
        if self.capture.is_empty() && self.manual.is_empty() {
            return Grants::default();
        }
        let mut routes = self.manual.clone();
        let mut seen = HashSet::new();
        let mut bytes = 0;
        let mut addresses = 0u64;
        let mut budgets6 = [1u128 << 122, 1u128 << 118];
        for raw in &self.capture {
            if routes.len() == MAX_RESOURCES || bytes > 512 * 1024 {
                break;
            }
            let Ok(pattern) = Pattern::parse(raw) else {
                continue;
            };
            if !seen.insert(pattern.clone()) {
                continue;
            }
            if let Some((lo, hi)) = pattern.interval() {
                let n = u64::from(u32::from(hi) - u32::from(lo)) + 1;
                if addresses + n > 1 << 26 {
                    continue;
                }
                addresses += n;
            } else if let Pattern::Network6(net) = pattern {
                if !pattern.split_ipv6() {
                    continue;
                }
                let budget = &mut budgets6[usize::from(net.network().is_unique_local())];
                let Some(remaining) = budget.checked_sub(1u128 << (128 - net.prefix_len())) else {
                    continue;
                };
                *budget = remaining;
            }
            bytes += raw.len();
            routes.push(Resource {
                pattern,
                first: 1,
                last: u16::MAX,
                channel: Channel::GatewayRoute,
            });
        }
        routes.into()
    }
}

#[async_trait]
impl Tunnel for Session {
    fn set_manual_routes(&self, routes: Vec<Resource>) -> Result<()> {
        if (!self.legacy && !routes.is_empty())
            || routes.len() > MAX_RESOURCES
            || routes.iter().any(|r| !r.manual())
        {
            return Err(Fault::Protocol);
        }
        self.policy.lock().unwrap().manual = routes;
        Ok(())
    }
    async fn resources(&self) -> Result<Grants> {
        self.refresh_resources(false).await
    }
    async fn refresh_resources(&self, explicit: bool) -> Result<Grants> {
        let (reload, choice) = {
            let mut p = self.policy.lock().unwrap();
            (explicit || Instant::now() >= p.due, p.pending.take())
        };
        if let Some(choice) = choice {
            self.core.select(choice).await?;
            let mut policy = self.policy.lock().unwrap();
            match choice {
                ClashChoice::Mode(mode) => policy.state.mode = mode,
                ClashChoice::Select { group, member } => {
                    policy.state.groups[usize::from(group)].selected = Some(member)
                }
            }
        }
        if reload {
            let loaded = async {
                let doc = tokio::time::timeout(
                    std::time::Duration::from_secs(17),
                    self.subscription.download(None),
                )
                .await
                .map_err(|_| Fault::GatewayTimeout)??;
                let interval = doc.interval;
                let next = self
                    .core
                    .load(
                        PolicyInput::Download {
                            source: self.source,
                            doc,
                        },
                        self.home.clone(),
                        false,
                        None,
                        self.legacy,
                    )
                    .await?;
                Ok((next, interval))
            }
            .await;
            let mut p = self.policy.lock().unwrap();
            let (next, interval) = match loaded {
                Ok(next) => next,
                // Only pre-publication failures can reuse the installed
                // policy. An explicit subscription revocation is terminal.
                Err(e @ Fault::Subscription(reason)) if reason.denied() => return Err(e),
                Err(
                    e @ (Fault::Subscription(_)
                    | Fault::SubscriptionInvalid
                    | Fault::ClashProvider
                    | Fault::SubscriptionDownload
                    | Fault::GatewayTimeout
                    | Fault::GatewayConnect
                    | Fault::Network),
                ) => {
                    p.state.warning = Some(match e {
                        Fault::Subscription(reason) => ClashWarning::Download(reason),
                        _ => ClashWarning::UpdateFailed,
                    });
                    p.due = Instant::now() + std::time::Duration::from_secs(300);
                    return Ok(p.grants());
                }
                Err(e) => return Err(e),
            };
            p.changed |= next.changed;
            p.cache = next.cache;
            p.due = Instant::now() + interval;
            p.groups = group_index(self.source, &next.state);
            p.state = next.state;
            p.capture = next.legacy_capture;
        }
        Ok(self.policy.lock().unwrap().grants())
    }
    fn clash_state(&self) -> Option<ClashState> {
        Some(self.policy.lock().unwrap().state.clone())
    }
    fn take_clash_cache(&self) -> Option<ClashCache> {
        self.policy.lock().unwrap().cache.take()
    }
    fn select_clash(&self, choice: ClashChoice) -> Result<()> {
        let mut p = self.policy.lock().unwrap();
        if !p.state.accepts(choice) {
            return Err(Fault::Protocol);
        }
        p.pending = Some(choice);
        Ok(())
    }
    fn take_policy_change(&self) -> bool {
        std::mem::take(&mut self.policy.lock().unwrap().changed)
    }
    async fn dial_tcp(&self, target: Target) -> Result<Tcp> {
        self.core.dial_tcp(target, None, false).await.0
    }
    async fn dial_clash(
        &self,
        target: Target,
        binding: Option<ClashRequest>,
    ) -> (Result<Tcp>, Option<Box<ClashTrace>>) {
        match self.direction(&target, Transport::Tcp, binding) {
            Ok(policy) => self.core.dial_tcp(target, policy, true).await,
            Err(e) => (Err(e), None),
        }
    }
    async fn dial_udp(&self, target: Target) -> Result<Udp> {
        self.core.dial_udp(target, None, false).await.0
    }
    async fn dial_clash_udp(
        &self,
        target: Target,
        binding: Option<ClashRequest>,
    ) -> (Result<Udp>, Option<Box<ClashTrace>>) {
        match self.direction(&target, Transport::Udp, binding) {
            Ok(policy) => self.core.dial_udp(target, policy, true).await,
            Err(e) => (Err(e), None),
        }
    }
    async fn health(&self) -> Result<()> {
        Ok(())
    }
    async fn shutdown(&self) {
        self.core.stop().await;
    }
}

impl Session {
    fn direction(
        &self,
        target: &Target,
        transport: Transport,
        binding: Option<ClashRequest>,
    ) -> Result<Option<ClashOverride>> {
        let rule = match binding {
            None => return Ok(None),
            Some(ClashRequest::Egress(policy)) if !self.legacy && policy.valid() => {
                return Ok(Some(policy));
            }
            Some(ClashRequest::Legacy(rule)) if self.legacy => rule,
            _ => return Err(Fault::Protocol),
        };
        let p = self.policy.lock().unwrap();
        if !rule.matches(target)
            || !p.manual.iter().any(|r| {
                r.pattern == rule.pattern
                    && r.first == rule.port.unwrap_or(1)
                    && r.last == rule.port.unwrap_or(u16::MAX)
            })
        {
            return Err(Fault::AccessDenied);
        }
        // A non-null empty name is an invalid group, never an unbound dial.
        // Let the core honor the actual mode under its policy read lock.
        Ok(Some(ClashOverride {
            rule_index: 0,
            action: ClashAction::Group(p.groups.get(&rule.group).cloned().unwrap_or_default()),
            label: rule.hit(Some(transport)).text,
        }))
    }
}
