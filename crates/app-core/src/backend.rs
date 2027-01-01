//! Single owner of persistent settings and listeners. UI and tray only exchange commands and snapshots.
use crate::{Capabilities, NetworkEvent, update};
use async_channel::{Receiver, Sender};
use pagalink_contracts::{wire::*, *};
use pagalink_core::{
    ClashUpdate, Engine, Entrances, LocalAuth, LocalNetworks, ProfileStatus, Router, SessionUpdate,
};
use pagalink_platform::{Network, Store};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    thread,
    time::Duration,
};
use tokio::{
    sync::{broadcast, watch},
    task::JoinSet,
    time::{Instant, MissedTickBehavior, interval},
};

pub mod clash;
pub mod logs;
mod terminal;
pub mod transfer;

#[cfg(any(test, feature = "test-support"))]
pub fn ready_status(profile: Uuid, revision: u64, resources: Vec<Resource>) -> ProfileStatus {
    ProfileStatus {
        phase: Phase::Ready,
        authenticated: true,
        last_grants: resources.len(),
        synced_at: Some(now()),
        snapshot: Some(Arc::new(Snapshot {
            revision,
            refresh_epoch: 0,
            resources: resources.into(),
        })),
        ..empty_status(SessionId {
            profile,
            boot: profile,
            generation: 1,
        })
    }
}

#[cfg(any(test, feature = "test-support"))]
pub fn empty_status(id: SessionId) -> ProfileStatus {
    ProfileStatus {
        id,
        phase: Phase::Offline,
        error: None,
        last_grants: 0,
        synced_at: None,
        snapshot: None,
        clash: None,
        challenge: None,
        authenticated: false,
        login_path: None,
        opened: 0,
        last_tcp: None,
        atrust_tcp: None,
        derp_retry: None,
        idle_check: None,
        idle_schedule: None,
        flows: 0,
        sent: 0,
        received: 0,
        peak_queued: 0,
        pid: None,
        plugin_version: None,
        attempts: 0,
        since: None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertificateDecision {
    Cancel,
    Once,
    Remember,
}

pub struct LoginInput {
    pub version: u64,
    pub username: String,
    pub password: Secret,
    pub auto_connect: bool,
    pub realm: Option<String>,
    pub approval: Option<(GatewayCertificate, bool)>,
}

pub enum Action {
    Save(u64, Settings),
    ConfigFile(transfer::Request, Sender<transfer::Reply>),
    ImportConfig(Box<transfer::Plan>),
    SaveMihomo(u64, Settings, Uuid, clash::ClashEdit),
    ReadClashLink {
        version: u64,
        id: Uuid,
        reply: Sender<Result<Secret>>,
    },
    PreviewClash {
        version: u64,
        draft: Box<Profile>,
        source: Option<Secret>,
        saved: bool,
        reply: Sender<clash::DraftReply>,
    },
    Clash(SessionId, u64, ClashChoice),
    MoveProfile {
        version: u64,
        profile: Uuid,
        target: Uuid,
    },
    Start {
        profile: Uuid,
        // A manually entered password may only be used with the exact
        // settings revision visible when the login form was opened.
        password: Option<Box<LoginInput>>,
        remember: bool,
    },
    Stop(Uuid),
    /// Matrix commands never affect an independent remaining-traffic exit.
    StopMatrix,
    StopAll,
    Answer(SessionId, Uuid, Secret),
    ATrustCaptchaWithLink(SessionId, Uuid, Secret),
    CancelChallenge(SessionId, Uuid),
    Certificate {
        session: SessionId,
        question: Uuid,
        sha256: [u8; 32],
        version: u64,
        decision: CertificateDecision,
    },
    NodeCertificate {
        session: SessionId,
        question: Uuid,
        sha256: [u8; 32],
        version: u64,
        decision: CertificateDecision,
    },
    Forget(Uuid),
    Refresh(SessionId),
    CheckGateway {
        profile: Uuid,
        version: u64,
        approved: Option<GatewayCertificate>,
        reply: Sender<Result<GatewayInfo>>,
    },
    CheckMapping {
        entry: Uuid,
        session: SessionId,
        revision: u64,
    },
    CheckPath {
        bound: Option<Uuid>,
        session: SessionId,
        revision: u64,
        target: Target,
        transport: Transport,
        reply: Sender<Result<pagalink_core::PathVerification>>,
    },
    RetryPorts,
    RetryTunnel,
    ClearConnections,
    ReadPluginVersions,
    Update(update::Command),
    TunnelService(pagalink_tun::ServiceAction),
    VerifyDemo([SessionId; 2]),
}
#[derive(Clone, Copy)]
pub struct DemoTest {
    pub pair: [SessionId; 2],
    pub outcome: Option<Result<Duration>>,
}
#[derive(Clone)]
pub struct Check {
    id: Uuid,
    session: SessionId,
    revision: u64,
    pub outcome: Option<Result<Duration>>,
    pub when: Instant,
}
struct Checked {
    entry: Uuid,
    id: Uuid,
    result: Result<Duration>,
}
#[derive(Default, Clone)]
pub struct PluginInventory {
    pub versions: HashMap<&'static str, Result<PluginBuild>>,
    pub reading: bool,
    pub read_at: Option<u64>,
}
impl PluginInventory {
    pub fn available(&self) -> usize {
        self.versions.values().filter(|v| v.is_ok()).count()
    }
}

/// A hint to re-read the latest snapshot. Events never retain login data,
/// certificates, screenshots, addresses or credential-bearing settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    State,
    Session(SessionId, Phase),
    Challenge(SessionId, Uuid),
    NodeCertificate,
    Throughput,
    Stopped,
}

#[derive(Debug, Clone)]
pub struct ViewEvent {
    pub sequence: u64,
    pub changes: Arc<[Change]>,
}

#[derive(Default, Clone)]
pub struct View {
    /// Monotonic publication number, independent of the settings edit version.
    pub sequence: u64,
    pub capabilities: Capabilities,
    pub config: Arc<Settings>,
    pub version: u64,
    pub plugins: Arc<PluginInventory>,
    pub update: update::Status,
    pub sessions: HashMap<Uuid, ProfileStatus>,
    pub local: LocalNetworks,
    pub node_question: Option<pagalink_core::NodeQuestion>,
    pub conflicts: Arc<pagalink_core::route::Conflicts>,
    pub tun: pagalink_tun::Status,
    pub service: pagalink_tun::ServiceState,
    pub saved: HashSet<Uuid>,
    pub resumable: HashSet<Uuid>,
    pub terminal_only: HashSet<Uuid>,
    pub ports: HashMap<Uuid, Fault>,
    pub socks: HashMap<Uuid, Arc<LocalAuth>>,
    pub checks: HashMap<Uuid, Check>,
    pub demo_test: Option<DemoTest>,
    pub start_errors: HashMap<Uuid, Fault>,
    pub temporary: bool,
    pub log_root: PathBuf,
    pub log_error: bool,
    // Keep the dispatch result if the input timer expires, scoped to this
    // login only. An unrelated project or a later login cannot inherit it.
    last_sms: HashMap<SessionId, String>,
    pub notice: Option<(u64, String)>,
    pub stopped: bool,
}
impl View {
    fn event_since(&self, old: &View) -> ViewEvent {
        let mut changes = vec![Change::State];
        let mut traffic = false;
        for (id, session) in &self.sessions {
            let last = old.sessions.get(id).filter(|s| s.id == session.id);
            if last.is_none_or(|s| s.phase != session.phase || s.error != session.error) {
                changes.push(Change::Session(session.id, session.phase));
            }
            if let Some(q) = &session.challenge
                && last
                    .and_then(|s| s.challenge.as_ref())
                    .is_none_or(|prev| prev.id != q.id)
            {
                changes.push(Change::Challenge(session.id, q.id));
            }
            traffic |=
                last.is_some_and(|s| s.sent != session.sent || s.received != session.received);
        }
        if self.node_question != old.node_question {
            changes.push(Change::NodeCertificate);
        }
        if traffic {
            changes.push(Change::Throughput);
        }
        if self.stopped {
            changes.push(Change::Stopped);
        }
        ViewEvent {
            sequence: self.sequence,
            changes: changes.into(),
        }
    }
    pub fn profile(&self, id: Uuid) -> Option<&Profile> {
        self.config.profiles.iter().find(|p| p.id == id)
    }
    pub fn matrix_profiles(&self) -> impl DoubleEndedIterator<Item = &Profile> + Clone {
        self.config
            .profiles
            .iter()
            .filter(|p| !p.protocol.is_egress())
    }
    pub fn egress_profiles(&self) -> impl DoubleEndedIterator<Item = &Profile> + Clone {
        self.config
            .profiles
            .iter()
            .filter(|p| p.protocol.is_egress())
    }
    pub fn active_egress(&self) -> Option<&Profile> {
        self.egress_profiles().find(|p| self.phase(p.id).active())
    }
    pub fn selected_egress(&self) -> Option<&Profile> {
        self.active_egress()
            .or_else(|| {
                self.egress_profiles()
                    .find(|p| Some(p.id) == self.config.egress.selected)
            })
            .or_else(|| self.egress_profiles().next())
    }
    pub fn egress_locks_tunnel_mode(&self) -> bool {
        self.active_egress()
            .is_some_and(|p| self.sessions.get(&p.id).is_some_and(|s| s.clash.is_some()))
    }
    /// Stats publications share settings. Only an editor needs a mutable draft.
    pub fn copy_config(&self) -> Settings {
        (*self.config).clone()
    }
    #[cfg(test)]
    fn config_mut(&mut self) -> &mut Settings {
        Arc::make_mut(&mut self.config)
    }
    /// A new revision invalidates diagnostics. A settings version still
    /// refreshes credentials and OS policy, even if the catalog can be shared.
    fn replace_sessions(
        &mut self,
        previous: &Self,
        sessions: HashMap<Uuid, ProfileStatus>,
        router: &Router,
    ) -> (bool, bool) {
        let mut identities = sessions.len() != previous.sessions.len();
        let mut routing = self.local != previous.local;
        for (id, s) in &sessions {
            let Some(old) = previous
                .sessions
                .get(id)
                .filter(|old| old.id == s.id && old.phase == s.phase)
            else {
                identities = true;
                break;
            };
            if !routing && !identities {
                routing = old.clash.is_some() != s.clash.is_some()
                    || old.snapshot.as_ref().map(|v| &v.resources)
                        != s.snapshot.as_ref().map(|v| &v.resources);
            }
        }
        self.checks.retain(|_, check| {
            sessions.get(&check.session.profile).is_some_and(|s| {
                s.id == check.session
                    && s.snapshot
                        .as_ref()
                        .is_some_and(|v| v.revision == check.revision)
            })
        });
        self.sessions = sessions;
        // The catalog also indexes profiles and saved rules by position.
        // A drag can reorder profiles without changing the settings version.
        let changed = !Arc::ptr_eq(&self.config, &previous.config);
        if identities || routing || changed && self.config.profiles != previous.config.profiles {
            self.update_conflicts(router, None);
        } else if changed && self.config.rules != previous.config.rules {
            self.update_conflicts(router, Some(&previous.config.rules));
        }
        identities |= self.version != previous.version;
        (identities, identities || routing)
    }
    pub fn live_grants(&self, id: Uuid) -> Option<&Grants> {
        let s = self.sessions.get(&id).filter(|s| s.phase == Phase::Ready)?;
        Some(&s.snapshot.as_ref()?.resources)
    }
    fn live_policies(&self) -> impl Iterator<Item = (&Profile, &Grants)> {
        self.matrix_profiles()
            .filter_map(|p| Some((p, self.live_grants(p.id)?)))
    }
    pub fn live_routes(&self) -> impl Iterator<Item = (&Profile, &Resource)> {
        self.live_policies()
            .flat_map(|(p, rules)| rules.iter().map(move |r| (p, r)))
    }
    pub fn live_route_count(&self) -> usize {
        self.live_policies().map(|(_, rules)| rules.len()).sum()
    }
    fn update_conflicts(&mut self, router: &Router, previous_rules: Option<&[Rule]>) {
        if self
            .live_policies()
            .filter(|(_, rules)| !rules.is_empty())
            .nth(1)
            .is_none()
        {
            self.conflicts = Arc::default();
            return;
        }
        if let Some(old) = previous_rules
            && let Some(edit) = PreferenceEdit::between(old, &self.config.rules)
            && let Some(next) = router.reselect(&self.conflicts, edit)
        {
            self.conflicts = Arc::new(next);
            return;
        }
        // Keep the published list intact for explicit mappings. Only
        // automatic candidates participate in preference conflicts.
        let mut remote = Vec::new();
        let mut entries = Vec::new();
        for (p, r) in self.live_routes() {
            if let Pattern::Network(net) = r.pattern
                && self.local.overlaps(p.protocol, &r.pattern)
            {
                remote.extend(self.local.remote_ranges(net).into_iter().map(|(a, b)| {
                    (
                        p.id,
                        Resource {
                            pattern: Pattern::Range(a, b),
                            ..r.clone()
                        },
                    )
                }));
            } else {
                entries.push((p.id, r));
            }
        }
        let report = router.conflicts(
            entries
                .into_iter()
                .chain(remote.iter().map(|(id, r)| (*id, r))),
        );
        self.conflicts = Arc::new(report);
    }

    #[cfg(any(test, feature = "test-support"))]
    fn rebuild_conflicts(&mut self) {
        if let Ok(router) = Router::compile(&self.config) {
            self.update_conflicts(&router, None);
        }
    }
    pub fn has_credentials(&self, id: Uuid) -> bool {
        self.saved.contains(&id) || self.resumable.contains(&id) || self.terminal_only.contains(&id)
    }
    pub fn can_connect(&self, id: Uuid) -> bool {
        self.has_credentials(id)
            && !self.sessions.get(&id).is_some_and(|s| {
                matches!(
                    s.error,
                    Some(
                        Fault::RealmChanged
                            | Fault::PasswordRequired
                            | Fault::Authentication
                            | Fault::RelayAuth
                            | Fault::TailnetExpired
                    )
                )
            })
    }
    pub fn demo_pair(&self) -> Option<[SessionId; 2]> {
        let ready = |protocol| {
            let profile = self
                .config
                .profiles
                .iter()
                .find(|p| p.protocol == protocol && self.phase(p.id) == Phase::Ready)?;
            Some(self.sessions.get(&profile.id)?.id)
        };
        Some([ready(Protocol::DemoA)?, ready(Protocol::DemoB)?])
    }

    pub fn phase(&self, id: Uuid) -> Phase {
        self.sessions.get(&id).map_or(Phase::Offline, |s| s.phase)
    }
    pub fn tunnel_primary(&self) -> bool {
        self.capabilities.supports_tunnel
            && (!self.capabilities.supports_socks
                || self.config.tunnel_enabled
                || self.tun != pagalink_tun::Status::Off)
    }
    pub fn unified_status(&self) -> String {
        use pagalink_tun::Status;
        if self.tunnel_primary() {
            let mode = match self.tun {
                Status::Off
                    if self.config.tunnel_enabled
                        && self.service != pagalink_tun::ServiceState::Ready =>
                {
                    "等待组件就绪"
                }
                Status::Off if self.config.tunnel_enabled => "启动中",
                Status::Off => "未启用",
                Status::Authorizing => "正在检查网络",
                Status::Recovering => "正在恢复虚拟网卡",
                Status::Running => "已启用  ·  仅 VPN 流量",
                Status::Full => "已启用  ·  全部流量",
                Status::Fallback(_) => "已回退到仅 VPN 流量",
                Status::Failed(_) => "启动失败",
            };
            return format!("虚拟网卡{mode}");
        }
        let Some(entry) = self
            .config
            .entries
            .iter()
            .find(|e| e.kind.profile().is_none())
        else {
            return "本机代理等待配置端口".into();
        };
        let state = if self.ports.contains_key(&entry.id) {
            "端口绑定失败"
        } else if self.socks.contains_key(&entry.id) {
            "已启用"
        } else if entry.enabled {
            "启动中"
        } else {
            "未启用"
        };
        format!("本机代理{state}  ·  127.0.0.1:{}", entry.port)
    }
    pub fn connection_error(&self, id: Uuid) -> Option<String> {
        if let Some(err) = self.start_errors.get(&id) {
            return Some(err.to_string());
        }
        let session = self.sessions.get(&id)?;
        self.session_error(session)
    }
    fn session_error(&self, session: &ProfileStatus) -> Option<String> {
        let err = session.error?;
        if err == Fault::AuthRejected(AuthProblem::TerminalReport, None) {
            return Some(
                "无法确认本次登录使用的网卡，未提交绑定申请。请检查网络连接后重试。".into(),
            );
        }
        if self
            .config
            .profiles
            .iter()
            .any(|p| p.id == session.id.profile && p.protocol == Protocol::FortiClient)
        {
            let message = match (session.authenticated, err) {
                (false, Fault::GatewayTransfer | Fault::Network) => {
                    "未能读完 FortiClient 登录响应，请核对 SSL VPN 网关地址和端口。"
                }
                (true, Fault::GatewayTransfer | Fault::Network) => {
                    "FortiClient 已通过认证，但与 SSL VPN 网关的通信中断。"
                }
                (true, Fault::ResourceResponse) => {
                    "FortiClient 已通过认证，但未能读取有效的 SSL VPN 隧道配置。"
                }
                (true, Fault::TunnelSetup) => {
                    "FortiClient 已通过认证，但 IPv4 隧道未就绪，请检查地址分配和 PPP 配置。"
                }
                _ => return Some(err.to_string()),
            };
            return Some(message.into());
        }
        if err == Fault::GatewayTimeout && session.authenticated && session.last_grants > 0 {
            return Some(
                "登录后检查会话或刷新授权时网关请求超时，请检查原网络出口和网关连接。".into(),
            );
        }
        Some(err.to_string())
    }
    pub fn attempt(s: &ProfileStatus) -> String {
        if s.clash.is_some() && s.phase == Phase::Ready {
            return format!("分流配置已加载  ·  已建立 {} 次连接", s.opened);
        }
        let login = match s.login_path {
            Some(LoginPath::Restored) => "已恢复上次会话",
            Some(LoginPath::GatewaySession) => "网关已签发新会话，未提交密码",
            Some(LoginPath::Password) => "账号密码登录",
            Some(LoginPath::SmsVerified) => "已完成短信验证",
            None if s.authenticated => "认证已完成",
            None => "认证未完成",
        };
        let policy = if matches!(
            s.phase,
            Phase::SessionTimedOut | Phase::ForcedOffline | Phase::SessionEnded
        ) {
            "通道已关闭".into()
        } else if s.last_grants == 0 && s.phase == Phase::Ready {
            "未获取到可用路由".into()
        } else if s.last_grants == 0 {
            "通道未就绪".into()
        } else {
            format!("已加载 {} 项授权", s.last_grants)
        };
        format!(
            "最近一次登录  ·  {login}  ·  {policy}  ·  已建立 {} 次连接",
            s.opened
        )
    }

    /// A redacted receipt for troubleshooting. Don't include gateway text,
    /// credentials, the recipient, or a linkable device / challenge ID.
    fn sms_receipt(s: &ProfileStatus) -> Option<String> {
        let q = s.challenge.as_ref()?;
        let ChallengeKind::ATrustSms {
            custom,
            previous,
            status,
        } = q.kind
        else {
            return None;
        };
        let channel = if custom {
            "自定义短信"
        } else {
            "标准短信"
        };
        let result = if previous {
            "上次验证码仍有效"
        } else {
            "网关已受理，送达未知"
        };
        let timestamp = time::OffsetDateTime::from_unix_timestamp(
            q.expires_at.saturating_sub(CODE_TTL).try_into().ok()?,
        )
        .ok()?;
        Some(format!(
            "{channel}  ·  HTTP {status}  ·  {result}  ·  {} {:02}:{:02}:{:02} UTC",
            timestamp.date(),
            timestamp.hour(),
            timestamp.minute(),
            timestamp.second()
        ))
    }

    /// Shareable report. User-supplied VPN names may identify the network.
    pub fn report(&self) -> String {
        self.format_report(None, |index, _| format!("VPN {}", index + 1))
    }

    pub fn profile_report(&self, id: Uuid) -> Result<String> {
        self.profile(id).ok_or(Fault::InvalidProfile)?;
        Ok(self.format_report(Some(id), |index, _| format!("VPN {}", index + 1)))
    }

    pub fn report_preview(&self) -> String {
        self.format_report(None, |_, p| p.alias.clone())
    }

    fn format_report(
        &self,
        only: Option<Uuid>,
        label: impl Fn(usize, &Profile) -> String,
    ) -> String {
        let mut text = format!(
            "PagaLink {}  {} / {}\n",
            crate::version_label(),
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        for (index, p) in self.config.profiles.iter().enumerate() {
            if only.is_some_and(|id| p.id != id) {
                continue;
            }
            let s = self.sessions.get(&p.id);
            text.push_str(&format!(
                "{}  {}  {}  ↑ {} B  ↓ {} B  {}\n",
                label(index, p),
                p.protocol.label(),
                self.phase_label(p.id),
                s.map_or(0, |s| s.sent),
                s.map_or(0, |s| s.received),
                self.connection_error(p.id).unwrap_or_default()
            ));
            if let Some(s) = s {
                if let Some(version) = &s.plugin_version {
                    text.push_str(&format!(
                        "会话插件 {} {}  IPC {}\n",
                        p.protocol.plugin().id,
                        version.version,
                        version.ipc
                    ));
                }
                text.push_str(&format!(
                    "{}  ·  重连 {} 次\n",
                    Self::attempt(s),
                    s.attempts
                ));
                if let Some(receipt) = self.last_sms.get(&s.id) {
                    text.push_str(receipt);
                    text.push('\n');
                }
                if let Some(retry) = s.derp_retry {
                    text.push_str(&retry.to_string());
                    text.push('\n');
                }
            }
        }
        if only.is_none() {
            text.push_str(&format!(
                "入口异常 {}  归属规则 {}\n",
                self.ports.len(),
                self.config.rules.len()
            ));
        }
        text
    }
}
type Receipt = tokio::sync::oneshot::Sender<Result<()>>;
struct Queued(Action, Option<Receipt>);
#[derive(Clone)]
enum Commands {
    Live(Sender<Queued>),
    #[cfg(any(test, feature = "test-support"))]
    Preview(Sender<Action>),
}
#[derive(Clone)]
pub struct Client {
    sender: Commands,
    network: watch::Sender<NetworkEvent>,
    events: broadcast::Sender<ViewEvent>,
    wake_tx: Sender<()>,
    wake_rx: Receiver<()>,
    tick_needed: Arc<std::sync::atomic::AtomicBool>,
    data: Arc<RwLock<Arc<View>>>,
    pub engine: Engine,
}
impl Client {
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_test(config: Settings) -> (Self, Receiver<Action>) {
        let (sender, rx) = async_channel::bounded(64);
        let (wake_tx, wake_rx) = async_channel::bounded(1);
        let engine = Engine::new(&config).unwrap();
        let data = Arc::new(RwLock::new(Arc::new(View {
            config: config.into(),
            service: pagalink_tun::ServiceState::Ready,
            ..View::default()
        })));
        (
            Self {
                sender: Commands::Preview(sender),
                network: watch::channel(NetworkEvent::default()).0,
                events: broadcast::channel(32).0,
                wake_tx,
                wake_rx,
                tick_needed: Arc::default(),
                data,
                engine,
            },
            rx,
        )
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn test_saved_link(&self, id: Uuid) {
        Arc::make_mut(&mut self.data.write().unwrap())
            .saved
            .insert(id);
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn test_resumable(&self, id: Uuid, saved: bool) {
        let mut view = self.data.write().unwrap();
        let v = Arc::make_mut(&mut view);
        if saved {
            v.resumable.insert(id);
        } else {
            v.resumable.remove(&id);
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn test_networks(&self, local: LocalNetworks) {
        self.engine.set_local_networks(local.clone(), false);
        let mut view = self.data.write().unwrap();
        let v = Arc::make_mut(&mut view);
        v.local = local;
        v.rebuild_conflicts();
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn test_terminal_only(&self, id: Uuid) {
        Arc::make_mut(&mut self.data.write().unwrap())
            .terminal_only
            .insert(id);
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn apply_test_save(&self, version: u64, config: Settings) {
        self.engine.configure(&config).unwrap();
        let mut view = self.data.write().unwrap();
        assert_eq!(version, view.version);
        let v = Arc::make_mut(&mut view);
        v.config = config.into();
        v.version += 1;
        v.rebuild_conflicts();
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn test_status(&self, status: ProfileStatus) {
        let mut view = self.data.write().unwrap();
        let v = Arc::make_mut(&mut view);
        if let Some(receipt) = View::sms_receipt(&status) {
            v.last_sms.insert(status.id, receipt);
        }
        v.sessions.insert(status.id.profile, status);
        v.rebuild_conflicts();
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn test_traffic(&self, received: u64, sent: u64, flows: usize) {
        let mut view = self.data.write().unwrap();
        for s in Arc::make_mut(&mut view).sessions.values_mut() {
            s.received = received;
            s.sent = sent;
            s.flows = flows;
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn test_node_question(&self, q: Option<pagalink_core::NodeQuestion>) {
        Arc::make_mut(&mut self.data.write().unwrap()).node_question = q;
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn test_tunnel(&self, status: pagalink_tun::Status) {
        Arc::make_mut(&mut self.data.write().unwrap()).tun = status;
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn test_capabilities(&self, capabilities: Capabilities) {
        assert!(matches!(self.sender, Commands::Preview(_)));
        let mut data = self.data.write().unwrap();
        let view = Arc::make_mut(&mut data);
        view.capabilities = capabilities;
        prepare_for(Arc::make_mut(&mut view.config), capabilities);
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn test_service(&self, status: pagalink_tun::ServiceState) {
        Arc::make_mut(&mut self.data.write().unwrap()).service = status;
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn test_plugins(&self, plugins: Arc<PluginInventory>) {
        Arc::make_mut(&mut self.data.write().unwrap()).plugins = plugins;
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn test_update(&self, update: update::Status) {
        Arc::make_mut(&mut self.data.write().unwrap()).update = update;
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn test_port_error(&self, id: Uuid, fault: Fault) {
        Arc::make_mut(&mut self.data.write().unwrap())
            .ports
            .insert(id, fault);
    }
    pub fn view(&self) -> Arc<View> {
        self.data.read().unwrap().clone()
    }
    /// A slow subscriber can recover from Lagged by reading view(). Events
    /// are intentionally independent of the desktop's coalesced redraw queue.
    pub fn subscribe(&self) -> broadcast::Receiver<ViewEvent> {
        self.events.subscribe()
    }
    pub fn network_event(&self, event: NetworkEvent) {
        self.network.send_modify(|state| {
            self.engine.suspend();
            pagalink_transport::egress::invalidate();
            *state = event;
        });
    }
    pub fn updates(&self) -> Receiver<()> {
        self.wake_rx.clone()
    }
    pub fn wake_sender(&self) -> Sender<()> {
        self.wake_tx.clone()
    }
    pub fn wake(&self) {
        let _ = self.wake_tx.try_send(());
    }
    pub fn set_tick_needed(&self, needed: bool) {
        if self
            .tick_needed
            .swap(needed, std::sync::atomic::Ordering::AcqRel)
            != needed
            && needed
        {
            self.wake();
        }
    }
    pub fn tick_needed(&self) -> bool {
        self.tick_needed.load(std::sync::atomic::Ordering::Acquire)
    }
    pub fn send(&self, cmd: Action) -> Result<()> {
        match &self.sender {
            Commands::Live(sender) => sender.try_send(Queued(cmd, None)).map_err(|_| Fault::Busy),
            #[cfg(any(test, feature = "test-support"))]
            Commands::Preview(sender) => sender.try_send(cmd).map_err(|_| Fault::Busy),
        }
    }
    /// Native callers can await the worker's decision and publication, not
    /// just queue admission. Login completion is still a later session event.
    pub async fn dispatch(&self, cmd: Action) -> Result<()> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        match &self.sender {
            Commands::Live(sender) => sender
                .try_send(Queued(cmd, Some(tx)))
                .map_err(|_| Fault::Busy)?,
            #[cfg(any(test, feature = "test-support"))]
            Commands::Preview(_) => return Err(Fault::Unsupported),
        }
        rx.await.map_err(|_| Fault::Cancelled)?
    }
    pub fn system_sleep(&self, sleeping: bool) {
        // Never queue a wake behind UI work. Even a coalesced sleep/wake
        // pair (same final value) must trigger a fresh check.
        self.network.send_modify(|state| {
            // Fence new dials immediately, even if the worker is busy saving
            // settings. All sampling and protocol I/O stays on the worker.
            self.engine.suspend();
            pagalink_transport::egress::invalidate();
            state.sleeping = sleeping;
        });
    }
    pub fn quit(&self) {
        match &self.sender {
            Commands::Live(sender) => sender.close(),
            #[cfg(any(test, feature = "test-support"))]
            Commands::Preview(sender) => sender.close(),
        };
        self.wake();
    }
}

pub struct Backend {
    pub client: Client,
    thread: Option<thread::JoinHandle<()>>,
}

fn keep_entry(e: &Entry, needs_unified: &mut bool) -> bool {
    match e.kind {
        EntryKind::Forward { .. } => true,
        EntryKind::Socks { profile: None } => std::mem::take(needs_unified),
        EntryKind::Socks { .. } => false,
    }
}

/// Desktop platforms use the virtual NIC directly. Strip even enabled legacy
/// SOCKS entries before synchronization; do not probe or reserve a fallback port.
pub fn prepare_entries(config: &mut Settings) {
    prepare_for(config, Capabilities::native());
}

fn prepare_for(config: &mut Settings, capabilities: Capabilities) {
    let mut needs_unified = capabilities.supports_socks;
    config.entries.retain(|e| keep_entry(e, &mut needs_unified));
    if needs_unified
        && let Ok(port) =
            pagalink_core::suggest_unified_port(config, pagalink_core::DEFAULT_UNIFIED_PORT, None)
    {
        let mut entry = Entry::socks(None, port);
        entry.enabled = false;
        config.entries.push(entry);
    }
}

/// Older builds could persist local test projects. Exclude them before
/// opening listeners, without writing to the user's store at startup.
fn live_settings(
    mut config: Arc<Settings>,
    temporary: bool,
    capabilities: Capabilities,
) -> Result<Arc<Settings>> {
    // Detach the persisted snapshot only when normalization actually edits it.
    if !temporary {
        let removed: HashSet<_> = config
            .profiles
            .iter()
            .filter(|p| p.protocol.is_demo())
            .map(|p| p.id)
            .collect();
        if !removed.is_empty() {
            let draft = Arc::make_mut(&mut config);
            draft.profiles.retain(|p| !p.protocol.is_demo());
            draft
                .entries
                .retain(|e| e.kind.profile().is_none_or(|id| !removed.contains(&id)));
            draft.rules.retain(|r| !removed.contains(&r.profile));
        }
        for i in 0..config.profiles.len() {
            let gateway = config.profiles[i].address()?.to_string();
            if gateway != config.profiles[i].gateway {
                Arc::make_mut(&mut config).profiles[i].gateway = gateway;
            }
        }
    }
    let mut needs_unified = capabilities.supports_socks;
    if !config
        .entries
        .iter()
        .all(|e| keep_entry(e, &mut needs_unified))
        || needs_unified
    {
        prepare_for(Arc::make_mut(&mut config), capabilities);
    }
    Ok(config)
}

impl Backend {
    pub fn start(
        store: Store,
        temporary: Option<tempfile::TempDir>,
        directory: &Path,
    ) -> Result<Self> {
        Self::with_updater(store, temporary, directory, ())
    }
    pub fn with_updater(
        store: Store,
        temporary: Option<tempfile::TempDir>,
        directory: &Path,
        updater: impl update::Driver,
    ) -> Result<Self> {
        Self::launch(
            store,
            temporary,
            directory,
            updater,
            None,
            pagalink_core::ProcessLauncher::sibling()?,
        )
    }
    pub fn hosted(
        host: crate::PlatformHost,
        launcher: impl pagalink_core::SessionLauncher + 'static,
        bridge: pagalink_tun::mobile::Bridge,
    ) -> Result<Self> {
        Self::launch(
            host.open()?,
            None,
            &host.data_dir,
            (),
            Some((host.network, bridge)),
            launcher,
        )
    }
    fn launch(
        mut store: Store,
        temporary: Option<tempfile::TempDir>,
        directory: &Path,
        updater: impl update::Driver,
        host: Option<(NetworkEvent, pagalink_tun::mobile::Bridge)>,
        launcher: impl pagalink_core::SessionLauncher + 'static,
    ) -> Result<Self> {
        let (capabilities, initial, tunnel) = match host {
            Some((event, bridge)) => (
                Capabilities::MOBILE,
                event,
                pagalink_tun::Controller::hosted(bridge),
            ),
            None => (
                Capabilities::native(),
                NetworkEvent::default(),
                pagalink_tun::Controller::default(),
            ),
        };
        let mut config = live_settings(store.load_shared()?, temporary.is_some(), capabilities)?;
        // A crash or an older build can leave an enabled flag behind. Never
        // acquire a system tunnel from a previous desktop's request.
        if temporary.is_none() && config.tunnel_enabled {
            Arc::make_mut(&mut config).tunnel_enabled = false;
            store.disable_tunnel()?;
        }
        let passwords = store.passwords();
        let sessions = store.sessions();
        let engine = Engine::with_launcher(&config, launcher)?
            .with_certificate_prompts()
            .with_clash_cache_source(Arc::new(store.clash_cache_reader()?))
            .with_session_source(Arc::new(move |id| sessions.get(id)))
            .with_password_source(Arc::new(move |id| passwords.get(id)));
        let (sender, rx) = async_channel::bounded(64);
        let (wake_tx, wake_rx) = async_channel::bounded(1);
        let (events, _) = broadcast::channel(32);
        let view = View {
            config,
            capabilities,
            update: updater.status(),
            log_root: directory.join("logs"),
            temporary: temporary.is_some(),
            ..Default::default()
        };
        let data = Arc::new(RwLock::new(Arc::new(view.clone())));
        if let Some(link) = &initial.network {
            engine.set_local_networks(LocalNetworks::attached(link.local_interfaces()), false);
        }
        let (network, mut power) = watch::channel(initial);
        if power.borrow().sleeping
            || power
                .borrow()
                .network
                .as_ref()
                .is_some_and(|n| !n.has_link())
        {
            engine.suspend();
            power.mark_changed();
        }
        let client = Client {
            sender: Commands::Live(sender),
            network,
            events: events.clone(),
            wake_tx: wake_tx.clone(),
            wake_rx,
            tick_needed: Arc::default(),
            data: data.clone(),
            engine: engine.clone(),
        };
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(3)
            .enable_all()
            .build()
            .map_err(|_| Fault::ProcessLost)?;
        let mut worker = Worker {
            commands: rx,
            events: events.clone(),
            host_network: power.borrow().network.clone(),
            store,
            updater,
            logs: logs::Journal::default(),
            view,
            engine,
            entries: Entrances::default(),
            tunnel,
            service_jobs: JoinSet::new(),
            plugin_jobs: JoinSet::new(),
            data,
            wake: wake_tx.clone(),
            credentials_dirty: true,
            remember: HashMap::new(),
            checks: JoinSet::new(),
            login_checks: JoinSet::new(),
            demo_tests: JoinSet::new(),
        };
        let handle = thread::Builder::new()
            .name("pagalink-control".into())
            .spawn(move || {
                runtime.block_on(worker.run(power));
                runtime.shutdown_timeout(Duration::from_secs(1));
                // AppKit can exit the process inside quit(). Drop the lock and temporary
                // database before advertising shutdown to the UI, including on Windows.
                let data = worker.data.clone();
                drop(worker);
                drop(temporary);
                {
                    let mut snapshot = data.write().unwrap();
                    let v = Arc::make_mut(&mut snapshot);
                    v.stopped = true;
                    v.sequence += 1;
                    let _ = events.send(ViewEvent {
                        sequence: v.sequence,
                        changes: Arc::from([Change::Stopped]),
                    });
                }
                wake_tx.close();
            })
            .map_err(|_| Fault::ProcessLost)?;
        Ok(Self {
            client,
            thread: Some(handle),
        })
    }
    pub fn join(&mut self) {
        self.client.quit();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
impl Drop for Backend {
    fn drop(&mut self) {
        self.join();
    }
}

// A form may have been submitted just after a drop, before the new order
// reached the UI. Only MoveProfile changes existing positions. Append new VPNs.
fn retain_profile_order(current: &Settings, draft: &mut Settings) {
    let positions: HashMap<_, _> = current
        .profiles
        .iter()
        .enumerate()
        .map(|(i, p)| (p.id, i))
        .collect();
    draft
        .profiles
        .sort_by_key(|p| positions.get(&p.id).copied().unwrap_or(usize::MAX));
}

/// Fixed mappings and background checks must not inherit a different VPN identity.
fn invalidate_entries(previous: &Settings, next: &mut Settings) {
    next.egress.reconcile(&next.profiles);
    next.clash_defaults.retain(|id, _| {
        next.profiles
            .iter()
            .any(|p| p.id == *id && p.protocol == Protocol::Mihomo)
    });
    next.idle_targets
        .retain(|id, _| next.profiles.iter().any(|p| p.id == *id));
    for p in &mut next.profiles {
        // Ordinary edits can remove exceptions but can never create or
        // transfer one, including when switching account or gateway trust.
        let Some(old) = previous.profiles.iter().find(|old| old.id == p.id) else {
            p.node_certificates.clear();
            continue;
        };
        // The installed app and plugin can be replaced independently. A
        // regenerated or incomplete form must not rotate an enrolled device.
        // None is the legacy identity (the original profile UUID).
        if p.protocol == Protocol::ATrust
            && old.protocol == Protocol::ATrust
            && (p.gateway == old.gateway
                || matches!((p.address(), old.address()), (Ok(a), Ok(b)) if a == b))
        {
            p.device_id = old.device_id;
        }
        if old.same_login(p) {
            p.node_certificates
                .retain(|cert| old.node_certificates.contains(cert));
            continue;
        }
        p.node_certificates.clear();
        // The first account assigned to a new project has no earlier VPN
        // session or local user to revoke.
        let same_identity = if old.username.is_empty() {
            let mut original = old.clone();
            original.username.clone_from(&p.username);
            if !original.realm_selected && original.realm.is_empty() {
                original.realm.clone_from(&p.realm);
                original.realm_selected = p.realm_selected;
            }
            if let Some(pin) = &p.certificate
                && let Ok(upgraded) = pin.confirmed_profile(&original)
                && upgraded.address() == p.address()
            {
                original.gateway = upgraded.gateway;
            }
            original.same_identity(p)
        } else {
            old.same_identity(p)
        };
        if !same_identity {
            next.idle_targets.remove(&p.id);
            // The profile editor explicitly reconfirms bindings on identity
            // change. Do not discard a confirmed IP just because the new
            // plugin can use it as a supplemental route.
            next.rules.retain(|r| {
                r.profile != p.id || matches!(r.kind, RuleKind::Explicit | RuleKind::Confirmed)
            });
            for entry in next
                .entries
                .iter_mut()
                .filter(|e| e.kind.profile() == Some(p.id))
            {
                entry.enabled = false;
            }
        }
    }
}

#[derive(Default)]
enum Recovery {
    #[default]
    Active,
    Sleeping(Instant),
    WaitingForLink(Instant),
    PublishingLink,
}

struct Worker<U: update::Driver> {
    commands: Receiver<Queued>,
    events: broadcast::Sender<ViewEvent>,
    host_network: Option<Network>,
    store: Store,
    updater: U,
    logs: logs::Journal,
    view: View,
    engine: Engine,
    entries: Entrances,
    tunnel: pagalink_tun::Controller,
    service_jobs: JoinSet<(pagalink_tun::ServiceState, Option<&'static str>)>,
    plugin_jobs: JoinSet<(&'static str, Result<PluginBuild>)>,
    data: Arc<RwLock<Arc<View>>>,
    wake: Sender<()>,
    credentials_dirty: bool,
    remember: HashMap<Uuid, (SessionId, Secret)>,
    checks: JoinSet<Checked>,
    login_checks: JoinSet<Option<(Uuid, logs::Probe)>>,
    demo_tests: JoinSet<DemoTest>,
}
impl<U: update::Driver> Worker<U> {
    fn can_install(&self) -> bool {
        self.service_jobs.is_empty()
            && self.login_checks.is_empty()
            && !self.engine.statuses().values().any(|s| s.phase.active())
    }
    async fn network_sample(&self) -> Result<Network> {
        if let Some(host) = &self.host_network {
            return Ok(host.clone());
        }
        tokio::task::spawn_blocking(Network::read)
            .await
            .ok()
            .flatten()
            .ok_or(Fault::Network)
    }
    async fn sample_network(&self, previous: &mut Option<Network>) -> Result<()> {
        let sample = self.network_sample().await?;
        let local = LocalNetworks::attached(sample.local_interfaces());
        let changed = Network::changed(previous, Some(sample));
        self.engine.set_local_networks(local, changed);
        Ok(())
    }
    fn needs_network(&self) -> bool {
        self.view.config.tunnel_enabled
            || self
                .view
                .config
                .profiles
                .iter()
                .any(|p| !p.protocol.is_demo() && self.view.phase(p.id).active())
    }
    async fn resume_if_ready(
        &mut self,
        recovery: &mut Recovery,
        previous: &mut Option<Network>,
        power: &watch::Receiver<NetworkEvent>,
    ) {
        let Recovery::WaitingForLink(started) = recovery else {
            return;
        };
        // Only a new host notification can reopen an explicitly offline path.
        if self
            .host_network
            .as_ref()
            .is_some_and(|host| !host.has_link())
        {
            return;
        }
        let sample = if self.needs_network() {
            let sample = self.network_sample().await.ok();
            // DHCP may not have completed yet. Retry on the existing interface
            // timer, then defer to each protocol's bounded failure handling.
            if !sample.as_ref().is_some_and(Network::has_link)
                && started.elapsed() < Duration::from_secs(15)
            {
                return;
            }
            sample
        } else {
            self.host_network.clone()
        };
        // Serialize the handoff with a new sleep arriving during sampling.
        let observed = power.borrow();
        if self.commands.is_closed() || observed.has_changed() {
            return;
        }
        let local = sample
            .as_ref()
            .map(|n| LocalNetworks::attached(n.local_interfaces()));
        *previous = sample;
        *recovery = Recovery::PublishingLink;
        self.engine.resume(local);
    }
    fn notice(&mut self, s: impl Into<String>) {
        let next = self.view.notice.as_ref().map_or(1, |(n, _)| n + 1);
        self.view.notice = Some((next, s.into()));
    }
    fn warn_vault_cleanup(&mut self) {
        if self.store.cleanup_pending() {
            self.notice("旧凭据已停用。系统凭据库尚未完成清理，下次启动时将重试。");
        }
    }
    async fn run(&mut self, mut power: watch::Receiver<NetworkEvent>) {
        let rx = self.commands.clone();
        let mut engine_events = self.engine.subscribe();
        let timer = |period| {
            let mut tick = interval(period);
            tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
            tick
        };
        let mut stats_tick = timer(Duration::from_millis(500));
        let mut idle_tick = timer(Duration::from_secs(2));
        let mut interfaces = timer(Duration::from_secs(3));
        let mut maintenance = timer(Duration::from_secs(60));
        let mut previous = None;
        let mut recovery = Recovery::Active;
        let mut startup_check = !rx.is_closed()
            && self.view.capabilities.supports_service_install
            && !self.view.temporary;
        // The per-user file entrance belongs to the real desktop. No listener
        // is created by a mobile host, temporary store or visual preview.
        let mut file_entrance = tokio::task::JoinSet::<()>::new();
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        if startup_check {
            match pagalink_pagashell::bind(self.engine.clone()) {
                Ok(server) => {
                    file_entrance.spawn(server);
                }
                Err(_) => self
                    .notice("PagaShell 快速链路启动失败，请检查本机用户权限或是否已启动另一实例。"),
            }
        }
        if startup_check {
            self.service_jobs.spawn(pagalink_tun::manage_service(
                pagalink_tun::ServiceAction::Check,
            ));
        } else if self.view.capabilities.supports_tunnel
            && !self.view.capabilities.supports_service_install
        {
            self.view.service = pagalink_tun::ServiceState::Ready;
        } else {
            self.view.service = pagalink_tun::ServiceState::Unavailable;
        }
        if !rx.is_closed() {
            self.bind().await;
        }
        if !self.view.temporary && std::env::var("PAGALINK_ROLLED_BACK").as_deref() == Ok("1") {
            self.notice("更新未完成，已重新打开原版本。请前往发布页手动更新。");
        }
        self.warn_vault_cleanup();
        self.engine.controller_tick();
        self.publish(false);
        let mut last = None;
        while !rx.is_closed() {
            let mut poll = false;
            let mut receipt = None;
            tokio::select! {
                biased;
                Ok(())=power.changed()=>{
                    if rx.is_closed() { break; }
                    self.tunnel.suspend();
                    let event = power.borrow_and_update().clone();
                    self.host_network = event.network;
                    recovery = if event.sleeping {
                        Recovery::Sleeping(Instant::now())
                    } else {
                        Recovery::WaitingForLink(Instant::now())
                    };
                    self.resume_if_ready(&mut recovery, &mut previous, &power).await;
                }
                cmd=rx.recv()=>{
                    let Ok(command) = cmd else { break };
                    // async-channel can still deliver queued commands after close.
                    if rx.is_closed() {
                        last = Some(command);
                        break;
                    }
                    if self.engine.controller_tick() && matches!(recovery, Recovery::Active) {
                        self.tunnel.resume();
                    }
                    let Queued(action,reply)=command;
                    let starting = match &action {
                        Action::Start { profile, .. } => Some(*profile),
                        _ => None,
                    };
                    let result=self.handle(action, &mut previous).await;
                    receipt=reply.map(|reply|(reply,result));
                    if let Err(e) = result {
                        if let Some(id) = starting {
                            self.view.start_errors.insert(id, e);
                        }
                        self.notice(e.to_string());
                    }
                }
                event=self.updater.next()=>{
                    let allowed = !rx.is_closed() && self.can_install();
                    if self.updater.finish(event,allowed) {
                        rx.close();
                        break;
                    }
                }
                Some(result)=self.plugin_jobs.join_next()=>{
                    let plugins = Arc::make_mut(&mut self.view.plugins);
                    if let Ok((id, version)) = result {
                        plugins.versions.insert(id, version);
                    }
                    if self.plugin_jobs.is_empty() {
                        plugins.reading = false;
                        plugins.read_at = Some(now());
                    }
                }
                Some(result)=self.service_jobs.join_next()=>{
                    let (state, error) = result.unwrap_or((pagalink_tun::ServiceState::Unavailable,Some("虚拟网卡组件检查失败")));
                    self.view.service = state;
                    // The optional component's card is enough for a passive
                    // probe. Explicit actions and requested capture still alert.
                    let passive = std::mem::take(&mut startup_check) && !self.view.config.tunnel_enabled;
                    if let Some(message) = error.filter(|_| !passive) {
                        self.notice(message);
                    }
                    self.sync_tunnel().await;
                }
                Some(res)=self.demo_tests.join_next()=>self.view.demo_test=res.ok(),
                Some(result)=self.login_checks.join_next()=>self.logs.pending=result.ok().flatten(),
                Some(res)=self.checks.join_next()=>{
                    if let Ok(result) = res
                        && let Some(check) = self.view.checks.get_mut(&result.entry)
                        && result.id == check.id {
                        check.outcome=Some(result.result);
                        check.when=Instant::now();
                        self.logs.pending = Some((check.session.profile, logs::Probe::Mapping(result.result)));
                    }
                }
                changed=engine_events.changed()=>{
                    if changed.is_err() {
                        continue;
                    }
                    poll = true;
                }
                _=self.tunnel.changed()=>poll = true,
                _=maintenance.tick()=>{
                    // Retire old days even when every VPN is offline.
                    if !self.logs.maintenance_due(now()) {
                        continue;
                    }
                }
                _=interfaces.tick()=>{
                    if matches!(recovery, Recovery::WaitingForLink(_)) {
                        self.resume_if_ready(&mut recovery, &mut previous, &power).await;
                    } else if matches!(recovery, Recovery::Active) && self.needs_network() {
                        // Keep the last successful sample on a transient OS read error.
                        let _ = self.sample_network(&mut previous).await;
                    } else {
                        previous = None;
                        continue;
                    }
                    poll = true;
                }
                _=stats_tick.tick()=>{
                    if !self.view.sessions.values().any(|s| s.phase.active())
                        && !self.view.config.tunnel_enabled
                        && self.view.tun == pagalink_tun::Status::Off
                    {
                        continue;
                    }
                    poll = true;
                }
                _=idle_tick.tick()=>poll = true,
            };
            if poll {
                let gap = self.engine.controller_tick();
                match recovery {
                    Recovery::Active if gap => self.tunnel.resume(),
                    // A cancelled sleep or a missing wake event must not
                    // permanently block the desktop.
                    Recovery::Sleeping(since)
                        if self.host_network.is_none()
                            && (gap || since.elapsed() >= Duration::from_secs(15)) =>
                    {
                        recovery = Recovery::WaitingForLink(Instant::now());
                        self.resume_if_ready(&mut recovery, &mut previous, &power)
                            .await;
                    }
                    _ => {}
                }
            }
            self.publish(poll);
            if let Some((reply, result)) = receipt {
                let _ = reply.send(result);
            }
            // The tunnel must read the refreshed LAN exceptions and endpoint
            // set, even when the machine kept the same IP through sleep.
            if matches!(recovery, Recovery::PublishingLink) && !power.has_changed().unwrap_or(true)
            {
                self.tunnel.resume();
                recovery = Recovery::Active;
            }
        }
        // Drain any last session update before the engine revokes its slots.
        self.publish(false);
        // Revoke all VPNs, close listeners and release the system tunnel
        // together. No slow child or probe should keep other paths alive.
        tokio::join!(
            biased;
            self.engine.shutdown(),
            file_entrance.shutdown(),
            self.entries.shutdown(),
            self.tunnel.stop(),
            self.checks.shutdown(),
            self.login_checks.shutdown(),
            self.demo_tests.shutdown(),
            self.plugin_jobs.shutdown(),
            self.service_jobs.shutdown(),
        );
        self.view.socks.clear();
        self.view.ports.clear();
        // Preserve accepted local edits in FIFO order without reopening a
        // listener or sending queued login, verification or service requests.
        while let Some(Queued(action, reply)) = last.take().or_else(|| rx.try_recv().ok()) {
            if matches!(
                action,
                Action::Save(..)
                    | Action::SaveMihomo(..)
                    | Action::MoveProfile { .. }
                    | Action::Forget(_)
                    | Action::Update(update::Command::Automatic(_))
            ) {
                let result = self.handle(action, &mut previous).await;
                if let Err(error) = result {
                    self.notice(error.to_string());
                }
                if let Some(reply) = reply {
                    self.publish(false);
                    let _ = reply.send(result);
                }
            }
        }
        if self.view.config.tunnel_enabled {
            Arc::make_mut(&mut self.view.config).tunnel_enabled = false;
            if let Err(error) = self.store.disable_tunnel() {
                self.notice(error.to_string());
            }
        }
        self.remember.clear();
        self.publish(false);
        self.updater.shutdown();
    }
    async fn bind(&mut self) {
        let result = self
            .entries
            .synchronize(&self.view.config, &self.engine)
            .await;
        self.finish_binding(result).await;
    }
    async fn finish_binding(&mut self, result: Result<()>) {
        if let Err(err) = result {
            self.notice(err.to_string());
        }
        self.view.ports.clear();
        self.view.socks.clear();
        // prepare_entries permits at most one unified listener. Fixed
        // mappings never change port, even when the requested one is busy.
        let mut moved = None;
        for (index, e) in self.view.config.entries.iter().enumerate() {
            if let Some(port) = self.entries.bound_port(e.id)
                && e.port != port
            {
                moved = Some((index, port));
            }
            if let Some(err) = self.entries.error(e.id) {
                self.view.ports.insert(e.id, err);
            }
            if let Some(auth) = self.entries.auth(e.id) {
                self.view.socks.insert(e.id, auth);
            }
        }
        if let Some((index, port)) = moved {
            let e = &mut Arc::make_mut(&mut self.view.config).entries[index];
            let old = std::mem::replace(&mut e.port, port);
            let saved = self.store.save_unified_port(e, old);
            self.view.version += 1;
            let suffix = if saved.is_err() {
                "，有新端口暂未保存"
            } else {
                ""
            };
            self.notice(format!(
                "端口 {old} 已占用，本机代理已改用 127.0.0.1:{port}{suffix}"
            ));
        }
        self.sync_tunnel().await;
    }
    async fn sync_tunnel(&mut self) {
        if self.commands.is_closed() {
            return;
        }
        let enabled = self.view.capabilities.supports_tunnel
            && !self.view.temporary
            && self.view.config.tunnel_enabled
            && self.view.service == pagalink_tun::ServiceState::Ready;
        if enabled {
            self.tunnel
                .start(&self.engine, &self.view.config, &self.engine.statuses());
        } else {
            self.tunnel.stop().await;
        }
    }
    async fn save_settings(
        &mut self,
        version: u64,
        mut config: Settings,
        subscription: Option<(Uuid, clash::ClashEdit)>,
    ) -> Result<()> {
        if version != self.view.version {
            return Err(Fault::Stale);
        }
        if !self.view.temporary && config.profiles.iter().any(|p| p.protocol.is_demo()) {
            return Err(Fault::InvalidProfile);
        }
        prepare_for(&mut config, self.view.capabilities);
        invalidate_entries(&self.view.config, &mut config);
        clash::validate_edit(&self.view, &config, subscription.as_ref())?;
        if self.commands.is_closed() {
            config.tunnel_enabled = false;
        }
        let config = Arc::new(config);
        let prepared = Engine::prepare(&config)?;
        self.login_checks.shutdown().await;
        // Stage and commit the replacement before interrupting an otherwise
        // healthy subscription. A locked vault must leave it untouched.
        if let Some((id, edit)) = &subscription {
            match &edit.draft.cache {
                clash::DraftCache::Pulled(cache) => {
                    self.store.save_clash_cache(
                        &config,
                        *id,
                        edit.link.as_ref(),
                        edit.draft.state(),
                        cache,
                    )?;
                    self.engine.stop_saving_session(*id);
                }
                clash::DraftCache::Saved(revision) => {
                    if !self.store.passwords().has(*id) {
                        return Err(Fault::Reauthenticate);
                    }
                    let current = self
                        .store
                        .clash_cache_revision(*id)?
                        .ok_or(Fault::ClashCacheMissing)?;
                    if current != *revision {
                        return Err(Fault::Stale);
                    }
                    self.store.save_shared(&config)?;
                }
            }
        }
        let mut changed = Vec::new();
        for p in &self.view.config.profiles {
            if !config.profiles.contains(p)
                || subscription
                    .as_ref()
                    .is_some_and(|(id, edit)| *id == p.id && !edit.draft.saved())
                || self.view.config.clash_defaults.get(&p.id) != config.clash_defaults.get(&p.id)
            {
                self.remember.remove(&p.id);
                changed.push(p.id);
            }
        }
        self.engine.disconnect_many(changed).await;
        if subscription.is_none() {
            self.store.save_shared(&config)?;
        }
        self.publish_settings(config.clone(), &prepared).await
    }

    async fn publish_settings(
        &mut self,
        config: Arc<Settings>,
        prepared: &pagalink_core::PreparedConfig<'_>,
    ) -> Result<()> {
        self.credentials_dirty = true;
        if self.commands.is_closed() {
            self.view.config = config;
            self.view.version += 1;
            return Ok(());
        }
        self.engine.configure_prepared(prepared)?;
        self.view.checks.retain(|id, _| {
            self.view
                .config
                .entries
                .iter()
                .any(|e| e.id == *id && config.entries.contains(e))
        });
        self.view.start_errors.clear();
        let bound = self
            .entries
            .synchronize_prepared(prepared, &self.engine)
            .await;
        self.view.config = config;
        self.view.version += 1;
        self.finish_binding(bound).await;
        self.warn_vault_cleanup();
        Ok(())
    }
    // Unlike a normal edit, publishing saved trust must preserve the active
    // session and its pending password.
    fn publish_trust(&mut self, config: Settings) -> Result<()> {
        self.engine.configure(&config)?;
        self.view.config = config.into();
        self.view.version += 1;
        self.warn_vault_cleanup();
        Ok(())
    }
    fn probe<T: Send + 'static, F: Future<Output = Result<T>> + Send + 'static>(
        &mut self,
        profile: Uuid,
        reply: Sender<Result<T>>,
        run: impl FnOnce(Engine) -> F,
        log: impl FnOnce(&Result<T>) -> logs::Probe + Send + 'static,
    ) {
        if self.login_checks.len() >= 2 {
            let _ = reply.try_send(Err(Fault::Busy));
            return;
        }
        let check = run(self.engine.clone());
        self.login_checks.spawn(async move {
            tokio::select! {
                biased;
                _ = reply.closed() => None,
                result = check => {
                    let probe = log(&result);
                    let _ = reply.try_send(result);
                    Some((profile, probe))
                }
            }
        });
    }
    async fn handle(&mut self, cmd: Action, previous: &mut Option<Network>) -> Result<()> {
        match cmd {
            Action::ConfigFile(request, reply) => self.config_file(request, reply),
            Action::ImportConfig(plan) => self.apply_import(*plan).await?,
            Action::Update(command) => {
                if self.view.temporary || !self.view.capabilities.supports_plugin_upgrade {
                    return Ok(());
                }
                if let update::Command::Automatic(enabled) = command {
                    self.store.set_check_updates_on_startup(enabled)?;
                }
                let allowed = !matches!(command, update::Command::Install(_)) || self.can_install();
                self.updater.handle(command, allowed);
            }
            Action::Save(version, mut config) => {
                retain_profile_order(&self.view.config, &mut config);
                self.save_settings(version, config, None).await?;
            }
            Action::SaveMihomo(version, mut config, id, edit) => {
                if self.view.temporary {
                    return Err(Fault::InvalidProfile);
                }
                retain_profile_order(&self.view.config, &mut config);
                self.save_settings(version, config, Some((id, edit)))
                    .await?;
            }
            Action::ReadClashLink { version, id, reply } => {
                self.read_clash_link(version, id, reply)
            }
            Action::PreviewClash {
                version,
                draft,
                source,
                saved,
                reply,
            } => self.load_clash(version, draft, source, saved, reply),
            Action::Clash(session, revision, choice) => {
                self.engine.select_clash(session, revision, choice)?
            }
            Action::ClearConnections => self.engine.connections().clear(),
            Action::MoveProfile {
                version,
                profile,
                target,
            } => {
                if version != self.view.version {
                    return Err(Fault::Stale);
                }
                let index = |id| {
                    self.view
                        .config
                        .profiles
                        .iter()
                        .position(|p| p.id == id && !p.protocol.is_egress())
                        .ok_or(Fault::Stale)
                };
                let (from, to) = (index(profile)?, index(target)?);
                if from != to {
                    // Display order doesn't invalidate authentication or routing.
                    // Publish only after the SQLite transaction succeeds.
                    self.store.move_profile(profile, target)?;
                    let profiles = &mut Arc::make_mut(&mut self.view.config).profiles;
                    let moved = profiles.remove(from);
                    profiles.insert(to, moved);
                }
            }
            Action::Start {
                profile,
                password,
                remember,
            } => {
                self.view.start_errors.remove(&profile);
                let protocol = self
                    .view
                    .profile(profile)
                    .ok_or(Fault::InvalidProfile)?
                    .protocol;
                // Establish LAN protection before handing over a registration key.
                if protocol == Protocol::Tailscale {
                    self.sample_network(previous).await?;
                }
                if self
                    .engine
                    .status(profile)
                    .is_some_and(|s| s.phase.active())
                {
                    return Err(Fault::Busy);
                }
                if protocol.is_egress() {
                    if password.is_some() || self.view.temporary {
                        return Err(Fault::InvalidProfile);
                    }
                    // The command queue is serial. Wait for process termination
                    // before changing selection, even during startup/reconnect.
                    let others = self
                        .view
                        .egress_profiles()
                        .filter(|p| p.id != profile)
                        .map(|p| p.id)
                        .collect::<Vec<_>>();
                    let stopped = self.engine.disconnect_many(others);
                    self.publish(true);
                    stopped.await;
                    if self.view.config.egress.selected != Some(profile) {
                        let mut next = self.view.copy_config();
                        next.egress.selected = Some(profile);
                        let next = Arc::new(next);
                        let prepared = Engine::prepare(&next)?;
                        self.store.save_shared(&next)?;
                        self.engine.configure_prepared(&prepared)?;
                        self.view.config = next;
                        self.view.version += 1;
                    }
                }
                let cfg = self.view.profile(profile).ok_or(Fault::InvalidProfile)?;
                let (password, resume, once, keep) = match password {
                    Some(input) if input.version == self.view.version => {
                        let LoginInput {
                            version,
                            username,
                            password: value,
                            auto_connect: auto,
                            realm,
                            approval,
                        } = *input;
                        if protocol.is_demo()
                            || (protocol.uses_key() && cfg.username != username)
                            || (protocol == Protocol::Tailscale && remember)
                            || (auto
                                && (self.view.temporary
                                    || (!protocol.plugin().capabilities.resume && !remember)))
                            || Profile::username_error(&username).is_some()
                            || value.expose().is_empty()
                            || value.expose().len() > 4096
                        {
                            return Err(Fault::Authentication);
                        }
                        let mut next = cfg.clone();
                        if let Some(domain) = realm {
                            next.realm = domain;
                            next.realm_selected = true;
                        }
                        next.username = username;
                        next.auto_connect = auto;
                        let mut once = None;
                        if let Some((cert, remember_cert)) = approval {
                            if cert.not_after <= now() {
                                return Err(Fault::CertificateTime);
                            }
                            let confirmed = cert.confirmed_profile(&next)?;
                            if remember_cert {
                                next = confirmed;
                            } else {
                                once = Some(cert);
                            }
                        }
                        next.validate_login()?;
                        let resume = if auto
                            && protocol == Protocol::ATrust
                            && next.same_login(cfg)
                            && once.is_none()
                        {
                            self.store.terminal_login(profile)?
                        } else {
                            None
                        };
                        if next != *cfg {
                            let mut config = self.view.copy_config();
                            let p = config
                                .profiles
                                .iter_mut()
                                .find(|p| p.id == profile)
                                .ok_or(Fault::Stale)?;
                            *p = next;
                            self.save_settings(version, config, None).await?;
                        }
                        // An explicit relay-token rotation revokes the old token
                        // even on failure. A terminal login may keep its identity.
                        let keep = remember && !self.view.temporary;
                        match (resume.is_some(), keep) {
                            (true, false) => self.store.forget_password(profile)?,
                            (true, true) => {}
                            (false, true) if protocol != Protocol::PagaGateway => {
                                self.store.forget_session(profile)?
                            }
                            _ => self.store.forget(profile)?,
                        }
                        self.credentials_dirty = true;
                        self.warn_vault_cleanup();
                        (value, resume, once, keep)
                    }
                    Some(_) => return Err(Fault::Stale),
                    None if protocol.is_demo() => (Secret::new(""), None, None, false),
                    None if self.view.temporary => return Err(Fault::Reauthenticate),
                    None => {
                        let (stored, session) = self.engine.stored_login(cfg)?;
                        (stored, session, None, false)
                    }
                };
                if self.commands.is_closed() {
                    return Err(Fault::Cancelled);
                }
                let keep = keep.then(|| Secret::new(password.expose()));
                let id = self
                    .engine
                    .connect_approved(profile, password, resume, once.as_ref())?;
                if let Some(s) = keep {
                    self.remember.insert(profile, (id, s));
                }
            }
            Action::Answer(session, id, value) => self.engine.answer(session, id, value)?,
            Action::ATrustCaptchaWithLink(session, id, value) => self
                .engine
                .answer_atrust_captcha_with_link(session, id, value)?,
            Action::CancelChallenge(session, id) => {
                self.engine.cancel_challenge(session, id)?;
                self.remember.remove(&session.profile);
            }
            Action::NodeCertificate {
                session,
                question,
                sha256,
                version,
                decision,
            } => {
                if version != self.view.version && decision != CertificateDecision::Cancel {
                    return Err(Fault::Stale);
                }
                let confirmed = self.engine.decide_node_certificate(
                    session,
                    question,
                    sha256,
                    decision != CertificateDecision::Cancel,
                )?;
                if let (CertificateDecision::Remember, Some(cert)) = (decision, confirmed) {
                    let mut config = self.view.copy_config();
                    let profile = config
                        .profiles
                        .iter_mut()
                        .find(|p| cert.applies_to(p))
                        .ok_or(Fault::Stale)?;
                    cert.remember(&mut profile.node_certificates);
                    if self.store.save(&config).is_ok() {
                        self.publish_trust(config)?;
                    } else {
                        self.notice("接入节点证书未能保存，仅本次 VPN 连接信任。");
                    }
                }
            }
            Action::Certificate {
                session,
                question,
                sha256,
                version,
                decision,
            } => {
                if version != self.view.version && decision != CertificateDecision::Cancel {
                    return Err(Fault::Stale);
                }
                let confirmed = self.engine.decide_certificate(
                    session,
                    question,
                    sha256,
                    decision != CertificateDecision::Cancel,
                )?;
                match (decision, confirmed) {
                    (CertificateDecision::Cancel, None) => {
                        self.remember.remove(&session.profile);
                    }
                    (CertificateDecision::Once, Some(_)) => {}
                    (CertificateDecision::Remember, Some(profile)) => {
                        let mut config = self.view.copy_config();
                        let current = config
                            .profiles
                            .iter_mut()
                            .find(|p| p.id == session.profile)
                            .ok_or(Fault::Stale)?;
                        *current = profile;
                        if self
                            .store
                            .save_confirmed_certificate(&config, session.profile)
                            .is_ok()
                        {
                            self.publish_trust(config)?;
                        } else {
                            self.notice("证书未能保存，仅本次连接信任。下次连接将重新提示。");
                        }
                    }
                    _ => return Err(Fault::Protocol),
                }
            }
            Action::Stop(profile) => {
                self.remember.remove(&profile);
                self.engine.request_disconnect(profile);
            }
            Action::StopMatrix => {
                for p in self.view.matrix_profiles() {
                    self.remember.remove(&p.id);
                    self.engine.request_disconnect(p.id);
                }
            }
            Action::StopAll => {
                self.remember.clear();
                self.login_checks.shutdown().await;
                for p in &self.view.config.profiles {
                    self.engine.request_disconnect(p.id);
                }
            }
            Action::CheckGateway {
                profile,
                version,
                approved,
                reply,
            } => {
                if version != self.view.version {
                    let _ = reply.try_send(Err(Fault::Stale));
                } else {
                    self.probe(
                        profile,
                        reply,
                        |engine| async move {
                            engine
                                .check_gateway_with_certificate(profile, approved.as_ref())
                                .await
                        },
                        |result| logs::Probe::Gateway(result.as_ref().err().copied()),
                    );
                }
            }
            Action::CheckPath {
                bound,
                session,
                revision,
                target,
                transport,
                reply,
            } => self.probe(
                session.profile,
                reply,
                |engine| async move {
                    Ok(engine
                        .verify_path_for(bound, session, revision, target, transport)
                        .await)
                },
                move |result| logs::Probe::Route {
                    unified: bound.is_none(),
                    transport,
                    result: result.as_ref().map_err(|e| *e).and_then(|v| v.result),
                },
            ),
            Action::CheckMapping {
                entry,
                session,
                revision,
            } => {
                if self.checks.len() >= 16
                    || self
                        .view
                        .checks
                        .get(&entry)
                        .is_some_and(|c| c.outcome.is_none())
                {
                    return Err(Fault::Busy);
                }
                let Some(EntryKind::Forward { profile, target }) = self
                    .view
                    .config
                    .entries
                    .iter()
                    .find(|e| e.id == entry)
                    .map(|e| &e.kind)
                else {
                    return Err(Fault::InvalidTarget);
                };
                if *profile != session.profile {
                    return Err(Fault::Stale);
                }
                let target = target.clone();
                let engine = self.engine.clone();
                let id = Uuid::new_v4();
                self.view.checks.insert(
                    entry,
                    Check {
                        id,
                        session,
                        revision,
                        outcome: None,
                        when: Instant::now(),
                    },
                );
                self.checks.spawn(async move {
                    Checked {
                        entry,
                        id,
                        result: engine.probe(session, revision, target).await,
                    }
                });
            }
            Action::Refresh(session) => self.engine.refresh(session)?,
            Action::Forget(profile) => {
                self.remember.remove(&profile);
                self.store.forget(profile)?;
                self.credentials_dirty = true;
                if self
                    .view
                    .config
                    .profiles
                    .iter()
                    .any(|p| p.id == profile && p.protocol == Protocol::Mihomo)
                {
                    // The active loader also holds the secret for scheduled
                    // refreshes. Forgetting the link revokes that copy too.
                    self.view.version += 1;
                    self.engine.disconnect(profile).await;
                }
                self.engine.stop_saving_session(profile);
                if self.store.cleanup_pending() {
                    self.warn_vault_cleanup();
                } else {
                    self.notice("已移除此 VPN 保存的登录凭据和会话");
                }
            }
            Action::RetryPorts => self.bind().await,
            Action::ReadPluginVersions => {
                if !self.view.capabilities.supports_plugin_upgrade {
                    return Err(Fault::Unsupported);
                }
                // At most one local handshake and Stop per registered type.
                // These probes never open a profile, change routes or replace a session.
                if self.plugin_jobs.is_empty() {
                    self.view.plugins = Arc::new(PluginInventory {
                        reading: true,
                        ..Default::default()
                    });
                    for &protocol in Protocol::SUPPORTED {
                        let engine = self.engine.clone();
                        self.plugin_jobs.spawn(async move {
                            let result =
                                engine
                                    .check_plugin_with_ipc(protocol)
                                    .await
                                    .map(|(info, ipc)| PluginBuild {
                                        version: info.version,
                                        ipc,
                                    });
                            (protocol.plugin().id, result)
                        });
                    }
                }
            }
            Action::TunnelService(action) => {
                use pagalink_tun::{ServiceAction, ServiceState, Status};
                if !self.view.capabilities.supports_service_install || self.view.temporary {
                    return Err(Fault::Unsupported);
                }
                if !self.service_jobs.is_empty()
                    || !matches!(self.tunnel.status(), Status::Off | Status::Failed(_))
                    || (action == ServiceAction::Remove && self.view.config.tunnel_enabled)
                {
                    return Err(Fault::Busy);
                }
                self.tunnel.stop().await;
                self.view.service = match action {
                    ServiceAction::Check => ServiceState::Checking,
                    ServiceAction::Install => ServiceState::Installing,
                    ServiceAction::Remove => ServiceState::Removing,
                };
                self.service_jobs
                    .spawn(pagalink_tun::manage_service(action));
            }
            Action::RetryTunnel => match self.tunnel.status() {
                pagalink_tun::Status::Failed(_) => {
                    self.tunnel.stop().await;
                    self.bind().await;
                }
                pagalink_tun::Status::Fallback(_) => self.tunnel.retry_full(),
                _ => {}
            },
            Action::VerifyDemo(pair) => {
                if !self.demo_tests.is_empty() {
                    return Err(Fault::Busy);
                }
                if self.view.demo_pair() != Some(pair) {
                    return Err(Fault::Stale);
                }
                let engine = self.engine.clone();
                self.view.demo_test = Some(DemoTest {
                    pair,
                    outcome: None,
                });
                self.demo_tests.spawn(async move {
                    let start = Instant::now();
                    let result = tokio::try_join!(
                        engine.verify_demo(pair[0], Protocol::DemoA),
                        engine.verify_demo(pair[1], Protocol::DemoB)
                    );
                    DemoTest {
                        pair,
                        outcome: Some(result.map(|_| start.elapsed())),
                    }
                });
            }
        }
        Ok(())
    }
    fn publish(&mut self, only_if_changed: bool) {
        let (sessions, local, router) = self.engine.routing_snapshot();
        let tun = self.tunnel.status();
        let question = self.engine.node_question();
        if only_if_changed
            && sessions == self.view.sessions
            && local == self.view.local
            && tun == self.view.tun
            && question == self.view.node_question
        {
            return;
        }
        let previous = self.data.read().unwrap().clone();
        self.view.update = self.updater.status();
        self.view.node_question = question;
        self.view.local = local;
        self.view.tun = tun;
        if self.view.tun != previous.tun
            && let pagalink_tun::Status::Failed(err) | pagalink_tun::Status::Fallback(err) =
                self.view.tun
        {
            self.notice(err);
        }
        self.view.last_sms.retain(|session, _| {
            sessions
                .get(&session.profile)
                .is_some_and(|s| s.id == *session)
        });
        for (id, s) in &sessions {
            let new_challenge = s.challenge.as_ref().is_some_and(|q| {
                previous
                    .sessions
                    .get(id)
                    .and_then(|old| old.challenge.as_ref())
                    .is_none_or(|old| old.id != q.id)
            });
            if new_challenge && let Some(message) = View::sms_receipt(s) {
                self.view.last_sms.insert(s.id, message);
            }
            if let Some((key, _)) = self.remember.get(id) {
                if key != &s.id || !s.phase.active() {
                    self.remember.remove(id);
                } else if s.phase == Phase::Ready
                    && let Some((_, pass)) = self.remember.remove(id)
                {
                    if !s.login_path.is_some_and(LoginPath::passwordless)
                        && let Err(e) = self.store.remember(*id, &pass)
                    {
                        self.notice(e.to_string());
                    }
                    self.credentials_dirty = true;
                }
            }
            if !self.view.temporary
                && let Some(update) = self.engine.take_clash_update(s.id)
            {
                let result = match update {
                    ClashUpdate::Policy(state, cache) => {
                        self.store
                            .save_clash_cache(&self.view.config, *id, None, &state, &cache)
                    }
                    ClashUpdate::Revoked(_) => self.store.invalidate_clash_cache(*id),
                };
                if let Err(e) = result {
                    self.notice(format!("订阅缓存未能更新，{e}"));
                }
            }
            if !self.view.temporary
                && let Some(update) = self.engine.take_session_update(s.id)
            {
                let result = match update {
                    SessionUpdate::Active(material) => self.store.remember_session(*id, &material),
                    SessionUpdate::Expired(terminal) => {
                        self.store.expire_session(*id, terminal.as_ref())
                    }
                };
                if let Err(e) = result {
                    self.notice(format!("自动连接信息未能更新，{e}"));
                }
                self.credentials_dirty = true;
            } else if !s.phase.active()
                && s.error.is_some_and(Fault::invalidates_session)
                && ((previous.resumable.contains(id) && self.store.has_session(*id))
                    || (!s.authenticated
                        && previous.terminal_only.contains(id)
                        && self.store.has_terminal_login(*id)))
            {
                // A malformed save or a different online account cannot be
                // reused. Local prompt timeouts do not revoke terminal state.
                if let Err(e) = self.store.forget_session(*id) {
                    self.notice(e.to_string());
                }
                self.credentials_dirty = true;
            }
        }
        let (sessions_changed, routing_changed) =
            self.view.replace_sessions(&previous, sessions, &router);
        if routing_changed {
            self.tunnel
                .update(&self.view.config, &self.view.sessions, &self.view.local);
        }
        if self
            .view
            .demo_test
            .is_some_and(|test| Some(test.pair) != self.view.demo_pair())
        {
            self.view.demo_test = None;
        }
        if std::mem::take(&mut self.credentials_dirty) || sessions_changed {
            self.view.saved.clear();
            self.view.resumable.clear();
            self.view.terminal_only.clear();
            for p in &self.view.config.profiles {
                if (p.protocol == Protocol::Mihomo || !p.username.is_empty())
                    && self.store.passwords().has(p.id)
                {
                    self.view.saved.insert(p.id);
                }
                if p.auto_connect
                    && p.protocol.plugin().capabilities.resume
                    && !p.username.is_empty()
                    && self.store.has_session(p.id)
                {
                    self.view.resumable.insert(p.id);
                }
                if p.auto_connect
                    && p.protocol == Protocol::ATrust
                    && self.store.has_terminal_login(p.id)
                {
                    self.view.terminal_only.insert(p.id);
                }
            }
        }
        self.view.log_error = self.logs.update(&previous, &self.view, now());
        self.view.sequence += 1;
        *self.data.write().unwrap() = Arc::new(self.view.clone());
        if self.events.receiver_count() > 0 {
            let _ = self.events.send(self.view.event_since(&previous));
        }
        let _ = self.wake.try_send(());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl View {
        fn publish_test_sessions(
            &mut self,
            previous: &Self,
            sessions: HashMap<Uuid, ProfileStatus>,
        ) -> (bool, bool) {
            let router = Router::compile(&self.config).unwrap();
            self.replace_sessions(previous, sessions, &router)
        }
    }

    #[test]
    fn native_host_never_keeps_a_unified_proxy_or_exposes_service_commands() {
        let mut cfg = Settings {
            entries: vec![Entry::socks(None, 28080)],
            ..Default::default()
        };
        prepare_for(&mut cfg, Capabilities::MOBILE);
        assert!(cfg.entries.is_empty());
        let mut view = View {
            capabilities: Capabilities::MOBILE,
            ..Default::default()
        };
        assert!(view.tunnel_primary());
        assert!(
            !view.capabilities.supports_plugin_upgrade
                && !view.capabilities.supports_service_install
        );
        view.capabilities.supports_socks = true;
        assert!(!view.tunnel_primary());
        view.tun = pagalink_tun::Status::Running;
        assert!(view.tunnel_primary());
    }

    #[test]
    fn subscribers_do_not_compete_or_retain_a_challenge_image_on_lag() {
        let (client, _) = Client::for_test(Settings::default());
        let mut slow = client.subscribe();
        let mut fast = client.subscribe();
        let mut status = ready_status(Uuid::new_v4(), 1, vec![]);
        let challenge = Uuid::new_v4();
        status.challenge = Some(Arc::new(Challenge {
            id: challenge,
            expires_at: now() + 60,
            kind: ChallengeKind::Captcha,
            image: vec![0; 256],
        }));
        let weak = Arc::downgrade(status.challenge.as_ref().unwrap());
        let mut next = View::default();
        let id = status.id;
        next.sessions.insert(id.profile, status);
        for sequence in 1..=40 {
            next.sequence = sequence;
            let event = next.event_since(&View::default());
            assert!(event.changes.contains(&Change::Challenge(id, challenge)));
            client.events.send(event).unwrap();
            assert_eq!(fast.try_recv().unwrap().sequence, sequence);
        }
        drop(next);
        assert!(weak.upgrade().is_none());
        assert!(matches!(
            slow.try_recv(),
            Err(broadcast::error::TryRecvError::Lagged(8))
        ));
        assert_eq!(slow.try_recv().unwrap().sequence, 9);
    }

    #[test]
    fn exit_releases_the_store_and_forgets_only_tunnel_activation() {
        let directory = tempfile::tempdir().unwrap();
        let guard = tempfile::tempdir().unwrap();
        let guard_path = guard.path().to_owned();
        let mut db = Store::open(directory.path()).unwrap();
        let mut cfg = Settings {
            tunnel_all: true,
            appearance: Appearance::Dark,
            ..Default::default()
        };
        crate::demo(&mut cfg);
        db.save(&cfg).unwrap();
        let mut backend = Backend::start(db, Some(guard), directory.path()).unwrap();
        let client = backend.client.clone();
        let view = client.view();
        let mut enabled = view.copy_config();
        enabled.tunnel_enabled = true;
        client
            .send(Action::Save(view.version, enabled.clone()))
            .unwrap();
        let start = std::time::Instant::now();
        while !client.view().config.tunnel_enabled {
            assert!(
                start.elapsed() < Duration::from_secs(3),
                "settings not applied"
            );
            thread::sleep(Duration::from_millis(5));
        }
        let done = client.wake_sender();
        assert!(!done.is_closed());
        // An already accepted edit remains durable even if quit races the worker.
        enabled.profiles[0].alias = "退出前改名".into();
        client
            .send(Action::Save(client.view().version, enabled.clone()))
            .unwrap();
        client.quit();
        client.quit();
        assert!(client.send(Action::RetryTunnel).is_err());
        while !done.is_closed() {
            assert!(
                start.elapsed() < Duration::from_secs(6),
                "shutdown not signaled"
            );
            thread::sleep(Duration::from_millis(5));
        }
        assert!(!guard_path.exists());
        let stopped = client.view();
        assert!(stopped.stopped && stopped.socks.is_empty());
        assert_eq!(stopped.tun, pagalink_tun::Status::Off);
        enabled.tunnel_enabled = false;
        assert_eq!(*stopped.config, enabled);
        assert_eq!(
            Store::open(directory.path()).unwrap().load().unwrap(),
            enabled
        );
        backend.join();
    }

    #[test]
    fn a_queued_edit_does_not_revert_drag_order_or_move_new_vpns_to_the_front() {
        let mut current = Settings::default();
        crate::demo(&mut current);
        let mut draft = current.clone();
        draft.profiles[0].alias = "改名".into();
        draft.profiles.push(Profile::demo(true));
        current.profiles.reverse();
        retain_profile_order(&current, &mut draft);
        assert_eq!(draft.profiles[0], current.profiles[0]);
        assert_eq!(draft.profiles[1].alias, "改名");
        assert_eq!(draft.profiles[1].id, current.profiles[1].id);
        assert_eq!(draft.profiles.len(), 3);
    }

    #[test]
    fn publishing_statistics_shares_settings_but_edits_are_independent() {
        let mut old = View::default();
        old.config_mut().profiles.push(Profile::demo(false));
        let mut current = old.clone();
        assert!(Arc::ptr_eq(&current.config, &old.config));
        let mut draft = current.copy_config();
        draft.profiles.clear();
        assert_eq!(current.config.profiles.len(), 1);
        current.config = draft.into();
        assert_eq!(old.config.profiles.len(), 1);
        assert!(current.config.profiles.is_empty());
    }

    #[test]
    fn exit_publication_updates_tunnel_even_without_grants_and_does_not_create_conflicts() {
        let mut before = View::default();
        let office = Profile::demo(false);
        let exit = Profile {
            protocol: Protocol::Mihomo,
            alias: "Exit".into(),
            gateway: "https://config.test".into(),
            options: ConnectionOptions::Mihomo {
                subscription: Uuid::new_v4(),
            },
            ..Profile::demo(false)
        };
        let (a, b) = (office.id, exit.id);
        before.config_mut().profiles = vec![office, exit];
        before.config_mut().egress.selected = Some(b);
        let grant = Resource {
            pattern: Pattern::parse("db.lab.test").unwrap(),
            first: 443,
            last: 443,
            channel: Channel::Simulated,
        };
        before
            .sessions
            .insert(a, ready_status(a, 1, vec![grant.clone()]));
        before.sessions.insert(b, ready_status(b, 1, vec![]));
        let mut sessions = before.sessions.clone();
        sessions.get_mut(&b).unwrap().clash = Some(Arc::new(ClashState {
            mode: ClashMode::Rule,
            rules: 1,
            nodes: 1,
            limited: false,
            groups: vec![],
            warning: None,
            catalog: None,
        }));
        let mut active = before.clone();
        assert_eq!(
            active.publish_test_sessions(&before, sessions.clone()),
            (false, true)
        );
        assert!(active.egress_locks_tunnel_mode());
        assert!(!active.config.tunnel_enabled && !active.config.tunnel_all);
        // An older plugin may still publish capture hints overlapping a real route.
        sessions.get_mut(&b).unwrap().snapshot = ready_status(b, 2, vec![grant]).snapshot;
        let mut legacy = active.clone();
        legacy.publish_test_sessions(&active, sessions);
        assert_eq!(legacy.live_route_count(), 1);
        assert!(legacy.conflicts.items.is_empty());
        let mut stopped = active.clone();
        assert_eq!(
            stopped.publish_test_sessions(&active, before.sessions.clone()),
            (false, true)
        );
        assert!(!stopped.egress_locks_tunnel_mode());
    }

    #[test]
    fn catalog_reuse_keeps_policy_updates_and_observes_simultaneous_revocations() {
        let mut old = View::default();
        let [a, b] = crate::demo(old.config_mut());
        let grant = Resource {
            pattern: Pattern::parse("db.lab.test").unwrap(),
            first: 443,
            last: 443,
            channel: Channel::Simulated,
        };
        for id in [a, b] {
            old.sessions
                .insert(id, ready_status(id, 1, vec![grant.clone()]));
        }
        old.rebuild_conflicts();
        assert_eq!(old.conflicts.items.len(), 1);
        let mut switched = old.clone();
        switched.version += 1;
        switched.config_mut().forbid_forward = !old.config.forbid_forward;
        let mut sessions = old.sessions.clone();
        sessions.insert(a, ready_status(a, 2, vec![grant]));
        assert_eq!(
            switched.publish_test_sessions(&old, sessions.clone()),
            (true, true)
        );
        assert!(Arc::ptr_eq(&switched.conflicts, &old.conflicts));

        let mut revoked = switched.clone();
        let mut fewer = sessions.clone();
        fewer.insert(b, ready_status(b, 2, vec![]));
        revoked.publish_test_sessions(&old, fewer);
        assert!(revoked.conflicts.items.is_empty());
        assert_eq!(old.conflicts.items.len(), 1);

        let mut moved = old.clone();
        moved.config_mut().profiles.reverse();
        assert_eq!(
            moved.publish_test_sessions(&old, sessions.clone()),
            (false, false)
        );
        assert!(!Arc::ptr_eq(&moved.conflicts, &old.conflicts));

        let mut renamed = switched.clone();
        renamed.config_mut().profiles[0].alias.push('2');
        renamed.publish_test_sessions(&old, sessions.clone());
        assert!(!Arc::ptr_eq(&renamed.conflicts, &old.conflicts));

        let mut selected = switched;
        selected
            .config_mut()
            .rules
            .push(old.conflicts.items[0].preference(b));
        selected.publish_test_sessions(&old, sessions);
        assert_eq!(selected.conflicts.items[0].selected, Some(b));
        assert_eq!(old.conflicts.items[0].selected, None);
    }

    #[test]
    fn unchanged_grants_only_invalidate_old_checks() {
        let id = Uuid::new_v4();
        let grants = vec![Resource {
            pattern: Pattern::parse("db.lab.test").unwrap(),
            first: 5432,
            last: 5432,
            channel: Channel::Userspace,
        }];
        let mut old = View::default();
        let ready = ready_status(id, 1, grants.clone());
        old.checks.insert(
            id,
            Check {
                id,
                session: ready.id,
                revision: 1,
                outcome: None,
                when: Instant::now(),
            },
        );
        old.sessions.insert(id, ready);
        let mut current = old.clone();
        let fresh = HashMap::from([(id, ready_status(id, 2, grants))]);
        assert_eq!(
            current.publish_test_sessions(&old, fresh.clone()),
            (false, false)
        );
        assert!(current.checks.is_empty());
        assert_eq!(current.sessions[&id].snapshot.as_ref().unwrap().revision, 2);
        let revoked = HashMap::from([(id, ready_status(id, 2, vec![]))]);
        assert_eq!(current.publish_test_sessions(&old, revoked), (false, true));
        current.local = LocalNetworks::new(["192.0.2.0/24".parse().unwrap()]);
        assert_eq!(
            current.publish_test_sessions(&old, fresh.clone()),
            (false, true)
        );
        current.local = LocalNetworks::default();
        let mut next = fresh.clone();
        next.get_mut(&id).unwrap().id.generation += 1;
        assert_eq!(current.publish_test_sessions(&old, next), (true, true));
        let mut paused = fresh.clone();
        paused.get_mut(&id).unwrap().phase = Phase::Preparing;
        assert_eq!(current.publish_test_sessions(&old, paused), (true, true));
        current.version += 1;
        assert_eq!(current.publish_test_sessions(&old, fresh), (true, true));
    }

    #[test]
    fn forti_diagnostics_distinguish_login_from_tunnel_setup_without_gateway_details() {
        let mut view = View::default();
        let p = Profile {
            protocol: Protocol::FortiClient,
            gateway: "vpn.example.test:10443".into(),
            username: "local-fixture".into(),
            ..Profile::demo(false)
        };
        let mut status = ready_status(p.id, 1, vec![]);
        status.phase = Phase::Failed;
        status.snapshot = None;
        status.synced_at = None;
        status.authenticated = false;
        status.error = Some(Fault::GatewayTransfer);
        let id = p.id;
        view.config_mut().profiles.push(p);
        view.sessions.insert(id, status);
        assert!(view.report().contains("登录响应"));
        view.sessions.get_mut(&id).unwrap().authenticated = true;
        assert!(view.report().contains("已通过认证"));
        view.sessions.get_mut(&id).unwrap().error = Some(Fault::TunnelSetup);
        let report = view.report();
        assert!(report.contains("IPv4 隧道未就绪"));
        assert!(!report.contains("local-fixture") && !report.contains("vpn.example.test"));
    }
    #[test]
    fn gateway_timeout_distinguishes_session_refresh_from_startup() {
        let mut view = View::default();
        let [id, _] = crate::demo(view.config_mut());
        view.sessions.insert(
            id,
            ProfileStatus {
                phase: Phase::Failed,
                error: Some(Fault::GatewayTimeout),
                authenticated: true,
                last_grants: 1936,
                ..empty_status(SessionId {
                    profile: id,
                    boot: Uuid::new_v4(),
                    generation: 1,
                })
            },
        );
        assert!(view.report().contains("刷新授权时网关请求超时"));
        view.start_errors.insert(id, Fault::GatewayTimeout);
        assert_eq!(
            view.connection_error(id).unwrap(),
            Fault::GatewayTimeout.to_string()
        );
        view.start_errors.clear();
        view.sessions.get_mut(&id).unwrap().authenticated = false;
        assert_eq!(
            view.connection_error(id).unwrap(),
            Fault::GatewayTimeout.to_string()
        );
    }
    #[test]
    fn old_local_fixtures_never_bind_or_remove_a_real_project_with_the_same_name() {
        let mut cfg = Settings::default();
        let [a, b] = crate::demo(&mut cfg);
        cfg.entries.clear();
        let mut real = Profile::demo(false);
        real.protocol = Protocol::ATrust;
        real.username = "tester".into();
        real.gateway = "VPN.Example:443".into();
        cfg.profiles.push(real.clone());
        cfg.entries.push(Entry::forward(
            a,
            15432,
            Target::new("db.test", 5432).unwrap(),
        ));
        let own = Entry::socks(Some(real.id), 12080);
        let shared = Entry::socks(None, 13080);
        cfg.entries.extend([own, shared.clone()]);
        for (profile, host) in [(b, "b.test"), (real.id, "real.test")] {
            cfg.rules.push(Rule {
                id: Uuid::new_v4(),
                profile,
                kind: RuleKind::Explicit,
                pattern: Pattern::parse(host).unwrap(),
                port: None,
            });
        }
        let retained = cfg.rules[1].clone();
        let loaded = Arc::new(cfg);
        let persisted = Arc::downgrade(&loaded);
        let next = live_settings(loaded, false, Capabilities::native()).unwrap();
        assert!(persisted.upgrade().is_none());
        assert_eq!(next.profiles.len(), 1);
        assert_eq!(next.profiles[0].gateway, "https://vpn.example");
        assert!(real.same_identity(&next.profiles[0]));
        assert!(next.entries.is_empty() && !next.tunnel_enabled);
        assert_eq!(next.rules, [retained]);
        Router::compile(&next).unwrap();
        let unchanged = Arc::downgrade(&next);
        let next = live_settings(next, false, Capabilities::native()).unwrap();
        assert!(Arc::ptr_eq(&unchanged.upgrade().unwrap(), &next));
    }

    #[test]
    fn desktop_keeps_forwards_and_only_socket_platforms_prepare_a_unified_port() {
        let mut profile = Profile::demo(false);
        profile.protocol = Protocol::EasyConnect;
        profile.gateway = "https://vpn.example".into();
        let map = Entry::forward(profile.id, 28080, Target::new("db.test", 5432).unwrap());
        let before = Settings {
            profiles: vec![profile.clone()],
            entries: vec![Entry::socks(Some(profile.id), 11080), map.clone()],
            ..Default::default()
        };
        let mut cfg = Arc::unwrap_or_clone(
            live_settings(before.into(), false, Capabilities::native()).unwrap(),
        );
        assert_eq!(cfg.entries.as_slice(), std::slice::from_ref(&map));
        cfg.tunnel_enabled = true;
        cfg.entries.push(Entry::socks(None, 31118));
        prepare_entries(&mut cfg);
        assert_eq!(cfg.entries.as_slice(), std::slice::from_ref(&map));
        let mut view = View {
            config: cfg.into(),
            ..Default::default()
        };
        view.tun = pagalink_tun::Status::Full;
        assert!(view.unified_status().contains("全部流量"));
        assert!(!view.unified_status().contains("127.0.0.1"));

        // Synthetic hosts with `supports_socks: true` still prepare one unified port.
        let synthetic_caps = Capabilities {
            supports_socks: true,
            ..Capabilities::native()
        };
        let mut synthetic = Settings {
            profiles: vec![profile.clone()],
            entries: vec![Entry::socks(Some(profile.id), 11080), map.clone()],
            ..Default::default()
        };
        prepare_for(&mut synthetic, synthetic_caps);
        assert_eq!(synthetic.entries.len(), 2);
        assert_eq!(synthetic.entries[0], map);
        assert!(synthetic.entries[1].kind.profile().is_none());
        assert!(!synthetic.entries[1].enabled && synthetic.entries[1].port > 28080);
        synthetic.entries[1].port = 31117;
        let old = synthetic.clone();
        synthetic.entries.push(Entry::socks(None, 31118));
        prepare_for(&mut synthetic, synthetic_caps);
        assert_eq!(old, synthetic);
        assert!(synthetic.profiles.contains(&profile));
        let synthetic_view = View {
            capabilities: synthetic_caps,
            config: synthetic.into(),
            ..Default::default()
        };
        assert!(
            synthetic_view
                .unified_status()
                .contains("未启用  ·  127.0.0.1:31117")
        );
    }

    #[test]
    fn saved_atrust_terminal_survives_an_incomplete_or_regenerated_draft() {
        for device_id in [None, Some(Uuid::new_v4())] {
            let p = Profile {
                protocol: Protocol::ATrust,
                gateway: "https://vpn.example".into(),
                device_id,
                ..Profile::demo(false)
            };
            let original = p.terminal_id();
            let saved = Settings {
                profiles: vec![p],
                ..Default::default()
            };
            for draft in [None, Some(Uuid::new_v4())] {
                let mut next = saved.clone();
                next.profiles[0].device_id = draft;
                next.profiles[0].gateway = "https://VPN.EXAMPLE:443/".into();
                next.profiles[0].alias = "renamed".into();
                invalidate_entries(&saved, &mut next);
                assert_eq!(next.profiles[0].terminal_id(), original);
                let fresh = Uuid::new_v4();
                next.profiles[0].gateway = "https://new.example".into();
                next.profiles[0].device_id = Some(fresh);
                invalidate_entries(&saved, &mut next);
                assert_eq!(next.profiles[0].terminal_id(), fresh);
            }
        }
    }

    #[test]
    fn first_login_with_a_realm_and_approved_upgrade_keeps_offline_routes() {
        let mut p = Profile::demo(false);
        p.protocol = Protocol::ATrust;
        p.gateway = "http://vpn.example".into();
        let id = p.id;
        let mut entry = Entry::forward(id, 15432, Target::new("db.test", 5432).unwrap());
        entry.enabled = true;
        let cfg = Settings {
            profiles: vec![p],
            entries: vec![Entry::socks(None, 28080), entry],
            idle_targets: HashMap::from([(id, Target::new("portal.example", 443).unwrap().into())]),
            ..Default::default()
        };
        let mut next = cfg.clone();
        let p = &mut next.profiles[0];
        p.username = "tester".into();
        p.realm_selected = true;
        p.realm = "staff".into();
        let certificate = GatewayCertificate {
            profile: id,
            protocol: Protocol::ATrust,
            target: Target::new("vpn.example", 8443).unwrap(),
            sha256: [1; 32],
            not_after: now() + 3600,
            name_matches: true,
        };
        *p = certificate.confirmed_profile(p).unwrap();
        invalidate_entries(&cfg, &mut next);
        assert_eq!(next.entries, cfg.entries);
        assert_eq!(next.idle_targets, cfg.idle_targets);
        let mut other = next.clone();
        other.profiles[0].realm = "partner".into();
        invalidate_entries(&next, &mut other);
        assert!(other.idle_targets.is_empty());
        assert!(!other.entries[1].enabled);
        assert_eq!(other.entries[0], next.entries[0]);
        for change in ["account", "gateway", "delete"] {
            let mut updated = next.clone();
            match change {
                "account" => updated.profiles[0].username = "another".into(),
                "gateway" => updated.profiles[0].gateway = "https://other.example".into(),
                _ => updated.profiles.clear(),
            }
            invalidate_entries(&next, &mut updated);
            assert!(updated.idle_targets.is_empty(), "{change}");
        }
    }

    #[test]
    fn switching_identity_invalidates_only_that_projects_local_access() {
        let mut cfg = Settings::default();
        let [a, b] = crate::demo(&mut cfg);
        for id in [a, b] {
            let mut entry = Entry::forward(
                id,
                if id == a { 15432 } else { 25432 },
                Target::new("db.corp.test", 5432).unwrap(),
            );
            entry.enabled = true;
            cfg.entries.push(entry);
        }
        let mut updated = cfg.clone();
        updated.profiles[0].alias = "edited".into();
        invalidate_entries(&cfg, &mut updated);
        assert_eq!(updated.entries, cfg.entries);
        updated.profiles[0].protocol = Protocol::ATrust;
        updated.profiles[0].username = "tester".into();
        updated.profiles[0].gateway = "vpn.example".into();
        invalidate_entries(&cfg, &mut updated);
        assert_eq!(updated.entries.len(), cfg.entries.len());
        for (entry, previous) in updated.entries.iter().zip(&cfg.entries) {
            if previous.kind.profile() == Some(a) {
                assert!(!entry.enabled);
            } else {
                assert_eq!(entry, previous);
            }
        }
        Router::compile(&updated).unwrap();
    }

    #[test]
    fn only_local_preview_includes_vpn_names() {
        let mut v = View::default();
        let mut p = Profile::demo(false);
        p.alias = "CustomerZ".into();
        p.gateway = "corp.internal".into();
        p.username = "Alice".into();
        v.config_mut().profiles.push(p);
        let shared = v.report();
        let preview = v.report_preview();
        assert!(preview.contains("CustomerZ  模拟 VPN A"));
        assert!(shared.contains("VPN 1  模拟 VPN A"));
        assert_eq!(preview.replace("CustomerZ", "VPN 1"), shared);
        for word in ["Alice", "corp.internal"] {
            assert!(!preview.contains(word));
        }
    }
}
