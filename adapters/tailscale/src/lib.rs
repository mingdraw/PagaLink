#![forbid(unsafe_code)]

use async_trait::async_trait;
use ipnet::{IpNet, Ipv4Net};
use pagalink_contracts::{
    wire::{DerpFailure, DerpRetry, GatewayInfo, MAX_RESOURCES, SessionId},
    *,
};
use pagalink_transport::{Adapter, Prompts, Tcp, Tunnel, Udp};
use pagalink_vpn_net::Gateway;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    time::Duration,
};
use tailscale::{Config, Device, DeviceState, RegistrationError, keys::PersistState};
use tokio::sync::{Mutex, RwLock, watch};

pub struct Tailscale;

fn control_dialer() -> pagalink_vpn_net::Dialer {
    |ep| {
        Box::pin(async move {
            ts_netns::set_control_endpoint(&ep.host, ep.port)?;
            let stream = ts_netns::connect_tcp_host(&ep.host, ep.port).await?;
            stream.set_nodelay(true)?;
            Ok(stream)
        })
    }
}

/// Only stored through the host's encrypted session vault. The registration
/// key is never part of this record or passed to a second device.
#[derive(Serialize, Deserialize)]
struct Identity {
    profile: Uuid,
    control: String,
    hostname: String,
    keys: PersistState,
}

struct SavedDevice {
    profile: Uuid,
    control: String,
    hostname: String,
    keys: watch::Receiver<PersistState>,
}

impl SavedDevice {
    fn new(profile: &Profile, keys: watch::Receiver<PersistState>) -> Result<Self> {
        Ok(Self {
            profile: profile.id,
            control: profile.address()?.to_string(),
            hostname: profile.username.clone(),
            keys,
        })
    }
    fn material(&self) -> Result<Secret> {
        let state = Identity {
            profile: self.profile,
            control: self.control.clone(),
            hostname: self.hostname.clone(),
            keys: self.keys.borrow().clone(),
        };
        serde_json::to_string(&state)
            .map(Secret::new)
            .map_err(|_| Fault::Vault)
    }
}

fn configure(profile: &Profile, resume: Option<&Secret>) -> Result<Config> {
    profile.validate_login()?;
    if profile.protocol != Protocol::Tailscale {
        return Err(Fault::InvalidProfile);
    }
    let ConnectionOptions::Tailnet { accept_routes, .. } = profile.options else {
        return Err(Fault::InvalidProfile);
    };
    let control = profile.address()?.to_string();
    let keys = match resume {
        Some(secret) if profile.auto_connect => {
            let identity: Identity =
                serde_json::from_str(secret.expose()).map_err(|_| Fault::TailnetExpired)?;
            if identity.profile != profile.id
                || identity.control != control
                || identity.hostname != profile.username
            {
                return Err(Fault::TailnetExpired);
            }
            identity.keys
        }
        Some(_) => return Err(Fault::InvalidProfile),
        None => PersistState::default(),
    };
    let config = Config {
        key_state: keys,
        client_name: Some("PagaLink".into()),
        requested_hostname: Some(profile.username.clone()),
        control_server_url: control.parse().map_err(|_| Fault::InvalidGateway)?,
        accept_routes,
        ephemeral: !profile.auto_connect,
        allow_http_key_fetch: false,
        disable_port_mapper: true,
        reauth_on_expiry: false,
        block_incoming: true,
        // Consume only addresses supplied by this device's authenticated map.
        // Do not install DNS, forwarding, an exit node, or local API listeners.
        accept_dns: false,
        advertise_routes: vec![],
        advertise_exit_node: false,
        exit_node: None,
        forward_tcp_ports: vec![],
        forward_udp_ports: vec![],
        forward_all_ports: false,
        forward_exit_egress: false,
        auto_update_check: false,
        ..Config::default()
    };
    Ok(config)
}

#[derive(Default)]
struct Routes {
    hosts: BTreeSet<Ipv4Addr>,
    subnets: BTreeSet<Ipv4Net>,
    names: BTreeMap<String, Option<Ipv4Addr>>,
}

impl Routes {
    fn usable(ip: Ipv4Addr) -> bool {
        !ip.is_loopback()
            && !ip.is_link_local()
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && !ip.is_broadcast()
            && !ip.octets().starts_with(&[198, 19])
            && ip.octets()[0] != 0
    }
    fn add_peer(&mut self, ip: Ipv4Addr, name: &str, suffix: Option<&str>) {
        if !Self::usable(ip) {
            return;
        }
        self.hosts.insert(ip);
        let Some(suffix) = suffix else { return };
        let Ok(fqdn) = normalize(name) else { return };
        if let Some(label) = fqdn.strip_suffix(suffix).and_then(|n| n.strip_suffix('.'))
            && !label.contains('.')
            && !label.is_empty()
        {
            for alias in [fqdn.as_str(), label] {
                if alias.eq_ignore_ascii_case("localhost") || alias.parse::<Ipv4Addr>().is_ok() {
                    continue;
                }
                self.names
                    .entry(alias.to_owned())
                    .and_modify(|old| {
                        if *old != Some(ip) {
                            *old = None;
                        }
                    })
                    .or_insert(Some(ip));
            }
        }
    }
    fn add_subnet(&mut self, net: Ipv4Net) {
        // Never import a default route or a pair of split defaults as an exit node.
        if net.prefix_len() >= 4
            && Self::usable(net.network())
            && Self::usable(net.broadcast())
            && ![
                Ipv4Addr::LOCALHOST,
                Ipv4Addr::new(198, 19, 0, 1),
                Ipv4Addr::new(169, 254, 0, 1),
            ]
            .into_iter()
            .any(|ip| net.contains(&ip))
        {
            self.subnets.insert(net.trunc());
        }
    }
    fn resources(&self) -> Result<Vec<Resource>> {
        let out: Vec<_> = self
            .hosts
            .iter()
            .map(|a| Pattern::Exact(a.to_string()))
            .chain(self.subnets.iter().copied().map(Pattern::Network))
            .chain(
                self.names
                    .iter()
                    .filter(|(_, a)| a.is_some())
                    .map(|(n, _)| Pattern::Exact(n.clone())),
            )
            .take(MAX_RESOURCES + 1)
            .map(|pattern| Resource {
                pattern,
                first: 1,
                last: u16::MAX,
                channel: Channel::Userspace,
            })
            .collect();
        if out.len() > MAX_RESOURCES {
            return Err(Fault::ResourceResponse);
        }
        Ok(out)
    }
    fn resolve(&self, target: &Target) -> Result<Ipv4Addr> {
        if !target.valid() {
            return Err(Fault::InvalidTarget);
        }
        let ip = target
            .host
            .parse()
            .ok()
            .or_else(|| self.names.get(&target.host).copied().flatten())
            .ok_or(Fault::AccessDenied)?;
        if !Self::usable(ip)
            || !(self.hosts.contains(&ip) || self.subnets.iter().any(|n| n.contains(&ip)))
        {
            return Err(Fault::AccessDenied);
        }
        Ok(ip)
    }
}

fn check_state(state: &DeviceState) -> Result<()> {
    match state {
        DeviceState::Running => Ok(()),
        DeviceState::Expired => Err(Fault::SessionEnded(SessionEnd::DeviceExpired)),
        DeviceState::NodeRemoved => Err(Fault::SessionEnded(SessionEnd::DeviceRemoved)),
        DeviceState::NeedsLogin(_) => Err(Fault::TailnetExpired),
        DeviceState::Failed(e) if e.is_permanent() => Err(Fault::TailnetExpired),
        _ => Err(Fault::Network),
    }
}

async fn current(device: &Device, accept_routes: bool) -> Result<Routes> {
    let status = device.status().await.map_err(|_| Fault::Network)?;
    check_state(&status.state)?;
    let me = status.self_node.as_ref().ok_or(Fault::Network)?;
    if me.expired {
        return Err(Fault::SessionEnded(SessionEnd::DeviceExpired));
    }
    if me.online == Some(false) || status.tun || status.active_exit_node.is_some() {
        return Err(Fault::Network);
    }
    let mut routes = Routes::default();
    let suffix = status
        .magic_dns_suffix
        .as_deref()
        .and_then(|name| normalize(name).ok())
        .filter(|_| {
            status
                .current_tailnet
                .as_ref()
                .is_some_and(|map| map.magic_dns_enabled)
        });
    for peer in status.peers {
        if peer.expired {
            continue;
        }
        if let IpAddr::V4(ip) = peer.ipv4
            && !me.tailscale_ips.contains(&peer.ipv4)
        {
            routes.add_peer(ip, &peer.display_name, suffix.as_deref());
        }
        if accept_routes {
            for network in &peer.allowed_routes {
                if let IpNet::V4(net) = network
                    && !(net.prefix_len() == 32 && peer.tailscale_ips.contains(&network.addr()))
                {
                    routes.add_subnet(*net);
                }
            }
        }
        if routes.hosts.len() + routes.names.len() + routes.subnets.len() > MAX_RESOURCES {
            return Err(Fault::ResourceResponse);
        }
    }
    Ok(routes)
}

struct Tailnet {
    device: RwLock<Option<Device>>,
    relay_keys: watch::Receiver<PersistState>,
    accept_routes: bool,
    saved: Option<SavedDevice>,
    changes: Mutex<Changes>,
}

struct Changes {
    peers: watch::Receiver<Vec<tailscale::StatusNode>>,
    keys: watch::Receiver<PersistState>,
    routes: Vec<PeerGrant>,
}

// Endpoint selection, keepalives and byte counters do not change who may
// accept a dial. Publishing these as new revisions would starve an OpenTcp
// during initial map convergence.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct PeerGrant {
    address: IpAddr,
    name: String,
    routes: Vec<IpNet>,
}
fn grants(peers: &[tailscale::StatusNode], accept_routes: bool) -> Vec<PeerGrant> {
    let mut grants: Vec<_> = peers
        .iter()
        .filter(|p| !p.expired)
        .map(|p| PeerGrant {
            address: p.ipv4,
            name: p.display_name.clone(),
            routes: if accept_routes {
                p.allowed_routes.clone()
            } else {
                vec![]
            },
        })
        .collect();
    grants.sort_unstable();
    grants
}

#[async_trait]
impl Adapter for Tailscale {
    fn plugin(&self) -> PluginInfo {
        Protocol::Tailscale.plugin().info(env!("CARGO_PKG_VERSION"))
    }
    async fn check_gateway(
        &self,
        address: &GatewayAddress,
        pin: Option<[u8; 32]>,
        review: Option<pagalink_gateway_tls::Review>,
    ) -> Result<GatewayInfo> {
        if address.to_string() == TAILSCALE_CONTROL {
            return Err(Fault::Unsupported);
        }
        Gateway::check_using(address, pin, review, Some(control_dialer())).await
    }
    async fn authenticate(
        &self,
        _: SessionId,
        profile: Profile,
        key: Secret,
        prompts: Prompts,
    ) -> Result<Arc<dyn Tunnel>> {
        let restoring = prompts.resume.is_some();
        let config = configure(&profile, prompts.resume.as_deref())?;
        if profile.gateway_probe() == GatewayProbe::Tls {
            // Complete certificate review before giving the component an
            // enrollment key or starting the saved identity. Recheck this exact
            // origin on /key, the upgrade, and subsequent control reconnects.
            let (gateway, probe) =
                Gateway::login_using(&profile, &prompts, Some(control_dialer())).await?;
            drop(probe);
            let verifier = pagalink_gateway_tls::control_verifier(
                &gateway.endpoint().host,
                gateway.certificate_pin(),
            )
            .map_err(|_| Fault::Certificate)?;
            ts_tls_util::set_control_verifier(&config.control_server_url, verifier)
                .map_err(|_| Fault::Certificate)?;
        }
        let auth = if restoring {
            None
        } else {
            if key.expose().is_empty() || key.expose().chars().any(char::is_whitespace) {
                return Err(Fault::TailnetRegistration);
            }
            Some(key.expose().to_owned())
        };
        drop(key);
        let device = Device::new(&config, auth)
            .await
            .map_err(|_| Fault::TailnetRegistration)?;
        if let Err(e) = device
            .wait_until_running(Some(Duration::from_secs(40)))
            .await
        {
            let fault = match e {
                RegistrationError::Timeout => Fault::GatewayTimeout,
                RegistrationError::NetworkUnreachable => Fault::GatewayConnect,
                _ if restoring && e.is_permanent() => Fault::TailnetExpired,
                _ => Fault::TailnetRegistration,
            };
            device.shutdown(Some(Duration::from_secs(1))).await;
            return Err(fault);
        }
        let subscriptions = async {
            let addr = device.ipv4_addr().await.map_err(|_| Fault::TunnelSetup)?;
            if !Routes::usable(addr) {
                return Err(Fault::TunnelSetup);
            }
            let keys = device.watch_key_state();
            let saved = profile
                .auto_connect
                .then(|| SavedDevice::new(&profile, keys.clone()))
                .transpose()?;
            let peers = device.watch_netmap().await.map_err(|_| Fault::Network)?;
            let routes = grants(&peers.borrow(), config.accept_routes);
            Ok((
                saved,
                Changes {
                    peers,
                    keys,
                    routes,
                },
            ))
        }
        .await;
        let (saved, changes) = match subscriptions {
            Ok(pair) => pair,
            Err(e) => {
                device.shutdown(Some(Duration::from_secs(1))).await;
                return Err(e);
            }
        };
        Ok(Arc::new(Tailnet {
            relay_keys: changes.keys.clone(),
            device: RwLock::new(Some(device)),
            accept_routes: config.accept_routes,
            saved,
            changes: Mutex::new(changes),
        }))
    }
}

#[async_trait]
impl Tunnel for Tailnet {
    fn derp_retry(&self) -> Option<DerpRetry> {
        let device = self.relay_keys.borrow().node_key.public_key();
        let retry = ts_derp::latest_retry(device)?;
        Some(DerpRetry {
            failure: match retry.status {
                Some(status) => DerpFailure::Http(status),
                None if retry.upgraded => DerpFailure::Interrupted,
                None => DerpFailure::Connect,
            },
            failures: retry.failures,
            wait_seconds: retry.wait_seconds,
        })
    }
    fn saved_session(&self) -> Option<Secret> {
        self.saved.as_ref()?.material().ok()
    }
    async fn resources_changed(&self) -> Result<()> {
        let mut changes = self.changes.lock().await;
        let Changes {
            peers,
            keys,
            routes,
        } = &mut *changes;
        loop {
            tokio::select! {
                value=peers.changed()=>{
                    value.map_err(|_|Fault::Network)?;
                    let next=grants(&peers.borrow_and_update(),self.accept_routes);
                    if *routes!=next {
                        *routes=next;
                        return Ok(());
                    }
                }
                value=keys.changed()=>return value.map_err(|_|Fault::Network),
            }
        }
    }
    async fn closed(&self) -> Fault {
        let mut state = match self.device.read().await.as_ref() {
            Some(device) => device.watch_state(),
            None => return Fault::ProfileOffline,
        };
        loop {
            if let Err(fault) = check_state(&state.borrow_and_update()) {
                return fault;
            }
            if state.changed().await.is_err() {
                return Fault::Network;
            }
        }
    }
    async fn resources(&self) -> Result<Grants> {
        let lock = self.device.read().await;
        current(
            lock.as_ref().ok_or(Fault::ProfileOffline)?,
            self.accept_routes,
        )
        .await?
        .resources()
        .map(Into::into)
    }
    async fn health(&self) -> Result<()> {
        let lock = self.device.read().await;
        let status = lock
            .as_ref()
            .ok_or(Fault::ProfileOffline)?
            .status()
            .await
            .map_err(|_| Fault::Network)?;
        check_state(&status.state)
    }
    async fn dial_tcp(&self, target: Target) -> Result<Tcp> {
        let lock = self.device.read().await;
        let device = lock.as_ref().ok_or(Fault::ProfileOffline)?;
        let ip = current(device, self.accept_routes)
            .await?
            .resolve(&target)?;
        let socket = device
            .tcp_connect((ip, target.port).into())
            .await
            .map_err(|_| Fault::Network)?;
        if current(device, self.accept_routes)
            .await?
            .resolve(&target)?
            != ip
        {
            return Err(Fault::Stale);
        }
        let required = if target.host == ip.to_string() {
            vec![]
        } else {
            vec![Target {
                host: ip.to_string(),
                port: target.port,
            }]
        };
        Ok(Tcp::new(socket, required))
    }
    async fn dial_udp(&self, target: Target) -> Result<Udp> {
        let lock = self.device.read().await;
        let device = lock.as_ref().ok_or(Fault::ProfileOffline)?;
        let ip = current(device, self.accept_routes)
            .await?
            .resolve(&target)?;
        // Pass the already validated IP. Never re-resolve a tailnet name via
        // the host or enable forwarding on an inbound port.
        let peer = std::net::SocketAddr::from((ip, target.port));
        let (local, _) = device.tailscale_ips().await.map_err(|_| Fault::Network)?;
        let socket = device
            .udp_bind((local, 0).into())
            .await
            .map_err(|_| Fault::Network)?;
        if current(device, self.accept_routes)
            .await?
            .resolve(&target)?
            != ip
        {
            return Err(Fault::Stale);
        }
        let required = if target.host == ip.to_string() {
            vec![]
        } else {
            vec![Target::new(&ip.to_string(), target.port)?]
        };
        Ok(Udp::new(required, move |mut link| async move {
            let (tx, mut rx) = link.split();
            let upload = async {
                loop {
                    let data = rx.recv().await?;
                    socket
                        .send_to(peer, &data)
                        .await
                        .map_err(|_| Fault::Network)?;
                }
            };
            let download = async {
                loop {
                    let (from, data) =
                        socket.recv_from_bytes().await.map_err(|_| Fault::Network)?;
                    if from == peer && data.len() <= wire::MAX_DATAGRAM {
                        tx.send(data.to_vec()).await?;
                    }
                }
            };
            tokio::select! { result = upload => result, result = download => result }
        }))
    }
    async fn shutdown(&self) {
        if let Some(device) = self.device.write().await.take() {
            device.shutdown(Some(Duration::from_secs(2))).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn profile(headscale: bool) -> Profile {
        Profile {
            protocol: Protocol::Tailscale,
            username: "test-node".into(),
            gateway: if headscale {
                "https://control.example.test:9443"
            } else {
                TAILSCALE_CONTROL
            }
            .into(),
            auto_connect: true,
            options: ConnectionOptions::Tailnet {
                headscale,
                accept_routes: false,
            },
            ..Profile::demo(false)
        }
    }
    #[test]
    fn accepting_routes_never_advertises_a_lan_or_enables_forwarding() {
        for headscale in [false, true] {
            for accept_routes in [false, true] {
                let mut p = profile(headscale);
                p.options = ConnectionOptions::Tailnet {
                    headscale,
                    accept_routes,
                };
                let first = configure(&p, None).unwrap();
                let (_, keys) = watch::channel(first.key_state.clone());
                let saved = SavedDevice::new(&p, keys).unwrap().material().unwrap();
                for cfg in [first, configure(&p, Some(&saved)).unwrap()] {
                    assert_eq!(cfg.accept_routes, accept_routes);
                    assert!(cfg.advertise_routes.is_empty() && !cfg.advertise_exit_node);
                    assert!(cfg.exit_node.is_none() && !cfg.forward_exit_egress);
                    assert!(cfg.forward_tcp_ports.is_empty() && cfg.forward_udp_ports.is_empty());
                    assert!(cfg.block_incoming && !cfg.forward_all_ports && !cfg.accept_dns);
                }
            }
        }
    }
    #[test]
    fn registration_is_bound_to_the_profile_control_and_node_without_a_reusable_auth_key() {
        for custom in [false, true] {
            let p = profile(custom);
            let cfg = configure(&p, None).unwrap();
            assert_eq!(cfg.control_server_url.as_str(), format!("{}/", p.gateway));
            assert!(
                !cfg.ephemeral
                    && !cfg.allow_http_key_fetch
                    && !cfg.accept_routes
                    && cfg.block_incoming
            );
            assert!(
                cfg.auth_key.is_none() && cfg.netmap_cache_dir.is_none() && cfg.exit_node.is_none()
            );
            let (rotate, keys) = watch::channel(cfg.key_state.clone());
            let saved = SavedDevice::new(&p, keys).unwrap();
            let state = saved.material().unwrap();
            assert!(state.expose().encode_utf16().count() <= 1280);
            let again = configure(&p, Some(&state)).unwrap();
            assert!(
                serde_json::to_string(&again.key_state).unwrap()
                    == serde_json::to_string(&cfg.key_state).unwrap()
            );
            rotate.send(PersistState::default()).unwrap();
            let rotated = saved.material().unwrap();
            assert!(!rotated.matches(state.expose().as_bytes()));
            let mut changed = p.clone();
            changed.username = "other-device".into();
            assert!(matches!(
                configure(&changed, Some(&state)),
                Err(Fault::TailnetExpired)
            ));
            changed = profile(!custom);
            changed.id = p.id;
            assert!(matches!(
                configure(&changed, Some(&state)),
                Err(Fault::TailnetExpired)
            ));
            changed = p.clone();
            changed.id = Uuid::new_v4();
            assert!(configure(&changed, Some(&state)).is_err());
        }
    }
    #[test]
    fn controller_removal_and_expiry_are_distinct_from_startup_login_and_network_loss() {
        for (state, reason) in [
            (DeviceState::Expired, SessionEnd::DeviceExpired),
            (DeviceState::NodeRemoved, SessionEnd::DeviceRemoved),
        ] {
            let fault = check_state(&state).unwrap_err();
            assert_eq!(fault, Fault::SessionEnded(reason));
            assert_eq!(fault.login_fault(), Fault::TailnetExpired);
            assert!(!fault.is_session_network_error(Protocol::Tailscale));
        }
    }
    #[test]
    fn only_current_tailnet_peers_and_approved_routes_are_reachable() {
        let mut r = Routes::default();
        let ip = Ipv4Addr::new(100, 64, 0, 8);
        r.add_peer(ip, "db.example.test.", Some("example.test"));
        r.add_subnet("0.0.0.0/0".parse().unwrap());
        r.add_subnet("10.200.0.0/16".parse().unwrap());
        let resolve = |r: &Routes, n: &str| r.resolve(&Target::parse(n, Some(443)).unwrap());
        for name in ["db", "db.example.test", "100.64.0.8"] {
            assert_eq!(resolve(&r, name), Ok(ip));
        }
        assert!(resolve(&r, "10.200.1.2").is_ok());
        for name in ["other", "db.external.test", "192.0.2.5", "127.0.0.1"] {
            assert!(resolve(&r, name).is_err());
        }
        r.add_peer(
            Ipv4Addr::new(100, 64, 0, 9),
            "db.example.test.",
            Some("example.test"),
        );
        assert!(resolve(&r, "db").is_err());
        assert!(
            !r.resources()
                .unwrap()
                .iter()
                .any(|x| x.pattern.matches("db.example.test"))
        );
    }
}
