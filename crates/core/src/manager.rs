use crate::{
    connections::{ConnectionLog, ConnectionRoute, DialPath, Transport},
    route::{Decision, LocalNetworks, Router, Source},
};
use pagalink_contracts::{wire::*, *};
use pagalink_transport::mux::{self, Flow, Mux, Outbox};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    hash::{BuildHasher, RandomState},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime},
};
use tokio::{
    sync::watch,
    time::{Instant, MissedTickBehavior, interval, timeout},
};
use tokio_util::sync::CancellationToken;
mod idle;
mod index;
mod nodes;
mod plugin;
mod reconnect;
pub use nodes::NodeQuestion;
pub use plugin::{InProcessLauncher, LaunchedSession, ProcessLauncher, SessionLauncher};

const CLEANUP: Duration = Duration::from_secs(4);
const MAX_SESSIONS: usize = 16;

fn approved_manual(r: &Resource, manual: &HashSet<&Resource>) -> bool {
    match r.channel {
        Channel::ManualDns if matches!(r.pattern, Pattern::SubdomainsExcept(..)) => manual
            .contains(&Resource {
                pattern: r.pattern.scope(),
                ..r.clone()
            }),
        Channel::Manual | Channel::ManualDns => manual.contains(r),
        Channel::ManualTcp => manual.contains(&Resource {
            channel: Channel::Manual,
            ..r.clone()
        }),
        _ => true,
    }
}

fn terminal_phase(error: Fault) -> Phase {
    match error {
        Fault::EasySessionEnded(reason) | Fault::SessionEnded(reason) => match reason {
            SessionEnd::Timeout | SessionEnd::DeviceExpired => Phase::SessionTimedOut,
            SessionEnd::OtherLogin
            | SessionEnd::Administrator
            | SessionEnd::Replaced
            | SessionEnd::DeviceRemoved => Phase::ForcedOffline,
            SessionEnd::OutsideHours | SessionEnd::Ended => Phase::SessionEnded,
        },
        Fault::Reauthenticate
        | Fault::TailnetExpired
        | Fault::TailnetRegistration
        | Fault::RelayAuth
        | Fault::PasswordRequired
        | Fault::Expired
        | Fault::Authentication => Phase::Reauthenticate,
        Fault::Unsupported => Phase::Unsupported,
        _ => Phase::Failed,
    }
}
/// Only a fresh read from an opted-in credential store can authorize silent re-login.
pub type PasswordSource = Arc<dyn Fn(Uuid) -> Result<Secret> + Send + Sync>;
pub type ClashCacheSource = Arc<dyn Fn(&Profile) -> Result<ClashCache> + Send + Sync>;

/// Actual VPN dials only, never inferred from login or the local TUN handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathAttempt {
    pub when: Instant,
    pub elapsed: Duration,
    pub result: Result<()>,
    pub unified: bool,
}
impl PathAttempt {
    /// Latency and time are sampled with traffic counters. An entrance or
    /// outcome change also needs an immediate status and journal update.
    pub fn changed_outcome(self, previous: Option<Self>) -> bool {
        previous.is_none_or(|p| p.result != self.result || p.unified != self.unified)
    }
}

/// A per-session key makes these tags useful only for looking up an explicitly
/// entered target. Policy labels stay in bounded memory, never in profile logs.
struct Observation {
    tag: u64,
    attempt: PathAttempt,
    clash: Option<Arc<ClashTrace>>,
    // A first datagram may fail after association. The callback belongs to
    // this attempt only, even after a newer association to the same peer.
    udp_failure: Option<Arc<OnceLock<Fault>>>,
}
impl Observation {
    fn outcome(&self) -> PathAttempt {
        let mut attempt = self.attempt;
        if let Some(reason) = self.udp_failure.as_deref().and_then(OnceLock::get) {
            attempt.result = Err(*reason);
        }
        attempt
    }
}

#[derive(Default)]
struct DialEvidence {
    path: DialPath,
    udp_failure: Option<Arc<OnceLock<Fault>>>,
}

#[derive(Clone, Copy)]
enum DialMode {
    Normal,
    Transparent,
    Verify(SessionId, u64),
    // A user choice or reconnect may narrow a tie, never override a rule.
    FileTransfer(Option<Uuid>),
}

struct RegisteredFlow {
    flow: Flow,
    protocol: Protocol,
    profile: Uuid,
}

#[derive(Default)]
struct PathHistory {
    key: RandomState,
    recent: VecDeque<Observation>,
}
impl PathHistory {
    fn tag(&self, target: &Target, unified: bool, transport: Transport) -> u64 {
        self.key.hash_one((target, unified, transport))
    }
    fn record(&mut self, tag: u64, attempt: PathAttempt, evidence: &DialEvidence) {
        self.recent.retain(|old| old.tag != tag);
        self.recent.push_front(Observation {
            tag,
            attempt,
            clash: evidence.path.clash.clone(),
            udp_failure: evidence.udp_failure.clone(),
        });
        self.recent.truncate(64);
    }
    fn get(&self, target: &Target, unified: bool, transport: Transport) -> Option<&Observation> {
        let tag = self.tag(target, unified, transport);
        self.recent.iter().find(|item| item.tag == tag)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdleSchedule {
    Countdown(Instant),
    Checking,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ProfileStatus {
    pub id: SessionId,
    pub phase: Phase,
    pub error: Option<Fault>,
    pub snapshot: Option<Arc<Snapshot>>,
    /// Present only for an atomically validated Mihomo publication.
    pub clash: Option<Arc<ClashState>>,
    /// Unix seconds when this session's latest valid publication was accepted.
    pub synced_at: Option<u64>,
    pub challenge: Option<Arc<Challenge>>,
    /// Last-attempt evidence only. Never authorize against these counters.
    pub authenticated: bool,
    pub login_path: Option<LoginPath>,
    pub last_grants: usize,
    pub opened: u64,
    pub last_tcp: Option<PathAttempt>,
    /// Last heartbeat's bounded, address-free aTrust observations.
    pub atrust_tcp: Option<Arc<[ATrustTcpReport]>>,
    pub derp_retry: Option<DerpRetry>,
    /// Last idle check (Unix seconds, outcome), separate from business traffic.
    pub idle_check: Option<(u64, Result<()>)>,
    /// Local monotonic deadline. No per-second snapshots or IPC are required.
    pub idle_schedule: Option<IdleSchedule>,
    pub flows: usize,
    pub sent: u64,
    pub received: u64,
    pub peak_queued: u64,
    pub pid: Option<u32>,
    /// Bound to this generation, even if the plugin on disk is later replaced.
    pub plugin_version: Option<PluginBuild>,
    pub attempts: u8,
    pub since: Option<Instant>,
}
impl ProfileStatus {
    pub fn permits(&self, target: &Target) -> bool {
        self.permits_for(target, Transport::Tcp)
    }
    fn permits_for(&self, target: &Target, transport: Transport) -> bool {
        self.snapshot.as_ref().is_some_and(|s| {
            if self.clash.is_some() {
                target.clash_destination()
            } else {
                s.resources.allows_for(target, transport)
            }
        })
    }

    fn new(id: SessionId, attempts: u8) -> Self {
        Self {
            id,
            phase: Phase::Starting,
            error: None,
            snapshot: None,
            clash: None,
            synced_at: None,
            challenge: None,
            authenticated: false,
            login_path: None,
            last_grants: 0,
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
            attempts,
            since: None,
        }
    }
}
/// Only a validated snapshot can replace an active session. A gateway
/// rejection instead discards it, even if reauthentication is cancelled.
pub enum SessionUpdate {
    Active(Secret),
    Expired(Option<Secret>),
}
pub enum ClashUpdate {
    Policy(ClashState, ClashCache),
    Revoked(Uuid),
}
struct Slot {
    lifecycle: Uuid,
    /// Valid for this connection only, unless the controller separately saves it.
    confirmed_profile: Option<Profile>,
    nodes: nodes::Reviews,
    routes_dirty: bool,
    pending_resume: Option<Secret>,
    saved_session: Option<SessionUpdate>,
    clash_update: Option<ClashUpdate>,
    clash_recheck: bool,
    clash_egress: bool,
    datagrams: bool,
    allow_save: bool,
    credentials_revoked: bool,
    status: ProfileStatus,
    mux: Option<Mux>,
    cancel: CancellationToken,
    finished: watch::Receiver<bool>,
    next_flow: u64,
    path_history: PathHistory,
    idle: idle::Timer,
    refresh_epoch: u64,
    refresh_after_login: bool,
}
impl Slot {
    fn new(id: SessionId, cancel: CancellationToken, finished: watch::Receiver<bool>) -> Self {
        Self {
            lifecycle: id.boot,
            confirmed_profile: None,
            nodes: nodes::Reviews::default(),
            routes_dirty: false,
            pending_resume: None,
            saved_session: None,
            clash_update: None,
            clash_recheck: false,
            clash_egress: false,
            datagrams: false,
            allow_save: false,
            credentials_revoked: false,
            status: ProfileStatus::new(id, 0),
            mux: None,
            cancel,
            finished,
            next_flow: 0,
            path_history: PathHistory::default(),
            idle: idle::Timer::default(),
            refresh_epoch: 0,
            refresh_after_login: false,
        }
    }

    fn read(&self, idle: Option<&IdleTarget>) -> ProfileStatus {
        let mut status = self.status.clone();
        status.idle_schedule = None;
        if let Some(m) = &self.mux {
            (status.flows, status.idle_schedule) = self.idle.schedule(m, idle);
            status.idle_check = self.idle.last;
            status.opened = m.stats.opened.load(Ordering::Relaxed);
            status.sent = m.stats.sent.load(Ordering::Relaxed);
            status.received = m.stats.received.load(Ordering::Relaxed);
            status.peak_queued = m.stats.peak_queued.load(Ordering::Relaxed);
        }
        status
    }
    fn revoke(&mut self) {
        self.idle = idle::Timer::default();
        self.status = self.read(None);
        self.path_history = PathHistory::default();
        self.status.last_tcp = None;
        self.status.atrust_tcp = None;
        self.status.derp_retry = None;
        self.refresh_epoch = 0;
        self.refresh_after_login = false;
        self.status.challenge = None;
        self.nodes = nodes::Reviews::default();
        self.status.snapshot = None;
        self.status.clash = None;
        self.status.synced_at = None;
        self.status.since = None;
        self.status.flows = 0;
        self.pending_resume = None;
        // Keep the last accepted rotation for the vault handoff, even if
        // the network disappears between Publish and the desktop tick.
        // SessionExpired replaces it. Explicit credential removal clears it.
        if let Some(m) = self.mux.take() {
            m.close();
        }
    }
    fn stop(&mut self) {
        self.cancel.cancel();
        self.revoke();
        self.status.phase = if *self.finished.borrow() {
            Phase::Offline
        } else {
            Phase::Stopping
        };
        self.status.error = None;
    }
    fn request_refresh(&mut self, routes: &[Resource], suspended: bool) -> Result<()> {
        self.refresh_policy(routes, suspended, false)
    }
    fn refresh_policy(
        &mut self,
        routes: &[Resource],
        suspended: bool,
        explicit: bool,
    ) -> Result<()> {
        self.status.phase = Phase::Preparing;
        self.idle.pause();
        self.nodes.cancel_pending();
        self.refresh_epoch = self.refresh_epoch.checked_add(1).ok_or(Fault::Protocol)?;
        // Keep the prior ownership snapshot but don't dispatch new network
        // work until the controller has sampled the link after wake.
        if suspended {
            return Ok(());
        }
        self.mux.as_ref().ok_or(Fault::ProfileOffline)?.out.send(
            if std::mem::take(&mut self.routes_dirty) {
                Message::UpdateRoutes {
                    epoch: self.refresh_epoch,
                    routes: routes.to_vec(),
                }
            } else if self.clash_recheck && !explicit {
                Message::RecheckClash(self.refresh_epoch)
            } else {
                Message::Refresh(self.refresh_epoch)
            },
        )
    }
    fn authorize(&self, t: &Target) -> Result<u64> {
        self.authorize_for(t, Transport::Tcp)
    }
    fn authorize_for(&self, t: &Target, transport: Transport) -> Result<u64> {
        if self.status.phase != Phase::Ready {
            return Err(Fault::ProfileOffline);
        }
        let snapshot = self.status.snapshot.as_ref().ok_or(Fault::ProfileOffline)?;
        if t.is_ipv6() {
            let Some(state) = &self.status.clash else {
                return Err(Fault::UnsupportedAddress);
            };
            if state.catalog.is_none() {
                return Err(Fault::PluginVersion);
            }
        }
        if transport == Transport::Udp && !self.datagrams {
            return Err(Fault::UdpUnsupported);
        }
        if !self.status.permits_for(t, transport) {
            return Err(Fault::AccessDenied);
        }
        Ok(snapshot.revision)
    }
    fn sync_idle(&mut self, idle: Option<&IdleTarget>) {
        if idle.is_some_and(|i| self.authorize(&i.target).is_ok()) {
            self.idle.arm(Instant::now());
        } else {
            self.idle = idle::Timer::default();
        }
    }
    fn register_udp(
        &mut self,
        target: &Target,
        revision: u64,
        binding: Option<ClashOverride>,
    ) -> Result<Flow> {
        let mux = self.mux.as_ref().ok_or(Fault::ProfileOffline)?;
        self.next_flow = self.next_flow.checked_add(1).ok_or(Fault::Busy)?;
        let mut flow = mux.register_for(self.next_flow, target.clone(), Transport::Udp)?;
        if let Some(policy) = binding {
            if !self.clash_egress {
                return Err(Fault::PluginVersion);
            }
            flow.request_egress(revision, target.clone(), policy)?;
        } else {
            flow.request_udp(revision, target.clone(), None)?;
        }
        Ok(flow)
    }
    fn register_flow(
        &mut self,
        profile: &Profile,
        target: &Target,
        revision: u64,
        prompts: bool,
        purpose: TcpPurpose,
        binding: Option<ClashOverride>,
    ) -> Result<Flow> {
        let mux = self.mux.as_ref().ok_or(Fault::ProfileOffline)?;
        self.next_flow = self.next_flow.checked_add(1).ok_or(Fault::Busy)?;
        let mut flow = mux.register(self.next_flow, target.clone())?;
        if profile.protocol == Protocol::PagaGateway && purpose == TcpPurpose::Relay {
            flow.acknowledge_each_block();
        }
        let nodes = (prompts && profile.protocol.plugin().capabilities.node_review)
            .then(|| self.nodes.trust(profile));
        if let Some(binding) = binding {
            if !profile.protocol.is_egress() || !self.clash_egress {
                return Err(Fault::PluginVersion);
            }
            flow.request_egress(revision, target.clone(), binding)?;
        } else {
            flow.request(revision, target.clone(), nodes, purpose)?;
        }
        Ok(flow)
    }
}
#[derive(Default)]
struct State {
    sessions: HashMap<Uuid, Slot>,
    index: index::Cache,
    router: Arc<Router>,
    vpn_flow_limit: Option<std::num::NonZeroU16>,
    local: LocalNetworks,
    profiles: HashMap<Uuid, Profile>,
    idle_targets: HashMap<Uuid, IdleTarget>,
    clash_defaults: HashMap<Uuid, ClashDefaults>,
    shutting_down: bool,
    suspended: bool,
    controller_tick: Option<SystemTime>,
}
impl State {
    fn statuses(&self) -> HashMap<Uuid, ProfileStatus> {
        self.sessions
            .iter()
            .map(|(k, s)| (*k, s.read(self.idle_targets.get(k))))
            .collect()
    }

    /// Only an automatically accepted tailnet subnet yields to the physical
    /// LAN. Never suppress a node IP, an explicit assignment or a different VPN.
    fn local_subnet(&self, id: Uuid, snap: &Snapshot, target: &Target) -> bool {
        self.profiles
            .get(&id)
            .is_some_and(|p| p.protocol == Protocol::Tailscale)
            && target.host.parse().is_ok_and(|ip| self.local.contains(ip))
            && !self.router.claims(id, target)
            && !snap
                .resources
                .allows_if(target, |r| !matches!(r.pattern, Pattern::Network(_)))
    }
    fn egress_for(&self, target: &Target) -> Option<&Slot> {
        if !target.clash_destination() {
            return None;
        }
        self.sessions.values().find(|s| s.status.clash.is_some())
    }
    fn candidates(
        &self,
        bound: Option<Uuid>,
        target: &Target,
        transport: Transport,
    ) -> (Vec<Uuid>, bool) {
        let mut owners = vec![];
        let mut reserved = false;
        let mut skipped = false;
        let lookup = GrantLookup::new(target);
        let usable = |r: &Resource| r.channel.supports(transport);
        for (&id, slot) in self.relevant(lookup) {
            let Some(snap) = &slot.status.snapshot else {
                continue;
            };
            let allowed = (transport != Transport::Udp || slot.datagrams)
                && lookup.allows_if(&snap.resources, usable);
            if !allowed && !lookup.allows_if(&snap.resources, |_| true) {
                continue;
            }
            // The physical LAN exception applies to the subnet itself, even
            // for an older Tailscale plugin that cannot carry UDP. All other
            // single-protocol ACLs still reserve the target on both transports.
            if bound.is_none() && self.local_subnet(id, snap, target) {
                skipped = true;
            } else if !allowed || slot.status.phase != Phase::Ready {
                reserved = true;
            } else {
                owners.push(id);
            }
        }
        // The exit is a separate, lower-priority tier. No subscription hint,
        // preference or explicit probe may override a protected destination.
        if owners.is_empty()
            && !reserved
            && !skipped
            && let Some(exit) = self.egress_for(target)
            && exit.status.phase == Phase::Ready
            && bound.is_none_or(|id| id == exit.status.id.profile)
            && self.router.decide(None, target).owners.is_empty()
        {
            owners.push(exit.status.id.profile);
        }
        (owners, skipped)
    }

    // Keep the evidence next to the selection and authorization. An empty
    // candidate set still needs the offline ownership check.
    fn open_owner(
        &self,
        bound: Option<Uuid>,
        target: &Target,
        route: &mut ConnectionRoute,
        transport: Transport,
    ) -> Result<Option<Uuid>> {
        *route = ConnectionRoute::Blocked;
        let owners = if bound.is_some() {
            vec![]
        } else {
            self.candidates(None, target, transport).0
        };
        let (decision, rule) = self.router.live_selection(bound, target, owners);
        let id = match decision.owner() {
            Err(Fault::NoRoute) => return Ok(None),
            other => other?,
        };
        if let Some(profile) = self.profiles.get(&id) {
            *route = if profile.protocol.is_egress() {
                if bound.is_some() && !self.candidates(None, target, transport).0.contains(&id) {
                    return Err(
                        if self
                            .sessions
                            .get(&id)
                            .is_some_and(|s| s.status.phase == Phase::Ready)
                        {
                            Fault::AccessDenied
                        } else {
                            Fault::ProfileOffline
                        },
                    );
                }
                ConnectionRoute::Egress {
                    alias: profile.alias.clone(),
                    rule_index: None,
                }
            } else {
                ConnectionRoute::Vpn {
                    alias: profile.alias.clone(),
                    protocol: profile.protocol,
                    source: decision.source.unwrap_or(Source::Automatic),
                    pattern: rule.map(|r| r.pattern.clone()),
                }
            };
        }
        Ok(Some(id))
    }

    fn file_owners(&self, target: &Target) -> Vec<Uuid> {
        let (online, _) = self.candidates(None, target, Transport::Tcp);
        if online.is_empty() {
            return Vec::new();
        }
        self.router.decide_live(None, target, online).owners
    }

    // Diagnostics and live opens must agree on blocked vs unclaimed traffic.
    fn unowned_fault(&self, target: &Target, transport: Transport) -> Option<Fault> {
        let lookup = GrantLookup::new(target);
        let mut relevant = self.relevant(lookup);
        if transport == Transport::Udp
            && relevant.clone().any(|(&id, s)| {
                !s.datagrams && s.status.phase == Phase::Ready && self.claimed_by(id, s, lookup)
            })
        {
            return Some(Fault::UdpUnsupported);
        }
        if relevant.clone().any(|(&id, s)| {
            s.status.phase == Phase::Ready
                && s.status.snapshot.as_ref().is_some_and(|snap| {
                    lookup.allows_if(&snap.resources, |r| !r.channel.supports(transport))
                        && !self.local_subnet(id, snap, target)
                })
        }) {
            return Some(Fault::AccessDenied);
        }
        if relevant.any(|(&id, s)| self.claimed_by(id, s, lookup))
            || self
                .egress_for(target)
                .is_some_and(|s| s.status.phase != Phase::Ready)
        {
            return Some(Fault::ProfileOffline);
        }
        None
    }

    // A session being revalidated can still own the target. Its traffic
    // must not leak through a LAN exception belonging to another session.
    fn claimed_by(&self, id: Uuid, slot: &Slot, lookup: GrantLookup<'_>) -> bool {
        slot.status.snapshot.as_ref().is_some_and(|s| {
            lookup.allows_if(&s.resources, |_| true) && !self.local_subnet(id, s, lookup.target())
        })
    }

    fn network_changed(&mut self) {
        for (&id, slot) in &mut self.sessions {
            // During login the child cannot consume Refresh yet. Discard its
            // first publication and start a new read once it enters work().
            match slot.status.phase {
                // A nonzero epoch also covers a first publication that was
                // fenced before the initial snapshot could be accepted.
                Phase::Ready | Phase::Preparing
                    if slot.status.snapshot.is_some() || slot.refresh_epoch != 0 =>
                {
                    if slot
                        .request_refresh(self.router.manual_routes(id), self.suspended)
                        .is_err()
                    {
                        slot.cancel.cancel();
                    }
                }
                Phase::Starting | Phase::Authenticating | Phase::Waiting | Phase::Preparing => {
                    slot.refresh_after_login = true;
                }
                _ => {}
            }
        }
    }

    fn clock_gap(&self, now: SystemTime) -> bool {
        self.controller_tick.is_some_and(|previous| {
            now.duration_since(previous)
                .map_or(true, |gap| gap > Duration::from_secs(10))
        })
    }
    fn controller_late(&self, now: SystemTime) -> bool {
        self.suspended || self.clock_gap(now)
    }
}
#[derive(Clone)]
pub struct Engine {
    state: Arc<Mutex<State>>,
    connections: Arc<ConnectionLog>,
    changes: watch::Sender<u64>,
    generation: Arc<AtomicU64>,
    credentials: Option<PasswordSource>,
    sessions_source: Option<PasswordSource>,
    clash_cache_source: Option<ClashCacheSource>,
    certificate_prompts: bool,
    launcher: Arc<dyn SessionLauncher>,
    egress_gate: Arc<tokio::sync::RwLock<()>>,
}
#[derive(Debug)]
pub struct Diagnosis {
    pub egress_match: Option<crate::EgressMatch>,
    pub decision: Decision,
    pub authorization: Result<u64>,
    pub advertised_by: Vec<Uuid>,
    pub recent_tcp: Option<PathAttempt>,
    pub recent_udp: Option<PathAttempt>,
    pub recent_clash: Option<Arc<ClashTrace>>,
}

/// The manual probe is kept separate from ordinary application activity.
#[derive(Clone, Debug)]
pub struct PathVerification {
    pub result: Result<Duration>,
    pub clash: Option<Arc<ClashTrace>>,
}

/// Keep validation tied to the exact immutable settings being installed.
pub struct PreparedConfig<'a> {
    pub(crate) config: &'a Settings,
    router: Arc<Router>,
}

impl Engine {
    pub fn new(config: &Settings) -> Result<Self> {
        Self::with_launcher(config, ProcessLauncher::sibling()?)
    }
    pub fn with_launcher(
        config: &Settings,
        launcher: impl SessionLauncher + 'static,
    ) -> Result<Self> {
        let (changes, _) = watch::channel(0);
        let engine = Self {
            state: Arc::default(),
            connections: Arc::default(),
            changes,
            generation: Arc::default(),
            credentials: None,
            sessions_source: None,
            clash_cache_source: None,
            certificate_prompts: false,
            launcher: Arc::new(launcher),
            egress_gate: Arc::default(),
        };
        engine.configure(config)?;
        Ok(engine)
    }
    pub(crate) fn notify_change(&self) {
        self.changes.send_modify(|v| *v = v.wrapping_add(1));
    }
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }
    pub fn connections(&self) -> &ConnectionLog {
        &self.connections
    }
    pub(crate) fn supports_ipv6(&self, bound: Option<Uuid>) -> bool {
        let state = self.state.lock().unwrap();
        match bound {
            Some(id) => state
                .profiles
                .get(&id)
                .is_some_and(|p| p.protocol.plugin().ipv6_tcp),
            None => state
                .profiles
                .values()
                .any(|p| p.protocol.plugin().ipv6_tcp),
        }
    }
    /// Integration tests live in Cargo's hashed build directory. The actual
    /// desktop always uses its sibling and never reads a path from a profile.
    #[cfg(feature = "integration-tests")]
    pub fn with_test_plugins(mut self, directory: impl Into<std::path::PathBuf>) -> Self {
        self.launcher = Arc::new(ProcessLauncher(directory.into()));
        self
    }
    pub fn with_password_source(mut self, source: PasswordSource) -> Self {
        self.credentials = Some(source);
        self
    }
    pub fn with_session_source(mut self, source: PasswordSource) -> Self {
        self.sessions_source = Some(source);
        self
    }
    /// A host with persistent subscriptions must never silently switch from
    /// a missing, mismatched or unreadable cache to a network login.
    pub fn with_clash_cache_source(mut self, source: ClashCacheSource) -> Self {
        self.clash_cache_source = Some(source);
        self
    }
    /// Read fresh vault references on both a user click and a network retry.
    /// A stale password reference must not block a valid session-only login.
    pub fn stored_login(&self, cfg: &Profile) -> Result<(Secret, Option<Secret>)> {
        let read =
            |source: &Option<PasswordSource>| source.as_ref().ok_or(Fault::Reauthenticate)?(cfg.id);
        let session = if cfg.auto_connect && cfg.protocol.plugin().capabilities.resume {
            match read(&self.sessions_source) {
                Ok(value) => Some(value),
                Err(Fault::Reauthenticate) => None,
                Err(e) => return Err(e),
            }
        } else {
            None
        };
        if cfg.protocol == Protocol::Tailscale {
            return session
                .map(|state| (Secret::new(""), Some(state)))
                .ok_or(Fault::Reauthenticate);
        }
        let password = match read(&self.credentials) {
            Ok(value) => value,
            Err(Fault::Vault | Fault::Reauthenticate) if session.is_some() => Secret::new(""),
            Err(e) => return Err(e),
        };
        Ok((password, session))
    }
    pub fn with_certificate_prompts(mut self) -> Self {
        self.certificate_prompts = true;
        self
    }
    pub fn configure(&self, config: &Settings) -> Result<()> {
        self.configure_prepared(&Self::prepare(config)?)
    }
    pub fn prepare(config: &Settings) -> Result<PreparedConfig<'_>> {
        Ok(PreparedConfig {
            config,
            router: Arc::new(Router::compile(config)?),
        })
    }
    pub fn configure_prepared(&self, prepared: &PreparedConfig<'_>) -> Result<()> {
        let config = prepared.config;
        let router = &prepared.router;
        let profiles: HashMap<_, _> = config.profiles.iter().map(|p| (p.id, p.clone())).collect();
        let mut state = self.state.lock().unwrap();
        let State {
            sessions,
            profiles: previous,
            idle_targets,
            clash_defaults,
            router: old_router,
            suspended,
            ..
        } = &mut *state;
        for (id, slot) in sessions.iter().filter(|(_, s)| s.status.phase.active()) {
            if clash_defaults.get(id) != config.clash_defaults.get(id) {
                return Err(Fault::Busy);
            }
            let (old, next) = (previous.get(id), profiles.get(id));
            if old != next
                && !old
                    .zip(next)
                    .is_some_and(|(a, b)| slot.nodes.permits_save(a, b))
                && next.is_none_or(|p| slot.confirmed_profile.as_ref() != Some(p))
            {
                return Err(Fault::Busy);
            }
        }
        sessions.retain(|id, slot| {
            previous
                .get(id)
                .zip(profiles.get(id))
                .is_some_and(|(old, next)| {
                    old.same_login(next) || slot.confirmed_profile.as_ref() == Some(next)
                })
        });
        for (id, slot) in sessions {
            if idle_targets.get(id) != config.idle_targets.get(id) {
                slot.idle = idle::Timer::default();
                slot.sync_idle(config.idle_targets.get(id));
            }
            let routes = router.manual_routes(*id);
            if let Some(clash) = &slot.status.clash
                && router.egress_changed(old_router, *id)
                && let Some(mux) = &slot.mux
            {
                mux.retain_for(|t, transport| {
                    let action = |r: &Router| {
                        r.match_egress(*id, t, transport, clash)
                            .map(|hit| hit.map(|h| h.action))
                    };
                    action(router) == action(old_router)
                });
            }
            if !slot.status.phase.active() || routes == old_router.manual_routes(*id) {
                continue;
            }
            slot.routes_dirty = true;
            let Some(snapshot) = &slot.status.snapshot else {
                slot.refresh_after_login = true;
                continue;
            };
            if let Some(m) = &slot.mux {
                let manual: HashSet<_> = routes.iter().collect();
                m.retain_for(|t, transport| {
                    snapshot.resources.allows_if(t, |r| {
                        r.channel.supports(transport) && approved_manual(r, &manual)
                    })
                });
            }
            if slot.request_refresh(routes, *suspended).is_err() {
                slot.cancel.cancel();
            }
        }
        idle_targets.clone_from(&config.idle_targets);
        clash_defaults.clone_from(&config.clash_defaults);
        *previous = profiles;
        let previous_router = std::mem::replace(old_router, router.clone());
        state.vpn_flow_limit = Some(config.vpn_flow_limit);
        drop(state);
        drop(previous_router);
        self.notify_change();
        Ok(())
    }
    pub fn status(&self, id: Uuid) -> Option<ProfileStatus> {
        let state = self.state.lock().unwrap();
        state
            .sessions
            .get(&id)
            .map(|s| s.read(state.idle_targets.get(&id)))
    }
    /// Forgetting credentials must survive later cookie rotations on this
    /// connection, including any transparent reconnects.
    pub fn stop_saving_session(&self, profile: Uuid) {
        if let Some(slot) = self.state.lock().unwrap().sessions.get_mut(&profile) {
            slot.allow_save = false;
            slot.saved_session = None;
            slot.clash_update = None;
            slot.credentials_revoked = true;
            slot.pending_resume = None;
        }
    }

    /// Keep credentials out of cloneable UI status and diagnostic snapshots.
    pub fn take_clash_update(&self, id: SessionId) -> Option<ClashUpdate> {
        let mut state = self.state.lock().unwrap();
        let source = state.profiles.get(&id.profile)?.clash_source()?;
        let slot = state.sessions.get_mut(&id.profile)?;
        if slot.status.id != id || slot.credentials_revoked {
            return None;
        }
        slot.clash_update.take().filter(|update| match update {
            ClashUpdate::Policy(_, cache) => cache.source() == source,
            ClashUpdate::Revoked(revoked) => *revoked == source,
        })
    }

    pub fn take_session_update(&self, id: SessionId) -> Option<SessionUpdate> {
        let mut state = self.state.lock().unwrap();
        let State {
            profiles, sessions, ..
        } = &mut *state;
        let p = profiles.get(&id.profile)?;
        let slot = sessions.get_mut(&id.profile)?;
        if slot.status.id != id || !slot.allow_save {
            return None;
        }
        let secret = slot.saved_session.take()?;
        (p.auto_connect
            && p.protocol.plugin().capabilities.resume
            && slot
                .confirmed_profile
                .as_ref()
                .is_none_or(|trusted| trusted == p))
        .then_some(secret)
    }
    pub fn statuses(&self) -> HashMap<Uuid, ProfileStatus> {
        self.state.lock().unwrap().statuses()
    }
    /// Take a coherent snapshot, then build the catalog outside the dial lock.
    pub fn routing_snapshot(&self) -> (HashMap<Uuid, ProfileStatus>, LocalNetworks, Arc<Router>) {
        let state = self.state.lock().unwrap();
        (state.statuses(), state.local.clone(), state.router.clone())
    }
    pub fn diagnose(&self, bound: Option<Uuid>, target: &Target) -> Diagnosis {
        self.diagnose_for(bound, target, Transport::Tcp)
    }
    /// Read-only: select and authorize for one protocol. Only return actual
    /// traffic observed for the same target, scope, protocol and session.
    pub fn diagnose_for(
        &self,
        bound: Option<Uuid>,
        target: &Target,
        transport: Transport,
    ) -> Diagnosis {
        self.diagnose_with_exit(bound, target, transport, None)
    }

    /// Optionally explain an inactive cached subscription, without authorizing
    /// it or contacting its provider. Never preview a protected destination.
    pub fn diagnose_with_exit(
        &self,
        bound: Option<Uuid>,
        target: &Target,
        transport: Transport,
        saved: Option<(Uuid, &ClashState)>,
    ) -> Diagnosis {
        let state = self.state.lock().unwrap();
        // Only diagnostics need a sorted copy of all candidates before ranking.
        let (mut advertised_by, skipped) = state.candidates(bound, target, transport);
        let mut decision = state
            .router
            .decide_live(bound, target, advertised_by.clone());
        if state.shutting_down || state.controller_late(SystemTime::now()) {
            return Diagnosis {
                egress_match: None,
                decision,
                authorization: Err(Fault::ProfileOffline),
                advertised_by: vec![],
                recent_tcp: None,
                recent_udp: None,
                recent_clash: None,
            };
        }
        advertised_by.retain(|id| {
            !state
                .sessions
                .get(id)
                .is_some_and(|s| s.status.clash.is_some())
        });
        advertised_by.sort_unstable();
        let owner = decision
            .owner()
            .and_then(|id| state.sessions.get(&id).ok_or(Fault::ProfileOffline));
        let mut authorization = match owner {
            Err(Fault::NoRoute) => Err(state
                .unowned_fault(target, transport)
                .unwrap_or(Fault::NoRoute)),
            Err(error) => Err(error),
            Ok(slot) => slot.authorize_for(target, transport),
        };
        if skipped && authorization == Err(Fault::NoRoute) {
            decision.source = Some(Source::LocalNetwork);
        }
        let egress_match = owner
            .ok()
            .and_then(|s| {
                let clash = s.status.clash.as_ref()?;
                let id = s.status.id.profile;
                if bound.is_some() && !state.candidates(None, target, transport).0.contains(&id) {
                    if authorization.is_ok() {
                        authorization = Err(Fault::AccessDenied);
                    }
                    return None;
                }
                let hit = state.router.explain_egress(id, target, transport, clash);
                if let Some(rule) = &hit.rule {
                    authorization = authorization.and_then(|rev| {
                        rule.action.as_ref().map_err(|e| *e)?;
                        s.clash_egress.then_some(rev).ok_or(Fault::PluginVersion)
                    });
                }
                Some(hit)
            })
            .or_else(|| {
                let (id, clash) = saved?;
                (bound.is_none()
                    && !skipped
                    && authorization == Err(Fault::NoRoute)
                    && target.clash_destination()
                    && state
                        .profiles
                        .get(&id)
                        .is_some_and(|p| p.protocol.is_egress()))
                .then(|| state.router.explain_egress(id, target, transport, clash))
            });
        let recent = owner
            .ok()
            .and_then(|s| s.path_history.get(target, bound.is_none(), transport));
        let (recent_tcp, recent_udp) = match transport {
            Transport::Tcp => (recent.map(Observation::outcome), None),
            Transport::Udp => (None, recent.map(Observation::outcome)),
        };
        Diagnosis {
            egress_match,
            decision,
            authorization,
            advertised_by,
            recent_tcp,
            recent_udp,
            recent_clash: recent.and_then(|item| item.clash.clone()),
        }
    }
    fn scoped<T>(&self, id: SessionId, action: impl FnOnce(&mut Slot) -> Result<T>) -> Result<T> {
        self.with_policy(id, |slot, _, _, _| action(slot))
    }
    fn with_policy<T>(
        &self,
        id: SessionId,
        action: impl FnOnce(&mut Slot, &[Resource], Option<&IdleTarget>, bool) -> Result<T>,
    ) -> Result<T> {
        let mut state = self.state.lock().unwrap();
        let State {
            sessions,
            router,
            idle_targets,
            suspended,
            ..
        } = &mut *state;
        let slot = sessions
            .get_mut(&id.profile)
            .filter(|s| s.status.id == id && !s.cancel.is_cancelled())
            .ok_or(Fault::Stale)?;
        let previous = slot.status.snapshot.clone();
        let dynamic = slot.status.clash.is_some();
        let result = action(
            slot,
            router.manual_routes(id.profile),
            idle_targets.get(&id.profile),
            *suspended,
        );
        let changed = match (&previous, &slot.status.snapshot) {
            (None, None) => false,
            (Some(old), Some(new)) => !old.resources.same_instance(&new.resources),
            _ => true,
        };
        if dynamic != slot.status.clash.is_some() || (changed && !dynamic) {
            self.reindex(state);
        } else {
            drop(state);
        }
        result
    }
    pub fn answer(&self, id: SessionId, challenge: Uuid, value: Secret) -> Result<()> {
        self.answer_challenge(id, challenge, value, false)
    }
    pub fn answer_atrust_captcha_with_link(
        &self,
        id: SessionId,
        challenge: Uuid,
        value: Secret,
    ) -> Result<()> {
        self.answer_challenge(id, challenge, value, true)
    }
    fn answer_challenge(
        &self,
        id: SessionId,
        challenge: Uuid,
        value: Secret,
        report_link: bool,
    ) -> Result<()> {
        self.scoped(id, |s| {
            if value.expose().is_empty() || value.expose().len() > 512 {
                return Err(Fault::Authentication);
            }
            let q = s
                .status
                .challenge
                .as_ref()
                .filter(|c| c.id == challenge && !matches!(c.kind, ChallengeKind::Certificate(_)))
                .ok_or(Fault::Stale)?;
            if now() >= q.expires_at {
                return Err(Fault::Expired);
            }
            if report_link && q.kind != ChallengeKind::ATrustCaptcha {
                return Err(Fault::Authentication);
            }
            if let Some(expected) = q.kind.confirmation()
                && !value.matches(expected.as_bytes())
            {
                return Err(Fault::Authentication);
            }
            if let ChallengeKind::ATrustReplace(choices) = &q.kind
                && choices.selected(&value).is_none()
            {
                return Err(Fault::Authentication);
            }
            s.status.challenge = None;
            s.status.phase = Phase::Authenticating;
            s.mux
                .as_ref()
                .ok_or(Fault::ProfileOffline)?
                .out
                .send(if report_link {
                    Message::ATrustCaptchaWithLink {
                        id: challenge,
                        value,
                    }
                } else {
                    Message::Answer {
                        id: challenge,
                        value,
                    }
                })
        })?;
        self.notify_change();
        Ok(())
    }
    /// Decide exactly the displayed request. No password input, stale click or
    /// other project's response may be interpreted as permission to proceed.
    pub fn decide_certificate(
        &self,
        id: SessionId,
        question: Uuid,
        sha256: [u8; 32],
        accept: bool,
    ) -> Result<Option<Profile>> {
        let mut state = self.state.lock().unwrap();
        let State {
            profiles, sessions, ..
        } = &mut *state;
        let profile = profiles.get(&id.profile).ok_or(Fault::Stale)?;
        let s = sessions
            .get_mut(&id.profile)
            .filter(|s| {
                s.status.id == id
                    && s.status.phase == Phase::Waiting
                    && !s.cancel.is_cancelled()
                    && s.confirmed_profile.is_none()
            })
            .ok_or(Fault::Stale)?;
        let q = s
            .status
            .challenge
            .as_ref()
            .filter(|q| q.id == question)
            .ok_or(Fault::Stale)?;
        let ChallengeKind::Certificate(cert) = &q.kind else {
            return Err(Fault::Stale);
        };
        if !self.certificate_prompts || cert.sha256 != sha256 {
            return Err(Fault::Stale);
        }
        if !accept {
            s.cancel.cancel();
            s.revoke();
            s.status.phase = Phase::Stopping;
            drop(state);
            self.notify_change();
            return Ok(None);
        }
        if now() >= q.expires_at || now() >= cert.not_after {
            return Err(Fault::Expired);
        }
        let confirmed = cert.confirmed_profile(profile)?;
        s.mux
            .as_ref()
            .ok_or(Fault::ProfileOffline)?
            .out
            .send(Message::ConfirmCertificate {
                id: question,
                sha256,
            })?;
        s.confirmed_profile = Some(confirmed.clone());
        s.status.challenge = None;
        s.status.phase = Phase::Authenticating;
        drop(state);
        self.notify_change();
        Ok(Some(confirmed))
    }
    pub fn demo_action(&self, id: SessionId, action: DemoAction) -> Result<()> {
        if !self
            .state
            .lock()
            .unwrap()
            .profiles
            .get(&id.profile)
            .is_some_and(|p| p.protocol.is_demo())
        {
            return Err(Fault::Unsupported);
        }
        self.scoped(id, |s| {
            s.mux
                .as_ref()
                .ok_or(Fault::ProfileOffline)?
                .out
                .send(Message::Demo(action))
        })
    }
    /// Exercise both directions of an existing synthetic session. Always pin
    /// the expected identity and policy, even if a configuration is edited.
    pub async fn verify_demo(&self, id: SessionId, expected: Protocol) -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let greeting = match expected {
            Protocol::DemoA => b"A 10.0.0.8:5432\n",
            Protocol::DemoB => b"B 10.0.0.8:5432\n",
            _ => return Err(Fault::Unsupported),
        };
        let target = Target::new("db.corp.test", 5432)?;
        let revision = {
            let state = self.state.lock().unwrap();
            if !state
                .profiles
                .get(&id.profile)
                .is_some_and(|p| p.protocol == expected)
            {
                return Err(Fault::InvalidProfile);
            }
            let slot = state
                .sessions
                .get(&id.profile)
                .filter(|s| s.status.id == id)
                .ok_or(Fault::Stale)?;
            slot.authorize(&target)?
        };
        let test = async {
            let flow = self
                .open_at(
                    Some(id.profile),
                    &target,
                    DialMode::Verify(id, revision),
                    &mut DialEvidence::default(),
                    Transport::Tcp,
                )
                .await?;
            let (proxy, mut user) = tokio::io::duplex(256);
            let exchange = async {
                let mut header = [0; 16];
                user.read_exact(&mut header).await?;
                if &header != greeting {
                    return Err(Fault::Protocol);
                }
                let marker = Uuid::new_v4();
                user.write_all(marker.as_bytes()).await?;
                user.shutdown().await?;
                let mut reply = [0; 16];
                user.read_exact(&mut reply).await?;
                if &reply != marker.as_bytes() {
                    return Err(Fault::Protocol);
                }
                Ok(())
            };
            let flow = flow.ok_or(Fault::NoRoute)?.flow;
            tokio::try_join!(flow.relay(proxy), exchange)?;
            Ok(())
        };
        timeout(Duration::from_secs(5), test)
            .await
            .map_err(|_| Fault::Timeout)?
    }
    pub fn refresh(&self, id: SessionId) -> Result<()> {
        self.with_policy(id, |s, routes, _, suspended| {
            if s.status.phase != Phase::Ready {
                return Err(Fault::ProfileOffline);
            }
            s.refresh_policy(routes, suspended, true)
        })?;
        self.notify_change();
        Ok(())
    }
    pub fn select_clash(&self, id: SessionId, revision: u64, choice: ClashChoice) -> Result<()> {
        self.scoped(id, |s| {
            if s.status.phase != Phase::Ready
                || s.status
                    .snapshot
                    .as_ref()
                    .is_none_or(|v| v.revision != revision)
            {
                return Err(Fault::Stale);
            }
            if !s.status.clash.as_ref().is_some_and(|v| v.accepts(choice)) {
                return Err(Fault::InvalidProfile);
            }
            let epoch = s.refresh_epoch.checked_add(1).ok_or(Fault::Protocol)?;
            s.mux
                .as_ref()
                .ok_or(Fault::ProfileOffline)?
                .out
                .send(Message::ClashControl {
                    epoch,
                    revision,
                    choice,
                })?;
            s.refresh_epoch = epoch;
            s.status.phase = Phase::Preparing;
            s.idle.pause();
            Ok(())
        })?;
        self.notify_change();
        Ok(())
    }
    pub fn network_changed(&self) {
        self.state.lock().unwrap().network_changed();
        self.notify_change();
    }
    /// Keep healthy sessions and established streams alive. Hold new traffic
    /// and invalidate in-flight reviews until the controller samples the link.
    pub fn suspend(&self) {
        let mut state = self.state.lock().unwrap();
        if state.suspended {
            return;
        }
        state.suspended = true;
        state.network_changed();
        drop(state);
        self.notify_change();
    }
    pub fn resume(&self, local: Option<LocalNetworks>) {
        let mut state = self.state.lock().unwrap();
        // A missing first sample cannot carry a LAN exception to a new link.
        state.local = local.unwrap_or_default();
        state.suspended = false;
        state.controller_tick = Some(SystemTime::now());
        state.network_changed();
        drop(state);
        self.notify_change();
    }
    pub fn local_networks(&self) -> LocalNetworks {
        self.state.lock().unwrap().local.clone()
    }
    /// Update the LAN exception and suspend stale grants under the same
    /// lock as selection. A first sample need not invalidate a fresh login.
    pub fn set_local_networks(&self, networks: LocalNetworks, revalidate: bool) {
        let mut state = self.state.lock().unwrap();
        if state.local == networks && !revalidate {
            return;
        }
        state.local = networks;
        if revalidate {
            state.network_changed();
        }
        drop(state);
        self.notify_change();
    }
    /// Wall clock gaps also cover sleep on systems whose Instant pauses during suspend.
    /// Pause every ready slot under the same lock used by new opens.
    pub fn controller_tick(&self) -> bool {
        let late = {
            let mut state = self.state.lock().unwrap();
            let now = SystemTime::now();
            let late = state.clock_gap(now);
            if late && !state.suspended {
                state.local = LocalNetworks::default();
                state.network_changed();
            }
            state.controller_tick = Some(now);
            late
        };
        if late {
            self.notify_change();
        }
        late
    }

    /// Start a one-shot child with only the configured gateway. This never
    /// creates a session slot, asks the credential store or changes a route.
    pub async fn check_gateway(&self, profile: Uuid) -> Result<GatewayInfo> {
        self.check_gateway_with_certificate(profile, None).await
    }
    pub async fn check_gateway_with_certificate(
        &self,
        profile: Uuid,
        approved: Option<&GatewayCertificate>,
    ) -> Result<GatewayInfo> {
        let cfg = {
            let state = self.state.lock().unwrap();
            if state.shutting_down {
                return Err(Fault::Cancelled);
            }
            let cfg = state.profiles.get(&profile).ok_or(Fault::InvalidProfile)?;
            if state
                .sessions
                .get(&profile)
                .is_some_and(|s| s.status.phase.active())
            {
                return Err(Fault::Busy);
            }
            if cfg.gateway_probe() == GatewayProbe::None {
                return Err(Fault::Unsupported);
            }
            let cfg = match approved {
                Some(pin) if pin.not_after > now() => pin.confirmed_profile(cfg)?,
                Some(_) => return Err(Fault::CertificateTime),
                None => cfg.clone(),
            };
            cfg.validate()?;
            cfg
        };
        self.inspect_gateway(&cfg).await
    }

    /// A subscription must be loaded before its profile exists. Only the
    /// HTTPS origin reaches this probe, never the path, token or node data.
    pub async fn check_clash_site(&self, draft: &Profile) -> Result<GatewayInfo> {
        if draft.protocol != Protocol::Mihomo
            || !matches!(draft.options, ConnectionOptions::Mihomo { .. })
            || draft.certificate.is_some()
        {
            return Err(Fault::InvalidProfile);
        }
        if self.state.lock().unwrap().shutting_down {
            return Err(Fault::Cancelled);
        }
        draft.validate_login()?;
        self.inspect_gateway(draft).await
    }

    async fn inspect_gateway(&self, cfg: &Profile) -> Result<GatewayInfo> {
        let request = Message::CheckGateway {
            protocol: cfg.protocol,
            gateway: cfg.address()?.to_string(),
            pin: cfg.certificate.as_ref().map(|cert| cert.sha256),
        };
        let id = self.id(cfg.id);
        let (mut child, _, ipc) = self.launch(id, cfg.protocol).await?;
        let exchange = async {
            let mut stdin = child.stdin.take().ok_or(Fault::ProcessLost)?;
            let mut stdout = child.stdout.take().ok_or(Fault::ProcessLost)?;
            ipc.frame(request)?.write(&mut stdin).await?;
            let reply = ipc.read(&mut stdout).await?;
            if !child.wait().await? {
                return Err(Fault::ProcessLost);
            }
            match (cfg.gateway_probe(), reply) {
                (GatewayProbe::Tls, Message::GatewayInfo(GatewayInfo::Tls)) => Ok(GatewayInfo::Tls),
                (
                    GatewayProbe::LoginMethods,
                    Message::GatewayInfo(GatewayInfo::LoginMethods(methods)),
                ) if methods.valid() => Ok(GatewayInfo::LoginMethods(methods)),
                (
                    GatewayProbe::PasswordSetup,
                    Message::GatewayInfo(GatewayInfo::PasswordSetup { captcha }),
                ) => Ok(GatewayInfo::PasswordSetup { captcha }),
                (_, Message::GatewayInfo(GatewayInfo::Untrusted(cert)))
                    if cfg.certificate.is_none() && cert.confirmed_profile(cfg).is_ok() =>
                {
                    Ok(GatewayInfo::Untrusted(cert))
                }
                (_, Message::Failure(e)) => Err(e),
                _ => Err(Fault::Protocol),
            }
        };
        match timeout(Duration::from_secs(38), exchange).await {
            Ok(result) => result,
            Err(_) => {
                let _ = child.kill().await;
                Err(Fault::GatewayTimeout)
            }
        }
    }

    /// A user-selected mapping may be checked without writing application data.
    /// A refresh or login between the click and the dial invalidates that click.
    pub async fn probe(
        &self,
        session: SessionId,
        revision: u64,
        target: Target,
    ) -> Result<Duration> {
        self.probe_path(Some(session.profile), session, revision, target)
            .await
    }
    /// A unified check must still select the same VPN at the moment of
    /// registration. Never bind it to yesterday's owner or fall back to direct.
    pub async fn probe_path(
        &self,
        bound: Option<Uuid>,
        session: SessionId,
        revision: u64,
        target: Target,
    ) -> Result<Duration> {
        self.verify_path(bound, session, revision, target)
            .await
            .result
    }
    pub async fn verify_path(
        &self,
        bound: Option<Uuid>,
        session: SessionId,
        revision: u64,
        target: Target,
    ) -> PathVerification {
        self.verify_path_for(bound, session, revision, target, Transport::Tcp)
            .await
    }
    /// Use the real session's open path, then close without writing payloads.
    /// A UDP association proves the forwarding decision, not peer reachability.
    pub async fn verify_path_for(
        &self,
        bound: Option<Uuid>,
        session: SessionId,
        revision: u64,
        target: Target,
        transport: Transport,
    ) -> PathVerification {
        let start = Instant::now();
        let mut evidence = DialEvidence::default();
        let result = self
            .open_at(
                bound,
                &target,
                DialMode::Verify(session, revision),
                &mut evidence,
                transport,
            )
            .await
            .and_then(|flow| flow.ok_or(Fault::NoRoute))
            .map(|_| start.elapsed());
        PathVerification {
            result,
            clash: evidence.path.clash,
        }
    }
    pub async fn open(&self, bound: Option<Uuid>, target: Target) -> Result<Flow> {
        self.open_with_protocol(bound, target)
            .await
            .map(|(flow, _)| flow)
    }
    /// Return the protocol of the actual registered flow. A second route
    /// lookup could select a different profile after a concurrent refresh.
    pub async fn open_with_protocol(
        &self,
        bound: Option<Uuid>,
        target: Target,
    ) -> Result<(Flow, Protocol)> {
        self.open_business(bound, target, DialMode::Normal, Transport::Tcp)
            .await?
            .map(|f| (f.flow, f.protocol))
            .ok_or(Fault::NoRoute)
    }
    /// None means there was no match at selection time. A failed VPN open
    /// (even an upstream NoRoute) is an error, never a direct-connect retry.
    pub async fn transparent(&self, target: Target) -> Result<Option<Flow>> {
        Ok(self
            .transparent_with_protocol(target)
            .await?
            .map(|(flow, _)| flow))
    }
    /// Same direct-connect boundary as transparent(), with the protocol
    /// selected at registration available to the virtual TCP endpoint.
    pub async fn transparent_with_protocol(
        &self,
        target: Target,
    ) -> Result<Option<(Flow, Protocol)>> {
        Ok(self
            .open_business(None, target, DialMode::Transparent, Transport::Tcp)
            .await?
            .map(|f| (f.flow, f.protocol)))
    }
    /// Open a local file client's SSH leg through the unified router. Return
    /// the actual owner from the same registration, not a second lookup.
    /// Only an initial, genuinely unclaimed target permits ordinary SSH.
    pub async fn open_file_transfer(
        &self,
        target: Target,
        required_profile: Option<Uuid>,
    ) -> Result<Option<(Flow, Uuid)>> {
        Ok(self
            .open_business(
                required_profile,
                target,
                DialMode::FileTransfer(required_profile),
                Transport::Tcp,
            )
            .await?
            .map(|f| (f.flow, f.profile)))
    }
    /// Only an unclaimed destination returns None. Never change the VPN or
    /// fall back to direct on an unsupported node or failed association.
    pub async fn transparent_udp(&self, target: Target) -> Result<Option<mux::Association>> {
        self.open_business(None, target, DialMode::Transparent, Transport::Udp)
            .await?
            .map(|f| f.flow.into_udp())
            .transpose()
    }
    async fn open_business(
        &self,
        bound: Option<Uuid>,
        target: Target,
        mode: DialMode,
        transport: Transport,
    ) -> Result<Option<RegisteredFlow>> {
        let start = self.connections.begin();
        let mut evidence = DialEvidence::default();
        let mut result = self
            .open_at(bound, &target, mode, &mut evidence, transport)
            .await;
        let mut path = evidence.path;
        let outcome = match &result {
            // The transparent entrance records its own original-interface
            // attempt, including a refusal to fall through during a reload.
            Ok(None) if matches!(mode, DialMode::Transparent | DialMode::FileTransfer(None)) => {
                return result;
            }
            Ok(None) => {
                path.route = ConnectionRoute::Unmatched;
                Err(Fault::NoRoute)
            }
            Ok(Some(_)) => Ok(()),
            Err(Fault::InvalidTarget) if !target.valid() => return result,
            Err(error) => Err(*error),
        };
        let entry =
            self.connections
                .record_tracked(start, target.to_string(), transport, path, outcome);
        if let Some(failure) = evidence.udp_failure
            && let Ok(Some(RegisteredFlow { flow, .. })) = &mut result
        {
            let log = self.connections.clone();
            flow.on_udp_failure(move |reason| {
                let _ = failure.set(reason);
                if let Some(id) = entry {
                    log.udp_failed(id, reason);
                }
            });
        }
        result
    }
    /// A local REJECT-DROP must discard the incoming SYN before the virtual
    /// TCP stack can acknowledge it. This is a final, local decision. Never
    /// predict a subscription rule, unwrap a policy group or open a socket.
    pub fn discard_egress_syn(&self, target: &Target) -> bool {
        let start = self.connections.begin();
        let mut evidence = DialEvidence::default();
        let mut state = self.state.lock().unwrap();
        if state.shutting_down || state.controller_late(SystemTime::now()) || !target.valid() {
            return false;
        }
        let Ok(Some(id)) = state.open_owner(None, target, &mut evidence.path.route, Transport::Tcp)
        else {
            return false;
        };
        let ConnectionRoute::Egress { rule_index, .. } = &mut evidence.path.route else {
            return false;
        };
        let State {
            sessions, router, ..
        } = &mut *state;
        let Some(slot) = sessions.get_mut(&id) else {
            return false;
        };
        let Some(clash) = &slot.status.clash else {
            return false;
        };
        if !slot.clash_egress || slot.authorize(target).is_err() {
            return false;
        }
        let Ok(Some(policy)) = router.match_egress(id, target, Transport::Tcp, clash) else {
            return false;
        };
        if policy.action != ClashAction::RejectDrop {
            return false;
        }
        *rule_index = Some(policy.rule_index);
        evidence.path.clash = Some(Arc::new(ClashTrace {
            mode: clash.mode,
            rule: Some(policy.hit()),
            sub_rule: None,
            groups: vec![],
            exit: ClashExit::RejectDrop,
        }));
        let attempt = PathAttempt {
            when: Instant::now(),
            elapsed: Duration::ZERO,
            result: Err(Fault::ClashRejected),
            unified: true,
        };
        let tag = slot.path_history.tag(target, true, Transport::Tcp);
        slot.path_history.record(tag, attempt, &evidence);
        let changed = attempt.changed_outcome(slot.status.last_tcp.replace(attempt));
        drop(state);
        self.connections.record(
            start,
            target.to_string(),
            Transport::Tcp,
            evidence.path,
            attempt.result,
        );
        if changed {
            self.notify_change();
        }
        true
    }
    /// Never send a VPN destination outside the tunnel on the same port
    /// (including during a policy reload or with a protocol-specific ACL).
    pub fn unclaimed(&self, target: &Target) -> bool {
        self.unclaimed_for(target, Transport::Tcp, false)
    }

    /// During a policy transition, a stale full plan must still fail closed.
    /// Only a confirmed physical LAN exception can override either exit guard.
    pub fn unclaimed_for(&self, target: &Target, transport: Transport, exit_guard: bool) -> bool {
        let lookup = GrantLookup::new(target);
        let state = self.state.lock().unwrap();
        !state.shutting_down
            && !state.controller_late(SystemTime::now())
            && state.router.decide(None, target).owners.is_empty()
            // A MATCH, a rule set or a compound rule cannot be represented
            // by a split-route hint. Do not let plain UDP or an existing
            // direct TCP relay bypass such a policy while it is active.
            && !state.relevant(lookup).any(|(&id, slot)| state.claimed_by(id, slot, lookup))
            && ((!exit_guard && state.egress_for(target).is_none()) || state.candidates(None, target, transport).1)
    }
    async fn open_at(
        &self,
        bound: Option<Uuid>,
        target: &Target,
        mode: DialMode,
        evidence: &mut DialEvidence,
        transport: Transport,
    ) -> Result<Option<RegisteredFlow>> {
        let expected = match mode {
            DialMode::Verify(session, revision) => Some((session, revision)),
            _ => None,
        };
        let path = &mut evidence.path;
        if !target.valid() {
            return Err(Fault::InvalidTarget);
        }
        let start = Instant::now();
        let unified = bound.is_none();
        struct Pending {
            flow: Flow,
            protocol: Protocol,
            session: SessionId,
            epoch: u64,
            revision: u64,
            tag: u64,
        }
        let mut register = |resume: Option<(SessionId, u64)>| -> Result<Option<Pending>> {
            // Selection, version check, registration and wire ordering are one operation.
            let mut state = self.state.lock().unwrap();
            if state.shutting_down || state.controller_late(SystemTime::now()) {
                return Err(Fault::ProfileOffline);
            }
            if let DialMode::FileTransfer(Some(required)) = mode
                && !state.file_owners(target).contains(&required)
            {
                path.route = ConnectionRoute::Blocked;
                return Err(Fault::Stale);
            }
            let Some(id) = state.open_owner(bound, target, &mut path.route, transport)? else {
                if resume.is_some() || matches!(mode, DialMode::FileTransfer(Some(_))) {
                    return Err(Fault::Stale);
                }
                if let DialMode::FileTransfer(None) = mode {
                    let lookup = GrantLookup::new(target);
                    if state.relevant(lookup).any(|(_, slot)| {
                        slot.status
                            .snapshot
                            .as_ref()
                            .is_some_and(|s| lookup.managed_name(&s.resources))
                    }) {
                        return Err(Fault::AccessDenied);
                    }
                }
                return state.unowned_fault(target, transport).map_or(Ok(None), Err);
            };
            let State {
                profiles,
                sessions,
                router,
                vpn_flow_limit,
                ..
            } = &mut *state;
            let profile = profiles.get(&id).ok_or(Fault::ProfileOffline)?;
            let s = sessions.get_mut(&id).ok_or(Fault::ProfileOffline)?;
            let rev = s.authorize_for(target, transport)?;
            // After a review, use the latest publication of the very same
            // session, with a fresh route and authorization decision.
            if resume.is_some_and(|key| key != (s.status.id, s.refresh_epoch))
                || (resume.is_none() && expected.is_some_and(|key| key != (s.status.id, rev)))
            {
                return Err(Fault::Stale);
            }
            // Even a short foreground attempt between ticks restarts idle time.
            s.idle.cancel_check();
            let binding = if let Some(clash) = &s.status.clash {
                let hit = router.explain_egress(id, target, transport, clash);
                if let ConnectionRoute::Egress { rule_index, .. } = &mut path.route {
                    *rule_index = hit.rule.as_ref().map(|rule| rule.index);
                }
                hit.into_override()?
            } else {
                None
            };
            // All host opens register under this state lock. Apply a changed
            // limit only to new flows, after ownership has been decided. A
            // busy enterprise VPN must never fall through to the exit.
            let limit = vpn_flow_limit.unwrap_or_else(Settings::default_vpn_flow_limit);
            if !profile.protocol.is_egress()
                && s.mux
                    .as_ref()
                    .is_some_and(|mux| mux.count() >= usize::from(limit.get()))
            {
                return Err(Fault::Busy);
            }
            let flow = if transport == Transport::Udp {
                s.register_udp(target, rev, binding)?
            } else {
                s.register_flow(
                    profile,
                    target,
                    rev,
                    self.certificate_prompts,
                    TcpPurpose::Relay,
                    binding,
                )?
            };
            let tag = s.path_history.tag(target, unified, transport);
            Ok(Some(Pending {
                flow,
                protocol: profile.protocol,
                session: s.status.id,
                epoch: s.refresh_epoch,
                revision: rev,
                tag,
            }))
        };
        let Some(mut pending) = register(None)? else {
            return Ok(None);
        };
        let (session, epoch, tag) = (pending.session, pending.epoch, pending.tag);
        let result = async {
            // A DNS tunnel and the application tunnel can have distinct peers.
            // Do not keep cycling if a certificate changes while being reviewed.
            let mut reviewed = Vec::new();
            let mut retried = false;
            let mut deadline = start + mux::OPEN_TIMEOUT;
            loop {
                let outcome = tokio::time::timeout_at(deadline, pending.flow.opened())
                    .await
                    .map_err(|_| Fault::Timeout)?;
                path.clash = pending.flow.take_clash().map(Arc::from);
                match outcome {
                    Ok(None) => {
                        return Ok(RegisteredFlow {
                            flow: pending.flow,
                            protocol: pending.protocol,
                            profile: session.profile,
                        });
                    }
                    Ok(Some(cert)) => {
                        drop(pending.flow);
                        if reviewed.len() >= 2 || reviewed.contains(&cert.endpoint) {
                            return Err(Fault::NodeChanged);
                        }
                        reviewed.push(cert.endpoint.clone());
                        self.review_node(session, *cert).await?;
                        deadline = Instant::now() + mux::OPEN_TIMEOUT;
                    }
                    // A periodic read fences dials before any application bytes
                    // have been relayed. Keep the slot bounded while waiting for
                    // publication, then reselect and authorize just once. Never
                    // retry a diagnostic, an accepted stream or another session.
                    Err(Fault::Stale) if expected.is_none() && !retried => {
                        retried = true;
                        let mut changes = self.subscribe();
                        while self.scoped(session, |s| {
                            if s.refresh_epoch != epoch {
                                return Err(Fault::Stale);
                            }
                            Ok(s.authorize_for(target, transport)? <= pending.revision)
                        })? {
                            tokio::time::timeout_at(deadline, changes.changed())
                                .await
                                .map_err(|_| Fault::Timeout)?
                                .map_err(|_| Fault::ProcessLost)?;
                        }
                        drop(pending.flow);
                    }
                    Err(e) => return Err(e),
                }
                if Instant::now() >= deadline {
                    return Err(Fault::Timeout);
                }
                pending = register(Some((session, epoch)))?.ok_or(Fault::Stale)?;
            }
        }
        .await;
        let changed = self.scoped(session, |s| {
            // An Opened already in the pipe must not release a new stream
            // after the power/network event that fenced its authorization.
            if s.refresh_epoch != epoch || s.status.phase != Phase::Ready {
                return Err(Fault::Stale);
            }
            // Manual verification has its own result. Do not let it hide the
            // outcome of the browser connection the user is investigating.
            if expected.is_some() || s.mux.is_none() {
                return Ok(false);
            }
            let attempt = PathAttempt {
                when: Instant::now(),
                elapsed: start.elapsed(),
                result: result.as_ref().map(|_| ()).map_err(|e| *e),
                unified,
            };
            // Keep exact per-target diagnostics even when a burst of
            // successful dials has no new state for the controller.
            if transport == Transport::Udp && result.is_ok() {
                evidence.udp_failure = Some(Arc::new(OnceLock::new()));
            }
            s.path_history.record(tag, attempt, evidence);
            Ok(transport == Transport::Tcp
                && attempt.changed_outcome(s.status.last_tcp.replace(attempt)))
        });
        match changed {
            Ok(true) => self.notify_change(),
            Err(error) => {
                evidence.path.clash = None;
                if result.is_ok() {
                    return Err(error);
                }
            }
            _ => {}
        }
        result.map(Some)
    }
    pub fn connect(&self, profile: Uuid, password: Secret) -> Result<SessionId> {
        self.connect_with_session(profile, password, None)
    }

    pub fn connect_with_session(
        &self,
        profile: Uuid,
        password: Secret,
        resume: Option<Secret>,
    ) -> Result<SessionId> {
        self.connect_approved(profile, password, resume, None)
    }
    pub fn connect_approved(
        &self,
        profile: Uuid,
        password: Secret,
        resume: Option<Secret>,
        approved: Option<&GatewayCertificate>,
    ) -> Result<SessionId> {
        let (tx, rx) = watch::channel(false);
        let cancel = CancellationToken::new();
        let id = self.id(profile);
        let cfg = {
            let mut st = self.state.lock().unwrap();
            if st.shutting_down {
                return Err(Fault::Cancelled);
            }
            if st
                .sessions
                .get(&profile)
                .is_some_and(|s| s.status.phase.active() || !*s.finished.borrow())
                || st
                    .sessions
                    .values()
                    .filter(|s| s.status.phase.active())
                    .count()
                    >= MAX_SESSIONS
            {
                return Err(Fault::Busy);
            }
            let cfg = st
                .profiles
                .get(&profile)
                .ok_or(Fault::InvalidProfile)?
                .clone();
            if cfg.protocol.is_egress()
                && st.sessions.iter().any(|(other, s)| {
                    st.profiles
                        .get(other)
                        .is_some_and(|p| p.protocol.is_egress())
                        && (s.status.phase.active() || !*s.finished.borrow())
                })
            {
                return Err(Fault::Busy);
            }
            let cfg = match approved {
                Some(pin) if pin.not_after > now() && resume.is_none() => {
                    pin.confirmed_profile(&cfg)?
                }
                Some(_) => return Err(Fault::Stale),
                None => cfg,
            };
            cfg.validate_login()?;
            if (cfg.protocol.is_demo() != password.expose().is_empty() && resume.is_none())
                || resume.as_ref().is_some_and(|s| {
                    !cfg.auto_connect
                        || !cfg.protocol.plugin().capabilities.resume
                        || s.expose().len() > 65536
                })
                || password.expose().len() > 4096
            {
                return Err(Fault::Authentication);
            }
            st.sessions.insert(
                profile,
                Slot {
                    confirmed_profile: approved.map(|_| cfg.clone()),
                    pending_resume: resume,
                    allow_save: cfg.auto_connect && cfg.protocol.plugin().capabilities.resume,
                    ..Slot::new(id, cancel.clone(), rx)
                },
            );
            cfg
        };
        self.notify_change();
        let engine = self.clone();
        tokio::spawn(async move {
            let result = engine.run(id, cfg, password, cancel.clone()).await;
            let mut st = engine.state.lock().unwrap();
            let mut published = false;
            if let Some(s) = st.sessions.get_mut(&profile)
                && s.lifecycle == id.boot
            {
                published = s.status.snapshot.is_some();
                s.revoke();
                s.status.pid = None;
                if cancel.is_cancelled() {
                    s.status.phase = Phase::Offline;
                    s.status.error = None;
                } else {
                    let err = result.err().unwrap_or(Fault::ProcessLost);
                    s.status.error = Some(err);
                    s.status.phase = terminal_phase(err);
                }
            }
            // Publish completion under the same lock as the terminal phase.
            // Otherwise a concurrent disconnect can put an exited session
            // back into Stopping, leaving its next connect permanently busy.
            let _ = tx.send(true);
            if published {
                engine.reindex(st);
            } else {
                drop(st);
            }
            engine.notify_change();
        });
        Ok(id)
    }
    fn id(&self, profile: Uuid) -> SessionId {
        SessionId {
            profile,
            generation: self.generation.fetch_add(1, Ordering::Relaxed) + 1,
            boot: Uuid::new_v4(),
        }
    }
    async fn run(
        &self,
        mut id: SessionId,
        mut cfg: Profile,
        mut password: Secret,
        cancel: CancellationToken,
    ) -> Result<()> {
        loop {
            if cancel.is_cancelled() {
                return Err(Fault::Cancelled);
            }
            let mut ready = false;
            let err = self
                .once(id, &cfg, password, &cancel, &mut ready)
                .await
                .err()
                .unwrap_or(Fault::ProcessLost);
            (id, password) = self.reconnect(id, &mut cfg, ready, err, &cancel).await?;
        }
    }
    async fn once(
        &self,
        id: SessionId,
        cfg: &Profile,
        password: Secret,
        cancel: &CancellationToken,
        ready: &mut bool,
    ) -> Result<()> {
        let (mut child, plugin, ipc) = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(Fault::Cancelled),
            result = self.launch(id, cfg.protocol) => result?,
        };
        let pid = child.id();
        let mut stdin = child.stdin.take().ok_or(Fault::ProcessLost)?;
        let mut stdout = child.stdout.take().ok_or(Fault::ProcessLost)?;
        let defaults = {
            let state = self.state.lock().unwrap();
            state.clash_defaults.get(&id.profile).cloned()
        };
        let init = self.with_policy(id, |_, routes, _, _| {
            if !ipc.clash_config()
                && (defaults.is_some()
                    || routes
                        .iter()
                        .any(|r| matches!(r.pattern, Pattern::Network6(_))))
            {
                return Err(Fault::PluginVersion);
            }
            Ok(if let Some(defaults) = defaults {
                Message::InitClash {
                    profile: cfg.clone(),
                    routes: routes.to_vec(),
                    defaults,
                }
            } else if routes.is_empty() {
                Message::Init(cfg.clone())
            } else {
                Message::InitWithRoutes(cfg.clone(), routes.to_vec())
            })
        })?;
        let initialized = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(Fault::Cancelled),
            res = plugin::initialize(ipc, init, &mut stdin, &mut stdout) => res,
        };
        if let Err(error) = initialized {
            let _ = child.kill().await;
            return Err(error);
        }
        let parts = if let (Some(source), Some(read)) =
            (cfg.clash_source(), self.clash_cache_source.clone())
        {
            if !ipc.clash_cache() {
                return Err(Fault::PluginVersion);
            }
            let profile = cfg.clone();
            let load = tokio::task::spawn_blocking(move || {
                let cache = read(&profile)?;
                if cache.source() != source {
                    return Err(Fault::Stale);
                }
                Ok(cache.parts().collect::<Vec<_>>())
            });
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(Fault::Cancelled),
                result = timeout(Duration::from_secs(30), load) =>
                    result.map_err(|_| Fault::Timeout)?.map_err(|_| Fault::Storage)??,
            }
        } else {
            Vec::new()
        };
        let out = Outbox::start(ipc, stdin);
        let mut input = FrameReader::new(ipc, stdout);
        let mux = Mux::new(out.clone());
        let setup = self
            .with_login_slot(id, cancel, |s| {
                let interactive = self.certificate_prompts
                    && !cfg.protocol.is_demo()
                    && cfg.certificate.is_none()
                    && s.status.attempts == 0;
                s.mux = Some(mux.clone());
                s.datagrams = ipc.datagrams();
                s.clash_egress = ipc.clash_egress();
                s.clash_recheck = cfg.protocol == Protocol::Mihomo && ipc.clash_cache();
                for part in parts {
                    out.send(part)?;
                }
                s.status.pid = pid;
                s.status.plugin_version = Some(PluginBuild {
                    version: plugin.version,
                    ipc: ipc.version(),
                });
                out.send(if let Some(material) = s.pending_resume.take() {
                    Message::ResumeLogin {
                        material,
                        password,
                        review: interactive,
                    }
                } else if interactive {
                    Message::AuthenticateWithReview(password)
                } else {
                    Message::Authenticate(password)
                })
            })
            .await;
        if let Err(error) = setup {
            let _ = child.kill().await;
            return Err(error);
        }
        self.notify_change();
        let mut last = Instant::now();
        let mut checked = last;
        let mut timer = interval(Duration::from_secs(2));
        timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
        timer.tick().await;
        let mut archive = ClashCacheReader::default();
        // A network change can supersede the publication already in the
        // pipe. The plugin only sends an archive on replacement. Wait for the
        // next accepted snapshot of this session, or a newer replacement.
        let mut pending_cache = None;
        let result = loop {
            tokio::select! {
                biased;
                _=cancel.cancelled()=>break Err(Fault::Cancelled),
                _=timer.tick()=>{
                    let now = Instant::now();
                    // On platforms where Instant advances in sleep, the
                    // supervisor and child were both unable to exchange pings.
                    if now.duration_since(checked)>Duration::from_secs(10) {
                        last=now;
                    } else if now.duration_since(last)>Duration::from_secs(12) {
                        break Err(Fault::ProcessLost);
                    }
                    checked=now;
                    if out.send(Message::Ping).is_err() {break Err(Fault::ProcessLost);}
                    if *ready { self.tick_idle(id, now); }
                },
                msg=input.recv()=>{
                    let msg=match msg {
                        Ok(msg)=>msg,
                        Err(Fault::Protocol|Fault::Stale)=>break Err(Fault::Protocol),
                        _=>break Err(Fault::ProcessLost),
                    };
                    let msg = match msg {
                        Message::Notice(notice) => match notice.decode() {
                            Ok(Some(Diagnostic::DerpRetry(retry))) => Message::DerpRetry(retry),
                            Ok(Some(Diagnostic::ATrustTcp(reports))) => {
                                if cfg.protocol != Protocol::ATrust || !*ready {
                                    break Err(Fault::Protocol);
                                }
                                let batch = Arc::from(reports);
                                if self.scoped(id, |slot| {
                                    slot.status.atrust_tcp = Some(batch);
                                    Ok(())
                                }).is_ok() {
                                    self.notify_change();
                                }
                                // Diagnostics never stand in for a Pong.
                                continue;
                            }
                            // Unknown diagnostics cannot count as a heartbeat.
                            Ok(None) => continue,
                            Err(error) => break Err(error),
                        },
                        other => other,
                    };
                    last=Instant::now();
                    match msg {
                        // A local lease change or rekey can also require a login.
                        // Only a plugin with evidence of logout may report one.
                        Message::Failure(reason)=>{
                            if let Fault::Subscription(failure)=reason && failure.denied()
                                && let Some(source)=cfg.clash_source() {
                                let _=self.scoped(id, |s|{
                                    if !s.credentials_revoked {
                                        s.clash_update=Some(ClashUpdate::Revoked(source));
                                    }
                                    Ok(())
                                });
                            }
                            break Err(if *ready { reason } else { reason.login_fault() })
                        },
                        Message::Stopped=>break Err(Fault::ProcessLost),
                        Message::Pong=>{},
                        Message::ClashCachePart(part) if cfg.protocol == Protocol::Mihomo && ipc.clash_cache()=>{
                            if let Err(e)=archive.push(part){break Err(e)}
                        },
                        Message::Stream{flow,signal}=>if let Err(e)=mux.dispatch(flow,signal){break Err(e)},
                        msg=>{
                            let published=matches!(msg,Message::Publish(..) | Message::ClashPublish { .. } | Message::ClashPolicy { snapshot: Some(_), .. });
                            if matches!(msg, Message::ClashPolicy {snapshot:Some(_),..}) {
                                let Some(source) = cfg.clash_source() else {break Err(Fault::Protocol)};
                                match archive.finish(source) {
                                    Ok(Some(cache))=>pending_cache=Some(cache),
                                    Ok(None)=>{},
                                    Err(e)=>break Err(e),
                                }
                            }
                            if let Err(e)=self.event_with_cache(id,msg,&mut pending_cache){break Err(e)}
                            if published && !*ready {
                                *ready=self.status(id.profile).is_some_and(|s|s.id == id && s.phase == Phase::Ready);
                            }
                        },
                    }
                }
                _=out.failed()=>break Err(Fault::ProcessLost),
            }
        };
        let _ = self.scoped(id, |s| {
            s.revoke();
            s.status.phase = Phase::Degraded;
            Ok(())
        });
        self.notify_change();
        mux.close();
        let _ = out.send(Message::Stop);
        let cleanup = async {
            // Keep draining the private pipe while the child logs out. A full
            // stdout must not prevent it from processing Stop or exiting.
            tokio::select! {
                _ = child.wait() => {}
                _ = async { while input.recv().await.is_ok() {} } => { let _ = child.wait().await; }
            }
        };
        if timeout(CLEANUP, cleanup).await.is_err() {
            let _ = child.kill().await;
        }
        result
    }
    #[cfg(test)]
    fn event(&self, id: SessionId, msg: Message) -> Result<()> {
        self.event_with_cache(id, msg, &mut None)
    }
    fn event_with_cache(
        &self,
        id: SessionId,
        msg: Message,
        cache: &mut Option<ClashCache>,
    ) -> Result<()> {
        let msg = match msg {
            Message::ClashPolicy {
                snapshot: Some(snapshot),
                mut state,
                catalog,
            } => {
                state.catalog = Some(catalog);
                Message::ClashPublish { snapshot, state }
            }
            other => other,
        };
        let (mut msg, clash) = match msg {
            Message::ClashPublish { snapshot, state } => {
                if !state.valid()
                    || self
                        .state
                        .lock()
                        .unwrap()
                        .profiles
                        .get(&id.profile)
                        .is_none_or(|p| p.protocol != Protocol::Mihomo)
                {
                    return Err(Fault::Protocol);
                }
                (
                    Message::Publish(snapshot, None, None),
                    Some(Arc::new(state)),
                )
            }
            msg => (msg, None),
        };
        if let Message::Publish(snapshot, _, _) = &mut msg {
            // Validation, comparison and building the per-session lookup can
            // walk thousands of rules. Only borrow immutable data here. The
            // publication below still checks identity, epoch and permission
            // against current state under the registration lock.
            let previous = self.scoped(id, |s| Ok(s.status.snapshot.clone()))?;
            snapshot.validate()?;
            if let Some(old) = previous
                && old.resources == snapshot.resources
            {
                snapshot.resources = old.resources.clone();
            }
            snapshot.resources.prepare_lookup();
        }
        if let Message::Challenge(q) = &msg
            && (q.kind.confirmation().is_some()
                || matches!(q.kind, ChallengeKind::ATrustReplace(_)))
        {
            let state = self.state.lock().unwrap();
            if !q.image.is_empty()
                || state
                    .profiles
                    .get(&id.profile)
                    .ok_or(Fault::Stale)?
                    .protocol
                    != Protocol::ATrust
            {
                return Err(Fault::Protocol);
            }
        }
        if let Message::DerpRetry(retry) = &msg {
            let state = self.state.lock().unwrap();
            let profile = state.profiles.get(&id.profile).ok_or(Fault::Stale)?;
            if profile.protocol != Protocol::Tailscale || retry.is_some_and(|r| !r.valid()) {
                return Err(Fault::Protocol);
            }
        }
        if let Message::Challenge(Challenge {
            kind: ChallengeKind::Certificate(cert),
            image,
            ..
        }) = &msg
        {
            let state = self.state.lock().unwrap();
            let profile = state.profiles.get(&id.profile).ok_or(Fault::Stale)?;
            if !self.certificate_prompts
                || !image.is_empty()
                || cert.not_after <= now()
                || cert.confirmed_profile(profile).is_err()
            {
                return Err(Fault::Protocol);
            }
        }
        self.with_policy(id, |s, routes, idle, suspended| {
            match msg {
                Message::DerpRetry(retry)
                    if matches!(s.status.phase, Phase::Ready | Phase::Preparing) =>
                {
                    s.status.derp_retry = retry;
                }
                Message::Phase(phase @ (Phase::Authenticating | Phase::Preparing)) => {
                    if s.status.snapshot.is_some() {
                        return Err(Fault::Protocol);
                    }
                    s.status.authenticated = phase == Phase::Preparing;
                    s.status.phase = phase;
                }
                Message::Challenge(q) if s.status.phase == Phase::Authenticating => {
                    if matches!(q.kind, ChallengeKind::Certificate(_))
                        && (s.confirmed_profile.is_some()
                            || s.status.attempts != 0
                            || s.status.authenticated)
                    {
                        return Err(Fault::Protocol);
                    }
                    if q.id.is_nil() || q.expires_at <= now() || q.expires_at > now() + CODE_TTL + 2
                    {
                        return Err(Fault::Expired);
                    }
                    if let ChallengeKind::LoginRealm(realms) = &q.kind
                        && (!q.image.is_empty()
                            || !(2..=LoginRealm::MAX_CHOICES).contains(&realms.len())
                            || !realms.iter().all(LoginRealm::valid))
                    {
                        return Err(Fault::Protocol);
                    }
                    s.status.phase = Phase::Waiting;
                    s.status.challenge = Some(Arc::new(q));
                }
                Message::SessionExpired(terminal) => {
                    if !matches!(
                        s.status.phase,
                        Phase::Authenticating | Phase::Preparing | Phase::Ready
                    ) || terminal
                        .as_ref()
                        .is_some_and(|v| !(1..=65536).contains(&v.expose().len()))
                    {
                        return Err(Fault::Protocol);
                    }
                    if s.status.snapshot.is_some() {
                        s.revoke();
                        s.status.phase = Phase::Degraded;
                    }
                    if s.allow_save {
                        s.saved_session = Some(SessionUpdate::Expired(terminal));
                    }
                }
                Message::Publish(snapshot, material, path) => {
                    if snapshot.refresh_epoch < s.refresh_epoch {
                        // An older heartbeat can already have a higher resource
                        // revision when a sleep or network change is detected.
                        return Ok(());
                    }
                    if snapshot.refresh_epoch > s.refresh_epoch {
                        return Err(Fault::Protocol);
                    }
                    if s.status
                        .snapshot
                        .as_ref()
                        .is_some_and(|old| old.revision >= snapshot.revision)
                    {
                        return Ok(());
                    }
                    if !matches!(s.status.phase, Phase::Preparing | Phase::Ready) {
                        return Err(Fault::Protocol);
                    }
                    if std::mem::take(&mut s.refresh_after_login) || suspended {
                        return s.request_refresh(routes, suspended);
                    }
                    let manual: HashSet<_> = routes.iter().collect();
                    if snapshot
                        .resources
                        .iter()
                        .any(|r| !approved_manual(r, &manual))
                    {
                        return Err(Fault::Protocol);
                    }
                    if let Some(m) = &s.mux {
                        m.retain_for(|t, transport| {
                            if clash.is_some() {
                                t.clash_destination()
                            } else {
                                snapshot.resources.allows_for(t, transport)
                            }
                        });
                    }
                    if let Some(value) = material {
                        if !(1..=65536).contains(&value.expose().len()) {
                            return Err(Fault::Protocol);
                        }
                        if s.allow_save {
                            s.saved_session = Some(SessionUpdate::Active(value));
                        }
                    }
                    if let Some(cache) = cache.take()
                        && !s.credentials_revoked
                    {
                        let base = cache.editor_state(clash.as_deref().ok_or(Fault::Protocol)?)?;
                        s.clash_update = Some(ClashUpdate::Policy(base, cache));
                    }
                    s.status.login_path = path;
                    s.status.clash = clash;
                    s.status.last_grants =
                        snapshot.resources.iter().filter(|r| !r.dns_only()).count();
                    s.status.snapshot = Some(Arc::new(snapshot));
                    s.status.synced_at = Some(now());
                    s.status.phase = Phase::Ready;
                    s.status.since.get_or_insert_with(Instant::now);
                    s.sync_idle(idle);
                    s.status.error = None;
                }
                _ => return Err(Fault::Protocol),
            }
            Ok(())
        })?;
        self.notify_change();
        Ok(())
    }
    fn begin_disconnect(&self, profile: Uuid) -> Option<watch::Receiver<bool>> {
        let done = {
            let mut st = self.state.lock().unwrap();
            let s = st.sessions.get_mut(&profile)?;
            // Batch stops and exit switches also visit old slots. Keep a
            // terminal authentication failure until a new login supersedes it.
            if !s.status.phase.active() && *s.finished.borrow() {
                return Some(s.finished.clone());
            }
            let published = s.status.snapshot.is_some();
            s.stop();
            let done = s.finished.clone();
            if published {
                self.reindex(st);
            }
            done
        };
        self.notify_change();
        Some(done)
    }
    /// Cancel only the login prompt the user actually saw. A delayed click
    /// must not tear down a new challenge or a replacement session.
    pub fn cancel_challenge(&self, id: SessionId, challenge: Uuid) -> Result<()> {
        self.scoped(id, |s| {
            if s.status.phase != Phase::Waiting
                || s.status
                    .challenge
                    .as_ref()
                    .is_none_or(|q| q.id != challenge)
            {
                return Err(Fault::Stale);
            }
            s.stop();
            Ok(())
        })?;
        self.notify_change();
        Ok(())
    }
    pub fn request_disconnect(&self, profile: Uuid) {
        let _ = self.begin_disconnect(profile);
    }
    pub async fn disconnect(&self, profile: Uuid) {
        if let Some(mut done) = self.begin_disconnect(profile) {
            let _ = done.wait_for(|v| *v).await;
        }
    }
    pub async fn shutdown(&self) {
        let ids = {
            let mut st = self.state.lock().unwrap();
            st.shutting_down = true;
            st.sessions.keys().copied().collect::<Vec<_>>()
        };
        self.disconnect_many(ids).await;
    }
    /// Revoke synchronously so callers can publish Stopping before waiting.
    pub fn disconnect_many<I: IntoIterator<Item = Uuid>>(
        &self,
        ids: I,
    ) -> impl Future<Output = ()> + use<I> {
        let pending: Vec<_> = ids
            .into_iter()
            .filter_map(|id| self.begin_disconnect(id))
            .collect();
        async move {
            for mut done in pending {
                let _ = done.wait_for(|v| *v).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn switching_revokes_before_waiting_and_keeps_finished_errors_visible() {
        let engine = Engine::new(&Settings::default()).unwrap();
        let (closed, waiting) = watch::channel(false);
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let mut active = Slot::new(engine.id(a), CancellationToken::new(), waiting);
        active.status.phase = Phase::Ready;
        let mut failed = Slot::new(
            engine.id(b),
            CancellationToken::new(),
            watch::channel(true).1,
        );
        failed.status.phase = Phase::Reauthenticate;
        failed.status.error = Some(Fault::Authentication);
        engine
            .state
            .lock()
            .unwrap()
            .sessions
            .extend([(a, active), (b, failed)]);
        let pending = engine.disconnect_many([a, b]);
        assert_eq!(engine.status(a).unwrap().phase, Phase::Stopping);
        assert_eq!(engine.status(b).unwrap().error, Some(Fault::Authentication));
        closed.send(true).unwrap();
        pending.await;
    }

    #[test]
    fn a_superseded_clash_refresh_waits_for_revalidation_before_saving() {
        let source = Uuid::new_v4();
        let profile = Profile {
            protocol: Protocol::Mihomo,
            gateway: "https://cache.test".into(),
            options: ConnectionOptions::Mihomo {
                subscription: source,
            },
            ..Profile::demo(false)
        };
        let id = profile.id;
        let engine = Engine::new(&Settings {
            profiles: vec![profile],
            ..Default::default()
        })
        .unwrap();
        let session = engine.id(id);
        let mut slot = Slot::new(session, CancellationToken::new(), watch::channel(false).1);
        slot.refresh_epoch = 2;
        slot.status.phase = Phase::Preparing;
        engine.state.lock().unwrap().sessions.insert(id, slot);
        let message = |revision, refresh_epoch| Message::ClashPolicy {
            state: ClashState {
                mode: ClashMode::Direct,
                rules: 1,
                nodes: 1,
                limited: false,
                groups: Vec::new(),
                warning: None,
                catalog: None,
            },
            snapshot: Some(Snapshot {
                revision,
                refresh_epoch,
                resources: Vec::new().into(),
            }),
            catalog: Arc::new(ClashCatalog::default()),
        };
        let archive =
            || Some(ClashCache::new(source, 6, ClashMode::Rule, vec![], b"fixture").unwrap());
        let mut pending = archive();
        engine
            .event_with_cache(session, message(1, 1), &mut pending)
            .unwrap();
        assert!(engine.take_clash_update(session).is_none());
        assert!(pending.is_some());
        engine
            .event_with_cache(session, message(2, 2), &mut pending)
            .unwrap();
        assert!(pending.is_none());
        assert!(
            matches!(engine.take_clash_update(session),Some(ClashUpdate::Policy(state,cache)) if state.mode==ClashMode::Rule && cache.source()==source)
        );
        engine.stop_saving_session(id);
        engine
            .event_with_cache(session, message(3, 2), &mut archive())
            .unwrap();
        assert!(engine.take_clash_update(session).is_none());
    }

    #[test]
    fn late_udp_failure_is_specific_to_its_association() {
        let mut history = PathHistory::default();
        let target = Target::new("test.example", 443).unwrap();
        let tag = history.tag(&target, true, Transport::Udp);
        let attempt = PathAttempt {
            when: Instant::now(),
            elapsed: Duration::ZERO,
            result: Ok(()),
            unified: true,
        };
        let record = |history: &mut PathHistory| {
            let failure = Arc::new(OnceLock::new());
            history.record(
                tag,
                attempt,
                &DialEvidence {
                    udp_failure: Some(failure.clone()),
                    ..Default::default()
                },
            );
            failure
        };
        let old = record(&mut history);
        let current = record(&mut history);
        old.set(Fault::Network).unwrap();
        let read = || {
            history
                .get(&target, true, Transport::Udp)
                .unwrap()
                .outcome()
                .result
        };
        assert_eq!(read(), Ok(()));
        current.set(Fault::AccessDenied).unwrap();
        assert_eq!(read(), Err(Fault::AccessDenied));
        assert!(history.get(&target, false, Transport::Udp).is_none());
        assert!(history.get(&target, true, Transport::Tcp).is_none());
    }

    #[test]
    fn tcp_notice_distinguishes_error_and_entrance_changes_from_elapsed_time() {
        let ok = PathAttempt {
            when: Instant::now(),
            elapsed: Duration::ZERO,
            result: Ok(()),
            unified: false,
        };
        let later = PathAttempt {
            when: ok.when + Duration::from_secs(1),
            elapsed: Duration::from_millis(15),
            ..ok
        };
        assert!(ok.changed_outcome(None));
        assert!(!later.changed_outcome(Some(ok)));
        assert!(
            PathAttempt {
                unified: true,
                ..later
            }
            .changed_outcome(Some(ok))
        );
        let timeout = PathAttempt {
            result: Err(Fault::Timeout),
            ..later
        };
        assert!(timeout.changed_outcome(Some(ok)));
        assert!(!timeout.changed_outcome(Some(timeout)));
        assert!(
            PathAttempt {
                result: Err(Fault::Network),
                ..later
            }
            .changed_outcome(Some(timeout))
        );
        assert!(ok.changed_outcome(Some(timeout)));
    }

    #[test]
    fn routing_snapshot_changes_only_on_install_and_old_readers_keep_their_rules() {
        let profiles = vec![Profile::demo(false), Profile::demo(true)];
        let (a, b) = (profiles[0].id, profiles[1].id);
        let mut config = Settings {
            profiles,
            rules: vec![Rule {
                profile: a,
                id: Uuid::new_v4(),
                pattern: Pattern::parse("db.lab.test").unwrap(),
                port: Some(443),
                kind: RuleKind::Preferred { last: 443 },
            }],
            ..Default::default()
        };
        let engine = Engine::new(&config).unwrap();
        let old = engine.routing_snapshot().2;
        config.rules[0].profile = b;
        let ready = Engine::prepare(&config).unwrap();
        assert!(Arc::ptr_eq(&old, &engine.routing_snapshot().2));
        engine.configure_prepared(&ready).unwrap();
        let current = engine.routing_snapshot().2;
        let dest = Target::new("db.lab.test", 443).unwrap();
        assert_eq!(old.decide_live(None, &dest, vec![a, b]).owner(), Ok(a));
        assert_eq!(current.decide_live(None, &dest, vec![a, b]).owner(), Ok(b));
        config.rules[0].port = Some(0);
        assert!(matches!(
            Engine::prepare(&config),
            Err(Fault::InvalidTarget)
        ));
        assert!(Arc::ptr_eq(&current, &engine.routing_snapshot().2));
    }

    #[tokio::test]
    async fn terminal_status_and_finished_signal_are_published_together() {
        use std::{
            sync::atomic::AtomicBool,
            task::{Context, Wake, Waker},
        };

        // Observe the exact notification, before the session task can run
        // another instruction. A polling loop would miss this race.
        struct Probe(watch::Receiver<bool>, AtomicBool);
        impl Wake for Probe {
            fn wake(self: Arc<Self>) {
                self.1.store(*self.0.borrow(), Ordering::Relaxed);
            }
        }

        let profile = Profile::demo(false);
        let id = profile.id;
        let engine = Engine::new(&Settings {
            profiles: vec![profile],
            ..Default::default()
        })
        .unwrap();
        // On this single-thread runtime cancellation wins before any launch.
        engine.connect(id, Secret::new("")).unwrap();
        let mut done = engine.begin_disconnect(id).unwrap();
        let probe = Arc::new(Probe(done.clone(), AtomicBool::new(false)));
        let waker = Waker::from(probe.clone());
        let mut notices = engine.subscribe();
        let mut notification = std::pin::pin!(notices.changed());
        assert!(
            notification
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        done.wait_for(|ready| *ready).await.unwrap();
        assert!(probe.1.load(Ordering::Relaxed));
        assert_eq!(engine.status(id).unwrap().phase, Phase::Offline);
        engine.connect(id, Secret::new("")).unwrap();
        engine.disconnect(id).await;
    }

    #[tokio::test]
    async fn only_pagagateway_returns_a_credit_before_the_rest_of_a_blocked_batch() {
        use std::sync::atomic::Ordering;
        use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

        let engine = Engine::new(&Settings::default()).unwrap();
        let target = Target::new("echo.lab.test", 443).unwrap();
        for &protocol in Protocol::SUPPORTED {
            let profile = Profile {
                protocol,
                ..Profile::demo(false)
            };
            let id = engine.id(profile.id);
            let mux = Mux::new(Outbox::start(IpcSession::legacy(id), tokio::io::sink()));
            let mut slot = Slot::new(id, CancellationToken::new(), watch::channel(false).1);
            slot.mux = Some(mux.clone());
            let mut flow = slot
                .register_flow(&profile, &target, 1, false, TcpPurpose::Relay, None)
                .unwrap();
            mux.dispatch(1, Signal::Opened).unwrap();
            assert!(flow.opened().await.unwrap().is_none());
            for byte in 1..=4 {
                mux.dispatch(1, Signal::Data(vec![byte])).unwrap();
            }
            mux.dispatch(1, Signal::Fin).unwrap();
            let (stream, mut peer) = duplex(1);
            let relay = tokio::spawn(flow.relay(stream));
            timeout(Duration::from_secs(2), async {
                assert_eq!(peer.read_u8().await.unwrap(), 1);
                // At least two blocks still don't fit. A batched receiver
                // cannot have finished and acknowledged the first group.
                let received = mux.stats.received.load(Ordering::Relaxed);
                assert_eq!(
                    received,
                    u64::from(protocol == Protocol::PagaGateway),
                    "{protocol:?}"
                );
                peer.shutdown().await.unwrap();
                let mut rest = Vec::new();
                peer.read_to_end(&mut rest).await.unwrap();
                assert_eq!(rest, [2, 3, 4]);
                relay.await.unwrap().unwrap();
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn local_tailnet_overlap_only_affects_automatic_subnets_and_tracks_roaming() {
        let node = Profile {
            gateway: TAILSCALE_CONTROL.into(),
            username: "lab-node".into(),
            protocol: Protocol::Tailscale,
            options: ConnectionOptions::Tailnet {
                headscale: false,
                accept_routes: true,
            },
            ..Profile::demo(false)
        };
        let other = Profile::demo(true);
        let engine = Engine::new(&Settings {
            profiles: vec![node.clone(), other.clone()],
            rules: vec![
                Rule {
                    id: Uuid::new_v4(),
                    profile: node.id,
                    pattern: Pattern::parse("192.168.7.8").unwrap(),
                    port: Some(22),
                    kind: RuleKind::Explicit,
                },
                Rule {
                    id: Uuid::new_v4(),
                    profile: node.id,
                    pattern: Pattern::parse("192.168.0.0/16").unwrap(),
                    port: Some(443),
                    kind: RuleKind::Preferred { last: 443 },
                },
            ],
            ..Default::default()
        })
        .unwrap();
        let install = |p: &Profile, resources: &[&str]| {
            let id = engine.id(p.id);
            let slot = Slot {
                mux: Some(Mux::new(Outbox::start(
                    IpcSession::legacy(id),
                    tokio::io::sink(),
                ))),
                ..Slot::new(id, CancellationToken::new(), watch::channel(false).1)
            };
            engine.state.lock().unwrap().sessions.insert(p.id, slot);
            engine.event(id, Message::Phase(Phase::Preparing)).unwrap();
            engine
                .event(
                    id,
                    Message::Publish(
                        Snapshot {
                            revision: 1,
                            refresh_epoch: 0,
                            resources: resources
                                .iter()
                                .map(|s| Resource {
                                    pattern: Pattern::parse(s).unwrap(),
                                    first: 1,
                                    last: 65535,
                                    channel: Channel::Userspace,
                                })
                                .collect(),
                        },
                        None,
                        None,
                    ),
                )
                .unwrap();
            id
        };
        install(
            &node,
            &[
                "192.168.0.0/16",
                "192.168.7.8/32",
                "192.168.7.11",
                "nas.lab.test",
            ],
        );
        let home = Target::new("192.168.7.8", 443).unwrap();
        let owner = |t: &Target| {
            let decision = engine.diagnose(None, t).decision;
            let dial = engine.state.lock().unwrap().open_owner(
                None,
                t,
                &mut ConnectionRoute::default(),
                Transport::Tcp,
            );
            assert_eq!(dial, decision.owner().map(Some));
            decision.owner()
        };
        assert_eq!(owner(&home), Ok(node.id));
        let preferred = engine.diagnose(None, &home).decision;
        assert_eq!(preferred.source, Some(Source::Preferred));
        assert_eq!(preferred.rules.len(), 1);
        assert!(matches!(
            engine.open(Some(other.id), home.clone()).await,
            Err(Fault::ProfileOffline)
        ));
        engine.set_local_networks(
            LocalNetworks::new(["192.168.7.0/24".parse().unwrap()]),
            false,
        );
        assert_eq!(
            engine.diagnose(None, &home).decision.source,
            Some(Source::LocalNetwork)
        );
        assert!(engine.transparent(home.clone()).await.unwrap().is_none());
        assert!(engine.unclaimed(&home));
        assert_eq!(engine.diagnose(Some(node.id), &home).authorization, Ok(1));
        let legacy_udp = engine.diagnose_for(None, &home, Transport::Udp);
        assert_eq!(legacy_udp.decision.source, Some(Source::LocalNetwork));
        assert_eq!(legacy_udp.authorization, Err(Fault::NoRoute));
        assert!(
            engine
                .transparent_udp(home.clone())
                .await
                .unwrap()
                .is_none()
        );
        assert!(engine.unclaimed_for(&home, Transport::Udp, true));
        assert_eq!(
            engine
                .diagnose_for(Some(node.id), &home, Transport::Udp)
                .authorization,
            Err(Fault::UdpUnsupported)
        );
        engine
            .state
            .lock()
            .unwrap()
            .sessions
            .get_mut(&node.id)
            .unwrap()
            .datagrams = true;
        let udp = engine.diagnose_for(None, &home, Transport::Udp);
        assert_eq!(udp.decision.source, Some(Source::LocalNetwork));
        assert_eq!(udp.authorization, Err(Fault::NoRoute));
        assert_eq!(
            engine
                .diagnose_for(Some(node.id), &home, Transport::Udp)
                .authorization,
            Ok(1)
        );
        assert_eq!(owner(&Target::new(&home.host, 22).unwrap()), Ok(node.id));
        for host in ["192.168.7.11", "nas.lab.test", "192.168.8.8"] {
            let t = Target::new(host, 443).unwrap();
            assert_eq!(owner(&t), Ok(node.id));
            assert!(!engine.unclaimed(&t));
        }
        let second = install(&other, &["192.168.7.0/24"]);
        assert_eq!(owner(&home), Ok(other.id));
        let udp = engine.diagnose_for(None, &home, Transport::Udp);
        assert_ne!(udp.decision.source, Some(Source::LocalNetwork));
        assert_eq!(udp.authorization, Err(Fault::UdpUnsupported));
        assert!(!engine.unclaimed(&home));
        engine.refresh(second).unwrap();
        assert!(!engine.unclaimed(&home));
        assert!(matches!(
            engine.transparent(home.clone()).await,
            Err(Fault::ProfileOffline)
        ));
        engine.set_local_networks(LocalNetworks::default(), false);
        assert_eq!(owner(&home), Ok(node.id));
    }

    #[tokio::test]
    async fn periodic_refresh_can_resume_only_an_unopened_authorized_stream_once() {
        let profile = Profile::demo(false);
        let engine = Engine::new(&Settings {
            profiles: vec![profile.clone()],
            ..Settings::default()
        })
        .unwrap();
        let id = engine.id(profile.id);
        let target = Target::new("db.corp.test", 22).unwrap();
        let (writer, mut reader) = tokio::io::duplex(4096);
        let mux = Mux::new(Outbox::start(IpcSession::legacy(id), writer));
        let slot = Slot {
            mux: Some(mux.clone()),
            ..Slot::new(id, CancellationToken::new(), watch::channel(false).1)
        };
        engine
            .state
            .lock()
            .unwrap()
            .sessions
            .insert(id.profile, slot);
        engine.event(id, Message::Phase(Phase::Preparing)).unwrap();
        let publish = |revision, allowed: bool| {
            let resources = allowed
                .then(|| Resource {
                    pattern: Pattern::parse(&target.host).unwrap(),
                    first: 22,
                    last: 22,
                    channel: Channel::Simulated,
                })
                .into_iter()
                .collect();
            engine
                .event(
                    id,
                    Message::Publish(
                        Snapshot {
                            revision,
                            refresh_epoch: 0,
                            resources,
                        },
                        None,
                        None,
                    ),
                )
                .unwrap();
        };
        async fn next(reader: &mut tokio::io::DuplexStream, expected: u64) -> u64 {
            let frame = timeout(Duration::from_secs(1), Frame::read(reader))
                .await
                .unwrap()
                .unwrap();
            let Message::OpenTcp { revision, flow, .. } = frame.msg else {
                panic!("expected OpenTcp")
            };
            assert_eq!(revision, expected);
            flow
        }
        publish(1, true);
        let (opened, ()) = tokio::join!(engine.transparent(target.clone()), async {
            let flow = next(&mut reader, 1).await;
            mux.dispatch(flow, Signal::Reset(Fault::Stale)).unwrap();
            tokio::task::yield_now().await;
            publish(2, true);
            let retry = next(&mut reader, 2).await;
            assert_ne!(flow, retry);
            mux.dispatch(retry, Signal::Opened).unwrap();
        });
        let live = opened.unwrap().unwrap();
        assert_eq!(mux.count(), 1);
        let (probe, ()) = tokio::join!(engine.probe(id, 2, target.clone()), async {
            let flow = next(&mut reader, 2).await;
            mux.dispatch(flow, Signal::Reset(Fault::Stale)).unwrap();
        });
        assert_eq!(probe, Err(Fault::Stale));
        let (twice, ()) = tokio::join!(engine.transparent(target.clone()), async {
            let flow = next(&mut reader, 2).await;
            mux.dispatch(flow, Signal::Reset(Fault::Stale)).unwrap();
            publish(3, true);
            let retry = next(&mut reader, 3).await;
            mux.dispatch(retry, Signal::Reset(Fault::Stale)).unwrap();
        });
        assert!(matches!(twice, Err(Fault::Stale)));
        assert_eq!(mux.count(), 1);
        let (denied, ()) = tokio::join!(engine.transparent(target.clone()), async {
            let flow = next(&mut reader, 3).await;
            mux.dispatch(flow, Signal::Reset(Fault::Stale)).unwrap();
            tokio::task::yield_now().await;
            publish(4, false);
        });
        assert!(matches!(denied, Err(Fault::AccessDenied)));
        assert!(live.cancellation().is_cancelled());
        assert_eq!(engine.status(id.profile).unwrap().opened, 1);
    }

    #[test]
    fn vault_resume_requires_opt_in_and_does_not_depend_on_the_password() {
        let mut cfg = Profile::demo(false);
        cfg.protocol = Protocol::ATrust;
        cfg.username = "sample".into();
        cfg.gateway = "vpn.example".into();
        let engine = Engine::new(&Settings::default())
            .unwrap()
            .with_password_source(Arc::new(|_| Err(Fault::Vault)))
            .with_session_source(Arc::new(|_| Ok(Secret::new("session-only"))));
        assert!(matches!(engine.stored_login(&cfg), Err(Fault::Vault)));
        cfg.auto_connect = true;
        let (pass, session) = engine.stored_login(&cfg).unwrap();
        assert!(pass.expose().is_empty());
        assert!(session.unwrap().matches(b"session-only"));
        cfg.protocol = Protocol::EasyConnect;
        assert!(matches!(engine.stored_login(&cfg), Err(Fault::Vault)));
        cfg.protocol = Protocol::ATrust;
        let engine = engine
            .with_password_source(Arc::new(|_| Ok(Secret::new("saved"))))
            .with_session_source(Arc::new(|_| Err(Fault::Reauthenticate)));
        let (pass, session) = engine.stored_login(&cfg).unwrap();
        assert!(pass.matches(b"saved") && session.is_none());
    }

    #[tokio::test]
    async fn rejected_session_revokes_access_and_only_its_generation_can_retire_credentials() {
        let profile = Profile {
            protocol: Protocol::ATrust,
            username: "fixture".into(),
            gateway: "vpn.example".into(),
            auto_connect: true,
            ..Profile::demo(false)
        };
        let engine = Engine::new(&Settings {
            profiles: vec![profile.clone()],
            ..Settings::default()
        })
        .unwrap();
        let id = engine.id(profile.id);
        let mut status = ProfileStatus::new(id, 0);
        status.phase = Phase::Ready;
        status.snapshot = Some(Arc::new(Snapshot {
            revision: 1,
            refresh_epoch: 0,
            resources: Grants::default(),
        }));
        let slot = Slot {
            saved_session: Some(SessionUpdate::Active(Secret::new("old"))),
            allow_save: true,
            status,
            ..Slot::new(id, CancellationToken::new(), watch::channel(false).1)
        };
        engine
            .state
            .lock()
            .unwrap()
            .sessions
            .insert(id.profile, slot);
        let other = engine.id(profile.id);
        assert_eq!(
            engine.event(other, Message::SessionExpired(None)),
            Err(Fault::Stale)
        );
        assert!(engine.status(id.profile).unwrap().snapshot.is_some());
        engine
            .event(id, Message::SessionExpired(Some(Secret::new("device"))))
            .unwrap();
        assert!(engine.status(id.profile).unwrap().snapshot.is_none());
        engine
            .scoped(id, |s| {
                s.revoke();
                s.status.phase = Phase::Reauthenticate;
                Ok(())
            })
            .unwrap();
        assert!(engine.take_session_update(other).is_none());
        assert!(matches!(engine.take_session_update(id),
            Some(SessionUpdate::Expired(Some(t))) if t.matches(b"device")));
        assert!(engine.take_session_update(id).is_none());
        engine.stop_saving_session(profile.id);
        engine
            .event(id, Message::Phase(Phase::Authenticating))
            .unwrap();
        engine
            .event(id, Message::SessionExpired(Some(Secret::new("late"))))
            .unwrap();
        assert!(engine.take_session_update(id).is_none());
    }

    #[tokio::test]
    async fn stale_publications_cannot_reopen_after_wake_or_network_changes() {
        let profile = Profile::demo(false);
        let engine = Engine::new(&Settings {
            profiles: vec![profile.clone()],
            ..Settings::default()
        })
        .unwrap();
        let id = engine.id(profile.id);
        let target = Target::new("db.corp.test", 5432).unwrap();
        let mut status = ProfileStatus::new(id, 0);
        status.phase = Phase::Authenticating;
        let slot = Slot {
            allow_save: true,
            status,
            mux: Some(Mux::new(Outbox::start(
                IpcSession::legacy(id),
                tokio::io::sink(),
            ))),
            ..Slot::new(id, CancellationToken::new(), watch::channel(false).1)
        };
        engine
            .state
            .lock()
            .unwrap()
            .sessions
            .insert(id.profile, slot);
        let publish = |revision, refresh_epoch| {
            engine.event(
                id,
                Message::Publish(
                    Snapshot {
                        revision,
                        refresh_epoch,
                        resources: vec![Resource {
                            pattern: Pattern::parse(&target.host).unwrap(),
                            first: 5432,
                            last: 5432,
                            channel: Channel::Simulated,
                        }]
                        .into(),
                    },
                    Some(Secret::new("test rotation")),
                    Some(LoginPath::Restored),
                ),
            )
        };
        let authorization = || engine.diagnose(Some(id.profile), &target).authorization;
        let synced_at = || engine.status(id.profile).unwrap().synced_at;
        engine.network_changed();
        engine.event(id, Message::Phase(Phase::Preparing)).unwrap();
        publish(1, 0).unwrap();
        assert_eq!(authorization(), Err(Fault::ProfileOffline));
        assert_eq!(synced_at(), None);
        publish(2, 1).unwrap();
        assert_eq!(authorization(), Ok(2));
        assert!(synced_at().is_some());
        // Distinguish a real update from an ignored one without a wall-clock sleep.
        engine
            .state
            .lock()
            .unwrap()
            .sessions
            .get_mut(&id.profile)
            .unwrap()
            .status
            .synced_at = Some(1);
        engine.state.lock().unwrap().controller_tick =
            Some(SystemTime::now() - Duration::from_secs(20));
        assert_eq!(authorization(), Err(Fault::ProfileOffline));
        engine.controller_tick();
        publish(3, 1).unwrap();
        assert_eq!(authorization(), Err(Fault::ProfileOffline));
        engine.network_changed();
        publish(4, 2).unwrap();
        assert_eq!(authorization(), Err(Fault::ProfileOffline));
        assert_eq!(publish(5, 4), Err(Fault::Protocol));
        assert_eq!(authorization(), Err(Fault::ProfileOffline));
        assert_eq!(synced_at(), Some(1));
        publish(5, 3).unwrap();
        assert_eq!(authorization(), Ok(5));
        assert!(synced_at().is_some_and(|value| value > 1));
        publish(6, 2).unwrap();
        assert_eq!(authorization(), Ok(5));
        assert_eq!(
            engine.status(profile.id).unwrap().login_path,
            Some(LoginPath::Restored)
        );
        assert!(
            engine.state.lock().unwrap().sessions[&profile.id]
                .saved_session
                .is_some()
        );
        engine.stop_saving_session(profile.id);
        publish(7, 3).unwrap();
        assert_eq!(authorization(), Ok(7));
        // The plugin has accepted this TCP dial, but the client has not yet
        // seen it. Sleep must win even if the reply is already queued.
        let mut opening = std::pin::pin!(engine.open(Some(profile.id), target.clone()));
        tokio::select! {
            biased;
            _ = &mut opening => panic!("unexpected dial completion"),
            _ = std::future::ready(()) => {}
        }
        engine
            .scoped(id, |s| {
                s.mux
                    .as_ref()
                    .unwrap()
                    .dispatch(s.next_flow, Signal::Opened)
            })
            .unwrap();
        engine.suspend();
        assert!(matches!(opening.await, Err(Fault::Stale)));
        publish(8, 3).unwrap();
        assert_eq!(authorization(), Err(Fault::ProfileOffline));
        engine.resume(None);
        publish(9, 3).unwrap();
        assert_eq!(authorization(), Err(Fault::ProfileOffline));
        publish(10, 5).unwrap();
        assert_eq!(authorization(), Ok(10));
        assert!(
            engine.state.lock().unwrap().sessions[&profile.id]
                .saved_session
                .is_none()
        );
        engine.request_disconnect(id.profile);
        assert_eq!(synced_at(), None);
    }
}
