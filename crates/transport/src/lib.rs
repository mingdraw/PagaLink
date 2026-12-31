//! Business traffic and DNS are session-local. Only outer gateway connections
//! may use the original network while transparent routing is running.
#![forbid(unsafe_code)]
pub mod dns;
pub mod egress;
pub mod mux;
pub use mux::Udp;

use async_trait::async_trait;
use pagalink_contracts::{
    Fault, GatewayAddress, GatewayCertificate, Grants, NodeCertificate, PluginInfo, Profile,
    Resource, Result, Secret, Target, Uuid, wire::*,
};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{mpsc, oneshot},
    time::timeout,
};

pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}
type TcpPolicy = Box<dyn Fn(&Target, &[Target]) -> bool + Send + Sync>;

pub struct Tcp {
    stream: Box<dyn Stream>,
    vectored: bool,
    drain_on_error: bool,
    /// Additional grants used to reach the peer, e.g. CNAMEs and the selected A record.
    /// These remain session-private, including during a policy update.
    required: Vec<Target>,
    policy: Option<TcpPolicy>,
    driver: Option<tokio_util::task::AbortOnDropHandle<()>>,
}
impl Tcp {
    pub fn new(stream: impl Stream + 'static, required: Vec<Target>) -> Self {
        Self {
            stream: Box::new(stream),
            vectored: false,
            drain_on_error: false,
            required,
            policy: None,
            driver: None,
        }
    }
    /// Permit the relay to submit already queued blocks in one vectored write.
    pub fn with_vectored_writes(mut self) -> Self {
        self.vectored = self.stream.is_write_vectored();
        self
    }
    /// Deliver earlier complete records before reporting a truncated stream.
    pub fn drain_on_read_error(mut self) -> Self {
        self.drain_on_error = true;
        self
    }
    /// Recheck adapter-private facts (e.g. the original application and node
    /// group) alongside the public grants. Called only on policy publication,
    /// under the route lock, so this predicate must be local and synchronous.
    pub fn with_revalidation(
        mut self,
        permits: impl Fn(&Target, &[Target]) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.policy = Some(Box::new(permits));
        self
    }
    /// Drop the adapter task on cancellation, access revocation or idle check.
    pub fn with_driver(mut self, task: impl Future<Output = ()> + Send + 'static) -> Self {
        self.driver = Some(tokio_util::task::AbortOnDropHandle::new(tokio::spawn(task)));
        self
    }
    /// Keep the backing driver alive for as long as the stream is borrowed.
    pub fn stream(&mut self) -> &mut dyn Stream {
        self.stream.as_mut()
    }
}

/// A single challenge reply. Device reporting is never inferred from the
/// text of a password, code, or challenge answer.
pub struct ChallengeReply {
    pub value: Secret,
    pub report_link: bool,
}

pub enum LoginEvent {
    SessionExpired {
        terminal: Option<Secret>,
        sent: oneshot::Sender<()>,
    },
    Challenge {
        challenge: Challenge,
        reply: oneshot::Sender<ChallengeReply>,
    },
    Preparing,
}
/// Only the session translates negotiated IPC frames into these directions.
pub enum ClashRequest {
    Legacy(ClashBinding),
    Egress(ClashOverride),
}
#[derive(Clone)]
pub struct Prompts {
    sender: mpsc::Sender<LoginEvent>,
    certificate_review: bool,
    /// Negotiated for this login only. The address never enters IPC.
    pub report_atrust_mac: bool,
    pub clash_defaults: Option<ClashDefaults>,
    pub legacy_clash_routes: bool,
    pub clash_cache: Option<Arc<ClashCache>>,
    pub resume: Option<Arc<Secret>>,
}
impl Prompts {
    pub fn channel() -> (Self, mpsc::Receiver<LoginEvent>) {
        let (sender, receiver) = mpsc::channel(1);
        (
            Self {
                sender,
                certificate_review: false,
                report_atrust_mac: false,
                clash_defaults: None,
                legacy_clash_routes: false,
                clash_cache: None,
                resume: None,
            },
            receiver,
        )
    }
    pub fn enable_certificate_review(&mut self) {
        self.certificate_review = true;
    }
    pub fn can_review_certificate(&self) -> bool {
        self.certificate_review
    }
    pub fn confirm_certificate_blocking(
        &self,
        profile: &Profile,
        sha256: [u8; 32],
        not_after: u64,
        name_matches: bool,
    ) -> Result<()> {
        if !self.certificate_review || profile.certificate.is_some() || profile.protocol.is_demo() {
            return Err(Fault::Protocol);
        }
        if not_after <= now() {
            return Err(Fault::CertificateTime);
        }
        let certificate = GatewayCertificate {
            profile: profile.id,
            protocol: profile.protocol,
            target: profile.https_endpoint()?,
            sha256,
            not_after,
            name_matches,
        };
        let reply = self.ask_blocking(ChallengeKind::Certificate(certificate), vec![])?;
        if !reply.matches(b"confirmed") {
            return Err(Fault::Cancelled);
        }
        if now() >= not_after {
            return Err(Fault::CertificateTime);
        }
        Ok(())
    }
    pub async fn ask(&self, kind: ChallengeKind, image: Vec<u8>) -> Result<Secret> {
        Ok(self.ask_with_reply(kind, image).await?.value)
    }
    async fn ask_with_reply(&self, kind: ChallengeKind, image: Vec<u8>) -> Result<ChallengeReply> {
        if image.len() > 512 * 1024 {
            return Err(Fault::Unsupported);
        }
        let issued = now();
        let ttl = match &kind {
            ChallengeKind::Certificate(cert) => CODE_TTL.min(cert.not_after.saturating_sub(issued)),
            _ => CODE_TTL,
        };
        if ttl == 0 {
            return Err(Fault::CertificateTime);
        }
        let (tx, rx) = oneshot::channel();
        let challenge = Challenge {
            id: Uuid::new_v4(),
            kind,
            image,
            expires_at: issued + ttl,
        };
        self.sender
            .send(LoginEvent::Challenge {
                challenge,
                reply: tx,
            })
            .await
            .map_err(|_| Fault::Cancelled)?;
        timeout(Duration::from_secs(ttl), rx)
            .await
            .map_err(|_| Fault::Expired)?
            .map_err(|_| Fault::Cancelled)
    }
    /// Only for a synchronous protocol library already running on a blocking worker.
    pub fn ask_blocking(&self, kind: ChallengeKind, image: Vec<u8>) -> Result<Secret> {
        tokio::runtime::Handle::current().block_on(self.ask(kind, image))
    }
    pub fn atrust_captcha_blocking(&self, image: Vec<u8>) -> Result<ChallengeReply> {
        tokio::runtime::Handle::current()
            .block_on(self.ask_with_reply(ChallengeKind::ATrustCaptcha, image))
    }
    /// Authentication succeeded. The tunnel and its routes still have to
    /// be negotiated and validated before the session may become ready.
    pub async fn preparing(&self) -> Result<()> {
        self.sender
            .send(LoginEvent::Preparing)
            .await
            .map_err(|_| Fault::Cancelled)
    }
    pub fn preparing_blocking(&self) -> Result<()> {
        self.sender
            .blocking_send(LoginEvent::Preparing)
            .map_err(|_| Fault::Cancelled)
    }
    /// Order retirement before a possible password challenge or failure,
    /// including when the authentication worker finishes immediately.
    pub fn session_expired_blocking(&self, terminal: Option<Secret>) -> Result<()> {
        let (sent, ack) = oneshot::channel();
        self.sender
            .blocking_send(LoginEvent::SessionExpired { terminal, sent })
            .map_err(|_| Fault::Cancelled)?;
        ack.blocking_recv().map_err(|_| Fault::Cancelled)
    }
}

#[async_trait]
pub trait Adapter: Send + Sync {
    /// Fixed at build time, independent of any request from the host.
    fn plugin(&self) -> PluginInfo;
    /// An adapter can raise its minimum or require a feature independently.
    fn ipc_offer(&self) -> IpcOffer {
        IpcOffer::CURRENT
    }
    async fn preview_clash(
        &self,
        _profile: Profile,
        _source: Secret,
    ) -> Result<(ClashState, ClashCache)> {
        Err(Fault::Unsupported)
    }
    async fn check_gateway(
        &self,
        _address: &GatewayAddress,
        _pin: Option<[u8; 32]>,
        _review: Option<pagalink_gateway_tls::Review>,
    ) -> Result<GatewayInfo> {
        Err(Fault::Unsupported)
    }
    /// Only the optional, credential-free HTTP upgrade can fail here.
    fn portal_error(&self, error: Fault) -> Fault {
        error
    }
    async fn authenticate(
        &self,
        id: SessionId,
        config: Profile,
        password: Secret,
        prompts: Prompts,
    ) -> Result<Arc<dyn Tunnel>>;
}
pub enum Dial {
    Connected(Tcp),
    Datagram(Udp),
    Review(Box<NodeCertificate>),
}

#[async_trait]
pub trait Tunnel: Send + Sync {
    /// Per-session DNS restrictions for rechecking an established flow's
    /// private CNAME chain. Direct native connections have no DNS chain.
    fn dns_exclusions(&self) -> Option<Arc<pagalink_contracts::DnsExclusions>> {
        None
    }
    /// Extra constraints for a previously authorized name's resolved IP.
    /// This must never be used to authorize a direct connection.
    fn permits_resolved_ip(
        &self,
        _target: &Target,
        _transport: pagalink_contracts::Transport,
    ) -> bool {
        false
    }
    fn saved_session(&self) -> Option<Secret> {
        None
    }
    fn take_terminal_login(&self) -> Option<Secret> {
        None
    }
    fn login_path(&self) -> Option<LoginPath> {
        None
    }
    /// Optional non-fatal telemetry sampled on the existing process heartbeat.
    fn derp_retry(&self) -> Option<DerpRetry> {
        None
    }
    fn take_atrust_tcp_reports(&self) -> Vec<ATrustTcpReport> {
        Vec::new()
    }
    fn set_manual_routes(&self, _routes: Vec<Resource>) -> Result<()> {
        Err(Fault::Protocol)
    }
    /// Called on first login and periodically. An error invalidates this session.
    async fn resources(&self) -> Result<Grants>;
    /// Explicit refreshes also reload a remote subscription. Periodic
    /// validation need not download an entire policy every 30 seconds.
    async fn refresh_resources(&self, _explicit: bool) -> Result<Grants> {
        self.resources().await
    }
    fn clash_state(&self) -> Option<ClashState> {
        None
    }
    fn take_clash_cache(&self) -> Option<ClashCache> {
        None
    }
    fn select_clash(&self, _choice: ClashChoice) -> Result<()> {
        Err(Fault::Protocol)
    }
    /// A change to opaque rules cannot be verified from capture hints alone.
    fn take_policy_change(&self) -> bool {
        false
    }
    async fn dial_tcp(&self, target: Target) -> Result<Tcp>;
    /// A fixed peer inside this session. Never use a host socket as fallback.
    async fn dial_udp(&self, _target: Target) -> Result<Udp> {
        Err(Fault::UdpUnsupported)
    }
    async fn dial_clash_udp(
        &self,
        target: Target,
        binding: Option<ClashRequest>,
    ) -> (Result<Udp>, Option<Box<ClashTrace>>) {
        if binding.is_some() {
            return (Err(Fault::Protocol), None);
        }
        (self.dial_udp(target).await, None)
    }
    /// Same dial with its actual policy decision, including explicit denials.
    async fn dial_clash(
        &self,
        target: Target,
        binding: Option<ClashRequest>,
    ) -> (Result<Tcp>, Option<Box<ClashTrace>>) {
        if binding.is_some() {
            return (Err(Fault::Protocol), None);
        }
        (self.dial_tcp(target).await, None)
    }
    async fn dial_with_nodes(
        &self,
        _target: Target,
        _trusted: Vec<NodeCertificate>,
    ) -> Result<Dial> {
        Err(Fault::Protocol)
    }
    async fn health(&self) -> Result<()>;
    /// Streaming links can report channel loss without waiting for a refresh.
    async fn closed(&self) -> Fault {
        std::future::pending().await
    }
    /// Wake the normal refresh path when a server pushes a new policy or
    /// device identity. Must tolerate cancellation by IPC and timer events.
    async fn resources_changed(&self) -> Result<()> {
        std::future::pending().await
    }
    /// A broken data channel can race an explicit gateway logout. A bounded
    /// final check may refine the failure, but cannot restore the session.
    async fn disconnect_reason(&self, failure: Fault) -> Fault {
        failure
    }
    async fn shutdown(&self);
    fn demo(&self, _action: DemoAction) -> Result<()> {
        Err(Fault::Unsupported)
    }
}

/// Runs bounded synchronous SDK calls outside async I/O workers. The process
/// supervisor remains responsible for killing a worker that never returns.
pub async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| Fault::ProcessLost)?
}
