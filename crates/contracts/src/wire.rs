//! Private framed protocol over inherited stdin and stdout. No shell, service or management port.
use crate::{
    Fault, GatewayCertificate, Grants, NodeCertificate, Phase, PluginInfo, Profile, Protocol,
    Resource, Result, Secret, Target, Uuid,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::{Zeroize, Zeroizing};

mod negotiation;
pub use negotiation::*;
mod atrust_tcp;
pub use atrust_tcp::*;
mod clash;
pub use clash::*;
mod clash_cache;
pub use clash_cache::*;

/// Frozen build-38 bootstrap and legacy session encoding.
pub const BASELINE: u16 = 20;
/// Highest implemented session protocol. Never used to guess a peer's version.
pub const VERSION: u16 = 34;
/// Maximum unfragmented IPv4 UDP payload. Entrances also enforce their MTU.
pub const MAX_DATAGRAM: usize = 65_507;
pub const MAX_FRAME: usize = 2 * 1024 * 1024;
/// Fixed admission limit of peers without host-managed flow limits.
pub const MAX_FLOWS: usize = 64;
pub const MAX_RESOURCES: usize = 8192;
pub const CHUNK: usize = 16 * 1024;
pub const WINDOW: usize = 8;
pub const CODE_TTL: u64 = 120;
pub const SEND_ATRUST_SMS: &str = "send-atrust-sms";
pub const BIND_ATRUST_DEVICE: &str = "bind-atrust-device";
pub const REPORT_AND_BIND_ATRUST_DEVICE: &str = "report-and-bind-atrust-device";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SessionId {
    pub profile: Uuid,
    pub generation: u64,
    pub boot: Uuid,
}

/// Evidence of the path that succeeded, never an assertion of device approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoginPath {
    Restored,
    Password,
    SmsVerified,
    /// The previous sid was absent or rejected. The gateway confirmed
    /// the same online account and issued a session before password entry.
    GatewaySession,
}
impl LoginPath {
    pub fn passwordless(self) -> bool {
        matches!(self, Self::Restored | Self::GatewaySession)
    }
}
/// Opaque to the desktop except for display. Replies contain a choice index,
/// never a domain supplied by the UI or an untrusted login URL.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginRealm {
    pub name: String,
    pub domain: String,
}

impl LoginRealm {
    pub const MAX_CHOICES: usize = 32;

    pub fn valid_label(text: &str) -> bool {
        text.len() <= 256
            && !text.contains("://")
            && !text.chars().any(|c| {
                c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            })
    }

    pub fn valid(&self) -> bool {
        Self::valid_label(&self.name)
            && Self::valid_label(&self.domain)
            && self.domain.trim() == self.domain
            && !self.domain.contains(['@', '/', '?', '#'])
    }
}

/// A display row only. Device IDs never leave the originating session plugin.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedTerminal {
    pub name: String,
    pub platform: String,
    pub bound_at: String,
}

impl std::fmt::Debug for TrustedTerminal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustedTerminal").finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalSelection {
    pub limit: u32,
    pub required: u8,
    pub devices: Vec<TrustedTerminal>,
}

impl TerminalSelection {
    const PREFIX: &'static str = "replace-atrust-devices:";

    pub fn valid(&self) -> bool {
        self.limit > 0
            && (1..=32).contains(&self.devices.len())
            && (1..=self.devices.len()).contains(&(self.required as usize))
            && self.devices.iter().enumerate().all(|(index, d)| {
                !self.devices[..index].contains(d)
                    && !(d.name.is_empty() && d.platform.is_empty())
                    && [&d.name, &d.platform, &d.bound_at]
                        .into_iter()
                        .all(|s| s.trim() == s && LoginRealm::valid_label(s))
            })
    }

    /// Send sorted, distinct zero-based row numbers, bound to the challenge ID.
    pub fn answer(&self, rows: &[usize]) -> Option<Secret> {
        if !self.valid()
            || rows.len() != self.required as usize
            || rows.windows(2).any(|w| w[0] >= w[1])
            || rows.last()? >= &self.devices.len()
        {
            return None;
        }
        let values = rows
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(",");
        Some(Secret::new(format!("{}{values}", Self::PREFIX)))
    }

    pub fn selected(&self, answer: &Secret) -> Option<Vec<usize>> {
        let rows = answer
            .expose()
            .strip_prefix(Self::PREFIX)?
            .split(',')
            .map(str::parse)
            .collect::<std::result::Result<Vec<_>, _>>()
            .ok()?;
        let expected = self.answer(&rows)?;
        answer.matches(expected.expose().as_bytes()).then_some(rows)
    }
}

/// Read-only discovery. Never forward arbitrary URLs, messages or authentication
/// material. A method outside the password flow only has a display label.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginMethods {
    pub passwords: Vec<LoginRealm>,
    pub other: Vec<String>,
}

impl LoginMethods {
    pub fn valid(&self) -> bool {
        self.passwords.len() + self.other.len() <= LoginRealm::MAX_CHOICES
            && self.passwords.iter().all(LoginRealm::valid)
            && self.other.iter().all(|name| LoginRealm::valid_label(name))
    }
}

/// Only displayable results. Never forward raw certificates, cookies or response bodies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GatewayInfo {
    Tls,
    LoginMethods(LoginMethods),
    PasswordSetup { captcha: bool },
    Untrusted(GatewayCertificate),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChallengeKind {
    Sms,
    Otp,
    Captcha,
    Radius,
    Demo,
    LoginRealm(Vec<LoginRealm>),
    Certificate(GatewayCertificate),
    /// Sanitized dispatch receipt, never the phone number or gateway message.
    ATrustSms {
        custom: bool,
        previous: bool,
        status: u16,
    },
    ATrustSmsDispatch,
    /// Only the latter case requests permission to report the active link.
    ATrustBind {
        report_link: bool,
    },
    ATrustReplace(TerminalSelection),
    /// IPC 24. The image can be answered normally, or with explicit
    /// permission for one initial terminal report on this login.
    ATrustCaptcha,
}
impl ChallengeKind {
    pub fn confirmation(&self) -> Option<&'static str> {
        match self {
            Self::ATrustSmsDispatch => Some(SEND_ATRUST_SMS),
            Self::ATrustBind { report_link: false } => Some(BIND_ATRUST_DEVICE),
            Self::ATrustBind { report_link: true } => Some(REPORT_AND_BIND_ATRUST_DEVICE),
            _ => None,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Sms | Self::ATrustSms { .. } => "短信验证码",
            Self::ATrustSmsDispatch => "等待确认发送短信",
            Self::ATrustBind { .. } => "等待绑定授信终端",
            Self::ATrustReplace(_) => "授信终端已满",
            Self::Otp => "动态口令",
            Self::Captcha | Self::ATrustCaptcha => "图形验证码",
            Self::Radius => "RADIUS 验证",
            Self::Demo => "模拟验证码（输入 246810）",
            Self::LoginRealm(_) => "选择认证域",
            Self::Certificate(_) => "确认网关证书",
        }
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Challenge {
    pub id: Uuid,
    pub kind: ChallengeKind,
    pub expires_at: u64,
    #[serde(with = "serde_bytes")]
    pub image: Vec<u8>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub revision: u64,
    /// Last controller refresh request covered by this health + policy read.
    pub refresh_epoch: u64,
    pub resources: Grants,
}
impl Snapshot {
    pub fn validate(&self) -> Result<()> {
        if self.revision == 0
            || self.resources.len() > MAX_RESOURCES
            || self
                .resources
                .iter()
                .map(|r| r.pattern.dns_exclusion_count())
                .sum::<usize>()
                > MAX_RESOURCES
            || !self.resources.iter().all(Resource::valid)
        {
            return Err(Fault::Protocol);
        }
        // An authenticated tunnel may have no published TCP destinations.
        // Its empty snapshot still revokes all previous flows.
        Ok(())
    }
    pub fn allows(&self, target: &Target) -> bool {
        self.resources.allows(target)
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum DemoAction {
    RevokeDb,
    TimeoutDns,
    OnlyIpv6,
    Exit,
    Stall,
    Expire,
    Refresh,
    Recover,
    DropChannel,
    RevokeDbAddress,
    Kick,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TcpPurpose {
    Relay,
    /// Close the socket inside the session without starting a data relay.
    IdleCheck,
}

#[derive(Serialize, Deserialize)]
pub enum Signal {
    Opened,
    /// Terminal for this dial. No authenticated tunnel request was sent.
    ReviewNode(Box<NodeCertificate>),
    Data(#[serde(with = "serde_bytes")] Vec<u8>),
    Credit,
    Fin,
    Reset(Fault),
    /// IPC 26, atomic with the opened/reset outcome of this exact flow.
    ClashResult(Box<ClashTrace>, Option<Fault>),
}

/// Relay health is independent from control authentication and route grants.
/// The wire format deliberately has no address, key, header or error string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DerpFailure {
    Connect,
    Http(u16),
    Interrupted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerpRetry {
    pub failure: DerpFailure,
    pub failures: u8,
    pub wait_seconds: u32,
}

impl DerpRetry {
    pub fn valid(self) -> bool {
        self.failures != 0
            && self.wait_seconds != 0
            && !matches!(self.failure, DerpFailure::Http(code) if !(100..=999).contains(&code) || code == 101)
    }
}

impl std::fmt::Display for DerpRetry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DERP 中继")?;
        match self.failure {
            DerpFailure::Connect => f.write_str("连接失败")?,
            DerpFailure::Http(code) => write!(f, "未接受连接（HTTP {code}）")?,
            DerpFailure::Interrupted => f.write_str("连接中断")?,
        }
        write!(
            f,
            "，已连续失败 {} 次，本轮暂停重试 {} 秒。",
            self.failures, self.wait_seconds
        )
    }
}

#[derive(Serialize, Deserialize)]
pub enum Message {
    Identify,
    Hello(PluginInfo),
    Init(Profile),
    Authenticate(Secret),
    Phase(Phase),
    Challenge(Challenge),
    Answer {
        id: Uuid,
        value: Secret,
    },
    /// Updated session material is accepted only with this validated snapshot.
    Publish(Snapshot, Option<Secret>, Option<LoginPath>),
    OpenTcp {
        flow: u64,
        revision: u64,
        target: Target,
        purpose: TcpPurpose,
        /// Only an interactive aTrust controller can request a review.
        nodes: Option<Vec<NodeCertificate>>,
    },
    Stream {
        flow: u64,
        signal: Signal,
    },
    Demo(DemoAction),
    Refresh(u64),
    Ping,
    Pong,
    Failure(Fault),
    Stop,
    Stopped,
    // One-shot exchange after Identify/Hello. Never enters the login loop.
    CheckGateway {
        protocol: Protocol,
        gateway: String,
        pin: Option<[u8; 32]>,
    },
    GatewayInfo(GatewayInfo),
    /// Interactive desktop login only. Background attempts remain strict.
    AuthenticateWithReview(Secret),
    ConfirmCertificate {
        id: Uuid,
        sha256: [u8; 32],
    },
    InitWithRoutes(Profile, Vec<Resource>),
    UpdateRoutes {
        epoch: u64,
        routes: Vec<Resource>,
    },
    ResumeLogin {
        material: Secret,
        password: Secret,
        review: bool,
    },
    /// Invalidate the old session. The optional replacement only identifies
    /// the returning terminal and cannot publish resources or authorize TCP.
    SessionExpired(Option<Secret>),
    DerpRetry(Option<DerpRetry>),
    // Postcard tags above this point are frozen at IPC 20. Negotiation is
    // opt-in at launch and uses the baseline header through Agreement.
    Offer(PluginInfo, IpcOffer),
    Negotiate(IpcOffer),
    Agreement(IpcAgreement),
    // IPC 21 validates Init before accepting any authentication material.
    Initialized,
    Notice(Notice),
    /// Keep permission out of free-form captcha input. No answer text can
    /// opt in to disclosing a physical address.
    ATrustCaptchaWithLink {
        id: Uuid,
        value: Secret,
    },
    // IPC 25, exclusively negotiated for Mihomo. Never carry a subscription,
    // proxy address or credential through the policy controls.
    ClashPublish {
        snapshot: Snapshot,
        state: ClashState,
    },
    ClashControl {
        epoch: u64,
        revision: u64,
        choice: ClashChoice,
    },
    /// Retired IPC 26 tags. Keep subsequent subscription tags stable.
    Reserved26Request,
    Reserved26Response,
    /// IPC 27. Drafts use a one-shot exchange and never own a live snapshot.
    PreviewClash(Profile),
    InitClash {
        profile: Profile,
        routes: Vec<Resource>,
        defaults: ClashDefaults,
    },
    ClashPolicy {
        snapshot: Option<Snapshot>,
        state: ClashState,
        catalog: std::sync::Arc<ClashCatalog>,
    },
    /// IPC 29. Only for a target matched by a group-specific Mihomo binding.
    OpenClashTcp {
        flow: u64,
        revision: u64,
        target: Target,
        purpose: TcpPurpose,
        binding: ClashBinding,
    },
    /// IPC 30. Private transfer immediately preceding authentication or publication.
    ClashCachePart(ClashCachePart),
    /// Revalidate on wake or network change without updating the subscription.
    RecheckClash(u64),
    /// IPC 31. One fixed destination per association. Each Data signal is
    /// one complete datagram, including an empty one. A reset ends both ways.
    OpenUdp {
        flow: u64,
        revision: u64,
        target: Target,
        binding: Option<ClashBinding>,
    },
    /// IPC 32. Only a local egress rule can request a one-flow override.
    OpenEgress {
        flow: u64,
        revision: u64,
        target: Target,
        transport: crate::Transport,
        policy: ClashOverride,
    },
}

impl Message {
    pub fn is_sensitive(&self) -> bool {
        matches!(
            self,
            Self::Authenticate(_)
                | Self::AuthenticateWithReview(_)
                | Self::ResumeLogin { .. }
                | Self::SessionExpired(_)
                | Self::Answer { .. }
                | Self::ATrustCaptchaWithLink { .. }
                | Self::Challenge(Challenge {
                    kind: ChallengeKind::ATrustReplace(_),
                    ..
                })
                | Self::Publish(_, Some(_), _)
                | Self::Notice(_)
                | Self::ClashPublish { .. }
                | Self::ClashPolicy { .. }
                | Self::OpenEgress { .. }
                | Self::ClashCachePart(_)
                | Self::Stream {
                    signal: Signal::ClashResult(..),
                    ..
                }
        )
    }
}

const FRAME_BUF_DEFAULT_CAP: usize = CHUNK + 64;
// A three-frame batch can grow the initial allocation twice. Retain that
// capacity including the envelopes, also after a large policy was recycled.
const FRAME_BUF_SHRINK_AT: usize = 4 * FRAME_BUF_DEFAULT_CAP;

/// Reusable scratch buffer for framed IPC. Zeroized on drop and immediately
/// after sensitive messages or errors; oversized buffers shrink back down.
pub struct FrameBuf(Zeroizing<Vec<u8>>);

impl FrameBuf {
    pub fn with_capacity(cap: usize) -> Self {
        Self(Zeroizing::new(Vec::with_capacity(cap)))
    }

    fn recycle(&mut self, mut buf: Zeroizing<Vec<u8>>, sensitive: bool) {
        if buf.capacity() > FRAME_BUF_SHRINK_AT {
            *self = Self::with_capacity(FRAME_BUF_DEFAULT_CAP);
        } else {
            if sensitive {
                buf.zeroize();
            }
            self.0 = buf;
        }
    }
}

impl Default for FrameBuf {
    fn default() -> Self {
        Self::with_capacity(FRAME_BUF_DEFAULT_CAP)
    }
}

#[derive(Serialize, Deserialize)]
pub struct Frame {
    pub version: u16,
    pub session: SessionId,
    pub msg: Message,
}
impl Frame {
    /// Bootstrap and unnegotiated build-38 peers only. Once a handshake has
    /// completed, use IpcSession so even coalesced frames stay on its version.
    pub fn new(session: SessionId, msg: Message) -> Self {
        Self {
            version: BASELINE,
            session,
            msg,
        }
    }
    pub fn accept(self, id: SessionId) -> Result<Message> {
        self.accept_version(id, BASELINE)
    }
    fn accept_version(self, id: SessionId, version: u16) -> Result<Message> {
        if self.version != version {
            return Err(Fault::Protocol);
        }
        if self.session != id {
            return Err(Fault::Stale);
        }
        Ok(self.msg)
    }
    pub async fn read(input: &mut (impl AsyncRead + Unpin)) -> Result<Self> {
        let mut scratch = FrameBuf::default();
        Self::read_with(input, &mut scratch).await
    }
    pub async fn read_with(
        input: &mut (impl AsyncRead + Unpin),
        scratch: &mut FrameBuf,
    ) -> Result<Self> {
        Self::read_version(input, scratch, BASELINE).await
    }
    async fn read_version(
        input: &mut (impl AsyncRead + Unpin),
        scratch: &mut FrameBuf,
        version: u16,
    ) -> Result<Self> {
        let len = input.read_u32().await? as usize;
        if !(1..=MAX_FRAME).contains(&len) {
            return Err(Fault::Protocol);
        }
        // Keep the zeroizing owner in the future so an error or cancellation
        // erases partially received data before the caller can reuse scratch.
        let mut buf = std::mem::take(&mut scratch.0);
        buf.resize(len, 0);
        input.read_exact(&mut buf).await?;
        let parsed = Self::decode(&buf, version)?;
        scratch.recycle(buf, parsed.msg.is_sensitive());
        Ok(parsed)
    }
    fn decode(bytes: &[u8], version: u16) -> Result<Self> {
        let (frame, rest) =
            postcard::take_from_bytes::<Self>(bytes).map_err(|_| Fault::Protocol)?;
        if !rest.is_empty()
            || frame.version != version
            || frame.session.generation == 0
            || frame.session.boot.is_nil()
            || frame.session.profile.is_nil()
        {
            return Err(Fault::Protocol);
        }
        Ok(frame)
    }
    fn append_to(&self, buf: &mut Vec<u8>, start: usize) -> Result<usize> {
        // Size counts byte slices without visiting each byte. Grow before
        // encoding any secret and reuse initialized storage between batches.
        let len = postcard::experimental::serialized_size(self).map_err(|_| Fault::Protocol)?;
        if !(1..=MAX_FRAME).contains(&len) {
            return Err(Fault::Protocol);
        }
        let end = start + 4 + len;
        if end > buf.len() {
            buf.resize(end, 0);
        }
        buf[start..start + 4].copy_from_slice(&(len as u32).to_be_bytes());
        let encoded =
            postcard::to_slice(self, &mut buf[start + 4..end]).map_err(|_| Fault::Protocol)?;
        if encoded.len() != len {
            return Err(Fault::Protocol);
        }
        Ok(end)
    }
    pub async fn write_buffered(
        &self,
        out: &mut (impl AsyncWrite + Unpin),
        scratch: &mut FrameBuf,
    ) -> Result<()> {
        self.write_batch(out, scratch, || Ok(None)).await
    }
    /// Encode queued frames directly into one write. Never wait for a batch
    /// to fill, and erase sensitive data before collecting another batch.
    pub async fn write_batch(
        &self,
        out: &mut (impl AsyncWrite + Unpin),
        scratch: &mut FrameBuf,
        mut next: impl FnMut() -> Result<Option<Frame>>,
    ) -> Result<()> {
        let mut buf = std::mem::take(&mut scratch.0);
        let mut sensitive = self.msg.is_sensitive();
        let mut end = self.append_to(&mut buf, 0)?;
        for _ in 1..16 {
            if sensitive || end >= 3 * CHUNK {
                break;
            }
            let Some(frame) = next()? else { break };
            if frame.session != self.session || frame.version != self.version {
                return Err(Fault::Protocol);
            }
            sensitive = frame.msg.is_sensitive();
            end = frame.append_to(&mut buf, end)?;
        }
        out.write_all(&buf[..end]).await?;
        scratch.recycle(buf, sensitive);
        Ok(())
    }
    pub async fn write(&self, out: &mut (impl AsyncWrite + Unpin)) -> Result<()> {
        let mut scratch = FrameBuf::default();
        self.write_buffered(out, &mut scratch).await?;
        out.flush().await?;
        Ok(())
    }
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn relay_backoff_is_a_non_secret_notice_bound_to_its_session() {
        let id = SessionId {
            profile: Uuid::new_v4(),
            generation: 1,
            boot: Uuid::new_v4(),
        };
        let retry = DerpRetry {
            failure: DerpFailure::Http(403),
            failures: 2,
            wait_seconds: 120,
        };
        assert!(retry.valid());
        assert!(
            !DerpRetry {
                failure: DerpFailure::Http(101),
                ..retry
            }
            .valid()
        );
        for value in [Some(retry), None] {
            let frame = Frame::new(id, Message::DerpRetry(value));
            let mut bytes = Vec::new();
            frame.write(&mut bytes).await.unwrap();
            let result = Frame::read(&mut bytes.as_slice())
                .await
                .unwrap()
                .accept(id)
                .unwrap();
            assert!(matches!(result, Message::DerpRetry(event) if event == value));
            let other = SessionId {
                generation: 2,
                ..id
            };
            assert!(
                Frame::read(&mut bytes.as_slice())
                    .await
                    .unwrap()
                    .accept(other)
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn network_faults_retain_their_stage_and_reject_the_older_worker() {
        use crate::EasyStage;
        let id = SessionId {
            profile: Uuid::new_v4(),
            generation: 1,
            boot: Uuid::new_v4(),
        };
        for fault in [
            Fault::EasyRefreshTimeout(EasyStage::Status),
            Fault::EasyRefreshTimeout(EasyStage::Session),
            Fault::EasyRefreshTimeout(EasyStage::Resources),
            Fault::EasySetupTimeout,
            Fault::EasySetupInterrupted,
            Fault::EasySessionEnded(crate::EasySessionEnd::Administrator),
            Fault::EasySessionEnded(crate::EasySessionEnd::Timeout),
        ] {
            let mut bytes = Vec::new();
            Frame::new(id, Message::Failure(fault))
                .write(&mut bytes)
                .await
                .unwrap();
            let reply = Frame::read(&mut bytes.as_slice())
                .await
                .unwrap()
                .accept(id)
                .unwrap();
            assert!(matches!(reply, Message::Failure(error) if error == fault));
        }
        let mut old = Frame::new(id, Message::Ping);
        old.version = BASELINE - 1;
        let mut bytes = Vec::new();
        old.write(&mut bytes).await.unwrap();
        assert!(matches!(
            Frame::read(&mut bytes.as_slice()).await,
            Err(Fault::Protocol)
        ));
    }

    #[tokio::test]
    async fn wrong_version_scope_frame_size_and_trailing_bytes_fail_closed() {
        let id = SessionId {
            profile: Uuid::new_v4(),
            generation: 1,
            boot: Uuid::new_v4(),
        };
        let mut frame = Frame::new(id, Message::Stop);
        frame.version += 1;
        let mut bytes = Vec::new();
        frame.write(&mut bytes).await.unwrap();
        assert!(matches!(
            Frame::read(&mut bytes.as_slice()).await,
            Err(Fault::Protocol)
        ));
        assert!(matches!(
            Frame::read(&mut &[255u8; 4][..]).await,
            Err(Fault::Protocol)
        ));
        for invalid in [
            SessionId {
                boot: Uuid::new_v4(),
                ..id
            },
            SessionId {
                profile: Uuid::new_v4(),
                ..id
            },
            SessionId {
                generation: 2,
                ..id
            },
        ] {
            assert!(matches!(
                Frame::new(id, Message::Ping).accept(invalid),
                Err(Fault::Stale)
            ));
        }
        frame.version = BASELINE;
        bytes.clear();
        frame.write(&mut bytes).await.unwrap();
        bytes[3] += 1;
        bytes.push(0);
        assert!(matches!(
            Frame::read(&mut bytes.as_slice()).await,
            Err(Fault::Protocol)
        ));
        assert!(!format!("{:?}", Secret::new("secret-value")).contains("secret-value"));
    }

    #[tokio::test]
    async fn frame_buf_reuses_shrinks_and_zeroizes_sensitive_payloads() {
        assert!(Message::SessionExpired(Some(Secret::new("recognition"))).is_sensitive());
        let id = SessionId {
            profile: Uuid::new_v4(),
            generation: 1,
            boot: Uuid::new_v4(),
        };
        let mut writer_buf = FrameBuf::default();
        let mut reader_buf = FrameBuf::default();
        let mut wire = Vec::new();
        let secret = Message::Authenticate(Secret::new("sensitive-test-secret"));
        Frame::new(id, secret)
            .write_buffered(&mut wire, &mut writer_buf)
            .await
            .unwrap();
        assert!(writer_buf.0.iter().all(|&b| b == 0));
        let mut cursor = wire.as_slice();
        let got = Frame::read_with(&mut cursor, &mut reader_buf)
            .await
            .unwrap()
            .accept(id)
            .unwrap();
        assert!(matches!(got, Message::Authenticate(s) if s.matches(b"sensitive-test-secret")));
        assert!(reader_buf.0.iter().all(|&b| b == 0));

        // Oversized frame must shrink scratch buffers back down.
        let large = Frame::new(
            id,
            Message::Stream {
                flow: 1,
                signal: Signal::Data(vec![0xab; 80 * 1024]),
            },
        );
        wire.clear();
        large
            .write_buffered(&mut wire, &mut writer_buf)
            .await
            .unwrap();
        assert!(writer_buf.0.capacity() <= FRAME_BUF_SHRINK_AT);
        let mut cursor = wire.as_slice();
        let parsed = Frame::read_with(&mut cursor, &mut reader_buf)
            .await
            .unwrap()
            .accept(id)
            .unwrap();
        assert!(matches!(parsed, Message::Stream { flow: 1, .. }));
        assert!(reader_buf.0.capacity() <= FRAME_BUF_SHRINK_AT);

        // Over-limit payload must be rejected without corrupting length header.
        let too_large = Frame::new(
            id,
            Message::Stream {
                flow: 2,
                signal: Signal::Data(vec![0xcd; MAX_FRAME + 1]),
            },
        );
        wire.clear();
        assert_eq!(
            too_large.write_buffered(&mut wire, &mut writer_buf).await,
            Err(Fault::Protocol)
        );
        assert!(writer_buf.0.capacity() <= FRAME_BUF_SHRINK_AT);
        assert!(wire.is_empty());
    }
}
