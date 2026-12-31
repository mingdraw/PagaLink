//! Version and feature selection is local to one process and its inherited pipes.
//! No probing with invalid frames, failed-handshake retries or version strings.
use super::*;

#[cfg(test)]
mod tests;

/// Set by a negotiation-aware host after clearing the child environment. Old
/// plugins ignore it and old hosts never set it. No secrets or policies here.
pub const NEGOTIATION_ENV: &str = "PAGALINK_IPC_NEGOTIATE";

/// Diagnostic topics have their own schema IDs. This bit gives no permission
/// to change routing, credentials, login phases or stream state.
pub const NOTICES: u64 = 1;
// This policy is local to the two aTrust peers. An older host with an
// unchecked per-captcha option must never opt in by updating its plugin.
const ATRUST_INITIAL_MAC: u64 = 1 << 1;
const CLASH: u64 = 1 << 2;
const CLASH_DETAILS: u64 = 1 << 3;
const CLASH_CONFIG: u64 = 1 << 4;
const DATAGRAMS: u64 = 1 << 5;
// No new frame or field. Older IPC 31 peers simply omit this bit. A host
// must not infer physical egress support from the plugin's version string.
const PHYSICAL_EGRESS: u64 = 1 << 6;
const CLASH_EGRESS: u64 = 1 << 7;
// The host admits new flows using the current settings. No setting is sent
// to the plugin and lowering a limit never tears down existing flows.
const HOST_FLOW_LIMITS: u64 = 1 << 8;
const DNS_EXCLUSIONS: u64 = 1 << 9;
const MAX_NOTICE: usize = 1024;
const DERP_RETRY_V1: u16 = 1;
const ATRUST_TCP_V1: u16 = 2;
const ATRUST_TCP_V2: u16 = 3;

fn has_dns_exclusions(resources: &[Resource]) -> bool {
    resources
        .iter()
        .any(|r| matches!(r.pattern, crate::Pattern::SubdomainsExcept(..)))
}

/// A contiguous range of implemented wire versions and a stable bitset. A
/// required feature must be offered locally and understood at the chosen version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcOffer {
    pub min: u16,
    pub max: u16,
    pub supported: u64,
    pub required: u64,
}

impl IpcOffer {
    pub const LEGACY: Self = Self {
        min: BASELINE,
        max: BASELINE,
        supported: 0,
        required: 0,
    };
    pub const CURRENT: Self = Self {
        min: BASELINE,
        max: VERSION,
        supported: NOTICES | DATAGRAMS | PHYSICAL_EGRESS | HOST_FLOW_LIMITS,
        required: 0,
    };
    pub const ATRUST: Self = Self {
        supported: Self::CURRENT.supported | ATRUST_INITIAL_MAC | DNS_EXCLUSIONS,
        ..Self::CURRENT
    };
    pub const MIHOMO: Self = Self {
        min: 25,
        max: VERSION,
        supported: CLASH
            | CLASH_DETAILS
            | CLASH_CONFIG
            | DATAGRAMS
            | PHYSICAL_EGRESS
            | CLASH_EGRESS
            | HOST_FLOW_LIMITS,
        required: CLASH,
    };

    pub fn negotiate(self, peer: Self) -> Result<IpcAgreement> {
        for offer in [self, peer] {
            if offer.min < BASELINE
                || offer.min > offer.max
                || offer.required & !offer.supported != 0
            {
                return Err(Fault::PluginMismatch);
            }
        }
        let version = self.max.min(peer.max).min(VERSION);
        if version < self.min.max(peer.min) {
            return Err(Fault::PluginVersion);
        }
        let available = match version {
            31.. => {
                NOTICES
                    | ATRUST_INITIAL_MAC
                    | CLASH
                    | CLASH_DETAILS
                    | CLASH_CONFIG
                    | DATAGRAMS
                    | PHYSICAL_EGRESS
                    | if version >= 32 { CLASH_EGRESS } else { 0 }
                    | if version >= 33 { HOST_FLOW_LIMITS } else { 0 }
                    | if version >= 34 { DNS_EXCLUSIONS } else { 0 }
            }
            27.. => NOTICES | ATRUST_INITIAL_MAC | CLASH | CLASH_DETAILS | CLASH_CONFIG,
            26 => NOTICES | ATRUST_INITIAL_MAC | CLASH | CLASH_DETAILS,
            25 => NOTICES | ATRUST_INITIAL_MAC | CLASH,
            24.. => NOTICES | ATRUST_INITIAL_MAC,
            21.. => NOTICES,
            _ => 0,
        };
        let enabled = self.supported & peer.supported & available;
        if (self.required | peer.required) & !enabled != 0 {
            return Err(Fault::PluginCapability);
        }
        Ok(IpcAgreement { version, enabled })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcAgreement {
    version: u16,
    enabled: u64,
}

impl IpcAgreement {
    pub fn version(self) -> u16 {
        self.version
    }

    pub fn session(self, id: SessionId) -> IpcSession {
        IpcSession {
            id,
            agreement: self,
        }
    }
}

/// Valid only on the two pipes for this generation. All runtime readers and
/// writers (including probes and shutdown) use the same immutable selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpcSession {
    pub id: SessionId,
    agreement: IpcAgreement,
}

impl IpcSession {
    pub fn legacy(id: SessionId) -> Self {
        Self {
            id,
            agreement: IpcAgreement {
                version: BASELINE,
                enabled: 0,
            },
        }
    }

    pub fn version(self) -> u16 {
        self.agreement.version
    }

    pub fn confirms_init(self) -> bool {
        self.version() >= 21
    }

    pub fn supports_binding(self) -> bool {
        self.version() >= 22
    }

    pub fn physical_egress(self) -> bool {
        self.agreement.enabled & PHYSICAL_EGRESS != 0
    }

    pub fn host_flow_limits(self) -> bool {
        self.agreement.enabled & HOST_FLOW_LIMITS != 0
    }

    pub fn supports_terminal_selection(self) -> bool {
        self.version() >= 23
    }

    pub fn supports_captcha_link(self) -> bool {
        self.version() >= 24
    }

    pub fn reports_atrust_mac(self) -> bool {
        self.agreement.enabled & ATRUST_INITIAL_MAC != 0
    }

    pub fn clash(self) -> bool {
        self.agreement.enabled & CLASH != 0
    }

    pub fn clash_details(self) -> bool {
        self.clash() && self.agreement.enabled & CLASH_DETAILS != 0
    }
    pub fn clash_config(self) -> bool {
        self.clash_details() && self.agreement.enabled & CLASH_CONFIG != 0
    }
    pub fn clash_download_errors(self) -> bool {
        self.clash_config() && self.version() >= 28
    }
    pub fn clash_bindings(self) -> bool {
        self.clash_config() && self.version() >= 29
    }
    pub fn clash_cache(self) -> bool {
        self.clash_config() && self.version() >= 30
    }
    pub fn clash_egress(self) -> bool {
        self.clash_config() && self.agreement.enabled & CLASH_EGRESS != 0
    }
    pub fn datagrams(self) -> bool {
        self.agreement.enabled & DATAGRAMS != 0
    }

    /// A legacy host cannot enforce exclusions. Never send a widened wildcard.
    pub fn prepare_dns_rules(self, resources: &mut Grants) {
        if self.agreement.enabled & DNS_EXCLUSIONS == 0 && has_dns_exclusions(resources) {
            resources
                .edit()
                .retain(|r| !matches!(r.pattern, crate::Pattern::SubdomainsExcept(..)));
        }
    }

    /// Old hosts still receive the revocation and stop, without a new wire tag.
    pub fn failure(self, reason: Fault) -> Message {
        if reason == Fault::UdpUnsupported && !self.datagrams() {
            return Message::Failure(Fault::Unsupported);
        }
        if reason == Fault::ClashCacheMissing && !self.clash_cache() {
            return Message::Failure(Fault::SubscriptionInvalid);
        }
        if let Fault::Subscription(failure) = reason
            && !self.clash_download_errors()
        {
            return Message::Failure(if failure.denied() {
                Fault::AccessDenied
            } else {
                Fault::SubscriptionDownload
            });
        }
        if let Fault::AuthRejected(problem, _) = reason
            && self.version() < 24
            && problem.requires_ipc24()
        {
            return Message::Failure(Fault::AuthResponse);
        }
        Message::Failure(if self.version() < 22 {
            reason.login_fault()
        } else {
            reason
        })
    }

    fn permits(self, msg: &Message) -> Result<()> {
        let has_v6 = |rs: &[Resource]| {
            rs.iter()
                .any(|r| matches!(r.pattern, crate::Pattern::Network6(_)))
        };
        // Keep this exhaustive. An added variant must explicitly choose its
        // wire versions and required features before any pipe can carry it.
        match msg {
            Message::OpenEgress {
                flow,
                revision,
                target,
                transport,
                policy,
            } => {
                if !self.clash_egress() {
                    return Err(Fault::PluginVersion);
                }
                if *transport == crate::Transport::Udp && !self.datagrams() {
                    return Err(Fault::PluginCapability);
                }
                if *flow == 0 || *revision == 0 || !target.clash_destination() || !policy.valid() {
                    return Err(Fault::Protocol);
                }
                Ok(())
            }
            Message::OpenUdp {
                flow,
                revision,
                target,
                binding,
            } => {
                if !self.datagrams() {
                    return Err(Fault::PluginCapability);
                }
                if *flow == 0
                    || *revision == 0
                    || !target.valid()
                    || (target.is_ipv6() && !self.clash_config())
                    || (self.clash() && !target.clash_destination())
                    || binding
                        .as_ref()
                        .is_some_and(|b| !self.clash_bindings() || !b.matches(target))
                {
                    return Err(Fault::Protocol);
                }
                Ok(())
            }
            Message::Failure(Fault::UdpUnsupported)
            | Message::Stream {
                signal:
                    Signal::Reset(Fault::UdpUnsupported)
                    | Signal::ClashResult(_, Some(Fault::UdpUnsupported)),
                ..
            } if !self.datagrams() => Err(Fault::Protocol),
            Message::Publish(snapshot, ..)
            | Message::ClashPublish { snapshot, .. }
            | Message::ClashPolicy {
                snapshot: Some(snapshot),
                ..
            } if (self.agreement.enabled & DNS_EXCLUSIONS == 0
                && has_dns_exclusions(&snapshot.resources))
                || (!self.datagrams()
                    && snapshot
                        .resources
                        .iter()
                        .any(|r| r.channel.legacy() != Some(r.channel))) =>
            {
                Err(Fault::Protocol)
            }
            Message::Identify
            | Message::Hello(_)
            | Message::Offer(..)
            | Message::Negotiate(_)
            | Message::Agreement(_) => Err(Fault::Protocol),
            Message::Publish(..) if self.clash() => Err(Fault::Protocol),
            Message::ClashCachePart(part) if self.clash_cache() && part.valid() => Ok(()),
            Message::RecheckClash(epoch) if self.clash_cache() && *epoch > 0 => Ok(()),
            Message::ClashCachePart(_) | Message::RecheckClash(_) => Err(Fault::Protocol),
            Message::Failure(Fault::ClashCacheMissing)
            | Message::Stream {
                signal: Signal::Reset(Fault::ClashCacheMissing),
                ..
            } if !self.clash_cache() => Err(Fault::Protocol),
            Message::Failure(Fault::ClashGroupMissing)
            | Message::Stream {
                signal:
                    Signal::Reset(Fault::ClashGroupMissing)
                    | Signal::ClashResult(_, Some(Fault::ClashGroupMissing)),
                ..
            } if !self.clash_bindings() => Err(Fault::Protocol),
            Message::Publish(s, ..) if has_v6(&s.resources) => Err(Fault::Protocol),
            Message::Failure(Fault::Subscription(e))
                if !self.clash_download_errors() || !e.valid() =>
            {
                Err(Fault::Protocol)
            }
            Message::Stream {
                signal: Signal::Reset(Fault::Subscription(_)),
                ..
            } => Err(Fault::Protocol),
            Message::ClashPolicy { state, .. } | Message::ClashPublish { state, .. }
                if matches!(state.warning, Some(ClashWarning::Download(_)))
                    && !self.clash_download_errors() =>
            {
                Err(Fault::Protocol)
            }
            Message::PreviewClash(profile) | Message::InitClash { profile, .. } => {
                if !self.clash_config() {
                    return Err(Fault::PluginVersion);
                }
                if profile.protocol != Protocol::Mihomo
                    || profile.id != self.id.profile
                    || matches!(msg, Message::InitClash { defaults, .. } if !defaults.valid())
                {
                    return Err(Fault::Protocol);
                }
                Ok(())
            }
            Message::ClashPolicy {
                snapshot,
                state,
                catalog,
            } => {
                if self.clash_config()
                    && state.catalog.is_none()
                    && state.valid()
                    && catalog.valid()
                    && (self.version() >= 29 || catalog.fits_legacy())
                    && snapshot.as_ref().is_none_or(|s| {
                        s.validate().is_ok()
                            && s.resources.iter().all(|r| {
                                !matches!(r.pattern, crate::Pattern::Network6(_))
                                    || r.pattern.split_ipv6()
                            })
                    })
                {
                    Ok(())
                } else {
                    Err(Fault::Protocol)
                }
            }
            Message::OpenClashTcp {
                flow,
                revision,
                target,
                binding,
                ..
            } => {
                if !self.clash_bindings() {
                    return Err(Fault::PluginVersion);
                }
                if *flow == 0
                    || *revision == 0
                    || !target.clash_destination()
                    || !binding.matches(target)
                {
                    return Err(Fault::Protocol);
                }
                Ok(())
            }
            Message::OpenTcp { target, .. } if target.is_ipv6() && !self.clash_config() => {
                Err(Fault::UnsupportedAddress)
            }
            Message::InitWithRoutes(_, routes) | Message::UpdateRoutes { routes, .. }
                if has_dns_exclusions(routes) || (!self.clash_config() && has_v6(routes)) =>
            {
                Err(Fault::PluginVersion)
            }
            Message::Failure(Fault::ClashChoiceMissing)
            | Message::Stream {
                signal: Signal::Reset(Fault::ClashChoiceMissing),
                ..
            } if !self.clash_config() => Err(Fault::Protocol),
            Message::Reserved26Request | Message::Reserved26Response => Err(Fault::Protocol),
            Message::Stream {
                flow,
                signal: Signal::ClashResult(trace, error),
            } => {
                if self.clash_details() && *flow > 0 && trace.valid(*error) {
                    Ok(())
                } else {
                    Err(Fault::Protocol)
                }
            }
            Message::ClashPublish { snapshot, state } => {
                if self.clash()
                    && snapshot.validate().is_ok()
                    && !has_v6(&snapshot.resources)
                    && state.catalog.is_none()
                    && state.valid()
                {
                    Ok(())
                } else {
                    Err(Fault::Protocol)
                }
            }
            Message::ClashControl {
                epoch, revision, ..
            } => {
                if self.clash() && *epoch > 0 && *revision > 0 {
                    Ok(())
                } else {
                    Err(Fault::Protocol)
                }
            }
            Message::Init(Profile {
                protocol: Protocol::Mihomo,
                ..
            })
            | Message::InitWithRoutes(
                Profile {
                    protocol: Protocol::Mihomo,
                    ..
                },
                _,
            )
            | Message::CheckGateway {
                protocol: Protocol::Mihomo,
                ..
            }
            | Message::Failure(
                Fault::SubscriptionDownload
                | Fault::SubscriptionInvalid
                | Fault::ClashProvider
                | Fault::ClashRejected,
            )
            | Message::Stream {
                signal:
                    Signal::Reset(
                        Fault::SubscriptionDownload
                        | Fault::SubscriptionInvalid
                        | Fault::ClashProvider
                        | Fault::ClashRejected,
                    ),
                ..
            } if !self.clash() => Err(Fault::Protocol),
            Message::Initialized if !self.confirms_init() => Err(Fault::Protocol),
            Message::Challenge(Challenge {
                kind: ChallengeKind::ATrustCaptcha,
                ..
            })
            | Message::ATrustCaptchaWithLink { .. }
                if !self.supports_captcha_link() =>
            {
                Err(Fault::Protocol)
            }
            Message::Failure(Fault::AuthRejected(problem, _))
                if self.version() < 24 && problem.requires_ipc24() =>
            {
                Err(Fault::Protocol)
            }
            Message::Stream {
                signal: Signal::Reset(Fault::AuthRejected(problem, _)),
                ..
            } if problem.requires_ipc24() => Err(Fault::Protocol),
            Message::Challenge(Challenge {
                kind: ChallengeKind::ATrustBind { .. },
                ..
            }) if !self.supports_binding() => Err(Fault::Protocol),
            Message::Challenge(Challenge {
                kind: ChallengeKind::ATrustReplace(selection),
                image,
                ..
            }) if !self.supports_terminal_selection()
                || !image.is_empty()
                || !selection.valid() =>
            {
                Err(Fault::Protocol)
            }
            Message::Demo(DemoAction::Kick)
            | Message::Failure(Fault::SessionEnded(_))
            | Message::Phase(Phase::SessionTimedOut | Phase::ForcedOffline | Phase::SessionEnded)
                if self.version() < 22 =>
            {
                Err(Fault::Protocol)
            }
            // A whole-session revocation is never an individual TCP reset.
            Message::Stream {
                signal: Signal::Reset(Fault::SessionEnded(_)),
                ..
            } => Err(Fault::Protocol),
            Message::Failure(Fault::EasySessionEnded(
                crate::SessionEnd::DeviceExpired | crate::SessionEnd::DeviceRemoved,
            ))
            | Message::Stream {
                signal:
                    Signal::Reset(Fault::EasySessionEnded(
                        crate::SessionEnd::DeviceExpired | crate::SessionEnd::DeviceRemoved,
                    )),
                ..
            } => Err(Fault::Protocol),
            Message::DerpRetry(_) if self.version() != BASELINE => Err(Fault::Protocol),
            Message::Notice(n)
                if self.agreement.enabled & NOTICES == 0
                    || n.topic == 0
                    || n.payload.len() > MAX_NOTICE =>
            {
                Err(Fault::Protocol)
            }
            Message::Init(_)
            | Message::Authenticate(_)
            | Message::Phase(_)
            | Message::Challenge(_)
            | Message::Answer { .. }
            | Message::ATrustCaptchaWithLink { .. }
            | Message::Publish(..)
            | Message::OpenTcp { .. }
            | Message::Stream { .. }
            | Message::Demo(_)
            | Message::Refresh(_)
            | Message::Ping
            | Message::Pong
            | Message::Failure(_)
            | Message::Stop
            | Message::Stopped
            | Message::CheckGateway { .. }
            | Message::GatewayInfo(_)
            | Message::AuthenticateWithReview(_)
            | Message::ConfirmCertificate { .. }
            | Message::InitWithRoutes(..)
            | Message::UpdateRoutes { .. }
            | Message::ResumeLogin { .. }
            | Message::SessionExpired(_)
            | Message::Initialized
            | Message::DerpRetry(_)
            | Message::Notice(_) => Ok(()),
        }
    }

    pub fn frame(self, msg: Message) -> Result<Frame> {
        self.permits(&msg)?;
        Ok(Frame {
            version: self.version(),
            session: self.id,
            msg,
        })
    }

    pub async fn read(self, input: &mut (impl AsyncRead + Unpin)) -> Result<Message> {
        self.accept(Frame::read_version(input, &mut FrameBuf::default(), self.version()).await?)
    }

    fn accept(self, frame: Frame) -> Result<Message> {
        let msg = frame.accept_version(self.id, self.version())?;
        self.permits(&msg)?;
        Ok(msg)
    }

    pub fn relay_update(self, retry: Option<DerpRetry>) -> Result<Option<Message>> {
        if self.version() == BASELINE {
            return Ok(Some(Message::DerpRetry(retry)));
        }
        if self.agreement.enabled & NOTICES == 0 {
            return Ok(None);
        }
        Ok(Some(Message::Notice(Notice {
            topic: DERP_RETRY_V1,
            payload: postcard::to_allocvec(&retry).map_err(|_| Fault::Protocol)?,
        })))
    }

    pub fn atrust_tcp_notice(self, reports: &[ATrustTcpReport]) -> Option<Notice> {
        if self.agreement.enabled & NOTICES == 0
            || !(1..=ATrustTcpReport::LIMIT).contains(&reports.len())
            || !reports.iter().all(ATrustTcpReport::valid)
        {
            return None;
        }
        let rows: Vec<_> = reports.iter().map(|r| (r, r.frames)).collect();
        let payload = postcard::to_allocvec(&rows).ok()?;
        (payload.len() <= MAX_NOTICE).then_some(Notice {
            topic: ATRUST_TCP_V2,
            payload,
        })
    }
}

/// A single reader owns any partial frame, even across cancelled select arms.
/// Handshake reads remain exact so that switching to this reader loses no data.
pub struct FrameReader<R> {
    input: R,
    ipc: IpcSession,
    buf: Zeroizing<Vec<u8>>,
    offset: usize,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub fn new(ipc: IpcSession, input: R) -> Self {
        Self {
            input,
            ipc,
            buf: Zeroizing::new(Vec::with_capacity(FRAME_BUF_SHRINK_AT)),
            offset: 0,
        }
    }

    pub async fn recv(&mut self) -> Result<Message> {
        loop {
            let rest = &self.buf[self.offset..];
            let needed = if let Some(header) = rest.first_chunk() {
                let len = u32::from_be_bytes(*header) as usize;
                if !(1..=MAX_FRAME).contains(&len) {
                    self.buf.zeroize();
                    self.offset = 0;
                    return Err(Fault::Protocol);
                }
                if rest.len() >= 4 + len {
                    let start = self.offset + 4;
                    self.offset = start + len;
                    let bytes = &mut self.buf[start..self.offset];
                    let result =
                        Frame::decode(bytes, self.ipc.version()).and_then(|f| self.ipc.accept(f));
                    if result.is_err() || result.as_ref().is_ok_and(|msg| msg.is_sensitive()) {
                        bytes.zeroize();
                    }
                    return result;
                }
                4 + len
            } else {
                4
            };
            let left = rest.len();
            let cap = needed.max(FRAME_BUF_SHRINK_AT);
            if self.buf.capacity() < needed
                || (self.buf.capacity() > FRAME_BUF_SHRINK_AT && needed <= FRAME_BUF_SHRINK_AT)
            {
                // A partial frame may already contain credentials. Drop the
                // old allocation through Zeroizing, never through Vec realloc.
                let mut next = Zeroizing::new(Vec::with_capacity(cap));
                next.extend_from_slice(rest);
                self.buf = next;
            } else if self.offset > 0 {
                self.buf.copy_within(self.offset.., 0);
                self.buf[self.offset.max(left)..].zeroize();
                self.buf.truncate(left);
            }
            self.offset = 0;
            match self.input.read_buf(&mut *self.buf).await {
                Ok(n) if n > 0 => {}
                result => {
                    self.buf.zeroize();
                    return Err(result.err().map_or(Fault::ProcessLost, Fault::from));
                }
            }
        }
    }
}

/// A new diagnostic schema gets a new non-zero topic. The payload must never
/// be deserialized as a command. Unknown topics are discarded without logging.
#[derive(Serialize, Deserialize)]
pub struct Notice {
    pub topic: u16,
    #[serde(with = "serde_bytes")]
    pub payload: Vec<u8>,
}

pub enum Diagnostic {
    DerpRetry(Option<DerpRetry>),
    ATrustTcp(Vec<ATrustTcpReport>),
}

impl Notice {
    pub fn decode(self) -> Result<Option<Diagnostic>> {
        if matches!(self.topic, ATRUST_TCP_V1 | ATRUST_TCP_V2) {
            // Read the sequence length before allowing any allocation.
            let (count, mut rest) =
                postcard::take_from_bytes::<usize>(&self.payload).map_err(|_| Fault::Protocol)?;
            if !(1..=ATrustTcpReport::LIMIT).contains(&count) {
                return Err(Fault::Protocol);
            }
            let mut reports = Vec::with_capacity(count);
            for _ in 0..count {
                let (mut report, next) = postcard::take_from_bytes::<ATrustTcpReport>(rest)
                    .map_err(|_| Fault::Protocol)?;
                rest = next;
                if self.topic == ATRUST_TCP_V2 {
                    (report.frames, rest) =
                        postcard::take_from_bytes(rest).map_err(|_| Fault::Protocol)?;
                }
                if !report.valid() {
                    return Err(Fault::Protocol);
                }
                reports.push(report);
            }
            if !rest.is_empty() {
                return Err(Fault::Protocol);
            }
            return Ok(Some(Diagnostic::ATrustTcp(reports)));
        }
        if self.topic != DERP_RETRY_V1 {
            return Ok(None);
        }
        let (retry, rest) = postcard::take_from_bytes::<Option<DerpRetry>>(&self.payload)
            .map_err(|_| Fault::Protocol)?;
        if !rest.is_empty() || retry.is_some_and(|r| !r.valid()) {
            return Err(Fault::Protocol);
        }
        Ok(Some(Diagnostic::DerpRetry(retry)))
    }
}
