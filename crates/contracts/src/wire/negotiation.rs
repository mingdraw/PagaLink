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
const MAX_NOTICE: usize = 1024;
const DERP_RETRY_V1: u16 = 1;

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
        supported: NOTICES,
        required: 0,
    };
    pub const ATRUST: Self = Self {
        supported: Self::CURRENT.supported | ATRUST_INITIAL_MAC,
        ..Self::CURRENT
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

    pub fn supports_terminal_selection(self) -> bool {
        self.version() >= 23
    }

    pub fn supports_captcha_link(self) -> bool {
        self.version() >= 24
    }

    pub fn reports_atrust_mac(self) -> bool {
        self.agreement.enabled & ATRUST_INITIAL_MAC != 0
    }

    /// Old hosts still receive the revocation and stop, without a new wire tag.
    pub fn failure(self, reason: Fault) -> Message {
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
        // Keep this exhaustive. An added variant must explicitly choose its
        // wire versions and required features before any pipe can carry it.
        match msg {
            Message::Identify
            | Message::Hello(_)
            | Message::Offer(..)
            | Message::Negotiate(_)
            | Message::Agreement(_) => Err(Fault::Protocol),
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
}

impl Notice {
    pub fn decode(self) -> Result<Option<Diagnostic>> {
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
