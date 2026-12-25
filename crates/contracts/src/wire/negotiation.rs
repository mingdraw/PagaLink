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
        let available = if version >= 21 { NOTICES } else { 0 };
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
        self.read_with(input, &mut FrameBuf::default()).await
    }

    pub async fn read_with(
        self,
        input: &mut (impl AsyncRead + Unpin),
        scratch: &mut FrameBuf,
    ) -> Result<Message> {
        let msg = Frame::read_version(input, scratch, self.version())
            .await?
            .accept_version(self.id, self.version())?;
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
