//! Diagnostic notices. No target, target hash, address, port, identity,
//! gateway-provided text, payload or opaque application identifiers.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ATrustTcpPath {
    Unselected,
    NativeName,
    FakeIpName,
    NativeStatic,
    NativeDns,
    TunnelDns,
    StaticDns,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ATrustTcpState {
    SelectionFailed,
    NodeFailed,
    InitFailed,
    AddressFailed,
    AuthorizationFailed,
    ConnectFailed,
    Connected,
    LocalClosed,
    PeerClosed,
    Interrupted,
    InvalidFrame,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ATrustTcpReply {
    Short,
    Bound,
    Reusable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ATrustTcpClose {
    Frame,
    TlsNotify,
}

/// V2 observations start only once the node has authorized CONNECT.
/// All timestamps, including the first nonempty upload, share the dial origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ATrustTcpFrames {
    pub status_wait_started_ms: u32,
    pub sent_empty: bool,
    pub received_empty: bool,
    pub first_upload_ms: Option<u32>,
    pub peer_close: Option<ATrustTcpClose>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ATrustTcpReport {
    /// Only a serial number within this plugin instance. Independent of the host.
    pub sequence: u32,
    pub path: ATrustTcpPath,
    pub state: ATrustTcpState,
    pub elapsed_ms: u32,
    pub opened_ms: Option<u32>,
    /// Only set once the optional bind address or first frame is complete.
    pub reply: Option<ATrustTcpReply>,
    pub first_reply_ms: Option<u32>,
    pub uploaded: bool,
    pub upload_eof: bool,
    // Keep the v1 encoding intact. Topic 3 pairs each v1 row with its
    // extension; a v1 decoder must never consume the next row as details.
    #[serde(skip)]
    pub frames: Option<ATrustTcpFrames>,
}

impl ATrustTcpReport {
    /// One bounded batch per heartbeat. The worst-case encoding fits 1024 bytes.
    pub const LIMIT: usize = 16;

    pub(super) fn valid(&self) -> bool {
        use ATrustTcpState::*;
        let opened = matches!(
            self.state,
            Connected | LocalClosed | PeerClosed | Interrupted | InvalidFrame
        );
        self.sequence != 0
            && (self.path == ATrustTcpPath::Unselected) == (self.state == SelectionFailed)
            && self.opened_ms.is_some() == opened
            && self.opened_ms.is_none_or(|ms| ms <= self.elapsed_ms)
            && self.first_reply_ms.is_none_or(|ms| {
                self.opened_ms.is_some_and(|open| open <= ms) && ms <= self.elapsed_ms
            })
            && (opened || (self.reply.is_none() && !self.uploaded && !self.upload_eof))
            && self.frames.is_none_or(|f| {
                (opened || self.state == ConnectFailed)
                    && f.status_wait_started_ms <= self.opened_ms.unwrap_or(self.elapsed_ms)
                    && (!f.received_empty || opened)
                    && f.peer_close.is_some() == (self.state == PeerClosed)
                    && f.first_upload_ms.is_some() == self.uploaded
                    && f.first_upload_ms.is_none_or(|ms| {
                        self.opened_ms.is_some_and(|open| open <= ms) && ms <= self.elapsed_ms
                    })
            })
    }
}
