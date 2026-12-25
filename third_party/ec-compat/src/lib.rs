//! PagaLink runtime subset of ec-compat 1.4.1. See PAGALINK.md for provenance.
pub mod auth;
pub mod config;
pub mod engine {
    pub mod data_plane;
    pub mod ip_packet;
    pub mod netstack;
    pub mod session;
}
pub mod modern;
pub mod password;
mod probe;
pub mod session_status;
pub mod special_tls11;
mod token_http;
mod trust;
pub mod tunnel;
pub mod xml;

use std::fmt::{Display, Formatter};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportFailure {
    UnknownIssuer,
    WrongHost,
    CertificateTime,
    CertificateChanged,
    Certificate,
    Tls,
    Refused,
    Timeout,
    Connect,
    Transfer,
}

#[derive(Debug)]
pub enum Error {
    Message(String),
    Transport(TransportFailure),
    /// The initial read failed before any challenge or password submission.
    SetupTimeout,
    SetupInterrupted,
    Http(&'static str, u16),
    Response(&'static str),
    SetupRejected(&'static str),
    PasswordConfig,
    ChangePassword,
    NoLayer3,
    Auth(i64, auth::AuthState),
}

// Preserve the upstream Error(String) constructor in unmodified modules.
// Only typed variants carry diagnostics across the adapter boundary.
fn message(text: String) -> Error {
    Error::Message(text)
}
use message as Error;

impl Display for Error {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Message(text) => formatter.write_str(text),
            Self::Transport(kind) => write!(formatter, "gateway transport failed ({kind:?})"),
            Self::SetupTimeout => formatter.write_str("login setup timed out"),
            Self::SetupInterrupted => formatter.write_str("login setup was interrupted"),
            Self::Http(stage, status) => {
                write!(formatter, "gateway {stage} returned HTTP {status}")
            }
            Self::Response(stage) => write!(formatter, "invalid gateway {stage} response"),
            Self::SetupRejected(stage) => write!(formatter, "gateway rejected {stage}"),
            Self::PasswordConfig => {
                formatter.write_str("unsupported gateway password configuration")
            }
            Self::ChangePassword => formatter.write_str("password change required"),
            Self::NoLayer3 => formatter.write_str("gateway supplied no L3 configuration"),
            Self::Auth(code, state) => match auth::auth_error_message(*code) {
                Some(reason) => write!(formatter, "{reason}（错误码 {code}）"),
                None => write!(
                    formatter,
                    "网关认证失败（error_code={code}, state={state:?}）"
                ),
            },
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Message(error.to_string())
    }
}

impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Self::Message(error.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;
