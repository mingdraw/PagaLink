use thiserror::Error;

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    Ok = 0,
    InvalidArgument = 1,
    ParseFailed = 2,
    NetworkFailed = 3,
    Unauthorized = 4,
    ChallengeRequired = 5,
    InvalidState = 6,
    CryptoFailed = 7,
    NotFound = 8,
    Unsupported = 9,
    Internal = 255,
}

#[derive(Debug, Clone, Error)]
pub enum AtrError {
    #[error("gateway request failed: {0:?}")]
    Http(HttpFailure),
    #[error("TCP data node: {0:?}")]
    Tcp(#[from] TcpFailure),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("parse failed: {0}")]
    ParseFailed(String),
    #[error("network failed: {0}")]
    NetworkFailed(String),
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("challenge required: {0}")]
    ChallengeRequired(String),
    #[error("invalid state: {0}")]
    InvalidState(String),
    #[error("crypto failed: {0}")]
    CryptoFailed(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("internal error: {0}")]
    Internal(String),
}

pub type AtrResult<T> = Result<T, AtrError>;

/// A data node has a separate TLS identity and authorization exchange.
/// Never forward its raw response (which can contain session identifiers).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("{self:?}")]
pub enum TcpFailure {
    Resolve,
    Connect,
    Tls,
    Certificate,
    Issuer,
    Name,
    /// The first certificate time failure and the extent of this group's
    /// connection attempts. Do not return node names or certificates via IPC.
    Validity {
        expired: bool,
        boundary: Option<u64>,
        port: u16,
        published: u16,
        attempted: u16,
    },
    Changed,
    Timeout,
    Closed,
    InvalidResponse,
    Rejected(Option<i64>),
    Destination(u8),
}

impl TcpFailure {
    pub(crate) fn handshake(err: std::io::Error, port: u16, published: u16) -> Self {
        use rustls::{CertificateError as Cert, Error as Tls};
        let validity = |expired, boundary| Self::Validity {
            expired,
            boundary,
            port,
            published,
            attempted: 1,
        };
        if matches!(
            err.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ) {
            return Self::Timeout;
        }
        match err.get_ref().and_then(|e| e.downcast_ref::<Tls>()) {
            Some(Tls::InvalidCertificate(Cert::UnknownIssuer)) => Self::Issuer,
            Some(Tls::InvalidCertificate(Cert::ApplicationVerificationFailure)) => Self::Changed,
            Some(Tls::InvalidCertificate(
                Cert::NotValidForName | Cert::NotValidForNameContext { .. },
            )) => Self::Name,
            Some(Tls::InvalidCertificate(Cert::ExpiredContext { not_after, .. })) => {
                validity(true, Some(not_after.as_secs()))
            }
            Some(Tls::InvalidCertificate(Cert::NotValidYetContext { not_before, .. })) => {
                validity(false, Some(not_before.as_secs()))
            }
            Some(Tls::InvalidCertificate(Cert::Expired)) => validity(true, None),
            Some(Tls::InvalidCertificate(Cert::NotValidYet)) => validity(false, None),
            Some(Tls::InvalidCertificate(_) | Tls::NoCertificatesPresented) => Self::Certificate,
            _ => Self::Tls,
        }
    }

    pub(crate) fn exchange(err: std::io::Error) -> Self {
        match err.kind() {
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => Self::Timeout,
            _ => Self::Closed,
        }
    }
}

// PagaLink: retain only structured error categories, never a request URL, a
// remote message or the response body. reqwest::Error::to_string loses the
// underlying rustls or socket error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpFailure {
    Certificate,
    UnknownIssuer,
    WrongHost,
    CertificateTime,
    CertificateChanged,
    Tls,
    Timeout,
    Refused,
    Connect,
    Transfer,
    Status(u16),
    ConfigRejected(Option<u32>),
    PasswordRejected(PasswordIssue, Option<u32>),
    SmsRequest {
        issue: SmsIssue,
        status: u16,
        code: Option<u32>,
        retry_after: Option<u32>,
    },
    Terminal(u32),
    ReportRejected(Option<u32>),
    CheckRejected(Option<u32>),
    BindingRejected(Option<u32>),
    ReplacementRejected(Option<u32>),
    BindingRequired,
    BindingLimit,
    LinkUnavailable,
    ResourceRejected,
    AuthConfig,
    PasswordResponse,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmsIssue {
    Quota,
    RateLimited,
    NoPhone,
    Captcha,
    Rejected,
    Unconfirmed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordIssue {
    Domain,
    Credentials,
    Locked,
    Other,
}

impl AtrError {
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::InvalidArgument(_) => ErrorCode::InvalidArgument,
            Self::ParseFailed(_) => ErrorCode::ParseFailed,
            Self::NetworkFailed(_) | Self::Http(_) | Self::Tcp(_) => ErrorCode::NetworkFailed,
            Self::Unauthorized(_) => ErrorCode::Unauthorized,
            Self::ChallengeRequired(_) => ErrorCode::ChallengeRequired,
            Self::InvalidState(_) => ErrorCode::InvalidState,
            Self::CryptoFailed(_) => ErrorCode::CryptoFailed,
            Self::NotFound(_) => ErrorCode::NotFound,
            Self::Unsupported(_) => ErrorCode::Unsupported,
            Self::Internal(_) => ErrorCode::Internal,
        }
    }
}

impl From<reqwest::Error> for AtrError {
    fn from(err: reqwest::Error) -> Self {
        use rustls::CertificateError as Cert;
        use std::error::Error;
        let mut cause: Option<&(dyn Error + 'static)> = err.source();
        while let Some(current) = cause {
            if let Some(tls) = current.downcast_ref::<rustls::Error>() {
                return Self::Http(match tls {
                    rustls::Error::InvalidCertificate(Cert::UnknownIssuer) => {
                        HttpFailure::UnknownIssuer
                    }
                    rustls::Error::InvalidCertificate(Cert::ApplicationVerificationFailure) => {
                        HttpFailure::CertificateChanged
                    }
                    rustls::Error::InvalidCertificate(
                        Cert::NotValidForName | Cert::NotValidForNameContext { .. },
                    ) => HttpFailure::WrongHost,
                    rustls::Error::InvalidCertificate(
                        Cert::Expired
                        | Cert::ExpiredContext { .. }
                        | Cert::NotValidYet
                        | Cert::NotValidYetContext { .. },
                    ) => HttpFailure::CertificateTime,
                    rustls::Error::InvalidCertificate(_)
                    | rustls::Error::NoCertificatesPresented => HttpFailure::Certificate,
                    _ => HttpFailure::Tls,
                });
            }
            if let Some(io) = current.downcast_ref::<std::io::Error>() {
                match io.kind() {
                    std::io::ErrorKind::ConnectionRefused => {
                        return Self::Http(HttpFailure::Refused);
                    }
                    std::io::ErrorKind::TimedOut => return Self::Http(HttpFailure::Timeout),
                    _ => {}
                }
                if let Some(inner) = io.get_ref() {
                    cause = Some(inner);
                    continue;
                }
            }
            cause = current.source();
        }
        Self::Http(if err.is_timeout() {
            HttpFailure::Timeout
        } else if err.is_connect() {
            HttpFailure::Connect
        } else {
            HttpFailure::Transfer
        })
    }
}

impl From<serde_json::Error> for AtrError {
    fn from(err: serde_json::Error) -> Self {
        Self::ParseFailed(err.to_string())
    }
}

impl From<url::ParseError> for AtrError {
    fn from(err: url::ParseError) -> Self {
        Self::ParseFailed(err.to_string())
    }
}

impl From<rsa::errors::Error> for AtrError {
    fn from(err: rsa::errors::Error) -> Self {
        Self::CryptoFailed(err.to_string())
    }
}

impl From<std::io::Error> for AtrError {
    fn from(err: std::io::Error) -> Self {
        Self::NetworkFailed(err.to_string())
    }
}
