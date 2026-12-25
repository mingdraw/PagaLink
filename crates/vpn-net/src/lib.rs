#![forbid(unsafe_code)]
#[cfg(feature = "ip")]
pub mod http;
#[cfg(feature = "ip")]
pub mod ip;

use pagalink_contracts::{
    Fault, GatewayAddress, GatewayCertificate, Profile, Result, Scheme, Target,
    wire::{ChallengeKind, GatewayInfo, now},
};
use pagalink_gateway_tls::{Review, client};
use pagalink_transport::Prompts;
use std::{pin::Pin, sync::Arc, time::Duration};
use tokio::{net::TcpStream, time::timeout};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{self, CertificateError, pki_types::ServerName},
};

pub type Connection = TlsStream<TcpStream>;
/// Plugins with a dedicated physical dialer use it for the initial certificate
/// check as well as the second handshake after interactive approval.
pub type Dialer =
    fn(&Target) -> Pin<Box<dyn Future<Output = std::io::Result<TcpStream>> + Send + '_>>;

/// Outer connections only. No system proxy, redirects or unbound retry.
#[derive(Clone)]
pub struct Gateway {
    endpoint: Target,
    pin: Option<[u8; 32]>,
    dialer: Option<Dialer>,
}

async fn outer(endpoint: &Target) -> Result<TcpStream> {
    #[cfg(target_os = "macos")]
    let socket = {
        let addr = endpoint.to_string();
        tokio::task::spawn_blocking(move || {
            use pagalink_transport::egress::{connect_gateway, node_addresses};
            let addrs = node_addresses(&addr).map_err(|_| Fault::GatewayConnect)?;
            let mut error = Fault::GatewayConnect;
            for address in addrs.into_iter().take(8) {
                match connect_gateway(address, Duration::from_secs(4)) {
                    Ok(socket) => {
                        socket.set_nonblocking(true)?;
                        return Ok(socket);
                    }
                    Err(e) => error = connect_error(e),
                }
            }
            Err(error)
        })
        .await
        .map_err(|_| Fault::ProcessLost)??
    };
    #[cfg(target_os = "macos")]
    let socket = TcpStream::from_std(socket)?;
    #[cfg(not(target_os = "macos"))]
    let socket = TcpStream::connect((endpoint.host.as_str(), endpoint.port))
        .await
        .map_err(connect_error)?;
    socket.set_nodelay(true)?;
    Ok(socket)
}

fn connect_error(e: std::io::Error) -> Fault {
    match e.kind() {
        std::io::ErrorKind::ConnectionRefused => Fault::GatewayRefused,
        std::io::ErrorKind::TimedOut => Fault::GatewayTimeout,
        _ => Fault::GatewayConnect,
    }
}

fn handshake_error(e: std::io::Error) -> Fault {
    use CertificateError::*;
    match e
        .get_ref()
        .and_then(|err| err.downcast_ref::<rustls::Error>())
    {
        Some(rustls::Error::InvalidCertificate(cause)) => match cause {
            UnknownIssuer => Fault::CertificateIssuer,
            NotValidForName | NotValidForNameContext { .. } => Fault::CertificateName,
            Expired | NotValidYet | ExpiredContext { .. } | NotValidYetContext { .. } => {
                Fault::CertificateTime
            }
            ApplicationVerificationFailure => Fault::CertificateChanged,
            _ => Fault::Certificate,
        },
        _ => Fault::GatewayTls,
    }
}

impl Gateway {
    pub fn new(endpoint: Target, pin: Option<[u8; 32]>) -> Self {
        Self {
            endpoint,
            pin,
            dialer: None,
        }
    }
    pub fn endpoint(&self) -> &Target {
        &self.endpoint
    }
    pub fn certificate_pin(&self) -> Option<[u8; 32]> {
        self.pin
    }
    pub async fn connect(&self) -> Result<Connection> {
        self.handshake(None).await
    }
    async fn handshake(&self, review: Option<Review>) -> Result<Connection> {
        timeout(Duration::from_secs(12), async {
            let host = &self.endpoint.host;
            let name = ServerName::try_from(host.clone()).map_err(|_| Fault::InvalidGateway)?;
            let config = client(host, self.pin, review).map_err(|_| Fault::Certificate)?;
            let stream = match self.dialer {
                Some(dial) => dial(&self.endpoint).await.map_err(connect_error)?,
                None => outer(&self.endpoint).await?,
            };
            TlsConnector::from(Arc::new(config))
                .connect(name, stream)
                .await
                .map_err(handshake_error)
        })
        .await
        .map_err(|_| Fault::GatewayTimeout)?
    }
    pub async fn relay(&self) -> Result<Connection> {
        if self.pin.is_none() {
            return Err(Fault::Certificate);
        }
        let stream = self.connect().await?;
        if stream.get_ref().1.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
            return Err(Fault::GatewayTls);
        }
        Ok(stream)
    }
    pub async fn check(
        address: &GatewayAddress,
        pin: Option<[u8; 32]>,
        review: Option<Review>,
    ) -> Result<GatewayInfo> {
        Self::check_using(address, pin, review, None).await
    }
    pub async fn check_using(
        address: &GatewayAddress,
        pin: Option<[u8; 32]>,
        review: Option<Review>,
        dialer: Option<Dialer>,
    ) -> Result<GatewayInfo> {
        if address.scheme != Scheme::Https {
            return Err(Fault::GatewayUpgrade);
        }
        let mut gateway = Self::new(address.target.clone(), pin);
        gateway.dialer = dialer;
        gateway.handshake(review).await?;
        Ok(GatewayInfo::Tls)
    }
    /// Hold the first authenticated socket for login. A retry is possible only
    /// before writing any HTTP or authentication material to the wire.
    pub async fn login(profile: &Profile, prompts: &Prompts) -> Result<(Self, Connection)> {
        Self::login_using(profile, prompts, None).await
    }
    pub async fn login_using(
        profile: &Profile,
        prompts: &Prompts,
        dialer: Option<Dialer>,
    ) -> Result<(Self, Connection)> {
        let mut gateway = Self::new(
            profile.https_endpoint()?,
            profile.certificate.as_ref().map(|c| c.sha256),
        );
        gateway.dialer = dialer;
        let review =
            (gateway.pin.is_none() && prompts.can_review_certificate()).then(Review::default);
        let socket = match gateway.handshake(review.clone()).await {
            Ok(socket) => socket,
            Err(e) => {
                let Some(leaf) = review.and_then(|r| r.rejected()) else {
                    return Err(e);
                };
                let cert = GatewayCertificate {
                    profile: profile.id,
                    protocol: profile.protocol,
                    target: gateway.endpoint.clone(),
                    sha256: leaf.sha256,
                    not_after: leaf.not_after,
                    name_matches: leaf.name_matches,
                };
                let answer = prompts
                    .ask(ChallengeKind::Certificate(cert), vec![])
                    .await?;
                if !answer.matches(b"confirmed") {
                    return Err(Fault::Cancelled);
                }
                if leaf.not_after <= now() {
                    return Err(Fault::CertificateTime);
                }
                gateway.pin = Some(leaf.sha256);
                gateway.connect().await?
            }
        };
        Ok((gateway, socket))
    }
}
