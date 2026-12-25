#![doc = include_str!("../README.md")]

use std::sync::{Arc, LazyLock, OnceLock};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        ClientConfig, RootCertStore,
        client::{Resumption, danger::ServerCertVerifier},
        crypto::{CryptoProvider, ring::kx_group::SECP384R1},
        version::TLS13,
    },
};
pub use tokio_rustls::{client::TlsStream, rustls::pki_types::ServerName};
use url::Url;

// Keep the upstream provider. The control client supplies its own hybrid
// group in pq_or_p384_config, independently of the default ring group list.
#[allow(deprecated)]
fn default_provider() -> CryptoProvider {
    tokio_rustls::rustls::crypto::ring::default_provider()
}

#[cfg(feature = "insecure")]
mod insecure;

#[cfg(feature = "insecure")]
pub use insecure::connect_insecure;

mod derp;
mod pinned;
mod pq;

pub use derp::connect_derp;
pub use pinned::connect_pinned;

static ROOT_CERT_STORE: LazyLock<Arc<RootCertStore>> = LazyLock::new(|| {
    Arc::new(RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.into(),
    })
});

/// Carry the URL's origin through both /key and the control upgrade. A plain
/// TLS name (e.g. a DERP connection) can never inherit an origin exception.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    name: ServerName<'static>,
    control_port: Option<u16>,
}

static CONTROL: OnceLock<(Endpoint, Arc<dyn ServerCertVerifier>)> = OnceLock::new();

/// One immutable HTTPS control origin per PagaLink session process.
pub fn set_control_verifier(
    url: &Url,
    verifier: Arc<dyn ServerCertVerifier>,
) -> std::io::Result<()> {
    let endpoint = server_name(url)
        .filter(|e| e.control_port.is_some() && url.path() == "/")
        .ok_or(std::io::ErrorKind::InvalidInput)?;
    CONTROL
        .set((endpoint, verifier))
        .map_err(|_| std::io::ErrorKind::AlreadyExists.into())
}

impl Endpoint {
    fn configure(&self, config: &mut ClientConfig) {
        if let Some((control, verifier)) = CONTROL.get()
            && control == self
        {
            config
                .dangerous()
                .set_certificate_verifier(verifier.clone());
            config.resumption = Resumption::disabled();
        }
    }
}

/// Establishes a TLS stream with a server over an existing connection.
///
/// See module-level documentation for information on root certificates.
pub async fn connect<Io>(server_name: ServerName<'_>, io: Io) -> std::io::Result<TlsStream<Io>>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    connect_alpn::<Io>(
        Endpoint {
            name: server_name.to_owned(),
            control_port: None,
        },
        io,
        [],
    )
    .await
}

/// Establishes a TLS stream with a server over an existing connection, with an optional set of
/// ALPN protocols to negotiate.
///
/// See module-level documentation for information on root certificates.
pub async fn connect_alpn<Io>(
    server_name: Endpoint,
    io: Io,
    alpn: impl IntoIterator<Item = Vec<u8>>,
) -> tokio::io::Result<TlsStream<Io>>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    // Pin the ring provider explicitly. `ClientConfig::builder()` auto-detects the
    // process-default provider and panics when feature unification enables both
    // ring and aws-lc-rs (e.g. another dependency pulls aws-lc-rs into the final
    // binary). Being explicit keeps this ring-only and panic-free.
    let mut rustls_config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("rustls provider/protocol setup failed: {e}"),
            )
        })?
        .with_root_certificates(ROOT_CERT_STORE.clone())
        .with_no_client_auth();

    rustls_config
        .alpn_protocols
        .extend(alpn.into_iter().map(|x| x.to_owned()));

    server_name.configure(&mut rustls_config);
    let connector = TlsConnector::from(Arc::new(rustls_config));

    let stream = connector.connect(server_name.name, io).await?;

    Ok(stream)
}

/// [`connect_alpn`] over TLS 1.3 with only the post-quantum `X25519MLKEM768` and P-384 key exchanges.
/// The server picks one.
///
/// As in Go's `tlsModePQOrP384` (`control/controlhttp/client.go`), 256-bit curves are not offered on
/// their own, so this fails against a server that supports nothing else. The caller falls back to
/// [`connect_alpn`].
pub async fn connect_pq_or_p384<Io>(
    server_name: Endpoint,
    io: Io,
    alpn: impl IntoIterator<Item = Vec<u8>>,
) -> std::io::Result<TlsStream<Io>>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    let mut config = pq_or_p384_config(ROOT_CERT_STORE.clone())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    config.alpn_protocols.extend(alpn);
    server_name.configure(&mut config);
    TlsConnector::from(Arc::new(config))
        .connect(server_name.name, io)
        .await
}

fn pq_or_p384_config(
    roots: Arc<RootCertStore>,
) -> Result<ClientConfig, tokio_rustls::rustls::Error> {
    let provider = CryptoProvider {
        kx_groups: vec![pq::X25519MLKEM768, SECP384R1],
        ..default_provider()
    };
    Ok(ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// Only HTTPS control traffic has a port eligible for a control verifier.
pub fn server_name(url: &Url) -> Option<Endpoint> {
    let control_port = if url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && matches!(url.path(), "/" | "/key" | "/ts2021")
    {
        url.port_or_known_default()
    } else {
        None
    };
    Some(Endpoint {
        name: host_server_name(url.host_str()?)?.to_owned(),
        control_port,
    })
}

/// The [`ServerName`] of a host as a URL has it. A URL puts an IPv6 address in brackets, which are
/// not part of the TLS name (Go `url.URL.Hostname`).
pub fn host_server_name(host: &str) -> Option<ServerName<'_>> {
    let address = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'));
    ServerName::try_from(address.unwrap_or(host)).ok()
}

#[cfg(test)]
mod tests {
    use tokio_rustls::{
        TlsAcceptor,
        rustls::{
            NamedGroup, ServerConfig,
            crypto::{
                SupportedKxGroup,
                ring::kx_group::{SECP256R1, X25519},
            },
            pki_types::PrivateKeyDer,
        },
    };

    use super::*;

    /// The group a [`pq_or_p384_config`] client agrees on with a server that supports `groups`.
    async fn negotiate(
        groups: &[&'static dyn SupportedKxGroup],
    ) -> std::io::Result<Option<NamedGroup>> {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["control.example".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let provider = CryptoProvider {
            kx_groups: groups.to_vec(),
            ..default_provider()
        };
        let server = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
            )
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let connector = TlsConnector::from(Arc::new(pq_or_p384_config(Arc::new(roots)).unwrap()));
        let name = ServerName::try_from("control.example").unwrap();
        let (client, _server) = tokio::join!(
            connector.connect(name, client_io),
            TlsAcceptor::from(Arc::new(server)).accept(server_io),
        );
        let client = client?;
        Ok(client
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|group| group.name()))
    }

    #[tokio::test]
    async fn strong_client_takes_pq_then_p384_and_never_a_256_bit_curve() {
        let pq = pq::X25519MLKEM768;
        for (server, want) in [
            (vec![pq], NamedGroup::X25519MLKEM768),
            (vec![X25519, SECP384R1, pq], NamedGroup::X25519MLKEM768),
            (vec![X25519, SECP256R1, SECP384R1], NamedGroup::secp384r1),
        ] {
            assert_eq!(negotiate(&server).await.unwrap(), Some(want), "{server:?}");
        }
        assert!(negotiate(&[X25519, SECP256R1]).await.is_err());
    }
}
