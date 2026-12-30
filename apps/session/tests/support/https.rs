use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

pub(super) struct Endpoint {
    pub(super) listen: TcpListener,
    pub(super) tls: TlsAcceptor,
    pub(super) fingerprint: [u8; 32],
}

impl Endpoint {
    pub(super) async fn new() -> Self {
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let fingerprint = Sha256::digest(cert.cert.der().as_ref()).into();
        #[expect(deprecated, reason = "same ring provider as the pinned client")]
        let provider = rustls::crypto::ring::default_provider();
        let tls = rustls::ServerConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())
                    .into(),
            )
            .unwrap();
        Self {
            listen,
            tls: TlsAcceptor::from(std::sync::Arc::new(tls)),
            fingerprint,
        }
    }
    pub(super) fn origin(&self) -> String {
        format!("https://{}", self.listen.local_addr().unwrap())
    }
    pub(super) async fn accept(&self) -> std::io::Result<TlsStream<TcpStream>> {
        self.tls.accept(self.listen.accept().await?.0).await
    }
}
