//! Cross-process interoperability on loopback. All endpoint, certificate,
//! identity and traffic data are created solely for these tests.
#[path = "protocols/derp.rs"]
mod derp;
#[path = "protocols/headscale.rs"]
mod headscale;
#[path = "protocols/relay.rs"]
mod relay;
#[path = "protocols/ssl.rs"]
mod ssl;
mod support;

use pagalink_contracts::{wire::*, *};
use pagalink_core::{Engine, ProfileStatus};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::{TcpListener, TcpStream},
    time::{Duration, timeout},
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

const WAIT: Duration = Duration::from_secs(16);

struct Endpoint {
    listen: TcpListener,
    tls: TlsAcceptor,
    fingerprint: [u8; 32],
}

impl Endpoint {
    async fn new() -> Self {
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
    fn origin(&self) -> String {
        format!("https://{}", self.listen.local_addr().unwrap())
    }
    async fn accept(&self) -> std::io::Result<TlsStream<TcpStream>> {
        self.tls.accept(self.listen.accept().await?.0).await
    }
}

fn engine(profiles: Vec<Profile>, rules: Vec<Rule>) -> Engine {
    Engine::new(&Settings {
        profiles,
        rules,
        ..Default::default()
    })
    .unwrap()
    .with_test_plugins(support::plugin_dir())
}

async fn status(
    engine: &Engine,
    id: SessionId,
    done: impl Fn(&ProfileStatus) -> bool,
) -> ProfileStatus {
    let mut events = engine.subscribe();
    timeout(WAIT, async {
        loop {
            let s = engine.status(id.profile).unwrap();
            assert_eq!(s.id, id);
            if done(&s) {
                return s;
            }
            assert!(
                s.phase.active(),
                "unexpected state {:?} {:?}",
                s.phase,
                s.error
            );
            events.changed().await.unwrap();
        }
    })
    .await
    .expect("plugin status timed out")
}

async fn ready(engine: &Engine, id: SessionId) -> ProfileStatus {
    status(engine, id, |s| s.phase == Phase::Ready).await
}

async fn open(engine: &Engine, id: Uuid, target: &Target) -> DuplexStream {
    let flow = timeout(WAIT, engine.open(Some(id), target.clone()))
        .await
        .unwrap()
        .unwrap();
    let (app, peer) = tokio::io::duplex(8192);
    tokio::spawn(flow.relay(peer));
    app
}

async fn echo(app: &mut DuplexStream, expected: &[u8]) {
    timeout(WAIT, async {
        app.write_all(expected).await.unwrap();
        let mut result = vec![0; expected.len()];
        app.read_exact(&mut result).await.unwrap();
        assert_eq!(result, expected);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn all_production_plugins_report_their_own_compatible_identity() {
    let engine = engine(vec![], vec![]);
    for &p in Protocol::SUPPORTED {
        let advertised = engine.check_plugin(p).await.unwrap();
        p.plugin().verify(&advertised).unwrap();
    }
    engine.shutdown().await;
}
