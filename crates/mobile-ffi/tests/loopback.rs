#![cfg(all(feature = "atrust", not(any(target_os = "android", target_os = "ios"))))]
//! Public mobile API, two independent loopback TLS gateways. No session
//! executables, OS vault, physical DNS, real SMS dispatch or system routes.
use pagalink_mobile::*;
use rsa::traits::PublicKeyParts;
use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

static LOGIN: LazyLock<Value> = LazyLock::new(|| {
    let key = rsa::RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 2048)
        .unwrap()
        .to_public_key();
    json!({"data":{
        "authServerInfoList":[{"loginDomain":"","authType":"auth/psw"}],
        "isLogin":0,"pubKey":key.n().to_str_radix(16),
        "pubKeyExp":key.e().to_string(),"antiReplayRand":"fixture-nonce"
    }})
});
const USER: &str = "synthetic-account";
const PASSWORD: &str = "loopback-only-secret";
const HOST: &str = "10.42.7.8";
const PORT: u16 = 8090;

async fn gateway() -> (String, Arc<AtomicUsize>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    #[expect(deprecated, reason = "same ring provider as the pinned client")]
    let provider = rustls::crypto::ring::default_provider();
    let tls = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = tcp.local_addr().unwrap();
    let sent = Arc::new(AtomicUsize::new(0));
    let count = sent.clone();
    tokio::spawn(async move {
        while let Ok((socket, _)) = tcp.accept().await {
            let acceptor = acceptor.clone();
            let count = count.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(socket).await else {
                    return;
                };
                let mut reader = BufReader::new(tls);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut words = line.split_whitespace();
                let method = words.next().unwrap().to_owned();
                let uri = words.next().unwrap().split('?').next().unwrap().to_owned();
                let mut len = 0;
                loop {
                    line.clear();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    if line.trim().is_empty() {
                        break;
                    }
                    if let Some(n) = line.to_lowercase().strip_prefix("content-length:") {
                        len = n.trim().parse().unwrap();
                    }
                }
                assert!(len < 32768);
                let mut data = vec![0; len];
                reader.read_exact(&mut data).await.unwrap();
                let mut cookie = "";
                let body=match (method.as_str(),uri.as_str()) {
                    ("GET","/passport/v1/public/authConfig")=>LOGIN.clone(),
                    ("POST","/passport/v1/auth/psw")=>{
                        cookie="Set-Cookie: sid=local-session; Path=/; Secure; HttpOnly\r\n";
                        json!({"code":0,"data":{"ticket":"fixture-ticket"}})
                    }
                    ("POST","/controller/v1/public/reportEnv")=>json!({"code":0}),
                    ("GET","/passport/v1/auth/authCheck")=>json!({"code":0,"data":{"nextService":"auth/sms"}}),
                    ("GET","/passport/v1/public/phoneNumber")=>json!({"code":0,"data":{"phoneNumber":["local-test"]}}),
                    ("GET","/passport/v1/auth/sms")=>{
                        count.fetch_add(1,SeqCst);
                        json!({"code":0,"data":{}})
                    }
                    ("POST","/passport/v1/auth/sms")=>{
                        assert_eq!(data,b"code=345678&skipSecondaryAuth=1");
                        json!({"code":0,"data":{}})
                    }
                    ("GET","/passport/v1/user/onlineInfo")=>json!({"data":{"username":USER}}),
                    ("POST","/controller/v1/user/clientResource")=>json!({"data":{"appList":{"data":{
                        "appInfo":[{"apps":[{"id":"web","nodeGroupId":"n","addressList":[{"host":HOST,"protocol":"tcp","port":PORT.to_string()}]}]}],
                        "config":{"nodeGroupConf":{"majorNodeGroup":{"id":"n"},"nodeGroupList":[{"id":"n","addressInfo":[{"type":"wan","address":address.to_string()}]}]}}
                    }}}}),
                    _=>json!({"code":0,"data":{}}),
                }.to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{cookie}Connection: close\r\n\r\n{body}",
                    body.len()
                );
                let mut tls = reader.into_inner();
                let _ = tls.write_all(response.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (format!("https://{address}"), sent)
}
#[derive(Default)]
struct Native {
    keys: Mutex<HashMap<String, Vec<u8>>>,
    generation: AtomicU64,
    plans: Mutex<Vec<TunnelPlan>>,
}
impl SecureVault for Native {
    fn read_key(&self, key: String) -> KeyRead {
        match self.keys.lock().unwrap().get(&key) {
            Some(v) => KeyRead::Found { value: v.clone() },
            None => KeyRead::Missing,
        }
    }
    fn write_key(&self, key: String, value: Vec<u8>) -> bool {
        self.keys.lock().unwrap().insert(key, value);
        true
    }
    fn delete_key(&self, key: String) -> bool {
        self.keys.lock().unwrap().remove(&key);
        true
    }
}
impl SocketProtector for Native {
    fn protect(&self, _: i32) -> bool {
        false
    }
    fn resolve_physical(&self, _: String) -> Vec<String> {
        vec![]
    }
}
impl TunnelHost for Native {
    fn apply(&self, plan: TunnelPlan) -> TunnelAttachment {
        let full = plan.mode == TunnelMode::All;
        if !full {
            self.generation.store(plan.generation, SeqCst);
        }
        self.plans.lock().unwrap().push(plan);
        if full {
            TunnelAttachment::Rejected
        } else {
            TunnelAttachment::PacketFlow
        }
    }
    fn active(&self, id: u64) -> bool {
        self.generation.load(SeqCst) == id
    }
    fn write_packets(&self, id: u64, _: Vec<Vec<u8>>) -> bool {
        self.active(id)
    }
    fn stop(&self, id: u64) {
        let _ = self.generation.compare_exchange(id, 0, SeqCst, SeqCst);
    }
}
fn network() -> PhysicalNetwork {
    PhysicalNetwork {
        ipv4_interface: Some(1),
        ipv6_interface: None,
        gateway: None,
        dns_servers: vec!["192.0.2.1".into()],
        lan_prefixes: vec![],
        sleeping: false,
    }
}
fn redacted(text: &str) {
    for value in [
        USER,
        PASSWORD,
        "fixture-ticket",
        "local-session",
        "\"345678\"",
        "local-test",
    ] {
        assert!(
            !text.contains(value),
            "private fixture reached observable state"
        );
    }
}
async fn wait(core: &MobileCore, condition: impl Fn(&CoreSnapshot) -> bool) {
    let result = timeout(Duration::from_secs(10), async {
        loop {
            let snapshot = core.snapshot();
            redacted(&format!("{snapshot:?}"));
            if condition(&snapshot) {
                break;
            }
            let event = core.next_event(snapshot.sequence).await;
            assert!(event.sequence > snapshot.sequence);
            redacted(&format!("{event:?}"));
        }
    })
    .await;
    assert!(
        result.is_ok(),
        "no transition, last state {:?}",
        core.snapshot()
    );
}
async fn connect(core: &MobileCore, alias: &str) -> String {
    let (gateway, count) = gateway().await;
    let before = core.snapshot().version;
    let id = core
        .save_profile(
            before,
            None,
            ProfileDraft {
                alias: alias.into(),
                kind: VpnKind::ATrust,
                gateway,
                skip_node_certificate_check: false,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        core.remove_profile(before, id.clone()).await,
        Err(CoreError::Stale)
    ));
    let review = core
        .inspect_gateway(id.clone(), core.snapshot().version)
        .await
        .unwrap();
    let sha = review.certificate.unwrap().sha256;
    assert_eq!(sha.len(), 32);
    let approved = core
        .review_gateway(
            id.clone(),
            review.ticket.clone(),
            sha.clone(),
            TrustDecision::Remember,
        )
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        core.review_gateway(id.clone(), review.ticket, sha, TrustDecision::Once)
            .await,
        Err(CoreError::Stale)
    ));
    assert_eq!(approved.realms.len(), 1);
    core.login(
        id.clone(),
        approved.ticket,
        Some(0),
        USER.into(),
        PASSWORD.into(),
        true,
        false,
    )
    .await
    .unwrap();
    wait(core, |v| {
        v.profiles
            .iter()
            .any(|p| p.profile == id && p.pending_challenge.is_some())
    })
    .await;
    let confirmation = core.challenge(id.clone()).unwrap().unwrap();
    assert!(matches!(confirmation.prompt, Prompt::ConfirmSms));
    assert_eq!(count.load(SeqCst), 0);
    assert!(matches!(
        core.submit_text(confirmation.key.clone(), "345678".into(), false)
            .await,
        Err(CoreError::Invalid)
    ));
    core.confirm_challenge(confirmation.key.clone())
        .await
        .unwrap();
    wait(core, |v| {
        v.profiles.iter().any(|p| {
            p.profile == id
                && p.pending_challenge
                    .as_ref()
                    .is_some_and(|q| q != &confirmation.key.question)
        })
    })
    .await;
    assert!(matches!(
        core.confirm_challenge(confirmation.key).await,
        Err(CoreError::Stale)
    ));
    let q = core.challenge(id.clone()).unwrap().unwrap();
    assert!(matches!(q.prompt, Prompt::SmsReceipt { status: 200, .. }));
    core.submit_text(q.key.clone(), "345678".into(), false)
        .await
        .unwrap();
    wait(core, |v| {
        v.profiles
            .iter()
            .any(|p| p.profile == id && p.phase == SessionState::Ready)
    })
    .await;
    assert!(matches!(
        core.submit_text(q.key, "345678".into(), false).await,
        Err(CoreError::Stale)
    ));
    assert_eq!(count.load(SeqCst), 1);
    id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mobile_commands_keep_challenges_routes_and_reports_separate() {
    LazyLock::force(&LOGIN);
    let dir = tempfile::tempdir().unwrap();
    let native = Arc::new(Native::default());
    let open = || {
        MobileCore::open(
            dir.path().to_str().unwrap().into(),
            native.clone(),
            native.clone(),
            native.clone(),
            network(),
        )
    };
    let core = open().unwrap();
    assert!(matches!(open(), Err(CoreError::Host)));
    let caps = core.snapshot().capabilities;
    assert!(caps.tunnel && !caps.socks && !caps.plugin_upgrade && !caps.service_install);
    let a = connect(&core, "fixture-a").await;
    let b = connect(&core, "fixture-b").await;
    core.move_profile(core.snapshot().version, b.clone(), a.clone())
        .await
        .unwrap();
    assert_eq!(core.snapshot().profiles[0].profile, b);
    assert_eq!(core.routes(0, 256).unwrap().len(), 2);
    assert!(core.routes(0, 257).is_err());
    wait(&core, |s| s.conflict_count > 0).await;
    let row = core.conflicts(0, 10).unwrap().remove(0);
    assert_eq!(row.owners.len(), 2);
    let path = || core.check_path(None, HOST.into(), PORT).unwrap();
    assert!(path().owner.is_none());
    assert!(core.check_path(None, "198.19.22.45".into(), PORT).is_err());
    core.prefer(core.snapshot().version, row.scope, b.clone())
        .await
        .unwrap();
    assert_eq!(path().owner.as_ref(), Some(&b));
    let preference = core.preferences(0, 1).unwrap().remove(0);
    core.clear_preference(core.snapshot().version, preference.key)
        .await
        .unwrap();
    assert!(path().owner.is_none());
    let report = core.export_report(a.clone()).unwrap();
    redacted(&report);
    for excluded in [HOST, "127.0.0.1", "fixture-a", "fixture-b"] {
        assert!(!report.contains(excluded));
    }
    core.set_tunnel(core.snapshot().version, TunnelMode::Split)
        .await
        .unwrap();
    wait(&core, |s| s.tunnel == TunnelState::Split).await;
    let first = native.generation.load(SeqCst);
    assert_ne!(first, 0);
    assert!(!core.input_packets(first, vec![vec![0; 64]; 33]));
    core.set_tunnel(core.snapshot().version, TunnelMode::All)
        .await
        .unwrap();
    wait(&core, |s| s.tunnel == TunnelState::Fallback).await;
    assert!(
        native
            .plans
            .lock()
            .unwrap()
            .iter()
            .any(|plan| plan.mode == TunnelMode::All)
    );
    core.set_tunnel(core.snapshot().version, TunnelMode::Off)
        .await
        .unwrap();
    wait(&core, |s| s.tunnel == TunnelState::Off).await;
    assert_eq!(native.generation.load(SeqCst), 0);
    assert!(!core.input_packets(first, vec![vec![0x45; 64]]));
    core.disconnect(b.clone()).await.unwrap();
    wait(&core, |s| s.profiles[0].phase == SessionState::Offline).await;
    assert_eq!(path().owner.as_ref(), Some(&a));
    core.disconnect_all().await.unwrap();
    wait(&core, |s| {
        s.profiles.iter().all(|p| p.phase == SessionState::Offline)
    })
    .await;
    core.forget_credentials(b.clone()).await.unwrap();
    core.remove_profile(core.snapshot().version, b.clone())
        .await
        .unwrap();
    core.sleep().unwrap();
    core.network_changed(network()).unwrap();
    core.shutdown();
    assert!(core.snapshot().stopped);
    assert!(matches!(core.profile(a.clone()), Err(CoreError::Closed)));
    let reopened = open().unwrap();
    // Sequence zero is the pre-worker configuration snapshot. Credential
    // references are read on its first publication, never on the UI thread.
    wait(&reopened, |v| v.sequence > 0).await;
    let state = reopened.snapshot();
    assert_eq!(state.profiles.len(), 1);
    assert_eq!(state.profiles[0].profile, a);
    assert!(state.profiles[0].saved);
    assert!(reopened.profile(b).is_err());
    reopened.shutdown();
}
