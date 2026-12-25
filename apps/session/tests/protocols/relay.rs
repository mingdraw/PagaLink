use super::*;
use serde_json::{Value, json};

fn profile(server: String, pin: [u8; 32], client: &str, check: &Target) -> Profile {
    Profile {
        alias: format!("中转 {client}"),
        protocol: Protocol::PagaGateway,
        username: client.to_string(),
        gateway: server,
        options: ConnectionOptions::Relay {
            fingerprint: pin,
            check: check.clone(),
        },
        ..Profile::demo(false)
    }
}

fn grant(p: &Profile, target: &Target) -> Rule {
    Rule {
        id: Uuid::new_v4(),
        profile: p.id,
        kind: RuleKind::Explicit,
        pattern: Pattern::Exact(target.host.clone()),
        port: Some(target.port),
    }
}

async fn frame(socket: &mut TlsStream<TcpStream>) -> Value {
    let size = socket.read_u32().await.unwrap();
    assert!(size <= 8192);
    let mut data = vec![0; size as usize];
    socket.read_exact(&mut data).await.unwrap();
    let req: Value = serde_json::from_slice(&data).unwrap();
    assert_eq!(req["kind"], "open");
    assert_eq!(req["version"], 1);
    assert_eq!(req["port"], 5432);
    assert!(
        req["timeout_ms"]
            .as_u64()
            .is_some_and(|ms| ms > 0 && ms < 12000)
    );
    req
}

async fn reply(socket: &mut TlsStream<TcpStream>, value: Value) {
    let data = serde_json::to_vec(&value).unwrap();
    socket.write_u32(data.len() as u32).await.unwrap();
    socket.write_all(&data).await.unwrap();
    socket.flush().await.unwrap();
}

#[tokio::test]
async fn wrong_relay_fingerprint_stops_before_open_and_token() {
    let endpoint = Endpoint::new().await;
    let mut wrong = endpoint.fingerprint;
    wrong[0] ^= 1;
    let p = profile(
        endpoint.origin(),
        wrong,
        "node",
        &Target::new("db.corp.test", 5432).unwrap(),
    );
    let engine = engine(vec![p.clone()], vec![]);
    let id = engine.connect(p.id, Secret::new("synthetic")).unwrap();
    let accept = timeout(WAIT, endpoint.accept()).await.unwrap();
    assert!(accept.is_err());
    let state = status(&engine, id, |s| !s.phase.active()).await;
    assert_eq!(state.error, Some(Fault::CertificateChanged));
    assert!(state.snapshot.is_none() && state.attempts == 0);
    engine.shutdown().await;
}

#[tokio::test]
async fn parallel_relay_clients_isolate_same_domain_and_keep_peer_stream_alive() {
    let endpoint = Endpoint::new().await;
    let target = Target::new("db.corp.test", 5432).unwrap();
    let denied = Target::new("denied.corp.test", 5432).unwrap();
    let a = profile(endpoint.origin(), endpoint.fingerprint, "desk-a", &target);
    let b = profile(endpoint.origin(), endpoint.fingerprint, "desk-b", &target);
    let engine = engine(vec![a.clone(), b.clone()], vec![grant(&a, &denied)]);
    let server = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..5 {
            let mut socket = endpoint.accept().await.unwrap();
            tasks.spawn(async move {
                let req = frame(&mut socket).await;
                let side = match req["client_id"].as_str() {
                    Some("desk-a") if req["token"] == "test-a" => b'A',
                    Some("desk-b") if req["token"] == "test-b" => b'B',
                    _ => panic!("credentials crossed profiles"),
                };
                if req["host"] == "denied.corp.test" {
                    assert_eq!(side, b'A');
                    reply(
                        &mut socket,
                        json!({"version":1,"kind":"error","error":"targetDenied"}),
                    )
                    .await;
                    return;
                }
                assert_eq!(req["host"], "db.corp.test");
                reply(&mut socket, json!({"version":1,"kind":"ready"})).await;
                let mut data = [0; 64];
                // A validation probe closes without writing any bytes.
                while let Ok(n) = socket.read(&mut data).await {
                    if n == 0 {
                        break;
                    }
                    assert_eq!(data[0], side);
                    socket.write_all(&data[..n]).await.unwrap();
                    socket.flush().await.unwrap();
                }
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
    });
    let first = engine.connect(a.id, Secret::new("test-a")).unwrap();
    let second = engine.connect(b.id, Secret::new("test-b")).unwrap();
    let (left, right) = tokio::join!(ready(&engine, first), ready(&engine, second));
    assert_ne!(left.pid, right.pid);
    assert!(matches!(
        engine.open(None, target.clone()).await,
        Err(Fault::RouteAmbiguous)
    ));
    let mut one = open(&engine, a.id, &target).await;
    let mut two = open(&engine, b.id, &target).await;
    echo(&mut one, b"A").await;
    echo(&mut two, b"B").await;
    assert!(matches!(
        engine.open(Some(a.id), denied).await,
        Err(Fault::AccessDenied)
    ));
    engine.disconnect(a.id).await;
    echo(&mut two, b"B").await;
    drop((one, two));
    engine.shutdown().await;
    timeout(WAIT, server).await.unwrap().unwrap();
}

/// Optional interop test with the actual PagaGateway Server and Client.
/// The binary is only a loopback fixture and never shipped with PagaLink.
#[tokio::test]
#[ignore = "requires a separately built target/interop/pagagateway"]
async fn go_server_and_client_on_loopback() {
    use std::{fs, process::Stdio};
    use tokio::process::Command;
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/interop")
        .join(format!("pagagateway{}", std::env::consts::EXE_SUFFIX))
        .canonicalize()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let pin: [u8; 32] = Sha256::digest(cert.cert.der().as_ref()).into();
    let fingerprint = pin
        .iter()
        .map(|n| format!("{n:02x}"))
        .collect::<Vec<_>>()
        .join("");
    fs::write(dir.path().join("server.crt"), cert.cert.pem()).unwrap();
    fs::write(
        dir.path().join("server.key"),
        cert.signing_key.serialize_pem(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = Target::parse(&listener.local_addr().unwrap().to_string(), None).unwrap();
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    drop(socket);
    let access = Uuid::new_v4().simple().to_string();
    let register = Uuid::new_v4().simple().to_string();
    let start = |role: &str, cfg: Value| {
        let file = dir.path().join(format!("{role}.json"));
        fs::write(&file, serde_json::to_vec(&cfg).unwrap()).unwrap();
        Command::new(&fixture)
            .args([role, "run", "-config"])
            .arg(file)
            .current_dir(dir.path())
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap()
    };
    let mut server = start(
        "server",
        json!({"listen":addr.to_string(),"cert_file":"server.crt","key_file":"server.key",
        "routes":[{"id":"fixture","access_token":access,"client_token":register}]}),
    );
    timeout(WAIT, async {
        while TcpStream::connect(addr).await.is_err() {
            assert!(server.try_wait().unwrap().is_none());
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    let mut client = start(
        "client",
        json!({"server":addr.to_string(),"server_fingerprint":fingerprint,"id":"fixture",
        "token":register,"allowed_targets":[target.to_string()]}),
    );
    let denied = Target::new("denied.invalid", 8888).unwrap();
    let p = profile(format!("https://{addr}"), pin, "fixture", &target);
    let engine = engine(vec![p.clone()], vec![grant(&p, &denied)]);
    let invalid = engine.connect(p.id, Secret::new(register)).unwrap();
    assert_eq!(
        status(&engine, invalid, |s| !s.phase.active()).await.error,
        Some(Fault::RelayAuth)
    );
    engine.disconnect(p.id).await;
    let id = timeout(WAIT, async {
        loop {
            assert!(client.try_wait().unwrap().is_none());
            let id = engine.connect(p.id, Secret::new(&access)).unwrap();
            let s = status(&engine, id, |s| {
                !s.phase.active() || s.phase == Phase::Ready
            })
            .await;
            if s.phase == Phase::Ready {
                break id;
            }
            assert_eq!(s.error, Some(Fault::RelayOffline));
            engine.disconnect(p.id).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    let (mut probe, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
    assert_eq!(
        timeout(WAIT, probe.read(&mut [0])).await.unwrap().unwrap(),
        0
    );
    let mut app = open(&engine, p.id, &target).await;
    let (mut far, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
    let task = tokio::spawn(async move {
        let (mut input, mut output) = far.split();
        tokio::io::copy(&mut input, &mut output).await.unwrap()
    });
    echo(&mut app, b"tcp relay").await;
    assert!(matches!(
        engine.open(Some(p.id), denied).await,
        Err(Fault::AccessDenied)
    ));
    echo(&mut app, b"still connected").await;
    app.shutdown().await.unwrap();
    assert_eq!(timeout(WAIT, task).await.unwrap().unwrap(), 24);
    assert_eq!(engine.status(p.id).unwrap().id, id);
    engine.shutdown().await;
    client.kill().await.unwrap();
    server.kill().await.unwrap();
}
