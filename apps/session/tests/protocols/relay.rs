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
    frame_for(socket, "open").await
}

async fn frame_for(socket: &mut TlsStream<TcpStream>, kind: &str) -> Value {
    let size = socket.read_u32().await.unwrap();
    assert!(size <= 8192);
    let mut data = vec![0; size as usize];
    socket.read_exact(&mut data).await.unwrap();
    let req: Value = serde_json::from_slice(&data).unwrap();
    assert_eq!(req["kind"], kind);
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
async fn relay_udp_is_authorized_separately_and_preserves_frames_in_both_directions() {
    let endpoint = Endpoint::new().await;
    let target = Target::new("echo.corp.test", 5432).unwrap();
    let p = profile(endpoint.origin(), endpoint.fingerprint, "desk", &target);
    let engine = engine(vec![p.clone()], vec![]);
    let server = tokio::spawn(async move {
        let mut probe = endpoint.accept().await.unwrap();
        assert_eq!(frame(&mut probe).await["host"], "echo.corp.test");
        reply(&mut probe, json!({"version":1,"kind":"ready"})).await;
        drop(probe);
        for (kind, reason) in [
            ("error", "udpUnavailable"),
            ("error", "targetDenied"),
            ("ready", ""),
            ("readyUdp", ""),
        ] {
            let mut s = endpoint.accept().await.unwrap();
            let request = frame_for(&mut s, "openUdp").await;
            assert_eq!(request["client_id"], "desk");
            assert_eq!(request["host"], "echo.corp.test");
            reply(&mut s, json!({"version":1,"kind":kind,"error":reason})).await;
            if kind == "readyUdp" {
                for n in [0, 3, 1200, 65507] {
                    let size = s.read_u16().await.unwrap();
                    assert_eq!(size, n);
                    let mut bytes = vec![0; usize::from(n)];
                    s.read_exact(&mut bytes).await.unwrap();
                    assert!(bytes.iter().all(|&b| b == 7));
                    s.write_u16(n).await.unwrap();
                    s.flush().await.unwrap();
                    bytes.fill(8);
                    s.write_all(&bytes).await.unwrap();
                    s.flush().await.unwrap();
                }
                let mut end = [0u8; 1];
                let _ = s.read(&mut end).await;
            }
        }
    });
    let id = engine.connect(p.id, Secret::new("synthetic")).unwrap();
    ready(&engine, id).await;
    for reason in [Fault::UdpUnsupported, Fault::AccessDenied, Fault::Protocol] {
        assert!(matches!(engine.transparent_udp(target.clone()).await, Err(e) if e == reason));
    }
    assert!(
        engine
            .transparent_udp(Target::new("echo.corp.test", 5433).unwrap())
            .await
            .unwrap()
            .is_none()
    );
    let mut peer = engine
        .transparent_udp(target.clone())
        .await
        .unwrap()
        .unwrap();
    // This live UDP association occupies the same enterprise budget as TCP.
    engine
        .configure(&Settings {
            profiles: vec![p.clone()],
            vpn_flow_limit: 1.try_into().unwrap(),
            ..Default::default()
        })
        .unwrap();
    assert!(matches!(
        engine.transparent(target.clone()).await,
        Err(Fault::Busy)
    ));
    assert!(matches!(
        engine.transparent_udp(target).await,
        Err(Fault::Busy)
    ));
    let (tx, mut rx) = peer.split();
    for n in [0, 3, 1200, 65507] {
        tx.send(vec![7; n]).await.unwrap();
        let packet = timeout(WAIT, rx.recv()).await.unwrap().unwrap();
        assert_eq!(packet.len(), n);
        assert!(packet.iter().all(|&b| b == 8));
    }
    drop(peer);
    timeout(WAIT, server).await.unwrap().unwrap();
    engine.shutdown().await;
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

enum Load {
    Echo,
    Datagrams,
    Backpressure,
    LocalTcp(usize),
    DownloadFirst,
    FullDuplex,
}

/// Optional interop test with the actual PagaGateway Server and Client.
/// The binary is only a loopback fixture and never shipped with PagaLink.
#[tokio::test]
#[ignore = "requires a separately built target/interop/pagagateway"]
async fn go_server_and_client_on_loopback() {
    go_fixture(Load::Echo).await;
}

#[tokio::test]
#[ignore = "requires a trusted PagaGateway with allowed_udp_targets on loopback"]
async fn go_udp_server_and_client_on_loopback() {
    timeout(Duration::from_secs(30), go_fixture(Load::Datagrams))
        .await
        .expect("Page UDP exchange stalled");
}

#[tokio::test]
#[ignore = "release throughput with the local target/interop/pagagateway"]
async fn go_bulk_upload_then_download() {
    go_fixture(Load::LocalTcp(16)).await;
}

#[tokio::test]
#[ignore = "reverse transfer order with the local target/interop/pagagateway"]
async fn go_bulk_download_then_upload() {
    go_fixture(Load::DownloadFirst).await;
}

#[tokio::test]
#[ignore = "simultaneous TCP transfers with the local target/interop/pagagateway"]
async fn go_concurrent_tcp_transfer() {
    go_fixture(Load::FullDuplex).await;
}

#[tokio::test]
#[ignore = "sustained transfer with the local target/interop/pagagateway"]
async fn go_sustained_tcp_transfer() {
    go_fixture(Load::LocalTcp(64)).await;
}

#[tokio::test]
#[ignore = "backpressure with the local target/interop/pagagateway"]
async fn go_small_buffer_bulk_transfer() {
    go_fixture(Load::Backpressure).await;
}

fn transfer(
    direction: &str,
    mib: usize,
    from: &mut (impl tokio::io::AsyncWrite + Unpin),
    to: &mut (impl tokio::io::AsyncRead + Unpin),
) -> impl Future<Output = ()> {
    // Include an incomplete last record. Neither side sends FIN to flush it.
    let mut data: Vec<u8> = (0..mib * 1024 * 1024 + 1)
        .map(|n| (n % 251) as u8)
        .collect();
    for (n, block) in data.as_chunks_mut::<CHUNK>().0.iter_mut().enumerate() {
        block[..4].copy_from_slice(&(n as u32).to_be_bytes());
        block[4] = direction.as_bytes()[0];
    }
    let mut reply = vec![0; data.len()];
    async move {
        let start = std::time::Instant::now();
        timeout(WAIT, async {
            let send = async {
                from.write_all(&data).await?;
                from.flush().await
            };
            tokio::try_join!(send, to.read_exact(&mut reply)).unwrap();
        })
        .await
        .expect("directional transfer stalled");
        let elapsed = start.elapsed().as_secs_f64();
        assert!(data == reply, "corrupt {direction}");
        println!(
            "PagaGateway {direction} MiB/s={:.3}",
            data.len() as f64 / 1048576.0 / elapsed
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "concurrent loopback TLS and TCP throughput, use --release"]
async fn relay_full_duplex_alongside_anyconnect_and_forticlient() {
    timeout(Duration::from_secs(35), async {
        let (any, forti) = (Protocol::AnyConnect, Protocol::FortiClient);
        let (a, f, ep) = tokio::join!(Endpoint::new(), Endpoint::new(), Endpoint::new());
        let (left, right) = tokio::join!(ssl::tls_profile(&a, any), ssl::tls_profile(&f, forti));
        let target = Target::new("db.corp.test", 5432).unwrap();
        let relay = profile(ep.origin(), ep.fingerprint, "mixed", &target);
        let e = engine(vec![left.clone(), right.clone(), relay.clone()], vec![]);
        let a = tokio::spawn(ssl::same_type_gateway(a, any, 0));
        let f = tokio::spawn(ssl::same_type_gateway(f, forti, 0));
        let accept = async || {
            let mut socket = ep.accept().await.unwrap();
            socket.get_ref().0.set_nodelay(true).unwrap();
            let request = frame(&mut socket).await;
            assert_eq!(request["client_id"], "mixed");
            assert_eq!(request["host"], "db.corp.test");
            reply(&mut socket, json!({"version":1,"kind":"ready"})).await;
            socket
        };
        let id = e.connect(relay.id, Secret::new("test-token")).unwrap();
        assert_eq!(accept().await.read(&mut [0]).await.unwrap(), 0);
        let (l, r, active) = tokio::join!(ssl::otp(&e, &left), ssl::otp(&e, &right), ready(&e, id));
        let (mut x, mut y, mut z, mut peer) = tokio::join!(
            open(&e, left.id, &target),
            open(&e, right.id, &target),
            open(&e, relay.id, &target),
            accept()
        );
        let (mut input, mut output) = tokio::io::split(&mut z);
        let (mut rx, mut tx) = tokio::io::split(&mut peer);
        tokio::join!(
            transfer("upload", 16, &mut output, &mut rx),
            transfer("download", 16, &mut tx, &mut input),
            bulk_echo(&mut x, any),
            bulk_echo(&mut y, forti)
        );
        e.disconnect(relay.id).await;
        for side in [l, r] {
            let live = e.status(side.id.profile).unwrap();
            assert_eq!(
                (live.id, live.pid, live.phase),
                (side.id, side.pid, Phase::Ready)
            );
            assert!(live.pid.is_some() && live.pid != active.pid);
        }
        tokio::join!(
            echo(&mut x, b"still AnyConnect"),
            echo(&mut y, b"still FortiClient")
        );
        e.shutdown().await;
        a.await.unwrap();
        f.await.unwrap();
    })
    .await
    .expect("concurrent VPN transfer stalled");
}

async fn go_fixture(load: Load) {
    use std::{fs, process::Stdio};
    use tokio::process::Command;
    let fixture = std::env::var_os("PAGALINK_TEST_PAGAGATEWAY")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/interop")
                .join(format!("pagagateway{}", std::env::consts::EXE_SUFFIX))
        })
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
    let mut config = json!({"server":addr.to_string(),"server_fingerprint":fingerprint,"id":"fixture",
        "token":register,"allowed_targets":[target.to_string()]});
    let udp = if matches!(load, Load::Datagrams) {
        let socket = tokio::net::UdpSocket::bind(listener.local_addr().unwrap())
            .await
            .unwrap();
        config["allowed_udp_targets"] = json!([target.to_string()]);
        Some(socket)
    } else {
        None
    };
    let mut client = start("client", config);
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
    let mut app: Box<dyn pagalink_transport::Stream> = match load {
        Load::LocalTcp(_) | Load::DownloadFirst | Load::FullDuplex => {
            let entry = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let flow = timeout(WAIT, engine.open(Some(p.id), target.clone()))
                .await
                .unwrap()
                .unwrap();
            let client = TcpStream::connect(entry.local_addr().unwrap())
                .await
                .unwrap();
            let (peer, _) = entry.accept().await.unwrap();
            client.set_nodelay(true).unwrap();
            peer.set_nodelay(true).unwrap();
            tokio::spawn(flow.relay(peer));
            Box::new(client)
        }
        Load::Echo | Load::Datagrams | Load::Backpressure => {
            Box::new(open(&engine, p.id, &target).await)
        }
    };
    let (mut far, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
    match load {
        Load::Echo => {}
        Load::Datagrams => {
            let socket = udp.unwrap();
            let mut flow = engine
                .transparent_udp(target.clone())
                .await
                .unwrap()
                .unwrap();
            let (tx, mut rx) = flow.split();
            let mut peer = None;
            for n in [1200, 0, 3, 1372] {
                let data = vec![17; n];
                tx.send(data.clone()).await.unwrap();
                let mut buf = [0; 2048];
                let (size, source) = socket.recv_from(&mut buf).await.unwrap();
                assert_eq!(source, *peer.get_or_insert(source));
                assert_eq!(&buf[..size], data);
                socket.send_to(&buf[..size], source).await.unwrap();
                assert_eq!(&*rx.recv().await.unwrap(), data);
            }
            assert!(matches!(
                engine.transparent_udp(denied.clone()).await,
                Err(Fault::AccessDenied)
            ));
        }
        Load::FullDuplex => {
            let (mut input, mut output) = tokio::io::split(&mut app);
            let (mut rx, mut tx) = far.split();
            tokio::join!(
                transfer("upload", 16, &mut output, &mut rx),
                transfer("download", 16, &mut tx, &mut input)
            );
        }
        Load::DownloadFirst => {
            transfer("download", 16, &mut far, &mut app).await;
            transfer("upload", 16, &mut app, &mut far).await;
        }
        Load::LocalTcp(_) | Load::Backpressure => {
            let mib = if let Load::LocalTcp(n) = load { n } else { 16 };
            transfer("upload", mib, &mut app, &mut far).await;
            transfer("download", mib, &mut far, &mut app).await;
        }
    }
    let task = tokio::spawn(async move {
        let (mut input, mut output) = far.split();
        tokio::io::copy(&mut input, &mut output).await.unwrap()
    });
    echo(&mut app, b"tcp relay").await;
    bulk_echo(&mut app, Protocol::PagaGateway).await;
    assert!(matches!(
        engine.open(Some(p.id), denied).await,
        Err(Fault::AccessDenied)
    ));
    echo(&mut app, b"still connected").await;
    app.shutdown().await.unwrap();
    assert_eq!(
        timeout(WAIT, task).await.unwrap().unwrap(),
        BULK as u64 + 24
    );
    assert_eq!(engine.status(p.id).unwrap().id, id);
    engine.shutdown().await;
    client.kill().await.unwrap();
    server.kill().await.unwrap();
}
