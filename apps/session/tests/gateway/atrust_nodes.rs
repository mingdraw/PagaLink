//! Only synthetic, loopback TLS endpoints, including the failed handshake.
use super::*;
use pagalink_core::{Engine, NodeQuestion};
use pagalink_transport::mux::Flow;

#[path = "atrust_names.rs"]
mod native_name;

#[cfg(all(target_os = "macos", feature = "demo"))]
#[path = "atrust_download.rs"]
mod download;
#[cfg(target_os = "macos")]
#[path = "atrust_interactive.rs"]
mod interactive;

fn config(gateway: &Gateway) -> Settings {
    let mut profile = Profile {
        protocol: Protocol::ATrust,
        gateway: format!("https://{}", gateway.socket.local_addr().unwrap()),
        username: "alex.z".into(),
        ..Profile::demo(false)
    };
    profile.certificate = Some(GatewayCertificate {
        profile: profile.id,
        protocol: Protocol::ATrust,
        target: profile.https_endpoint().unwrap(),
        sha256: gateway.fingerprint,
        not_after: now() + 3600,
        name_matches: true,
    });
    Settings {
        profiles: vec![profile],
        ..Default::default()
    }
}

async fn start(cfg: &Settings, gateway: &Gateway, node: &Gateway) -> (Engine, SessionId) {
    start_group(cfg, gateway, &[node]).await
}

async fn start_group(cfg: &Settings, gateway: &Gateway, nodes: &[&Gateway]) -> (Engine, SessionId) {
    let engine = Engine::new(cfg)
        .unwrap()
        .with_certificate_prompts()
        .with_test_plugins(support::plugin_dir());
    let id = engine
        .connect(cfg.profiles[0].id, Secret::new(SYNTHETIC_PASSWORD))
        .unwrap();
    serve_group(&engine, id, gateway, nodes).await;
    (engine, id)
}

async fn serve_group(engine: &Engine, id: SessionId, gateway: &Gateway, nodes: &[&Gateway]) {
    serve_target(engine, id, gateway, nodes, BUSINESS, PORT).await;
}

async fn serve_target(
    engine: &Engine,
    id: SessionId,
    gateway: &Gateway,
    nodes: &[&Gateway],
    host: &str,
    port: u16,
) {
    serve_control(gateway).await;
    let addresses: Vec<_> = nodes
        .iter()
        .map(|node| {
            json!({
                "type":"wan","address":node.socket.local_addr().unwrap().to_string()
            })
        })
        .collect();
    let resources = json!({"data":{"appList":{"data":{
        "appInfo":[{"apps":[{"id":"web","nodeGroupId":"n","addressList":[
            {"protocol":"tcp","port":port.to_string(),"host":host}
        ]}]}],
        "config":{"nodeGroupConf":{
            "majorNodeGroup":{"id":"n"},
            "nodeGroupList":[{"id":"n","addressInfo":addresses}]
        }}
    }}}});
    gateway
        .exchange(RESOURCE_PATH, "200 OK", &resources.to_string())
        .await;
    while engine.status(id.profile).unwrap().phase != Phase::Ready {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn nested_dns_wildcard_is_routed_and_a_refreshed_exception_revokes_the_flow() {
    const DNS: &str = "10.0.0.53";
    const NAME: &str = "registry.dev.corp.test";
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let cfg = config(&gateway);
        let engine = Engine::new(&cfg)
            .unwrap()
            .with_test_plugins(support::plugin_dir());
        let id = engine
            .connect(cfg.profiles[0].id, Secret::new(SYNTHETIC_PASSWORD))
            .unwrap();
        serve_control(&gateway).await;
        let node_addr = gateway.socket.local_addr().unwrap().to_string();
        let mut resources = json!({"data":{
            "appList":{"data":{
                "appInfo":[{"apps":[{"id":"web","nodeGroupId":"n","addressList":[
                    {"protocol":"tcp","port":"53","host":DNS},
                    {"protocol":"tcp","port":PORT.to_string(),"host":BUSINESS}
                ]}]}],
                "config":{"nodeGroupConf":{"majorNodeGroup":{"id":"n"},
                    "nodeGroupList":[{"id":"n","addressInfo":[{"type":"wan","address":node_addr}]}]
                }}
            }},
            "sdpPolicy":{"data":{"clientOption":{"dnsOptionV2":{
                "enable":1,"firstDNS":DNS,
                "autoGenerateTunnelApp":{"enable":1,"dnsFilterConf":{
                    "enable":1,"whiteList":["*.corp.test"],
                    "blackList":["*.outside.corp.test","public.corp.test"]
                }}
            }}}}
        }});
        let publish = async |body: &Value, revision: u64| {
            gateway.exchange(RESOURCE_PATH, "200 OK", &body.to_string()).await;
            loop {
                let status = engine.status(id.profile).unwrap();
                if status.phase == Phase::Ready
                    && status.snapshot.as_ref().is_some_and(|s| s.revision >= revision)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        publish(&resources, 1).await;
        let target = |name| Target::new(name, PORT).unwrap();
        let owner = |name| engine.diagnose(None, &target(name)).decision.owner();
        assert_eq!(owner(NAME), Ok(id.profile));
        for excluded in [
            "corp.test", "badcorp.test", "public.corp.test", "db.outside.corp.test",
        ] {
            assert_eq!(owner(excluded), Err(Fault::NoRoute), "{excluded}");
            assert!(engine.open(Some(id.profile), target(excluded)).await.is_err());
        }
        let (flow, mut node) = tokio::join!(engine.open(None, target(NAME)), async {
            answer_split_dns(&gateway, DNS, NAME).await;
            let (mut node, _) = node_init(&gateway).await;
            authorize(&mut node, 0).await;
            node
        });
        let (mut app, socket) = tokio::io::duplex(4096);
        let relay = tokio::spawn(flow.unwrap().relay(socket));
        app.write_all(REQUEST).await.unwrap();
        serve_http(&mut node).await;
        let mut reply = vec![0; REPLY.len()];
        app.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, REPLY);
        engine.refresh(id).unwrap();
        let mut resumed: Value = serde_json::from_str(&LOGIN_CONFIG).unwrap();
        resumed["data"]["isLogin"] = 1.into();
        gateway.exchange(CONFIG_PATH, "200 OK", &resumed.to_string()).await;
        resources["data"]["sdpPolicy"]["data"]["clientOption"]["dnsOptionV2"]
            ["autoGenerateTunnelApp"]["dnsFilterConf"]["blackList"] = json!(["*.dev.corp.test"]);
        publish(&resources, 2).await;
        assert_eq!(owner(NAME), Err(Fault::NoRoute));
        assert_eq!(owner("public.corp.test"), Ok(id.profile));
        let _ = relay.await.unwrap();
        assert_eq!(app.read(&mut reply).await.unwrap(), 0);
        engine.shutdown().await;
    }).await.expect("aTrust DNS exclusion refresh timed out");
}

#[tokio::test]
async fn same_atrust_plugin_keeps_two_gateways_and_overlapping_streams_independent() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let (a, b) = tokio::join!(Gateway::new(), Gateway::new());
        let mut cfg = config(&a);
        cfg.profiles.extend(config(&b).profiles);
        cfg.profiles[1].alias = "B".into();
        let engine = Engine::new(&cfg)
            .unwrap()
            .with_test_plugins(support::plugin_dir());
        let connect =
            |index: usize| engine.connect(cfg.profiles[index].id, Secret::new(SYNTHETIC_PASSWORD));
        let first = connect(0).unwrap();
        let second = connect(1).unwrap();
        assert_eq!(connect(0), Err(Fault::Busy));
        let nodes_a = [&a];
        let nodes_b = [&b];
        tokio::join!(
            serve_group(&engine, first, &a, &nodes_a),
            serve_group(&engine, second, &b, &nodes_b),
        );
        let left = engine.status(first.profile).unwrap();
        let right = engine.status(second.profile).unwrap();
        assert_ne!(left.pid.unwrap(), right.pid.unwrap());
        assert!(left.plugin_version.is_some());
        assert_eq!(left.plugin_version, right.plugin_version);
        assert_eq!(
            engine.diagnose(None, &target()).decision.owner(),
            Err(Fault::RouteAmbiguous)
        );

        let open_bound = async |id: SessionId, node: &Gateway| {
            let peer = async {
                let (mut tls, _) = node_init(node).await;
                authorize(&mut tls, 0).await;
                tls
            };
            let (flow, tls) = tokio::join!(engine.open(Some(id.profile), target()), peer);
            let (client, socket) = tokio::io::duplex(4096);
            (client, tls, tokio::spawn(flow.unwrap().relay(socket)))
        };
        let exchange = async |client: &mut tokio::io::DuplexStream,
                              tls: &mut TlsStream<TcpStream>,
                              marker: u8| {
            client.write_all(&[marker]).await.unwrap();
            assert_eq!(tls.read_u16().await.unwrap(), 0x0100);
            assert_eq!(tls.read_u16().await.unwrap(), 1);
            assert_eq!(tls.read_u8().await.unwrap(), marker);
            tls.write_all(&[1, 0, 0, 1, marker]).await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), marker);
        };
        let ((mut ca, mut ta, ra), (mut cb, mut tb, rb)) =
            tokio::join!(open_bound(first, &a), open_bound(second, &b));
        tokio::join!(
            exchange(&mut ca, &mut ta, b'A'),
            exchange(&mut cb, &mut tb, b'B')
        );
        engine.disconnect(first.profile).await;
        let _ = ra.await;
        assert_eq!(
            engine.diagnose(None, &target()).decision.owner(),
            Ok(second.profile)
        );
        assert!(engine.open(Some(first.profile), target()).await.is_err());
        exchange(&mut cb, &mut tb, b'C').await;
        let next = connect(0).unwrap();
        assert_ne!(first.boot, next.boot);
        serve_group(&engine, next, &a, &[&a]).await;
        assert_eq!(engine.status(second.profile).unwrap().pid, right.pid);
        exchange(&mut cb, &mut tb, b'D').await;
        engine.shutdown().await;
        let _ = rb.await;
    })
    .await
    .expect("parallel aTrust session isolation timed out");
}

fn target() -> Target {
    Target::new(BUSINESS, PORT).unwrap()
}

async fn local_tcp_pair() -> (TcpStream, TcpStream) {
    let entry = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app = TcpStream::connect(entry.local_addr().unwrap())
        .await
        .unwrap();
    let (stream, _) = entry.accept().await.unwrap();
    app.set_nodelay(true).unwrap();
    stream.set_nodelay(true).unwrap();
    (app, stream)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "one aTrust process, multiple local TCP downloads, use --release"]
async fn parallel_downloads_in_one_atrust_session() {
    LazyLock::force(&LOGIN_CONFIG);
    // The short burst is useful for startup effects. The longer sample
    // reuses the same buffers and sockets, without raising peak allocation.
    let rounds = if std::env::var_os("PAGALINK_BENCH_STEADY").is_some() {
        4
    } else {
        1
    };
    timeout(Duration::from_secs(30), async {
        let gateway = Gateway::new().await;
        let (engine, id) = start(&config(&gateway), &gateway, &gateway).await;
        let pid = engine.status(id.profile).unwrap().pid.unwrap();
        let mut sockets = Vec::new();
        let mut forwarders = Vec::new();
        for count in [1usize, 4, 8] {
            // Retain the original streams as more downloads join the session.
            while sockets.len() < count {
                let (flow, peer) = tokio::join!(engine.open(Some(id.profile), target()), async {
                    let (mut tls, _) = node_init(&gateway).await;
                    authorize(&mut tls, 0).await;
                    tls.get_ref().0.set_nodelay(true).unwrap();
                    tls
                });
                let (app, stream) = local_tcp_pair().await;
                forwarders.push(tokio::spawn(flow.unwrap().relay_tcp(stream)));
                sockets.push((app, peer));
            }
            for width in [1400usize, 32769] {
                let size = 64 * 1024 * 1024 / count + 1;
                let barrier = Arc::new(tokio::sync::Barrier::new(count));
                let mut jobs = Vec::new();
                for (index, (mut app, mut node)) in sockets.drain(..).enumerate() {
                    let ready = barrier.clone();
                    jobs.push(tokio::spawn(async move {
                        let marker = (width ^ count ^ index) as u8;
                        let mut data: Vec<_> =
                            (0..size).map(|i| (i % 251) as u8 ^ marker).collect();
                        let mut got = vec![0; size];
                        if rounds > 1 {
                            let warm = 1024 * 1024;
                            let (_, read) = tokio::join!(
                                send_frames(&mut node, &data[..warm], width),
                                app.read_exact(&mut got[..warm])
                            );
                            assert_eq!(read.unwrap(), warm);
                            assert!(got[..warm] == data[..warm]);
                        }
                        ready.wait().await;
                        let start = std::time::Instant::now();
                        let mut end = start;
                        for round in 0..rounds {
                            data[0] = marker ^ round as u8;
                            let (_, read) = tokio::join!(
                                send_frames(&mut node, &data, width),
                                app.read_exact(&mut got)
                            );
                            end = std::time::Instant::now();
                            assert_eq!(read.unwrap(), size);
                            assert!(data == got);
                        }
                        ((app, node), start, end)
                    }));
                }
                let mut spans = Vec::new();
                for job in jobs {
                    let (pair, start, end) = job.await.unwrap();
                    sockets.push(pair);
                    spans.push((start, end));
                }
                let start = spans.iter().map(|p| p.0).min().unwrap();
                let end = spans.iter().map(|p| p.1).max().unwrap();
                let rate = (size * count * rounds) as f64 / 1048576. / (end - start).as_secs_f64();
                println!("aTrust {count} flows {width} bytes MiB/s={rate:.2} rounds={rounds}");
                let live = engine.status(id.profile).unwrap();
                assert_eq!(
                    (live.id, live.pid, live.phase),
                    (id, Some(pid), Phase::Ready)
                );
            }
        }
        engine.shutdown().await;
        for task in forwarders {
            let _ = task.await.unwrap();
        }
    })
    .await
    .expect("parallel aTrust downloads stalled");
}

#[cfg(all(feature = "pagagateway", feature = "demo"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn atrust_download_and_relay_backpressure_are_independent() {
    run_mixed(false).await;
}

#[cfg(all(feature = "pagagateway", feature = "demo"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "concurrent downloads through core, session IPC and local TCP, use --release"]
async fn simultaneous_atrust_and_relay_downloads_over_tcp() {
    run_mixed(true).await;
}

#[cfg(all(feature = "pagagateway", feature = "demo"))]
async fn run_mixed(measure: bool) {
    async fn accept_relay(peer: &Gateway) -> TlsStream<TcpStream> {
        let (socket, _) = peer.socket.accept().await.unwrap();
        let mut tls = peer.tls.accept(socket).await.unwrap();
        let len = tls.read_u32().await.unwrap() as usize;
        assert!((1..=8192).contains(&len));
        let mut body = vec![0; len];
        tls.read_exact(&mut body).await.unwrap();
        let open: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(open["kind"], "open");
        assert_eq!(open["token"], "local-relay");
        assert_eq!(open["host"], BUSINESS);
        assert_eq!(open["port"], PORT);
        let reply = br#"{"version":1,"kind":"ready"}"#;
        tls.write_u32(reply.len() as u32).await.unwrap();
        tls.write_all(reply).await.unwrap();
        tls.flush().await.unwrap();
        tls
    }

    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let (gateway, relay) = tokio::join!(Gateway::new(), Gateway::new());
        let mut cfg = config(&gateway);
        let p = Profile {
            alias: "relay".into(),
            username: "fixture".into(),
            protocol: Protocol::PagaGateway,
            gateway: format!("https://{}", relay.socket.local_addr().unwrap()),
            options: ConnectionOptions::Relay {
                fingerprint: relay.fingerprint,
                check: target(),
            },
            ..Profile::demo(false)
        };
        let key = p.id;
        let demo = Profile {
            demo_mfa: false,
            ..Profile::demo(true)
        };
        let other = demo.id;
        cfg.profiles.extend([p, demo]);
        let (engine, a) = start(&cfg, &gateway, &gateway).await;
        let b = engine.connect(key, Secret::new("local-relay")).unwrap();
        let c = engine.connect(other, Secret::new("")).unwrap();
        assert_eq!(accept_relay(&relay).await.read(&mut [0]).await.unwrap(), 0);
        let mut updates = engine.subscribe();
        while [key, other]
            .iter()
            .any(|&profile| engine.status(profile).unwrap().phase != Phase::Ready)
        {
            updates.changed().await.unwrap();
        }
        let pid = engine.status(key).unwrap().pid.unwrap();
        let control_pid = engine.status(other).unwrap().pid.unwrap();
        assert_ne!(pid, control_pid);
        assert_ne!(engine.status(a.profile).unwrap().pid, Some(pid));
        assert_eq!(
            engine.diagnose(None, &target()).decision.owner(),
            Err(Fault::RouteAmbiguous)
        );
        let open_bound = async |id, service| {
            let flow = engine.open(Some(id), service).await.unwrap();
            let pair: (Box<dyn pagalink_transport::Stream>, _) = if measure && id != other {
                let (app, stream) = local_tcp_pair().await;
                (Box::new(app), tokio::spawn(flow.relay_tcp(stream)))
            } else {
                let (app, stream) = tokio::io::duplex(4096);
                (Box::new(app), tokio::spawn(flow.relay(stream)))
            };
            pair
        };
        let (mut control, task_c) =
            open_bound(other, Target::new("db.corp.test", 5432).unwrap()).await;
        const GREETING: &[u8] = b"B 10.0.0.8:5432\n";
        let mut hello = [0; GREETING.len()];
        control.read_exact(&mut hello).await.unwrap();
        assert_eq!(hello, GREETING);
        let ((mut app_a, task_a), mut node, (mut app_b, task_b), mut page) = tokio::join!(
            open_bound(a.profile, target()),
            async {
                let (mut tls, _) = node_init(&gateway).await;
                authorize(&mut tls, 0).await;
                tls
            },
            open_bound(key, target()),
            accept_relay(&relay)
        );
        if measure {
            // The two streams have the same target, different payloads and
            // separate processes. Include the last byte without any FIN.
            node.get_ref().0.set_nodelay(true).unwrap();
            page.get_ref().0.set_nodelay(true).unwrap();
            let a_data: Vec<u8> = (0..16 * 1024 * 1024 + 1).map(|i| (i % 251) as u8).collect();
            let b_data: Vec<u8> = a_data.iter().map(|n| !n).collect();
            let mut a_got = vec![0; a_data.len()];
            let mut b_got = vec![0; b_data.len()];
            for width in [1400, 32769] {
                let start = std::time::Instant::now();
                let (_, _, a_time, b_time) = tokio::join!(
                    send_frames(&mut node, &a_data, width),
                    async {
                        page.write_all(&b_data).await.unwrap();
                        page.flush().await.unwrap();
                    },
                    async {
                        app_a.read_exact(&mut a_got).await.unwrap();
                        start.elapsed()
                    },
                    async {
                        app_b.read_exact(&mut b_got).await.unwrap();
                        start.elapsed()
                    }
                );
                assert!(a_got == a_data && b_got == b_data);
                let mib = a_data.len() as f64 / 1048576.;
                println!(
                    "TCP {width} bytes MiB/s aTrust={:.3} PagaGateway={:.3}",
                    mib / a_time.as_secs_f64(),
                    mib / b_time.as_secs_f64()
                );
            }
        }
        // Fill the relay's receive window and leave its reader paused while
        // aTrust crosses multiple windows with fragmented frames and a tail.
        const BLOCK: usize = (WINDOW + 4) * CHUNK + 1;
        let writer = tokio::spawn(async move {
            page.write_all(&vec![0xBA; BLOCK]).await.unwrap();
            page.flush().await.unwrap();
            page
        });
        assert_eq!(app_b.read_u8().await.unwrap(), 0xBA);
        let data: Vec<_> = (0..CHUNK * 64 + 1).map(|n| (n % 251) as u8).collect();
        let mut got = vec![0; data.len()];
        tokio::join!(
            async {
                for bytes in data.chunks(1400) {
                    node.write_u16(0x0100).await.unwrap();
                    node.write_u16(bytes.len() as u16).await.unwrap();
                    node.write_all(bytes).await.unwrap();
                }
                node.flush().await.unwrap();
            },
            async {
                app_a.read_exact(&mut got).await.unwrap();
            },
            async {
                for n in 0..32 {
                    control.write_u8(n).await.unwrap();
                    assert_eq!(control.read_u8().await.unwrap(), n);
                }
            }
        );
        assert!(got == data);
        engine.disconnect(a.profile).await;
        let _ = task_a.await;
        let live = engine.status(key).unwrap();
        assert_eq!(
            (live.id, live.pid, live.phase),
            (b, Some(pid), Phase::Ready)
        );
        assert_eq!(engine.diagnose(None, &target()).decision.owner(), Ok(key));
        let mut pending = vec![0; BLOCK - 1];
        app_b.read_exact(&mut pending).await.unwrap();
        assert!(pending.iter().all(|&byte| byte == 0xBA));
        let mut page = writer.await.unwrap();
        app_b.write_all(b"B").await.unwrap();
        assert_eq!(page.read_u8().await.unwrap(), b'B');
        app_b.shutdown().await.unwrap();
        assert_eq!(page.read(&mut [0]).await.unwrap(), 0);
        page.write_all(b"!").await.unwrap();
        page.shutdown().await.unwrap();
        assert_eq!(app_b.read_u8().await.unwrap(), b'!');
        assert_eq!(app_b.read(&mut [0]).await.unwrap(), 0);
        task_b.await.unwrap().unwrap();
        engine.disconnect(key).await;
        control.write_all(b"C").await.unwrap();
        assert_eq!(control.read_u8().await.unwrap(), b'C');
        let live = engine.status(other).unwrap();
        assert_eq!(
            (live.id, live.pid, live.phase),
            (c, Some(control_pid), Phase::Ready)
        );
        control.shutdown().await.unwrap();
        assert_eq!(control.read(&mut [0]).await.unwrap(), 0);
        task_c.await.unwrap().unwrap();
        engine.shutdown().await;
    })
    .await
    .expect("mixed VPN transfer stalled");
}

fn open(engine: &Engine) -> tokio::task::JoinHandle<Result<Flow>> {
    let e = engine.clone();
    tokio::spawn(async move { e.transparent(target()).await?.ok_or(Fault::NoRoute) })
}

#[tokio::test]
async fn atrust_stalled_upload_keeps_downloading_and_can_be_cancelled() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let (engine, id) = start(&config(&gateway), &gateway, &gateway).await;
        let request = open(&engine);
        let (mut tls, _) = node_init(&gateway).await;
        authorize(&mut tls, 0).await;
        let stream = request.await.unwrap().unwrap();
        let (mut app, peer) = tokio::io::duplex(4096);
        let relay = tokio::spawn(stream.relay(peer));
        // Stop consuming uploads at the node. Fill all bounded windows,
        // including the OS send buffer, before writing a response.
        let block = vec![7; 64 * 1024];
        let mut full = false;
        for _ in 0..512 {
            match timeout(Duration::from_millis(150), app.write_all(&block)).await {
                Ok(result) => result.unwrap(),
                Err(_) => {
                    full = true;
                    break;
                }
            }
        }
        assert!(full, "upload never encountered backpressure");
        tls.write_all(b"\x01\x00\x00\x04pong").await.unwrap();
        tls.flush().await.unwrap();
        let mut reply = [0; 4];
        timeout(Duration::from_secs(2), app.read_exact(&mut reply))
            .await
            .expect("a stalled upload blocked the download")
            .unwrap();
        assert_eq!(&reply, b"pong");
        // Cross the receive window several times without ever reading the
        // upload. Check both frame order and the remainder of every frame.
        tokio::join!(
            async {
                let mut frame = vec![0; 16_385];
                frame[..4].copy_from_slice(&[1, 0, 0x3f, 0xfd]);
                for n in 0..128 {
                    frame[4..].fill(n);
                    tls.write_all(&frame).await.unwrap();
                }
                tls.flush().await.unwrap();
            },
            async {
                let mut buf = vec![0; 16_381];
                for n in 0..128 {
                    app.read_exact(&mut buf).await.unwrap();
                    assert!(buf.iter().all(|&b| b == n));
                }
            },
        );
        relay.abort();
        assert!(relay.await.unwrap_err().is_cancelled());
        // Cancellation is local to this stream. The session can still dial.
        assert_eq!(engine.status(id.profile).unwrap().phase, Phase::Ready);
        finish(&gateway, open(&engine)).await;
        // Drain the bytes already buffered by the OS. Even a partial TLS
        // write must release the socket before session shutdown.
        let mut scratch = [0; 8192];
        loop {
            match tls.get_mut().0.read(&mut scratch).await {
                Ok(0) => break,
                Ok(_) => continue,
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => break,
                Err(e) => panic!("unexpected socket error {e}"),
            }
        }
        engine.shutdown().await;
    })
    .await
    .expect("stalled upload did not stop");
}

async fn rejected_tls(node: &Gateway) {
    let (tcp, _) = node.socket.accept().await.unwrap();
    assert!(
        node.tls.accept(tcp).await.is_err(),
        "sent session before confirmation"
    );
}

async fn question(engine: &Engine, node: &Gateway) -> NodeQuestion {
    rejected_tls(node).await;
    loop {
        if let Some(q) = engine.node_question() {
            assert_eq!(q.cert.sha256, node.fingerprint);
            assert_eq!(q.cert.expired_at, 1_262_304_000);
            assert_eq!(
                q.cert.endpoint,
                node.socket.local_addr().unwrap().to_string()
            );
            assert_eq!(
                engine.status(q.session.profile).unwrap().phase,
                Phase::Ready
            );
            return q;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

async fn finish(node: &Gateway, request: tokio::task::JoinHandle<Result<Flow>>) {
    let (mut tls, _) = node_init(node).await;
    authorize(&mut tls, 0).await;
    let stream = request.await.unwrap().unwrap();
    let (mut browser, local) = tokio::io::duplex(4096);
    let relay = tokio::spawn(stream.relay(local));
    browser.write_all(REQUEST).await.unwrap();
    serve_http(&mut tls).await;
    let mut response = vec![0; REPLY.len()];
    browser.read_exact(&mut response).await.unwrap();
    assert_eq!(response, REPLY);
    relay.abort();
    let _ = relay.await;
}

#[tokio::test]
async fn shared_address_keeps_the_gateway_pin_for_login_only_when_opted_in() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let mut gateway = Gateway::new().await;
        let mut cfg = config(&gateway);
        cfg.profiles[0].skip_node_certificate_check = true;
        let (engine, id) = start(&cfg, &gateway, &gateway).await;
        // A separate service certificate can be served on the same host and port.
        let replacement = Gateway::with_certificate("node.test", true).await;
        gateway.tls = replacement.tls;
        finish(&gateway, open(&engine)).await;
        assert!(engine.node_question().is_none());
        let denied = open(&engine);
        let (mut tls, _) = node_init(&gateway).await;
        authorize(&mut tls, 2).await;
        assert!(matches!(denied.await.unwrap(), Err(Fault::TargetDenied)));
        engine.shutdown().await;

        let check = Engine::new(&cfg)
            .unwrap()
            .with_test_plugins(support::plugin_dir());
        let (result, ()) = tokio::join!(check.check_gateway(id.profile), rejected_tls(&gateway));
        assert_eq!(result, Err(Fault::CertificateChanged));
        check.shutdown().await;
    })
    .await
    .expect("shared node and login address test timed out");
}

#[tokio::test]
async fn node_exception_survives_rotation_but_stays_scoped_to_the_selected_profile() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let mut node = Gateway::with_certificate("other.test", true).await;
        let mut cfg = config(&gateway);
        cfg.profiles[0].skip_node_certificate_check = true;
        let (engine, _) = start(&cfg, &gateway, &node).await;
        finish(&node, open(&engine)).await;
        assert!(engine.node_question().is_none());

        // Same endpoint, new certificate. A second profile must still ask.
        let replacement = Gateway::with_certificate("127.0.0.1", true).await;
        node.tls = replacement.tls;
        node.fingerprint = replacement.fingerprint;
        cfg.profiles[0].skip_node_certificate_check = false;
        for (reconnect, strict_cfg) in [(false, config(&gateway)), (true, cfg)] {
            if reconnect {
                engine.shutdown().await;
            }
            let (strict, id) = start(&strict_cfg, &gateway, &node).await;
            let blocked = open(&strict);
            let q = question(&strict, &node).await;
            if !reconnect {
                finish(&node, open(&engine)).await;
                assert!(engine.node_question().is_none());
            }
            strict
                .decide_node_certificate(id, q.id, q.cert.sha256, false)
                .unwrap();
            assert!(matches!(blocked.await.unwrap(), Err(Fault::Cancelled)));
            strict.shutdown().await;
        }
    })
    .await
    .expect("local certificate policy test timed out");
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn unified_packet_waits_for_three_expired_nodes_then_resumes_the_original_request() {
    use etherparse::{PacketBuilder, SlicedPacket, TransportSlice};
    use tokio::net::UnixDatagram;
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let a = Gateway::with_certificate("127.0.0.1", true).await;
        let b = Gateway::with_certificate("127.0.0.1", true).await;
        let c = Gateway::with_certificate("127.0.0.1", true).await;
        let cfg = Settings {
            tunnel_enabled: true,
            tunnel_all: true,
            ..config(&gateway)
        };
        let (engine, session) = start_group(&cfg, &gateway, &[&a, &b, &c]).await;
        let (app, host) = UnixDatagram::pair().unwrap();
        let network = pagalink_tun::test_packets(app, engine.clone(), &cfg);
        let browser = async {
            let build = |seq| {
                PacketBuilder::ipv4([198, 19, 0, 1], [10, 42, 7, 8], 64)
                    .tcp(34003, PORT, seq, 65535)
            };
            let mut packet = vec![0, 0, 0, 2];
            build(4100).syn().write(&mut packet, &[]).unwrap();
            host.send(&packet).await.unwrap();
            let mut reply = [0u8; 1504];
            loop {
                let n = host.recv(&mut reply).await.unwrap();
                let Some(TransportSlice::Tcp(tcp)) =
                    SlicedPacket::from_ip(&reply[4..n]).unwrap().transport
                else {
                    continue;
                };
                if tcp.destination_port() != 34003 {
                    continue;
                }
                if tcp.syn() {
                    assert!(tcp.ack());
                    packet.truncate(4);
                    build(4101)
                        .ack(tcp.sequence_number().wrapping_add(1))
                        .write(&mut packet, REQUEST)
                        .unwrap();
                    host.send(&packet).await.unwrap();
                } else if !tcp.payload().is_empty() {
                    assert_eq!(tcp.payload(), REPLY);
                    break;
                } else {
                    assert!(
                        !tcp.fin() && !tcp.rst(),
                        "pending browser connection closed"
                    );
                }
            }
        };
        let review = async {
            let (q, (), ()) =
                tokio::join!(question(&engine, &a), rejected_tls(&b), rejected_tls(&c));
            assert_eq!(engine.status(session.profile).unwrap().opened, 0);
            engine
                .decide_node_certificate(session, q.id, a.fingerprint, true)
                .unwrap();
            let (mut tls, _) = node_init(&a).await;
            authorize(&mut tls, 0).await;
            serve_http(&mut tls).await;
            tls
        };
        tokio::select! {
            result = network => panic!("packet pump exited: {result:?}"),
            (_, _) = async { tokio::join!(browser,review) } => {}
        }
        assert!(engine.node_question().is_none());
        assert_eq!(engine.status(session.profile).unwrap().opened, 1);
        assert_eq!(
            engine.diagnose(None, &target()).recent_tcp.unwrap().result,
            Ok(())
        );
        engine.shutdown().await;
    })
    .await
    .expect("expired group virtual packet review timeout");
}

#[tokio::test]
async fn cancel_keeps_vpn_ready_and_concurrent_browser_requests_share_one_scoped_decision() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let node = Gateway::with_certificate("127.0.0.1", true).await;
        let cfg = config(&gateway);
        let (engine, id) = start(&cfg, &gateway, &node).await;
        let cancelled = open(&engine);
        let q = question(&engine, &node).await;
        assert_ne!(q.cert.sha256, gateway.fingerprint);
        assert_eq!(
            engine.decide_node_certificate(id, q.id, [0; 32], true),
            Err(Fault::Stale)
        );
        assert_eq!(
            engine.decide_node_certificate(id, q.id, q.cert.sha256, false),
            Ok(None)
        );
        assert!(matches!(cancelled.await.unwrap(), Err(Fault::Cancelled)));
        assert!(engine.node_question().is_none());
        let state = engine.status(id.profile).unwrap();
        assert_eq!(state.phase, Phase::Ready);
        assert_eq!(state.opened, 0);

        let a = open(&engine);
        let next = question(&engine, &node).await;
        let b = open(&engine);
        let shared = question(&engine, &node).await;
        assert_eq!(next, shared);
        assert_ne!(q.id, next.id);
        assert_eq!(
            engine.decide_node_certificate(id, q.id, q.cert.sha256, true),
            Err(Fault::Stale)
        );
        let yes = engine
            .decide_node_certificate(id, next.id, next.cert.sha256, true)
            .unwrap()
            .unwrap();
        assert_eq!(yes, next.cert);
        assert_eq!(
            engine.decide_node_certificate(id, next.id, next.cert.sha256, true),
            Err(Fault::Stale)
        );
        // Both connections can be scheduled in either order.
        let (mut first, _) = node_init(&node).await;
        let (mut second, _) = node_init(&node).await;
        authorize(&mut first, 0).await;
        authorize(&mut second, 0).await;
        drop(a.await.unwrap().unwrap());
        drop(b.await.unwrap().unwrap());
        assert!(engine.node_question().is_none());
        finish(&node, open(&engine)).await;
        assert_eq!(engine.status(id.profile).unwrap().opened, 3);
        assert_eq!(
            engine.diagnose(None, &target()).recent_tcp.unwrap().result,
            Ok(())
        );
        engine.shutdown().await;

        // No remember choice was applied. A fresh session has no exception.
        let (fresh, new_id) = start(&cfg, &gateway, &node).await;
        let waiting = open(&fresh);
        let asked_again = question(&fresh, &node).await;
        assert_ne!(id, new_id);
        fresh.disconnect(new_id.profile).await;
        assert!(waiting.await.unwrap().is_err());
        assert!(fresh.node_question().is_none());
        assert_eq!(
            fresh.decide_node_certificate(new_id, asked_again.id, node.fingerprint, true),
            Err(Fault::Stale)
        );
        fresh.shutdown().await;
    })
    .await
    .expect("node review timeout");
}

#[tokio::test]
async fn probe_can_remember_a_node_but_another_certificate_at_the_same_address_needs_consent() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let mut node = Gateway::with_certificate("other.test", true).await;
        let mut cfg = config(&gateway);
        let (engine, id) = start(&cfg, &gateway, &node).await;
        let e = engine.clone();
        let probe = tokio::spawn(async move { e.probe_path(None, id, 1, target()).await });
        let q = question(&engine, &node).await;
        assert!(!q.cert.name_matches);
        let confirmed = engine
            .decide_node_certificate(id, q.id, q.cert.sha256, true)
            .unwrap()
            .unwrap();
        confirmed.remember(&mut cfg.profiles[0].node_certificates);
        engine.configure(&cfg).unwrap();
        let (mut tls, _) = node_init(&node).await;
        authorize(&mut tls, 0).await;
        probe.await.unwrap().unwrap();
        assert!(engine.diagnose(None, &target()).recent_tcp.is_none());
        engine.shutdown().await;

        let (fresh, new_id) = start(&cfg, &gateway, &node).await;
        finish(&node, open(&fresh)).await;
        assert!(fresh.node_question().is_none());
        let replacement = Gateway::with_certificate("other.test", true).await;
        node.tls = replacement.tls;
        node.fingerprint = replacement.fingerprint;
        let waiting = open(&fresh);
        let changed = question(&fresh, &node).await;
        assert_ne!(changed.cert.sha256, q.cert.sha256);
        assert_eq!(
            fresh.decide_node_certificate(new_id, changed.id, q.cert.sha256, true),
            Err(Fault::Stale)
        );
        fresh
            .decide_node_certificate(new_id, changed.id, node.fingerprint, false)
            .unwrap();
        assert!(matches!(waiting.await.unwrap(), Err(Fault::Cancelled)));
        fresh.shutdown().await;
    })
    .await
    .expect("remembered node timeout");
}
