//! Only synthetic, loopback TLS endpoints, including the failed handshake.
use super::*;
use pagalink_core::{Engine, NodeQuestion};
use pagalink_transport::mux::Flow;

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
            {"protocol":"tcp","port":PORT.to_string(),"host":BUSINESS}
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

fn open(engine: &Engine) -> tokio::task::JoinHandle<Result<Flow>> {
    let e = engine.clone();
    tokio::spawn(async move { e.transparent(target()).await?.ok_or(Fault::NoRoute) })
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
