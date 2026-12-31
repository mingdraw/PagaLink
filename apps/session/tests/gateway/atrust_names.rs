//! The same HTTPS service with node-side name resolution or a tunneled A query.
//! Both ends of the inner TLS connection and the outer node stay on loopback.
use super::*;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use tokio_rustls::TlsConnector;

const NAME: &str = "login.service.test";
const DNS: &str = "10.0.0.53";
const HTTPS: u16 = 443;
const NODE_OK: &[u8] = &[5, 0x81, 0x53, 0, 0, 2, b'O', b'K'];
// The reusable IPv4 suffix starts like a close and ends like a data header.
const REUSABLE: &[u8] = &[1, 1, 10, 0, 1, 0, 1, 187];

fn policy(gateway: &Gateway, managed_dns: bool) -> Value {
    let node = gateway.socket.local_addr().unwrap().to_string();
    let mut resources = json!({"data":{"appList":{"data":{
        "appInfo":[{"apps":[
            {"id":"named","nodeGroupId":"n","addressList":[
                {"protocol":"tcp","port":"443","host":NAME}
            ]},
            {"id":"web","nodeGroupId":"n","addressList":[
                {"protocol":"tcp","port":"53","host":DNS},
                {"protocol":"tcp","port":"443","host":BUSINESS}
            ]}
        ]}],
        "config":{"nodeGroupConf":{"majorNodeGroup":{"id":"n"},
            "nodeGroupList":[{"id":"n","addressInfo":[{"type":"wan","address":node}]}]
        }}
    }}}});
    if managed_dns {
        resources["data"]["sdpPolicy"] = json!({"data":{"clientOption":{"dnsOptionV2":{
            "enable":1,"firstDNS":DNS,"autoGenerateTunnelApp":{"enable":1,
                "dnsFilterConf":{"enable":1,"whiteList":["*.service.test"]}
            }
        }}}});
    }
    resources
}

async fn publish(gateway: &Gateway, engine: &Engine, id: SessionId, revision: u64, body: &Value) {
    if revision == 1 {
        serve_control(gateway).await;
    } else {
        engine.refresh(id).unwrap();
        let mut resumed: Value = serde_json::from_str(&LOGIN_CONFIG).unwrap();
        resumed["data"]["isLogin"] = 1.into();
        gateway
            .exchange(CONFIG_PATH, "200 OK", &resumed.to_string())
            .await;
    }
    gateway
        .exchange(RESOURCE_PATH, "200 OK", &body.to_string())
        .await;
    loop {
        let status = engine.status(id.profile).unwrap();
        if status.phase == Phase::Ready
            && status
                .snapshot
                .as_ref()
                .is_some_and(|s| s.revision >= revision)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn start_named(gateway: &Gateway, body: &Value) -> (Engine, SessionId) {
    let cfg = config(gateway);
    let engine = Engine::new(&cfg)
        .unwrap()
        .with_test_plugins(support::plugin_dir());
    let id = engine
        .connect(cfg.profiles[0].id, Secret::new(SYNTHETIC_PASSWORD))
        .unwrap();
    publish(gateway, &engine, id, 1, body).await;
    (engine, id)
}

async fn accept_named(gateway: &Gateway, addr: &str, status: u8) -> TlsStream<TcpStream> {
    let (tcp, _) = gateway.socket.accept().await.unwrap();
    let (mut node, _) = accept_application(gateway, tcp, "named", addr, HTTPS).await;
    // The name and port already arrived in CONNECT. This node replies
    // immediately and treats the next data frame as application bytes.
    node.write_all(&[NODE_OK, &[5, status]].concat())
        .await
        .unwrap();
    node
}

async fn reported(
    engine: &Engine,
    id: SessionId,
    ready: impl Fn(&ATrustTcpReport) -> bool,
) -> ATrustTcpReport {
    loop {
        let status = engine.status(id.profile).unwrap();
        assert_eq!(status.phase, Phase::Ready);
        if let Some(report) = status
            .atrust_tcp
            .as_deref()
            .and_then(|r| r.iter().find(|r| ready(r)))
        {
            return *report;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// Translate only the native framing. The mock node cannot decrypt or rewrite
// the TLS request between the browser and the named business service.
async fn forward_node(node: TlsStream<TcpStream>, socket: tokio::io::DuplexStream) {
    let (mut from_node, mut to_node) = tokio::io::split(node);
    let (mut from_service, mut to_service) = tokio::io::split(socket);
    let upload = async {
        let mut first = true;
        loop {
            assert_eq!(from_node.read_u16().await.unwrap(), 0x0100);
            let mut block = vec![0; from_node.read_u16().await.unwrap() as usize];
            assert!(!block.is_empty(), "unexpected empty upstream data frame");
            from_node.read_exact(&mut block).await.unwrap();
            if first {
                assert_eq!(block[0], 0x16, "expected the inner TLS handshake first");
                first = false;
            }
            to_service.write_all(&block).await.unwrap();
        }
    };
    let download = async {
        let mut buf = [0; 4096];
        loop {
            let n = from_service.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            to_node.write_u16(0x0100).await.unwrap();
            to_node.write_u16(n as u16).await.unwrap();
            to_node.write_all(&buf[..n]).await.unwrap();
        }
    };
    tokio::select! { _ = upload => (), _ = download => () }
}

async fn check_https(flow: Flow, node: TlsStream<TcpStream>) {
    let site = Gateway::with_certificate(NAME, false).await;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(&site.certificate).unwrap())
        .unwrap();
    #[expect(deprecated, reason = "use the same test provider as Gateway")]
    let provider = rustls::crypto::ring::default_provider();
    let client = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client));
    let (app, local) = tokio::io::duplex(8192);
    let (forward, service) = tokio::io::duplex(8192);
    let exchange = async {
        let (browser, server) = tokio::join!(
            connector.connect(NAME.try_into().unwrap(), app),
            site.tls.accept(service)
        );
        let (mut browser, mut server) = (browser.unwrap(), server.unwrap());
        assert_eq!(server.get_ref().1.server_name(), Some(NAME));
        let request = format!("HEAD / HTTP/1.1\r\nHost: {NAME}\r\n\r\n");
        browser.write_all(request.as_bytes()).await.unwrap();
        let mut bytes = vec![0; request.len()];
        server.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, request.as_bytes());
        server.write_all(REPLY).await.unwrap();
        let mut reply = vec![0; REPLY.len()];
        browser.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, REPLY);
    };
    tokio::select! {
        _ = exchange => (),
        result = flow.relay(local) => panic!("relay ended before HTTPS completed: {result:?}"),
        _ = forward_node(node, forward) => panic!("node closed before HTTPS completed"),
    }
}

enum Path {
    Hostname,
    Excluded,
    NoIpService,
    Static,
    WildcardDns,
    FakeIp,
    Resolved,
    ResolvedStatic,
    DnsOnly,
}

async fn exercise(path: Path, reply: ATrustTcpReply) {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let mut body = policy(&gateway, !matches!(path, Path::Hostname | Path::ResolvedStatic));
        let apps = &mut body["data"]["appList"]["data"]["appInfo"][0]["apps"];
        match path {
            Path::Excluded => {
                body["data"]["sdpPolicy"]["data"]["clientOption"]["dnsOptionV2"]
                    ["autoGenerateTunnelApp"]["dnsFilterConf"]["blackList"] = json!([NAME]);
            }
            Path::Hostname | Path::WildcardDns => (),
            Path::NoIpService => {
                apps[1]["addressList"].as_array_mut().unwrap().truncate(1);
            }
            Path::Static => {
                apps[0]["addressList"][0]["ip"] = json!([BUSINESS]);
            }
            Path::FakeIp => {
                // Even an overlapping IP grant must not turn a synthetic
                // address into the destination of a domain tunnel.
                apps[0]["addrPretend"] = true.into();
                apps[0]["addressList"][0]["ip"] = json!(["198.18.0.7"]);
                apps[1]["addressList"][1]["host"] = "198.18.0.7".into();
            }
            Path::Resolved | Path::ResolvedStatic => {
                apps[0]["addrPretend"] = false.into();
                if matches!(path, Path::ResolvedStatic) {
                    apps[0]["addressList"][0]["ip"] = json!([BUSINESS]);
                }
            }
            Path::DnsOnly => {
                // The named application does not own this port.
                apps[0]["addressList"][0]["port"] = "80".into();
            }
        }
        let (engine, id) = start_named(&gateway, &body).await;
        let (flow, mut node) = tokio::join!(
            engine.open(None, Target::new(NAME, HTTPS).unwrap()),
            async {
                if matches!(path, Path::DnsOnly | Path::Resolved) {
                    answer_split_dns(&gateway, DNS, NAME).await;
                }
                if matches!(path, Path::Resolved | Path::ResolvedStatic) {
                    let (tcp, _) = gateway.socket.accept().await.unwrap();
                    let (mut node, _) =
                        accept_addressed_application(&gateway, tcp, "named", NAME, HTTPS, Some(BUSINESS)).await;
                    authorize(&mut node, 0).await;
                    node
                } else if matches!(path, Path::DnsOnly) {
                    let (tcp, _) = gateway.socket.accept().await.unwrap();
                    let (mut node, _) = accept_target(&gateway, tcp, BUSINESS, HTTPS).await;
                    authorize(&mut node, 0).await;
                    node
                } else {
                    // Inspect the very first request. A preliminary DNS
                    // request or an IPv4 destination also fails this check.
                    accept_named(&gateway, NAME, 0).await
                }
            }
        );
        if reply == ATrustTcpReply::Reusable {
            node.write_all(REUSABLE).await.unwrap();
        } else if reply == ATrustTcpReply::Bound {
            node.write_all(&[0, 3]).await.unwrap();
            node.write_u8(NAME.len() as u8).await.unwrap();
            node.write_all(NAME.as_bytes()).await.unwrap();
            node.write_u16(HTTPS).await.unwrap();
        }
        check_https(flow.unwrap(), node).await;
        let expected = match path {
            Path::FakeIp => Some(ATrustTcpPath::FakeIpName),
            Path::DnsOnly => Some(ATrustTcpPath::TunnelDns),
            Path::Resolved => Some(ATrustTcpPath::NativeDns),
            Path::ResolvedStatic => Some(ATrustTcpPath::NativeStatic),
            _ => None,
        };
        if let Some(path) = expected {
            let report = reported(&engine, id, |r| r.first_reply_ms.is_some()).await;
            assert_eq!(report.sequence, 1);
            assert_eq!(report.path, path);
            assert_eq!(report.reply, Some(reply));
            assert!(report.uploaded);
            assert!(report.opened_ms.unwrap() <= report.first_reply_ms.unwrap());
            let frames = report.frames.unwrap();
            assert_eq!(frames.sent_empty, path != ATrustTcpPath::FakeIpName);
            assert!(frames.status_wait_started_ms <= report.opened_ms.unwrap());
            assert!(report.opened_ms.unwrap() <= frames.first_upload_ms.unwrap());
        }
        engine.shutdown().await;
    }).await.expect("native application did not complete HTTPS");
}

#[tokio::test]
async fn hostname_only_keeps_native_tcp_and_tls_name() {
    exercise(Path::Hostname, ATrustTcpReply::Short).await;
}

#[tokio::test]
async fn hostname_status_tail_preserves_first_tls_record() {
    exercise(Path::Hostname, ATrustTcpReply::Bound).await;
}

#[tokio::test]
async fn hostname_reusable_status_preserves_first_tls_record() {
    exercise(Path::Hostname, ATrustTcpReply::Reusable).await;
}

#[tokio::test]
async fn native_tunnel_precedes_wildcard_dns_and_retains_tls_name() {
    exercise(Path::WildcardDns, ATrustTcpReply::Bound).await;
}

#[tokio::test]
async fn fake_ip_is_never_the_native_application_peer() {
    exercise(Path::FakeIp, ATrustTcpReply::Reusable).await;
}

#[tokio::test]
async fn fake_ip_coalesced_status_and_empty_downstream_preserve_the_tls_handshake() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let mut body = policy(&gateway, true);
        body["data"]["appList"]["data"]["appInfo"][0]["apps"][0]["addrPretend"] = true.into();
        let (engine, id) = start_named(&gateway, &body).await;
        let (flow, node) = tokio::join!(
            engine.open(None, Target::new(NAME, HTTPS).unwrap()),
            async {
                let (tcp, _) = gateway.socket.accept().await.unwrap();
                let (mut node, _) = accept_application(&gateway, tcp, "named", NAME, HTTPS).await;
                let reply = [NODE_OK, &[5, 0], REUSABLE, &[1, 0, 0, 0, 1, 0, 0, 0]].concat();
                node.write_all(&reply).await.unwrap();
                node
            }
        );
        check_https(flow.unwrap(), node).await;
        let report = reported(&engine, id, |r| r.first_reply_ms.is_some()).await;
        assert_eq!(report.path, ATrustTcpPath::FakeIpName);
        assert_eq!(report.reply, Some(ATrustTcpReply::Reusable));
        assert!(report.uploaded);
        let frames = report.frames.unwrap();
        assert!(frames.received_empty && !frames.sent_empty);
        assert!(frames.first_upload_ms.unwrap() <= report.first_reply_ms.unwrap());
        engine.shutdown().await;
    })
    .await
    .expect("coalesced reply stalled the inner TLS handshake");
}

#[tokio::test]
async fn native_name_waits_for_split_connect_status_without_sending_data() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let (engine, _) = start_named(&gateway, &policy(&gateway, false)).await;
        let (flow, node) = tokio::join!(
            engine.open(None, Target::new(NAME, HTTPS).unwrap()),
            async {
                let (tcp, _) = gateway.socket.accept().await.unwrap();
                let (mut node, _) = accept_application(&gateway, tcp, "named", NAME, HTTPS).await;
                for part in [NODE_OK, &[5]] {
                    node.write_all(part).await.unwrap();
                    node.flush().await.unwrap();
                    assert!(
                        timeout(Duration::from_millis(80), node.read_u8())
                            .await
                            .is_err(),
                        "unexpected client bytes or EOF before CONNECT success"
                    );
                }
                node.write_all(&[0, 0, 1, 192, 0, 2, 7, 1, 187])
                    .await
                    .unwrap();
                node
            }
        );
        check_https(flow.unwrap(), node).await;
        engine.shutdown().await;
    })
    .await
    .expect("split status stalled the inner TLS handshake");
}

#[tokio::test]
async fn disabled_pretending_signs_name_and_ip_after_vpn_dns() {
    exercise(Path::Resolved, ATrustTcpReply::Bound).await;
}

#[tokio::test]
async fn disabled_pretending_can_use_an_authorized_static_address() {
    exercise(Path::ResolvedStatic, ATrustTcpReply::Short).await;
}

#[tokio::test]
async fn dns_only_port_uses_authorized_ipv4_and_retains_tls_name() {
    exercise(Path::DnsOnly, ATrustTcpReply::Short).await;
}

#[tokio::test]
async fn excluded_native_name_skips_the_resolver() {
    exercise(Path::Excluded, ATrustTcpReply::Short).await;
}

#[tokio::test]
async fn dns_server_alone_does_not_displace_a_named_tcp_service() {
    exercise(Path::NoIpService, ATrustTcpReply::Short).await;
}

#[tokio::test]
async fn static_address_does_not_override_the_domain_tunnel() {
    exercise(Path::Static, ATrustTcpReply::Short).await;
}

#[tokio::test]
async fn node_authorization_and_target_rejection_have_separate_diagnostics() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let (engine, id) = start_named(&gateway, &policy(&gateway, true)).await;
        for (sequence, ack, state, expected) in [
            (
                1,
                br#"{"code":7,"message":"Denied"}"#.as_slice(),
                ATrustTcpState::AuthorizationFailed,
                Fault::NodeRejected(Some(7)),
            ),
            (
                2,
                br#"{"code":0,"message":"Successful"}"#.as_slice(),
                ATrustTcpState::ConnectFailed,
                Fault::TargetDenied,
            ),
        ] {
            let (flow, _node) = tokio::join!(
                engine.open(None, Target::new(NAME, HTTPS).unwrap()),
                async {
                    let (tcp, _) = gateway.socket.accept().await.unwrap();
                    let (mut node, _) =
                        accept_application(&gateway, tcp, "named", NAME, HTTPS).await;
                    node.write_all(&[5, 0x81, 0x53, 0]).await.unwrap();
                    node.write_u16(ack.len() as u16).await.unwrap();
                    node.write_all(ack).await.unwrap();
                    if state == ATrustTcpState::ConnectFailed {
                        node.write_all(&[5, 2]).await.unwrap();
                    }
                    node
                }
            );
            assert_eq!(flow.err(), Some(expected));
            let report = reported(&engine, id, |r| r.sequence == sequence).await;
            assert_eq!(report.state, state);
            assert_eq!(report.path, ATrustTcpPath::NativeName);
            assert_eq!(report.opened_ms, None);
            assert_eq!(report.first_reply_ms, None);
            assert_eq!(report.reply, None);
            assert!(!report.uploaded);
            assert_eq!(
                report.frames.map(|f| f.sent_empty),
                (sequence == 2).then_some(false)
            );
        }
        engine.shutdown().await;
    })
    .await
    .expect("a denied connection was retried or misreported");
}

#[tokio::test]
async fn peer_close_after_upload_is_not_a_successful_application_reply() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let (engine, id) = start_named(&gateway, &policy(&gateway, true)).await;
        let (flow, mut node) = tokio::join!(
            engine.open(None, Target::new(NAME, HTTPS).unwrap()),
            accept_named(&gateway, NAME, 0)
        );
        let (mut app, local) = tokio::io::duplex(8192);
        let relay = tokio::spawn(flow.unwrap().relay(local));
        app.write_all(b"T").await.unwrap();
        let mut bytes = [0; 5];
        node.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, [1, 0, 0, 1, b'T']);
        node.write_all(&[1, 1, 0x30, 0x30]).await.unwrap();
        let report = reported(&engine, id, |r| r.state == ATrustTcpState::PeerClosed).await;
        assert_eq!(report.path, ATrustTcpPath::NativeName);
        assert_eq!(report.reply, Some(ATrustTcpReply::Short));
        assert!(report.opened_ms.is_some() && report.uploaded);
        assert_eq!(report.first_reply_ms, None);
        assert_eq!(
            report.frames.unwrap().peer_close,
            Some(ATrustTcpClose::Frame)
        );
        drop(app);
        let _ = relay.await.unwrap();
        engine.shutdown().await;
    })
    .await
    .expect("close without application data was not reported");
}

#[tokio::test]
async fn empty_downstream_before_close_does_not_count_as_a_reply() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let (engine, id) = start_named(&gateway, &policy(&gateway, true)).await;
        for (sequence, close) in [(1, ATrustTcpClose::Frame), (2, ATrustTcpClose::TlsNotify)] {
            let (flow, mut node) = tokio::join!(
                engine.open(None, Target::new(NAME, HTTPS).unwrap()),
                accept_named(&gateway, NAME, 0)
            );
            node.write_all(REUSABLE).await.unwrap();
            let (mut app, local) = tokio::io::duplex(64);
            let relay = tokio::spawn(flow.unwrap().relay(local));
            app.write_all(b"T").await.unwrap();
            assert_eq!(node.read_u32().await.unwrap(), 0x0100_0001);
            assert_eq!(node.read_u8().await.unwrap(), b'T');
            node.write_all(&[1, 0, 0, 0]).await.unwrap();
            if close == ATrustTcpClose::Frame {
                node.write_all(&[1, 1, 0, 0]).await.unwrap();
            } else {
                node.shutdown().await.unwrap();
            }
            let report = reported(&engine, id, |r| {
                r.sequence == sequence && r.state == ATrustTcpState::PeerClosed
            })
            .await;
            assert_eq!(report.reply, Some(ATrustTcpReply::Reusable));
            assert_eq!(report.first_reply_ms, None);
            let frames = report.frames.unwrap();
            assert!(frames.first_upload_ms.is_some());
            assert!(!frames.sent_empty && frames.received_empty);
            assert_eq!(frames.peer_close, Some(close));
            drop(app);
            let _ = relay.await.unwrap();
        }
        engine.shutdown().await;
    })
    .await
    .expect("peer close was confused with a business reply");
}

#[tokio::test]
async fn immediate_probe_close_honors_the_coalesced_bind_flag_without_writing_data() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let (engine, id) = start_named(&gateway, &policy(&gateway, false)).await;
        for reusable in [false, true] {
            let (verified, ()) = tokio::join!(
                engine.probe_path(None, id, 1, Target::new(NAME, HTTPS).unwrap()),
                async {
                    let (tcp, _) = gateway.socket.accept().await.unwrap();
                    let (mut node, _) =
                        accept_application(&gateway, tcp, "named", NAME, HTTPS).await;
                    let mut tail = REUSABLE.to_vec();
                    tail[0] = u8::from(reusable);
                    node.write_all(&[NODE_OK, &[5, 0], &tail].concat())
                        .await
                        .unwrap();
                    if reusable {
                        assert_eq!(node.read_u32().await.unwrap(), 0x0101_0000);
                    } else {
                        assert_eq!(node.read(&mut [0; 1]).await.unwrap(), 0);
                    }
                }
            );
            verified.unwrap();
        }
        engine.shutdown().await;
    })
    .await
    .expect("probe did not honor the already buffered status");
}

#[tokio::test]
async fn reuse_flag_only_changes_local_close_and_does_not_pool_named_connections() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let (engine, _) = start_named(&gateway, &policy(&gateway, false)).await;
        for reusable in [true, false] {
            let (flow, mut node) = tokio::join!(
                engine.open(None, Target::new(NAME, HTTPS).unwrap()),
                accept_named(&gateway, NAME, 0)
            );
            let mut tail = REUSABLE.to_vec();
            tail[0] = u8::from(reusable);
            node.write_all(&tail).await.unwrap();
            let (mut app, local) = tokio::io::duplex(64);
            let relay = tokio::spawn(flow.unwrap().relay(local));
            app.write_all(b"A").await.unwrap();
            app.shutdown().await.unwrap();
            assert_eq!(node.read_u32().await.unwrap(), 0x0100_0001);
            assert_eq!(node.read_u8().await.unwrap(), b'A');
            // Closing the local write half still allows a server reply.
            node.write_all(&[1, 0, 0, 1, b'B']).await.unwrap();
            assert_eq!(app.read_u8().await.unwrap(), b'B');
            relay.abort();
            let _ = relay.await;
            if reusable {
                assert_eq!(node.read_u32().await.unwrap(), 0x0101_0000);
            } else {
                assert_eq!(node.read(&mut [0; 1]).await.unwrap(), 0);
            }
        }
        engine.shutdown().await;
    })
    .await
    .expect("reusable and non-reusable streams did not close cleanly");
}

fn move_application_to_another_group(body: &mut Value, index: usize) {
    let data = &mut body["data"]["appList"]["data"];
    let groups = data["config"]["nodeGroupConf"]["nodeGroupList"]
        .as_array_mut()
        .unwrap();
    let mut second = groups[0].clone();
    second["id"] = "other".into();
    groups.push(second);
    data["appInfo"][0]["apps"][index]["nodeGroupId"] = "other".into();
}

#[tokio::test]
async fn static_ip_is_scoped_to_its_application_even_with_a_cached_dns_answer() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let mut body = policy(&gateway, true);
        let apps = &mut body["data"]["appList"]["data"]["appInfo"][0]["apps"];
        const FIRST: &str = "192.0.2.40";
        const SECOND: &str = "192.0.2.41";
        apps[0]["addrPretend"] = false.into();
        apps[0]["addressList"][0]["ip"] = json!([FIRST]);
        apps[1]["addressList"][1]["port"] = "80-8443".into();
        apps[1]["addressList"].as_array_mut().unwrap().push(json!({
            "protocol":"tcp", "port":"80-8443", "host":"192.0.2.0/24"
        }));
        apps.as_array_mut().unwrap().push(json!({
            "id":"other", "nodeGroupId":"n", "addrPretend":false,
            "addressList":[{"protocol":"tcp","port":"8443","host":NAME,"ip":[SECOND]}]
        }));
        let (engine, id) = start_named(&gateway, &body).await;
        let mut flows = vec![];
        for (port, app, ip) in [
            (80, "web", None),
            (443, "named", Some(FIRST)),
            (8443, "other", Some(SECOND)),
        ] {
            let (flow, node) =
                tokio::join!(engine.open(None, Target::new(NAME, port).unwrap()), async {
                    if ip.is_none() {
                        answer_split_dns(&gateway, DNS, NAME).await;
                    }
                    let (tcp, _) = gateway.socket.accept().await.unwrap();
                    let host = if ip.is_some() { NAME } else { BUSINESS };
                    let (mut node, _) =
                        accept_addressed_application(&gateway, tcp, app, host, port, ip).await;
                    authorize(&mut node, 0).await;
                    node
                });
            flows.push((flow.unwrap(), node));
        }
        let first = flows[1].0.cancellation();
        let second = flows[2].0.cancellation();
        body["data"]["appList"]["data"]["appInfo"][0]["apps"][0]["addressList"][0]["ip"] =
            json!([SECOND]);
        publish(&gateway, &engine, id, 2, &body).await;
        first.cancelled().await;
        assert!(!second.is_cancelled());
        drop(flows);
        engine.shutdown().await;
    })
    .await
    .expect("application address was shared across ports");
}

#[tokio::test]
async fn resolved_name_requires_gateway_dns_and_matching_tcp_peer_in_the_same_group() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        for reason in ["missing", "excluded", "port", "udp", "group"] {
            let gateway = Gateway::new().await;
            let mut body = policy(&gateway, reason != "missing");
            let apps = &mut body["data"]["appList"]["data"]["appInfo"][0]["apps"];
            apps[0]["addrPretend"] = false.into();
            let ip = &mut apps[1]["addressList"][1];
            match reason {
                "excluded" => body["data"]["sdpPolicy"]["data"]["clientOption"]["dnsOptionV2"]
                    ["autoGenerateTunnelApp"]["dnsFilterConf"]["blackList"] = json!([NAME]),
                "port" => ip["port"] = "80".into(),
                "udp" => ip["protocol"] = "udp".into(),
                "group" => move_application_to_another_group(&mut body, 1),
                _ => (),
            }
            let (engine, _) = start_named(&gateway, &body).await;
            let (result, _) = tokio::join!(
                engine.open(None, Target::new(NAME, HTTPS).unwrap()),
                async {
                    if !matches!(reason, "missing" | "excluded") {
                        answer_split_dns(&gateway, DNS, NAME).await;
                    }
                }
            );
            assert_eq!(result.err(), Some(Fault::AccessDenied), "{reason}");
            assert!(timeout(Duration::from_millis(50), gateway.socket.accept()).await.is_err());
            engine.shutdown().await;
        }
    }).await.expect("unexpected query, name fallback or cross-group connection");
}

#[tokio::test]
async fn refused_name_never_retries_by_ip_and_dns_only_ports_require_authorization() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        for reason in ["port", "udp", "direct", "refused"] {
            let gateway = Gateway::new().await;
            let mut body = policy(&gateway, true);
            let apps = &mut body["data"]["appList"]["data"]["appInfo"][0]["apps"];
            if reason != "refused" {
                apps[0]["addressList"][0]["port"] = "80".into();
            }
            let ip = &mut apps[1]["addressList"][1];
            match reason {
                "port" => ip["port"] = "80".into(),
                "udp" => ip["protocol"] = "udp".into(),
                "direct" => ip["host"] = "10.42.7.9".into(),
                _ => (),
            }
            let (engine, _) = start_named(&gateway, &body).await;
            let (result, _) = tokio::join!(
                engine.open(None, Target::new(NAME, HTTPS).unwrap()),
                async {
                    if reason == "refused" {
                        accept_named(&gateway, NAME, 2).await;
                    } else {
                        answer_split_dns(&gateway, DNS, NAME).await;
                    }
                }
            );
            let fault = if reason == "refused" {
                Fault::TargetDenied
            } else {
                Fault::AccessDenied
            };
            assert_eq!(result.err(), Some(fault), "{reason}");
            assert!(
                timeout(Duration::from_millis(50), gateway.socket.accept())
                    .await
                    .is_err()
            );
            engine.shutdown().await;
        }
    })
    .await
    .expect("unexpected extra address or name dial");
}

#[tokio::test]
async fn refresh_rechecks_the_named_application_but_dns_policy_is_independent() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        for reason in ["group", "app", "mode", "removed"] {
            let gateway = Gateway::new().await;
            let mut body = policy(&gateway, true);
            let (engine, id) = start_named(&gateway, &body).await;
            let target = Target::new(NAME, HTTPS).unwrap();
            let (flow, _node) = tokio::join!(engine.open(None, target.clone()), async {
                accept_named(&gateway, NAME, 0).await
            });
            let flow = flow.unwrap();
            let cancelled = flow.cancellation();
            let mut without_dns = body.clone();
            without_dns["data"]["sdpPolicy"] = Value::Null;
            move_application_to_another_group(&mut without_dns, 1);
            publish(&gateway, &engine, id, 2, &without_dns).await;
            assert!(!cancelled.is_cancelled());
            match reason {
                "group" => move_application_to_another_group(&mut body, 0),
                "mode" => body["data"]["appList"]["data"]["appInfo"][0]["apps"][0]["addrPretend"] = false.into(),
                "app" => {
                    body["data"]["appList"]["data"]["appInfo"][0]["apps"][0]["id"] =
                        "replacement".into()
                }
                _ => body["data"]["appList"]["data"]["appInfo"][0]["apps"][0]
                    ["addressList"][0]["port"] = "80".into(),
            }
            publish(&gateway, &engine, id, 3, &body).await;
            assert_eq!(
                engine.diagnose(None, &target).decision.owner(),
                Ok(id.profile)
            );
            cancelled.cancelled().await;
            drop(flow);
            engine.shutdown().await;
        }
    })
    .await
    .expect("revoked named stream remained active");
}
