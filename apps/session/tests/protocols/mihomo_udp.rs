use super::*;
use tokio::net::UdpSocket;

async fn udp_proxy() -> (u16, Arc<AtomicUsize>) {
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = control.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let opened = count.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = control.accept().await {
            opened.fetch_add(1, SeqCst);
            tokio::spawn(async move {
                assert_eq!(stream.read_u8().await.unwrap(), 5);
                let n = stream.read_u8().await.unwrap();
                stream.read_exact(&mut vec![0; n as usize]).await.unwrap();
                stream.write_all(&[5, 0]).await.unwrap();
                let mut request = [0u8; 10];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(request, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
                let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1]).await.unwrap();
                stream
                    .write_u16(relay.local_addr().unwrap().port())
                    .await
                    .unwrap();
                let mut buffer = [0; 2048];
                loop {
                    let (n, from) = tokio::select! {
                        _ = stream.read_u8() => break,
                        packet = relay.recv_from(&mut buffer) => packet.unwrap(),
                    };
                    assert_eq!(&buffer[..3], &[0, 0, 0]);
                    let header = match buffer[3] {
                        1 => {
                            assert!(
                                [[192, 0, 2, 7], [127, 0, 0, 1]]
                                    .contains(&buffer[4..8].try_into().unwrap())
                            );
                            10
                        }
                        4 => {
                            assert_eq!(
                                &buffer[4..20],
                                &"fd37:1234::9"
                                    .parse::<std::net::Ipv6Addr>()
                                    .unwrap()
                                    .octets()
                            );
                            22
                        }
                        _ => panic!("unexpected address type"),
                    };
                    assert_eq!(&buffer[header - 2..header], &443u16.to_be_bytes());
                    if n > header {
                        buffer[header] ^= 0x55;
                    }
                    relay.send_to(&buffer[..n], from).await.unwrap();
                }
            });
        }
    });
    (port, count)
}

fn udp_profile(port: u16) -> String {
    format!(
        r#"
proxies:
  - {{name: Node, type: socks5, server: 127.0.0.1, port: {port}, udp: true}}
  - {{name: TcpOnly, type: http, server: 127.0.0.1, port: {port}}}
proxy-groups:
  - {{name: Web, type: select, proxies: [Node, TcpOnly]}}
  - {{name: Quic, type: select, proxies: [Web, DIRECT]}}
rules:
  - DOMAIN,deny.site.test,REJECT
  - DOMAIN,tcp.site.test,TcpOnly
  - DOMAIN,localhost,Quic
  - AND,((NETWORK,UDP),(IP-CIDR,192.0.2.0/24,no-resolve)),Quic
  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
  - MATCH,REJECT
"#
    )
}

async fn split_proxy() -> (Profile, Target, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let server = Endpoint::new().await;
    let p = subscription(&server);
    let target = Target::new("fd37:1234::9", 443).unwrap();
    let tcp = proxy_for(b'T', Some((target.host.parse().unwrap(), 443))).await;
    let (first, opened) = udp_proxy().await;
    let (second, switched) = udp_proxy().await;
    serve(
        server,
        format!(
            r#"
proxies:
  - {{name: Stream, type: socks5, server: 127.0.0.1, port: {tcp}}}
  - {{name: One, type: socks5, server: 127.0.0.1, port: {first}, udp: true}}
  - {{name: Two, type: socks5, server: 127.0.0.1, port: {second}, udp: true}}
proxy-groups:
  - {{name: Region, type: select, proxies: [One, Two]}}
  - {{name: Quic, type: select, proxies: [Region]}}
  - {{name: Web, type: select, proxies: [Stream]}}
rules:
  - NETWORK,UDP,Quic
  - NETWORK,TCP,Web
  - MATCH,REJECT
"#
        ),
    );
    (p, target, opened, switched)
}

#[tokio::test]
async fn egress_tcp_and_udp_exceed_the_legacy_limit_while_enterprise_is_full() {
    let (p, target, opened, _) = split_proxy().await;
    let office = Profile::demo(false);
    let cfg = Settings {
        profiles: vec![p.clone(), office.clone()],
        vpn_flow_limit: 1.try_into().unwrap(),
        ..Default::default()
    };
    let engine = Engine::new(&cfg)
        .unwrap()
        .with_test_plugins(support::plugin_dir());
    let id = connect(&engine, &p);
    ready(&engine, id).await;
    let login = engine.connect(office.id, Secret::new("")).unwrap();
    ready(&engine, login).await;
    let db = Target::new("db.corp.test", 5432).unwrap();
    let office_flow = engine.transparent(db.clone()).await.unwrap().unwrap();
    assert!(matches!(engine.transparent(db).await, Err(Fault::Busy)));
    assert_eq!(engine.status(p.id).unwrap().flows, 0);

    let mut held = Vec::new();
    for _ in 0..MAX_FLOWS / 2 {
        held.push((
            engine.transparent(target.clone()).await.unwrap().unwrap(),
            engine
                .transparent_udp(target.clone())
                .await
                .unwrap()
                .unwrap(),
        ));
    }
    assert_eq!(engine.status(p.id).unwrap().flows, MAX_FLOWS);
    engine.connections().clear();
    let tcp = engine.transparent(target.clone()).await.unwrap().unwrap();
    let (mut stream, peer) = tokio::io::duplex(8192);
    tokio::spawn(tcp.relay(peer));
    assert_eq!(
        timeout(WAIT, stream.read_u8()).await.unwrap().unwrap(),
        b'T'
    );
    echo(&mut stream, b"past the old TCP limit").await;
    let mut udp = engine
        .transparent_udp(target.clone())
        .await
        .unwrap()
        .unwrap();
    let (tx, mut rx) = udp.split();
    tx.send(vec![42]).await.unwrap();
    assert_eq!(
        &*timeout(WAIT, rx.recv()).await.unwrap().unwrap(),
        &[42 ^ 0x55]
    );
    assert_eq!(opened.load(SeqCst), MAX_FLOWS / 2 + 1);
    assert_eq!(engine.status(p.id).unwrap().flows, MAX_FLOWS + 2);
    assert_eq!(engine.status(office.id).unwrap().flows, 1);
    let entries = engine.connections().snapshot();
    assert_eq!(entries.len(), 2);
    for entry in entries.iter() {
        assert!(entry.result.is_ok());
        let trace = entry.path.clash.as_ref().unwrap();
        let (rule, node) = match entry.transport {
            Transport::Tcp => ("NETWORK,TCP,Web", "Stream"),
            Transport::Udp => ("NETWORK,UDP,Quic", "One"),
        };
        assert_eq!(trace.rule.as_ref().unwrap().text, rule);
        assert!(trace.exit == ClashExit::Node(node.into()));
    }
    drop((stream, udp, held, office_flow));
    engine.shutdown().await;
}

#[tokio::test]
async fn diagnostic_isolates_tcp_and_udp_and_uses_the_current_group_without_rewriting_history() {
    let (p, target, opened, switched) = split_proxy().await;
    let engine = engine(vec![p.clone()], vec![]);
    let id = connect(&engine, &p);
    let before = ready(&engine, id).await.snapshot.unwrap().revision;
    let inspect = |scope| engine.diagnose_for(scope, &target, Transport::Udp);
    engine.connections().clear();
    assert_eq!(inspect(None).authorization, Ok(before));
    assert!(inspect(None).recent_clash.is_none());
    assert_eq!(opened.load(SeqCst), 0);
    let bound = Some(p.id);
    let check = engine
        .verify_path_for(bound, id, before, target.clone(), Transport::Udp)
        .await;
    assert!(check.result.is_ok(), "{:?}", check.result);
    let one = check.clash.unwrap();
    assert_eq!(one.rule.as_ref().unwrap().text, "NETWORK,UDP,Quic");
    assert_eq!(one.groups, ["Quic", "Region"]);
    assert!(one.exit == ClashExit::Node("One".into()));
    assert_eq!(opened.load(SeqCst), 1);
    assert!(inspect(bound).recent_udp.is_none());
    assert!(engine.connections().snapshot().is_empty());
    assert!(engine.status(p.id).unwrap().last_tcp.is_none());

    let tcp_flow = engine.transparent(target.clone()).await.unwrap().unwrap();
    let tcp_result = engine.diagnose(None, &target);
    let tcp = tcp_result.recent_clash.unwrap();
    assert_eq!(tcp.rule.as_ref().unwrap().text, "NETWORK,TCP,Web");
    assert_eq!(tcp.groups, ["Web"]);
    assert!(tcp.exit == ClashExit::Node("Stream".into()));
    assert!(tcp_result.recent_udp.is_none());
    assert!(inspect(None).recent_clash.is_none());
    let mut flow = engine
        .transparent_udp(target.clone())
        .await
        .unwrap()
        .unwrap();
    let (tx, mut rx) = flow.split();
    tx.send(vec![42]).await.unwrap();
    assert_eq!(
        &*timeout(WAIT, rx.recv()).await.unwrap().unwrap(),
        &[42 ^ 0x55]
    );
    let udp = inspect(None);
    assert_eq!(udp.recent_udp.unwrap().result, Ok(()));
    assert!(udp.recent_tcp.is_none());
    assert_eq!(udp.recent_clash.as_ref(), Some(&one));
    assert!(inspect(bound).recent_clash.is_none());
    assert_eq!(engine.diagnose(None, &target).recent_clash.unwrap(), tcp);
    assert_eq!(engine.status(p.id).unwrap().last_tcp, tcp_result.recent_tcp);
    drop((flow, tcp_flow));

    let revision = select(
        &engine,
        id,
        ClashChoice::Select {
            group: 0,
            member: 1,
        },
    )
    .await
    .snapshot
    .unwrap()
    .revision;
    let stale = engine
        .verify_path_for(None, id, before, target.clone(), Transport::Udp)
        .await;
    assert_eq!(stale.result, Err(Fault::Stale));
    assert!(stale.clash.is_none());
    assert_eq!(switched.load(SeqCst), 0);
    let check = engine
        .verify_path_for(None, id, revision, target.clone(), Transport::Udp)
        .await;
    assert!(check.result.is_ok());
    let two = check.clash.unwrap();
    assert_eq!(two.groups, one.groups);
    assert!(two.exit == ClashExit::Node("Two".into()));
    assert_eq!(switched.load(SeqCst), 1);
    assert_eq!(inspect(None).recent_clash.unwrap(), one);
    assert_eq!(engine.connections().snapshot().len(), 2);
    engine.shutdown().await;
}

#[tokio::test]
async fn udp_uses_real_node_and_binding_without_leaking_rejected_or_unavailable_packets() {
    let server = Endpoint::new().await;
    let p = subscription(&server);
    let (port, opened) = udp_proxy().await;
    let document = serve(server, udp_profile(port));
    let settings = exit_settings(&p, Transport::Udp, &[("fd37:1234::/64", Some(443), "Web")]);
    let engine = Engine::new(&settings)
        .unwrap()
        .with_test_plugins(support::plugin_dir());
    let id = connect(&engine, &p);
    let revision = ready(&engine, id).await.snapshot.unwrap().revision;
    engine.connections().clear();
    for (host, expected) in [
        ("deny.site.test", Fault::ClashRejected),
        ("tcp.site.test", Fault::UdpUnsupported),
    ] {
        let target = Target::new(host, 443).unwrap();
        let check = engine
            .verify_path_for(None, id, revision, target.clone(), Transport::Udp)
            .await;
        assert_eq!(check.result, Err(expected));
        assert!(
            engine
                .diagnose_for(None, &target, Transport::Udp)
                .recent_udp
                .is_none()
        );
        let result = engine.transparent_udp(target.clone()).await;
        assert!(matches!(result, Err(e) if e == expected));
        let log = engine.connections().snapshot();
        assert_eq!(log[0].result, Err(expected));
        assert!(log[0].path.clash.is_some());
        let diagnosis = engine.diagnose_for(None, &target, Transport::Udp);
        assert_eq!(diagnosis.recent_udp.unwrap().result, Err(expected));
        assert_eq!(diagnosis.recent_clash, log[0].path.clash);
        assert_eq!(diagnosis.recent_clash, check.clash);
    }
    assert_eq!(opened.load(SeqCst), 0);
    let target = Target::new("192.0.2.7", 443).unwrap();
    assert!(matches!(
        engine.transparent(target.clone()).await,
        Err(Fault::ClashRejected)
    ));
    let mut flow = engine
        .transparent_udp(target.clone())
        .await
        .unwrap()
        .unwrap();
    let (tx, mut rx) = flow.split();
    for mut packet in [vec![0], vec![], vec![42; 1240], vec![4, 5, 6]] {
        tx.send(packet.clone()).await.unwrap();
        if !packet.is_empty() {
            packet[0] ^= 0x55;
        }
        assert_eq!(&*timeout(WAIT, rx.recv()).await.unwrap().unwrap(), packet);
    }
    let log = engine.connections().snapshot();
    assert_eq!(log[0].transport, Transport::Udp);
    let trace = log[0].path.clash.as_ref().unwrap();
    assert_eq!(trace.groups, ["Quic", "Web"]);
    assert_eq!(trace.rule.as_ref().unwrap().index, 4);
    assert!(matches!(&trace.exit, ClashExit::Node(name) if name == "Node"));
    let mut v6 = engine
        .transparent_udp(Target::new("fd37:1234::9", 443).unwrap())
        .await
        .unwrap()
        .unwrap();
    let (send, mut receive) = v6.split();
    send.send(vec![42]).await.unwrap();
    assert_eq!(
        &*timeout(WAIT, receive.recv()).await.unwrap().unwrap(),
        &[42 ^ 0x55]
    );
    let log = engine.connections().snapshot();
    let trace = log[0].path.clash.as_ref().unwrap();
    assert_eq!(trace.groups, ["Web"]);
    assert_eq!(
        trace.rule.as_ref().unwrap().text,
        "EGRESS,IP-CIDR6,fd37:1234::/64,UDP,443"
    );
    let binding = Target::new("fd37:1234::9", 443).unwrap();
    assert_eq!(
        engine
            .diagnose_for(None, &binding, Transport::Udp)
            .recent_clash
            .as_ref(),
        Some(trace)
    );
    assert_eq!(opened.load(SeqCst), 2);
    *document.lock().unwrap() =
        udp_profile(port).replace("no-resolve)),Quic", "no-resolve)),REJECT");
    engine.refresh(id).unwrap();
    status(&engine, id, |s| {
        s.snapshot.as_ref().is_some_and(|s| s.revision > revision)
    })
    .await;
    assert!(timeout(WAIT, rx.recv()).await.unwrap().is_err());
    assert!(tx.send(vec![2]).await.is_err());
    assert!(matches!(
        engine.transparent_udp(target).await,
        Err(Fault::ClashRejected)
    ));
    engine.shutdown().await;
}

#[tokio::test]
async fn udp_direct_is_a_clash_decision_and_echoes_whole_packets() {
    let server = Endpoint::new().await;
    let p = subscription(&server);
    let host = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    serve(server, udp_profile(31001));
    let engine = engine(vec![p.clone()], vec![]);
    let id = connect(&engine, &p);
    let revision = ready(&engine, id).await.snapshot.unwrap().revision;
    let target = Target::new("127.0.0.1", host.local_addr().unwrap().port()).unwrap();
    let check = engine
        .verify_path_for(None, id, revision, target.clone(), Transport::Udp)
        .await;
    assert!(check.result.is_ok());
    assert!(check.clash.as_ref().unwrap().exit == ClashExit::Direct);
    assert!(
        engine
            .diagnose_for(None, &target, Transport::Udp)
            .recent_udp
            .is_none()
    );
    // Even a zero-length datagram can have side effects. Only associate.
    assert!(
        timeout(Duration::from_millis(50), host.recv_from(&mut [0; 1]))
            .await
            .is_err()
    );
    let mut peer = engine
        .transparent_udp(target.clone())
        .await
        .unwrap()
        .unwrap();
    let (tx, mut rx) = peer.split();
    let mut buffer = [0; 1500];
    for packet in [vec![1, 2, 3], vec![], vec![101; 1372]] {
        tx.send(packet.clone()).await.unwrap();
        let (n, source) = timeout(WAIT, host.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..n], packet);
        host.send_to(&buffer[..n], source).await.unwrap();
        assert_eq!(&*timeout(WAIT, rx.recv()).await.unwrap().unwrap(), packet);
    }
    let log = engine.connections().snapshot();
    assert_eq!(
        engine
            .diagnose_for(None, &target, Transport::Udp)
            .recent_clash,
        check.clash
    );
    assert!(matches!(
        log[0].path.clash.as_ref().unwrap().exit,
        ClashExit::Direct
    ));
    engine.shutdown().await;
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn virtual_domain_udp_443_uses_one_association_and_returns_from_the_fake_address() {
    virtual_domain_udp(1).await;
}

#[cfg(target_os = "macos")]
#[tokio::test]
#[ignore = "requires over 1024 file descriptors per process for the loopback SOCKS5 fixture"]
async fn desktop_tun_hands_established_udp_associations_to_the_exit() {
    virtual_domain_udp(513).await;
}

#[cfg(target_os = "macos")]
async fn virtual_domain_udp(associations: u16) {
    use etherparse::{PacketBuilder, SlicedPacket, TransportSlice};
    const SOURCE: [u8; 4] = [198, 19, 0, 1];
    let server = Endpoint::new().await;
    let p = subscription(&server);
    let (port, opened) = udp_proxy().await;
    serve(server, udp_profile(port));
    // Root DNS intentionally excludes single-label localhost. A split DNS
    // claim on another port keeps this mock entirely on the loopback link.
    let office = Profile::demo(false);
    let settings = Settings {
        rules: vec![Rule {
            id: Uuid::new_v4(),
            profile: office.id,
            kind: RuleKind::Explicit,
            pattern: Pattern::Exact("localhost".into()),
            port: Some(8443),
        }],
        profiles: vec![p.clone(), office],
        tunnel_enabled: true,
        ..Default::default()
    };
    let engine = engine(settings.profiles.clone(), settings.rules.clone());
    let id = connect(&engine, &p);
    ready(&engine, id).await;
    engine.connections().clear();
    let (device, host) = tokio::net::UnixDatagram::pair().unwrap();
    let client = async {
        let query =
            b"\x12\x23\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x09localhost\x00\x00\x01\x00\x01";
        let mut frame = vec![0, 0, 0, 2];
        PacketBuilder::ipv4(SOURCE, [198, 19, 0, 2], 64)
            .udp(33211, 53)
            .write(&mut frame, query)
            .unwrap();
        host.send(&frame).await.unwrap();
        let mut reply = [0; 1504];
        let len = timeout(Duration::from_secs(4), host.recv(&mut reply))
            .await
            .expect("virtual DNS timed out")
            .unwrap();
        let Some(TransportSlice::Udp(udp)) =
            SlicedPacket::from_ip(&reply[4..len]).unwrap().transport
        else {
            panic!("DNS answer")
        };
        let answer = udp.payload();
        let addr: [u8; 4] = answer[answer.len() - 4..].try_into().unwrap();
        assert_eq!(&addr[..2], &[198, 19]);
        let packets = [vec![6; 1200], vec![3, 2, 1], vec![], vec![8; 1372]];
        let first = packets.into_iter().map(|packet| (33212, packet));
        let others = (1..associations).map(|i| (33212 + i, i.to_be_bytes().to_vec()));
        for (src, mut packet) in first.chain(others) {
            let mut frame = vec![0, 0, 0, 2];
            PacketBuilder::ipv4(SOURCE, addr, 64)
                .udp(src, 443)
                .write(&mut frame, &packet)
                .unwrap();
            host.send(&frame).await.unwrap();
            let n = timeout(Duration::from_secs(5), host.recv(&mut reply))
                .await
                .unwrap_or_else(|_| {
                    let log = engine.connections().snapshot();
                    panic!(
                        "UDP payload {} timed out, opened {}, latest {:?}",
                        packet.len(),
                        opened.load(SeqCst),
                        log.first().map(|e| (&e.target, e.result))
                    );
                })
                .unwrap();
            let Some(TransportSlice::Udp(udp)) =
                SlicedPacket::from_ip(&reply[4..n]).unwrap().transport
            else {
                panic!("UDP reply")
            };
            assert_eq!(&reply[16..20], &addr);
            assert_eq!(&reply[20..24], &SOURCE);
            assert_eq!((udp.source_port(), udp.destination_port()), (443, src));
            if !packet.is_empty() {
                packet[0] ^= 0x55;
            }
            assert_eq!(udp.payload(), packet);
        }
        assert_eq!(
            engine.status(p.id).unwrap().flows,
            usize::from(associations)
        );
    };
    tokio::select! {
        r=pagalink_tun::test_packets(device, engine.clone(), &settings)=>panic!("packet pump exited: {r:?}"),
        result=timeout(WAIT,client)=>result.expect("DNS/UDP reply timed out"),
    }
    let expected = usize::from(associations);
    assert_eq!(opened.load(SeqCst), expected);
    let log = engine.connections().snapshot();
    assert_eq!(log.len(), expected);
    assert_eq!(log[0].target, "localhost:443");
    assert_eq!(log[0].transport, Transport::Udp);
    let trace = log[0].path.clash.as_ref().unwrap();
    assert_eq!(trace.groups, ["Quic", "Web"]);
    assert_eq!(trace.rule.as_ref().unwrap().index, 3);
    assert!(matches!(&trace.exit, ClashExit::Node(name) if name == "Node"));
    engine.shutdown().await;
}
