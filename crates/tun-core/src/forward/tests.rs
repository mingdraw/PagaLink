//! The ordinary-traffic test uses real IP frames, the actual userspace stack,
//! and macOS interface-bound sockets. Only the far end is local to this test.
use super::*;
#[cfg(target_os = "macos")]
use etherparse::{PacketBuilder, SlicedPacket, TransportSlice};
use pagalink_contracts::Settings;
use std::net::Ipv6Addr;

#[test]
fn a_captured_lan_port_cannot_fall_through_to_the_default_interface() {
    let mut policy = Policy::default();
    let dst = "192.0.2.8:443".parse().unwrap();
    let net = "192.0.2.0/24".parse().unwrap();
    assert!(
        Upstream::ordinary(dst, &policy)
            .unwrap()
            .interface
            .is_none()
    );
    policy.local = pagalink_core::LocalNetworks::new([net]);
    assert!(Upstream::ordinary(dst, &policy).is_none());
    let index = NonZeroU32::new(8).unwrap();
    policy.local = pagalink_core::LocalNetworks::attached([(net, index)]);
    assert_eq!(
        Upstream::ordinary(dst, &policy).unwrap().interface,
        Some(index)
    );
}

#[tokio::test]
async fn direct_transfer_pauses_until_the_original_exit_is_revalidated() {
    let tunnel = NonZeroU32::new(12);
    let original = Arc::new(Link {
        tunnel,
        v4: NonZeroU32::new(8),
        ..Default::default()
    });
    let addr: SocketAddr = "192.0.2.8:443".parse().unwrap();
    for index in [8, 9] {
        let (updates, link) = watch::channel(original.clone());
        let (_policies, rules) = watch::channel(Policy::default());
        let router = Router {
            engine: Engine::new(&Settings::default()).unwrap(),
            names: Default::default(),
            rules,
            link,
            reports: mpsc::channel(1).0,
        };
        let (send, received) = tokio::sync::oneshot::channel();
        let mut relay = std::pin::pin!(router.relay_direct(&original, addr.into(), async {
            received.await.unwrap();
            Ok((1, 0))
        }));
        tokio::select! {
            biased;
            _ = &mut relay => panic!("completed before transfer"),
            _ = std::future::ready(()) => {}
        }
        updates.send_replace(Arc::new(Link {
            tunnel,
            ..Default::default()
        }));
        assert!(router.upstream(addr, &[]).is_none());
        send.send(()).unwrap();
        tokio::select! {
            biased;
            _ = &mut relay => panic!("polled transfer while suspended"),
            _ = std::future::ready(()) => {}
        }
        updates.send_replace(Arc::new(Link {
            tunnel,
            v4: NonZeroU32::new(index),
            ..Default::default()
        }));
        let outcome = timeout(Duration::from_secs(1), relay).await.unwrap();
        if index == 8 {
            outcome.unwrap();
        } else {
            assert_eq!(
                outcome.unwrap_err().kind(),
                io::ErrorKind::NetworkUnreachable
            );
        }
    }
}

#[tokio::test]
async fn a_new_clash_policy_stops_unfiltered_transfers_and_udp() {
    let original = Arc::new(Link {
        tunnel: NonZeroU32::new(12),
        v4: NonZeroU32::new(8),
        v6: NonZeroU32::new(8),
        ..Default::default()
    });
    let (_updates, link) = watch::channel(original.clone());
    let (policies, rules) = watch::channel(Policy::default());
    let router = Router {
        engine: Engine::new(&Settings::default()).unwrap(),
        names: Default::default(),
        rules,
        link,
        reports: mpsc::channel(1).0,
    };
    let addr: SocketAddr = "192.0.2.8:443".parse().unwrap();
    let v6 = "[2001:db8::8]:443".parse().unwrap();
    assert!(router.upstream(addr, &[]).is_some());
    assert!(router.upstream(v6, &[]).is_some());
    let mut relay =
        std::pin::pin!(router.relay_direct(&original, addr.into(), std::future::pending()));
    tokio::select! {
        biased;
        _ = &mut relay => panic!("completed before policy change"),
        _ = std::future::ready(()) => {}
    }
    policies.send_modify(|p| p.clash = true);
    let error = timeout(Duration::from_secs(1), relay)
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NetworkUnreachable);
    assert!(router.upstream(addr, &[]).is_none());
    assert!(router.upstream(v6, &[]).is_none());
}

#[tokio::test]
async fn gateway_tcp_exception_does_not_override_udp_or_same_prefix_changes() {
    use pagalink_contracts::{Pattern, Profile, Rule, RuleKind, Uuid};
    let dst: SocketAddr = "192.0.2.8:443".parse().unwrap();
    let src = "198.19.0.1:55000".parse().unwrap();
    let profile = Profile::demo(false);
    let mut settings = Settings {
        rules: vec![Rule {
            id: Uuid::new_v4(),
            profile: profile.id,
            kind: RuleKind::Explicit,
            pattern: Pattern::parse("192.0.2.0/24").unwrap(),
            port: Some(8443),
        }],
        profiles: vec![profile],
        ..Default::default()
    };
    let engine = Engine::new(&settings).unwrap();
    let policy = || Policy::new(&settings, &engine.statuses(), &engine.local_networks());
    let (_rules, rules) = watch::channel(policy());
    let original = Arc::new(Link {
        bypass: [dst].into(),
        v4: NonZeroU32::new(8),
        ..Default::default()
    });
    let (links, link) = watch::channel(original.clone());
    let router = Router {
        engine,
        names: Default::default(),
        rules,
        link,
        reports: mpsc::channel(1).0,
    };
    let direct = router.upstream(dst, &[]).unwrap();
    let key = (src, dst, Some(direct));
    assert!(router.keep_udp(key, &original));
    settings.rules[0].port = Some(dst.port());
    router.engine.configure(&settings).unwrap();
    // The system prefix did not change, so no watch notification is needed.
    assert!(
        Policy::new(
            &settings,
            &router.engine.statuses(),
            &router.engine.local_networks()
        ) == *router.rules.borrow()
    );
    assert!(router.direct_allowed(&original, dst, Transport::Tcp));
    assert!(router.upstream(dst, &[]).is_none());
    assert!(!router.udp_direct_allowed(dst, direct));
    assert!(!router.keep_udp(key, &original));
    let vpn = (src, dst, None);
    links.send_modify(|link| {
        Arc::make_mut(link).bypass.clear();
    });
    assert!(router.keep_udp(vpn, &original));
    links.send_modify(|link| Arc::make_mut(link).v4 = NonZeroU32::new(9));
    assert!(!router.keep_udp(vpn, &original));
}

impl Link {
    // Translate only the final syscall address, after routing decisions,
    // loop prevention and interface binding have used the intended IP.
    pub(super) fn test_peer(&self, mut peer: Upstream) -> Upstream {
        if self.echo_on_loopback {
            let ip = match peer.addr.ip() {
                IpAddr::V4(v) => {
                    assert_eq!(v, Ipv4Addr::new(192, 0, 2, 8));
                    IpAddr::V4(Ipv4Addr::LOCALHOST)
                }
                IpAddr::V6(v) => {
                    assert_eq!(v, "2001:db8::8".parse::<Ipv6Addr>().unwrap());
                    IpAddr::V6(Ipv6Addr::LOCALHOST)
                }
            };
            peer.addr.set_ip(ip);
        }
        peer
    }
}

#[cfg(target_os = "macos")]
async fn ordinary_traffic(v6: bool) {
    use tokio::net::UnixDatagram;
    struct Raw(UnixDatagram);
    impl PacketDevice for Raw {
        async fn read_batch(&self) -> io::Result<Vec<Vec<u8>>> {
            let mut packet = vec![0; MTU + 1];
            let n = self.0.recv(&mut packet).await?;
            packet.truncate(n);
            Ok(vec![packet])
        }
        async fn write_batch(&self, batch: &[Vec<u8>]) -> io::Result<()> {
            for packet in batch {
                self.0.send(packet).await?;
            }
            Ok(())
        }
    }
    let settings = Settings {
        tunnel_enabled: true,
        tunnel_all: true,
        ..Settings::default()
    };
    let engine = Engine::new(&settings).unwrap();
    let (app, host) = UnixDatagram::pair().unwrap();
    let index = NonZeroU32::new(nix::net::if_::if_nametoindex("lo0").unwrap());
    let link = Link {
        v4: index,
        v6: index,
        echo_on_loopback: true,
        ..Link::default()
    };
    let (rules, rx) = watch::channel(Policy::new(
        &settings,
        &engine.statuses(),
        &engine.local_networks(),
    ));
    let (link, links) = watch::channel(Arc::new(link));
    let (tx, mut health) = mpsc::channel(8);
    let pump = run(Raw(app), engine.clone(), rx, links, tx, Default::default());
    let addr = if v6 { "[::1]:0" } else { "127.0.0.1:0" };
    let web = tokio::net::TcpListener::bind(addr).await.unwrap();
    let echo = UdpSocket::bind(addr).await.unwrap();
    let udp_port = echo.local_addr().unwrap().port();
    let tcp_port = web.local_addr().unwrap().port();
    let packet = || {
        if v6 {
            PacketBuilder::ipv6(
                "fd7a:7061:6761:6c69::1"
                    .parse::<Ipv6Addr>()
                    .unwrap()
                    .octets(),
                "2001:db8::8".parse::<Ipv6Addr>().unwrap().octets(),
                64,
            )
        } else {
            PacketBuilder::ipv4([198, 19, 0, 1], [192, 0, 2, 8], 64)
        }
    };
    const GET: &[u8] = b"GET / HTTP/1.0\r\nHost: web.test\r\n\r\n";
    const OK: &[u8] = b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nOK";
    let client = async {
        let mut frame = Vec::new();
        let mut reply = [0u8; 1504];
        // Exercise the largest UDP response that fits each family's MTU.
        let payload = vec![0xa5; if v6 { 1352 } else { 1372 }];
        packet()
            .udp(38170, udp_port)
            .write(&mut frame, &payload)
            .unwrap();
        host.send(&frame).await.unwrap();
        let (n, peer) = echo.recv_from(&mut reply).await.unwrap();
        assert_eq!(&reply[..n], &payload);
        echo.send_to(&reply[..n], peer).await.unwrap();
        let n = host.recv(&mut reply).await.unwrap();
        let Some(TransportSlice::Udp(udp)) = SlicedPacket::from_ip(&reply[..n]).unwrap().transport
        else {
            panic!("UDP response missing")
        };
        assert_eq!(udp.payload(), &payload);
        assert_eq!(
            (udp.source_port(), udp.destination_port()),
            (udp_port, 38170)
        );

        // An unrelated gateway update must keep the same UDP source port.
        rules.send_modify(|policy| {
            policy.endpoints.insert(("other.test".into(), 443));
        });
        link.send_modify(|link| {
            Arc::make_mut(link)
                .bypass
                .insert("192.0.2.9:443".parse().unwrap());
        });
        tokio::task::yield_now().await;
        host.send(&frame).await.unwrap();
        let (n, second) = echo.recv_from(&mut reply).await.unwrap();
        assert_eq!(peer, second);
        assert_eq!(&reply[..n], &payload);

        frame.clear();
        packet()
            .tcp(38171, tcp_port, 4000, 65535)
            .syn()
            .write(&mut frame, &[])
            .unwrap();
        host.send(&frame).await.unwrap();
        host.send(&frame).await.unwrap();
        let (mut remote, _) = web.accept().await.unwrap();
        let n = host.recv(&mut reply).await.unwrap();
        let Some(TransportSlice::Tcp(syn)) = SlicedPacket::from_ip(&reply[..n]).unwrap().transport
        else {
            panic!("SYN-ACK missing")
        };
        assert!(syn.syn() && syn.ack() && !syn.rst());
        assert_eq!(
            (syn.source_port(), syn.destination_port()),
            (tcp_port, 38171)
        );
        let ack = syn.sequence_number().wrapping_add(1);
        frame.clear();
        packet()
            .tcp(38171, tcp_port, 4001, 65535)
            .ack(ack)
            .write(&mut frame, GET)
            .unwrap();
        host.send(&frame).await.unwrap();
        remote.read_exact(&mut reply[..GET.len()]).await.unwrap();
        assert_eq!(&reply[..GET.len()], GET);
        remote.write_all(OK).await.unwrap();
        loop {
            let n = host.recv(&mut reply).await.unwrap();
            let Some(TransportSlice::Tcp(tcp)) =
                SlicedPacket::from_ip(&reply[..n]).unwrap().transport
            else {
                continue;
            };
            assert!(!tcp.rst());
            if !tcp.payload().is_empty() {
                assert_eq!(tcp.payload(), OK);
                break;
            }
        }
        let (ip, success) = health.recv().await.unwrap();
        assert!(success && ip.is_ipv6() == v6);
        assert!(
            health.try_recv().is_err(),
            "duplicate SYN opened a second connection"
        );
        let events = engine.connections().snapshot();
        assert_eq!(events.len(), 2);
        assert!(events[0].transport == Transport::Tcp && events[1].transport == Transport::Udp);
        assert!(events[0].target.ends_with(&format!(":{tcp_port}")));
        assert!(events[1].target.ends_with(&format!(":{udp_port}")));
        assert!(
            events
                .iter()
                .all(|e| matches!(e.path.route, ConnectionRoute::Original) && e.result.is_ok())
        );
    };
    tokio::select! {
        r=pump=>panic!("packet pump ended unexpectedly {r:?}"),
        result=timeout(Duration::from_secs(3),client)=>result.expect("ordinary traffic timeout"),
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn unclaimed_v4_http_and_udp_return_through_the_packet_device() {
    ordinary_traffic(false).await;
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn unclaimed_v6_http_and_udp_return_through_the_packet_device() {
    ordinary_traffic(true).await;
}
