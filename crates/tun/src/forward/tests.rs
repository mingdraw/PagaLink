//! The ordinary-traffic test uses real IP frames, the actual userspace stack,
//! and macOS interface-bound sockets. Only the far end is local to this test.
use super::*;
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
        let router = Router {
            engine: Engine::new(&Settings::default()).unwrap(),
            names: Default::default(),
            rules: watch::channel(Policy::default()).1,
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

async fn ordinary_traffic(v6: bool) {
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
    let (_rules, rx) = watch::channel(Policy::new(
        &settings,
        &engine.statuses(),
        &engine.local_networks(),
    ));
    let (_link, links) = watch::channel(Arc::new(link));
    let (tx, mut health) = mpsc::channel(8);
    let pump = run(app, engine, rx, links, tx, Default::default());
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
    let family = (if v6 {
        nix::libc::AF_INET6
    } else {
        nix::libc::AF_INET
    })
    .to_be_bytes();
    const GET: &[u8] = b"GET / HTTP/1.0\r\nHost: web.test\r\n\r\n";
    const OK: &[u8] = b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nOK";
    let client = async {
        let mut frame = family.to_vec();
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
        assert_eq!(reply[..4], family);
        let Some(TransportSlice::Udp(udp)) = SlicedPacket::from_ip(&reply[4..n]).unwrap().transport
        else {
            panic!("UDP response missing")
        };
        assert_eq!(udp.payload(), &payload);
        assert_eq!(
            (udp.source_port(), udp.destination_port()),
            (udp_port, 38170)
        );

        frame.truncate(4);
        packet()
            .tcp(38171, tcp_port, 4000, 65535)
            .syn()
            .write(&mut frame, &[])
            .unwrap();
        host.send(&frame).await.unwrap();
        host.send(&frame).await.unwrap();
        let (mut remote, _) = web.accept().await.unwrap();
        let n = host.recv(&mut reply).await.unwrap();
        assert_eq!(reply[..4], family);
        let Some(TransportSlice::Tcp(syn)) = SlicedPacket::from_ip(&reply[4..n]).unwrap().transport
        else {
            panic!("SYN-ACK missing")
        };
        assert!(syn.syn() && syn.ack() && !syn.rst());
        assert_eq!(
            (syn.source_port(), syn.destination_port()),
            (tcp_port, 38171)
        );
        let ack = syn.sequence_number().wrapping_add(1);
        frame.truncate(4);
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
                SlicedPacket::from_ip(&reply[4..n]).unwrap().transport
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
    };
    tokio::select! {
        r=pump=>panic!("packet pump ended unexpectedly {r:?}"),
        result=timeout(Duration::from_secs(3),client)=>result.expect("ordinary traffic timeout"),
    }
}

#[tokio::test]
async fn unclaimed_v4_http_and_udp_return_through_the_packet_device() {
    ordinary_traffic(false).await;
}

#[tokio::test]
async fn unclaimed_v6_http_and_udp_return_through_the_packet_device() {
    ordinary_traffic(true).await;
}
