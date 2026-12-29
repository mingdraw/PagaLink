use super::*;
use pagalink_transport::mux::{Mux, Outbox};
use tokio::time::timeout;
use ts_netstack_smoltcp::{CreateSocket, HasChannel, netcore::NetstackControl, piped_pair};

// The two userspace stacks are joined in memory. No kernel socket can reach
// these fixtures, even if an unrelated VPN advertises the same addresses.
#[tokio::test]
async fn business_udp_preserves_datagrams_and_filters_other_ports() {
    let target = Target::new("video.test", 443).unwrap();
    let peer = SocketAddr::from(([10, 1, 2, 3], 443));
    let policy = Policy::parse(
        br#"<Resource>
        <Rc proto="udp" port="443" host="video.test"/>
        <Route network="10.1.2.0/24" proto="17" port="443"/>
    </Resource>"#,
        vec![],
    )
    .unwrap();
    let resolved = Target::new("10.1.2.3", 443).unwrap();
    assert!(policy.grants.allows_for(&target, Transport::Udp));
    assert!(!policy.grants.allows_for(&target, Transport::Tcp));
    assert!(policy.allows_resolution(&resolved, Transport::Udp));
    assert!(!policy.allows_resolution(&resolved, Transport::Tcp));

    let local = SocketAddr::from(([10, 1, 2, 9], 49152));
    let (client, server) = piped_pair(ts_netstack_smoltcp::netcore::Config {
        mtu: MTU,
        loopback: false,
        ..Default::default()
    });
    let (a, b) = (client.command_channel(), server.command_channel());
    let tasks = [client.spawn_tokio(), server.spawn_tokio()];
    a.set_ips([local.ip()]).await.unwrap();
    b.set_ips([peer.ip()]).await.unwrap();
    let good = b.udp_bind(peer).await.unwrap();
    let other = b.udp_bind(SocketAddr::new(peer.ip(), 8443)).await.unwrap();
    let driver =
        pagalink_vpn_net::ip::udp_peer(a.udp_bind(local).await.unwrap(), peer, vec![resolved], MTU);

    let ipc = IpcOffer::CURRENT
        .negotiate(IpcOffer::CURRENT)
        .unwrap()
        .session(SessionId {
            profile: Uuid::new_v4(),
            generation: 1,
            boot: Uuid::new_v4(),
        });
    let (write, read) = tokio::io::duplex(4096);
    let mut frames = FrameReader::new(ipc, read);
    let mux = Mux::new(Outbox::start(ipc, write));
    let flow = mux.register_for(1, target, Transport::Udp).unwrap();
    let run = tokio::spawn(flow.attach_udp(driver));
    timeout(Duration::from_secs(5), async {
        assert!(matches!(
            frames.recv().await,
            Ok(Message::Stream {
                flow: 1,
                signal: Signal::Opened
            })
        ));
        for bytes in [vec![7; 1200], vec![8; 1], vec![9; MTU - 28]] {
            mux.dispatch(1, Signal::Data(bytes.clone())).unwrap();
            let (sender, packet) = good.recv_from_bytes().await.unwrap();
            assert_eq!(sender, local);
            assert_eq!(&packet[..], bytes);
            other.send_to(sender, b"wrong port").await.unwrap();
            good.send_to(sender, &packet).await.unwrap();
            loop {
                match frames.recv().await.unwrap() {
                    Message::Stream {
                        flow: 1,
                        signal: Signal::Credit,
                    } => continue,
                    Message::Stream {
                        flow: 1,
                        signal: Signal::Data(got),
                    } => {
                        assert_eq!(got, bytes);
                        mux.dispatch(1, Signal::Credit).unwrap();
                        break;
                    }
                    _ => panic!("unexpected UDP frame"),
                }
            }
        }
        mux.close();
        assert_eq!(run.await.unwrap(), Err(Fault::Cancelled));
    })
    .await
    .expect("isolated UDP echo timed out");
    for task in tasks {
        task.abort();
    }
}
