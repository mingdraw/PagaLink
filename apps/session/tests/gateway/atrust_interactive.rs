//! Established small request/response exchanges through a real aTrust plugin.
//! A socket pair carries IP packets in place of utun. No database or OS routes.
use super::*;
use etherparse::{PacketBuilder, SlicedPacket, TransportSlice};
use tokio::net::UnixDatagram;

struct App {
    host: UnixDatagram,
    seq: u32,
    ack: u32,
}

impl App {
    async fn send(&mut self, data: &[u8]) {
        let mut frame = vec![0, 0, 0, 2];
        let dst = BUSINESS.parse::<std::net::Ipv4Addr>().unwrap().octets();
        let tcp = PacketBuilder::ipv4([198, 19, 0, 1], dst, 64).tcp(29600, PORT, self.seq, 65535);
        let tcp = if self.seq == 0 {
            self.seq += 1;
            tcp.syn()
        } else {
            tcp.ack(self.ack)
        };
        tcp.write(&mut frame, data).unwrap();
        self.seq += data.len() as u32;
        self.host.send(&frame).await.unwrap();
    }

    async fn read(&mut self, ack_only: bool) -> Vec<u8> {
        let mut bytes = [0; 1504];
        loop {
            let len = self.host.recv(&mut bytes).await.unwrap();
            let Some(TransportSlice::Tcp(tcp)) =
                SlicedPacket::from_ip(&bytes[4..len]).unwrap().transport
            else {
                continue;
            };
            assert!(tcp.ack() && !tcp.rst() && !tcp.fin());
            assert_eq!(tcp.destination_port(), 29600);
            if tcp.syn() {
                self.ack = tcp.sequence_number().wrapping_add(1);
                assert_eq!(self.seq, 1);
            } else {
                assert_eq!(tcp.sequence_number(), self.ack);
                self.ack = self.ack.wrapping_add(tcp.payload().len() as u32);
            }
            if !tcp.payload().is_empty() || (ack_only && tcp.acknowledgment_number() == self.seq) {
                return tcp.payload().to_vec();
            }
        }
    }
}

async fn receive(tls: &mut TlsStream<TcpStream>, mut expected: &[u8]) {
    while !expected.is_empty() {
        assert_eq!(tls.read_u16().await.unwrap(), 0x0100);
        let n = tls.read_u16().await.unwrap() as usize;
        assert!((1..=expected.len()).contains(&n));
        let mut data = vec![0; n];
        tls.read_exact(&mut data).await.unwrap();
        assert_eq!(data, &expected[..n]);
        expected = &expected[n..];
    }
}

async fn response(tls: &mut TlsStream<TcpStream>, data: &[u8]) {
    let mut frame = vec![1, 0];
    frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
    frame.extend_from_slice(data);
    tls.write_all(&frame).await.unwrap();
    tls.flush().await.unwrap();
}

#[derive(Clone, Copy, Debug)]
enum Exchange {
    Single,
    SplitRequest,
    SplitReply,
    Rows,
    Upload,
}

async fn exchange(
    app: &mut App,
    tls: &mut TlsStream<TcpStream>,
    kind: Exchange,
    marker: u8,
    measure: bool,
) {
    let data = [marker; 8192];
    let request = if matches!(kind, Exchange::Upload) {
        &data[..]
    } else {
        &data[..96]
    };
    if matches!(kind, Exchange::SplitRequest) {
        // A database driver with Nagle enabled can hold a second short
        // write until the TCP peer acknowledges the first one.
        app.send(&request[..5]).await;
        assert!(app.read(true).await.is_empty());
        app.send(&request[5..]).await;
    } else {
        for segment in request.chunks(1300) {
            app.send(segment).await;
        }
    }
    receive(tls, request).await;
    let reply = [marker.wrapping_add(1); 8192];
    if matches!(kind, Exchange::SplitReply) {
        // Only send the second frame once the first has reached the client.
        // Measurements model a 10 ms delayed ACK. For regression tests the
        // tail must arrive *without* a separate ACK, regardless of CPU speed.
        response(tls, &reply[..32]).await;
        assert_eq!(app.read(false).await, &reply[..32]);
        response(tls, &reply[32..160]).await;
        let tail = if measure {
            match timeout(Duration::from_millis(10), app.read(false)).await {
                Ok(tail) => tail,
                Err(_) => {
                    app.send(&[]).await;
                    app.read(false).await
                }
            }
        } else {
            app.read(false).await
        };
        assert_eq!(tail, &reply[32..160]);
        app.send(&[]).await;
    } else {
        let size = if matches!(kind, Exchange::Rows) {
            reply.len()
        } else {
            160
        };
        response(tls, &reply[..size]).await;
        let mut received = 0;
        while received < size {
            let part = app.read(false).await;
            assert_eq!(part, &reply[received..received + part.len()]);
            received += part.len();
            app.send(&[]).await;
        }
        assert_eq!(received, size);
    }
}

const EXCHANGES: &[Exchange] = &[
    Exchange::Single,
    Exchange::SplitRequest,
    Exchange::SplitReply,
    Exchange::Rows,
    Exchange::Upload,
];

async fn run(kinds: &[Exchange], rounds: usize, measure: bool) {
    LazyLock::force(&LOGIN_CONFIG);
    let gateway = Gateway::new().await;
    let mut settings = config(&gateway);
    settings.tunnel_enabled = true;
    let (engine, id) = start(&settings, &gateway, &gateway).await;
    let (device, host) = UnixDatagram::pair().unwrap();
    // A Unix datagram pair can have a receive buffer smaller than a single
    // batch of row data. Size only the simulated endpoints' packet queues.
    for end in [&host, &device] {
        socket2::SockRef::from(end)
            .set_recv_buffer_size(128 * 1024)
            .unwrap();
    }
    let network = pagalink_tun::test_packets(device, engine.clone(), &settings);
    let test = async {
        let mut client = App {
            host,
            seq: 0,
            ack: 0,
        };
        client.send(&[]).await;
        assert!(client.read(true).await.is_empty());
        client.send(&[]).await;
        let (mut tls, _) = node_init(&gateway).await;
        tls.get_ref().0.set_nodelay(true).unwrap();
        authorize(&mut tls, 0).await;
        for &kind in kinds {
            let mut samples = Vec::with_capacity(rounds);
            for i in 0..rounds + 2 {
                let start = std::time::Instant::now();
                exchange(&mut client, &mut tls, kind, i as u8, measure).await;
                if i >= 2 {
                    samples.push(start.elapsed().as_micros());
                }
            }
            samples.sort_unstable();
            println!(
                "aTrust utun {kind:?} rounds={rounds} p50={}us p95={}us",
                samples[rounds / 2],
                samples[rounds * 95 / 100]
            );
        }
        assert_eq!(engine.status(id.profile).unwrap().opened, 1);
    };
    tokio::select! {
        result=network => panic!("unexpected packet pump exit: {result:?}"),
        result=timeout(Duration::from_secs(20),test)=>result.expect("aTrust exchange timed out"),
    }
    engine.shutdown().await;
}

#[tokio::test]
async fn interactive_frames_stay_ordered() {
    run(EXCHANGES, 2, false).await;
}

#[tokio::test]
#[ignore = "local interactive packet latency measurement, run with --release"]
async fn interactive_frame_cost() {
    run(EXCHANGES, 100, true).await;
}

#[tokio::test]
#[ignore = "compare process resource usage under repeated transfers with --release"]
async fn interactive_transfer_cost() {
    run(
        &[Exchange::Single, Exchange::Rows, Exchange::Upload],
        3000,
        true,
    )
    .await;
}
