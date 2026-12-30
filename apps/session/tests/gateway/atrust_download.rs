//! Exercise the desktop packet path with an independent TCP stack instead
//! of the kernel. Both simulated applications share the same utun socket.
use super::*;
use std::{net::IpAddr, time::Instant};
use tokio::net::UnixDatagram;
use ts_netstack_smoltcp::{
    CreateSocket, HasChannel, Netstack, WakingPipe, WakingPipeDev,
    netcore::{Config, NetstackControl, smoltcp::phy::Medium},
    netsock::TcpStream as Client,
};

#[path = "atrust_git.rs"]
mod git;
#[path = "atrust_sftp.rs"]
mod sftp;

const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 19, 0, 1));

// A client FIN still permits a reply. The node's terminal frame ends the
// stream, so don't wait for a separate TLS close_notify from the worker.
async fn forward_node(
    node: TlsStream<TcpStream>,
    peer: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
) -> std::io::Result<()> {
    let (mut input, mut output) = tokio::io::split(node);
    let (mut read, mut write) = tokio::io::split(peer);
    let upload = async {
        let mut buf = vec![0; u16::MAX as usize];
        while input.read_u16().await? == 0x0100 {
            let n = input.read_u16().await? as usize;
            input.read_exact(&mut buf[..n]).await?;
            write.write_all(&buf[..n]).await?;
        }
        write.shutdown().await
    };
    let download = async {
        let mut data = vec![0; 4 + 32769];
        data[..2].copy_from_slice(&[1, 0]);
        loop {
            let n = read.read(&mut data[4..]).await?;
            if n == 0 {
                break;
            }
            data[2..4].copy_from_slice(&(n as u16).to_be_bytes());
            output.write_all(&data[..4 + n]).await?;
            output.flush().await?;
        }
        output.write_all(&[1, 1, b'0', b'0']).await?;
        output.flush().await
    };
    tokio::pin!(download);
    tokio::select! {
        result = &mut download => result,
        result = upload => {
            result?;
            download.await
        }
    }
}

struct Lab {
    gateway: Gateway,
    engine: Engine,
    id: SessionId,
    other: Uuid,
    third: Uuid,
    channel: ts_netstack_smoltcp::netcore::Channel,
}

impl Lab {
    async fn app(&self, port: u16) -> Client {
        let dest = (BUSINESS.parse::<IpAddr>().unwrap(), PORT).into();
        self.channel
            .tcp_connect((LOCAL, port).into(), dest)
            .await
            .unwrap()
    }

    async fn node(&self) -> TlsStream<TcpStream> {
        let (mut node, _) = node_init(&self.gateway).await;
        node.get_ref().0.set_nodelay(true).unwrap();
        authorize(&mut node, 0).await;
        node
    }

    async fn connect_demo(&self, id: Uuid) -> SessionId {
        let mut updates = self.engine.subscribe();
        let second = self.engine.connect(id, Secret::new("")).unwrap();
        while self.engine.status(id).unwrap().phase != Phase::Ready {
            updates.changed().await.unwrap();
        }
        second
    }

    async fn demo(&self, second: bool) -> Client {
        let target = if second {
            "10.0.0.12:443"
        } else {
            "10.0.0.11:443"
        };
        let mut app = self
            .channel
            .tcp_connect(
                (LOCAL, 29601 + u16::from(second)).into(),
                target.parse().unwrap(),
            )
            .await
            .unwrap();
        let greeting = format!("{} {target}\n", if second { "B" } else { "A" });
        let mut hello = vec![0; greeting.len()];
        app.read_exact(&mut hello).await.unwrap();
        assert_eq!(hello, greeting.as_bytes());
        app
    }
}

async fn packets(host: UnixDatagram, WakingPipe { tx, mut rx }: WakingPipe) {
    let incoming = async {
        let mut buf = [0; 1504];
        loop {
            let n = host.recv(&mut buf).await.unwrap();
            assert_eq!(&buf[..4], &2u32.to_be_bytes());
            tx.send_async(&buf[4..n]).await;
        }
    };
    let outgoing = async {
        let mut frame = Vec::with_capacity(1504);
        while let Some(ip) = rx.recv_async().await {
            frame.clear();
            frame.extend_from_slice(&2u32.to_be_bytes());
            frame.extend_from_slice(&ip);
            assert_eq!(host.send(&frame).await.unwrap(), frame.len());
        }
    };
    tokio::select! { _ = incoming => (), _ = outgoing => () }
}

async fn echo(client: &mut Client, seq: u8) -> u128 {
    let start = Instant::now();
    client.write_u8(seq).await.unwrap();
    assert_eq!(client.read_u8().await.unwrap(), seq);
    start.elapsed().as_micros()
}

fn report(label: &str, mut samples: Vec<u128>) {
    samples.sort_unstable();
    let n = samples.len();
    assert!(n > 0);
    println!(
        "shared utun echo {label} n={n} p50={}us p95={}us p99={}us",
        samples[(n * 50).div_ceil(100) - 1],
        samples[(n * 95).div_ceil(100) - 1],
        samples[(n * 99).div_ceil(100) - 1]
    );
}

fn clock(millis: u64) -> tokio::time::Interval {
    let mut tick = tokio::time::interval(Duration::from_millis(millis));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tick
}

async fn download(
    label: &str,
    app: &mut Client,
    node: &mut TlsStream<TcpStream>,
    data: &[u8],
    mut sibling: Option<Client>,
) -> Option<Client> {
    let mut got = vec![0; data.len()];
    for width in [1400, 16380, 32769] {
        // Warm each width separately on the same established connection.
        let warm = &data[..1024 * 1024];
        let (_, read) = tokio::join!(
            send_frames(node, warm, width),
            app.read_exact(&mut got[..warm.len()])
        );
        assert_eq!(read.unwrap(), warm.len());
        assert!(&got[..warm.len()] == warm);
        let (finished, mut done) = tokio::sync::oneshot::channel();
        let (ready, started) = tokio::sync::oneshot::channel();
        // Keep the latency probe independent of the test node's TLS writes.
        let probe = sibling.take().map(|mut client| {
            tokio::spawn(async move {
                let mut samples = Vec::new();
                let mut tick = clock(1);
                ready.send(()).unwrap();
                loop {
                    tokio::select! {
                        biased;
                        _ = &mut done => break,
                        _ = tick.tick() => (),
                    }
                    // Finish a pending echo even if the download ended in the
                    // meantime. A leftover reply would pollute the next sample.
                    let us = echo(&mut client, samples.len() as u8).await;
                    if done.try_recv().is_ok() {
                        break;
                    }
                    samples.push(us);
                }
                report(&format!("frame={width}"), samples);
                client
            })
        });
        if probe.is_some() {
            started.await.unwrap();
        }
        let rounds = 3;
        let mut elapsed = Duration::ZERO;
        for _ in 0..rounds {
            got.fill(0);
            let start = Instant::now();
            let (_, read) = tokio::join!(send_frames(node, data, width), app.read_exact(&mut got));
            elapsed += start.elapsed();
            assert_eq!(read.unwrap(), data.len());
            assert!(got == data);
        }
        let _ = finished.send(());
        if let Some(probe) = probe {
            sibling = Some(probe.await.unwrap());
        }
        let rate = (data.len() * rounds) as f64 / 1048576. / elapsed.as_secs_f64();
        println!("shared utun {label} frame={width} MiB/s={rate:.2}");
    }
    sibling
}

async fn run(test: impl AsyncFnOnce(&Lab)) {
    LazyLock::force(&LOGIN_CONFIG);
    let gateway = Gateway::new().await;
    let mut cfg = config(&gateway);
    cfg.tunnel_enabled = true;
    let demo = Profile {
        demo_mfa: false,
        ..Profile::demo(true)
    };
    let other = demo.id;
    cfg.profiles.push(demo);
    let persistent = Profile {
        demo_mfa: false,
        alias: "persistent".into(),
        ..Profile::demo(false)
    };
    let third = persistent.id;
    cfg.profiles.push(persistent);
    let (engine, id) = timeout(WAIT, start(&cfg, &gateway, &gateway))
        .await
        .unwrap();
    with_stack(engine.clone(), cfg, async |channel| {
        let lab = Lab {
            gateway,
            engine: engine.clone(),
            id,
            other,
            third,
            channel,
        };
        test(&lab).await;
    })
    .await;
    engine.shutdown().await;
}

async fn with_stack(
    engine: Engine,
    cfg: Settings,
    test: impl AsyncFnOnce(ts_netstack_smoltcp::netcore::Channel),
) {
    let (device, host) = UnixDatagram::pair().unwrap();
    for end in [&device, &host] {
        socket2::SockRef::from(end)
            .set_recv_buffer_size(1024 * 1024)
            .unwrap();
    }
    let (pipe, remote) = WakingPipe::bounded(256);
    let mtu = pagalink_tun_core::MTU;
    let stack = Netstack::new(
        WakingPipeDev {
            pipe,
            medium: Medium::Ip,
            mtu,
        },
        Config {
            mtu,
            loopback: false,
            tcp_buffer_size: 1024 * 1024,
            ..Default::default()
        },
    );
    let channel = stack.command_channel();
    let mut runner = stack.spawn_tokio();
    channel.set_ips([LOCAL]).await.unwrap();
    let mut bridge = tokio::spawn(packets(host, remote));
    let mut pump =
        tokio::spawn(async move { pagalink_tun::test_packets(device, engine, &cfg).await });
    tokio::select! {
        _ = &mut runner => panic!("test stack exited"),
        result = &mut bridge => panic!("test bridge exited: {result:?}"),
        result = &mut pump => panic!("packet pump exited: {result:?}"),
        result = timeout(Duration::from_secs(30), test(channel)) => result.expect("shared utun stalled"),
    }
    runner.abort();
    bridge.abort();
    pump.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "local TLS + plugin + simulated utun throughput and sibling latency, use --release"]
async fn shared_tun_atrust_download() {
    run(async |lab| {
        let mut app = lab.app(29600).await;
        let mut node = lab.node().await;
        let data: Vec<_> = (0..32 * 1024 * 1024 + 1).map(|n| (n % 251) as u8).collect();
        let reverse = std::env::var_os("PAGALINK_BENCH_REVERSE").is_some();
        if !reverse {
            download("alone", &mut app, &mut node, &data, None).await;
        }
        let second = lab.connect_demo(lab.other).await;
        let mut probe = lab.demo(true).await;
        let mut idle = Vec::new();
        let mut tick = clock(1);
        for n in 0..100 {
            tick.tick().await;
            idle.push(echo(&mut probe, n).await);
        }
        report("idle", idle);
        if !reverse {
            download("online", &mut app, &mut node, &data, None).await;
        }
        let mut probe = download("active", &mut app, &mut node, &data, Some(probe))
            .await
            .unwrap();
        assert_eq!(lab.engine.status(lab.id.profile).unwrap().opened, 1);
        if reverse {
            download("online", &mut app, &mut node, &data, None).await;
            lab.engine.disconnect(lab.other).await;
            assert_eq!(lab.engine.status(lab.id.profile).unwrap().id, lab.id);
            download("alone", &mut app, &mut node, &data, None).await;
        } else {
            lab.engine.disconnect(lab.id.profile).await;
            assert_eq!(lab.engine.status(lab.other).unwrap().id, second);
            echo(&mut probe, 254).await;
        }
    })
    .await;
}

// Wait until the first segment has left the local TCP sender before giving
// it the second one. The server cannot reply until it has the whole request.
async fn split_request(app: &mut Client, node: &mut TlsStream<TcpStream>, seq: u8) -> u128 {
    let start = Instant::now();
    for byte in [seq, !seq] {
        app.write_u8(byte).await.unwrap();
        assert_eq!(node.read_u32().await.unwrap(), 0x01000001);
        assert_eq!(node.read_u8().await.unwrap(), byte);
    }
    send_frames(node, &[seq], 1).await;
    assert_eq!(app.read_u8().await.unwrap(), seq);
    start.elapsed().as_micros()
}

async fn upload(app: &mut Client, node: &mut TlsStream<TcpStream>, data: &[u8]) {
    let mut buf = vec![0; u16::MAX as usize];
    let receive = async {
        let mut rest = data;
        while !rest.is_empty() {
            assert_eq!(node.read_u16().await.unwrap(), 0x0100);
            let n = node.read_u16().await.unwrap() as usize;
            assert!((1..=rest.len()).contains(&n));
            node.read_exact(&mut buf[..n]).await.unwrap();
            assert!(buf[..n] == rest[..n]);
            rest = &rest[n..];
        }
    };
    let (sent, _) = tokio::join!(app.write_all(data), receive);
    sent.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "shared utun upload, reverse load and cancellation; use --release"]
async fn shared_tun_reverse_load() {
    run(async |lab| {
        let mut app = lab.app(29600).await;
        let mut node = lab.node().await;
        let second = lab.connect_demo(lab.other).await;
        let third = lab.connect_demo(lab.third).await;
        let mut other = lab.demo(true).await;
        let mut persistent = lab.demo(false).await;
        echo(&mut persistent, 1).await;
        let data: Vec<_> = (0..64 * 1024 * 1024 + 1).map(|n| (n % 251) as u8).collect();
        let start = Instant::now();
        upload(&mut app, &mut node, &data).await;
        println!(
            "shared utun upload MiB/s={:.2}",
            64. / start.elapsed().as_secs_f64()
        );
        let mut idle = Vec::new();
        let mut tick = clock(2);
        for seq in 0..100 {
            tick.tick().await;
            idle.push(split_request(&mut app, &mut node, seq).await);
        }
        report("split-idle", idle);
        let (done, mut end) = tokio::sync::oneshot::channel();
        let bulk = tokio::spawn(async move {
            let (mut read, mut write) = tokio::io::split(other);
            let mut got = vec![0; data.len()];
            let start = Instant::now();
            let (sent, received) = tokio::join!(write.write_all(&data), read.read_exact(&mut got));
            let elapsed = start.elapsed();
            done.send(()).unwrap();
            sent.unwrap();
            assert_eq!(received.unwrap(), data.len());
            assert!(got == data);
            println!(
                "shared utun bidirectional MiB/s={:.2}",
                128. / elapsed.as_secs_f64()
            );
            read.unsplit(write)
        });
        let mut loaded = Vec::new();
        let mut tick = clock(2);
        loop {
            tokio::select! {
                biased;
                _ = &mut end => break,
                _ = tick.tick() => (),
            }
            let us = split_request(&mut app, &mut node, loaded.len() as u8).await;
            if end.try_recv().is_ok() {
                break;
            }
            loaded.push(us);
        }
        report("split-loaded", loaded);
        other = bulk.await.unwrap();
        echo(&mut persistent, 2).await;
        let start = Instant::now();
        lab.engine.disconnect(lab.id.profile).await;
        println!("shared utun disconnect_us={}", start.elapsed().as_micros());
        assert_eq!(lab.engine.status(lab.other).unwrap().id, second);
        assert_eq!(lab.engine.status(lab.third).unwrap().id, third);
        echo(&mut other, 3).await;
        echo(&mut persistent, 4).await;
    })
    .await;
}
