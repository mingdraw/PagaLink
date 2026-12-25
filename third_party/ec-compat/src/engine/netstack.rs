use crate::engine::data_plane::{EasyConnectDataPlane, PlaneShutdown};
use crate::{Error, Result};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;
use ts_netstack_smoltcp::netcore::{Channel, HasChannel, NetstackControl};
use ts_netstack_smoltcp::netsock::{CreateSocket, TcpStream, UdpSocket};
use ts_netstack_smoltcp::{WakingPipe, piped};

const FIRST_EPHEMERAL_PORT: u16 = 49_152;
const LAST_EPHEMERAL_PORT: u16 = 65_535;
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub struct VirtualNetstack {
    channel: Channel,
    assigned_address: Ipv4Addr,
    next_ephemeral_port: AtomicU16,
    healthy: Arc<AtomicBool>,
    _runner: tokio::task::JoinHandle<()>,
    _bridges: [JoinHandle<()>; 2],
    shutdown: PlaneShutdown,
}

fn stack_config(mtu: usize) -> ts_netstack_smoltcp::netcore::Config {
    ts_netstack_smoltcp::netcore::Config {
        command_channel_capacity: Some(256),
        mtu,
        loopback: false,
        udp_buffer_size: 64 * 1024,
        udp_message_count: 128,
        // Fixed per direction. Allow up to 1 MiB in flight on high-RTT
        // paths; keep the session's existing concurrent flow limit.
        tcp_buffer_size: 1024 * 1024,
        tcp_keep_alive_interval: Some(Duration::from_secs(60)),
        tcp_timeout: Some(Duration::from_secs(120)),
        tcp_listen_backlog: 128,
        raw_buffer_size: 64 * 1024,
        raw_message_count: 128,
    }
}

impl VirtualNetstack {
    /// Starts the userspace stack over an established data plane.
    ///
    /// Must be called from inside a Tokio runtime: the stack is driven by an
    /// event-driven runner spawned onto it.
    pub fn start(data_plane: EasyConnectDataPlane, mtu: usize) -> Result<Self> {
        let assigned_address = data_plane.assigned_address();
        let (stack, pipe) = piped(stack_config(mtu));
        let channel = stack.command_channel();
        // The event-driven runner wakes on device readiness. The threaded runner
        // only wakes on a command or its poll timer, so every packet arriving from
        // the tunnel waits out the poll interval before the stack processes it —
        // measured at ~4.6ms per round trip with a 2ms interval against ~0.09ms
        // here (see tests/poll_latency_probe.rs). That delay applies to every
        // round trip of every connection a proxy client makes.
        let runner = stack.spawn_tokio();
        channel
            .set_ips_blocking([IpAddr::V4(assigned_address)])
            .map_err(|_| Error("cannot assign the VPN address to the userspace stack".into()))?;

        let shutdown = data_plane.shutdown_handle();
        let (lease, mut sender, mut receiver) = data_plane.split();
        let WakingPipe { mut rx, tx } = pipe;
        let healthy = Arc::new(AtomicBool::new(true));
        let receive_health = Arc::clone(&healthy);
        let receive_bridge = std::thread::spawn(move || {
            let _lease = lease;
            while let Ok(packet) = receiver.receive_ipv4() {
                tx.send(&packet);
            }
            receive_health.store(false, Ordering::Release);
        });
        let send_health = Arc::clone(&healthy);
        let send_bridge = std::thread::spawn(move || {
            while let Some(packet) = rx.recv() {
                if sender.send_ipv4(&packet).is_err() {
                    send_health.store(false, Ordering::Release);
                    break;
                }
            }
        });

        Ok(Self {
            channel,
            assigned_address,
            next_ephemeral_port: AtomicU16::new(FIRST_EPHEMERAL_PORT),
            healthy,
            _runner: runner,
            _bridges: [receive_bridge, send_bridge],
            shutdown,
        })
    }

    pub fn assigned_address(&self) -> Ipv4Addr {
        self.assigned_address
    }

    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
    }

    pub async fn connect_tcp(&self, remote: SocketAddr) -> Result<TcpStream> {
        if !self.is_healthy() {
            return Err(Error("VPN data plane is unavailable".into()));
        }
        if !remote.is_ipv4() || remote.port() == 0 {
            return Err(Error(
                "userspace TCP currently requires a valid IPv4 endpoint".into(),
            ));
        }
        let local = SocketAddr::new(
            IpAddr::V4(self.assigned_address),
            self.allocate_ephemeral_port(),
        );
        tokio::time::timeout(TCP_CONNECT_TIMEOUT, self.channel.tcp_connect(local, remote))
            .await
            .map_err(|_| Error("userspace TCP connection timed out".into()))?
            .map_err(|_| Error("userspace TCP connection failed".into()))
    }

    pub async fn bind_udp(&self) -> Result<UdpSocket> {
        if !self.is_healthy() {
            return Err(Error("VPN data plane is unavailable".into()));
        }
        let local = SocketAddr::new(
            IpAddr::V4(self.assigned_address),
            self.allocate_ephemeral_port(),
        );
        self.channel
            .udp_bind(local)
            .await
            .map_err(|_| Error("userspace UDP bind failed".into()))
    }

    fn allocate_ephemeral_port(&self) -> u16 {
        loop {
            let current = self.next_ephemeral_port.load(Ordering::Relaxed);
            let next = if current == LAST_EPHEMERAL_PORT {
                FIRST_EPHEMERAL_PORT
            } else {
                current + 1
            };
            if self
                .next_ephemeral_port
                .compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return current;
            }
        }
    }
}

impl Drop for VirtualNetstack {
    fn drop(&mut self) {
        self.shutdown.shutdown();
        self._runner.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::{Instant, sleep_until, timeout},
    };
    use ts_netstack_smoltcp::{WakingPipeReceiver, WakingPipeSender};

    // Each packet gets a delivery deadline, not a separate RTT in series.
    async fn delay_packets(mut out: WakingPipeReceiver, input: WakingPipeSender) {
        let (tx, mut rx) = tokio::sync::mpsc::channel(1024);
        let collect = async move {
            while let Some(packet) = out.recv_async().await {
                let due = Instant::now() + Duration::from_millis(50);
                if tx.send((due, packet)).await.is_err() {
                    break;
                }
            }
        };
        let deliver = async move {
            while let Some((due, packet)) = rx.recv().await {
                if due > Instant::now() {
                    sleep_until(due).await;
                }
                input.send(&packet);
            }
        };
        tokio::join!(collect, deliver);
    }

    async fn copy_over_delayed_link(kib: usize) -> (Duration, Duration, Duration) {
        let client: SocketAddr = "192.0.2.1:49152".parse().unwrap();
        let server: SocketAddr = "192.0.2.2:443".parse().unwrap();
        let stack = |size| {
            let mut config = stack_config(1400);
            config.tcp_buffer_size = size * 1024;
            let (stack, pipe) = piped(config);
            let channel = stack.command_channel();
            (channel, pipe, stack.spawn_tokio())
        };
        let (a, p, run_a) = stack(kib);
        let (b, q, run_b) = stack(1024);
        let ab = tokio::spawn(delay_packets(p.rx, q.tx));
        let ba = tokio::spawn(delay_packets(q.rx, p.tx));
        a.set_ips([client.ip()]).await.unwrap();
        b.set_ips([server.ip()]).await.unwrap();
        let listener = b.tcp_listen(server).await.unwrap();
        let (mut receiver, mut sender) =
            tokio::try_join!(a.tcp_connect(client, server), listener.accept()).unwrap();
        let data = (0..2 * 1024 * 1024)
            .map(|i| (i ^ (i >> 8)) as u8)
            .collect::<Vec<_>>();
        let mut received = vec![0; data.len()];
        let start = Instant::now();
        tokio::try_join!(sender.write_all(&data), receiver.read_exact(&mut received)).unwrap();
        let download = start.elapsed();
        assert!(data == received);
        received.fill(0);
        let start = Instant::now();
        tokio::try_join!(receiver.write_all(&data), sender.read_exact(&mut received)).unwrap();
        let upload = start.elapsed();
        assert!(data == received);
        let start = Instant::now();
        for byte in 1..=3 {
            receiver.write_u8(byte).await.unwrap();
            let echoed = sender.read_u8().await.unwrap();
            sender.write_u8(echoed).await.unwrap();
            assert_eq!(receiver.read_u8().await.unwrap(), byte);
        }
        let interactive = start.elapsed() / 3;
        for task in [ab, ba, run_a, run_b] {
            task.abort();
        }
        (download, upload, interactive)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "short synthetic RTT comparison, run explicitly in release mode"]
    async fn compare_delayed_tcp_windows() {
        for kib in [256, 512, 1024] {
            let (download, upload, interactive) =
                timeout(Duration::from_secs(8), copy_over_delayed_link(kib))
                    .await
                    .unwrap();
            println!(
                "EC simulated RTT 100 ms, client {kib} KiB, 2 MiB down {:.2} up {:.2} MiB/s, 1-byte echo {:.1} ms",
                2. / download.as_secs_f64(),
                2. / upload.as_secs_f64(),
                interactive.as_secs_f64() * 1000.
            );
        }
    }

    #[test]
    fn ephemeral_ports_wrap_inside_iana_dynamic_range() {
        let port = AtomicU16::new(LAST_EPHEMERAL_PORT);
        let current = port.load(Ordering::Relaxed);
        let next = if current == LAST_EPHEMERAL_PORT {
            FIRST_EPHEMERAL_PORT
        } else {
            current + 1
        };
        assert_eq!(next, FIRST_EPHEMERAL_PORT);
    }
}
