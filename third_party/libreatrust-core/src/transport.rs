use crate::client::AtrClient;
use crate::error::{AtrError, AtrResult, TcpFailure};
use crate::framed::{Frames, TlsStream, Wire};
use crate::sign::calc_request_sig;
use crate::types::{ProtocolKind, RouteDecision};
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Digest;
use socket2::{SockRef, TcpKeepalive};
use std::collections::{HashMap, VecDeque};
use std::env;
#[cfg(target_family = "unix")]
use std::ffi::CStr;
use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
#[cfg(target_family = "unix")]
use std::os::fd::FromRawFd;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

#[derive(Debug)]
pub struct TcpTunnel {
    queued: Arc<AtomicUsize>,
    incoming_rx: flume::Receiver<AtrResult<Vec<u8>>>,
    write_tx: flume::Sender<TcpTunnelCommand>,
    resume: Arc<tokio::sync::Notify>,
    read_buf: Mutex<VecDeque<u8>>,
    closed: CancellationToken,
    done: flume::Receiver<()>,
}

#[derive(Debug)]
struct TcpTunnelCommand(Vec<u8>, flume::Sender<AtrResult<usize>>);

mod io;
mod nodes;
mod stream;
mod udp;
pub use stream::{TcpEvent, TcpObserver, TcpStreamReader};
use udp::PacketSink;
pub use udp::UdpTunnel;

// Charge a minimum per message to bound queue metadata for tiny frames.
// At most one extra 64 KiB frame can cross the byte high-water mark.
const TCP_WINDOW: usize = 512 * 1024;
const MIN_CHARGE: usize = 1024;
const IO_BATCH: usize = 32;
// A large frame should not buy the same scheduler time as 32 small ones.
// End a busy TCP turn at the first frame boundary past one IPC window.
const TCP_BATCH_BYTES: usize = 128 * 1024;

const TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(15);
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const TCP_KEEPALIVE_RETRIES: u32 = 3;
const L3_BUSINESS_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(300);
const L3_BUSINESS_KEEPALIVE_RETRY_INTERVAL: Duration = Duration::from_secs(30);
const L3_PROTOCOL_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(25);
/// How long an L3 remote that has previously answered heartbeats may stay
/// completely silent before it is treated as dead (a little over three missed
/// heartbeat replies).
const L3_LIVENESS_TIMEOUT: Duration = Duration::from_secs(80);
const L3_HEARTBEAT_REPLY_CMD: u8 = 0x95;

/// The async halves never expose blocking reads, writes or a synchronous
/// close that could wait on their own runtime. Finishing the upload leaves
/// downloads active until the owner releases the read half.
pub struct TcpSender(Arc<TcpTunnel>);

impl TcpSender {
    pub async fn send_chunk(&self, data: Vec<u8>) -> AtrResult<usize> {
        self.0.send_chunk(data).await
    }
}

pub struct TcpReader {
    tunnel: Arc<TcpTunnel>,
    pending: Option<flume::r#async::RecvFut<'static, AtrResult<Vec<u8>>>>,
    data: Vec<u8>,
    pos: usize,
    end: Option<Result<(), ErrorKind>>,
}

impl Drop for TcpReader {
    fn drop(&mut self) {
        // Revocation must bypass any queued or backpressured upload.
        self.tunnel.closed.cancel();
    }
}

impl tokio::io::AsyncRead for TcpReader {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        let reader = self.get_mut();
        let initial = buf.remaining();
        while reader.end.is_none() && buf.remaining() != 0 {
            if reader.pos == reader.data.len() {
                let packet = if let Some(recv) = &mut reader.pending {
                    let r = std::task::ready!(std::pin::Pin::new(recv).poll(cx));
                    reader.pending = None;
                    r.ok()
                } else {
                    match reader.tunnel.incoming_rx.try_recv() {
                        Ok(v) => Some(v),
                        Err(flume::TryRecvError::Disconnected) => None,
                        Err(flume::TryRecvError::Empty) if initial != buf.remaining() => break,
                        Err(flume::TryRecvError::Empty) => {
                            reader.pending =
                                Some(reader.tunnel.incoming_rx.clone().into_recv_async());
                            continue;
                        }
                    }
                };
                let data = match packet {
                    Some(Ok(data)) => data,
                    end => {
                        // A lost worker is not a protocol close. Preserve this
                        // result if the current read already yielded bytes.
                        reader.end = Some(match end {
                            Some(Err(AtrError::Tcp(TcpFailure::Closed))) => Ok(()),
                            None if reader.tunnel.closed.is_cancelled() => Ok(()),
                            _ => Err(ErrorKind::ConnectionAborted),
                        });
                        break;
                    }
                };
                reader.tunnel.release(data.len());
                reader.data = data;
                reader.pos = 0;
            }
            let count = (reader.data.len() - reader.pos).min(buf.remaining());
            buf.put_slice(&reader.data[reader.pos..reader.pos + count]);
            reader.pos += count;
        }
        if initial != 0
            && initial == buf.remaining()
            && let Some(Err(kind)) = reader.end
        {
            return Poll::Ready(Err(kind.into()));
        }
        Poll::Ready(Ok(()))
    }
}

impl TcpTunnel {
    fn into_split(self) -> (TcpReader, TcpSender) {
        let tunnel = Arc::new(self);
        (
            TcpReader {
                tunnel: tunnel.clone(),
                pending: None,
                data: Vec::new(),
                pos: 0,
                end: None,
            },
            TcpSender(tunnel),
        )
    }

    pub fn connect(client: &AtrClient, host: &str, port: u16) -> AtrResult<Self> {
        Self::start(client, host, port, crate::io_runtime()?)
    }

    /// Perform the blocking, policy-checked handshake here, then run the
    /// authenticated socket on the same executor as its async consumer.
    pub fn connect_on(
        client: &AtrClient,
        host: &str,
        port: u16,
        runtime: &tokio::runtime::Handle,
    ) -> AtrResult<(TcpReader, TcpSender)> {
        Self::start(client, host, port, runtime).map(Self::into_split)
    }

    fn handshake(
        client: &AtrClient,
        host: &str,
        port: u16,
        resolved: Option<Ipv4Addr>,
        failure: &mut TcpEvent,
        observer: Option<&TcpObserver>,
    ) -> AtrResult<TlsStream> {
        let hit = match client.route_tcp(host, port) {
            RouteDecision::Managed(hit) => hit,
            RouteDecision::Direct => {
                return Err(AtrError::NotFound(format!(
                    "resource not managed for {host}:{port}"
                )));
            }
        };
        // A VPN DNS result may select an address, never another application.
        // Recheck the concrete TCP service here before opening any node.
        let address = if let Some(ip) = resolved {
            if hit.addr_pretend != Some(false)
                || hit.static_ip.is_some_and(|expected| expected != ip)
                || host.parse::<IpAddr>().is_ok()
                || !client
                    .ipv4_resource(ip, port, ProtocolKind::Tcp)
                    .is_some_and(|r| r.node_group_id == hit.node_group_id)
            {
                return Err(AtrError::NotFound(
                    "unmanaged TCP address for application".into(),
                ));
            }
            Some(ip.to_string())
        } else {
            None
        };
        let destination = address.as_deref().unwrap_or(host);
        let session = client
            .session()
            .ok_or_else(|| AtrError::InvalidState("session not set".into()))?;
        let (mut stream, node) = nodes::connect(client, &hit.node_group_id)?;
        // One authenticated node only: a rejected application or destination
        // must never cause another credential-bearing request to a peer.
        *failure = TcpEvent::InitFailed;
        let mut request = tcp_init(session, &hit.app_id, host, port, resolved)?;
        *failure = TcpEvent::AddressFailed;
        let target = append_tcp_dest(&mut request, destination, port)?;
        stream.write_all(&request).map_err(TcpFailure::exchange)?;
        stream.flush().map_err(TcpFailure::exchange)?;
        drop(request);
        wait_for_tcp_connect_status(&mut stream, target, failure, observer)?;
        // Keep the socket's adaptive receive window. A fast handshake does
        // not predict the bandwidth available once other sessions are busy.
        stream.sock.set_read_timeout(None)?;
        client
            .tcp_nodes
            .lock()
            .unwrap()
            .insert(hit.node_group_id, node);
        Ok(stream)
    }

    fn start(
        client: &AtrClient,
        host: &str,
        port: u16,
        runtime: &tokio::runtime::Handle,
    ) -> AtrResult<Self> {
        let stream = Self::handshake(client, host, port, None, &mut TcpEvent::NodeFailed, None)?;
        let queued = Arc::new(AtomicUsize::new(0));
        let (incoming_tx, incoming_rx) = flume::bounded(TCP_WINDOW / MIN_CHARGE + 1);
        let (write_tx, write_rx) = flume::bounded(IO_BATCH);
        let (finished, done) = flume::bounded(1);
        let resume = Arc::new(tokio::sync::Notify::new());
        let inbox = TcpInbox {
            incoming: incoming_tx,
            queued: queued.clone(),
            resume: resume.clone(),
        };
        let closed = CancellationToken::new();
        let stop = closed.clone();
        runtime.spawn(async move {
            if let Err(err) = run_tcp_tunnel_worker(stream, &inbox, write_rx, stop).await {
                let _ = inbox.incoming.try_send(Err(err));
            }
            drop(inbox);
            drop(finished);
        });
        Ok(Self {
            queued,
            incoming_rx,
            write_tx,
            resume,
            read_buf: Mutex::new(VecDeque::new()),
            closed,
            done,
        })
    }

    fn release(&self, n: usize) {
        if self.queued.fetch_sub(n.max(MIN_CHARGE), Ordering::AcqRel) >= TCP_WINDOW {
            self.resume.notify_one();
        }
    }

    /// Receive one complete chunk. A tunnel must have a single reader.
    pub async fn recv_chunk(&self) -> AtrResult<Option<Vec<u8>>> {
        match self.incoming_rx.recv_async().await {
            Ok(result) => {
                let data = result?;
                self.release(data.len());
                Ok(Some(data))
            }
            Err(_) => Ok(None),
        }
    }

    pub async fn send_chunk(&self, data: Vec<u8>) -> AtrResult<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        if self.closed.is_cancelled() {
            return Err(AtrError::InvalidState("tcp tunnel closed".into()));
        }
        let (tx, rx) = flume::bounded(1);
        self.write_tx
            .send_async(TcpTunnelCommand(data, tx))
            .await
            .map_err(|_| AtrError::NetworkFailed("tcp tunnel stopped".into()))?;
        rx.recv_async()
            .await
            .map_err(|_| AtrError::NetworkFailed("tcp tunnel stopped".into()))?
    }

    pub fn read(&self, buf: &mut [u8]) -> AtrResult<usize> {
        let mut copied = 0usize;
        {
            let mut cached = self.read_buf.lock().unwrap();
            if !cached.is_empty() {
                let pending = cached.make_contiguous();
                let take = pending.len().min(buf.len());
                buf[..take].copy_from_slice(&pending[..take]);
                cached.drain(..take);
                copied = take;
            }
            if copied > 0 || copied == buf.len() {
                return Ok(copied);
            }
        }

        let data = match self.incoming_rx.recv() {
            Ok(result) => result?,
            Err(_) => return Ok(0),
        };
        self.release(data.len());
        let remaining = buf.len() - copied;
        let direct = remaining.min(data.len());
        buf[copied..copied + direct].copy_from_slice(&data[..direct]);
        copied += direct;

        if direct < data.len() {
            let mut cached = self.read_buf.lock().unwrap();
            cached.extend(&data[direct..]);
        }
        Ok(copied)
    }

    pub fn write(&self, data: &[u8]) -> AtrResult<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        if self.closed.is_cancelled() {
            return Err(AtrError::InvalidState("tcp tunnel closed".into()));
        }
        let (ack_tx, ack_rx) = flume::bounded(1);
        self.write_tx
            .send(TcpTunnelCommand(data.to_vec(), ack_tx))
            .map_err(|_| AtrError::NetworkFailed("tcp tunnel worker stopped".into()))?;
        ack_rx
            .recv()
            .map_err(|_| AtrError::NetworkFailed("tcp tunnel worker stopped".into()))?
    }

    pub fn close(&self) -> AtrResult<()> {
        self.closed.cancel();
        let _ = self.done.recv();
        Ok(())
    }
}

impl Drop for TcpTunnel {
    fn drop(&mut self) {
        // Drop may run on a reactor worker. Never join its own runtime.
        self.closed.cancel();
    }
}

// Both TCP APIs must keep processing replies when the peer has stopped
// reading. Neither may read past its own receive window while doing so.
trait TcpSink: Sync {
    fn paused(&self) -> bool;
    fn resume(&self) -> &tokio::sync::Notify;
    fn receive(&self, frame: &[u8]) -> AtrResult<()>;
}

struct TcpInbox {
    incoming: flume::Sender<AtrResult<Vec<u8>>>,
    queued: Arc<AtomicUsize>,
    resume: Arc<tokio::sync::Notify>,
}

impl TcpSink for TcpInbox {
    fn paused(&self) -> bool {
        self.queued.load(Ordering::Acquire) >= TCP_WINDOW
    }

    fn resume(&self) -> &tokio::sync::Notify {
        &self.resume
    }

    fn receive(&self, frame: &[u8]) -> AtrResult<()> {
        if let Some(data) = read_tcp_frame(frame)?
            && !data.is_empty()
        {
            self.queued
                .fetch_add(data.len().max(MIN_CHARGE), Ordering::AcqRel);
            self.incoming
                .try_send(Ok(data))
                .map_err(|_| AtrError::NetworkFailed("tcp reader stopped".into()))?;
        }
        Ok(())
    }
}

async fn run_tcp_tunnel_worker(
    stream: TlsStream,
    inbox: &TcpInbox,
    commands: flume::Receiver<TcpTunnelCommand>,
    closed: CancellationToken,
) -> AtrResult<()> {
    let mut io = io::Session::tcp(stream, inbox, None)?;
    let mut output = Vec::new();
    let stop = closed.cancelled();
    tokio::pin!(stop);
    // Receiving a frame must not unregister the waiting upload and then
    // allocate a new waiter. Renew it only when the command branch wins.
    let mut command = commands.recv_async();
    'worker: loop {
        for _ in 0..IO_BATCH {
            let paused = inbox.paused();
            tokio::select! {
                _ = &mut stop => break 'worker,
                _ = inbox.resume.notified(), if paused => {},
                next = &mut command => {
                    let Ok(TcpTunnelCommand(data, ack)) = next else { break 'worker };
                    command = commands.recv_async();
                    if closed.is_cancelled() { break 'worker; }
                    if ack.is_disconnected() { continue; }
                    output.clear();
                    write_tcp_payload(&mut output, &data)?;
                    let result = tokio::select! {
                        biased;
                        // A TLS record may already be partially sent. Drop the
                        // socket instead of flushing the remaining payload.
                        _ = &mut stop => return Ok(()),
                        r = io.send_tcp(&output, inbox) => r,
                    };
                    let _ = ack.try_send(result.clone().map(|_| data.len()));
                    result?;
                }
                result = io.next(|frame| inbox.receive(frame)), if !paused => result?,
            }
        }
        tokio::task::yield_now().await;
    }
    io.close_tcp().await
}

#[derive(Debug, PartialEq)]
enum Batch {
    Idle,
    More,
    Closed,
}

#[cfg(target_family = "unix")]
fn set_no_sigpipe(fd: i32) {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    unsafe {
        let value: libc::c_int = 1;
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_NOSIGPIPE,
            &value as *const _ as *const libc::c_void,
            std::mem::size_of_val(&value) as libc::socklen_t,
        );
    }

    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    let _ = fd;
}

/// Longest time spent on one address while other candidates remain, so a
/// black-holed address (typically unusable IPv6) does not consume the whole
/// connect timeout.
const CONNECT_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(2500);

/// Connects to the first reachable address, trying each candidate in the
/// resolver's order.
pub(crate) fn connect_tcp_any(
    addrs: &[SocketAddr],
    timeout: Duration,
    config: &crate::types::ClientConfig,
) -> AtrResult<TcpStream> {
    let deadline = Instant::now() + timeout;
    let mut last_error = None;
    for (index, addr) in addrs.iter().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let attempt_timeout = if index + 1 == addrs.len() {
            remaining
        } else {
            remaining.min(CONNECT_ATTEMPT_TIMEOUT)
        };
        match connect_tcp_bound(addr, attempt_timeout, config) {
            Ok(stream) => return Ok(stream),
            Err(err) => {
                crate::log::diag_log!(
                    "[libreatrust][transport] connect candidate {addr} failed: {err}"
                );
                last_error = Some(err);
            }
        }
    }
    Err(last_error.unwrap_or_else(|| AtrError::NetworkFailed("no address to connect to".into())))
}

pub(crate) fn connect_tcp_bound(
    addr: &SocketAddr,
    timeout: Duration,
    config: &crate::types::ClientConfig,
) -> AtrResult<TcpStream> {
    if config.bind_interface.is_none() && !config.auto_detect_interface {
        let stream = pagalink_transport::egress::connect_gateway(*addr, timeout)?;
        return configure_connected_tcp(stream);
    }
    let manual_index = config
        .bind_interface
        .as_deref()
        .map(interface_index_by_name)
        .transpose()?
        .flatten();
    let auto_detect = manual_index.is_none() && config.auto_detect_interface;
    let selected_index = manual_index.or_else(|| {
        auto_detect
            .then(|| cached_default_interface_index(addr))
            .flatten()
    });
    let result = connect_tcp_bound_once(addr, timeout, selected_index);
    if result.is_ok() || !auto_detect {
        return result.and_then(configure_connected_tcp);
    }
    let refreshed_index = refresh_default_interface_index(addr);
    if refreshed_index == selected_index {
        return result;
    }
    crate::log::diag_log!(
        "[libreatrust][transport] retrying outbound connection after interface refresh: {:?} -> {:?}",
        selected_index,
        refreshed_index
    );
    connect_tcp_bound_once(addr, timeout, refreshed_index).and_then(configure_connected_tcp)
}

fn configure_connected_tcp(stream: TcpStream) -> AtrResult<TcpStream> {
    stream.set_nodelay(true)?;

    let socket = SockRef::from(&stream);
    let keepalive = TcpKeepalive::new().with_time(TCP_KEEPALIVE_IDLE);
    #[cfg(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "illumos",
        target_os = "ios",
        target_os = "visionos",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "windows",
        target_os = "cygwin"
    ))]
    let keepalive = keepalive.with_interval(TCP_KEEPALIVE_INTERVAL);
    #[cfg(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "illumos",
        target_os = "ios",
        target_os = "visionos",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "windows",
        target_os = "cygwin"
    ))]
    let keepalive = keepalive.with_retries(TCP_KEEPALIVE_RETRIES);
    if let Err(err) = socket.set_tcp_keepalive(&keepalive) {
        // TCP keepalive tuning is not uniformly supported. Keep the connection
        // usable when the platform only supports a subset of these options.
        crate::log::diag_log!("[libreatrust][transport] failed to configure TCP keepalive: {err}");
        let _ = socket.set_keepalive(true);
    }
    Ok(stream)
}

#[cfg(target_family = "unix")]
fn connect_tcp_bound_once(
    addr: &SocketAddr,
    timeout: Duration,
    interface_index: Option<u32>,
) -> AtrResult<TcpStream> {
    let fd = unsafe { libc::socket(socket_domain(addr), libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(AtrError::from(std::io::Error::last_os_error()));
    }

    if let Err(err) = set_bound_interface(fd, addr, interface_index) {
        unsafe {
            libc::close(fd);
        }
        return Err(err);
    }
    set_no_sigpipe(fd);
    if let Err(err) = set_nonblocking(fd, true) {
        unsafe {
            libc::close(fd);
        }
        return Err(err);
    }

    let (storage, len) = sockaddr_storage(addr);
    let connect_result = unsafe {
        libc::connect(
            fd,
            &storage as *const _ as *const libc::sockaddr,
            len as libc::socklen_t,
        )
    };
    if connect_result != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() != ErrorKind::WouldBlock
            && err.raw_os_error() != Some(libc::EINPROGRESS)
            && err.raw_os_error() != Some(libc::EALREADY)
        {
            unsafe {
                libc::close(fd);
            }
            return Err(AtrError::from(err));
        }
    }

    if let Err(err) = wait_for_connect(fd, timeout) {
        unsafe {
            libc::close(fd);
        }
        return Err(err);
    }

    if let Err(err) = set_nonblocking(fd, false) {
        unsafe {
            libc::close(fd);
        }
        return Err(err);
    }
    let stream = unsafe { TcpStream::from_raw_fd(fd) };
    Ok(stream)
}

#[cfg(target_os = "windows")]
fn connect_tcp_bound_once(
    addr: &SocketAddr,
    timeout: Duration,
    interface_index: Option<u32>,
) -> AtrResult<TcpStream> {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};

    let socket = Socket::new(
        Domain::for_address(*addr),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    if let Some(index) = interface_index {
        set_windows_bound_interface(&socket, addr, index)?;
    }
    socket.connect_timeout(&SockAddr::from(*addr), timeout)?;
    Ok(socket.into())
}

#[cfg(target_os = "windows")]
fn set_windows_bound_interface(
    socket: &socket2::Socket,
    addr: &SocketAddr,
    interface_index: u32,
) -> AtrResult<()> {
    use std::os::windows::io::AsRawSocket;

    // Windows expects the IPv4 interface index in network byte order while
    // the IPv6 option uses the native integer representation.
    let value = if addr.is_ipv4() {
        interface_index.to_be()
    } else {
        interface_index
    };
    let (level, option) = if addr.is_ipv4() {
        (0, 31) // IPPROTO_IP / IP_UNICAST_IF
    } else {
        (41, 31) // IPPROTO_IPV6 / IPV6_UNICAST_IF
    };
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_socket() as usize,
            level,
            option,
            &value as *const _ as *const libc::c_char,
            std::mem::size_of_val(&value) as libc::c_int,
        )
    };
    if result != 0 {
        return Err(AtrError::from(std::io::Error::last_os_error()));
    }
    crate::log::diag_log!(
        "[libreatrust][transport] bound Windows socket to if_index={interface_index}"
    );
    Ok(())
}

#[cfg(target_family = "unix")]
fn socket_domain(addr: &SocketAddr) -> libc::c_int {
    match addr {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    }
}

#[cfg(target_family = "unix")]
fn set_bound_interface(
    fd: libc::c_int,
    addr: &SocketAddr,
    interface_index: Option<u32>,
) -> AtrResult<()> {
    let Some(interface_index) = interface_index else {
        crate::log::diag_log!(
            "[libreatrust][transport] no physical interface available for bound socket",
        );
        return Ok(());
    };
    let value = interface_index as libc::c_int;
    let (level, option) = match addr {
        SocketAddr::V4(_) => (libc::IPPROTO_IP, 25),
        SocketAddr::V6(_) => (libc::IPPROTO_IPV6, 125),
    };
    let result = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            &value as *const _ as *const libc::c_void,
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(AtrError::from(std::io::Error::last_os_error()));
    }
    crate::log::diag_log!(
        "[libreatrust][transport] bound outbound socket to if_index={interface_index}"
    );
    Ok(())
}

const DEFAULT_INTERFACE_CACHE_TTL: Duration = Duration::from_secs(30);

#[derive(Debug, Default)]
struct DefaultInterfaceCache {
    v4: Option<(u32, Instant)>,
    v6: Option<(u32, Instant)>,
}

static DEFAULT_INTERFACE_CACHE: LazyLock<Mutex<DefaultInterfaceCache>> =
    LazyLock::new(|| Mutex::new(DefaultInterfaceCache::default()));

// Resolving the default interface costs a /sbin/route subprocess on Unix,
// so reuse the answer for a short window instead of doing it per connection.
fn cached_default_interface_index(addr: &SocketAddr) -> Option<u32> {
    {
        let cache = DEFAULT_INTERFACE_CACHE.lock().unwrap();
        let cached = match addr {
            SocketAddr::V4(_) => cache.v4,
            SocketAddr::V6(_) => cache.v6,
        };
        if let Some((index, refreshed)) = cached
            && refreshed.elapsed() < DEFAULT_INTERFACE_CACHE_TTL
        {
            return Some(index);
        }
    }
    let index = compute_default_interface_index(addr)?;
    store_default_interface_index(addr, index);
    Some(index)
}

// Bypass the cache after a failed connect so a route change is picked up on
// the immediate retry.
fn refresh_default_interface_index(addr: &SocketAddr) -> Option<u32> {
    let index = compute_default_interface_index(addr)?;
    store_default_interface_index(addr, index);
    Some(index)
}

fn store_default_interface_index(addr: &SocketAddr, index: u32) {
    let mut cache = DEFAULT_INTERFACE_CACHE.lock().unwrap();
    let slot = match addr {
        SocketAddr::V4(_) => &mut cache.v4,
        SocketAddr::V6(_) => &mut cache.v6,
    };
    *slot = Some((index, Instant::now()));
}

#[cfg(target_family = "unix")]
fn compute_default_interface_index(addr: &SocketAddr) -> Option<u32> {
    route_default_physical_interface(addr).or_else(|| active_physical_interface(addr))
}

#[cfg(target_family = "unix")]
fn interface_index_by_name(name: &str) -> AtrResult<Option<u32>> {
    let name = std::ffi::CString::new(name)
        .map_err(|_| AtrError::InvalidArgument("bind_interface contains NUL".into()))?;
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(AtrError::InvalidArgument(format!(
            "network interface not found: {name:?}"
        )));
    }
    Ok(Some(index))
}

#[cfg(target_os = "windows")]
fn windows_adapters() -> AtrResult<Vec<(String, u32, u32)>> {
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    let mut size = 0u32;
    let result = unsafe {
        GetAdaptersAddresses(
            AF_UNSPEC as u32,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if result != ERROR_BUFFER_OVERFLOW {
        return Err(AtrError::NetworkFailed(format!(
            "GetAdaptersAddresses failed: {result}"
        )));
    }
    let mut buffer = vec![0u8; size as usize];
    let head = buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH;
    let result =
        unsafe { GetAdaptersAddresses(AF_UNSPEC as u32, 0, std::ptr::null_mut(), head, &mut size) };
    if result != ERROR_SUCCESS {
        return Err(AtrError::NetworkFailed(format!(
            "GetAdaptersAddresses failed: {result}"
        )));
    }

    let mut adapters = Vec::new();
    let mut current = head;
    while !current.is_null() {
        let adapter = unsafe { &*current };
        let if_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
        if adapter.OperStatus == IfOperStatusUp && if_index != 0 {
            let name = unsafe {
                let friendly_name = adapter.FriendlyName;
                if friendly_name.is_null() {
                    String::new()
                } else {
                    let mut length = 0usize;
                    while friendly_name.add(length).read() != 0 {
                        length += 1;
                    }
                    String::from_utf16_lossy(std::slice::from_raw_parts(friendly_name, length))
                }
            };
            adapters.push((name, if_index, adapter.IfType));
        }
        current = adapter.Next;
    }
    Ok(adapters)
}

#[cfg(target_os = "windows")]
fn interface_index_by_name(name: &str) -> AtrResult<Option<u32>> {
    if let Ok(index) = name.parse::<u32>() {
        return Ok(Some(index));
    }
    let name = name.trim().to_ascii_lowercase();
    windows_adapters()?
        .into_iter()
        .find(|(adapter_name, _, _)| adapter_name.to_ascii_lowercase() == name)
        .map(|(_, index, _)| index)
        .ok_or_else(|| AtrError::InvalidArgument(format!("network interface not found: {name}")))
        .map(Some)
}

/// Picks the interface Windows itself would use for the default route: the
/// operational interface whose default route has the lowest effective metric
/// (route metric + interface metric). Virtual switches (Hyper-V, VMware) are
/// usually "up" Ethernet adapters without a default route, so taking the first
/// Ethernet/Wi-Fi adapter can bind the control connection to a dead link.
#[cfg(target_os = "windows")]
fn windows_default_route_interface(addr: &SocketAddr) -> Option<u32> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpForwardTable2, GetIpInterfaceEntry, InitializeIpInterfaceEntry,
        MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let family = if addr.is_ipv4() { AF_INET } else { AF_INET6 };
    let up: Vec<u32> = windows_adapters()
        .ok()?
        .into_iter()
        .map(|(_, index, _)| index)
        .collect();
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    if unsafe { GetIpForwardTable2(family, &mut table) } != NO_ERROR || table.is_null() {
        return None;
    }
    let mut best: Option<(u32, u32)> = None;
    unsafe {
        let count = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
        for row in rows {
            if row.DestinationPrefix.PrefixLength != 0 || !up.contains(&row.InterfaceIndex) {
                continue;
            }
            let mut interface: MIB_IPINTERFACE_ROW = std::mem::zeroed();
            InitializeIpInterfaceEntry(&mut interface);
            interface.Family = family;
            interface.InterfaceIndex = row.InterfaceIndex;
            let interface_metric = if GetIpInterfaceEntry(&mut interface) == NO_ERROR {
                interface.Metric
            } else {
                0
            };
            let metric = row.Metric.saturating_add(interface_metric);
            if best.is_none_or(|(_, current)| metric < current) {
                best = Some((row.InterfaceIndex, metric));
            }
        }
        FreeMibTable(table as *const _);
    }
    best.map(|(index, _)| index)
}

#[cfg(target_os = "windows")]
fn compute_default_interface_index(addr: &SocketAddr) -> Option<u32> {
    if let Some(index) = windows_default_route_interface(addr) {
        return Some(index);
    }
    let adapters = windows_adapters().ok()?;
    adapters
        .iter()
        .filter(|(_, _, kind)| {
            *kind == windows_sys::Win32::NetworkManagement::IpHelper::IF_TYPE_ETHERNET_CSMACD
                || *kind == windows_sys::Win32::NetworkManagement::IpHelper::IF_TYPE_IEEE80211
        })
        .map(|(_, index, _)| *index)
        .next()
        .or_else(|| adapters.first().map(|(_, index, _)| *index))
}

#[cfg(target_family = "unix")]
fn route_default_physical_interface(addr: &SocketAddr) -> Option<u32> {
    let family_flag = match addr {
        SocketAddr::V4(_) => "-inet",
        SocketAddr::V6(_) => "-inet6",
    };
    let output = std::process::Command::new("/sbin/route")
        .args(["-n", "get", family_flag, "default"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let interface = route_field(&text, "interface")?;
    if !is_physical_interface_name(&interface) {
        return None;
    }
    let c_name = std::ffi::CString::new(interface).ok()?;
    let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if index == 0 { None } else { Some(index) }
}

#[cfg(target_family = "unix")]
fn active_physical_interface(addr: &SocketAddr) -> Option<u32> {
    let family = match addr {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };
    let mut ifaddrs: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ifaddrs) } != 0 {
        return None;
    }

    let mut best: Option<(i32, u32, String)> = None;
    let mut current = ifaddrs;
    while !current.is_null() {
        let ifaddr = unsafe { &*current };
        if !ifaddr.ifa_addr.is_null() {
            let sockaddr = unsafe { &*ifaddr.ifa_addr };
            if sockaddr.sa_family as libc::c_int == family
                && interface_flags_are_usable(ifaddr.ifa_flags)
            {
                let name = unsafe { CStr::from_ptr(ifaddr.ifa_name) }
                    .to_string_lossy()
                    .into_owned();
                if is_physical_interface_name(&name)
                    && let Ok(c_name) = std::ffi::CString::new(name.as_str())
                {
                    let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
                    if index != 0 {
                        let score = physical_interface_score(&name);
                        let is_best = match best.as_ref() {
                            None => true,
                            Some((best_score, _, _)) => score > *best_score,
                        };
                        if is_best {
                            best = Some((score, index, name));
                        }
                    }
                }
            }
        }
        current = ifaddr.ifa_next;
    }
    unsafe {
        libc::freeifaddrs(ifaddrs);
    }

    best.map(|(_, index, name)| {
        crate::log::diag_log!(
            "[libreatrust][transport] selected active physical interface {name} if_index={index}"
        );
        index
    })
}

#[cfg(target_family = "unix")]
fn interface_flags_are_usable(flags: libc::c_uint) -> bool {
    flags & (libc::IFF_UP as libc::c_uint) != 0
        && flags & (libc::IFF_RUNNING as libc::c_uint) != 0
        && flags & (libc::IFF_LOOPBACK as libc::c_uint) == 0
        && flags & (libc::IFF_POINTOPOINT as libc::c_uint) == 0
}

#[cfg(target_family = "unix")]
fn is_physical_interface_name(name: &str) -> bool {
    !(name.starts_with("utun")
        || name.starts_with("lo")
        || name.starts_with("awdl")
        || name.starts_with("llw")
        || name.starts_with("bridge")
        || name.starts_with("gif")
        || name.starts_with("stf")
        || name.starts_with("vmnet")
        || name.starts_with("vmenet"))
}

#[cfg(target_family = "unix")]
fn physical_interface_score(name: &str) -> i32 {
    if name.starts_with("en") {
        100
    } else if name.starts_with("pdp_ip") {
        80
    } else {
        10
    }
}

#[cfg(target_family = "unix")]
fn route_field(text: &str, name: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key.trim() == name {
            Some(value.trim().to_string())
        } else {
            None
        }
    })
}

#[cfg(target_family = "unix")]
fn set_nonblocking(fd: libc::c_int, enabled: bool) -> AtrResult<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(AtrError::from(std::io::Error::last_os_error()));
    }
    let new_flags = if enabled {
        flags | libc::O_NONBLOCK
    } else {
        flags & !libc::O_NONBLOCK
    };
    if unsafe { libc::fcntl(fd, libc::F_SETFL, new_flags) } < 0 {
        return Err(AtrError::from(std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(target_family = "unix")]
fn wait_for_connect(fd: libc::c_int, timeout: Duration) -> AtrResult<()> {
    let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as libc::c_int;
    let mut poll_fd = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    loop {
        let result = unsafe { libc::poll(&mut poll_fd, 1, timeout_ms) };
        if result > 0 {
            break;
        }
        if result == 0 {
            return Err(AtrError::NetworkFailed("connect timed out".into()));
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == ErrorKind::Interrupted {
            continue;
        }
        return Err(AtrError::from(err));
    }

    let mut error: libc::c_int = 0;
    let mut len = std::mem::size_of_val(&error) as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            &mut error as *mut _ as *mut libc::c_void,
            &mut len,
        )
    } != 0
    {
        return Err(AtrError::from(std::io::Error::last_os_error()));
    }
    if error != 0 {
        return Err(AtrError::from(std::io::Error::from_raw_os_error(error)));
    }
    Ok(())
}

#[cfg(target_family = "unix")]
fn sockaddr_storage(addr: &SocketAddr) -> (libc::sockaddr_storage, usize) {
    match addr {
        SocketAddr::V4(v4) => {
            let mut storage = unsafe { std::mem::zeroed::<libc::sockaddr_storage>() };
            let raw = libc::sockaddr_in {
                #[cfg(any(target_os = "macos", target_os = "ios"))]
                sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
                sin_family: libc::AF_INET as _,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            unsafe {
                std::ptr::write(&mut storage as *mut _ as *mut libc::sockaddr_in, raw);
            }
            (storage, std::mem::size_of::<libc::sockaddr_in>())
        }
        SocketAddr::V6(v6) => {
            let mut storage = unsafe { std::mem::zeroed::<libc::sockaddr_storage>() };
            let raw = libc::sockaddr_in6 {
                #[cfg(any(target_os = "macos", target_os = "ios"))]
                sin6_len: std::mem::size_of::<libc::sockaddr_in6>() as u8,
                sin6_family: libc::AF_INET6 as _,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            unsafe {
                std::ptr::write(&mut storage as *mut _ as *mut libc::sockaddr_in6, raw);
            }
            (storage, std::mem::size_of::<libc::sockaddr_in6>())
        }
    }
}

fn tcp_init(
    session: &crate::types::SessionMaterial,
    app_id: &str,
    dest_addr: &str,
    port: u16,
    resolved: Option<Ipv4Addr>,
) -> AtrResult<Vec<u8>> {
    let proc_path = if cfg!(target_os = "windows") {
        if port == 22 {
            "ssh.exe"
        } else {
            "libreatrust.exe"
        }
    } else if port == 22 {
        "/usr/bin/ssh"
    } else {
        "/usr/bin/libreatrust"
    };
    let proc_name = if port == 22 { "ssh" } else { "libreatrust" };
    let platform = current_platform_name();
    let proc_hash = format!("{:X}", sha2::Sha256::digest(proc_path.as_bytes()));
    // Keep the signed field order, but JSON-escape every variable string
    // before signing. A domain-qualified user can contain a backslash.
    let authority = format!("{dest_addr}:{port}");
    // For an explicitly resolved domain the application still authenticates
    // the original name. A fakeIP tunnel never supplies destIP.
    let dest_ip = resolved
        .map(|ip| format!(r#","destIP":"{ip}""#))
        .unwrap_or_default();
    let msg = format!(
        r#"{{"sid":{},"appId":{},"url":{},"deviceId":{},"connectionId":{},"procHash":"{}","userName":{},"rcAppliedInfo":0,"lang":"en-US","destAddr":{}{dest_ip},"env":{{"application":{{"runtime":{{"process":{{"name":"{}","digital_signature":"TrustAppClosed","platform":"{}","fingerprint":"{}","description":"TrustAppClosed","path":"{}","version":"TrustAppClosed","security_env":"normal"}},"process_trusted":"TRUSTED"}}}}}},"xRequestSig":""}}"#,
        serde_json::to_string(&session.sid)?,
        serde_json::to_string(app_id)?,
        serde_json::to_string(&format!("tcp://{authority}"))?,
        serde_json::to_string(&session.device_id)?,
        serde_json::to_string(&session.connection_id)?,
        proc_hash,
        serde_json::to_string(&session.username)?,
        serde_json::to_string(&authority)?,
        proc_name,
        platform,
        proc_hash,
        proc_path
    );
    let key =
        hex::decode(&session.sign_key_hex).map_err(|e| AtrError::CryptoFailed(e.to_string()))?;
    let sig = calc_request_sig(&key, msg.as_bytes());
    let final_msg = msg.replace(
        r#""xRequestSig":"""#,
        &format!(r#""xRequestSig":"{}""#, sig),
    );
    let length = u16::try_from(final_msg.len())
        .map_err(|_| AtrError::InvalidArgument("TCP initialization too long".into()))?;
    let mut frame = Vec::with_capacity(7 + final_msg.len() + 7 + dest_addr.len().max(4));
    frame.extend_from_slice(&[0x05, 0x01, 0x81, 0x53, 0x03]);
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(final_msg.as_bytes());
    Ok(frame)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TcpDestination {
    Ipv4,
    Name,
}

fn append_tcp_dest(frame: &mut Vec<u8>, host: &str, port: u16) -> AtrResult<TcpDestination> {
    let target = if let Ok(ip) = host.parse::<Ipv4Addr>() {
        frame.extend_from_slice(&[0x05, 0x01, 0x01, 0x01]);
        frame.extend_from_slice(&ip.octets());
        TcpDestination::Ipv4
    } else {
        let bytes = host.as_bytes();
        if bytes.is_empty() || bytes.len() > u8::MAX as usize {
            return Err(AtrError::InvalidArgument(
                "invalid TCP domain length".into(),
            ));
        }
        frame.extend_from_slice(&[0x05, 0x01, 0x01, 0x03, bytes.len() as u8]);
        frame.extend_from_slice(bytes);
        TcpDestination::Name
    };
    frame.extend_from_slice(&port.to_be_bytes());
    Ok(target)
}

fn read_node_ack(stream: &mut impl Read) -> AtrResult<()> {
    let mut length = [0; 2];
    stream
        .read_exact(&mut length)
        .map_err(TcpFailure::exchange)?;
    let mut bytes = vec![0; u16::from_be_bytes(length) as usize];
    stream
        .read_exact(&mut bytes)
        .map_err(TcpFailure::exchange)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| TcpFailure::InvalidResponse)?
        .trim();
    let ok = |s: &str| s.eq_ignore_ascii_case("ok") || s.eq_ignore_ascii_case("succeeded");
    if ok(text) {
        return Ok(());
    }
    if !text.starts_with('{') {
        return Err(TcpFailure::Rejected(None).into());
    }
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|_| TcpFailure::InvalidResponse)?;
    let code = value
        .get("code")
        .map(|v| {
            v.as_i64()
                .or_else(|| v.as_str()?.parse().ok())
                .ok_or(TcpFailure::InvalidResponse)
        })
        .transpose()?;
    let success = value
        .get("message")
        .or_else(|| value.get("msg"))
        .and_then(|v| v.as_str())
        .is_some_and(|s| {
            ok(s.trim()) || (code == Some(0) && s.trim().eq_ignore_ascii_case("successful"))
        });
    if success
        && code.is_none_or(|n| n == 0)
        && value
            .get("success")
            .is_none_or(|v| v.as_bool() == Some(true))
    {
        return Ok(());
    }
    Err(TcpFailure::Rejected(code).into())
}

fn wait_for_tcp_connect_status<S: Read + Write>(
    stream: &mut S,
    target: TcpDestination,
    failure: &mut TcpEvent,
    observer: Option<&TcpObserver>,
) -> AtrResult<()> {
    *failure = TcpEvent::AuthorizationFailed;
    let mut header = [0; 2];
    stream
        .read_exact(&mut header)
        .map_err(TcpFailure::exchange)?;
    if header == [5, 0x81] {
        stream
            .read_exact(&mut header)
            .map_err(TcpFailure::exchange)?;
    }
    if header != [0x53, 0] {
        return Err(TcpFailure::InvalidResponse.into());
    }
    read_node_ack(stream)?;

    // A native name CONNECT is complete in the initial write. Some nodes
    // treat the next data frame as the application's first packet. Do not
    // inject a zero-length packet, even if the status is slow or split.
    // Keep the existing trigger for IPv4, including VPN DNS connections.
    *failure = TcpEvent::ConnectFailed;
    let sent_empty = target == TcpDestination::Ipv4;
    if sent_empty {
        stream
            .write_all(&[1, 0, 0, 0])
            .map_err(TcpFailure::exchange)?;
        stream.flush().map_err(TcpFailure::exchange)?;
    }
    if let Some(report) = observer {
        report(TcpEvent::AwaitingStatus { sent_empty });
    }
    // Only a successful destination result can acknowledge OpenTcp.
    let mut status = [0; 2];
    stream
        .read_exact(&mut status)
        .map_err(TcpFailure::exchange)?;
    match status {
        [5, 0] => Ok(()),
        [5, code] => Err(TcpFailure::Destination(code).into()),
        _ => Err(TcpFailure::InvalidResponse.into()),
    }
}

fn write_tcp_payload<W: Write>(stream: &mut W, data: &[u8]) -> AtrResult<usize> {
    if data.is_empty() {
        return Ok(0);
    }
    for chunk in data.chunks(u16::MAX as usize) {
        let [hi, lo] = (chunk.len() as u16).to_be_bytes();
        stream.write_all(&[1, 0, hi, lo])?;
        stream.write_all(chunk)?;
    }
    stream.flush()?;
    Ok(data.len())
}

// The chunk API transfers ownership of a complete payload to its caller.
fn read_tcp_frame(frame: &[u8]) -> AtrResult<Option<Vec<u8>>> {
    Ok(tcp_payload(frame)?.map(<[u8]>::to_vec))
}

// Both receivers validate the same native frames. Stream consumers can
// copy directly from the frame accumulator without allocating a packet.
fn tcp_payload(frame: &[u8]) -> AtrResult<Option<&[u8]>> {
    match frame {
        [1, 0, hi, lo, data @ ..] if usize::from(u16::from_be_bytes([*hi, *lo])) == data.len() => {
            return Ok(Some(data));
        }
        [1, 0, ..] => return Err(TcpFailure::InvalidResponse.into()),
        // Frames has already removed the optional reusable bind address.
        [1, 1, 0x30, 0x30] | [1, 1, 0, 0] => return Err(TcpFailure::Closed.into()),
        [0x53, 0, ack @ ..] | [5, 0x81, 0x53, 0, ack @ ..] => {
            let mut input = ack;
            read_node_ack(&mut input)?;
        }
        _ => {}
    }
    Ok(None)
}

fn read_tunnel_exact<R: Read>(reader: &mut R, buf: &mut [u8]) -> AtrResult<bool> {
    let mut offset = 0usize;
    while offset < buf.len() {
        match reader.read(&mut buf[offset..]) {
            Ok(0) => {
                return if offset == 0 {
                    Err(AtrError::NetworkFailed(
                        "connection closed by server".into(),
                    ))
                } else {
                    Err(AtrError::NetworkFailed(
                        "unexpected eof in tcp tunnel frame".into(),
                    ))
                };
            }
            Ok(n) => offset += n,
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if offset == 0 {
                    return Ok(false);
                }
                return Err(err.into());
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(AtrError::from(err)),
        }
    }
    Ok(true)
}

#[derive(Debug)]
pub struct L3Tunnel {
    state: Arc<L3TunnelState>,
    incoming_rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    business_keepalive_worker: Mutex<Option<thread::JoinHandle<()>>>,
}

#[derive(Debug)]
struct L3TunnelState {
    client: AtrClient,
    incoming_tx: PacketSink,
    remotes: Mutex<HashMap<String, Arc<L3Remote>>>,
    remote_creation: Mutex<()>,
    close_flag: Arc<AtomicBool>,
    vip_list: Arc<Mutex<Vec<Ipv4Addr>>>,
}

impl L3Tunnel {
    pub fn new(client: AtrClient) -> AtrResult<Self> {
        let (tx, rx) = mpsc::sync_channel(128);
        let state = Arc::new(L3TunnelState {
            client,
            incoming_tx: PacketSink::new(tx),
            remotes: Mutex::new(HashMap::new()),
            remote_creation: Mutex::new(()),
            close_flag: Arc::new(AtomicBool::new(false)),
            vip_list: Arc::new(Mutex::new(Vec::new())),
        });
        let worker_state = state.clone();
        let worker = thread::Builder::new()
            .name("libreatrust-l3-business-keepalive".into())
            .spawn(move || business_keepalive_loop(worker_state))
            .map_err(|err| {
                AtrError::Internal(format!("failed to spawn L3 business keepalive: {err}"))
            })?;
        Ok(Self {
            state,
            incoming_rx: Mutex::new(rx),
            business_keepalive_worker: Mutex::new(Some(worker)),
        })
    }

    pub fn read_packet(&self) -> AtrResult<Vec<u8>> {
        loop {
            if self.state.close_flag.load(Ordering::SeqCst) {
                return Err(AtrError::NetworkFailed("l3 tunnel closed".into()));
            }
            match self
                .incoming_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_millis(250))
            {
                Ok(pkt) => return Ok(pkt),
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(AtrError::NetworkFailed("l3 tunnel closed".into()));
                }
            }
        }
    }

    pub fn send_heartbeat(&self) -> AtrResult<()> {
        let node_group_id = self
            .state
            .client
            .resource()
            .map(|resource| resource.major_node_group.clone())
            .ok_or_else(|| AtrError::InvalidState("resource not set".into()))?;
        let remote = self.state.remote_for(&node_group_id)?;
        remote.send_heartbeat()
    }

    pub fn write_packet(&self, packet: &[u8]) -> AtrResult<usize> {
        let meta = parse_packet_meta(packet)?;
        let hit = self
            .state
            .client
            .ipv4_resource(meta.dst_ip, meta.dst_port, meta.protocol)
            .ok_or_else(|| {
                AtrError::NotFound(format!("resource not managed for {}", meta.dst_ip))
            })?;
        let remote = self.state.remote_for(&hit.node_group_id)?;
        remote.write_packet(meta, &hit.app_id, &hit.node_group_id, packet)?;
        Ok(packet.len())
    }

    pub fn close(&self) -> AtrResult<()> {
        if self.state.close_flag.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        crate::log::diag_log!("[libreatrust][l3] tunnel close requested");
        self.state.incoming_tx.clear();
        let keepalive = self.business_keepalive_worker.lock().unwrap().take();
        if let Some(worker) = &keepalive {
            worker.thread().unpark();
        }
        Self::finish_close(&self.state, keepalive);
        Ok(())
    }

    fn finish_close(state: &L3TunnelState, keepalive: Option<thread::JoinHandle<()>>) {
        // A concurrent first packet can still be opening a remote. Drain it
        // too, and release pending auth waits before joining the keepalive.
        let creation = state.remote_creation.lock().unwrap();
        let remotes: Vec<_> = state
            .remotes
            .lock()
            .unwrap()
            .drain()
            .map(|(_, remote)| remote)
            .collect();
        drop(creation);
        for remote in remotes {
            remote.close();
        }
        if let Some(worker) = keepalive {
            let _ = worker.join();
        }
        crate::log::diag_log!("[libreatrust][l3] tunnel close completed");
    }

    pub fn virtual_ips(&self) -> Vec<Ipv4Addr> {
        self.state.vip_list.lock().unwrap().clone()
    }
}

impl L3TunnelState {
    fn remote_for(&self, node_group_id: &str) -> AtrResult<Arc<L3Remote>> {
        // Keepalive startup may race the first real packet. Serialize the
        // complete lookup-and-create operation to avoid duplicate remotes.
        let _creation = self.remote_creation.lock().unwrap();
        if self.close_flag.load(Ordering::SeqCst) {
            return Err(AtrError::InvalidState("l3 tunnel closed".into()));
        }
        let existing = self.remotes.lock().unwrap().get(node_group_id).cloned();
        if let Some(existing) = existing {
            if !existing.close_flag.load(Ordering::SeqCst) {
                return Ok(existing);
            }
            crate::log::diag_log!(
                "[libreatrust][l3] replacing closed remote node_group={node_group_id}"
            );
            self.remotes.lock().unwrap().remove(node_group_id);
            existing.close();
        }
        let node_addr = self
            .client
            .best_node_for(node_group_id)
            .ok_or_else(|| AtrError::NotFound(format!("no node for group {node_group_id}")))?;
        crate::log::diag_log!(
            "[libreatrust][l3] remote connect begin node_group={node_group_id} node={node_addr}"
        );
        let session = self
            .client
            .session()
            .ok_or_else(|| AtrError::InvalidState("session not set".into()))?
            .clone();
        let remote = Arc::new(L3Remote::connect(
            self.client.clone(),
            session,
            node_addr,
            self.incoming_tx.clone(),
            self.vip_list.clone(),
        )?);
        self.remotes
            .lock()
            .unwrap()
            .insert(node_group_id.to_string(), remote.clone());
        crate::log::diag_log!("[libreatrust][l3] remote connect ready node_group={node_group_id}");
        Ok(remote)
    }
}

fn business_keepalive_loop(state: Arc<L3TunnelState>) {
    let Some(node_group_id) = state
        .client
        .resource()
        .map(|resource| resource.major_node_group.clone())
    else {
        crate::log::diag_log!("[libreatrust][l3] business keepalive disabled: resource not set");
        return;
    };

    // The network may be down when the tunnel starts (or the node briefly
    // unreachable). Keep retrying instead of silently disabling keepalive
    // for the whole session, which would let the server-side session expire.
    while let Err(error) = state
        .remote_for(&node_group_id)
        .and_then(|remote| remote.send_heartbeat())
    {
        crate::log::diag_log!(
            "[libreatrust][l3] business keepalive could not establish L3 session error={error}; retrying in {}s",
            L3_BUSINESS_KEEPALIVE_RETRY_INTERVAL.as_secs()
        );
        sleep_until_keepalive(&state.close_flag, L3_BUSINESS_KEEPALIVE_RETRY_INTERVAL);
        if state.close_flag.load(Ordering::SeqCst) {
            return;
        }
    }

    let Some(target) = select_icmp_keepalive_target(&state.client) else {
        crate::log::diag_log!(
            "[libreatrust][l3] business keepalive disabled: no managed IPv4 ICMP target",
        );
        return;
    };

    crate::log::diag_log!(
        "[libreatrust][l3] business keepalive started target={target} interval_secs={}",
        L3_BUSINESS_KEEPALIVE_INTERVAL.as_secs()
    );

    let mut sequence = 0u16;
    while !state.close_flag.load(Ordering::SeqCst) {
        match send_icmp_keepalive(&state, target, sequence) {
            Ok(()) => crate::log::diag_log!(
                "[libreatrust][l3] business keepalive sent target={target} sequence={sequence}"
            ),
            Err(error) => crate::log::diag_log!(
                "[libreatrust][l3] business keepalive failed target={target} sequence={sequence} error={error}"
            ),
        }
        sequence = sequence.wrapping_add(1);
        sleep_until_keepalive(&state.close_flag, L3_BUSINESS_KEEPALIVE_INTERVAL);
    }
    crate::log::diag_log!("[libreatrust][l3] business keepalive stopped");
}

fn send_icmp_keepalive(
    state: &L3TunnelState,
    destination: Ipv4Addr,
    sequence: u16,
) -> AtrResult<()> {
    let node_group_id = state
        .client
        .resource()
        .ok_or_else(|| AtrError::InvalidState("resource not set".into()))?
        .major_node_group
        .clone();
    let remote = state.remote_for(&node_group_id)?;
    remote.send_heartbeat()?;
    let source = state
        .vip_list
        .lock()
        .unwrap()
        .first()
        .copied()
        .ok_or_else(|| AtrError::InvalidState("L3 virtual IP is not available".into()))?;
    let packet = build_icmp_echo_packet(source, destination, sequence);
    let hit = match state.client.route_icmp(&destination.to_string()) {
        RouteDecision::Managed(hit) => hit,
        RouteDecision::Direct => {
            return Err(AtrError::NotFound(format!(
                "resource not managed for {destination}"
            )));
        }
    };
    let remote = state.remote_for(&hit.node_group_id)?;
    remote.write_packet(
        parse_packet_meta(&packet)?,
        &hit.app_id,
        &hit.node_group_id,
        &packet,
    )?;
    crate::log::diag_log!(
        "[libreatrust][l3] business keepalive packet source={source} target={destination} bytes={}",
        packet.len()
    );
    Ok(())
}

fn sleep_until_keepalive(close_flag: &AtomicBool, duration: Duration) {
    let start = Instant::now();
    while !close_flag.load(Ordering::SeqCst) {
        let Some(remaining) = duration.checked_sub(start.elapsed()) else {
            break;
        };
        thread::park_timeout(remaining);
    }
}

fn select_icmp_keepalive_target(client: &AtrClient) -> Option<Ipv4Addr> {
    let resource = client.resource()?;
    for (domain, ip) in &resource.dns_resource {
        let Some(domain_resource) = resource.domain_resources.get(domain) else {
            continue;
        };
        if !protocol_allows_icmp(&domain_resource.protocol) {
            continue;
        }
        if matches!(
            client.route_icmp(&ip.to_string()),
            RouteDecision::Managed(_)
        ) {
            return Some(*ip);
        }
    }

    for ip_resource in &resource.ip_resources {
        if !protocol_allows_icmp(&ip_resource.protocol) {
            continue;
        }
        let candidate = representative_ipv4(ip_resource.ip_min, ip_resource.ip_max)?;
        if matches!(
            client.route_icmp(&candidate.to_string()),
            RouteDecision::Managed(_)
        ) {
            return Some(candidate);
        }
    }
    None
}

fn protocol_allows_icmp(protocol: &str) -> bool {
    matches!(protocol, "icmp" | "all")
}

fn representative_ipv4(min: Ipv4Addr, max: Ipv4Addr) -> Option<Ipv4Addr> {
    let min = u32::from_be_bytes(min.octets());
    let max = u32::from_be_bytes(max.octets());
    if min > max {
        return None;
    }
    let mut candidate = min + (max - min) / 2;
    if min < max && matches!(candidate & 0xff, 0 | 255) {
        candidate = candidate.saturating_add(1).min(max);
    }
    Some(Ipv4Addr::from(candidate))
}

fn build_icmp_echo_packet(source: Ipv4Addr, destination: Ipv4Addr, sequence: u16) -> Vec<u8> {
    let payload = b"reatrust keep-alive";
    let icmp_len = 8 + payload.len();
    let total_len = 20 + icmp_len;
    let mut packet = vec![0u8; total_len];
    packet[0] = (4 << 4) | 5;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[4..6].copy_from_slice(&sequence.to_be_bytes());
    packet[8] = 64;
    packet[9] = 1;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    packet[20] = 8;
    packet[24..26].copy_from_slice(&0x5241u16.to_be_bytes());
    packet[26..28].copy_from_slice(&sequence.to_be_bytes());
    packet[28..].copy_from_slice(payload);
    let icmp_checksum = ipv4_checksum(&packet[20..]);
    packet[22..24].copy_from_slice(&icmp_checksum.to_be_bytes());
    let ip_checksum = ipv4_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
    packet
}

impl Drop for L3Tunnel {
    fn drop(&mut self) {
        // The last shared UDP registration can disappear on an I/O worker.
        // Joining the L3 task there would leave it waiting on its own runtime.
        if tokio::runtime::Handle::try_current().is_ok()
            && let Ok(runtime) = crate::io_runtime()
        {
            if !self.state.close_flag.swap(true, Ordering::AcqRel) {
                self.state.incoming_tx.clear();
                let state = self.state.clone();
                let worker = self.business_keepalive_worker.get_mut().unwrap().take();
                if let Some(w) = &worker {
                    w.thread().unpark();
                }
                runtime.spawn_blocking(move || Self::finish_close(&state, worker));
            }
        } else {
            let _ = self.close();
        }
    }
}

#[derive(Debug)]
struct Conntrack {
    auth_id: u64,
    connect_token: Mutex<Option<String>>,
    app_id: String,
    auth_started: AtomicBool,
    auth_result: Mutex<Option<AtrResult<()>>>,
    auth_cv: Condvar,
}

#[derive(Debug)]
struct ConntrackMgr {
    next_auth_id: AtomicU64,
    by_key: Mutex<HashMap<String, Arc<Conntrack>>>,
    by_id: Mutex<HashMap<u64, Arc<Conntrack>>>,
}

impl ConntrackMgr {
    fn new() -> Self {
        Self {
            next_auth_id: AtomicU64::new(0),
            by_key: Mutex::new(HashMap::new()),
            by_id: Mutex::new(HashMap::new()),
        }
    }

    fn get_or_create(&self, key: &str, app_id: &str, _node_group_id: &str) -> Arc<Conntrack> {
        let mut keys = self.by_key.lock().unwrap();
        if let Some(ct) = keys.get(key).cloned() {
            return ct;
        }
        let auth_id = self.next_auth_id.fetch_add(1, Ordering::SeqCst) + 1;
        let ct = Arc::new(Conntrack {
            auth_id,
            connect_token: Mutex::new(None),
            app_id: app_id.to_string(),
            auth_started: AtomicBool::new(false),
            auth_result: Mutex::new(None),
            auth_cv: Condvar::new(),
        });
        keys.insert(key.to_string(), ct.clone());
        self.by_id.lock().unwrap().insert(auth_id, ct.clone());
        ct
    }

    fn remove(&self, key: &str) {
        if let Some(ct) = self.by_key.lock().unwrap().remove(key) {
            self.by_id.lock().unwrap().remove(&ct.auth_id);
        }
    }

    fn by_id(&self, auth_id: u64) -> Option<Arc<Conntrack>> {
        self.by_id.lock().unwrap().get(&auth_id).cloned()
    }

    fn fail_pending(&self, error: AtrError) {
        let conntracks = self
            .by_id
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect::<Vec<_>>();
        for conntrack in conntracks {
            let mut result = conntrack.auth_result.lock().unwrap();
            if result.is_none() {
                *result = Some(Err(error.clone()));
                conntrack.auth_cv.notify_all();
            }
        }
    }
}

#[derive(Debug, Clone)]
struct L3ClientInfo {
    sid: String,
    device_id: String,
    connection_id: String,
}

#[derive(Debug)]
struct L3Remote {
    command_tx: flume::Sender<L3RemoteCommand>,
    done: flume::Receiver<()>,
    info: L3ClientInfo,
    sign_key: Vec<u8>,
    conntracks: Arc<ConntrackMgr>,
    close_flag: Arc<AtomicBool>,
}

#[derive(Debug)]
enum L3RemoteCommand {
    Write(Vec<u8>),
    Close,
}

#[derive(Debug, Clone, Copy)]
struct PacketMeta {
    atype: u8,
    protocol: ProtocolKind,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
}

impl L3Remote {
    fn connect(
        client: AtrClient,
        session: crate::types::SessionMaterial,
        addr: String,
        incoming_tx: PacketSink,
        vip_list: Arc<Mutex<Vec<Ipv4Addr>>>,
    ) -> AtrResult<Self> {
        let mut stream = connect_tls(&addr, client.client_config())?;
        stream.sock.set_read_timeout(Some(Duration::from_millis(
            client.client_config().io_timeout_ms,
        )))?;
        let info = L3ClientInfo {
            sid: session.sid,
            device_id: session.device_id,
            connection_id: session.connection_id,
        };
        let sign_key =
            hex::decode(session.sign_key_hex).map_err(|e| AtrError::CryptoFailed(e.to_string()))?;
        authenticate_l3_stream(&mut stream, &info, &vip_list)?;
        stream.sock.set_read_timeout(None)?;

        let conntracks = Arc::new(ConntrackMgr::new());
        let close_flag = Arc::new(AtomicBool::new(false));
        let (command_tx, command_rx) = flume::bounded(128);
        let (finished, done) = flume::bounded(1);
        let tracks = conntracks.clone();
        let closed = close_flag.clone();
        crate::io_runtime()?.spawn(async move {
            let result =
                run_l3_remote_worker(stream, &incoming_tx, &command_rx, &tracks, &vip_list).await;
            closed.store(true, Ordering::Release);
            drop(command_rx);
            tracks.fail_pending(
                result
                    .err()
                    .unwrap_or_else(|| AtrError::NetworkFailed("l3 remote closed".into())),
            );
            drop(finished);
        });
        Ok(Self {
            command_tx,
            done,
            info,
            sign_key,
            conntracks,
            close_flag,
        })
    }

    fn close(&self) {
        if !self.close_flag.swap(true, Ordering::AcqRel) {
            let _ = self.command_tx.send(L3RemoteCommand::Close);
        }
        let _ = self.done.recv();
    }

    fn write_packet(
        &self,
        meta: PacketMeta,
        app_id: &str,
        node_group_id: &str,
        pkt: &[u8],
    ) -> AtrResult<()> {
        let ct = self
            .conntracks
            .get_or_create(&conn_track_key(&meta), app_id, node_group_id);
        self.ensure_auth(&ct, meta)?;
        let token = ct
            .connect_token
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| AtrError::InvalidState("missing connect token".into()))?;
        let payload = build_data_payload(&token, &[pkt]);
        self.enqueue_payload(payload)
    }

    fn send_heartbeat(&self) -> AtrResult<()> {
        self.enqueue_payload(vec![0x05, 0x15, 0x00, 0x00])?;
        crate::log::diag_log!("[libreatrust][l3] keep-alive heartbeat sent");
        Ok(())
    }

    fn ensure_auth(&self, ct: &Arc<Conntrack>, meta: PacketMeta) -> AtrResult<()> {
        if let Some(result) = ct.auth_result.lock().unwrap().clone() {
            return result;
        }
        if ct
            .auth_started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            self.send_auth_request(ct, meta)?;
        }
        let mut guard = ct.auth_result.lock().unwrap();
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            if let Some(result) = guard.clone() {
                return result;
            }
            let now = Instant::now();
            if now >= deadline {
                // Use the opaque conntrack id rather than `ct.key`, which
                // embeds the real destination IP:port the user is visiting.
                return Err(AtrError::NetworkFailed(format!(
                    "l3 auth timeout for conntrack={}",
                    ct.auth_id
                )));
            }
            let remaining = deadline.saturating_duration_since(now);
            let (next, _) = ct.auth_cv.wait_timeout(guard, remaining).unwrap();
            guard = next;
        }
    }

    fn send_auth_request(&self, ct: &Arc<Conntrack>, meta: PacketMeta) -> AtrResult<()> {
        let req = build_auth_request(&self.info, &self.sign_key, meta, ct)?;
        let packet = build_l3_auth_request_payload(&req)?;
        // `ct.key` embeds the real destination IP:port the user is
        // visiting; log the opaque conntrack id instead.
        crate::log::diag_log!("[libreatrust][l3] auth request conntrack={}", ct.auth_id);
        self.enqueue_payload(packet)
    }

    fn enqueue_payload(&self, payload: Vec<u8>) -> AtrResult<()> {
        if self.close_flag.load(Ordering::SeqCst) {
            return Err(AtrError::NetworkFailed("l3 remote closed".into()));
        }
        self.command_tx
            .send(L3RemoteCommand::Write(payload))
            .map_err(|_| AtrError::NetworkFailed("l3 I/O worker stopped".into()))?;
        Ok(())
    }
}

fn authenticate_l3_stream(
    stream: &mut StreamOwned<ClientConnection, TcpStream>,
    info: &L3ClientInfo,
    vip_list: &Arc<Mutex<Vec<Ipv4Addr>>>,
) -> AtrResult<()> {
    let req = serde_json::to_vec(&json!({ "sid": info.sid }))?;
    let packet = wrap_auth_req_data(&req, 1);
    crate::log::diag_log!("[libreatrust][l3] tunnel auth send sid");
    stream.write_all(&packet)?;
    stream.flush()?;

    let mut method = [0u8; 2];
    stream.read_exact(&mut method)?;
    crate::log::diag_log!("[libreatrust][l3] tunnel auth method={method:02x?}");
    if method != [0x05, 0xD0] {
        return Err(AtrError::NetworkFailed(format!(
            "unexpected auth method {:?}",
            method
        )));
    }

    let mut header = [0u8; 4];
    stream.read_exact(&mut header)?;
    crate::log::diag_log!("[libreatrust][l3] tunnel auth header={header:02x?}");
    if header[0] != 0x53 {
        return Err(AtrError::NetworkFailed(format!(
            "unexpected auth header {:02x?}",
            header
        )));
    }
    let status = header[1];
    let len = u16::from_be_bytes([header[2], header[3]]) as usize;
    let mut payload = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut payload)?;
    }
    if !payload.is_empty() {
        crate::log::diag_log!(
            "[libreatrust][l3] tunnel auth payload {}",
            String::from_utf8_lossy(&payload)
        );
    }
    if status != 0 {
        return Err(AtrError::Unauthorized(
            String::from_utf8_lossy(&payload).into_owned(),
        ));
    }
    if !payload.is_empty() {
        let resp: AuthResponseSid = serde_json::from_slice(&payload)?;
        if resp.code != 0 {
            return Err(AtrError::Unauthorized(format!(
                "tunnel auth failed: {}",
                resp.message
            )));
        }
    }

    let mut vip_header = [0u8; 4];
    if read_tunnel_exact(&mut *stream, &mut vip_header)? && vip_header[0] == 0x05 {
        crate::log::diag_log!(
            "[libreatrust][l3] tunnel auth optional vip header={vip_header:02x?}"
        );
        let data_len = vip_payload_length(vip_header[3]);
        if data_len > 0 {
            let mut vip_data = vec![0u8; data_len];
            stream.read_exact(&mut vip_data)?;
            if let Some(ips) = parse_virtual_ip_bytes(&vip_data) {
                crate::log::diag_log!(
                    "[libreatrust][l3] tunnel auth vip={}",
                    ips.iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                );
                *vip_list.lock().unwrap() = ips;
            }
        }
    }
    crate::log::diag_log!("[libreatrust][l3] tunnel auth ready");
    Ok(())
}

async fn run_l3_remote_worker(
    stream: TlsStream,
    incoming_tx: &PacketSink,
    command_rx: &flume::Receiver<L3RemoteCommand>,
    conntracks: &Arc<ConntrackMgr>,
    vip_list: &Arc<Mutex<Vec<Ipv4Addr>>>,
) -> AtrResult<()> {
    let mut io = io::Session::new(stream, Wire::L3)?;
    let mut heartbeat = tokio::time::interval(L3_PROTOCOL_HEARTBEAT_INTERVAL);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    heartbeat.tick().await;
    let mut liveness = L3Liveness::new(Instant::now());
    let mut output = Vec::new();
    loop {
        tokio::select! {
            _ = heartbeat.tick() => {
                if liveness.is_stale(Instant::now()) {
                    return Err(AtrError::NetworkFailed("l3 remote unresponsive".into()));
                }
                io.send(&[5, 0x15, 0, 0]).await?;
            }
            command = command_rx.recv_async() => {
                let Ok(L3RemoteCommand::Write(payload)) = command else { return Ok(()) };
                output.clear();
                output.extend_from_slice(&payload);
                let batch = drain_l3_remote_commands(&mut output, command_rx)?;
                io.send(&output).await?;
                if batch == Batch::Closed { return Ok(()); }
            }
            result = io.next(decode_l3_frame) => {
                if let Some(frame) = result? {
                    liveness.record_frame(frame.cmd, Instant::now());
                    handle_l3_remote_frame(frame, incoming_tx, conntracks, vip_list)?;
                }
            }
        }
        tokio::task::consume_budget().await;
    }
}

/// Detects an L3 remote connection that died without a socket error.
///
/// After Wi-Fi drops, the Mac sleeps or a NAT mapping expires, the local
/// socket often stays "established": heartbeats keep landing in the kernel
/// send buffer, so neither writes nor TCP keepalive report a failure for
/// many minutes. Once the node has shown it answers heartbeats, a long
/// silence is treated as a dead link so the remote is replaced.
#[derive(Debug)]
struct L3Liveness {
    last_frame_at: Instant,
    heartbeat_acknowledged: bool,
}

impl L3Liveness {
    fn new(now: Instant) -> Self {
        Self {
            last_frame_at: now,
            heartbeat_acknowledged: false,
        }
    }

    fn record_frame(&mut self, cmd: u8, now: Instant) {
        self.last_frame_at = now;
        if cmd == L3_HEARTBEAT_REPLY_CMD {
            self.heartbeat_acknowledged = true;
        }
    }

    fn is_stale(&self, now: Instant) -> bool {
        // Nodes that never answer heartbeats cannot be judged by silence.
        self.heartbeat_acknowledged
            && now.saturating_duration_since(self.last_frame_at) >= L3_LIVENESS_TIMEOUT
    }
}

fn drain_l3_remote_commands<W: Write>(
    stream: &mut W,
    command_rx: &flume::Receiver<L3RemoteCommand>,
) -> AtrResult<Batch> {
    for _ in 0..IO_BATCH {
        match command_rx.try_recv() {
            Ok(L3RemoteCommand::Write(payload)) => stream.write_all(&payload)?,
            Ok(L3RemoteCommand::Close) | Err(flume::TryRecvError::Disconnected) => {
                return Ok(Batch::Closed);
            }
            Err(flume::TryRecvError::Empty) => {
                stream.flush()?;
                return Ok(Batch::Idle);
            }
        }
    }
    stream.flush()?;
    Ok(Batch::More)
}

fn handle_l3_remote_frame(
    frame: Frame,
    incoming_tx: &PacketSink,
    conntracks: &Arc<ConntrackMgr>,
    vip_list: &Arc<Mutex<Vec<Ipv4Addr>>>,
) -> AtrResult<()> {
    match frame.cmd {
        0x94 => match decode_l3_data_payload(&frame.payload, frame.data_mode) {
            Ok(packets) => {
                for packet in packets {
                    incoming_tx.dispatch(packet)?;
                }
            }
            Err(error) => {
                crate::log::diag_log!("[libreatrust][l3] data payload decode failed error={error}")
            }
        },
        0x93 => {
            if let Err(error) = handle_auth_resp(conntracks, frame.status, &frame.payload) {
                crate::log::diag_log!(
                    "[libreatrust][l3] auth response handling failed error={error}"
                );
            }
        }
        L3_HEARTBEAT_REPLY_CMD => {}
        0x96 => {
            if let Some(ips) = parse_virtual_ip_bytes(&frame.payload) {
                *vip_list.lock().unwrap() = ips;
            }
        }
        _ => {}
    }
    Ok(())
}

#[derive(Debug)]
struct Frame {
    cmd: u8,
    status: u8,
    payload: Vec<u8>,
    data_mode: DataMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DataMode {
    Token,
    Len,
}

fn resolve_node(addr: &str) -> AtrResult<Vec<SocketAddr>> {
    let socket_addrs =
        pagalink_transport::egress::node_addresses(addr).map_err(|_| TcpFailure::Resolve)?;
    if socket_addrs.is_empty() {
        return Err(TcpFailure::Resolve.into());
    }
    Ok(socket_addrs)
}

fn connect_tls(addr: &str, cfg: &crate::types::ClientConfig) -> AtrResult<TlsStream> {
    let socket_addrs = resolve_node(addr)?;
    let tcp = connect_tcp_any(
        &socket_addrs,
        Duration::from_millis(cfg.connect_timeout_ms.max(1)),
        cfg,
    )
    .map_err(|_| TcpFailure::Connect)?;
    tcp.set_write_timeout(Some(Duration::from_millis(cfg.io_timeout_ms)))?;
    node_tls(addr, cfg, tcp, None)
}

fn node_tls(
    addr: &str,
    cfg: &crate::types::ClientConfig,
    tcp: TcpStream,
    review: Option<pagalink_gateway_tls::NodeReview>,
) -> AtrResult<TlsStream> {
    let tls_host = tls_server_name_for(addr, cfg)?;
    let server_name = ServerName::try_from(tls_host.clone())
        .map_err(|_| AtrError::InvalidArgument(format!("invalid TLS server name {tls_host}")))?;
    // Shared by managed TCP and the data tunnel carrying VPN DNS. HTTPS
    // authentication uses its own pin, even when the address is shared.
    let tls = if cfg.skip_node_certificate_check {
        pagalink_gateway_tls::node_client(
            &tls_host,
            None,
            pagalink_gateway_tls::NodePolicy::SkipCertificateCheck,
        )
    } else {
        let pin = gateway_pin_for(addr, cfg);
        match review {
            Some(review) => pagalink_gateway_tls::node_client(
                &tls_host,
                pin,
                pagalink_gateway_tls::NodePolicy::Review(review),
            ),
            None => pagalink_gateway_tls::client(&tls_host, pin, None),
        }
    }
    .map_err(|_| TcpFailure::Tls)?;
    let conn = ClientConnection::new(Arc::new(tls), server_name).map_err(|_| TcpFailure::Tls)?;
    Ok(StreamOwned::new(conn, tcp))
}

// Node IPs can use the gateway's name for SNI. That alone must never extend
// a gateway exception to a different node or service port.
fn gateway_pin_for(addr: &str, cfg: &crate::types::ClientConfig) -> Option<[u8; 32]> {
    let (host, port) = addr.rsplit_once(':')?;
    cfg.gateway_sha256.filter(|_| {
        host.trim_end_matches('.')
            .eq_ignore_ascii_case(&cfg.server_host)
            && port.parse() == Ok(cfg.server_port)
    })
}

fn tls_server_name_for(addr: &str, cfg: &crate::types::ClientConfig) -> AtrResult<String> {
    let host = if let Ok(socket_addr) = addr.parse::<SocketAddr>() {
        socket_addr.ip().to_string()
    } else {
        addr.rsplit_once(':')
            .map(|(host, _)| host.trim_matches(['[', ']']))
            .unwrap_or(addr)
            .to_string()
    };

    if host.parse::<IpAddr>().is_ok() {
        if cfg.server_host.is_empty() {
            return Err(AtrError::InvalidArgument(
                "server_host is required for IP TLS endpoints".into(),
            ));
        }
        Ok(cfg.server_host.clone())
    } else {
        Ok(host)
    }
}

// Frames has already validated the wire length. In token mode the second
// lookahead byte is padding and is omitted from the logical payload.
fn decode_l3_frame(bytes: &[u8]) -> AtrResult<Option<Frame>> {
    let (cmd, status, payload, data_mode) = match bytes {
        [0x53, 0, ..] => return Ok(None),
        [5, cmd @ (0x93 | 0x96), status, _, _, rest @ ..] => {
            (*cmd, *status, rest.to_vec(), DataMode::Len)
        }
        [5, 0x94, hi, lo, rest @ ..] if !(1..=4096).contains(&u16::from_be_bytes([*hi, *lo])) => {
            let mut payload = Vec::with_capacity(1 + rest.len());
            payload.push(*hi);
            payload.extend_from_slice(rest);
            (0x94, 0, payload, DataMode::Token)
        }
        [5, cmd, _, _, rest @ ..] => (*cmd, 0, rest.to_vec(), DataMode::Len),
        _ => return Err(AtrError::ParseFailed("unexpected L3 frame header".into())),
    };
    Ok(Some(Frame {
        cmd,
        status,
        payload,
        data_mode,
    }))
}

fn build_auth_request(
    info: &L3ClientInfo,
    sign_key: &[u8],
    meta: PacketMeta,
    ct: &Arc<Conntrack>,
) -> AtrResult<Vec<u8>> {
    let url = format!(
        "{}:{}:{}",
        proto_name(meta.protocol),
        meta.dst_ip,
        meta.dst_port
    );
    let env = default_env();
    let req = AuthRequestIp {
        sid: info.sid.clone(),
        app_id: ct.app_id.clone(),
        url,
        device_id: info.device_id.clone(),
        connection_id: info.connection_id.clone(),
        env: Some(env.clone()),
        conntrack_hash: ct.auth_id,
        lang: lang_from_env(),
        ip: AuthIp {
            atype: auth_ip_type(meta.atype),
            protocol: protocol_number(meta.protocol),
            dest_addr: meta.dst_ip.to_string(),
            dest_port: meta.dst_port,
            src_addr: meta.src_ip.to_string(),
            src_port: meta.src_port,
        },
        domain: String::new(),
        proc_hash: env.process_fingerprint(),
        x_request_sig: String::new(),
    };
    let unsigned = serde_json::to_vec(&req)?;
    let sig = calc_request_sig(sign_key, &unsigned);
    let mut req = req;
    req.x_request_sig = sig;
    Ok(serde_json::to_vec(&req)?)
}

#[derive(Debug, Serialize)]
struct AuthRequestIp {
    sid: String,
    #[serde(rename = "appId")]
    app_id: String,
    #[serde(rename = "url")]
    url: String,
    #[serde(rename = "deviceId")]
    device_id: String,
    #[serde(rename = "connectionId")]
    connection_id: String,
    env: Option<TrustEnv>,
    #[serde(rename = "conntrackHash")]
    conntrack_hash: u64,
    lang: String,
    ip: AuthIp,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    domain: String,
    #[serde(rename = "procHash")]
    proc_hash: String,
    #[serde(rename = "xRequestSig")]
    x_request_sig: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct AuthIp {
    atype: i32,
    protocol: i32,
    #[serde(rename = "destAddr")]
    dest_addr: String,
    #[serde(rename = "destPort")]
    dest_port: u16,
    #[serde(rename = "srcAddr")]
    src_addr: String,
    #[serde(rename = "srcPort")]
    src_port: u16,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct TrustEnv {
    application: TrustApp,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct TrustApp {
    runtime: TrustRuntime,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct TrustRuntime {
    process: TrustProcess,
    #[serde(rename = "process_trusted")]
    process_trusted: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct TrustProcess {
    name: String,
    #[serde(rename = "digital_signature")]
    digital_signature: String,
    platform: String,
    fingerprint: String,
    description: String,
    path: String,
    version: String,
    #[serde(rename = "security_env")]
    security_env: String,
}

impl TrustEnv {
    fn process_fingerprint(&self) -> String {
        self.application.runtime.process.fingerprint.clone()
    }
}

fn default_env() -> TrustEnv {
    // Match the reference client identity. The aTrust gateway evaluates these
    // fields during L3 conntrack authorization.
    let proc_path = "/usr/bin/zju-connect";
    let fingerprint = format!("{:X}", sha2::Sha256::digest(proc_path.as_bytes()));
    TrustEnv {
        application: TrustApp {
            runtime: TrustRuntime {
                process: TrustProcess {
                    name: "zju-connect".into(),
                    digital_signature: "TrustAppClosed".into(),
                    platform: current_platform_name().into(),
                    fingerprint,
                    description: "TrustAppClosed".into(),
                    path: proc_path.into(),
                    version: "TrustAppClosed".into(),
                    security_env: "normal".into(),
                },
                process_trusted: "TRUSTED".into(),
            },
        },
    }
}

fn current_platform_name() -> &'static str {
    match env::consts::OS {
        "macos" => "macOS",
        "windows" => "Windows",
        "linux" => "Linux",
        other => other,
    }
}

fn wrap_auth_req_data(payload: &[u8], addr_type: u8) -> Vec<u8> {
    let mut header = Vec::with_capacity(4 + payload.len());
    header.extend_from_slice(&[0x53, 0x00]);
    header.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    header.extend_from_slice(payload);
    let mut buf = Vec::with_capacity(3 + header.len() + 10);
    buf.extend_from_slice(&[0x05, 0x01, 0xD0]);
    buf.extend_from_slice(&header);
    buf.extend_from_slice(&[
        0x05, 0x04, 0x00, addr_type, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    buf
}

fn build_data_payload(token: &str, packets: &[&[u8]]) -> Vec<u8> {
    let token_bytes = token.as_bytes();
    let mut payload_len = 1 + token_bytes.len() + 2 + 1;
    for pkt in packets {
        payload_len += 2 + pkt.len();
    }
    let mut payload = Vec::with_capacity(payload_len + 2);
    payload.extend_from_slice(&[0x05, 0x14]);
    payload.push(token_bytes.len() as u8);
    payload.extend_from_slice(token_bytes);
    payload.extend_from_slice(&[0x00, 0x00]);
    payload.push(packets.len() as u8);
    for pkt in packets {
        payload.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
        payload.extend_from_slice(pkt);
    }
    payload
}

fn build_l3_auth_request_payload(req: &[u8]) -> AtrResult<Vec<u8>> {
    if req.len() > u16::MAX as usize {
        return Err(AtrError::InvalidArgument(
            "l3 auth request too large".into(),
        ));
    }
    let mut payload = Vec::with_capacity(4 + req.len());
    payload.extend_from_slice(&[0x05, 0x13]);
    payload.extend_from_slice(&(req.len() as u16).to_be_bytes());
    payload.extend_from_slice(req);
    Ok(payload)
}

fn parse_data_payload(payload: &[u8]) -> AtrResult<Vec<Vec<u8>>> {
    if payload.len() < 4 {
        return Err(AtrError::ParseFailed("payload too short".into()));
    }
    let token_len = payload[0] as usize;
    let mut idx = 1 + token_len;
    if payload.len() < idx + 3 {
        return Err(AtrError::ParseFailed("payload token overflow".into()));
    }
    idx += 2;
    let count = payload[idx] as usize;
    idx += 1;
    let mut packets = Vec::with_capacity(count);
    for _ in 0..count {
        if idx + 2 > payload.len() {
            return Err(AtrError::ParseFailed("packet length overflow".into()));
        }
        let plen = u16::from_be_bytes([payload[idx], payload[idx + 1]]) as usize;
        idx += 2;
        if idx + plen > payload.len() {
            return Err(AtrError::ParseFailed("packet data overflow".into()));
        }
        packets.push(payload[idx..idx + plen].to_vec());
        idx += plen;
    }
    Ok(packets)
}

fn decode_l3_data_payload(payload: &[u8], mode: DataMode) -> AtrResult<Vec<Vec<u8>>> {
    // Some aTrust servers put a token envelope behind a u16 length prefix,
    // while others put a raw IP packet there. The framing mode alone does not
    // identify the payload. Only bypass the token decoder when the bytes form
    // a structurally valid IP packet.
    if mode == DataMode::Len && is_complete_ip_packet(payload) {
        return Ok(vec![payload.to_vec()]);
    }
    parse_data_payload(payload)
}

fn is_complete_ip_packet(packet: &[u8]) -> bool {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 20 => {
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            header_len >= 20 && total_len >= header_len && total_len <= packet.len()
        }
        Some(6) if packet.len() >= 40 => {
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            40 + payload_len <= packet.len()
        }
        _ => false,
    }
}

fn handle_auth_resp(conntracks: &Arc<ConntrackMgr>, status: u8, payload: &[u8]) -> AtrResult<()> {
    if status != 0 {
        return Ok(());
    }
    let resp: AuthResponseIp = serde_json::from_slice(payload)?;
    let ct = conntracks
        .by_id(resp.data.conntrack_hash)
        .ok_or_else(|| AtrError::NotFound("conntrack missing".into()))?;
    let token = if !resp.data.connect_token.trim().is_empty() {
        resp.data.connect_token.trim().to_string()
    } else {
        resp.data.token.trim().to_string()
    };
    let result = if resp.code == 0 && !token.is_empty() {
        *ct.connect_token.lock().unwrap() = Some(token);
        Ok(())
    } else {
        Err(AtrError::Unauthorized(format!(
            "auth failed: {} {}",
            resp.code, resp.message
        )))
    };
    *ct.auth_result.lock().unwrap() = Some(result.clone());
    ct.auth_cv.notify_all();
    result
}

#[derive(Debug, Deserialize)]
struct AuthResponseIp {
    code: i64,
    message: String,
    data: AuthResponseIpData,
}

#[derive(Debug, Deserialize)]
struct AuthResponseSid {
    code: i64,
    message: String,
}

#[derive(Debug, Deserialize)]
struct AuthResponseIpData {
    #[serde(rename = "conntrackHash")]
    conntrack_hash: u64,
    #[serde(rename = "connectToken", default)]
    connect_token: String,
    #[serde(default)]
    token: String,
}

fn parse_packet_meta(packet: &[u8]) -> AtrResult<PacketMeta> {
    if packet.len() < 20 {
        return Err(AtrError::ParseFailed("packet too short".into()));
    }
    let version = packet[0] >> 4;
    if version != 4 {
        return Err(AtrError::Unsupported("only ipv4 is supported".into()));
    }
    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    if packet.len() < ihl {
        return Err(AtrError::ParseFailed("invalid ipv4 header".into()));
    }
    let proto = packet[9];
    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let (src_port, dst_port) = match proto {
        6 | 17 => {
            if packet.len() < ihl + 4 {
                return Err(AtrError::ParseFailed("transport header too short".into()));
            }
            (
                u16::from_be_bytes([packet[ihl], packet[ihl + 1]]),
                u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]),
            )
        }
        1 => (0, 0),
        _ => {
            return Err(AtrError::Unsupported(format!(
                "protocol {proto} unsupported"
            )));
        }
    };
    Ok(PacketMeta {
        atype: 4,
        protocol: match proto {
            6 => ProtocolKind::Tcp,
            17 => ProtocolKind::Udp,
            _ => ProtocolKind::Icmp,
        },
        src_ip,
        dst_ip,
        src_port,
        dst_port,
    })
}

fn resolve_ipv4(host: &str) -> AtrResult<Ipv4Addr> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(ip);
    }
    let mut iter = (host, 0u16)
        .to_socket_addrs()
        .map_err(|e| AtrError::NetworkFailed(e.to_string()))?;
    for addr in iter.by_ref() {
        if let std::net::SocketAddr::V4(v4) = addr {
            return Ok(*v4.ip());
        }
    }
    Err(AtrError::NotFound(format!("no ipv4 address for {host}")))
}

fn pick_local_ip(remote_ip: Ipv4Addr) -> Ipv4Addr {
    let octets = remote_ip.octets();
    Ipv4Addr::new(10, octets[1], octets[2], octets[3])
}

fn build_udp_ipv4_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> AtrResult<Vec<u8>> {
    let udp_len = 8usize + payload.len();
    if udp_len > u16::MAX as usize {
        return Err(AtrError::InvalidArgument("udp payload too large".into()));
    }
    let total_len = 20usize + udp_len;
    if total_len > u16::MAX as usize {
        return Err(AtrError::InvalidArgument("ipv4 packet too large".into()));
    }

    let mut packet = vec![0u8; total_len];
    packet[0] = (4 << 4) | 5;
    packet[1] = 0;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[4..6].copy_from_slice(&0u16.to_be_bytes());
    packet[6..8].copy_from_slice(&0u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&src_ip.octets());
    packet[16..20].copy_from_slice(&dst_ip.octets());
    let ip_checksum = ipv4_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

    let udp = &mut packet[20..];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[6..8].copy_from_slice(&0u16.to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let checksum = udp_checksum(src_ip, dst_ip, udp);
    udp[6..8].copy_from_slice(&checksum.to_be_bytes());
    Ok(packet)
}

fn parse_ipv4_udp_packet(packet: &[u8]) -> AtrResult<(Ipv4Addr, Ipv4Addr, u16, u16, Vec<u8>)> {
    if packet.len() < 28 {
        return Err(AtrError::ParseFailed("udp packet too short".into()));
    }
    let version = packet[0] >> 4;
    if version != 4 {
        return Err(AtrError::Unsupported("only ipv4 is supported".into()));
    }
    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    if ihl < 20 || packet.len() < ihl + 8 {
        return Err(AtrError::ParseFailed("udp header too short".into()));
    }
    if packet[9] != 17 {
        return Err(AtrError::Unsupported("not a udp packet".into()));
    }
    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let src_port = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
    let dst_port = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
    let udp_len = u16::from_be_bytes([packet[ihl + 4], packet[ihl + 5]]) as usize;
    if packet.len() < ihl + udp_len || udp_len < 8 {
        return Err(AtrError::ParseFailed("invalid udp length".into()));
    }
    let payload = packet[ihl + 8..ihl + udp_len].to_vec();
    Ok((src_ip, dst_ip, src_port, dst_port, payload))
}

fn vip_payload_length(addr_type: u8) -> usize {
    match addr_type {
        1 => 6,
        4 => 18,
        5 => 22,
        _ => 0,
    }
}

fn parse_virtual_ip_bytes(data: &[u8]) -> Option<Vec<Ipv4Addr>> {
    match data.len() {
        6 => Some(vec![Ipv4Addr::new(data[0], data[1], data[2], data[3])]),
        18 => Some(vec![Ipv4Addr::new(data[0], data[1], data[2], data[3])]),
        22 => Some(vec![Ipv4Addr::new(data[0], data[1], data[2], data[3])]),
        _ => None,
    }
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    checksum_words(header)
}

fn udp_checksum(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, udp: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + udp.len() + (udp.len() % 2));
    pseudo.extend_from_slice(&src_ip.octets());
    pseudo.extend_from_slice(&dst_ip.octets());
    pseudo.push(0);
    pseudo.push(17);
    pseudo.extend_from_slice(&(udp.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(udp);
    if pseudo.len() % 2 != 0 {
        pseudo.push(0);
    }
    let sum = checksum_words(&pseudo);
    if sum == 0 { 0xFFFF } else { sum }
}

fn checksum_words(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (pairs, remainder) = data.as_chunks::<2>();
    for [hi, lo] in pairs {
        sum += u32::from(u16::from_be_bytes([*hi, *lo]));
    }
    if let [last] = remainder {
        sum += u32::from(*last) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn proto_name(proto: ProtocolKind) -> &'static str {
    match proto {
        ProtocolKind::Tcp => "tcp",
        ProtocolKind::Udp => "udp",
        ProtocolKind::Icmp => "icmp",
    }
}

fn protocol_number(proto: ProtocolKind) -> i32 {
    match proto {
        ProtocolKind::Tcp => 6,
        ProtocolKind::Udp => 17,
        ProtocolKind::Icmp => 1,
    }
}

fn auth_ip_type(atype: u8) -> i32 {
    match atype {
        6 => 0x86DD,
        _ => 0x0800,
    }
}

fn lang_from_env() -> String {
    let value = [
        env::var("ATR_LANG").ok(),
        env::var("LC_ALL").ok(),
        env::var("LC_MESSAGES").ok(),
        env::var("LANG").ok(),
    ]
    .into_iter()
    .flatten()
    .find(|s| !s.is_empty())
    .unwrap_or_else(|| "en-US".to_string());
    let mut lang = value;
    if let Some(idx) = lang.find('.') {
        lang.truncate(idx);
    }
    lang = lang.replace('_', "-");
    if lang.len() == 2 {
        let lower = lang.to_lowercase();
        return format!("{lower}-{upper}", upper = lower.to_uppercase());
    }
    if let Some((a, b)) = lang.split_once('-') {
        return format!("{}-{}", a.to_lowercase(), b.to_uppercase());
    }
    lang
}

fn conn_track_key(meta: &PacketMeta) -> String {
    format!(
        "{}:{}:{}:{}-{}:{}",
        meta.atype,
        protocol_number(meta.protocol),
        meta.src_ip,
        meta.src_port,
        meta.dst_ip,
        meta.dst_port
    )
}

impl AtrClient {
    pub fn open_tcp_tunnel(&self, host: &str, port: u16) -> AtrResult<TcpTunnel> {
        TcpTunnel::connect(self, host, port)
    }

    pub fn open_udp_tunnel(&self, host: &str, port: u16) -> AtrResult<UdpTunnel> {
        UdpTunnel::connect(self, host, port)
    }

    pub fn open_l3_tunnel(&self) -> AtrResult<L3Tunnel> {
        L3Tunnel::new(self.clone())
    }

    pub fn request_l3_virtual_ips(&self) -> AtrResult<Vec<Ipv4Addr>> {
        let session = self
            .session()
            .ok_or_else(|| AtrError::InvalidState("session not set".into()))?;
        let addr = self
            .best_node()
            .ok_or_else(|| AtrError::NotFound("no node for l3 virtual ip request".into()))?;
        crate::log::diag_log!("[libreatrust][l3] virtual ip request node={addr}");

        let mut stream = connect_tls(&addr, self.client_config())?;
        stream.sock.set_read_timeout(Some(Duration::from_millis(
            self.client_config().io_timeout_ms,
        )))?;

        let req = serde_json::to_vec(&json!({ "sid": session.sid }))?;
        let packet = wrap_auth_req_data(&req, 1);
        stream.write_all(&packet)?;
        stream.flush()?;

        let mut method = [0u8; 2];
        stream.read_exact(&mut method)?;
        if method != [0x05, 0xD0] {
            return Err(AtrError::NetworkFailed(format!(
                "unexpected virtual ip method {:?}",
                method
            )));
        }

        let mut header = [0u8; 4];
        stream.read_exact(&mut header)?;
        if header[0] != 0x53 {
            return Err(AtrError::NetworkFailed(format!(
                "unexpected virtual ip header {:02x?}",
                header
            )));
        }
        let status = header[1];
        let len = u16::from_be_bytes([header[2], header[3]]) as usize;
        let mut payload = vec![0u8; len];
        if len > 0 {
            stream.read_exact(&mut payload)?;
        }
        if status != 0 {
            return Err(AtrError::Unauthorized(
                String::from_utf8_lossy(&payload).into_owned(),
            ));
        }
        if !payload.is_empty() {
            let resp: AuthResponseSid = serde_json::from_slice(&payload)?;
            if resp.code != 0 {
                return Err(AtrError::Unauthorized(format!(
                    "virtual ip request failed: {}",
                    resp.message
                )));
            }
        }

        let mut vip_header = [0u8; 4];
        stream.read_exact(&mut vip_header)?;
        if vip_header[0] != 0x05 {
            return Err(AtrError::NetworkFailed(format!(
                "unexpected virtual ip payload header {:02x?}",
                vip_header
            )));
        }
        let data_len = vip_payload_length(vip_header[3]);
        if data_len == 0 {
            return Err(AtrError::NetworkFailed(
                "virtual ip response had empty payload".into(),
            ));
        }
        let mut vip_data = vec![0u8; data_len];
        stream.read_exact(&mut vip_data)?;
        let ips = parse_virtual_ip_bytes(&vip_data)
            .filter(|ips| !ips.is_empty())
            .ok_or_else(|| AtrError::ParseFailed("virtual ip response had no ipv4".into()))?;
        crate::log::diag_log!(
            "[libreatrust][l3] virtual ip ready {}",
            ips.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        );
        Ok(ips)
    }
}

impl fmt::Display for PacketMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "atype={} proto={} {}:{} -> {}:{}",
            self.atype,
            proto_name(self.protocol),
            self.src_ip,
            self.src_port,
            self.dst_ip,
            self.dst_port
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AtrClient, DataMode, L3_HEARTBEAT_REPLY_CMD, L3_LIVENESS_TIMEOUT, L3Liveness,
        L3RemoteCommand, TcpDestination, TcpEvent, TcpTunnel, TcpTunnelCommand,
        cached_default_interface_index, compute_default_interface_index, configure_connected_tcp,
        decode_l3_data_payload, drain_l3_remote_commands, read_tcp_frame,
        refresh_default_interface_index, store_default_interface_index, tls_server_name_for,
        wait_for_tcp_connect_status, write_tcp_payload,
    };
    use crate::resource::{IpResource, ResourceSnapshot};
    use crate::types::{ClientConfig, SessionMaterial};
    use socket2::SockRef;
    use std::collections::VecDeque;
    use std::io::{self, Cursor, Read, Write};
    use std::net::{Ipv6Addr, SocketAddr, TcpListener, TcpStream};
    use std::sync::{Arc, Mutex, mpsc};

    struct TestIo {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Read for TestIo {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }

    impl Write for TestIo {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn test_io(status: u8) -> TestIo {
        TestIo {
            input: Cursor::new(vec![0x53, 0x00, 0x00, 0x02, b'O', b'K', 0x05, status]),
            output: Vec::new(),
        }
    }

    #[test]
    fn gateway_certificate_is_not_shared_with_other_nodes_or_ports() {
        let cfg = crate::types::ClientConfig {
            server_host: "gateway.test".into(),
            server_port: 8443,
            gateway_sha256: Some([7; 32]),
            ..Default::default()
        };
        assert_eq!(
            super::gateway_pin_for("GATEWAY.test:8443", &cfg),
            cfg.gateway_sha256
        );
        for addr in [
            "gateway.test:443",
            "gateway.test",
            "node.test:8443",
            "127.0.0.1:8443",
        ] {
            assert_eq!(super::gateway_pin_for(addr, &cfg), None);
        }
    }

    #[test]
    fn uses_configured_host_for_ip_tls_endpoint() {
        let config = crate::types::ClientConfig {
            server_host: "ivpn.hit.edu.cn".into(),
            ..Default::default()
        };

        assert_eq!(
            tls_server_name_for("202.118.253.228:441", &config).unwrap(),
            "ivpn.hit.edu.cn"
        );
        assert_eq!(
            tls_server_name_for("node.hit.edu.cn:441", &config).unwrap(),
            "node.hit.edu.cn"
        );
    }

    #[test]
    fn tcp_init_signs_escaped_application_fields_and_uses_the_selected_address() {
        let session = SessionMaterial {
            username: r#"LAB\te"st"#.into(),
            sid: "synthetic".into(),
            device_id: "device".into(),
            connection_id: "connection".into(),
            sign_key_hex: hex::encode([11; 32]),
            cookies: Vec::new(),
        };
        let app = "test\"app";
        let name = "app.test";
        let ip = std::net::Ipv4Addr::new(192, 0, 2, 7);
        for resolved in [None, Some(ip)] {
            let mut request = super::tcp_init(&session, app, name, 443, resolved).unwrap();
            assert_eq!(&request[..5], [5, 1, 0x81, 0x53, 3]);
            let size = usize::from(u16::from_be_bytes([request[5], request[6]]));
            assert_eq!(size + 7, request.len());
            let text = std::str::from_utf8(&request[7..]).unwrap();
            let init: serde_json::Value = serde_json::from_str(text).unwrap();
            assert_eq!(init["appId"], app);
            assert_eq!(init["userName"], session.username);
            assert_eq!(init["url"], "tcp://app.test:443");
            assert_eq!(init["destAddr"], "app.test:443");
            let sig = init["xRequestSig"].as_str().unwrap();
            let unsigned = text.replace(sig, "");
            assert_eq!(sig, super::calc_request_sig(&[11; 32], unsigned.as_bytes()));
            if resolved.is_some() {
                assert_eq!(init["destIP"], "192.0.2.7");
                assert_eq!(
                    super::append_tcp_dest(&mut request, "192.0.2.7", 443).unwrap(),
                    TcpDestination::Ipv4
                );
                assert_eq!(&request[size + 7..], [5, 1, 1, 1, 192, 0, 2, 7, 1, 187]);
            } else {
                assert!(init.get("destIP").is_none());
                assert_eq!(
                    super::append_tcp_dest(&mut request, name, 443).unwrap(),
                    TcpDestination::Name
                );
                assert_eq!(
                    &request[size + 7..],
                    b"\x05\x01\x01\x03\x08app.test\x01\xbb"
                );
            }
        }
        assert!(super::tcp_init(&session, &"x".repeat(65536), name, 443, None).is_err());
        for invalid in ["", &"x".repeat(256)] {
            let mut request = vec![7];
            assert!(super::append_tcp_dest(&mut request, invalid, 443).is_err());
            assert_eq!(request, [7]);
        }
    }

    #[test]
    fn node_ack_requires_a_positive_reply_and_no_contradictory_error() {
        let ack = |text: &str| {
            let mut bytes = (text.len() as u16).to_be_bytes().to_vec();
            bytes.extend_from_slice(text.as_bytes());
            super::read_node_ack(&mut Cursor::new(bytes))
        };
        for text in [
            "OK",
            "Succeeded",
            r#"{"code":"0","message":"OK"}"#,
            r#"{"code":0,"message":"Successful"}"#,
            r#"{"msg":"Succeeded"}"#,
        ] {
            assert!(ack(text).is_ok(), "{text}");
        }
        for text in [
            "NOT OK",
            r#"{"message":"Successful"}"#,
            r#"{"code":1,"message":"Successful"}"#,
            r#"{"code":0,"message":"Successful","success":false}"#,
            r#"{"code":0,"message":"NOT OK"}"#,
            r#"{"code":0,"success":false,"message":"OK"}"#,
            r#"{"code":0,"error":"denied"}"#,
            r#"{"code":42,"message":"OK"}"#,
            r#"{"detail":"OK"}"#,
        ] {
            assert!(ack(text).is_err(), "{text}");
        }
    }

    #[test]
    fn ipv4_still_triggers_tcp_connect_after_node_authorization() {
        let mut io = test_io(0x00);
        wait_for_tcp_connect_status(
            &mut io,
            TcpDestination::Ipv4,
            &mut TcpEvent::NodeFailed,
            None,
        )
        .unwrap();
        assert_eq!(io.output, [0x01, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn name_keeps_connect_and_first_business_frame_separate() {
        let mut io = TestIo {
            input: Cursor::new(vec![
                0x05, 0x81, 0x53, 0x00, 0x00, 0x02, b'O', b'K', 0x05, 0x00, 1, 1, 0, 0, 0, 0, 0, 0,
                1, 0, 0, 1, 7,
            ]),
            output: Vec::new(),
        };
        wait_for_tcp_connect_status(
            &mut io,
            TcpDestination::Name,
            &mut TcpEvent::NodeFailed,
            None,
        )
        .unwrap();
        assert_eq!(io.input.position(), 10);
        assert!(io.output.is_empty());
        assert_eq!(write_tcp_payload(&mut io, &[]).unwrap(), 0);
        assert_eq!(write_tcp_payload(&mut io, b"abc").unwrap(), 3);
        assert_eq!(io.output, b"\x01\x00\x00\x03abc");
    }

    #[test]
    fn a_name_never_sends_an_empty_frame_on_truncation_or_invalid_status() {
        for len in 0..=8 {
            let mut io = test_io(0);
            io.input.get_mut()[6] = 4;
            io.input.get_mut().truncate(len);
            let mut failure = TcpEvent::NodeFailed;
            assert!(
                wait_for_tcp_connect_status(&mut io, TcpDestination::Name, &mut failure, None)
                    .is_err()
            );
            assert_eq!(
                failure,
                if len < 6 {
                    TcpEvent::AuthorizationFailed
                } else {
                    TcpEvent::ConnectFailed
                }
            );
            assert!(io.output.is_empty());
        }
    }

    #[test]
    fn maps_tcp_connect_statuses() {
        for target in [TcpDestination::Name, TcpDestination::Ipv4] {
            for status in [1, 2, 3, 4, 5, 6, 7, 8, 0xff] {
                let mut io = test_io(status);
                let mut failure = TcpEvent::NodeFailed;
                let error =
                    wait_for_tcp_connect_status(&mut io, target, &mut failure, None).unwrap_err();
                assert_eq!(failure, TcpEvent::ConnectFailed);
                assert!(
                    matches!(error, crate::AtrError::Tcp(crate::TcpFailure::Destination(s)) if s==status)
                );
                match target {
                    TcpDestination::Name => assert!(io.output.is_empty()),
                    TcpDestination::Ipv4 => assert_eq!(io.output, [1, 0, 0, 0]),
                }
            }
        }
    }

    #[test]
    fn splits_large_tcp_writes_into_protocol_frames() {
        let data = vec![0x5a; u16::MAX as usize + 17];
        let mut output = Vec::new();
        assert_eq!(write_tcp_payload(&mut output, &data).unwrap(), data.len());

        let first_len = u16::from_be_bytes([output[2], output[3]]) as usize;
        assert_eq!(&output[..2], &[0x01, 0x00]);
        assert_eq!(first_len, u16::MAX as usize);
        let second = 4 + first_len;
        assert_eq!(&output[second..second + 2], &[0x01, 0x00]);
        assert_eq!(
            u16::from_be_bytes([output[second + 2], output[second + 3]]),
            17
        );
        assert_eq!(output.len(), data.len() + 8);
    }

    fn sample_tunnel(
        incoming_rx: flume::Receiver<super::AtrResult<Vec<u8>>>,
        charge: usize,
    ) -> (TcpTunnel, flume::Receiver<TcpTunnelCommand>) {
        let (write_tx, write_rx) = flume::bounded(super::IO_BATCH);
        let tunnel = TcpTunnel {
            queued: Arc::new(super::AtomicUsize::new(charge)),
            incoming_rx,
            write_tx,
            resume: Arc::default(),
            read_buf: Mutex::new(VecDeque::new()),
            closed: super::CancellationToken::new(),
            done: flume::bounded(1).1,
        };
        (tunnel, write_rx)
    }

    #[tokio::test]
    async fn async_reader_coalesces_ready_frames_and_releases_each_charge_once() {
        use super::{MIN_CHARGE, Ordering, TCP_WINDOW};
        use tokio::io::AsyncReadExt;
        let (tx, rx) = flume::bounded(4);
        let (tunnel, commands) = sample_tunnel(rx, TCP_WINDOW);
        let (mut reader, super::TcpSender(handle)) = tunnel.into_split();
        let mut buf = [0; 4];
        assert_eq!(reader.read(&mut []).await.unwrap(), 0);
        tokio::select! {
            biased;
            _ = reader.read(&mut buf) => panic!("no packet yet"),
            _ = std::future::ready(()) => {}
        }
        tx.try_send(Ok(vec![1, 2])).unwrap();
        tx.try_send(Ok(vec![3, 4, 5])).unwrap();
        assert_eq!(reader.read(&mut buf).await.unwrap(), 4);
        assert_eq!(buf, [1, 2, 3, 4]);
        tokio::time::timeout(super::Duration::from_secs(1), handle.resume.notified())
            .await
            .unwrap();
        // The peer has not sent another packet or EOF.
        assert_eq!(reader.read(&mut buf).await.unwrap(), 1);
        assert_eq!(buf[0], 5);
        assert_eq!(
            handle.queued.load(Ordering::Acquire),
            TCP_WINDOW - 2 * MIN_CHARGE
        );
        tx.try_send(Err(super::TcpFailure::Closed.into())).unwrap();
        drop(tx);
        assert_eq!(reader.read(&mut buf).await.unwrap(), 0);
        drop(reader);
        assert!(handle.closed.is_cancelled());
        assert!(handle.send_chunk(vec![1]).await.is_err());
        assert!(commands.is_empty());
        drop(handle);
        assert!(commands.is_disconnected());
    }

    #[tokio::test]
    async fn shared_runtime_can_cancel_upload_with_an_unacknowledged_write() {
        let (_tx, rx) = flume::bounded(1);
        let (tunnel, commands) = sample_tunnel(rx, 0);
        let stop = tunnel.closed.clone();
        let (reader, sender) = tunnel.into_split();
        let upload = tokio::spawn(async move { sender.send_chunk(vec![7; 2048]).await });
        let TcpTunnelCommand(bytes, ack) = commands.recv_async().await.unwrap();
        assert_eq!(bytes.len(), 2048);
        drop(reader);
        assert!(stop.is_cancelled());
        assert!(commands.is_empty());
        upload.abort();
        assert!(upload.await.unwrap_err().is_cancelled());
        assert!(ack.is_disconnected());
        assert!(commands.is_disconnected());
    }

    #[tokio::test]
    async fn revocation_bypasses_a_full_write_queue_but_upload_fin_allows_downloads() {
        use tokio::io::AsyncReadExt;
        let (tx, rx) = flume::bounded(1);
        let (tunnel, commands) = sample_tunnel(rx, super::MIN_CHARGE);
        let stop = tunnel.closed.clone();
        let (mut reader, sender) = tunnel.into_split();
        let (ack, _reply) = flume::bounded(1);
        for _ in 0..super::IO_BATCH {
            sender
                .0
                .write_tx
                .try_send(TcpTunnelCommand(vec![1], ack.clone()))
                .unwrap();
        }
        drop(sender);
        assert!(!stop.is_cancelled());
        tx.try_send(Ok(vec![42])).unwrap();
        assert_eq!(reader.read_u8().await.unwrap(), 42);
        drop(reader);
        assert!(commands.is_full());
        assert!(stop.is_cancelled());
    }

    #[tokio::test]
    async fn async_reader_reports_malformed_frames_after_delivering_prior_bytes() {
        use super::TcpFailure;
        use tokio::io::AsyncReadExt;
        for reason in [
            Some(TcpFailure::InvalidResponse),
            Some(TcpFailure::Closed),
            None,
        ] {
            let (tx, rx) = flume::bounded(2);
            tx.try_send(Ok(vec![42])).unwrap();
            if let Some(reason) = reason {
                tx.try_send(Err(reason.into())).unwrap();
            }
            drop(tx);
            let (mut reader, _sender) = sample_tunnel(rx, super::MIN_CHARGE).0.into_split();
            let mut data = vec![];
            let result = reader.read_to_end(&mut data).await;
            assert_eq!(data, [42]);
            if reason == Some(TcpFailure::Closed) {
                assert_eq!(result.unwrap(), 1);
                assert_eq!(reader.read(&mut [0]).await.unwrap(), 0);
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
                assert!(reader.read(&mut [0]).await.is_err());
            }
        }
    }

    #[test]
    fn returns_cached_tcp_data_without_waiting_for_another_frame() {
        let (incoming_tx, incoming_rx) = flume::bounded(4);
        incoming_tx.send(Ok(vec![1, 2, 3, 4, 5])).unwrap();
        let (tunnel, write_rx) = sample_tunnel(incoming_rx, super::MIN_CHARGE);

        let mut first = [0u8; 3];
        assert_eq!(tunnel.read(&mut first).unwrap(), 3);
        assert_eq!(first, [1, 2, 3]);

        let mut second = [0u8; 8];
        assert_eq!(tunnel.read(&mut second).unwrap(), 2);
        assert_eq!(&second[..2], &[4, 5]);

        drop(tunnel);
        assert!(write_rx.recv().is_err());
    }

    #[test]
    fn l3_write_batches_yield_without_losing_commands() {
        let (tx, rx) = flume::bounded(super::IO_BATCH + 1);
        for i in 0..=super::IO_BATCH {
            tx.send(L3RemoteCommand::Write(vec![i as u8])).unwrap();
        }
        let mut bytes = Vec::new();
        assert_eq!(
            drain_l3_remote_commands(&mut bytes, &rx).unwrap(),
            super::Batch::More
        );
        assert_eq!(bytes.len(), super::IO_BATCH);
        assert_eq!(
            drain_l3_remote_commands(&mut bytes, &rx).unwrap(),
            super::Batch::Idle
        );
        assert_eq!(bytes, (0..=super::IO_BATCH as u8).collect::<Vec<_>>());
    }

    #[test]
    fn full_l3_queue_can_still_process_control_frames() {
        let (tx, rx) = mpsc::sync_channel(1);
        tx.send(vec![9]).unwrap();
        let tx = super::PacketSink::new(tx);
        let ct = Arc::new(super::ConntrackMgr::new());
        let ips = Arc::new(Mutex::new(Vec::new()));
        for cmd in [0x94, L3_HEARTBEAT_REPLY_CMD] {
            let frame = super::Frame {
                cmd,
                status: 0,
                payload: ipv4_packet(),
                data_mode: DataMode::Len,
            };
            super::handle_l3_remote_frame(frame, &tx, &ct, &ips).unwrap();
        }
        assert_eq!(rx.try_recv().unwrap(), vec![9]);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn l3_token_frames_preserve_packet_boundaries() {
        let frame = super::decode_l3_frame(&[5, 0x94, 0, 0, 0, 0, 2, 0, 1, 42, 0, 2, 11, 22])
            .unwrap()
            .unwrap();
        assert_eq!(frame.data_mode, DataMode::Token);
        assert_eq!(
            super::parse_data_payload(&frame.payload).unwrap(),
            [vec![42], vec![11, 22]]
        );
    }

    #[test]
    fn l3_liveness_only_expires_after_heartbeat_replies_were_seen() {
        use std::time::{Duration, Instant};
        let start = Instant::now();
        let mut liveness = L3Liveness::new(start);
        let later = start + L3_LIVENESS_TIMEOUT + Duration::from_secs(1);
        assert!(!liveness.is_stale(later), "unknown heartbeat support");

        liveness.record_frame(L3_HEARTBEAT_REPLY_CMD, start);
        assert!(!liveness.is_stale(start + Duration::from_secs(30)));
        assert!(liveness.is_stale(later));

        liveness.record_frame(0x94, later);
        assert!(!liveness.is_stale(later + Duration::from_secs(1)));
    }

    #[test]
    fn l3_io_worker_batches_queued_writes_in_order() {
        let (command_tx, command_rx) = flume::bounded(128);
        command_tx
            .send(L3RemoteCommand::Write(vec![1, 2, 3]))
            .unwrap();
        command_tx.send(L3RemoteCommand::Write(vec![4, 5])).unwrap();
        command_tx.send(L3RemoteCommand::Close).unwrap();

        let mut output = Vec::new();
        assert_eq!(
            drain_l3_remote_commands(&mut output, &command_rx).unwrap(),
            super::Batch::Closed
        );
        assert_eq!(output, [1, 2, 3, 4, 5]);
    }

    #[test]
    fn distinguishes_consumed_control_frames_from_pending_input() {
        let mut input = Cursor::new(vec![
            0x53, 0x00, 0x00, 0x02, b'O', b'K', 0x01, 0x00, 0x00, 0x03, 1, 2, 3,
        ]);
        let mut frames = super::Frames::new(super::Wire::Tcp, super::Duration::from_secs(1));
        let mut next = || read_tcp_frame(frames.next(&mut input).unwrap().unwrap()).unwrap();
        assert_eq!(next(), None);
        assert_eq!(next(), Some(vec![1, 2, 3]));
        assert!(read_tcp_frame(&[5, 0x81, 0x53, 0, 0, 2, b'N', b'O']).is_err());
        for close in [[1, 1, 0x30, 0x30], [1, 1, 0, 0]] {
            assert!(matches!(
                read_tcp_frame(&close),
                Err(crate::AtrError::Tcp(crate::TcpFailure::Closed))
            ));
        }
        assert!(read_tcp_frame(&[1, 0, 0, 2, 1]).is_err());
    }

    #[test]
    fn ignores_extension_header_and_continues_with_application_data() {
        let mut input = Cursor::new(vec![0xaa, 0xbb, 0x01, 0x00, 0x00, 0x03, 1, 2, 3]);
        let mut frames = super::Frames::new(super::Wire::Tcp, super::Duration::from_secs(1));
        let mut next = || read_tcp_frame(frames.next(&mut input).unwrap().unwrap()).unwrap();
        assert_eq!(next(), None);
        assert_eq!(next(), Some(vec![1, 2, 3]));
    }

    fn ipv4_packet() -> Vec<u8> {
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&20u16.to_be_bytes());
        packet
    }

    #[test]
    fn decodes_raw_ip_from_length_framed_l3_data() {
        let packet = ipv4_packet();
        assert_eq!(
            decode_l3_data_payload(&packet, DataMode::Len).unwrap(),
            vec![packet]
        );
    }

    #[test]
    fn decodes_token_envelope_from_length_framed_l3_data() {
        let packet = ipv4_packet();
        let token = vec![b'a'; 32];
        let mut payload = Vec::new();
        payload.push(token.len() as u8);
        payload.extend_from_slice(&token);
        payload.extend_from_slice(&[0, 0]);
        payload.push(1);
        payload.extend_from_slice(&(packet.len() as u16).to_be_bytes());
        payload.extend_from_slice(&packet);

        assert_eq!(
            decode_l3_data_payload(&payload, DataMode::Len).unwrap(),
            vec![packet]
        );
    }

    #[test]
    fn configures_connected_tcp_for_interactive_long_lived_streams() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        let accept = std::thread::spawn(move || listener.accept().unwrap().0);
        let stream = configure_connected_tcp(TcpStream::connect(endpoint).unwrap()).unwrap();
        let peer = accept.join().unwrap();

        assert!(stream.nodelay().unwrap());
        assert!(SockRef::from(&stream).keepalive().unwrap());
        drop(peer);
    }

    #[test]
    fn default_interface_index_cache_is_family_scoped() {
        let v4 = SocketAddr::from(([127u8, 0, 0, 1], 443));
        let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 443));
        store_default_interface_index(&v4, 42);
        assert_eq!(cached_default_interface_index(&v4), Some(42));
        assert_ne!(cached_default_interface_index(&v6), Some(42));
        let real = compute_default_interface_index(&v4);
        refresh_default_interface_index(&v4);
        assert_eq!(cached_default_interface_index(&v4), real.or(Some(42)));
    }

    #[test]
    fn tcp_tunnel_read_drains_cached_frames_across_small_buffers() {
        let (incoming_tx, incoming_rx) = flume::bounded(4);
        for frame in [0..1000u32, 1000..2000] {
            let data: Vec<u8> = frame.map(|n| (n % 251) as u8).collect();
            incoming_tx.send(Ok(data)).unwrap();
        }
        let (tunnel, _write_rx) = sample_tunnel(incoming_rx, 2 * super::MIN_CHARGE);

        let mut collected = Vec::new();
        let mut chunk = [0u8; 257];
        while collected.len() < 2000 {
            let read = tunnel.read(&mut chunk).unwrap();
            assert!(
                read > 0,
                "read stalled with {} bytes collected",
                collected.len()
            );
            collected.extend_from_slice(&chunk[..read]);
        }
        drop(tunnel);

        for (index, byte) in collected.iter().enumerate() {
            assert_eq!(
                *byte,
                (index as u32 % 251) as u8,
                "byte mismatch at {index}"
            );
        }
    }

    #[test]
    fn tcp_tls_worker_handles_writes_resume_and_close_under_backpressure() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use sha2::Digest;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let node_port = listener.local_addr().unwrap().port();
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["fake-node".into()]).unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let pin = sha2::Sha256::digest(cert.der()).into();
        let node = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            tcp.set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            tcp.set_write_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let chain = vec![CertificateDer::from(cert.der().to_vec())];
            let key = PrivateKeyDer::try_from(key_pair.serialize_der()).unwrap();
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let server = rustls::ServerConnection::new(Arc::new(
                rustls::ServerConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(chain, key)
                    .unwrap(),
            ))
            .unwrap();
            let mut tls = rustls::StreamOwned::new(server, tcp);

            let mut init_header = [0u8; 5];
            tls.read_exact(&mut init_header).unwrap();
            assert_eq!(&init_header, &[0x05, 0x01, 0x81, 0x53, 0x03]);
            let mut len = [0u8; 2];
            tls.read_exact(&mut len).unwrap();
            let init_len = u16::from_be_bytes(len) as usize;
            let mut init = vec![0u8; init_len];
            tls.read_exact(&mut init).unwrap();
            let init_text = String::from_utf8_lossy(&init);
            assert!(init_text.contains("\"sid\":\"sid-1\""), "{init_text}");

            let mut dest = [0u8; 10];
            tls.read_exact(&mut dest).unwrap();
            assert_eq!(&dest[..], [0x05, 0x01, 0x01, 0x01, 10, 99, 0, 1, 1, 187]);

            tls.write_all(&[0x53, 0x00, 0x00, 0x02, b'O', b'K'])
                .unwrap();
            let mut go = [0u8; 4];
            tls.read_exact(&mut go).unwrap();
            assert_eq!(&go, &[0x01, 0x00, 0x00, 0x00]);
            tls.write_all(&[0x05, 0x00]).unwrap();

            tls.write_all(&[0x01, 0x00, 0x00, 0x05]).unwrap();
            tls.write_all(b"hello").unwrap();
            // Fill the receive budget, then require an upload before sending
            // the remainder of a deliberately split frame.
            let send_window =
                |tls: &mut rustls::StreamOwned<rustls::ServerConnection, TcpStream>| {
                    for i in 0..super::TCP_WINDOW / 8192 {
                        tls.write_all(&[1, 0, 32, 0]).unwrap();
                        tls.write_all(&[i as u8; 8192]).unwrap();
                    }
                    tls.flush().unwrap();
                };
            send_window(&mut tls);
            tls.write_all(&[1, 0, 0]).unwrap();
            let mut frame = [0u8; 4];
            tls.read_exact(&mut frame).unwrap();
            assert_eq!(&frame, &[0x01, 0x00, 0x00, 0x05]);
            let mut payload = [0u8; 5];
            tls.read_exact(&mut payload).unwrap();
            assert_eq!(&payload, b"world");
            tls.write_all(&[1, 42]).unwrap();
            send_window(&mut tls);
            tls.read_exact(&mut frame).unwrap();
            assert_eq!(frame, [1, 0, 0, 5]);
            tls.read_exact(&mut payload).unwrap();
            assert_eq!(&payload, b"again");
            let mut close = [0u8; 4];
            tls.read_exact(&mut close).unwrap();
            assert_eq!(&close, &[0x01, 0x01, 0x00, 0x00]);
        });

        let mut snapshot = ResourceSnapshot::default();
        snapshot.ip_resources.push(IpResource {
            ip_min: "10.99.0.1".parse().unwrap(),
            ip_max: "10.99.0.1".parse().unwrap(),
            port_min: 443,
            port_max: 443,
            protocol: "tcp".into(),
            app_id: "app".into(),
            node_group_id: "group".into(),
        });
        snapshot
            .best_nodes
            .insert("group".into(), format!("127.0.0.1:{node_port}"));

        let mut client = AtrClient::new(ClientConfig {
            server_host: "127.0.0.1".into(),
            server_port: node_port,
            connect_timeout_ms: 5000,
            io_timeout_ms: 5000,
            auto_detect_interface: false,
            gateway_sha256: Some(pin),
            ..Default::default()
        })
        .unwrap();
        client.set_resource(snapshot);
        client.set_session(SessionMaterial {
            username: "tester".into(),
            sid: "sid-1".into(),
            device_id: "device-1".into(),
            connection_id: "conn-1".into(),
            sign_key_hex: hex::encode([0u8; 32]),
            cookies: Vec::new(),
        });

        let tunnel = TcpTunnel::connect(&client, "10.99.0.1", 443).unwrap();
        let mut received = [0u8; 5];
        assert_eq!(tunnel.read(&mut received).unwrap(), 5);
        assert_eq!(&received, b"hello");
        let wait_full = || {
            let start = std::time::Instant::now();
            while tunnel.queued.load(super::Ordering::Acquire) < super::TCP_WINDOW {
                assert!(start.elapsed() < std::time::Duration::from_secs(4));
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        };
        wait_full();
        // A cancelled upload must neither reach the peer nor consume the
        // waiter's next wake-up. Keep the receive side paused throughout.
        let (ack, cancelled) = flume::bounded(1);
        drop(cancelled);
        tunnel
            .write_tx
            .send(TcpTunnelCommand(b"stale".to_vec(), ack))
            .unwrap();
        assert_eq!(tunnel.write(b"world").unwrap(), 5);
        let mut chunk = [0u8; 8192];
        for i in 0..super::TCP_WINDOW / chunk.len() {
            assert_eq!(tunnel.read(&mut chunk).unwrap(), chunk.len());
            assert!(chunk.iter().all(|&b| b == i as u8));
        }
        assert_eq!(tunnel.read(&mut chunk).unwrap(), 1);
        assert_eq!(chunk[0], 42);
        wait_full();
        assert_eq!(tunnel.write(b"again").unwrap(), 5);
        tunnel.close().unwrap();
        node.join().unwrap();
    }
}

#[test]
fn partial_header_timeout_is_not_retried() {
    struct Mock(usize);
    impl Read for Mock {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            self.0 += 1;
            match self.0 {
                1 => {
                    b[0] = 1;
                    Ok(1)
                }
                2..=101 => Err(ErrorKind::TimedOut.into()),
                _ => Ok(0),
            }
        }
    }
    let mut m = Mock(0);
    let mut frames = Frames::new(Wire::Tcp, Duration::from_secs(1));
    assert!(frames.next(&mut m).is_err());
    assert_eq!(m.0, 2);
}
