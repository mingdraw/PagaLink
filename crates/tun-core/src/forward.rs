use crate::dns::{self, Names, Policy, RESOLVER, virtual_ip};
use crate::{BATCH, MTU, MemoryProfile, PacketDevice};
use futures_util::{SinkExt, StreamExt};
use netstack_smoltcp::{StackBuilder, TcpListener, TcpStream, UdpSocket as VirtualUdp};
use pagalink_contracts::{Fault, Protocol, Target};
use pagalink_core::{
    Engine,
    connections::{ConnectionRoute, DialPath, Recording, Transport},
};
use pagalink_transport::mux::Flow;
use socket2::SockRef;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroU32,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpSocket, UdpSocket},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch},
    task::JoinSet,
    time::{sleep, timeout},
};

#[cfg(test)]
mod tests;

const CONNECT: Duration = Duration::from_secs(15);
type Reply = (UdpKey, tokio::task::Id, Vec<u8>);
type FlowKey = (SocketAddr, SocketAddr);
type UdpKey = (SocketAddr, SocketAddr, Option<Upstream>);

async fn relay_vpn((flow, protocol): (Flow, Protocol), local: TcpStream, flows: &TcpFlows) {
    flows.managed((*local.local_addr(), *local.remote_addr()));
    if protocol == Protocol::ATrust {
        local.disable_delayed_ack();
    }
    let _ = flow.relay(local).await;
}

struct UdpPeer {
    queue: mpsc::Sender<Vec<u8>>,
    task: tokio::task::AbortHandle,
}

// Reserve before allocating either window. On desktop a successful VPN open
// transfers admission to the session. Keep its tuple through the final FIN
// so a duplicate SYN still cannot allocate a second socket.
#[derive(Default)]
struct TcpKeys {
    reserved: HashSet<FlowKey>,
    managed: HashSet<FlowKey>,
}
#[derive(Default)]
struct TcpFlows(Mutex<TcpKeys>, MemoryProfile);
struct TcpSlot {
    flows: Arc<TcpFlows>,
    key: FlowKey,
}

impl TcpFlows {
    fn admit(self: &Arc<Self>, key: FlowKey) -> Option<TcpSlot> {
        let mut flows = self.0.lock().unwrap();
        if flows.reserved.len() >= self.1.limits().max_tcp_flows
            || flows.managed.contains(&key)
            || !flows.reserved.insert(key)
        {
            return None;
        }
        Some(TcpSlot {
            flows: self.clone(),
            key,
        })
    }

    fn managed(&self, key: FlowKey) {
        if self.1 == MemoryProfile::Desktop {
            let mut flows = self.0.lock().unwrap();
            if flows.reserved.remove(&key) {
                flows.managed.insert(key);
            }
        }
    }
}
impl Drop for TcpSlot {
    fn drop(&mut self) {
        let mut flows = self.flows.0.lock().unwrap();
        if !flows.reserved.remove(&self.key) {
            flows.managed.remove(&self.key);
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Link {
    pub tunnel: Option<NonZeroU32>,
    pub router: Option<Ipv4Addr>,
    pub v4: Option<NonZeroU32>,
    pub v6: Option<NonZeroU32>,
    pub dns: Vec<dns::Resolver>,
    /// Physical prefixes sampled along with the default routes. These are
    /// excluded only from catch-all traffic, never from another VPN's grant.
    pub attached: BTreeSet<ipnet::IpNet>,
    pub bypass: BTreeSet<SocketAddr>,
    // Strictly interface-bound control sockets need no blanket exception
    // for traffic to a different VPN at the same address.
    pub controls: BTreeSet<IpAddr>,
    pub native_dns: BTreeSet<IpAddr>,
    #[cfg(test)]
    pub echo_on_loopback: bool,
}
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Upstream {
    addr: SocketAddr,
    interface: Option<NonZeroU32>,
    system_dns: bool,
}
impl From<SocketAddr> for Upstream {
    fn from(addr: SocketAddr) -> Self {
        Self {
            addr,
            interface: None,
            system_dns: false,
        }
    }
}
impl Upstream {
    fn ordinary(addr: SocketAddr, policy: &Policy) -> Option<Self> {
        let mut route = Self::from(addr);
        if let IpAddr::V4(ip) = addr.ip()
            && policy.local.contains(ip)
        {
            // A different port can cause this IP to enter the tunnel. Never
            // use a different VPN's default route for the native LAN port.
            route.interface = Some(policy.local.interface(ip)?);
        }
        Some(route)
    }
}
impl Link {
    // A running device without a verified exit is parked across a power
    // transition. Even a scoped resolver or a LAN route must wait.
    fn parked(&self) -> bool {
        self.tunnel.is_some() && self.v4.is_none() && self.v6.is_none()
    }

    fn interface(&self, route: Upstream) -> Option<NonZeroU32> {
        route
            .interface
            .or(if route.addr.is_ipv4() {
                self.v4
            } else {
                self.v6
            })
            .filter(|index| Some(*index) != self.tunnel)
    }

    // Exercise the same OS interface options as forwarding, without
    // connecting to any remote host or opening a listening port.
    pub fn check_bindings(&self) -> io::Result<()> {
        for (index, domain, ip) in [
            (self.v4, socket2::Domain::IPV4, IpAddr::from([192, 0, 2, 1])),
            (
                self.v6,
                socket2::Domain::IPV6,
                IpAddr::from([0x2001u16, 0xdb8, 0, 0, 0, 0, 0, 1]),
            ),
        ] {
            if index.is_none() {
                continue;
            }
            for kind in [socket2::Type::STREAM, socket2::Type::DGRAM] {
                let socket = socket2::Socket::new(domain, kind, None)?;
                self.bind(SockRef::from(&socket), SocketAddr::new(ip, 443).into())?;
            }
        }
        Ok(())
    }

    pub fn exempt(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.dns
            .iter()
            .map(|r| r.server.ip())
            .chain(self.native_dns.iter().copied())
            .chain(self.bypass.iter().map(|endpoint| endpoint.ip()))
    }

    // A configured gateway can live under a managed wildcard. Restrict its
    // bootstrap exception to an exact name and the selected OS resolver.
    fn dns_upstream(&self, dst: SocketAddr, name: &str, gateway: bool) -> Option<Upstream> {
        let server = self.dns.iter().find(|r| r.matches(name))?;
        if dst.ip() != RESOLVER && !(gateway && server.server == dst) {
            return None;
        }
        Some(Upstream {
            addr: server.server,
            interface: server.interface,
            system_dns: true,
        })
    }

    fn bind(&self, socket: SockRef<'_>, route: Upstream) -> io::Result<()> {
        if self.parked() {
            return Err(io::ErrorKind::NetworkUnreachable.into());
        }
        // The platform must verify its original path before any connect.
        let dst = route.addr;
        if route.system_dns && dst.ip().is_loopback() && dst.port() == 53 {
            return Ok(());
        }
        if dst.ip().is_loopback()
            || virtual_ip(dst.ip())
            || dst.ip().is_multicast()
            || dst.ip().is_unspecified()
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let index = self
            .interface(route)
            .ok_or(io::ErrorKind::NetworkUnreachable)?;
        pagalink_transport::egress::bind_interface(&socket, dst.is_ipv6(), index)
    }
    async fn tcp(&self, dst: Upstream) -> io::Result<tokio::net::TcpStream> {
        let socket = if dst.addr.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        self.bind(SockRef::from(&socket), dst)?;
        #[cfg(test)]
        let dst = self.test_peer(dst);
        timeout(CONNECT, socket.connect(dst.addr)).await?
    }
    async fn udp(&self, dst: Upstream) -> io::Result<UdpSocket> {
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(dst.addr),
            socket2::Type::DGRAM,
            None,
        )?;
        self.bind(SockRef::from(&socket), dst)?;
        #[cfg(not(target_os = "linux"))]
        socket.bind(
            &SocketAddr::new(
                if dst.addr.is_ipv4() {
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                } else {
                    IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
                },
                0,
            )
            .into(),
        )?;
        socket.set_nonblocking(true)?;
        let socket = UdpSocket::from_std(socket.into())?;
        #[cfg(test)]
        let dst = self.test_peer(dst);
        socket.connect(dst.addr).await?;
        Ok(socket)
    }
}

// Only ordinary outbound TCP results are observed. A single unavailable
// site or a rejected business connection must not take down other VPNs.
pub type Observation = (IpAddr, bool);
#[derive(Default)]
pub struct Health {
    failed: BTreeSet<IpAddr>,
    since: Option<Instant>,
}
impl Health {
    pub fn failed(&mut self, (ip, ok): Observation) -> bool {
        if ok
            || self
                .since
                .is_some_and(|at| at.elapsed() > Duration::from_secs(30))
        {
            self.since = None;
            self.failed.clear();
        }
        if !ok {
            self.since.get_or_insert_with(Instant::now);
            self.failed.insert(ip);
        }
        self.failed.len() >= 3
    }
}

#[derive(Clone)]
struct Router {
    engine: Engine,
    names: Arc<Names>,
    rules: watch::Receiver<Policy>,
    link: watch::Receiver<Arc<Link>>,
    reports: mpsc::Sender<Observation>,
}

fn target(dst: SocketAddr) -> Option<Target> {
    Target::new(&dst.ip().to_string(), dst.port()).ok()
}

impl Router {
    fn discard_syn(&self, dst: SocketAddr) -> bool {
        if !self.rules.borrow().check_tcp_drop
            || (dst.port() == 53 && (dst.ip() == RESOLVER || !virtual_ip(dst.ip())))
        {
            return false;
        }
        {
            let link = self.link.borrow();
            if link.parked() || link.bypass.contains(&dst) {
                return false;
            }
        }
        self.flow_target(dst)
            .is_some_and(|target| self.engine.discard_egress_syn(&target))
    }

    // The engine logs VPN decisions itself. Only log a physical exit here,
    // after the final bypass check and actual socket attempt. Exclude control
    // traffic and DNS payloads from the application connection list.
    fn record_local(
        &self,
        start: Recording,
        dst: SocketAddr,
        transport: Transport,
        route: ConnectionRoute,
        result: pagalink_contracts::Result<()>,
    ) {
        if dst.port() == 53
            || (transport == Transport::Tcp && self.link.borrow().bypass.contains(&dst))
        {
            return;
        }
        let target = self
            .names
            .name(dst.ip())
            .map_or_else(|| dst.to_string(), |name| format!("{name}:{}", dst.port()));
        self.engine.connections().record(
            start,
            target,
            transport,
            DialPath { route, clash: None },
            result,
        );
    }

    fn original_route(&self, dst: SocketAddr) -> ConnectionRoute {
        if let IpAddr::V4(ip) = dst.ip()
            && self.rules.borrow().local.contains(ip)
        {
            ConnectionRoute::Local
        } else {
            ConnectionRoute::Original
        }
    }

    fn direct_allowed(&self, link: &Link, dst: SocketAddr, transport: Transport) -> bool {
        if link.parked() || virtual_ip(dst.ip()) {
            return false;
        }
        // A gateway's HTTPS bootstrap exception never grants a business
        // datagram permission to bypass the VPN at the same port.
        (transport == Transport::Tcp && link.bypass.contains(&dst))
            || target(dst).is_some_and(|t| {
                self.engine
                    .unclaimed_for(&t, transport, self.rules.borrow().clash)
            })
    }

    // Retain the transfer future (including partially written buffers) while
    // checking the exit. A socket bound to the wrong interface is closed,
    // never redialed. VPN streams have their own independent authorization.
    async fn relay_direct(
        &self,
        original: &Arc<Link>,
        route: Upstream,
        transfer: impl Future<Output = io::Result<(u64, u64)>>,
    ) -> io::Result<()> {
        let mut links = self.link.clone();
        let mut rules = self.rules.clone();
        let mut transfer = std::pin::pin!(transfer);
        loop {
            let link = links.borrow_and_update().clone();
            if !link.parked() {
                let interface = Upstream::ordinary(route.addr, &rules.borrow_and_update())
                    .and_then(|upstream| link.interface(upstream));
                if interface.is_none()
                    || interface != original.interface(route)
                    || !self.direct_allowed(&link, route.addr, Transport::Tcp)
                {
                    return Err(io::ErrorKind::NetworkUnreachable.into());
                }
            }
            tokio::select! {
                biased;
                changed = links.changed() => changed.map_err(io::Error::other)?,
                changed = rules.changed(), if !link.parked() => changed.map_err(io::Error::other)?,
                done = &mut transfer, if !link.parked() => return done.map(|_| ()),
            }
        }
    }

    async fn connect(
        &self,
        mut local: TcpStream,
        dst: SocketAddr,
        flows: &TcpFlows,
    ) -> io::Result<()> {
        let link = self.link.borrow().clone();
        let start = self.engine.connections().begin();
        let record = |route, result| self.record_local(start, dst, Transport::Tcp, route, result);
        if link.parked() {
            record(ConnectionRoute::Blocked, Err(Fault::Network));
            return Ok(());
        }
        if dst.port() == 53 && (dst.ip() == RESOLVER || !virtual_ip(dst.ip())) {
            return self.tcp_dns(local, dst).await;
        }
        if virtual_ip(dst.ip()) {
            // Do not reconnect a cached virtual IP to an unrelated public
            // address when the route or session has since been withdrawn.
            let Some(name) = self.names.name(dst.ip()) else {
                record(ConnectionRoute::ExpiredAddress, Err(Fault::NoRoute));
                return Ok(());
            };
            if !self.names.managed(&self.rules.borrow(), &name) {
                record(ConnectionRoute::ExpiredAddress, Err(Fault::NoRoute));
                return Ok(());
            }
            let Ok(t) = Target::new(&name, dst.port()) else {
                record(ConnectionRoute::Blocked, Err(Fault::InvalidTarget));
                return Ok(());
            };
            // Flow::opened already enforces the VPN dial deadline. A shorter
            // direct-connect timer would mask node errors and discard slow opens.
            if let Ok(flow) = self.engine.open_with_protocol(None, t).await {
                relay_vpn(flow, local, flows).await;
            }
            return Ok(());
        }
        if !link.bypass.contains(&dst)
            && let Some(t) = target(dst)
        {
            match self.engine.transparent_with_protocol(t).await {
                Ok(Some(flow)) => {
                    relay_vpn(flow, local, flows).await;
                    return Ok(());
                }
                Ok(None) => (),
                Err(_) => return Ok(()),
            }
        }
        if !self.direct_allowed(&link, dst, Transport::Tcp) {
            record(ConnectionRoute::Blocked, Err(Fault::AccessDenied));
            return Ok(());
        }
        let route = self.original_route(dst);
        let Some(upstream) = Upstream::ordinary(dst, &self.rules.borrow()) else {
            record(route, Err(Fault::Network));
            return Err(io::ErrorKind::NetworkUnreachable.into());
        };
        let direct = link.tcp(upstream).await;
        record(
            route,
            direct.as_ref().map(|_| ()).map_err(|e| {
                if e.kind() == io::ErrorKind::TimedOut {
                    Fault::Timeout
                } else {
                    Fault::Network
                }
            }),
        );
        if self.rules.borrow().all_traffic && !link.bypass.contains(&dst) {
            let reached = direct.is_ok()
                || direct
                    .as_ref()
                    .is_err_and(|error| error.kind() == io::ErrorKind::ConnectionRefused);
            let _ = self.reports.try_send((dst.ip(), reached));
        }
        let mut remote = direct?;
        self.relay_direct(&link, upstream, copy_bidirectional(&mut local, &mut remote))
            .await
    }

    fn upstream(&self, dst: SocketAddr, query: &[u8]) -> Option<Upstream> {
        let link = self.link.borrow();
        if link.parked() {
            return None;
        }
        if dst.port() == 53 {
            let (name, _, _) = dns::question(query)?;
            let gateway = self.rules.borrow().is_gateway(&name);
            // Only unmatched questions on our own resolver or gateway
            // bootstrap can reach this branch. A private IP grant covering
            // the original DNS server must not break unrelated lookups.
            if let Some(route) = link.dns_upstream(dst, &name, gateway) {
                return Some(route);
            }
        }
        // Port 53 cannot be a direct fallback for an owned DNS server IP.
        self.direct_allowed(&link, dst, Transport::Udp)
            .then(|| Upstream::ordinary(dst, &self.rules.borrow()))
            .flatten()
    }

    // DNS over TCP has a two-byte length prefix. Decide per question, since
    // private and public names can arrive on the very same TCP connection.
    async fn tcp_dns(&self, mut stream: TcpStream, dst: SocketAddr) -> io::Result<()> {
        loop {
            let buf = timeout(Duration::from_secs(30), read_dns(&mut stream)).await??;
            let local = self.names.answer(&self.rules.borrow(), &buf);
            let response = if let Some(reply) = local {
                reply
            } else {
                let Some((name, _, _)) = dns::question(&buf) else {
                    return Ok(());
                };
                if let Some(upstream) = self.upstream(dst, &buf) {
                    let link = self.link.borrow().clone();
                    let mut remote = link.tcp(upstream).await?;
                    write_dns(&mut remote, &buf).await?;
                    timeout(CONNECT, read_dns(&mut remote)).await??
                } else {
                    // A real resolver IP can itself be a VPN TCP/53 resource.
                    // Keep managed names and gateway bootstrap above, and never
                    // fall back to a direct connection if VPN selection fails.
                    if virtual_ip(dst.ip()) || self.rules.borrow().is_gateway(&name) {
                        return Ok(());
                    }
                    let Some(target) = target(dst) else {
                        return Ok(());
                    };
                    let Ok(flow) = self.engine.open(None, target).await else {
                        return Ok(());
                    };
                    let (mut client, peer) = tokio::io::duplex(8192);
                    let exchange = async {
                        write_dns(&mut client, &buf).await?;
                        read_dns(&mut client).await
                    };
                    tokio::select! {
                        result = timeout(CONNECT, exchange) => result??,
                        _ = flow.relay(peer) => return Ok(()),
                    }
                }
            };
            write_dns(&mut stream, &response).await?;
        }
    }

    async fn tcp_loop(&self, mut listener: TcpListener, flows: Arc<TcpFlows>) -> io::Result<()> {
        let mut running = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                Some(result)=running.join_next()=>result.map_err(io::Error::other)?,
                item=listener.next()=>{
                    let Some((conn,_,dst)) = item else {return Err(io::ErrorKind::BrokenPipe.into())};
                    let router=self.clone();
                    let flows=flows.clone();
                    running.spawn(async move {
                        let _ = router.connect(conn,dst,&flows).await;
                    });
                },
            }
        }
    }

    /// A virtual address is meaningful only while its original name is still
    /// managed. Never use the synthetic IP as a destination on any socket.
    fn flow_target(&self, dst: SocketAddr) -> Option<Target> {
        if !virtual_ip(dst.ip()) {
            return target(dst);
        }
        let name = self.names.name(dst.ip())?;
        if !self.names.managed(&self.rules.borrow(), &name) {
            return None;
        }
        Target::new(&name, dst.port()).ok()
    }

    fn udp_direct_allowed(&self, dst: SocketAddr, route: Upstream) -> bool {
        let link = self.link.borrow();
        !link.parked()
            && (route.system_dns
                || (self.direct_allowed(&link, dst, Transport::Udp)
                    && Upstream::ordinary(dst, &self.rules.borrow()) == Some(route)))
    }

    // An unrelated VPN changing its ACLs or gateway addresses must not
    // terminate a live association. Session IPC revalidates its own grants.
    fn keep_udp(&self, (_, dst, upstream): UdpKey, original: &Link) -> bool {
        let link = self.link.borrow();
        if dst.port() == 53
            || link.parked()
            || link.tunnel != original.tunnel
            || link.router != original.router
            || link.v4 != original.v4
            || link.v6 != original.v6
        {
            return false;
        }
        drop(link);
        match upstream {
            Some(route) => self.udp_direct_allowed(dst, route),
            None => self
                .flow_target(dst)
                .is_some_and(|t| !self.engine.unclaimed(&t)),
        }
    }

    async fn udp_peer(
        &self,
        key @ (_, dst, upstream): UdpKey,
        start: Recording,
        mut incoming: mpsc::Receiver<Vec<u8>>,
        replies: mpsc::Sender<Reply>,
        admission: OwnedSemaphorePermit,
    ) -> bool {
        let record = |route, result| self.record_local(start, dst, Transport::Udp, route, result);
        let id = tokio::task::id();
        let reply = |bytes: &[u8]| {
            if bytes.len() <= udp_payload_limit(dst) {
                let _ = replies.try_send((key, id, bytes.to_vec()));
            } else if dst.port() == 53
                && let Some(truncated) = dns::truncated_reply(bytes)
            {
                let _ = replies.try_send((key, id, truncated));
            }
        };
        let idle = Duration::from_secs(if dst.port() == 53 { 10 } else { 60 });
        let link = self.link.borrow().clone();
        if link.parked() {
            return false;
        }
        if let Some(route) = upstream {
            if !self.udp_direct_allowed(dst, route) {
                record(ConnectionRoute::Blocked, Err(Fault::AccessDenied));
                return false;
            }
            let opened = link.udp(route).await;
            record(
                self.original_route(dst),
                opened.as_ref().map(|_| ()).map_err(|_| Fault::Network),
            );
            let Ok(socket) = opened else { return false };
            let mut response = vec![0u8; MTU + 64];
            loop {
                tokio::select! {
                    msg = incoming.recv() => {
                        let Some(msg) = msg else { break };
                        if !self.udp_direct_allowed(dst, route) || socket.send(&msg).await.is_err() { break; }
                    }
                    result = socket.recv(&mut response) => match result {
                        Ok(n) => reply(&response[..n]),
                        Err(_) => break,
                    },
                    _ = sleep(idle) => break,
                }
            }
        } else {
            let Some(t) = self.flow_target(dst) else {
                record(ConnectionRoute::ExpiredAddress, Err(Fault::NoRoute));
                return false;
            };
            let mut flow = match self.engine.transparent_udp(t).await {
                Ok(Some(flow)) => flow,
                Ok(None) => {
                    record(ConnectionRoute::Unmatched, Err(Fault::NoRoute));
                    return false;
                }
                Err(_) => return false, // the engine recorded the exact refusal
            };
            if self.names.profile == MemoryProfile::Desktop {
                drop(admission);
            }
            let (send, mut receive) = flow.split();
            // A full upload window must not block consuming replies (and
            // vice versa). Activity in either direction keeps the peer alive.
            let active = tokio::sync::Notify::new();
            let upload = async {
                while let Some(msg) = incoming.recv().await {
                    if send.send(msg).await.is_err() {
                        break;
                    }
                    active.notify_one();
                }
            };
            let download = async {
                while let Ok(data) = receive.recv().await {
                    reply(&data);
                    active.notify_one();
                }
            };
            let expired = async { while timeout(idle, active.notified()).await.is_ok() {} };
            tokio::select! {
                _ = upload => {},
                _ = download => {},
                _ = expired => {},
            }
        }
        true
    }

    async fn udp_loop(&self, socket: VirtualUdp) -> io::Result<()> {
        let (mut input, mut output) = socket.split();
        let limits = self.names.profile.limits();
        let (reply, mut rx) = mpsc::channel::<Reply>(limits.packets / 4);
        // Count pending opens and physical sockets. Managed desktop flows
        // release the permit only once the owning session has accepted them.
        let admissions = Arc::new(Semaphore::new(limits.max_udp_flows));
        let mut tasks = JoinSet::new();
        let mut peers = HashMap::<UdpKey, UdpPeer>::new();
        // QUIC retries may send many datagrams for one refused association.
        let mut denied = HashMap::<FlowKey, (Recording, Instant)>::new();
        let mut links = self.link.clone();
        let mut rules = self.rules.clone();
        let mut original = links.borrow_and_update().clone();
        loop {
            tokio::select! {
                changed = async { tokio::select! {
                    update = rules.changed() => update,
                    update = links.changed() => update,
                }} => {
                    changed.map_err(io::Error::other)?;
                    let next = links.borrow_and_update().clone();
                    rules.mark_unchanged();
                    peers.retain(|key, peer| {
                        if self.keep_udp(*key, &original) { return true; }
                        peer.task.abort();
                        false
                    });
                    original = next;
                    denied.clear();
                }
                request=input.next()=>{
                    let Some((buf,src,dst))=request else {return Err(io::ErrorKind::BrokenPipe.into())};
                    if links.has_changed().unwrap_or(true) || rules.has_changed().unwrap_or(true) {continue;}
                    if self.link.borrow().parked() {continue;}
                    let resolver = dst.port() == 53 && (dst.ip() == RESOLVER || !virtual_ip(dst.ip()));
                    if resolver {
                        let local = self.names.answer(&self.rules.borrow(),&buf);
                        if let Some(answer)=local {
                            output.send((answer,dst,src)).await?;
                            continue;
                        }
                        if dns::question(&buf).is_none() {continue;}
                    }
                    let upstream = self.upstream(dst,&buf);
                    if resolver && upstream.is_none() && (dst.ip() == RESOLVER ||
                        dns::question(&buf).is_some_and(|(name,_,_)| self.rules.borrow().is_gateway(&name))) {
                        continue;
                    }
                    let key=(src,dst,upstream);
                    if let Some(peer)=peers.get(&key) {
                        let _=peer.queue.try_send(buf);
                        continue;
                    }
                    let start = self.engine.connections().begin();
                    if upstream.is_none() && denied.get(&(src, dst)).is_some_and(|(period, at)|
                        *period == start && at.elapsed() < Duration::from_secs(2)) {
                        continue;
                    }
                    let Ok(admission) = admissions.clone().try_acquire_owned() else {
                        self.record_local(start, dst, Transport::Udp, ConnectionRoute::Blocked, Err(Fault::Busy));
                        continue;
                    };
                    let (tx,incoming)=mpsc::channel(limits.udp_queue);
                    let _=tx.try_send(buf);
                    let replies=reply.clone();
                    let router = self.clone();
                    let task = tasks.spawn(async move {
                        let opened = router.udp_peer(key, start, incoming, replies, admission).await;
                        (key, start, opened)
                    });
                    peers.insert(key, UdpPeer { queue: tx, task });
                },
                Some((key @ (src, dst, upstream), id, bytes))=rx.recv()=>{
                    // Discard late replies from retired peers, even after
                    // the same address tuple has been reused.
                    if !links.has_changed().unwrap_or(true) && !rules.has_changed().unwrap_or(true)
                        && peers.get(&key).is_some_and(|peer| peer.task.id() == id)
                        && upstream.is_none_or(|route| self.udp_direct_allowed(dst, route))
                    {
                        output.send((bytes,dst,src)).await?;
                    }
                }
                Some(result)=tasks.join_next_with_id()=>{
                    let (id, (key, start, opened)) = match result {
                        Ok(value) => value,
                        Err(e) if e.is_cancelled() => continue,
                        Err(e) => return Err(io::Error::other(e)),
                    };
                    if !peers.get(&key).is_some_and(|peer| peer.task.id() == id) {continue;}
                    peers.remove(&key);
                    if !opened && key.2.is_none() {
                        if denied.len() >= limits.max_udp_flows { denied.clear(); }
                        denied.insert((key.0, key.1), (start, Instant::now()));
                    }
                }
            }
        }
    }
}

fn udp_payload_limit(dst: SocketAddr) -> usize {
    MTU - 8 - if dst.is_ipv4() { 20 } else { 40 }
}

async fn read_dns(rd: &mut (impl tokio::io::AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let size = rd.read_u16().await? as usize;
    if !(12..=65535).contains(&size) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut buf = vec![0; size];
    rd.read_exact(&mut buf).await?;
    Ok(buf)
}
async fn write_dns(wr: &mut (impl tokio::io::AsyncWrite + Unpin), buf: &[u8]) -> io::Result<()> {
    wr.write_u16(buf.len() as u16).await?;
    wr.write_all(buf).await
}

// Only unfragmented TCP/UDP can be carried by these routes. Do not
// pass a fragment or a truncated datagram to the UDP stream: the stack
// can otherwise signal EOF and stop forwarding for every session.
fn accepts(packet: &[u8]) -> bool {
    let (header, proto) = match packet.first().map(|b| b >> 4) {
        Some(4) if packet.len() >= 20 => {
            let len = usize::from(packet[0] & 0xf) * 4;
            if len < 20
                || len > packet.len()
                || usize::from(u16::from_be_bytes([packet[2], packet[3]])) != packet.len()
                || u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0
            {
                return false;
            }
            (len, packet[9])
        }
        Some(6)
            if packet.len() >= 40
                && usize::from(u16::from_be_bytes([packet[4], packet[5]])) + 40 == packet.len() =>
        {
            (40, packet[6])
        }
        _ => return false,
    };
    let data = &packet[header..];
    match proto {
        6 if data.len() >= 20 => (20..=data.len()).contains(&(usize::from(data[12] >> 4) * 4)),
        17 if data.len() >= 8 => usize::from(u16::from_be_bytes([data[4], data[5]])) == data.len(),
        _ => false,
    }
}

#[test]
fn admit_tcp_once_per_flow_before_stack_allocation() {
    let key: FlowKey = (
        "198.19.0.1:32769".parse().unwrap(),
        "192.0.2.1:443".parse().unwrap(),
    );
    for profile in [MemoryProfile::Desktop, MemoryProfile::MobileLowMem] {
        let flows = Arc::new(TcpFlows(Default::default(), profile));
        let first = flows.admit(key).unwrap();
        assert!(flows.admit(key).is_none());
        let mut live = Vec::new();
        for n in 1..profile.limits().max_tcp_flows {
            live.push(
                flows
                    .admit((SocketAddr::new(key.0.ip(), n as u16), key.1))
                    .unwrap(),
            );
        }
        let more = (SocketAddr::new(key.0.ip(), 60000), key.1);
        assert!(flows.admit(more).is_none());
        flows.managed(key);
        assert!(flows.admit(key).is_none());
        assert_eq!(
            flows.admit(more).is_some(),
            profile == MemoryProfile::Desktop
        );
        drop(first);
        assert!(flows.admit(key).is_some());
        assert!(flows.admit(more).is_some());
    }
    assert_eq!(udp_payload_limit(key.0), 1372);
    assert_eq!(
        udp_payload_limit("[2001:db8::1]:443".parse().unwrap()),
        1352
    );
}
#[test]
fn fallback_requires_multiple_distinct_unreachable_destinations() {
    let mut health = Health::default();
    let ip = |n| IpAddr::from([192, 0, 2, n]);
    for _ in 0..6 {
        assert!(!health.failed((ip(1), false)));
    }
    assert!(!health.failed((ip(2), false)));
    assert!(!health.failed((ip(3), true)));
    assert!(!health.failed((ip(4), false)));
    assert!(!health.failed((ip(5), false)));
    assert!(health.failed((ip(6), false)));
}

#[test]
fn same_tunnel_cannot_be_its_own_original_exit() {
    let link = Link {
        v4: NonZeroU32::new(8),
        tunnel: NonZeroU32::new(8),
        ..Link::default()
    };
    assert_eq!(
        link.check_bindings().unwrap_err().kind(),
        io::ErrorKind::NetworkUnreachable
    );
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn scoped_v4_v6_sockets_can_exchange_tcp_and_udp_on_the_original_link() {
    // Use the actual Darwin socket options but scope them to the loopback
    // device. The documentation addresses are only inputs to bind(), never
    // passed to connect(). No system routes or interface settings change.
    let index = NonZeroU32::new(nix::net::if_::if_nametoindex("lo0").unwrap());
    let link = Link {
        v4: index,
        v6: index,
        ..Link::default()
    };
    link.check_bindings().unwrap();
    for (local, address) in [
        ("127.0.0.1:0", "192.0.2.2:443"),
        ("[::1]:0", "[2001:db8::2]:443"),
    ] {
        let dst: SocketAddr = address.parse().unwrap();
        let listener = tokio::net::TcpListener::bind(local).await.unwrap();
        let socket = if dst.is_ipv4() {
            TcpSocket::new_v4()
        } else {
            TcpSocket::new_v6()
        }
        .unwrap();
        link.bind(SockRef::from(&socket), dst.into()).unwrap();
        let udp_peer = UdpSocket::bind(local).await.unwrap();
        let udp = UdpSocket::bind(if dst.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })
            .await
            .unwrap();
        link.bind(SockRef::from(&udp), dst.into()).unwrap();
        timeout(Duration::from_secs(2), async {
            let mut client = socket
                .connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            client.write_all(b"tcp").await.unwrap();
            let mut buf = [0; 3];
            peer.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"tcp");
            udp.connect(udp_peer.local_addr().unwrap()).await.unwrap();
            udp.send(b"udp").await.unwrap();
            let (len, src) = udp_peer.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..len], b"udp");
            udp_peer.send_to(b"ack", src).await.unwrap();
            let n = udp.recv(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"ack");
        })
        .await
        .unwrap();
    }
}

#[test]
fn ipv6_accepts_tcp_udp_and_rejects_fragments_or_truncated_headers() {
    let mut packet = [0u8; 60];
    packet[0] = 0x60;
    packet[5] = 20;
    packet[6] = 6;
    packet[52] = 0x50;
    assert!(accepts(&packet));
    packet[52] = 0x60;
    assert!(!accepts(&packet));
    packet[6] = 17;
    packet[45] = 20;
    assert!(accepts(&packet));
    assert!(!accepts(&packet[..59]));
    packet[6] = 44;
    assert!(!accepts(&packet));
}

#[test]
fn gateway_dns_exception_only_covers_the_original_resolver() {
    let link = Link {
        dns: dns::resolvers(
            "resolver #1\n nameserver[0] : 192.0.2.1\nresolver #2\n domain : corp.test\n nameserver[0] : 10.0.0.53\n if_index : 9 (en9)\nresolver #3\n domain : vpn.corp.test\n nameserver[0] : 198.19.0.2",
        ),
        ..Link::default()
    };
    let host = "vpn.corp.test";
    let os = "10.0.0.53:53".parse().unwrap();
    let selected = link
        .dns_upstream((RESOLVER, 53).into(), host, true)
        .unwrap();
    assert_eq!(selected.addr, os);
    assert_eq!(selected.interface.unwrap().get(), 9);
    assert!(link.dns_upstream(os, host, true).is_some());
    assert!(link.dns_upstream(os, "git.corp.test", false).is_none());
    assert!(
        link.dns_upstream("192.0.2.1:53".parse().unwrap(), host, true)
            .is_none()
    );
}

pub async fn run(
    device: impl PacketDevice,
    engine: Engine,
    rules: watch::Receiver<Policy>,
    link: watch::Receiver<Arc<Link>>,
    reports: mpsc::Sender<Observation>,
    names: Arc<Names>,
) -> io::Result<()> {
    let profile = names.profile;
    let limits = profile.limits();
    let flows = Arc::new(TcpFlows(Default::default(), profile));
    let router = Router {
        engine,
        names,
        rules,
        link,
        reports,
    };
    let admission = router.clone();
    let pending = flows.clone();
    let (stack, runner, udp, tcp) = StackBuilder::default()
        .mtu(MTU)
        .stack_buffer_size(limits.packets)
        .udp_buffer_size(limits.max_udp_flows)
        .tcp_buffer_size(limits.max_tcp_flows)
        .tcp_recv_buffer_size(limits.tcp_window)
        .tcp_send_buffer_size(limits.tcp_window)
        .tcp_stream_buffer_size(limits.tcp_staging)
        .tcp_admission(move |src, dst| {
            let permit = pending.admit((src, dst))?;
            (!admission.discard_syn(dst)).then_some(permit)
        })
        .enable_udp(true)
        .enable_tcp(true)
        .build()?;
    let (mut sink, stream) = stack.split();
    let (Some(runner), Some(udp), Some(tcp)) = (runner, udp, tcp) else {
        return Err(io::ErrorKind::Unsupported.into());
    };
    let inbound = async {
        loop {
            let batch = device.read_batch().await?;
            if batch.len() > BATCH {
                return Err(io::ErrorKind::InvalidData.into());
            }
            for packet in batch {
                if packet.len() <= MTU && accepts(&packet) {
                    sink.feed(packet).await?;
                }
            }
            sink.flush().await?;
        }
    };
    let outbound = async {
        let mut available = stream.ready_chunks(BATCH);
        while let Some(chunk) = available.next().await {
            let packets = chunk.into_iter().collect::<io::Result<Vec<_>>>()?;
            device.write_batch(&packets).await?;
        }
        Err(io::ErrorKind::BrokenPipe.into())
    };
    tokio::select! {
        result=runner=>result,
        result=inbound=>result,
        result=outbound=>result,
        result=router.tcp_loop(tcp,flows)=>result,
        result=router.udp_loop(udp)=>result,
    }
}
