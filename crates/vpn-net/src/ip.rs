//! An IPv4 stack per SSL VPN session. Only packets leave this module.
//! The OS socket APIs are never used for a business destination or its DNS.
use super::http::Socket;
use async_trait::async_trait;
use ipnet::Ipv4Net;
use pagalink_contracts::{
    wire::{MAX_RESOURCES, SessionId},
    *,
};
use pagalink_transport::{
    Tcp, Tunnel,
    dns::{Answer, Cache, Resolved, packet},
};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncWriteExt, ReadHalf},
    sync::{mpsc, watch},
    task::JoinHandle,
    time::{Instant, timeout},
};
use ts_netstack_smoltcp::{
    CreateSocket, HasChannel, Netstack, WakingPipe, WakingPipeDev,
    netcore::{Channel as Stack, Config, NetstackControl, smoltcp::phy::Medium},
};

#[derive(Clone)]
pub struct Policy {
    pub address: Ipv4Addr,
    pub mtu: usize,
    pub include: Vec<Ipv4Net>,
    pub exclude: Vec<Ipv4Net>,
    pub dns: Vec<Ipv4Addr>,
    pub domains: Vec<Pattern>,
}

pub fn network(address: &str, mask: &str) -> Result<Ipv4Net> {
    let ip = address
        .trim()
        .parse::<Ipv4Addr>()
        .map_err(|_| Fault::ResourceResponse)?;
    let mask = mask.trim();
    let prefix = if let Ok(mask) = mask.parse::<Ipv4Addr>() {
        let bits = u32::from(mask);
        if bits.leading_ones() + bits.trailing_zeros() != 32 {
            return Err(Fault::ResourceResponse);
        }
        bits.leading_ones() as u8
    } else {
        mask.parse::<u8>().map_err(|_| Fault::ResourceResponse)?
    };
    Ok(Ipv4Net::new(ip, prefix)
        .map_err(|_| Fault::ResourceResponse)?
        .trunc())
}

fn usable(ip: Ipv4Addr) -> bool {
    packet::usable(ip) && !ip.octets().starts_with(&[198, 19]) && !ip.is_link_local()
}

fn resource(pattern: Pattern, channel: Channel) -> Resource {
    Resource {
        pattern,
        first: 1,
        last: u16::MAX,
        channel,
    }
}

impl Policy {
    pub fn new(address: Ipv4Addr, mtu: usize) -> Result<Self> {
        if !usable(address) || !(576..=1500).contains(&mtu) {
            return Err(Fault::TunnelSetup);
        }
        Ok(Self {
            address,
            mtu,
            include: vec![],
            exclude: vec![],
            dns: vec![],
            domains: vec![],
        })
    }
    fn excluded(&self, ip: Ipv4Addr) -> bool {
        self.exclude.iter().any(|net| net.contains(&ip))
    }
    fn publish(&self, manual: &[Resource]) -> Result<Vec<Resource>> {
        if self.include.len() + self.exclude.len() + self.domains.len() > MAX_RESOURCES
            || self.dns.len() > 32
        {
            return Err(Fault::ResourceResponse);
        }
        // Subtract exclusions before publishing. Never advertise a default
        // route, the virtual address pool, this session's own address, or
        // reserved ranges. A full tunnel requires explicit local selectors.
        let mut exclusions: Vec<(u32, u32)> = self
            .exclude
            .iter()
            .map(|n| (n.network().into(), n.broadcast().into()))
            .collect();
        for net in [
            "0.0.0.0/8",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "198.19.0.0/16",
            "224.0.0.0/3",
        ] {
            let net = net.parse::<Ipv4Net>().unwrap();
            exclusions.push((net.network().into(), net.broadcast().into()));
        }
        exclusions.push((self.address.into(), self.address.into()));
        exclusions.sort_unstable();
        let mut grants = vec![];
        for net in &self.include {
            if net.prefix_len() < 4 {
                continue;
            }
            let mut lo = u32::from(net.network());
            let hi = u32::from(net.broadcast());
            let mut add = |a: u32, b: u32| -> Result<()> {
                if grants.len() >= MAX_RESOURCES {
                    return Err(Fault::ResourceResponse);
                }
                let pat = if a == u32::from(net.network()) && b == hi {
                    Pattern::Network(*net)
                } else {
                    Pattern::Range(a.into(), b.into())
                };
                grants.push(resource(pat, Channel::GatewayRoute));
                Ok(())
            };
            for &(start, end) in &exclusions {
                if start > hi || lo > hi {
                    break;
                }
                if end < lo {
                    continue;
                }
                if start > lo {
                    add(lo, start - 1)?;
                }
                lo = end.saturating_add(1);
            }
            if lo <= hi && lo != u32::MAX {
                add(lo, hi)?;
            }
        }
        let dns = self.dns.iter().any(|&a| usable(a) && !self.excluded(a));
        if dns {
            grants.extend(
                self.domains
                    .iter()
                    .filter(|p| p.interval().is_none())
                    .cloned()
                    .map(|p| resource(p, Channel::GatewayDns)),
            );
        }
        for rule in manual {
            if !rule.manual() {
                return Err(Fault::InvalidTarget);
            }
            if rule.dns_only() {
                if dns {
                    grants.push(rule.clone());
                }
            } else if let Some((a,b))=rule.pattern.interval() &&
                // A default (including split defaults) must not take over
                // unrelated traffic. Permit an explicit selector only inside
                // the wide grant, and keep negative entries authoritative.
                (self.include.is_empty() || self.include.iter().any(|n|n.prefix_len()<4 && n.contains(&a)&&n.contains(&b))) &&
                !exclusions.iter().any(|&(lo,hi)|lo<=u32::from(b) && u32::from(a)<=hi)
            {
                grants.push(rule.clone());
            }
        }
        if grants.len() > MAX_RESOURCES {
            return Err(Fault::ResourceResponse);
        }
        Ok(grants)
    }
}

pub enum Inbound {
    Ip(Vec<u8>),
    Respond(Vec<u8>),
    Ignore,
}

/// read_frame runs to completion, even while packets are being written.
#[async_trait]
pub trait Framing: Send + Sync + 'static {
    async fn read_frame(&self, stream: &mut ReadHalf<Socket>) -> Result<Inbound>;
    fn encapsulate(&self, ip: &[u8]) -> Vec<u8>;
    fn interval(&self) -> Duration;
    fn lifetime(&self) -> Option<Duration> {
        None
    }
    fn heartbeat(&self, sequence: u8) -> Vec<u8>;
    fn close(&self) -> Vec<u8>;
}

#[async_trait]
pub trait Lease: Send {
    async fn refresh(&mut self) -> Result<Policy>;
    async fn logout(&mut self);
}

fn packet_for(ip: &[u8], address: Ipv4Addr, offset: usize, mtu: usize) -> bool {
    ip.len() >= 20
        && ip.len() <= mtu
        && ip[0] >> 4 == 4
        && ip[0] & 15 >= 5
        && usize::from(ip[0] & 15) * 4 <= ip.len()
        && usize::from(u16::from_be_bytes([ip[2], ip[3]])) == ip.len()
        && ip[offset..offset + 4] == address.octets()
}

async fn bridge(
    socket: Socket,
    framing: impl Framing,
    pipe: WakingPipe,
    addr: Ipv4Addr,
    mtu: usize,
    mut quit: watch::Receiver<bool>,
) -> Result<()> {
    let (mut reader, mut writer) = tokio::io::split(socket);
    let (control, mut response) = mpsc::channel(8);
    let WakingPipe { tx, mut rx } = pipe;
    let interval = framing
        .interval()
        .clamp(Duration::from_secs(2), Duration::from_secs(60));
    let incoming = async {
        loop {
            match timeout(interval * 4, framing.read_frame(&mut reader))
                .await
                .map_err(|_| Fault::Timeout)??
            {
                Inbound::Ip(ip) if packet_for(&ip, addr, 16, mtu) => tx.send_async(&ip).await,
                Inbound::Respond(frame) => control.send(frame).await.map_err(|_| Fault::Network)?,
                _ => {}
            }
        }
        #[allow(unreachable_code)]
        Ok::<(), Fault>(())
    };
    let outgoing = async {
        let mut tick = tokio::time::interval_at(Instant::now() + interval, interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut seq = 0_u8;
        loop {
            let frame = tokio::select! {
                biased;
                _=quit.changed()=>{
                    writer.write_all(&framing.close()).await?;
                    writer.shutdown().await?;
                    return Ok(());
                }
                response=response.recv()=>response.ok_or(Fault::Network)?,
                _=tick.tick()=>{seq=seq.wrapping_add(1);framing.heartbeat(seq)}
                packet=rx.recv_async()=>{
                    let packet=packet.ok_or(Fault::Network)?;
                    if !packet_for(&packet,addr,12,mtu){return Err(Fault::Protocol);}
                    framing.encapsulate(&packet)
                }
            };
            timeout(Duration::from_secs(12), async {
                writer.write_all(&frame).await?;
                writer.flush().await
            })
            .await
            .map_err(|_| Fault::Timeout)??;
        }
    };
    let expiry = async {
        match framing.lifetime() {
            Some(limit) => tokio::time::sleep(limit).await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {res=incoming=>res,res=outgoing=>res,_=expiry=>Err(Fault::Reauthenticate)}
}

struct Rules {
    policy: Policy,
    manual: Vec<Resource>,
    active: Arc<Vec<Resource>>,
    revision: u64,
}
struct Session {
    stack: Stack,
    local: Ipv4Addr,
    port: AtomicU16,
    state: Mutex<Rules>,
    dns: Mutex<Cache>,
    lease: tokio::sync::Mutex<Option<Box<dyn Lease>>>,
    quit: watch::Sender<bool>,
    failure: watch::Receiver<Option<Fault>>,
    runner: JoinHandle<()>,
    pump: JoinHandle<()>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.runner.abort();
        self.pump.abort();
    }
}

pub async fn start(
    id: SessionId,
    policy: Policy,
    socket: Socket,
    framing: impl Framing,
    lease: Option<Box<dyn Lease>>,
) -> Result<Arc<dyn Tunnel>> {
    let local = policy.address;
    let mtu = policy.mtu;
    policy.publish(&[])?;
    let (pipe, remote) = WakingPipe::bounded(256);
    let device = WakingPipeDev {
        pipe,
        medium: Medium::Ip,
        mtu,
    };
    let stack = Netstack::new(
        device,
        Config {
            mtu,
            loopback: false,
            command_channel_capacity: Some(256),
            tcp_buffer_size: 512 * 1024,
            tcp_timeout: Some(Duration::from_secs(120)),
            ..Default::default()
        },
    );
    let channel = stack.command_channel();
    let runner = stack.spawn_tokio();
    if channel.set_ips([IpAddr::V4(local)]).await.is_err() {
        runner.abort();
        return Err(Fault::TunnelSetup);
    }
    let (quit, stop) = watch::channel(false);
    let (failed, failure) = watch::channel(None);
    let pump = tokio::spawn(async move {
        let result = bridge(socket, framing, remote, local, mtu, stop).await;
        failed.send_replace(Some(result.err().unwrap_or(Fault::Cancelled)));
    });
    Ok(Arc::new(Session {
        stack: channel,
        local,
        port: AtomicU16::new(0),
        state: Mutex::new(Rules {
            policy,
            manual: vec![],
            active: Arc::default(),
            revision: 0,
        }),
        dns: Mutex::new(Cache::new(id)),
        lease: tokio::sync::Mutex::new(lease),
        quit,
        failure,
        runner,
        pump,
    }))
}

impl Session {
    fn local(&self) -> SocketAddr {
        (
            self.local,
            49152 + (self.port.fetch_add(1, Ordering::Relaxed) % 16384),
        )
            .into()
    }
    async fn lookup(&self, servers: &[Ipv4Addr], host: &str) -> Result<Answer> {
        for &server in servers.iter().take(4) {
            let (id, request) = packet::query(host)?;
            let dest = SocketAddr::from((server, 53));
            let query = async {
                let udp = self
                    .stack
                    .udp_bind(self.local())
                    .await
                    .map_err(|_| Fault::Dns)?;
                udp.send_to(dest, &request).await.map_err(|_| Fault::Dns)?;
                let (source, data) = udp.recv_from_bytes().await.map_err(|_| Fault::Dns)?;
                if source != dest || data.len() > 4096 {
                    return Err(Fault::Dns);
                }
                packet::parse(&data, id, host)
            };
            if let Ok(Ok(answer)) = timeout(Duration::from_secs(3), query).await {
                return Ok(answer);
            }
        }
        Err(Fault::Dns)
    }
}

#[async_trait]
impl Tunnel for Session {
    fn set_manual_routes(&self, routes: Vec<Resource>) -> Result<()> {
        if routes.len() > MAX_RESOURCES || !routes.iter().all(Resource::manual) {
            return Err(Fault::InvalidTarget);
        }
        self.state.lock().unwrap().manual = routes;
        Ok(())
    }
    async fn resources(&self) -> Result<Vec<Resource>> {
        let renew = self.state.lock().unwrap().revision != 0;
        let mut lease = self.lease.lock().await;
        let next = if renew && let Some(lease) = lease.as_mut() {
            Some(lease.refresh().await?)
        } else {
            None
        };
        let mut state = self.state.lock().unwrap();
        if let Some(policy) = next {
            if policy.address != self.local || policy.mtu != state.policy.mtu {
                return Err(Fault::Reauthenticate);
            }
            state.policy = policy;
        }
        let grants = state.policy.publish(&state.manual)?;
        state.active = Arc::new(grants.clone());
        state.revision += 1;
        self.dns.lock().unwrap().replace(state.revision);
        Ok(grants)
    }
    async fn dial_tcp(&self, target: Target) -> Result<Tcp> {
        self.health().await?;
        let (revision, grants, servers) = {
            let s = self.state.lock().unwrap();
            let resolvers = s
                .policy
                .dns
                .iter()
                .copied()
                .filter(|&ip| usable(ip) && !s.policy.excluded(ip))
                .collect::<Vec<_>>();
            (s.revision, s.active.clone(), resolvers)
        };
        let allowed = |t: &Target| grants.iter().any(|r| r.allows(t));
        if !target.valid() || !allowed(&target) {
            return Err(Fault::AccessDenied);
        }
        let resolved = match target.host.parse::<Ipv4Addr>() {
            Ok(ip) => Resolved::literal(ip),
            Err(_) => {
                Cache::resolve(
                    &self.dns,
                    revision,
                    &target,
                    allowed,
                    self.lookup(&servers, &target.host),
                )
                .await?
            }
        };
        if !usable(resolved.ip) {
            return Err(Fault::AccessDenied);
        }
        if self.state.lock().unwrap().revision != revision {
            return Err(Fault::Stale);
        }
        let stream = timeout(
            Duration::from_secs(10),
            self.stack
                .tcp_connect(self.local(), (resolved.ip, target.port).into()),
        )
        .await
        .map_err(|_| Fault::Timeout)?
        .map_err(|_| Fault::Network)?;
        if self.state.lock().unwrap().revision != revision {
            return Err(Fault::Stale);
        }
        Ok(Tcp::new(stream, resolved.required))
    }
    async fn health(&self) -> Result<()> {
        if let Some(fault) = *self.failure.borrow() {
            return Err(fault);
        }
        if self.runner.is_finished() || self.pump.is_finished() {
            return Err(Fault::Network);
        }
        Ok(())
    }
    async fn closed(&self) -> Fault {
        let mut status = self.failure.clone();
        loop {
            if let Some(fault) = *status.borrow_and_update() {
                return fault;
            }
            if status.changed().await.is_err() {
                return Fault::Network;
            }
        }
    }
    async fn shutdown(&self) {
        self.quit.send_replace(true);
        let _ = timeout(Duration::from_millis(600), self.closed()).await;
        if let Some(mut lease) = self.lease.lock().await.take() {
            lease.logout().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wide_split_requires_explicit_subset_and_honors_exclusions() {
        let mut p = Policy::new("10.0.0.2".parse().unwrap(), 1400).unwrap();
        p.include.push(network("0.0.0.0", "1").unwrap());
        p.exclude.push(network("10.22.0.0", "16").unwrap());
        let routes = ["10.23.0.1", "10.22.0.1", "192.0.2.1"]
            .map(|ip| resource(Pattern::parse(ip).unwrap(), Channel::Manual));
        assert!(p.publish(&[]).unwrap().is_empty());
        assert_eq!(p.publish(&routes).unwrap(), &routes[..1]);
    }
    #[test]
    fn split_exclusion_beats_local_mappings_and_dns_is_not_a_tcp_route() {
        let mut p = Policy::new("10.0.0.2".parse().unwrap(), 1400).unwrap();
        p.include.push(network("10.0.0.0", "255.0.0.0").unwrap());
        p.exclude.push(network("10.1.0.0", "16").unwrap());
        p.dns.push("10.2.0.53".parse().unwrap());
        p.domains.extend(Pattern::dns_filter("example.test"));
        let manual = resource(Pattern::parse("10.1.1.5").unwrap(), Channel::Manual);
        let grants = p.publish(std::slice::from_ref(&manual)).unwrap();
        let has = |rules: &[Resource], host: &str| rules.iter().any(|r| r.pattern.matches(host));
        assert!(has(&grants, "10.3.0.1") && has(&grants, "db.example.test"));
        assert!(
            !has(&grants, "10.0.0.2") && !has(&grants, "10.1.1.5") && !has(&grants, "192.0.2.4")
        );
        assert!(
            grants
                .iter()
                .filter(|r| r.pattern.matches("db.example.test"))
                .all(Resource::dns_only)
        );
        p.include.clear();
        assert!(!has(&p.publish(&[manual]).unwrap(), "10.1.1.5"));
        assert!(network("10.1.2.3", "255.0.240.0").is_err());
    }
}
