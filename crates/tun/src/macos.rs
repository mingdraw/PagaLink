//! Connect to the manually installed, on-demand macOS network service.
//! IP packets stay in the unprivileged process. The control stream carries one
//! descriptor, its interface index, bounded route sets and resolver suffixes.
use crate::{
    Status,
    dns::{self, Policy, resolvers, virtual_ip},
    forward::{self, Link},
    split::{self, Plan},
};
use nix::{
    fcntl::{FcntlArg, FdFlag, fcntl},
    net::if_::{if_indextoname, if_nametoindex},
    sys::socket::{ControlMessageOwned, MsgFlags, recvmsg},
};
use pagalink_core::Engine;
use pagalink_transport::egress::default_name;
use std::{
    io::{self, IoSliceMut},
    num::NonZeroU32,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, Interest},
    net::{UnixDatagram, UnixStream, lookup_host},
    process::Command,
    sync::{mpsc, watch},
    time::{Instant, MissedTickBehavior, interval, sleep, timeout},
};

const SETUP: &str = "虚拟网卡配置失败，请检查其他 VPN 或代理的路由冲突";
const IO: &str = "虚拟网卡已停止，系统通道已关闭";
const NO_EXIT: &str = "未找到原有的系统出口，请检查网络后重试";
const DNS: &str = "无法设置 VPN 域名解析，已停止虚拟网卡";
const ROUTES: &str = "系统未能应用 VPN 分流路由，已停止虚拟网卡";
const FALLBACK: &str = "全流量转发检查未通过，已恢复普通网络的系统路由，仅接管 VPN 流量。";
const CONFLICT: &str = "198.19.0.0/16 与现有路由冲突，无法启用虚拟网卡";
const LIMIT: Duration = Duration::from_secs(8);

fn receive(stream: &UnixStream) -> io::Result<UnixDatagram> {
    let mut tag = [0u8; 1];
    let mut iov = [IoSliceMut::new(&mut tag)];
    let mut cmsg = nix::cmsg_space!([i32; 1]);
    let msg = recvmsg::<()>(
        stream.as_raw_fd(),
        &mut iov,
        Some(&mut cmsg),
        MsgFlags::MSG_DONTWAIT,
    )?;
    let mut fds = Vec::new();
    for item in msg.cmsgs()? {
        if let ControlMessageOwned::ScmRights(raw) = item {
            for fd in raw {
                // SAFETY: SCM_RIGHTS installed a new descriptor owned by this
                // process. We transfer it once, including on validation errors.
                fds.push(unsafe { OwnedFd::from_raw_fd(fd) });
            }
        }
    }
    if msg.bytes != 1 || tag[0] != b'T' || fds.len() != 1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let fd = fds.remove(0);
    fcntl(&fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
    let socket = std::os::unix::net::UnixDatagram::from(fd);
    socket.set_nonblocking(true)?;
    UnixDatagram::from_std(socket)
}

async fn output(path: &str, args: &[&str]) -> Option<String> {
    let r = timeout(
        Duration::from_secs(2),
        Command::new(path)
            .args(args)
            .env("LC_ALL", "C")
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    r.status
        .success()
        .then(|| String::from_utf8_lossy(&r.stdout).into_owned())
}
fn interface(table: &str) -> Option<NonZeroU32> {
    NonZeroU32::new(if_nametoindex(default_name(table)?).ok()?)
}
fn occupied(table: &str) -> bool {
    table
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter_map(split::destination)
        .any(|net| {
            net.prefix_len() >= 2
                && (net.contains(&split::VIRTUAL) || split::VIRTUAL.contains(&net))
        })
}
fn default_router(table: &str) -> Option<std::net::Ipv4Addr> {
    let name = default_name(table)?;
    table.lines().find_map(|line| {
        let mut row = line.split_whitespace();
        let (dst, gateway, flags, iface) = (row.next()?, row.next()?, row.next()?, row.next()?);
        (dst == "default"
            && iface == name
            && flags.contains('U')
            && !flags.contains(['I', 'R', 'B']))
        .then(|| gateway.parse().ok())
        .flatten()
    })
}
async fn original(policy: &Policy, before_setup: bool) -> Result<Link, &'static str> {
    let (table4, table6, dns) = tokio::join!(
        output("/usr/sbin/netstat", &["-rn", "-f", "inet"]),
        output("/usr/sbin/netstat", &["-rn", "-f", "inet6"]),
        output("/usr/sbin/scutil", &["--dns"])
    );
    let table4 = table4.ok_or(SETUP)?;
    if policy.collision || (before_setup && occupied(&table4)) {
        return Err(CONFLICT);
    }
    let v4 = interface(&table4);
    let v6 = interface(&table6.ok_or(SETUP)?);
    if v4.is_none() && v6.is_none() {
        return Err(NO_EXIT);
    }
    let dns = dns.ok_or(DNS)?;
    let mut link = Link {
        router: default_router(&table4),
        v4,
        v6,
        dns: resolvers(&dns),
        // Also protect scoped or custom-port servers that are not eligible
        // as fallback upstream resolvers.
        native_dns: dns
            .lines()
            .filter_map(|line| {
                let (key, value) = line.trim().split_once(':')?;
                if !key.starts_with("nameserver[") {
                    return None;
                }
                value.trim().split('%').next()?.parse().ok()
            })
            .filter(|ip| !virtual_ip(*ip))
            .collect(),
        ..Default::default()
    };
    // Some macOS versions expose the former default resolver only in
    // the interface-scoped section after a supplemental root is installed.
    if policy.clash
        && policy.all_traffic
        && !link.dns.iter().any(|r| r.matches(""))
        && let Some((_, scoped)) = dns.split_once("DNS configuration (for scoped queries)")
    {
        link.dns.extend(resolvers(scoped).into_iter().filter(|r| {
            r.matches("")
                && r.interface.is_some()
                && r.interface == if r.server.is_ipv4() { v4 } else { v6 }
        }));
    }
    let mut lookups = tokio::task::JoinSet::new();
    for (host, port) in policy.endpoints.iter().cloned() {
        let control = policy.controls.contains(&(host.clone(), port));
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            if control {
                link.controls.insert(ip);
            } else {
                link.bypass.insert((ip, port).into());
            }
        } else if control {
            // Keep the route exclusion lookup on the same physical DNS
            // path as registration. Never ask a managed suffix resolver.
            lookups.spawn_blocking(move || {
                pagalink_transport::egress::control_addresses(&format!("{host}:{port}"))
                    .map(|ips| (true, ips))
            });
        } else {
            lookups.spawn(async move {
                lookup_host((host, port)).await.map(|set| {
                    (
                        false,
                        set.filter(|a| !virtual_ip(a.ip())).collect::<Vec<_>>(),
                    )
                })
            });
        }
    }
    let _ = timeout(Duration::from_secs(3), async {
        while let Some(reply) = lookups.join_next().await {
            if let Ok(Ok((control, ips))) = reply {
                if control {
                    link.controls.extend(ips.into_iter().map(|s| s.ip()));
                } else {
                    link.bypass.extend(ips);
                }
            }
        }
    })
    .await;
    Ok(link)
}

async fn renew(tx: &watch::Sender<Arc<Link>>, policy: &Policy) -> Result<(), &'static str> {
    let mut next = original(policy, false).await?;
    next.tunnel = tx.borrow().tunnel;
    tx.send_if_modified(|prev| {
        if **prev == next {
            return false;
        }
        *prev = Arc::new(next);
        true
    });
    Ok(())
}

fn route_frame(plan: &Plan) -> Vec<u8> {
    let mut message = Vec::with_capacity(12 + 5 * plan.v4.len() + 17 * plan.v6.len());
    let command = if plan.full {
        u32::MAX - 2
    } else {
        u32::MAX - 1
    };
    message.extend_from_slice(&command.to_be_bytes());
    message.extend_from_slice(&(plan.v4.len() as u32).to_be_bytes());
    message.extend_from_slice(&(plan.v6.len() as u32).to_be_bytes());
    for net in &plan.v4 {
        message.extend_from_slice(&net.network().octets());
        message.push(net.prefix_len());
    }
    for net in &plan.v6 {
        message.extend_from_slice(&net.network().octets());
        message.push(net.prefix_len());
    }
    message
}
async fn publish(stream: &mut UnixStream, plan: &Plan) -> Result<(), &'static str> {
    let message = route_frame(plan);
    let reply = timeout(LIMIT, async {
        stream.write_all(&message).await?;
        stream.read_u8().await
    })
    .await;
    match reply {
        Ok(Ok(b'K')) => Ok(()),
        Ok(Ok(b'N')) => Err(ROUTES),
        _ => Err(IO),
    }
}

// These are routing-table queries for documentation addresses. No connection
// or DNS request to a third party is needed to check the interface scope.
async fn scoped_exit(index: Option<NonZeroU32>, tunnel: &str, v6: bool) -> bool {
    let Some(index) = index else {
        return true;
    };
    let Ok(iface) = if_indextoname(index.get()) else {
        return false;
    };
    let Ok(name) = iface.to_str() else {
        return false;
    };
    if name == tunnel || name == "lo0" {
        return false;
    }
    let (family, sample) = if v6 {
        ("-inet6", "2001:db8::1")
    } else {
        ("-inet", "192.0.2.1")
    };
    let Some(route) = output(
        "/sbin/route",
        &["-n", "get", family, "-ifscope", name, sample],
    )
    .await
    else {
        return false;
    };
    route.lines().any(|line| {
        line.trim()
            .strip_prefix("interface:")
            .is_some_and(|value| value.trim() == name)
    })
}
async fn original_exits(link: &Link, tunnel: &str) -> bool {
    if link.v4.is_none() && link.v6.is_none() {
        return false;
    }
    let (v4, v6) = tokio::join!(
        scoped_exit(link.v4, tunnel, false),
        scoped_exit(link.v6, tunnel, true)
    );
    v4 && v6 && link.check_bindings().is_ok()
}

// The helper owns all changes through its temporary store sessions. Dropping
// this channel on *any* failure also removes stale DNS and IP policy.
struct Installed {
    name: String,
    names: Arc<dns::Names>,
    plan: Plan,
    domains: Option<String>,
    fallback: bool,
}
impl Installed {
    async fn sync(
        &mut self,
        stream: &mut UnixStream,
        policy: &Policy,
        link: &Link,
        recheck: bool,
    ) -> Result<Status, &'static str> {
        if policy.collision {
            return Err(CONFLICT);
        }
        if !policy.all_traffic {
            self.fallback = false;
        }
        let split = Plan::new(policy, link, false)?;
        if policy.all_traffic && !self.fallback {
            if (self.plan.full || original_exits(link, &self.name).await)
                && (!policy.clash || link.dns.iter().any(|r| r.matches("")))
                && let Ok(all) = Plan::new(policy, link, true)
            {
                match self
                    .apply(stream, all, &policy.full_domains(), recheck)
                    .await
                {
                    Ok(()) if original_exits(link, &self.name).await => return Ok(Status::Full),
                    Ok(()) | Err(ROUTES) => (),
                    Err(DNS) if policy.clash => (),
                    Err(err) => return Err(err),
                }
            }
            self.fallback = true;
        }
        self.apply(stream, split, &policy.domains(), recheck)
            .await?;
        Ok(if self.fallback {
            Status::Fallback(FALLBACK)
        } else {
            Status::Running
        })
    }
    async fn apply(
        &mut self,
        stream: &mut UnixStream,
        plan: Plan,
        domains: &str,
        recheck: bool,
    ) -> Result<(), &'static str> {
        let changed = self.domains.as_deref() != Some(domains);
        let root = domains.starts_with('.');
        if root && !plan.full {
            return Err(DNS);
        }
        // Bootstrap the synthetic pool and the split suffixes first. Never
        // request root DNS before the helper acknowledges full capture.
        if root && self.domains.is_none() {
            let split = domains.strip_prefix(".\n").unwrap_or_default();
            update(stream, split).await?;
            self.domains = Some(split.to_owned());
        }
        if changed && !root {
            update(stream, domains).await?;
            self.names.set_full(false);
            self.domains = Some(domains.to_owned());
        }
        if plan != self.plan {
            publish(stream, &plan).await?;
        } else if !changed && !recheck {
            return Ok(());
        }
        // Record what the helper accepted before checking the kernel. A
        // failed full-mode check must still withdraw those exact prefixes.
        let previous = std::mem::replace(&mut self.plan, plan);
        if changed && root {
            self.names.set_full(true);
            // Keep the attempted state so fallback always withdraws root DNS.
            self.domains = Some(domains.to_owned());
            update(stream, domains).await?;
        }
        let mut error = ROUTES;
        timeout(Duration::from_secs(4), async {
            loop {
                let (table, table6, config) = tokio::join!(
                    output("/usr/sbin/netstat", &["-rn", "-f", "inet"]),
                    output("/usr/sbin/netstat", &["-rn", "-f", "inet6"]),
                    output("/usr/sbin/scutil", &["--dns"])
                );
                if !split::installed(
                    &table.ok_or(ROUTES)?,
                    &self.name,
                    &self.plan.v4,
                    &previous.v4,
                ) || !split::installed6(
                    &table6.ok_or(ROUTES)?,
                    &self.name,
                    &self.plan.v6,
                    &previous.v6,
                ) {
                    error = ROUTES;
                } else if !dns::installed(&config.ok_or(DNS)?, domains) {
                    error = DNS;
                } else {
                    return Ok(());
                }
                sleep(Duration::from_millis(150)).await;
            }
        })
        .await
        .map_err(|_| error)??;
        Ok(())
    }
}

async fn install(stream: &mut UnixStream, domains: &str) -> io::Result<()> {
    if domains.len() > 2 * 1024 * 1024 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    stream.write_u32(domains.len() as u32).await?;
    stream.write_all(domains.as_bytes()).await?;
    if stream.read_u8().await? != b'K' {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}
async fn update(stream: &mut UnixStream, domains: &str) -> Result<(), &'static str> {
    timeout(LIMIT, install(stream, domains))
        .await
        .map_err(|_| DNS)?
        .map_err(|_| DNS)
}

#[derive(Clone, Copy)]
pub(super) enum Power {
    Active,
    Sleeping,
    Waking(Instant),
}

#[derive(Default)]
struct Repair {
    wake: Option<Instant>,
    attempts: u8,
    fallback: bool,
    // Applications may retain an answer across a device replacement. Keep
    // its identity while still checking the current policy on every dial.
    names: Arc<dns::Names>,
}

impl Repair {
    // Only retry an already running, user-enabled tunnel after sleep. Never
    // retry a setup, peer identity, authorization or route collision error.
    fn delay(&mut self, state: Status, error: &str, wake: Instant) -> Option<Duration> {
        if !matches!(
            error,
            IO | NO_EXIT | DNS | ROUTES | crate::service::TEMPORARY
        ) || wake.elapsed() > Duration::from_secs(30)
        {
            return None;
        }
        match state {
            Status::Running | Status::Full => self.fallback = false,
            Status::Fallback(_) => self.fallback = true,
            Status::Recovering => {}
            _ => return None,
        }
        if self.wake != Some(wake) {
            self.wake = Some(wake);
            self.attempts = 0;
        }
        if self.attempts >= 3 {
            return None;
        }
        let delay = Duration::from_secs(1 << self.attempts);
        self.attempts += 1;
        Some(delay)
    }

    async fn wait(
        &mut self,
        status: &watch::Sender<Status>,
        power: &mut watch::Receiver<Power>,
        error: &'static str,
    ) -> Result<(), &'static str> {
        let state = *status.borrow();
        loop {
            let event = *power.borrow_and_update();
            match event {
                Power::Active => return Err(error),
                Power::Sleeping => {
                    status.send_replace(Status::Recovering);
                    power.changed().await.map_err(|_| IO)?;
                }
                Power::Waking(wake) => {
                    let delay = self.delay(state, error, wake).ok_or(error)?;
                    status.send_replace(Status::Recovering);
                    tokio::select! {
                        biased;
                        // Don't reacquire the device if another sleep arrived.
                        changed = power.changed() => changed.map_err(|_| IO)?,
                        _ = sleep(delay) => return Ok(()),
                    }
                }
            }
        }
    }
}

pub(super) async fn run(
    engine: Engine,
    policy: watch::Receiver<Policy>,
    status: &watch::Sender<Status>,
    retry_full: &tokio::sync::Notify,
    mut power: watch::Receiver<Power>,
) -> Result<(), &'static str> {
    let mut repair = Repair::default();
    loop {
        let mut connection = None;
        let result = tokio::select! {
            biased;
            _ = status.closed() => Ok(()),
            result = run_session(engine.clone(), policy.clone(), status, retry_full,
                &mut connection, &mut power, &repair) => result,
        };
        // Never overlap two devices. Wait for the helper to withdraw the
        // old DNS and routes before making a fresh connection.
        if let Some(stream) = connection
            && !release(stream, Duration::from_secs(2)).await
            && result.is_err()
        {
            return Err("无法确认旧虚拟网卡已释放，请检查组件后重新启用");
        }
        let Err(error) = result else { return Ok(()) };
        tokio::select! {
            biased;
            _ = status.closed() => return Ok(()),
            result = repair.wait(status, &mut power, error) => result?,
        }
    }
}

async fn release(mut stream: UnixStream, limit: Duration) -> bool {
    // The helper tears down DNS, routes and its own utun before closing its
    // end. A partially received setup response or update ACK can precede EOF.
    timeout(limit, async {
        // A dead control link can already have been shut down by the peer.
        let _ = stream.shutdown().await;
        let mut buf = [0u8; 16];
        loop {
            match stream.read(&mut buf).await {
                Ok(0) => return true,
                Ok(_) => continue,
                Err(error) => {
                    return matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::NotConnected
                    );
                }
            }
        }
    })
    .await
    .unwrap_or(false)
}

async fn run_session(
    engine: Engine,
    mut policy: watch::Receiver<Policy>,
    status: &watch::Sender<Status>,
    retry_full: &tokio::sync::Notify,
    connection: &mut Option<UnixStream>,
    power: &mut watch::Receiver<Power>,
    repair: &Repair,
) -> Result<(), &'static str> {
    let table = output("/usr/sbin/netstat", &["-rn", "-f", "inet"])
        .await
        .ok_or(SETUP)?;
    if policy.borrow().collision || occupied(&table) {
        return Err(CONFLICT);
    }
    let mut current = policy.borrow_and_update().clone();
    let mut link = original(&current, true).await?;
    let stream = connection.insert(crate::service::connect().await?);
    stream.write_u8(b'S').await.map_err(|_| SETUP)?;
    let device = timeout(
        LIMIT,
        stream.async_io(Interest::READABLE, || receive(stream)),
    )
    .await
    .map_err(|_| SETUP)?
    .map_err(|_| SETUP)?;
    let index = timeout(LIMIT, stream.read_u32())
        .await
        .map_err(|_| SETUP)?
        .map_err(|_| SETUP)?;
    let name = if_indextoname(index)
        .map_err(|_| SETUP)?
        .into_string()
        .map_err(|_| SETUP)?;
    if !name.starts_with("utun") {
        return Err(SETUP);
    }
    link.tunnel = NonZeroU32::new(index);
    let mut installed = Installed {
        name,
        names: repair.names.clone(),
        plan: Plan::default(),
        domains: None,
        fallback: repair.fallback,
    };
    let (tx, rx) = watch::channel(Arc::new(link));
    let (reports, mut observations) = mpsc::channel(64);
    let network = forward::run(
        device,
        engine,
        policy.clone(),
        rx,
        reports,
        repair.names.clone(),
    );
    let control = async {
        let link = tx.borrow().clone();
        status.send_replace(installed.sync(stream, &current, &link, true).await?);
        let mut health = forward::Health::default();
        let mut heartbeat = interval(Duration::from_secs(5));
        heartbeat.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut previous = None;
        let mut ticks = 0u8;
        loop {
            let sleeping = matches!(*power.borrow(), Power::Sleeping);
            tokio::select! {
                changed=power.changed()=>{
                    changed.map_err(|_|IO)?;
                    // Also park on a coalesced sleep/wake. This invalidates
                    // old UDP sockets even if the interface number is reused.
                    let event = *power.borrow_and_update();
                    let tunnel = tx.borrow().tunnel;
                    tx.send_replace(Arc::new(Link { tunnel, ..Link::default() }));
                    if matches!(event, Power::Waking(_)) {
                        stream.write_u32(u32::MAX).await.map_err(|_|IO)?;
                        current=policy.borrow_and_update().clone();
                        let mut next=original(&current,false).await?;
                        next.tunnel=tunnel;
                        if power.has_changed().map_err(|_|IO)? {continue;}
                        let checked = installed.sync(stream,&current,&next,true).await?;
                        if power.has_changed().map_err(|_|IO)? {continue;}
                        tx.send_replace(Arc::new(next));
                        status.send_replace(checked);
                        health=forward::Health::default();
                        while observations.try_recv().is_ok() {}
                        previous=None;
                        ticks=0;
                    }
                }
                changed=policy.changed(), if !sleeping=>{
                    changed.map_err(|_|IO)?;
                    let next=policy.borrow_and_update().clone();
                    if next.endpoints!=current.endpoints || next.controls!=current.controls || next.local != current.local {
                        renew(&tx,&next).await?;
                    }
                    let link = tx.borrow().clone();
                    status.send_replace(installed.sync(stream, &next, &link, false).await?);
                    health=forward::Health::default();
                    current=next;
                }
                Some(sample)=observations.recv(), if !sleeping=>{
                    if installed.plan.full && health.failed(sample) {
                        installed.fallback=true;
                        let link=tx.borrow().clone();
                        status.send_replace(installed.sync(stream,&current,&link,true).await?);
                    }
                }
                _=retry_full.notified(), if !sleeping=>{
                    if installed.fallback && current.all_traffic {
                        renew(&tx,&current).await?;
                        installed.fallback=false;
                        health=forward::Health::default();
                        let link=tx.borrow().clone();
                        status.send_replace(installed.sync(stream,&current,&link,true).await?);
                    }
                }
                _=heartbeat.tick()=>{
                    stream.write_u32(u32::MAX).await.map_err(|_|IO)?;
                    if sleeping { continue; }
                    let sample=tokio::task::spawn_blocking(pagalink_platform::Network::read).await.ok().flatten();
                    ticks=(ticks+1)%6;
                    if pagalink_platform::Network::changed(&mut previous,sample) || ticks==0 {
                        renew(&tx,&current).await?;
                        let link = tx.borrow().clone();
                        status.send_replace(installed.sync(stream,&current,&link,true).await?);
                    }
                }
                _=stream.read_u8()=>return Err(IO),
            }
        }
    };
    tokio::select! {
        _=network=>Err(IO),
        result=control=>result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sys::socket::{ControlMessage, sendmsg};
    use std::io::IoSlice;

    #[test]
    fn wake_repair_keeps_cached_addresses_but_not_withdrawn_permissions() {
        use pagalink_contracts::{Pattern, Protocol};
        let mut repair = Repair::default();
        let mut policy = Policy::default();
        policy.add_resource(Protocol::ATrust, &Pattern::parse("db.corp.test").unwrap());
        let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x02db\x04corp\x04test\x00\x00\x01\x00\x01";
        let first = repair.names.answer(&policy, query).unwrap();
        let wake = Instant::now();
        assert!(repair.delay(Status::Running, IO, wake).is_some());
        assert!(
            repair
                .delay(Status::Recovering, crate::service::TEMPORARY, wake)
                .is_some()
        );
        assert_eq!(repair.names.answer(&policy, query).unwrap(), first);
        assert!(repair.names.answer(&Policy::default(), query).is_none());
    }

    #[test]
    fn wake_repair_is_bounded_and_keeps_fallback_mode() {
        let mut retry = Repair::default();
        let wake = Instant::now();
        for status in [Status::Off, Status::Authorizing, Status::Failed(IO)] {
            assert_eq!(retry.delay(status, IO, wake), None);
        }
        for reason in [CONFLICT, SETUP, "permission denied"] {
            assert_eq!(retry.delay(Status::Full, reason, wake), None);
        }
        assert_eq!(
            retry.delay(Status::Running, IO, wake - Duration::from_secs(31)),
            None
        );
        assert_eq!(
            retry.delay(Status::Fallback(FALLBACK), IO, wake),
            Some(Duration::from_secs(1))
        );
        assert_eq!(
            retry.delay(Status::Recovering, NO_EXIT, wake),
            Some(Duration::from_secs(2))
        );
        assert_eq!(
            retry.delay(Status::Recovering, DNS, wake),
            Some(Duration::from_secs(4))
        );
        assert!(retry.fallback);
        assert_eq!(retry.delay(Status::Recovering, ROUTES, wake), None);
        assert_eq!(
            retry.delay(Status::Full, IO, wake + Duration::from_millis(1)),
            Some(Duration::from_secs(1))
        );
        assert!(!retry.fallback);
    }

    #[tokio::test]
    async fn another_sleep_pauses_repair_and_stop_cancels_it() {
        let (status, mut state) = watch::channel(Status::Running);
        let (power, mut signals) = watch::channel(Power::Active);
        let mut retry = Repair::default();
        assert_eq!(retry.wait(&status, &mut signals, IO).await, Err(IO));
        power.send_replace(Power::Sleeping);
        let worker = tokio::spawn(async move {
            tokio::select! {
                _ = status.closed() => true,
                _ = retry.wait(&status, &mut signals, IO) => false,
            }
        });
        state.changed().await.unwrap();
        assert_eq!(*state.borrow_and_update(), Status::Recovering);
        power.send_replace(Power::Waking(Instant::now()));
        state.changed().await.unwrap();
        power.send_replace(Power::Sleeping);
        state.changed().await.unwrap();
        drop(state);
        assert!(
            timeout(Duration::from_secs(1), worker)
                .await
                .unwrap()
                .unwrap()
        );
    }

    #[tokio::test]
    async fn stop_waits_for_helper_cleanup_even_with_a_pending_ack() {
        let (client, mut helper) = UnixStream::pair().unwrap();
        let (tx, state) = watch::channel(Status::Running);
        let mut controller = crate::Controller {
            state: Some(state),
            task: Some(tokio::spawn(async move {
                tx.closed().await;
                assert!(release(client, Duration::from_secs(2)).await);
            })),
            policy: None,
            retry_full: Default::default(),
            power: None,
        };
        let stop = tokio::spawn(async move {
            controller.stop().await;
            controller.stop().await;
            controller.status()
        });
        let mut buf = [0; 1];
        assert_eq!(
            timeout(Duration::from_secs(1), helper.read(&mut buf))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        helper.write_all(b"K").await.unwrap();
        tokio::task::yield_now().await;
        assert!(!stop.is_finished(), "must wait for helper EOF");
        drop(helper);
        assert_eq!(
            timeout(Duration::from_secs(1), stop)
                .await
                .unwrap()
                .unwrap(),
            Status::Off
        );
    }

    #[tokio::test]
    async fn stalled_helper_cannot_hold_up_termination() {
        let (client, _helper) = UnixStream::pair().unwrap();
        assert!(
            !timeout(
                Duration::from_secs(1),
                release(client, Duration::from_millis(15)),
            )
            .await
            .unwrap()
        );
    }

    #[test]
    fn real_helper_decodes_full_and_split_frames_without_modifying_routes() {
        use std::{
            io::Write,
            process::{Command, Stdio},
        };
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("route-test");
        assert!(
            Command::new("/usr/bin/clang")
                .args([
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-framework",
                    "SystemConfiguration",
                    "-framework",
                    "CoreFoundation",
                    "-framework",
                    "Security",
                    "tests/routes.c",
                    "-o"
                ])
                .arg(&exe)
                .status()
                .unwrap()
                .success()
        );
        let mut policy = Policy::default();
        let link = Link {
            v4: NonZeroU32::new(7),
            v6: NonZeroU32::new(7),
            router: Some([10, 0, 0, 1].into()),
            native_dns: [
                "10.0.0.53".parse().unwrap(),
                "2001:db8::53".parse().unwrap(),
            ]
            .into(),
            bypass: [
                "[2001:db8::1]:443".parse().unwrap(),
                "203.0.113.25:443".parse().unwrap(),
            ]
            .into(),
            ..Link::default()
        };
        // Include a specific grant that begins at a full-mode prefix boundary.
        policy.ranges6.insert("2001:db8::/64".parse().unwrap());
        policy.ranges6.insert("fd01::/64".parse().unwrap());
        policy
            .ranges
            .insert(([16, 0, 0, 0].into(), [16, 0, 0, 255].into()));
        for i in 0..1936 {
            let ip = std::net::Ipv4Addr::from_bits(0x0a00_0000 + i * 2);
            policy.ranges.insert((ip, ip));
        }
        for plan in [
            Plan::new(&policy, &link, true).unwrap(),
            Plan::new(&policy, &link, false).unwrap(),
            Plan::default(),
        ] {
            let mut child = Command::new(&exe).stdin(Stdio::piped()).spawn().unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(&route_frame(&plan))
                .unwrap();
            assert!(child.wait().unwrap().success());
        }
    }

    #[test]
    fn avoids_split_defaults_scoped_interfaces_and_existing_networks() {
        let table = "default link#1 UGcIg utun9\ndefault 192.0.2.1 UGScg en0\n0/1 link#3 UCS utun4\n198.18/16 link#7 U en7";
        assert_eq!(default_name(table), Some("en0"));
        assert_eq!(default_router(table), Some([192, 0, 2, 1].into()));
        assert_eq!(default_name("default link#3 UGcIg utun4"), None);
        assert!(!occupied(table));
        for conflict in ["198.19/16", "198.19.7.77", "198.18/15", "198.19.0/24"] {
            assert!(occupied(conflict));
        }
    }
    #[tokio::test]
    async fn full_mode_without_an_original_exit_stays_split_until_reselected() {
        let (mut app, helper) = UnixStream::pair().unwrap();
        let mut policy = Policy::default();
        policy.all_traffic = true;
        let mut installed = Installed {
            name: "utun7".into(),
            names: Arc::default(),
            plan: Plan::default(),
            domains: Some(String::new()),
            fallback: false,
        };
        let link = Link::default();
        for _ in 0..2 {
            assert_eq!(
                installed.sync(&mut app, &policy, &link, false).await,
                Ok(Status::Fallback(FALLBACK))
            );
            assert!(!installed.plan.full);
        }
        policy.all_traffic = false;
        assert_eq!(
            installed.sync(&mut app, &policy, &link, false).await,
            Ok(Status::Running)
        );
        assert!(!installed.fallback);
        assert_eq!(
            helper.try_read(&mut [0; 1]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
    #[tokio::test]
    async fn helper_accepts_binary_routes_withdrawal_and_requires_acknowledgement() {
        let (mut app, mut helper) = UnixStream::pair().unwrap();
        let routes = Plan {
            v4: split::Routes::from([
                "10.32.0.0/12".parse().unwrap(),
                "192.0.2.25/32".parse().unwrap(),
            ]),
            ..Plan::default()
        };
        let (result, ()) = tokio::join!(publish(&mut app, &routes), async {
            assert_eq!(helper.read_u32().await.unwrap(), u32::MAX - 1);
            assert_eq!(helper.read_u32().await.unwrap(), 2);
            assert_eq!(helper.read_u32().await.unwrap(), 0);
            let mut data = [0; 10];
            helper.read_exact(&mut data).await.unwrap();
            assert_eq!(data, [10, 32, 0, 0, 12, 192, 0, 2, 25, 32]);
            helper.write_u8(b'K').await.unwrap();
        });
        result.unwrap();
        let full = Plan {
            full: true,
            v6: split::Routes6::from(["2001:db8::/32".parse().unwrap()]),
            ..routes
        };
        let (result, ()) = tokio::join!(publish(&mut app, &full), async {
            assert_eq!(helper.read_u32().await.unwrap(), u32::MAX - 2);
            assert_eq!(helper.read_u32().await.unwrap(), 2);
            assert_eq!(helper.read_u32().await.unwrap(), 1);
            let mut data = [0; 27];
            helper.read_exact(&mut data).await.unwrap();
            assert_eq!(data[..10], [10, 32, 0, 0, 12, 192, 0, 2, 25, 32]);
            assert_eq!(
                data[10..26],
                "2001:db8::".parse::<std::net::Ipv6Addr>().unwrap().octets()
            );
            assert_eq!(data[26], 32);
            helper.write_u8(b'N').await.unwrap();
        });
        assert_eq!(result, Err(ROUTES));
        let empty = Plan::default();
        for reply in *b"K!" {
            let (result, ()) = tokio::join!(publish(&mut app, &empty), async {
                assert_eq!(helper.read_u32().await.unwrap(), u32::MAX - 1);
                assert_eq!(helper.read_u32().await.unwrap(), 0);
                assert_eq!(helper.read_u32().await.unwrap(), 0);
                helper.write_u8(reply).await.unwrap();
            });
            assert_eq!(result.is_ok(), reply == b'K');
        }
    }
    #[tokio::test]
    async fn temporary_channel_transfers_packet_descriptor_and_acknowledges_dns() {
        let (mut app, mut helper) = UnixStream::pair().unwrap();
        let (device, peer) = UnixDatagram::pair().unwrap();
        let tags = [IoSlice::new(b"T")];
        sendmsg::<()>(
            helper.as_raw_fd(),
            &tags,
            &[ControlMessage::ScmRights(&[device.as_raw_fd()])],
            MsgFlags::empty(),
            None,
        )
        .unwrap();
        // Match supervise(): the helper keeps its descriptor until shutdown,
        // and writes the interface index immediately after SCM_RIGHTS.
        helper.write_u32(42).await.unwrap();
        let received = app
            .async_io(Interest::READABLE, || receive(&app))
            .await
            .unwrap();
        assert_eq!(app.read_u32().await.unwrap(), 42);
        assert_ne!(received.as_raw_fd(), device.as_raw_fd());
        assert!(
            FdFlag::from_bits_retain(fcntl(&received, FcntlArg::F_GETFD).unwrap())
                .contains(FdFlag::FD_CLOEXEC)
        );
        peer.send(b"test").await.unwrap();
        let mut frame = [0; 4];
        assert_eq!(received.recv(&mut frame).await.unwrap(), 4);
        assert_eq!(&frame, b"test");
        let list = "corp.test\nlab.test";
        let (result, ()) = tokio::join!(update(&mut app, list), async {
            let mut data = vec![0; helper.read_u32().await.unwrap() as usize];
            helper.read_exact(&mut data).await.unwrap();
            assert_eq!(data, list.as_bytes());
            helper.write_u8(b'K').await.unwrap();
        });
        result.unwrap();
        drop(device);
    }
}
