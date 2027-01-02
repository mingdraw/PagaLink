//! Physical network selection for VPN gateways and their outer TLS nodes only.
//! This module is never used to dial a business target or resolve a VPN rule.
#[cfg(target_os = "macos")]
use crate::dns::packet;
#[cfg(target_os = "macos")]
use nix::net::if_::if_nametoindex;
use socket2::Socket;
#[cfg(target_os = "macos")]
use socket2::{Domain, Type};
use std::{
    io::{self, ErrorKind},
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
};
#[cfg(target_os = "macos")]
use std::{
    net::{TcpStream, ToSocketAddrs, UdpSocket},
    process::Command,
    sync::Mutex,
    time::{Duration, Instant},
};
mod http;
pub use http::{GatewayDns, GatewayLayer};
#[cfg(any(windows, target_os = "linux"))]
pub use pagalink_underlay::tunnel_active;
pub mod mobile;
#[cfg(not(target_os = "macos"))]
mod portable;
#[cfg(any(windows, target_os = "linux"))]
pub use portable::physical_resolvers;
#[cfg(not(target_os = "macos"))]
pub use portable::{bind_underlay, connect_gateway, control_addresses, node_addresses};

/// A gateway socket can outlive a later switch to full capture. Windows and
/// Linux pin it before the initial connect, even with capture currently off.
/// Lookup or bind failure is always final for that address.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum EgressPolicy {
    System,
    Physical(NonZeroU32),
}

impl EgressPolicy {
    pub fn gateway(ip: IpAddr) -> io::Result<Self> {
        if virtual_ip(ip) || ip.is_unspecified() || ip.is_multicast() || ip.to_canonical() != ip {
            return Err(ErrorKind::PermissionDenied.into());
        }
        if ip.is_loopback() {
            return Ok(Self::System);
        }
        #[cfg(target_os = "macos")]
        {
            match interface(&ip.to_string())? {
                Some(name) => Ok(Self::Physical(index(&name)?)),
                None => Ok(Self::System),
            }
        }
        #[cfg(any(windows, target_os = "linux"))]
        {
            pagalink_underlay::outbound_index(ip).map(Self::Physical)
        }
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            mobile::interface(ip.is_ipv6()).map(Self::Physical)
        }
        #[cfg(not(any(
            windows,
            target_os = "macos",
            target_os = "linux",
            target_os = "android",
            target_os = "ios"
        )))]
        {
            Ok(Self::System)
        }
    }
    pub fn apply(self, socket: &Socket, v6: bool) -> io::Result<()> {
        match self {
            Self::System => Ok(()),
            Self::Physical(index) => bind_interface(socket, v6, index),
        }
    }
}

pub fn bind_interface(socket: &Socket, v6: bool, index: NonZeroU32) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        bound(socket, v6, index)
    }
    #[cfg(any(windows, target_os = "linux"))]
    {
        pagalink_underlay::bind_interface(socket, v6, index)
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        mobile::bind(socket, v6, index)
    }
    #[cfg(not(any(
        windows,
        target_os = "macos",
        target_os = "linux",
        target_os = "android",
        target_os = "ios"
    )))]
    {
        let _ = (socket, v6, index);
        Err(ErrorKind::Unsupported.into())
    }
}

pub fn bind_gateway(socket: &Socket, addr: SocketAddr) -> io::Result<()> {
    EgressPolicy::gateway(addr.ip())?.apply(socket, addr.is_ipv6())
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn outer_tcp_does_not_depend_on_capture_being_started_first() {
    for target in ["192.0.2.7", "2001:db8::7"] {
        // Route lookup only. A CI host may have no physical uplink at all.
        assert!(!matches!(
            EgressPolicy::gateway(target.parse().unwrap()),
            Ok(EgressPolicy::System)
        ));
    }
    assert_eq!(
        EgressPolicy::gateway([127, 0, 0, 1].into()).unwrap(),
        EgressPolicy::System
    );
    assert!(EgressPolicy::gateway([198, 19, 0, 77].into()).is_err());
}
#[cfg(target_os = "macos")]
mod control;
#[cfg(target_os = "macos")]
pub use control::control_addresses;

// A sample destination may be a VPN route. Use the unscoped default for
// the outer tunnel, including when the gateway falls in a managed subnet.
#[cfg(target_os = "macos")]
pub fn default_name(table: &str) -> Option<&str> {
    table.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        if fields.next()? != "default" {
            return None;
        }
        let flags = fields.nth(1)?;
        if !flags.contains('U') || flags.contains('I') || flags.contains('R') || flags.contains('B')
        {
            return None;
        }
        fields.next()
    })
}

#[cfg(target_os = "macos")]
fn own_interface(name: &str, ip: IpAddr) -> bool {
    name.starts_with("utun")
        && (ip == IpAddr::from([198, 19, 0, 1])
            || matches!(ip, IpAddr::V6(v6) if v6.segments() == [0xfd7a,0x7061,0x6761,0x6c69,0,0,0,1]))
}

#[cfg(target_os = "macos")]
fn output(command: &str, args: &[&str]) -> io::Result<String> {
    let result = Command::new(command).args(args).output()?;
    if !result.status.success() {
        return Err(ErrorKind::NetworkUnreachable.into());
    }
    Ok(String::from_utf8_lossy(&result.stdout).into_owned())
}

#[cfg(target_os = "macos")]
struct CachedRoute {
    tunnel: String,
    interface: String,
    at: Instant,
}

#[cfg(target_os = "macos")]
fn original(table: &str, tunnel: &str) -> io::Result<String> {
    default_name(table)
        .filter(|name| *name != tunnel && *name != "lo0")
        .map(str::to_owned)
        .ok_or(ErrorKind::NetworkUnreachable.into())
}

#[cfg(target_os = "macos")]
static CACHE: Mutex<[Option<CachedRoute>; 2]> = Mutex::new([None, None]);

pub fn invalidate() {
    #[cfg(target_os = "macos")]
    {
        *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = [None, None];
    }
}

#[cfg(target_os = "macos")]
fn route(tunnel: &str, v6: bool) -> io::Result<String> {
    // A node can open many channels concurrently. Bound the lifetime of the
    // lookup, but always recheck that our own utun exists before consulting it.
    let mut routes = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let slot = &mut routes[usize::from(v6)];
    if let Some(r) = slot
        && r.tunnel == tunnel
        && r.at.elapsed() < Duration::from_secs(2)
        && if_nametoindex(r.interface.as_str()).is_ok()
    {
        return Ok(r.interface.clone());
    }
    let table = output(
        "/usr/sbin/netstat",
        &["-rn", "-f", if v6 { "inet6" } else { "inet" }],
    )?;
    let interface = original(&table, tunnel)?;
    *slot = Some(CachedRoute {
        tunnel: tunnel.to_owned(),
        interface: interface.clone(),
        at: Instant::now(),
    });
    Ok(interface)
}

#[cfg(target_os = "macos")]
fn tunnel_name() -> io::Result<Option<String>> {
    Ok(if_addrs::get_if_addrs()?
        .into_iter()
        .find(|link| own_interface(&link.name, link.ip()))
        .map(|link| link.name))
}

/// Only return None if normal OS routing is appropriate. An active tunnel
/// without a usable original route must never trigger an unbound retry.
#[cfg(target_os = "macos")]
pub fn interface(host: &str) -> io::Result<Option<String>> {
    let ip = host.trim_matches(['[', ']']).parse::<IpAddr>().ok();
    if ip.is_some_and(|i| i.is_loopback())
        || host.trim_end_matches('.').eq_ignore_ascii_case("localhost")
    {
        return Ok(None);
    }
    let Some(tunnel) = tunnel_name()? else {
        return Ok(None);
    };
    if ip.is_some_and(virtual_ip) {
        return Err(ErrorKind::PermissionDenied.into());
    }
    match ip {
        Some(ip) => route(&tunnel, ip.is_ipv6()),
        None => route(&tunnel, false).or_else(|_| route(&tunnel, true)),
    }
    .map(Some)
}

#[cfg(target_os = "macos")]
fn index(name: &str) -> io::Result<NonZeroU32> {
    NonZeroU32::new(if_nametoindex(name)?).ok_or(ErrorKind::NetworkUnreachable.into())
}

#[cfg(target_os = "macos")]
fn bound(socket: &Socket, v6: bool, device: NonZeroU32) -> io::Result<()> {
    if v6 {
        socket.bind_device_by_index_v6(Some(device))
    } else {
        socket.bind_device_by_index_v4(Some(device))
    }
}

/// Persistent outer UDP and relay sockets can outlive activation of the
/// desktop utun. Bind from the start, including in userspace device mode.
#[cfg(target_os = "macos")]
pub fn bind_underlay(socket: &Socket, addr: SocketAddr) -> io::Result<()> {
    bind_underlay_with(socket, addr, control::physical_default)
}

#[cfg(target_os = "macos")]
fn bind_underlay_with(
    socket: &Socket,
    addr: SocketAddr,
    default_device: impl Fn(bool) -> io::Result<NonZeroU32>,
) -> io::Result<()> {
    if addr.ip().is_loopback() {
        return Ok(());
    }
    if virtual_ip(addr.ip()) {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let device = match pagalink_underlay::on_link(addr.ip())? {
        Some(index) => index,
        // Go opens a dual-stack UDP listener on [::]:0 even for IPv4 relays.
        // Without an IPv6 default, pin that socket to the physical IPv4 link.
        // Keep IPV6_BOUND_IF for the actual socket and never retry a failed bind.
        None => match default_device(addr.is_ipv6()) {
            Err(e)
                if e.kind() == ErrorKind::NetworkUnreachable
                    && addr.is_ipv6()
                    && addr.ip().is_unspecified()
                    && socket.r#type()? == Type::DGRAM
                    && !socket.only_v6()? =>
            {
                default_device(false)?
            }
            other => other?,
        },
    };
    bound(socket, addr.is_ipv6(), device)
}

#[cfg(target_os = "macos")]
fn connect_on(addr: SocketAddr, timeout: Duration, name: &str) -> io::Result<TcpStream> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
    bound(&socket, addr.is_ipv6(), index(name)?)?;
    socket.connect_timeout(&addr.into(), timeout)?;
    Ok(socket.into())
}

#[cfg(target_os = "macos")]
pub fn connect_gateway(addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    if virtual_ip(addr.ip()) {
        return Err(ErrorKind::PermissionDenied.into());
    }
    match interface(&addr.ip().to_string())? {
        Some(name) => connect_on(addr, timeout, &name),
        None => TcpStream::connect_timeout(&addr, timeout),
    }
}

pub fn virtual_ip(ip: IpAddr) -> bool {
    matches!(ip.to_canonical(),IpAddr::V4(a) if a.octets()[..2] == [198,19])
}

// Keep local static names usable without consulting an arbitrary system
// resolver. A local sinkhole entry must not be bypassed by a DNS retry.
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
pub(super) fn host_entries(
    contents: &str,
    host: &str,
    port: u16,
) -> Option<io::Result<Vec<SocketAddr>>> {
    let mut matched = false;
    let mut addresses = Vec::new();
    for line in contents.trim_start_matches('\u{feff}').lines() {
        let mut fields = line
            .split('#')
            .next()
            .unwrap_or_default()
            .split_whitespace();
        let Some(ip) = fields.next().and_then(|ip| ip.parse::<IpAddr>().ok()) else {
            continue;
        };
        if !fields.any(|name| name.trim_end_matches('.').eq_ignore_ascii_case(host)) {
            continue;
        }
        matched = true;
        if !virtual_ip(ip)
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && !ip.is_loopback()
            && ip.to_canonical() == ip
        {
            let addr = SocketAddr::new(ip, port);
            if !addresses.contains(&addr) {
                addresses.push(addr);
            }
            if addresses.len() == 32 {
                break;
            }
        }
    }
    if !matched {
        None
    } else if addresses.is_empty() {
        Some(Err(ErrorKind::PermissionDenied.into()))
    } else {
        Some(Ok(addresses))
    }
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux", windows)))]
mod host_entry_tests {
    use super::*;

    #[test]
    fn host_entries_handle_bom_crlf_comments_and_sinkholes() {
        let text = concat!(
            "\u{feff}192.0.2.4 primary.test Control.Test. # ignored.test\r\n",
            "2001:db8::4 control.test\r\n",
            "198.19.0.6 virtual.test\r\n",
            "::ffff:198.19.0.8 mapped.test\r\n",
            "0.0.0.0 zero.test\r\n",
            "127.0.0.1 local.test\r\n",
        );
        assert_eq!(
            host_entries(text, "primary.test", 8443).unwrap().unwrap(),
            ["192.0.2.4:8443".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            host_entries(text, "control.test", 443).unwrap().unwrap(),
            [
                "192.0.2.4:443".parse::<SocketAddr>().unwrap(),
                "[2001:db8::4]:443".parse::<SocketAddr>().unwrap(),
            ]
        );
        assert!(host_entries(text, "ignored.test", 443).is_none());
        for blocked in ["virtual.test", "mapped.test", "zero.test", "local.test"] {
            assert_eq!(
                host_entries(text, blocked, 443)
                    .unwrap()
                    .unwrap_err()
                    .kind(),
                ErrorKind::PermissionDenied,
                "{blocked}"
            );
        }
    }
}

/// The supplemental macOS resolver can also receive e.g. the parent of a
/// wildcard. Restore the pre-existing best resolver for these questions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolver {
    domain: String,
    pub server: SocketAddr,
    pub interface: Option<NonZeroU32>,
    order: u32,
}
pub fn resolvers(config: &str) -> Vec<Resolver> {
    let mut result = Vec::new();
    for block in config
        .split("DNS configuration (for scoped queries)")
        .next()
        .unwrap_or_default()
        .split("resolver #")
        .skip(1)
    {
        let fields = || {
            block.lines().filter_map(|line| {
                let (key, value) = line.trim().split_once(':')?;
                Some((key.trim(), value.trim()))
            })
        };
        let field = |key: &str| fields().find(|(name, _)| *name == key).map(|(_, v)| v);
        let domain = field("domain")
            .unwrap_or_default()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let interface: Option<NonZeroU32> =
            field("if_index").and_then(|s| s.split_whitespace().next()?.parse().ok());
        let order = field("order")
            .and_then(|s| s.parse().ok())
            .unwrap_or(200000);
        let port = field("port")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(53);
        if port != 53 {
            continue;
        }
        for (key, value) in fields() {
            if !key.starts_with("nameserver[") {
                continue;
            }
            let Some(ip) = value
                .split('%')
                .next()
                .and_then(|s| s.parse::<IpAddr>().ok())
            else {
                continue;
            };
            if virtual_ip(ip) || ip.is_unspecified() || ip.is_multicast() {
                continue;
            }
            let mut server = SocketAddr::new(ip, port);
            if let SocketAddr::V6(ref mut dst) = server
                && dst.ip().is_unicast_link_local()
                && let Some(index) = interface
            {
                dst.set_scope_id(index.get());
            }
            result.push(Resolver {
                domain: domain.clone(),
                server,
                interface,
                order,
            });
        }
    }
    result.sort_by_key(|r| (std::cmp::Reverse(r.domain.len()), r.order));
    result
}
impl Resolver {
    pub fn physical(server: IpAddr, interface: NonZeroU32) -> io::Result<Self> {
        if server.is_loopback()
            || virtual_ip(server)
            || server.is_unspecified()
            || server.is_multicast()
            || server.to_canonical() != server
        {
            return Err(ErrorKind::PermissionDenied.into());
        }
        let mut server = SocketAddr::new(server, 53);
        if let SocketAddr::V6(addr) = &mut server
            && addr.ip().is_unicast_link_local()
        {
            addr.set_scope_id(interface.get());
        }
        Ok(Self {
            domain: String::new(),
            server,
            interface: Some(interface),
            order: 0,
        })
    }
    pub fn matches(&self, name: &str) -> bool {
        self.domain.is_empty()
            || self.domain == name
            || name
                .strip_suffix(&self.domain)
                .is_some_and(|p| p.ends_with('.'))
    }
}

// A gateway may advertise an outer node whose hostname also matches its own
// wildcard. The virtual A record only makes sense for tunneled business TCP.
// Resolve that specific node on the original OS resolver, keeping TLS identity
// and pin checks tied to the original host. Never use a public DNS fallback.
#[cfg(target_os = "macos")]
pub fn node_addresses(addr: &str) -> io::Result<Vec<SocketAddr>> {
    let addresses: Vec<_> = addr.to_socket_addrs()?.collect();
    if !addresses.iter().any(|a| virtual_ip(a.ip())) {
        return Ok(addresses);
    }
    let tunnel = tunnel_name()?.ok_or(ErrorKind::PermissionDenied)?;
    original_addresses(addr, addresses, |host, port| {
        let config = output("/usr/sbin/scutil", &["--dns"])?;
        let resolver = resolvers(&config)
            .into_iter()
            .find(|r| r.matches(host))
            .ok_or(ErrorKind::NotFound)?;
        resolve_node(host, port, &resolver, &tunnel)
    })
}

#[cfg(target_os = "macos")]
fn original_addresses(
    addr: &str,
    mut addresses: Vec<SocketAddr>,
    lookup: impl FnOnce(&str, u16) -> io::Result<Vec<SocketAddr>>,
) -> io::Result<Vec<SocketAddr>> {
    addresses.retain(|a| !virtual_ip(a.ip()));
    if !addresses.is_empty() {
        return Ok(addresses);
    }
    let (host, port) = addr.rsplit_once(':').ok_or(ErrorKind::InvalidInput)?;
    let port = port.parse().map_err(|_| ErrorKind::InvalidInput)?;
    if host.parse::<IpAddr>().is_ok() {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let host = pagalink_contracts::normalize(host).map_err(|_| ErrorKind::InvalidInput)?;
    lookup(&host, port)
}

#[cfg(target_os = "macos")]
fn resolve_node(
    host: &str,
    port: u16,
    resolver: &Resolver,
    tunnel: &str,
) -> io::Result<Vec<SocketAddr>> {
    let (id, query) = packet::query(host).map_err(|_| ErrorKind::InvalidInput)?;
    let server = resolver.server;
    let socket = Socket::new(Domain::for_address(server), Type::DGRAM, None)?;
    if !server.ip().is_loopback() {
        let device = match resolver.interface {
            Some(i) => i,
            None => index(&route(tunnel, server.is_ipv6())?)?,
        };
        if device == index(tunnel)? {
            return Err(ErrorKind::PermissionDenied.into());
        }
        bound(&socket, server.is_ipv6(), device)?;
    }
    let socket = UdpSocket::from(socket);
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    socket.connect(server)?;
    socket.send(&query)?;
    let mut buf = [0; 4097];
    let len = socket.recv(&mut buf)?;
    let answer = packet::parse(&buf[..len], id, host).map_err(|_| ErrorKind::InvalidData)?;
    let addresses: Vec<_> = answer
        .addresses
        .into_iter()
        .map(|ip| SocketAddr::new(ip.into(), port))
        .filter(|a| !virtual_ip(a.ip()))
        .collect();
    if addresses.is_empty() {
        return Err(ErrorKind::NotFound.into());
    }
    Ok(addresses)
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn dual_stack_udp_can_bind_an_ipv4_only_underlay() {
        let device = index("lo0").unwrap();
        let v4_only = |v6| {
            if v6 {
                Err(ErrorKind::NetworkUnreachable.into())
            } else {
                Ok(device)
            }
        };
        let wildcard = "[::]:0".parse().unwrap();
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, None).unwrap();
        socket.set_only_v6(false).unwrap();
        bind_underlay_with(&socket, wildcard, v4_only).unwrap();
        assert_eq!(socket.device_index_v6().unwrap(), Some(device));

        let socket = Socket::new(Domain::IPV6, Type::DGRAM, None).unwrap();
        socket.set_only_v6(false).unwrap();
        assert!(
            bind_underlay_with(&socket, wildcard, |_| Err(
                ErrorKind::NetworkUnreachable.into()
            ))
            .is_err()
        );
        assert!(
            bind_underlay_with(&socket, wildcard, |v6| {
                assert!(v6);
                Err(ErrorKind::PermissionDenied.into())
            })
            .is_err()
        );
        assert!(
            bind_underlay_with(&socket, "[2001:db8::1]:443".parse().unwrap(), v4_only).is_err()
        );
        socket.set_only_v6(true).unwrap();
        assert!(bind_underlay_with(&socket, wildcard, v4_only).is_err());
        assert!(socket.device_index_v6().unwrap().is_none());

        let tcp = Socket::new(Domain::IPV6, Type::STREAM, None).unwrap();
        tcp.set_only_v6(false).unwrap();
        assert!(bind_underlay_with(&tcp, wildcard, v4_only).is_err());
    }

    #[test]
    fn userspace_underlay_refuses_virtual_destinations_even_before_utun_start() {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
        assert_eq!(
            bind_underlay(&socket, "198.19.5.2:123".parse().unwrap())
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
        bind_underlay(&socket, "127.0.0.1:123".parse().unwrap()).unwrap();
        assert!(socket.device_index_v4().unwrap().is_none());
    }

    #[test]
    fn split_routes_and_scoped_defaults_do_not_capture_gateway() {
        let table = "0/1 198.19.0.2 UGSc utun8\n128/1 198.19.0.2 UGSc utun8\ndefault link#1 UGScI utun9\ndefault link#2 UGR en2\ndefault link#3 UGB en3\ndefault 192.0.2.1 UGScg en0";
        assert_eq!(original(table, "utun8").unwrap(), "en0");
        assert!(original("default 198.19.0.2 UGSc utun8", "utun8").is_err());
        assert!(original("0/1 198.19.0.2 UGSc utun8", "utun8").is_err());
        assert!(own_interface("utun8", IpAddr::from([198, 19, 0, 1])));
        assert!(!own_interface("utun2", IpAddr::from([10, 0, 0, 1])));
        assert!(!own_interface("en0", IpAddr::from([198, 19, 0, 1])));
        assert_eq!(interface("127.0.0.1").unwrap(), None);
        assert_eq!(interface("[::1]").unwrap(), None);
    }

    #[test]
    fn bound_channels_never_retry_unscoped() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let timeout = Duration::from_secs(1);
        assert!(connect_on(addr, timeout, "missing-pagalink-if").is_err());
        let outgoing = connect_on(addr, timeout, "lo0").unwrap();
        assert_eq!(listener.accept().unwrap().1, outgoing.local_addr().unwrap());
    }

    #[test]
    fn outer_node_resolves_via_original_dns_and_rejects_a_second_virtual_answer() {
        let dns = UdpSocket::bind("127.0.0.1:0").unwrap();
        dns.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let resolver = Resolver {
            domain: "corp.test".into(),
            server: dns.local_addr().unwrap(),
            interface: None,
            order: 1,
        };
        let worker = std::thread::spawn(move || {
            for ip in [[192, 0, 2, 88], [198, 19, 42, 6]] {
                let mut query = [0; 512];
                let (n, peer) = dns.recv_from(&mut query).unwrap();
                let mut reply = query[..n].to_vec();
                reply[2] = 0x81;
                reply[3] = 0x80;
                reply[7] = 1;
                reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]);
                reply.extend_from_slice(&ip);
                dns.send_to(&reply, peer).unwrap();
            }
        });
        let fake: SocketAddr = "198.19.42.6:8443".parse().unwrap();
        let real: SocketAddr = "192.0.2.88:8443".parse().unwrap();
        let resolve = || {
            original_addresses("NODE.Corp.test:8443", vec![fake], |host, port| {
                assert_eq!(host, "node.corp.test");
                resolve_node(host, port, &resolver, "utun8")
            })
        };
        assert_eq!(resolve().unwrap(), vec![real]);
        assert_eq!(resolve().unwrap_err().kind(), ErrorKind::NotFound);
        worker.join().unwrap();
        let unexpected = |_: &str, _: u16| panic!("unexpected DNS lookup");
        assert!(original_addresses("198.19.42.6:8443", vec![fake], unexpected).is_err());
        assert_eq!(
            original_addresses("node.corp.test:8443", vec![fake, real], unexpected).unwrap(),
            vec![real]
        );
    }
}
