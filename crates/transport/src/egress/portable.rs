use super::{bind_gateway, bind_interface, virtual_ip};
use socket2::{Domain, Socket, Type};
#[cfg(any(windows, target_os = "linux"))]
use std::net::IpAddr;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use std::net::ToSocketAddrs;
use std::{
    io::{self, ErrorKind},
    net::{SocketAddr, TcpStream},
    time::Duration,
};

pub fn connect_gateway(addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
    bind_gateway(&socket, addr)?;
    socket.connect_timeout(&addr.into(), timeout)?;
    Ok(socket.into())
}

pub fn bind_underlay(socket: &Socket, addr: SocketAddr) -> io::Result<()> {
    if addr.ip().is_loopback() {
        return Ok(());
    }
    if virtual_ip(addr.ip()) {
        return Err(ErrorKind::PermissionDenied.into());
    }
    #[cfg(any(windows, target_os = "linux"))]
    let index = {
        if socket.r#type()? == Type::DGRAM {
            return pagalink_underlay::pin_datagram(socket, addr.ip());
        }
        pagalink_underlay::outbound_index(addr.ip())?
    };
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let index = super::mobile::interface(addr.is_ipv6())?;
    #[cfg(any(windows, target_os = "linux", target_os = "android", target_os = "ios"))]
    {
        bind_interface(socket, addr.is_ipv6(), index)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "android", target_os = "ios")))]
    {
        let _ = socket;
        Err(ErrorKind::Unsupported.into())
    }
}

pub fn node_addresses(addr: &str) -> io::Result<Vec<SocketAddr>> {
    addresses(addr, false)
}
pub fn control_addresses(addr: &str) -> io::Result<Vec<SocketAddr>> {
    addresses(addr, true)
}

fn addresses(addr: &str, _force: bool) -> io::Result<Vec<SocketAddr>> {
    if let Ok(target) = addr.parse::<SocketAddr>() {
        let ip = target.ip();
        if virtual_ip(ip) || ip.is_unspecified() || ip.is_multicast() || ip.to_canonical() != ip {
            return Err(ErrorKind::PermissionDenied.into());
        }
        return Ok(vec![target]);
    }
    let (host, port) = addr.rsplit_once(':').ok_or(ErrorKind::InvalidInput)?;
    let port = port.parse().map_err(|_| ErrorKind::InvalidInput)?;
    let host = pagalink_contracts::normalize(host).map_err(|_| ErrorKind::InvalidInput)?;
    if host == "localhost" {
        return Ok(vec![
            ([127, 0, 0, 1], port).into(),
            (std::net::Ipv6Addr::LOCALHOST, port).into(),
        ]);
    }
    #[cfg(any(windows, target_os = "linux"))]
    if (!_force || cfg!(target_os = "linux")) && !pagalink_underlay::tunnel_active()? {
        return usable((host.as_str(), port).to_socket_addrs()?);
    }
    #[cfg(any(windows, target_os = "linux"))]
    {
        if let Some(found) = hosts_entry(&host, port) {
            return found;
        }
        let servers = physical_resolvers()?;
        for server in servers.iter().take(2) {
            let answers = physical_lookup(server, &host, port);
            if let Ok(result) = usable(answers.into_iter()) {
                return Ok(result);
            }
        }
        Err(ErrorKind::NetworkUnreachable.into())
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        usable(
            super::mobile::resolve(&host)?
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port)),
        )
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "android", target_os = "ios")))]
    {
        usable((host.as_str(), port).to_socket_addrs()?)
    }
}

fn usable(addrs: impl Iterator<Item = SocketAddr>) -> io::Result<Vec<SocketAddr>> {
    let values: Vec<_> = addrs
        .filter(|a| {
            let ip = a.ip();
            !virtual_ip(ip) && !ip.is_multicast() && !ip.is_unspecified() && ip.to_canonical() == ip
        })
        .take(32)
        .collect();
    if values.is_empty() {
        return Err(ErrorKind::NotFound.into());
    }
    Ok(values)
}

#[cfg(any(windows, target_os = "linux"))]
pub fn physical_resolvers() -> io::Result<Vec<super::Resolver>> {
    let mut result = Vec::new();
    for v6 in [false, true] {
        let Ok(route) = pagalink_underlay::default_route(v6) else {
            continue;
        };
        for server in pagalink_underlay::dns_servers(route.interface)? {
            if server.is_ipv6() != v6 {
                continue;
            }
            if let Ok(r) = super::Resolver::physical(server, route.interface)
                && !result.contains(&r)
            {
                result.push(r);
            }
        }
    }
    Ok(result)
}

#[cfg(any(windows, target_os = "linux"))]
const DNS_TIMEOUT: Duration = Duration::from_millis(1500);

#[cfg(any(windows, target_os = "linux"))]
fn hosts_path() -> Option<std::path::PathBuf> {
    #[cfg(windows)]
    {
        let root = std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("WINDIR"))
            .filter(|v| !v.is_empty())?;
        Some(
            std::path::PathBuf::from(root)
                .join("System32")
                .join("drivers")
                .join("etc")
                .join("hosts"),
        )
    }
    #[cfg(target_os = "linux")]
    {
        Some(std::path::PathBuf::from("/etc/hosts"))
    }
}

#[cfg(any(windows, target_os = "linux"))]
fn hosts_entry(host: &str, port: u16) -> Option<io::Result<Vec<SocketAddr>>> {
    use std::io::Read;
    let path = hosts_path()?;
    let file = std::fs::File::open(path).ok()?;
    let mut raw = Vec::new();
    file.take(4 * 1024 * 1024).read_to_end(&mut raw).ok()?;
    let contents = String::from_utf8_lossy(&raw);
    super::host_entries(&contents, host, port)
}

#[cfg(any(windows, target_os = "linux"))]
fn physical_lookup(resolver: &super::Resolver, host: &str, port: u16) -> Vec<SocketAddr> {
    physical_lookup_with(resolver, host, port, DNS_TIMEOUT, bind_interface)
}

#[cfg(any(windows, target_os = "linux"))]
fn physical_lookup_with(
    resolver: &super::Resolver,
    host: &str,
    port: u16,
    timeout: Duration,
    bind: impl Fn(&Socket, bool, std::num::NonZeroU32) -> io::Result<()>,
) -> Vec<SocketAddr> {
    use crate::dns::packet;
    use simple_dns::TYPE;
    let Some(interface) = resolver.interface else {
        return Vec::new();
    };
    let query = |kind| -> io::Result<Vec<IpAddr>> {
        let (id, query) = packet::query_of(host, kind).map_err(|_| ErrorKind::InvalidInput)?;
        let server = resolver.server;
        let socket = Socket::new(Domain::for_address(server), Type::DGRAM, None)?;
        bind(&socket, server.is_ipv6(), interface)?;
        #[cfg(windows)]
        {
            let unspecified = if server.is_ipv6() {
                IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
            };
            socket.bind(&SocketAddr::new(unspecified, 0).into())?;
        }
        let socket = std::net::UdpSocket::from(socket);
        socket.set_read_timeout(Some(timeout))?;
        socket.connect(server)?;
        socket.send(&query)?;
        let mut buf = [0; 4097];
        let n = socket.recv(&mut buf)?;
        match kind {
            TYPE::A => packet::parse(&buf[..n], id, host)
                .map(|a| a.addresses.into_iter().map(IpAddr::V4).collect()),
            _ => packet::control_v6(&buf[..n], id, host)
                .map(|a| a.into_iter().map(IpAddr::V6).collect()),
        }
        .map_err(|_| ErrorKind::InvalidData.into())
    };
    let mut results = Vec::new();
    for kind in [TYPE::A, TYPE::AAAA] {
        match query(kind) {
            Ok(ips) => results.extend(
                ips.into_iter()
                    .filter(|ip| !ip.is_loopback())
                    .map(|ip| SocketAddr::new(ip, port)),
            ),
            Err(err) if err.kind() != ErrorKind::InvalidData => break,
            Err(_) => (),
        }
    }
    results
}

#[cfg(all(test, any(windows, target_os = "linux")))]
mod tests {
    use super::*;
    use std::{
        net::UdpSocket,
        num::NonZeroU32,
        sync::{Arc, Mutex},
        time::Instant,
    };

    fn reply_with(query: &[u8], kind: u16, ip: Option<IpAddr>) -> Vec<u8> {
        let mut reply = query.to_vec();
        reply[2] |= 0x80;
        reply[3] |= 0x80;
        if let Some(ip) = ip {
            reply[7] = 1;
            reply.extend_from_slice(&[0xc0, 0x0c]);
            reply.extend_from_slice(&kind.to_be_bytes());
            reply.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
            let answer = match ip {
                IpAddr::V4(v4) => v4.octets().to_vec(),
                IpAddr::V6(v6) => v6.octets().to_vec(),
            };
            reply.extend_from_slice(&(answer.len() as u16).to_be_bytes());
            reply.extend_from_slice(&answer);
        }
        reply
    }

    #[test]
    fn physical_lookup_validates_a_and_aaaa_and_handles_nodata() {
        let dns = UdpSocket::bind("127.0.0.1:0").unwrap();
        dns.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let iface = NonZeroU32::new(7).unwrap();
        let resolver = super::super::Resolver {
            domain: String::new(),
            server: dns.local_addr().unwrap(),
            interface: Some(iface),
            order: 0,
        };
        let worker = std::thread::spawn(move || {
            let cases = [
                (1u16, Some("192.0.2.8".parse::<IpAddr>().unwrap())),
                (28, Some("2001:db8::8".parse().unwrap())),
                (1, Some("198.19.0.55".parse().unwrap())),
                (28, Some("::ffff:198.19.0.55".parse().unwrap())),
                (1, Some("127.0.0.1".parse().unwrap())),
                (28, Some("::1".parse().unwrap())),
                (1, None),
                (28, Some("2001:db8::9".parse().unwrap())),
            ];
            for (kind, ip) in cases {
                let mut buf = [0u8; 512];
                let (len, peer) = dns.recv_from(&mut buf).unwrap();
                assert_eq!(&buf[len - 4..len - 2], &kind.to_be_bytes());
                let reply = reply_with(&buf[..len], kind, ip);
                dns.send_to(&reply, peer).unwrap();
            }
        });
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_cb = Arc::clone(&seen);
        let bind = move |_socket: &Socket, v6: bool, device: NonZeroU32| {
            seen_cb.lock().unwrap().push((v6, device));
            Ok(())
        };

        let ok = physical_lookup_with(&resolver, "gw.corp.test", 8443, DNS_TIMEOUT, &bind);
        assert_eq!(
            usable(ok.into_iter()).unwrap(),
            vec![
                "192.0.2.8:8443".parse::<SocketAddr>().unwrap(),
                "[2001:db8::8]:8443".parse::<SocketAddr>().unwrap(),
            ]
        );
        assert_eq!(*seen.lock().unwrap(), vec![(false, iface), (false, iface)]);

        let virt = physical_lookup_with(&resolver, "gw.corp.test", 8443, DNS_TIMEOUT, &bind);
        assert_eq!(
            usable(virt.into_iter()).unwrap_err().kind(),
            ErrorKind::NotFound
        );

        let loopback = physical_lookup_with(&resolver, "gw.corp.test", 8443, DNS_TIMEOUT, &bind);
        assert!(loopback.is_empty());

        let nodata = physical_lookup_with(&resolver, "gw.corp.test", 8443, DNS_TIMEOUT, &bind);
        assert_eq!(
            usable(nodata.into_iter()).unwrap(),
            vec!["[2001:db8::9]:8443".parse::<SocketAddr>().unwrap()]
        );

        worker.join().unwrap();
    }

    #[test]
    fn physical_lookup_fails_fast_without_interface_or_on_bind_error() {
        let dns = UdpSocket::bind("127.0.0.1:0").unwrap();
        dns.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut resolver = super::super::Resolver {
            domain: String::new(),
            server: dns.local_addr().unwrap(),
            interface: None,
            order: 0,
        };
        let result =
            physical_lookup_with(&resolver, "gw.corp.test", 443, DNS_TIMEOUT, |_, _, _| {
                panic!("bind must not be called when interface is missing");
            });
        assert!(result.is_empty());

        resolver.interface = Some(NonZeroU32::new(7).unwrap());
        let calls = Arc::new(Mutex::new(0usize));
        let calls_cb = Arc::clone(&calls);
        let result = physical_lookup_with(
            &resolver,
            "gw.corp.test",
            443,
            DNS_TIMEOUT,
            move |_, _, _| {
                *calls_cb.lock().unwrap() += 1;
                Err(ErrorKind::NetworkUnreachable.into())
            },
        );
        assert!(result.is_empty());
        assert_eq!(*calls.lock().unwrap(), 1);
        let mut buf = [0u8; 64];
        assert!(dns.recv_from(&mut buf).is_err());
    }

    #[test]
    fn physical_lookup_times_out_promptly_on_silent_server() {
        let dns = UdpSocket::bind("127.0.0.1:0").unwrap();
        let resolver = super::super::Resolver {
            domain: String::new(),
            server: dns.local_addr().unwrap(),
            interface: Some(NonZeroU32::new(7).unwrap()),
            order: 0,
        };
        let start = Instant::now();
        let result = physical_lookup_with(
            &resolver,
            "gw.corp.test",
            443,
            Duration::from_millis(150),
            |_, _, _| Ok(()),
        );
        assert!(result.is_empty());
        assert!(start.elapsed() < Duration::from_secs(2));
        drop(dns);
    }
}
