use super::{bind_gateway, bind_interface, virtual_ip};
use socket2::{Domain, Socket, Type};
#[cfg(target_os = "linux")]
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
    #[cfg(windows)]
    {
        let index = pagalink_underlay::default_route(false)
            .or_else(|_| pagalink_underlay::default_route(true))?
            .interface;
        usable(pagalink_underlay::resolve_on(&host, port, index)?.into_iter())
    }
    #[cfg(target_os = "linux")]
    {
        let servers = physical_resolvers()?;
        for server in servers.iter().take(2) {
            let answers = linux_lookup(server, &host, port);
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

#[cfg(target_os = "linux")]
fn linux_lookup(resolver: &super::Resolver, host: &str, port: u16) -> Vec<SocketAddr> {
    use crate::dns::packet;
    use simple_dns::TYPE;
    let query = |kind| -> io::Result<Vec<IpAddr>> {
        let (id, query) = packet::query_of(host, kind).map_err(|_| ErrorKind::InvalidInput)?;
        let server = resolver.server;
        let socket = Socket::new(Domain::for_address(server), Type::DGRAM, None)?;
        bind_interface(
            &socket,
            server.is_ipv6(),
            resolver.interface.ok_or(ErrorKind::NetworkUnreachable)?,
        )?;
        let socket = std::net::UdpSocket::from(socket);
        socket.set_read_timeout(Some(Duration::from_millis(1500)))?;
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
    [TYPE::A, TYPE::AAAA]
        .into_iter()
        .filter_map(|kind| query(kind).ok())
        .flatten()
        .filter(|ip| !ip.is_loopback())
        .map(|ip| SocketAddr::new(ip, port))
        .collect()
}
