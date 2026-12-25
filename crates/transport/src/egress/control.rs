//! Headscale bootstrap and the tailnet underlay must also work before
//! PagaLink's utun exists, and when another VPN has a lower route metric.
use super::{Resolver, bound, index, output, packet, resolvers, virtual_ip};
use simple_dns::TYPE;
use socket2::{Domain, Socket, Type};
use std::{
    collections::BTreeSet,
    io::{self, ErrorKind},
    net::{IpAddr, SocketAddr, UdpSocket},
    num::NonZeroU32,
    time::Duration,
};

fn physical_name(table: &str) -> Option<&str> {
    table
        .lines()
        .filter_map(|line| {
            let mut row = line.split_whitespace();
            let (dest, _, flags, name) = (row.next()?, row.next()?, row.next()?, row.next()?);
            (dest == "default"
                && flags.contains('U')
                && !flags.contains(['B', 'R'])
                && pagalink_underlay::ethernet_name(name))
            .then_some((flags.contains('I'), name))
        })
        .min_by_key(|(scoped, _)| *scoped)
        .map(|(_, name)| name)
}

pub(super) fn physical_default(ipv6: bool) -> io::Result<NonZeroU32> {
    let table = output(
        "/usr/sbin/netstat",
        &["-rn", "-f", if ipv6 { "inet6" } else { "inet" }],
    )?;
    let name = physical_name(&table).ok_or(ErrorKind::NetworkUnreachable)?;
    index(name)
}

fn scoped_servers(
    config: &str,
    host: &str,
    physical: &BTreeSet<NonZeroU32>,
    default: Option<NonZeroU32>,
) -> Vec<Resolver> {
    let mut servers = Vec::new();
    for block in config.split("DNS configuration (for scoped queries)") {
        for mut r in resolvers(block) {
            if !r.matches(host) || r.server.ip().is_loopback() {
                continue;
            }
            // An unscoped supplemental suffix may belong to another VPN.
            // Only the ordinary default resolver may infer the physical link.
            let Some(device) = r
                .interface
                .or_else(|| default.filter(|_| r.domain.is_empty()))
                .filter(|i| physical.contains(i))
            else {
                continue;
            };
            r.interface = Some(device);
            if !servers.iter().any(|other: &Resolver| {
                other.server == r.server
                    && other.interface == r.interface
                    && other.domain == r.domain
            }) {
                servers.push(r);
            }
        }
    }
    servers.sort_by_key(|r| {
        (
            std::cmp::Reverse(r.domain.len()),
            r.interface != default,
            r.order,
        )
    });
    // Don't send a name managed by a specific DNS suffix to a less specific
    // resolver if the first one times out.
    let longest = servers.first().map_or(0, |s| s.domain.len());
    servers.retain(|r| r.domain.len() == longest);
    servers
}

fn lookup(host: &str, port: u16, resolver: &Resolver, kind: TYPE) -> io::Result<Vec<SocketAddr>> {
    let (id, query) = packet::query_of(host, kind).map_err(|_| ErrorKind::InvalidInput)?;
    let server = resolver.server;
    let socket = Socket::new(Domain::for_address(server), Type::DGRAM, None)?;
    bound(
        &socket,
        server.is_ipv6(),
        resolver.interface.ok_or(ErrorKind::NetworkUnreachable)?,
    )?;
    let socket = UdpSocket::from(socket);
    socket.set_read_timeout(Some(Duration::from_millis(1200)))?;
    socket.connect(server)?;
    socket.send(&query)?;
    let mut data = [0; 4097];
    let len = socket.recv(&mut data)?;
    let addrs = match kind {
        TYPE::A => packet::parse(&data[..len], id, host).map(|answer| {
            answer
                .addresses
                .into_iter()
                .map(IpAddr::V4)
                .filter(|ip| !virtual_ip(*ip))
                .map(|ip| SocketAddr::new(ip, port))
                .collect()
        }),
        TYPE::AAAA => packet::control_v6(&data[..len], id, host).map(|addresses| {
            addresses
                .into_iter()
                .map(|ip| SocketAddr::new(ip.into(), port))
                .collect()
        }),
        _ => return Err(ErrorKind::InvalidInput.into()),
    };
    addrs.map_err(|_| ErrorKind::InvalidData.into())
}

// Keep local static names usable without consulting an arbitrary system
// resolver. A local sinkhole entry must not be bypassed by a DNS retry.
fn host_entries(contents: &str, host: &str, port: u16) -> Option<io::Result<Vec<SocketAddr>>> {
    let mut matched = false;
    let mut addresses = Vec::new();
    for line in contents.lines() {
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

/// Resolve only an explicitly configured control server, before and after
/// utun activation. No system lookup against supplemental VPN resolvers.
pub fn control_addresses(addr: &str) -> io::Result<Vec<SocketAddr>> {
    if let Ok(ip) = addr.parse::<SocketAddr>() {
        if virtual_ip(ip.ip())
            || ip.ip().is_unspecified()
            || ip.ip().is_multicast()
            || ip.ip().to_canonical() != ip.ip()
        {
            return Err(ErrorKind::PermissionDenied.into());
        }
        return Ok(vec![ip]);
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
    if let Ok(contents) = std::fs::read_to_string("/etc/hosts")
        && let Some(found) = host_entries(&contents, &host, port)
    {
        return found;
    }
    let physical = if_addrs::get_if_addrs()?
        .into_iter()
        .filter(pagalink_underlay::physical)
        .filter_map(|link| NonZeroU32::new(link.index?))
        .collect();
    let default = physical_default(false)
        .or_else(|_| physical_default(true))
        .ok();
    let config = output("/usr/sbin/scutil", &["--dns"])?;
    let servers = scoped_servers(&config, &host, &physical, default);
    for resolver in servers.iter().take(2) {
        let mut addrs = Vec::new();
        for kind in [TYPE::A, TYPE::AAAA] {
            if let Ok(result) = lookup(&host, port, resolver, kind) {
                addrs.extend(result);
            }
        }
        if !addrs.is_empty() {
            return Ok(addrs);
        }
    }
    Err(ErrorKind::NetworkUnreachable.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn control_aliases_are_exact_and_cannot_point_to_the_virtual_pool() {
        let text = "192.0.2.4 primary.test Control.Test. # other.test\n198.19.0.6 blocked.test\n::ffff:198.19.0.8 mapped.test\n";
        assert_eq!(
            host_entries(text, "control.test", 8443).unwrap().unwrap(),
            ["192.0.2.4:8443".parse::<SocketAddr>().unwrap()]
        );
        assert!(host_entries(text, "other.test", 443).is_none());
        assert!(host_entries(text, "blocked.test", 443).unwrap().is_err());
        assert!(host_entries(text, "mapped.test", 443).unwrap().is_err());
        assert!(control_addresses("[::ffff:198.19.0.7]:443").is_err());
    }

    #[test]
    fn control_dns_binds_before_sending_and_validates_a_and_aaaa_replies() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut resolver = Resolver {
            domain: String::new(),
            server: socket.local_addr().unwrap(),
            interface: None,
            order: 0,
        };
        assert_eq!(
            lookup("control.test", 7443, &resolver, TYPE::A)
                .unwrap_err()
                .kind(),
            ErrorKind::NetworkUnreachable
        );
        resolver.interface = Some(index("lo0").unwrap());
        let server = std::thread::spawn(move || {
            for (kind, ip) in [
                (1u16, "192.0.2.8"),
                (28, "2001:db8::8"),
                (1, "198.19.0.55"),
                (28, "::ffff:198.19.0.55"),
            ] {
                let mut buf = [0u8; 512];
                let (len, peer) = socket.recv_from(&mut buf).unwrap();
                assert_eq!(&buf[len - 4..len - 2], &kind.to_be_bytes());
                let mut reply = buf[..len].to_vec();
                reply[2] |= 0x80;
                reply[7] = 1;
                reply.extend_from_slice(&[0xc0, 0x0c]);
                reply.extend_from_slice(&kind.to_be_bytes());
                reply.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
                let answer = match ip.parse::<IpAddr>().unwrap() {
                    IpAddr::V4(ip) => ip.octets().to_vec(),
                    IpAddr::V6(ip) => ip.octets().to_vec(),
                };
                reply.extend_from_slice(&(answer.len() as u16).to_be_bytes());
                reply.extend_from_slice(&answer);
                socket.send_to(&reply, peer).unwrap();
            }
        });
        for (kind, addr) in [
            (TYPE::A, "192.0.2.8:7443"),
            (TYPE::AAAA, "[2001:db8::8]:7443"),
        ] {
            assert_eq!(
                lookup("control.test", 7443, &resolver, kind).unwrap(),
                [addr.parse::<SocketAddr>().unwrap()]
            );
        }
        for kind in [TYPE::A, TYPE::AAAA] {
            assert!(
                lookup("control.test", 7443, &resolver, kind)
                    .unwrap_or_default()
                    .is_empty()
            );
        }
        server.join().unwrap();
    }

    #[test]
    fn a_second_vpn_cannot_be_an_underlay_or_a_control_resolver() {
        let table = "default link#9 UGSc utun12\ndefault link#2 UGB en2\n0/1 link#3 UGSc en3\ndefault link#4 UGScI en4";
        assert_eq!(physical_name(table), Some("en4"));
        assert_eq!(
            physical_name(&format!("{table}\ndefault link#5 UGSc en5")),
            Some("en5")
        );
        assert!(physical_name("default link#9 UGSc utun9").is_none());
        let config = "resolver #1\n domain : home.test\n nameserver[0] : 198.19.0.2\nresolver #2\n domain : home.test\n nameserver[0] : 192.0.2.1\n if_index : 7 (utun3)\nresolver #3\n nameserver[0] : 192.0.2.2\n if_index : 4 (en4)\nDNS configuration (for scoped queries)\nresolver #1\n domain : home.test\n nameserver[0] : 192.0.2.3\n if_index : 4 (en4)";
        let device = NonZeroU32::new(4).unwrap();
        let servers = scoped_servers(config, "control.home.test", &[device].into(), Some(device));
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].server, "192.0.2.3:53".parse().unwrap());
        assert!(scoped_servers(config, "control.home.test", &BTreeSet::new(), None).is_empty());
    }
    #[test]
    fn literal_control_address_never_uses_synthetic_dns() {
        assert!(control_addresses("198.19.0.55:443").is_err());
        assert_eq!(
            control_addresses("192.0.2.4:8443").unwrap(),
            ["192.0.2.4:8443".parse::<SocketAddr>().unwrap()]
        );
        assert!(
            control_addresses("localhost:443")
                .unwrap()
                .iter()
                .all(|a| a.ip().is_loopback())
        );
    }
}
