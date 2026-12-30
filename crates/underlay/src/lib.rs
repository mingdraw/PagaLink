//! Shared identification of physical links. No route or DNS changes.
#![deny(unsafe_code)]
use if_addrs::{IfAddr, Interface};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::{io, net::IpAddr, num::NonZeroU32};

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;
#[cfg(windows)]
pub use windows::{bind_interface, default_route, dns_servers, physical_index, resolve_on};

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "linux")]
pub use linux::{bind_interface, default_route, dns_servers};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DefaultRoute {
    pub interface: NonZeroU32,
    pub gateway: Option<IpAddr>,
    pub metric: u32,
}

#[cfg(any(target_os = "linux", windows, test))]
fn choose(
    routes: impl Iterator<Item = DefaultRoute>,
    eligible: impl Fn(NonZeroU32) -> bool,
) -> io::Result<DefaultRoute> {
    routes
        .filter(|r| {
            eligible(r.interface)
                && r.gateway.is_none_or(|ip| {
                    !ip.is_loopback()
                        && !ip.is_multicast()
                        && !matches!(ip.to_canonical(),IpAddr::V4(a) if a.octets()[..2] == [198,19])
                })
        })
        .min_by_key(|r| (r.metric, r.interface))
        .ok_or_else(|| io::ErrorKind::NetworkUnreachable.into())
}

#[cfg(any(windows, target_os = "linux"))]
pub fn tunnel_active() -> io::Result<bool> {
    Ok(if_addrs::get_if_addrs()?.iter().any(|link| {
        link.ip() == IpAddr::from([198, 19, 0, 1])
            || link.ip() == IpAddr::from([0xfd7au16, 0x7061, 0x6761, 0x6c69, 0, 0, 0, 1])
    }))
}

#[cfg(any(windows, target_os = "linux"))]
pub fn outbound_index(ip: IpAddr) -> io::Result<NonZeroU32> {
    match on_link(ip)? {
        Some(index) => Ok(index),
        None => Ok(default_route(ip.is_ipv6())?.interface),
    }
}

/// Dual-stack listeners may be opened on an IPv4-only physical network.
/// Pin both families before bind. An absent family stays on the same
/// physical interface, never on the tunnel or a future unbound default.
#[cfg(any(windows, target_os = "linux", test))]
fn datagram_indices(
    address: IpAddr,
    dual: bool,
    lookup: impl Fn(IpAddr) -> io::Result<NonZeroU32>,
) -> io::Result<(NonZeroU32, Option<NonZeroU32>)> {
    if !dual || address.is_ipv4() {
        return Ok((lookup(address)?, None));
    }
    let v4 = lookup(IpAddr::from([0; 4]));
    let primary = match lookup(address) {
        Ok(index) => index,
        Err(error)
            if address.is_unspecified() && error.kind() == io::ErrorKind::NetworkUnreachable =>
        {
            *v4.as_ref().map_err(|_| error)?
        }
        Err(error) => return Err(error),
    };
    let v4 = match v4 {
        Ok(index) => index,
        Err(e) if e.kind() == io::ErrorKind::NetworkUnreachable => primary,
        Err(e) => return Err(e),
    };
    Ok((primary, Some(v4)))
}

#[cfg(any(windows, target_os = "linux"))]
pub fn pin_datagram(socket: &socket2::Socket, address: IpAddr) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    use linux::pin_datagram as pin;
    #[cfg(windows)]
    use windows::bind_interface as pin;
    let dual = address.is_ipv6() && !socket.only_v6()?;
    let (primary, other) = datagram_indices(address, dual, outbound_index)?;
    pin(socket, address.is_ipv6(), primary)?;
    if let Some(index) = other {
        pin(socket, false, index)?;
    }
    Ok(())
}

#[test]
fn only_dual_stack_wildcards_can_use_the_other_physical_family() {
    let index = NonZeroU32::new(4).unwrap();
    let v4_only = |ip: IpAddr| {
        ip.is_ipv4()
            .then_some(index)
            .ok_or_else(|| io::ErrorKind::NetworkUnreachable.into())
    };
    let v6 = IpAddr::from([0u16; 8]);
    assert_eq!(
        datagram_indices(v6, true, v4_only).unwrap(),
        (index, Some(index))
    );
    assert!(datagram_indices(v6, false, v4_only).is_err());
    assert!(datagram_indices("2001:db8::1".parse().unwrap(), true, v4_only).is_err());
    assert!(datagram_indices(v6, true, |_| Err(io::ErrorKind::NetworkUnreachable.into())).is_err());
    assert!(
        datagram_indices(v6, true, |ip| if ip.is_ipv4() {
            Ok(index)
        } else {
            Err(io::ErrorKind::PermissionDenied.into())
        })
        .is_err()
    );
    assert_eq!(
        datagram_indices(v6, true, |ip| Ok(if ip.is_ipv4() {
            index
        } else {
            NonZeroU32::MIN
        }))
        .unwrap(),
        (NonZeroU32::MIN, Some(index))
    );
}

#[cfg(any(target_os = "macos", test))]
pub fn ethernet_name(name: &str) -> bool {
    // Ethernet, Thunderbolt, Wi-Fi and USB Ethernet. Exclude awdl, bridges,
    // VM interfaces and every utun, regardless of its assigned IP address.
    name.strip_prefix("en")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

pub fn physical(link: &Interface) -> bool {
    if !link.is_oper_up() || link.is_p2p() || link.is_loopback() {
        return false;
    }
    let Some(_index) = link.index.and_then(NonZeroU32::new) else {
        return false;
    };
    #[cfg(target_os = "macos")]
    {
        ethernet_name(&link.name)
    }
    #[cfg(windows)]
    {
        physical_index(_index)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        link.mac_addr.is_some() && ["en", "eth", "wl"].iter().any(|s| link.name.starts_with(s))
    }
}

/// Only for the login gateway's terminal report. Never fall back to the first
/// interface or open another connection to guess which link carried the login.
pub fn physical_mac(local: IpAddr) -> Option<[u8; 6]> {
    if local.is_loopback() || local.is_unspecified() || local.is_multicast() {
        return None;
    }
    link_mac(&if_addrs::get_if_addrs().ok()?, local)
}

fn link_mac(links: &[Interface], local: IpAddr) -> Option<[u8; 6]> {
    let mut matches = links.iter().filter(|link| link.ip() == local);
    let link = matches.next()?;
    if matches.next().is_some() || !physical(link) {
        return None;
    }
    let mac = link.mac_addr?.0;
    (mac[0] & 1 == 0 && mac != [0; 6] && mac != [2, 0, 0, 0, 0, 0]).then_some(mac)
}

pub fn ipv4(link: &Interface) -> Option<Ipv4Net> {
    let IfAddr::V4(addr) = &link.addr else {
        return None;
    };
    if !physical(link)
        || addr.ip.is_link_local()
        || addr.ip.is_unspecified()
        || addr.ip.is_multicast()
        || addr.ip.is_broadcast()
    {
        return None;
    }
    let net = Ipv4Net::with_netmask(addr.ip, addr.netmask).ok()?.trunc();
    // A missing mask cannot turn all IPv4 into a LAN exception.
    (net.prefix_len() >= 8 && !net.contains(&std::net::Ipv4Addr::new(198, 19, 0, 1))).then_some(net)
}

/// Directly attached networks are independent of the active VPN types. A
/// default route, tunnel or link-local address cannot exempt an entire family.
pub fn connected_prefixes() -> io::Result<std::collections::BTreeSet<IpNet>> {
    let mut prefixes = std::collections::BTreeSet::new();
    for link in if_addrs::get_if_addrs()? {
        if let Some(net) = ipv4(&link) {
            prefixes.insert(net.into());
        } else if let IfAddr::V6(addr) = &link.addr
            && physical(&link)
            && let Ok(net) = Ipv6Net::with_netmask(addr.ip, addr.netmask)
            && local_v6(net)
        {
            prefixes.insert(net.trunc().into());
        }
        if prefixes.len() > 256 {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    Ok(prefixes)
}

fn local_v6(net: Ipv6Net) -> bool {
    net.prefix_len() >= 32 && (net.addr().is_unique_local() || net.addr().segments()[0] >> 13 == 1)
}

/// A self-hosted control server can be on a second Ethernet link which
/// has no default route. Use that physical link, never a VPN prefix.
pub fn on_link(dst: IpAddr) -> io::Result<Option<NonZeroU32>> {
    if dst.is_unspecified() || dst.is_loopback() {
        return Ok(None);
    }
    Ok(select(&if_addrs::get_if_addrs()?, dst))
}

fn select(links: &[Interface], dst: IpAddr) -> Option<NonZeroU32> {
    links
        .iter()
        .filter_map(|link| {
            let index = NonZeroU32::new(link.index?)?;
            let prefix = match (&link.addr, dst) {
                (IfAddr::V4(_), IpAddr::V4(ip)) => {
                    let net = ipv4(link)?;
                    net.contains(&ip).then_some(net.prefix_len())?
                }
                (IfAddr::V6(addr), IpAddr::V6(ip)) if physical(link) => {
                    let net = Ipv6Net::with_netmask(addr.ip, addr.netmask).ok()?;
                    (net.prefix_len() > 0 && net.contains(&ip)).then_some(net.prefix_len())?
                }
                _ => return None,
            };
            Some((prefix, index))
        })
        .max_by_key(|(prefix, index)| (*prefix, std::cmp::Reverse(*index)))
        .map(|(_, index)| index)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ipv6_local_routes_require_a_concrete_unicast_prefix() {
        for prefix in ["2001:db8::7/64", "fd12:1234::1/128"] {
            assert!(local_v6(prefix.parse().unwrap()));
        }
        for prefix in ["::/0", "2000::/3", "fc00::/7", "fe80::1/64", "ff02::1/128"] {
            assert!(!local_v6(prefix.parse().unwrap()));
        }
    }
    #[test]
    fn lower_metric_virtual_or_synthetic_route_never_wins() {
        let route = |n, metric, gateway| DefaultRoute {
            interface: NonZeroU32::new(n).unwrap(),
            metric,
            gateway,
        };
        let routes = [
            route(1, 0, None),
            route(2, 1, Some([198, 19, 0, 2].into())),
            route(3, 20, None),
            route(4, 10, None),
        ];
        assert_eq!(
            choose(routes.into_iter(), |i| i.get() != 1).unwrap(),
            routes[3]
        );
        assert_eq!(
            choose(routes.into_iter(), |_| false).unwrap_err().kind(),
            io::ErrorKind::NetworkUnreachable
        );
    }
    #[cfg(not(windows))]
    #[test]
    fn on_link_control_uses_the_attached_physical_interface() {
        use if_addrs::{IfOperStatus, Ifv4Addr};
        let link = |name: &str, index, prefix| Interface {
            name: name.to_string(),
            index: Some(index),
            is_p2p: false,
            oper_status: IfOperStatus::Up,
            mac_addr: Some(if_addrs::MacAddr([2, 0, 0, 0, 0, 1])),
            addr: IfAddr::V4(Ifv4Addr {
                ip: [192, 0, 2, 1].into(),
                netmask: Ipv4Net::new([192, 0, 2, 1].into(), prefix)
                    .unwrap()
                    .netmask(),
                prefixlen: prefix,
                broadcast: None,
            }),
        };
        let links = [link("utun2", 2, 29), link("en0", 3, 24), link("en1", 5, 26)];
        assert_eq!(select(&links, [192, 0, 2, 5].into()), NonZeroU32::new(5));
        assert_eq!(select(&links, [192, 0, 2, 190].into()), NonZeroU32::new(3));
        assert_eq!(select(&links, [192, 0, 3, 5].into()), None);
        let local = [192, 0, 2, 1].into();
        assert_eq!(link_mac(&links, local), None);
        assert_eq!(link_mac(&links[..1], local), None);
        assert_eq!(link_mac(&links[1..2], local), Some([2, 0, 0, 0, 0, 1]));
        assert_eq!(link_mac(&links[1..2], [192, 0, 2, 2].into()), None);
        for mac in [[0; 6], [0xff; 6], [2, 0, 0, 0, 0, 0]] {
            let mut invalid = link("en0", 3, 24);
            invalid.mac_addr = Some(if_addrs::MacAddr(mac));
            assert_eq!(link_mac(&[invalid], local), None);
        }
    }
    #[test]
    fn only_ethernet_family_interfaces_are_eligible_on_mac() {
        for name in ["en0", "en14"] {
            assert!(ethernet_name(name));
        }
        for name in [
            "en", "en0.1", "utun2", "awdl0", "tun3", "lo0", "ppp0", "bridge1", "vmnet1",
        ] {
            assert!(!ethernet_name(name));
        }
    }
}
