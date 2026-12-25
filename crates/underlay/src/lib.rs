//! Shared identification of physical links. No route or DNS changes.
#![deny(unsafe_code)]
use if_addrs::{IfAddr, Interface};
use ipnet::{Ipv4Net, Ipv6Net};
use std::{io, net::IpAddr, num::NonZeroU32};

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;
#[cfg(windows)]
pub use windows::{physical_index, resolve_on};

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
