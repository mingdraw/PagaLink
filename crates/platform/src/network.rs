//! A transient, process-local indication of link changes. Do not persist or log it.
use if_addrs::Interface;
use ipnet::Ipv4Net;
use std::{collections::BTreeSet, net::IpAddr, num::NonZeroU32};

#[derive(Clone, PartialEq, Eq, Default)]
pub struct NetworkEvent {
    pub sleeping: bool,
    /// None selects native sampling. An explicit empty snapshot means offline.
    pub network: Option<Network>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Network {
    links: BTreeSet<(Option<u32>, IpAddr)>,
    lan: BTreeSet<(Ipv4Net, NonZeroU32)>,
    has_link: bool,
}

impl Network {
    pub fn from_host(
        has_link: bool,
        interfaces: impl IntoIterator<Item = (Ipv4Net, NonZeroU32)>,
    ) -> Self {
        let lan = interfaces
            .into_iter()
            .filter(|(net, _)| {
                has_link
                    && net.prefix_len() > 0
                    && !net.addr().is_loopback()
                    && !net.addr().is_link_local()
                    && !net.addr().is_multicast()
            })
            .map(|(net, id)| (net.trunc(), id))
            .collect();
        Self {
            links: BTreeSet::new(),
            lan,
            has_link,
        }
    }
    pub fn read() -> Option<Self> {
        Some(Self::from_links(if_addrs::get_if_addrs().ok()?))
    }
    fn from_links(interfaces: Vec<Interface>) -> Self {
        let mut links = BTreeSet::new();
        let mut lan = BTreeSet::new();
        let mut has_link = false;
        for link in interfaces.into_iter()
            .filter(|link| link.is_oper_up() && !link.is_loopback() && !link.is_link_local())
            // Bringing up our own temporary interface must not invalidate
            // every authenticated session or cause a spurious login prompt.
            .filter(|link| !matches!(link.ip(), IpAddr::V4(ip) if ip.octets()==[198,19,0,1])
                   && !matches!(link.ip(), IpAddr::V6(ip) if ip.segments()==[0xfd7a,0x7061,0x6761,0x6c69,0,0,0,1]))
        {
            links.insert((link.index, link.ip()));
            // Another VPN's utun can remain up while Wi-Fi is still waiting
            // for DHCP. Keep tracking it for changes, not as a wake signal.
            has_link |= pagalink_underlay::physical(&link);
            if let Some(net) = pagalink_underlay::ipv4(&link)
                && let Some(index) = link.index.and_then(NonZeroU32::new)
            {
                lan.insert((net, index));
            }
        }
        Self {
            links,
            lan,
            has_link,
        }
    }
    pub fn local_interfaces(&self) -> impl Iterator<Item = (Ipv4Net, NonZeroU32)> + '_ {
        self.lan.iter().copied()
    }
    pub fn has_link(&self) -> bool {
        self.has_link
    }
    pub fn changed(last: &mut Option<Self>, next: Option<Self>) -> bool {
        let Some(next) = next else { return false };
        let changed = last.as_ref().is_some_and(|previous| next != *previous);
        *last = Some(next);
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compares_membership_and_handles_disappearance_without_logging_addresses() {
        let active = || Network {
            links: [(Some(1), IpAddr::from([192, 0, 2, 1]))].into(),
            lan: BTreeSet::new(),
            has_link: true,
        };
        let mut last = None;
        assert!(active().has_link());
        assert!(!Network::from_links(vec![]).has_link());
        assert!(!Network::changed(&mut last, Some(active())));
        assert!(!Network::changed(&mut last, None));
        assert!(!Network::changed(&mut last, Some(active())));
        assert!(Network::changed(
            &mut last,
            Some(Network::from_links(vec![]))
        ));
        assert!(Network::changed(&mut last, Some(active())));
    }
    #[cfg(not(windows))]
    #[test]
    fn direct_subnets_follow_active_physical_interfaces_and_mask_changes() {
        use if_addrs::{IfAddr, IfOperStatus, Ifv4Addr};
        let nic = |name: &str, prefix| Interface {
            name: name.to_owned(),
            addr: IfAddr::V4(Ifv4Addr {
                ip: [192, 0, 2, 130].into(),
                netmask: Ipv4Net::new([192, 0, 2, 130].into(), prefix)
                    .unwrap()
                    .netmask(),
                prefixlen: prefix,
                broadcast: None,
            }),
            index: Some(2),
            is_p2p: false,
            oper_status: IfOperStatus::Up,
            mac_addr: Some(if_addrs::MacAddr([2, 0, 0, 0, 0, 1])),
            #[cfg(windows)]
            adapter_name: String::new(),
        };
        assert!(Network::from_links(vec![nic("en0", 24)]).has_link());
        #[cfg(target_os = "macos")]
        assert!(!Network::from_links(vec![nic("utun3", 24)]).has_link());
        let mut point = nic("en1", 19);
        point.is_p2p = true;
        let mut down = nic("en2", 18);
        down.oper_status = IfOperStatus::Down;
        let mut wrong = nic("en3", 20);
        if let IfAddr::V4(ref mut addr) = wrong.addr {
            addr.netmask = [255, 0, 255, 0].into();
        }
        let sample = |prefix| {
            Network::from_links(vec![
                nic("en0", prefix),
                nic("utun3", 16),
                nic("bridge10", 12),
                nic("en4", 0),
                point.clone(),
                down.clone(),
                wrong.clone(),
            ])
        };
        let mut previous = Some(sample(24));
        let next = sample(25);
        assert_eq!(
            next.local_interfaces().collect::<Vec<_>>(),
            [(
                "192.0.2.128/25".parse::<Ipv4Net>().unwrap(),
                NonZeroU32::new(2).unwrap()
            )]
        );
        assert!(Network::changed(&mut previous, Some(next)));
    }
}
