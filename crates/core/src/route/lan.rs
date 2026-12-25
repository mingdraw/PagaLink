//! Physical IPv4 networks are transient routing facts, never VPN permissions.
use ipnet::Ipv4Net;
use pagalink_contracts::{Pattern, Protocol};
use std::{net::Ipv4Addr, num::NonZeroU32, sync::Arc};

#[derive(Clone, Default, PartialEq, Eq)]
pub struct LocalNetworks {
    subnets: Arc<[Ipv4Net]>,
    links: Arc<[(Ipv4Net, NonZeroU32)]>,
}

impl LocalNetworks {
    pub fn new(nets: impl IntoIterator<Item = Ipv4Net>) -> Self {
        let nets: Vec<_> = nets.into_iter().map(|net| net.trunc()).collect();
        let mut nets = Ipv4Net::aggregate(&nets);
        nets.sort_unstable_by_key(Ipv4Net::network);
        Self {
            subnets: nets.into(),
            ..Self::default()
        }
    }

    /// Keep the original interface for a direct flow captured because
    /// another VPN owns a different port on the same LAN address.
    pub fn attached(links: impl IntoIterator<Item = (Ipv4Net, NonZeroU32)>) -> Self {
        let mut links: Vec<_> = links.into_iter().collect();
        links.sort_unstable_by_key(|(net, index)| {
            (std::cmp::Reverse(net.prefix_len()), *index, net.network())
        });
        let mut local = Self::new(links.iter().map(|(net, _)| *net));
        local.links = links.into();
        local
    }

    pub fn interface(&self, ip: Ipv4Addr) -> Option<NonZeroU32> {
        self.links
            .iter()
            .find(|(net, _)| net.contains(&ip))
            .map(|(_, i)| *i)
    }

    pub fn subnets(&self) -> &[Ipv4Net] {
        &self.subnets
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        self.subnets.iter().any(|net| net.contains(&ip))
    }

    /// A node has an exact resource. A subnet-router /32 is still a subnet.
    pub fn overlaps(&self, protocol: Protocol, pattern: &Pattern) -> bool {
        self.intersections(protocol, pattern).next().is_some()
    }

    pub fn intersections(
        &self,
        protocol: Protocol,
        pattern: &Pattern,
    ) -> impl Iterator<Item = Ipv4Net> + '_ {
        let subnet = match (protocol, pattern) {
            (Protocol::Tailscale, Pattern::Network(net)) => Some(*net),
            _ => None,
        };
        subnet.into_iter().flat_map(|net| {
            self.subnets.iter().filter_map(move |lan| {
                if lan.contains(&net) {
                    Some(net)
                } else {
                    net.contains(lan).then_some(*lan)
                }
            })
        })
    }

    /// Preserve the remote portion of a larger route. The returned ranges
    /// are only for automatic routing and conflict display, never for IPC.
    pub fn remote_ranges(&self, net: Ipv4Net) -> Vec<(Ipv4Addr, Ipv4Addr)> {
        let mut first = net.network();
        let last = net.broadcast();
        let mut ranges = Vec::new();
        for lan in self.subnets.iter() {
            if lan.network() > last {
                break;
            }
            if lan.broadcast() < first {
                continue;
            }
            if first < lan.network() {
                ranges.push((first, Ipv4Addr::from_bits(lan.network().to_bits() - 1)));
            }
            if lan.broadcast() >= last {
                return ranges;
            }
            first = Ipv4Addr::from_bits(lan.broadcast().to_bits() + 1);
        }
        ranges.push((first, last));
        ranges
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn display_only_the_intersection_and_bind_on_the_actual_interface() {
        let lan = LocalNetworks::attached([
            ("192.0.2.0/24".parse().unwrap(), NonZeroU32::new(7).unwrap()),
            ("192.0.2.0/25".parse().unwrap(), NonZeroU32::new(9).unwrap()),
        ]);
        assert_eq!(lan.interface([192, 0, 2, 8].into()), NonZeroU32::new(9));
        assert_eq!(lan.interface([192, 0, 2, 160].into()), NonZeroU32::new(7));
        assert_eq!(lan.interface([192, 0, 3, 9].into()), None);
        for (offered, actual) in [
            ("192.0.0.0/16", "192.0.2.0/24"),
            ("192.0.2.128/26", "192.0.2.128/26"),
        ] {
            let pattern = Pattern::parse(offered).unwrap();
            let mut overlaps = lan.intersections(Protocol::Tailscale, &pattern);
            assert_eq!(overlaps.next(), Some(actual.parse().unwrap()));
            assert_eq!(overlaps.next(), None);
        }
    }
    #[test]
    fn intersect_only_subnet_grants_and_split_around_each_active_lan() {
        let lan = LocalNetworks::new(
            ["192.168.5.0/24", "192.168.1.0/24", "192.168.1.0/25"].map(|s| s.parse().unwrap()),
        );
        let net = "192.168.0.0/16".parse().unwrap();
        assert!(lan.overlaps(Protocol::Tailscale, &Pattern::Network(net)));
        assert!(!lan.overlaps(Protocol::FortiClient, &Pattern::Network(net)));
        assert!(!lan.overlaps(Protocol::Tailscale, &Pattern::parse("192.168.1.7").unwrap()));
        assert!(lan.overlaps(
            Protocol::Tailscale,
            &Pattern::parse("192.168.1.7/32").unwrap()
        ));
        assert!(
            lan.remote_ranges("192.168.1.0/24".parse().unwrap())
                .is_empty()
        );
        assert!(
            lan.remote_ranges("192.168.1.128/25".parse().unwrap())
                .is_empty()
        );
        let result = lan.remote_ranges(net);
        assert_eq!(result.len(), 3);
        for bits in net.network().to_bits()..=net.broadcast().to_bits() {
            let host = Ipv4Addr::from_bits(bits);
            assert_eq!(
                result.iter().any(|&(a, b)| (a..=b).contains(&host)),
                !matches!(host.octets()[2], 1 | 5)
            );
        }
    }
}
