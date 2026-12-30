//! Capture VPN prefixes, plus ordinary traffic only when explicitly requested.
//! Keep reserved addresses and the original upstream paths out of both modes.
use crate::{dns::Policy, forward::Link};
use ipnet::{IpNet, Ipv4Net, Ipv4Subnets, Ipv6Net, Ipv6Subnets};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

const MAX_ROUTES: usize = 16384;
const MAX_ADDRESSES: u64 = 1 << 28;
const TOO_BROAD: &str = "VPN 地址范围过大，已停止虚拟网卡以保留系统网络";
const TOO_MANY: &str = "VPN 路由过多，已停止虚拟网卡";
pub use pagalink_tun_protocol::POOL as VIRTUAL;

pub type Routes = BTreeSet<Ipv4Net>;
pub type Routes6 = BTreeSet<Ipv6Net>;

#[derive(Default, Clone, PartialEq, Eq, Debug)]
pub struct Plan {
    pub v4: Routes,
    pub v6: Routes6,
    pub full: bool,
}

/// A complete replacement, never a patch. Included routes already have
/// exceptions subtracted. The virtual pool is installed separately from
/// business grants and can only be consumed by the hostname mapper.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutePlan {
    pub full: bool,
    pub included: Vec<IpNet>,
    pub excluded: Vec<IpNet>,
    pub domains: Vec<String>,
    pub resolver: Ipv4Addr,
}

impl RoutePlan {
    pub fn new(policy: &Policy, link: &Link, full: bool) -> Result<Self, &'static str> {
        let domains = if full {
            policy.full_domains()
        } else {
            policy.domains()
        };
        Self::with_domains(policy, link, full, domains)
    }

    pub(crate) fn with_domains(
        policy: &Policy,
        link: &Link,
        full: bool,
        domains: String,
    ) -> Result<Self, &'static str> {
        if policy.collision || link.exempt().any(crate::dns::virtual_ip) {
            return Err("临时地址池与现有网络冲突");
        }
        if full && !policy.all_traffic {
            return Err("尚未启用全部流量");
        }
        let plan = Plan::new(policy, link, full)?;
        let mut included: Vec<_> = plan
            .v4
            .into_iter()
            .map(IpNet::V4)
            .chain(plan.v6.into_iter().map(IpNet::V6))
            .collect();
        let mut excluded = BTreeSet::new();
        for value in [
            "0.0.0.0/8",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "224.0.0.0/3",
            "::/128",
            "::1/128",
            "fe80::/10",
            "ff00::/8",
        ] {
            excluded.insert(value.parse::<IpNet>().expect("constant prefix"));
        }
        for ip in link
            .exempt()
            .chain(link.router.map(IpAddr::V4))
            .chain(link.controls.iter().copied())
        {
            if !included.iter().any(|net| net.contains(&ip)) {
                excluded.insert(IpNet::from(ip));
            }
        }
        included.push(VIRTUAL.into());
        for local in link
            .attached
            .iter()
            .copied()
            .chain(policy.local.subnets().iter().copied().map(IpNet::V4))
        {
            // A more specific grant by another VPN still wins over the LAN.
            if !included
                .iter()
                .any(|net| net.contains(&local.network()) || local.contains(&net.network()))
            {
                excluded.insert(local);
            }
        }
        if domains.len() > 256 * 1024 || domains.lines().count() > 4096 {
            return Err("分域 DNS 规则过多");
        }
        Ok(Self {
            full,
            included,
            excluded: excluded.into_iter().collect(),
            domains: domains.lines().map(String::from).collect(),
            resolver: crate::dns::RESOLVER,
        })
    }
}

#[test]
fn host_plan_requires_opt_in_and_keeps_pool_separate_from_business_routes() {
    let mut policy = Policy::default();
    policy.add_resource(
        pagalink_contracts::Protocol::ATrust,
        &pagalink_contracts::Pattern::parse("*.corp.test").unwrap(),
    );
    let link = Link {
        v4: std::num::NonZeroU32::new(1),
        router: Some(Ipv4Addr::new(192, 0, 2, 1)),
        ..Default::default()
    };
    assert!(RoutePlan::new(&policy, &link, true).is_err());
    let split = RoutePlan::new(&policy, &link, false).unwrap();
    assert_eq!(split.included, [IpNet::V4(VIRTUAL)]);
    assert_eq!(split.domains, ["corp.test"]);
    let windows =
        RoutePlan::with_domains(&policy, &link, false, policy.nrpt_domains(false)).unwrap();
    assert_eq!(windows.domains, [".corp.test"]);
    assert_eq!(windows.included, split.included);
    policy.all_traffic = true;
    let full = RoutePlan::new(&policy, &link, true).unwrap();
    assert!(full.excluded.contains(&"192.0.2.1/32".parse().unwrap()));
    assert!(
        !full
            .included
            .iter()
            .any(|n| n.contains(&IpAddr::from([192, 0, 2, 1])))
    );
    assert!(
        full.included
            .iter()
            .any(|n| n.contains(&IpAddr::from([192, 0, 2, 2])))
    );
}

// Work with half-open u64 intervals so 255.255.255.255 + 1 never wraps.
fn span(ip: Ipv4Addr) -> u64 {
    u64::from(ip.to_bits())
}
fn append(result: &mut Routes, start: u64, end: u64) -> Result<(), &'static str> {
    if start < end {
        result.extend(Ipv4Subnets::new(
            Ipv4Addr::from_bits(start as u32),
            Ipv4Addr::from_bits((end - 1) as u32),
            4,
        ));
        if result.len() > MAX_ROUTES {
            return Err(TOO_MANY);
        }
    }
    Ok(())
}

pub fn plan(policy: &Policy, link: &Link) -> Result<Routes, &'static str> {
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for &(first, last) in &policy.ranges {
        let (start, end) = (span(first), span(last) + 1);
        if start >= end {
            return Err(TOO_BROAD);
        }
        if let Some((_, prev_end)) = ranges.last_mut()
            && start <= *prev_end
        {
            *prev_end = end.max(*prev_end);
        } else {
            ranges.push((start, end));
        }
    }
    if ranges.iter().map(|(start, end)| end - start).sum::<u64>() > MAX_ADDRESSES {
        return Err(TOO_BROAD);
    }

    prefixes(ranges, link, &[])
}

fn prefixes(
    ranges: Vec<(u64, u64)>,
    link: &Link,
    local: &[Ipv4Net],
) -> Result<Routes, &'static str> {
    // Keep local control traffic and the original resolver path independent
    // even when a VPN publishes an entire private class-A network.
    let mut keep = vec![
        (0, 1 << 24),               // unspecified
        (127 << 24, 128 << 24),     // loopback
        (0xa9fe_0000, 0xa9ff_0000), // link-local
        (0xc613_0000, 0xc614_0000), // static synthetic address pool
        (0xe000_0000, 1 << 32),     // multicast and reserved
    ];
    for ip in link
        .router
        .into_iter()
        .chain(link.exempt().filter_map(|a| match a {
            IpAddr::V4(ip) => Some(ip),
            _ => None,
        }))
    {
        keep.push((span(ip), span(ip) + 1));
    }
    keep.extend(
        local
            .iter()
            .map(|net| (span(net.network()), span(net.broadcast()) + 1)),
    );
    keep.sort_unstable();
    let mut result = Routes::new();
    for (mut start, end) in ranges {
        for &(from, to) in &keep {
            if from >= end || start >= end {
                break;
            }
            if to > start {
                append(&mut result, start, from)?;
                start = to;
            }
        }
        append(&mut result, start, end)?;
    }
    Ok(result)
}

// Add only the portion outside connected subnets. For example, installing
// 2000::/3 over a physical /64 would fail Windows' exclusivity check and
// send an unbound LAN connection through Linux's policy table. Both bounds
// are inclusive and below u128::MAX for the two supported unicast ranges.
fn ipv6_ranges(
    policy: &Policy,
    link: &Link,
    capture_all: bool,
) -> Result<Vec<(u128, u128)>, &'static str> {
    let mut ranges = Vec::new();
    let mut budgets = [1u128 << 124, 1u128 << 120];
    for &net in &policy.ranges6 {
        if !pagalink_contracts::Pattern::Network6(net).split_ipv6() {
            return Err(TOO_BROAD);
        }
        let first = net.network().to_bits();
        let last = net.broadcast().to_bits();
        // Ordered prefixes can only be disjoint or nested.
        if ranges.last().is_some_and(|&(_, end)| first <= end) {
            continue;
        }
        let budget = &mut budgets[usize::from(net.network().is_unique_local())];
        *budget = budget.checked_sub(last - first + 1).ok_or(TOO_BROAD)?;
        ranges.push((first, last));
    }
    if !capture_all {
        return Ok(ranges);
    }
    for (mut first, last) in [
        (0x2000_u128 << 112, (0x4000_u128 << 112) - 1),
        (0xfc00_u128 << 112, (0xfe00_u128 << 112) - 1),
    ] {
        for net in &link.attached {
            let IpNet::V6(net) = net else { continue };
            let start = net.network().to_bits();
            let end = net.broadcast().to_bits();
            if first > last || start > last {
                break;
            }
            if start > first {
                ranges.push((first, start - 1));
            }
            first = first.max(end.saturating_add(1));
        }
        if first <= last {
            ranges.push((first, last));
        }
    }
    // Merge the catch-all and the grants before cutting out DNS and control
    // addresses. A grant inside the LAN still needs its own captured route.
    ranges.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::new();
    for (start, end) in ranges {
        if let Some((_, previous)) = merged.last_mut()
            && start <= *previous + 1
        {
            *previous = (*previous).max(end);
        } else {
            merged.push((start, end));
        }
    }
    Ok(merged)
}

// Full capture is an explicit user preference. Gateway resources never
// enable it, and no fallback route can be a default or a split default.
impl Plan {
    pub fn new(policy: &Policy, link: &Link, full: bool) -> Result<Self, &'static str> {
        // Never describe a partial dual-stack interception as full capture.
        // A connected family without a verified uplink can still use split
        // grants via the other family, including an IPv4 proxy to IPv6.
        if full
            && link.attached.iter().any(|net| match net {
                IpNet::V4(_) => link.v4.is_none(),
                IpNet::V6(_) => link.v6.is_none(),
            })
        {
            return Err(crate::driver::NO_EXIT);
        }
        let mut v4 = plan(policy, link)?;
        let mut v6 = Routes6::new();
        if full && link.v4.is_some() {
            // Only the catch-all portion yields here. Specific VPN grants
            // surviving Policy::add_resource stay in the split plan above.
            // The plugin binds control connections directly to the physical
            // interface. Keep unclaimed control IPs native, but don't punch
            // holes in another VPN's business routes at the same IP.
            let mut native = policy.local.subnets().to_vec();
            native.extend(link.attached.iter().filter_map(|net| match net {
                IpNet::V4(net) => Some(*net),
                IpNet::V6(_) => None,
            }));
            native.extend(link.controls.iter().filter_map(|ip| match ip {
                IpAddr::V4(ip) => Some(Ipv4Net::from(*ip)),
                _ => None,
            }));
            v4.extend(prefixes(vec![(0, 1 << 32)], link, &native)?);
            if v4.len() > MAX_ROUTES {
                return Err(TOO_MANY);
            }
        }
        let capture_all6 = full && link.v6.is_some();
        if capture_all6 || !policy.ranges6.is_empty() {
            let exceptions: BTreeSet<_> = link
                .exempt()
                // Headscale binds its own sockets to the original interface.
                // As in IPv4, only unclaimed control IPs can be excluded.
                .chain(link.controls.iter().copied().filter(|ip| {
                    matches!(ip, IpAddr::V6(addr) if !policy.ranges6.iter().any(|net| net.contains(addr)))
                }))
                .filter_map(|ip| match ip {
                    IpAddr::V6(addr) => Some(addr.to_bits()),
                    _ => None,
                })
                .collect();
            for (first, last) in ipv6_ranges(policy, link, capture_all6)? {
                let mut start = first;
                for &addr in exceptions
                    .range(first..=last)
                    .chain(std::iter::once(&(last + 1)))
                {
                    if start < addr {
                        v6.extend(Ipv6Subnets::new(
                            Ipv6Addr::from_bits(start),
                            Ipv6Addr::from_bits(addr - 1),
                            3,
                        ));
                        if v6.len() > 4096 {
                            return Err(TOO_MANY);
                        }
                    }
                    start = addr + 1;
                }
            }
        }
        Ok(Self { v4, v6, full })
    }
}

fn destinations<'a>(table: &'a str, name: &str) -> impl Iterator<Item = &'a str> {
    table.lines().filter_map(move |line| {
        let mut row = line.split_whitespace();
        let addr = row.next()?;
        let flags = row.nth(1)?;
        (row.next()? == name && flags.contains('U') && !flags.contains(['I', 'R', 'B']))
            .then_some(addr)
    })
}

// A network change may replace the physical IPv6 default while a full
// tunnel is running. Verify withdrawal as well as installation.
pub fn installed6(table: &str, name: &str, routes: &Routes6, previous: &Routes6) -> bool {
    let mut found = Routes6::new();
    for addr in destinations(table, name) {
        if addr == "default" {
            return false;
        }
        if let Ok(net) = addr
            .parse::<Ipv6Net>()
            .or_else(|_| addr.parse::<Ipv6Addr>().map(Into::into))
        {
            if net.prefix_len() < 3 {
                return false;
            }
            found.insert(net);
        }
    }
    routes.is_subset(&found) && previous.difference(routes).all(|n| !found.contains(n))
}

// Darwin netstat shortens network destinations ("10", "10.1/16",
// "192.168.1") and prints host routes with or without "/32".
pub fn destination(value: &str) -> Option<Ipv4Net> {
    if value == "default" {
        return Some(Ipv4Net::default());
    }
    let (address, prefix) = match value.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix.parse::<u8>().ok()?)),
        None => (value, None),
    };
    let mut bytes = [0u8; 4];
    let mut bits = 0;
    for (i, part) in address.split('.').enumerate() {
        *bytes.get_mut(i)? = part.parse().ok()?;
        bits += 8;
    }
    Some(
        Ipv4Net::new(bytes.into(), prefix.unwrap_or(bits))
            .ok()?
            .trunc(),
    )
}

// The dynamic store acknowledges publication before configd commits routes.
// Require the virtual network and every requested prefix on this utun before
// showing "running". Never accept a default or split default on our device.
pub fn installed(table: &str, name: &str, routes: &Routes, previous: &Routes) -> bool {
    let mut found = Routes::new();
    for net in destinations(table, name).filter_map(destination) {
        if net.prefix_len() < 4 {
            return false;
        }
        found.insert(net);
    }
    found.contains(&VIRTUAL)
        && routes.is_subset(&found)
        && previous.difference(routes).all(|net| !found.contains(net))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::resolvers;
    use pagalink_contracts::Pattern;

    fn policy(nets: &[&str]) -> Policy {
        let mut policy = Policy::default();
        for net in nets {
            policy
                .ranges
                .insert(Pattern::parse(net).unwrap().interval().unwrap());
        }
        policy
    }
    fn covers(routes: &Routes, address: &str) -> bool {
        let a: Ipv4Addr = address.parse().unwrap();
        routes.iter().any(|net| net.contains(&a))
    }

    #[test]
    fn dual_stack_full_capture_without_a_tailnet_preserves_lans_and_explicit_grants() {
        let mut p = Policy::default();
        p.all_traffic = true;
        let link = Link {
            v4: std::num::NonZeroU32::new(4),
            v6: std::num::NonZeroU32::new(7),
            attached: [
                "192.0.2.0/24",
                "2001:db8:1::/64",
                "2001:db8:1::10/128",
                "fd00:7::/64",
            ]
            .map(|s| s.parse().unwrap())
            .into(),
            ..Default::default()
        };
        let full = RoutePlan::new(&p, &link, true).unwrap();
        for net in &link.attached {
            assert!(full.excluded.contains(net));
            assert!(
                !full
                    .included
                    .iter()
                    .any(|n| { n.contains(&net.network()) || net.contains(&n.network()) })
            );
        }
        p.add_resource(
            pagalink_contracts::Protocol::ATrust,
            &Pattern::parse("192.0.2.4").unwrap(),
        );
        p.ranges6.insert("2001:db8:1::40/126".parse().unwrap());
        let missing_v6 = Link {
            v6: None,
            ..link.clone()
        };
        assert!(RoutePlan::new(&p, &missing_v6, false).is_ok());
        assert_eq!(
            RoutePlan::new(&p, &missing_v6, true),
            Err(crate::driver::NO_EXIT)
        );
        for all in [false, true] {
            let routes = RoutePlan::new(&p, &link, all).unwrap();
            let captured = |v: &str| {
                let addr = v.parse::<IpAddr>().unwrap();
                routes.included.iter().any(|n| n.contains(&addr))
            };
            for addr in ["192.0.2.4", "2001:db8:1::40", "2001:db8:1::43"] {
                assert!(captured(addr));
                assert!(
                    !routes
                        .excluded
                        .iter()
                        .any(|n| n.contains(&addr.parse::<IpAddr>().unwrap()))
                );
            }
            for addr in [
                "192.0.2.5",
                "2001:db8:1::10",
                "2001:db8:1::44",
                "fd00:7::ff",
            ] {
                assert!(!captured(addr));
            }
            for addr in ["198.51.100.5", "2001:db8:2::1", "fd00:6::1"] {
                assert_eq!(captured(addr), all);
            }
        }
    }

    #[test]
    fn tailnet_lan_is_native_in_both_modes_without_erasing_other_claims() {
        use pagalink_contracts::Protocol;
        let link = Link {
            v4: std::num::NonZeroU32::new(8),
            bypass: ["192.168.4.9:9443".parse().unwrap()].into(),
            ..Default::default()
        };
        let mut p = Policy::default();
        p.local = pagalink_core::LocalNetworks::new(["192.168.3.0/24".parse().unwrap()]);
        for rule in [
            "192.168.0.0/16",
            "192.168.3.0/24",
            "192.168.3.1/32",
            "192.168.3.2",
        ] {
            p.add_resource(Protocol::Tailscale, &Pattern::parse(rule).unwrap());
        }
        p.add_resource(
            Protocol::AnyConnect,
            &Pattern::parse("192.168.3.128/25").unwrap(),
        );
        for full in [false, true] {
            let routes = Plan::new(&p, &link, full).unwrap().v4;
            for kept in ["192.168.3.0", "192.168.3.1", "192.168.3.127", "192.168.4.9"] {
                assert!(!covers(&routes, kept), "{kept}");
            }
            for remote in [
                "192.168.2.255",
                "192.168.3.2",
                "192.168.3.128",
                "192.168.4.0",
            ] {
                assert!(covers(&routes, remote), "{remote}");
            }
            assert_eq!(covers(&routes, "203.0.113.8"), full);
        }
    }

    #[test]
    fn headscale_control_sockets_do_not_exempt_another_vpns_business_address() {
        let link = Link {
            v4: std::num::NonZeroU32::new(8),
            controls: ["192.0.2.44".parse().unwrap(), "192.0.2.45".parse().unwrap()].into(),
            ..Default::default()
        };
        for full in [false, true] {
            let plan = Plan::new(&policy(&["192.0.2.44"]), &link, full).unwrap();
            assert!(covers(&plan.v4, "192.0.2.44"));
            assert!(!covers(&plan.v4, "192.0.2.45"));
            assert_eq!(covers(&plan.v4, "192.0.2.46"), full);
        }
    }

    #[test]
    fn native_internet_dns_router_and_localhost_never_require_the_forwarder() {
        let link = Link {
            router: Some("10.0.0.1".parse().unwrap()),
            dns: resolvers("resolver #1\n nameserver[0] : 10.0.0.53\n nameserver[1] : 10.0.0.54\n"),
            ..Link::default()
        };
        assert!(plan(&Policy::default(), &link).unwrap().is_empty());
        let p = policy(&[
            "10.0.0.0/8",
            "10.0.0.53",
            "127.0.0.1",
            "169.254.1.2",
            "224.0.0.1",
            "255.255.255.255",
        ]);
        let routes = plan(&p, &link).unwrap();
        for ip in [
            "10.0.0.1",
            "10.0.0.53",
            "10.0.0.54",
            "127.0.0.1",
            "169.254.1.2",
            "224.0.0.1",
            "255.255.255.255",
            "192.168.1.2",
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
        ] {
            assert!(!covers(&routes, ip), "{ip}");
        }
        for ip in [
            "10.0.0.0",
            "10.0.0.2",
            "10.0.0.52",
            "10.0.0.55",
            "10.255.255.255",
        ] {
            assert!(covers(&routes, ip), "{ip}");
        }
        let new = plan(&p, &Link::default()).unwrap();
        assert!(covers(&new, "10.0.0.53"));
    }

    #[test]
    fn split_ipv6_keeps_exceptions_and_requires_specific_non_overlapping_prefixes() {
        let link = Link {
            native_dns: ["2001:db8::53".parse().unwrap()].into(),
            bypass: ["[fd01::1]:443".parse().unwrap()].into(),
            controls: ["2001:db8::7".parse().unwrap(), "fd03::5".parse().unwrap()].into(),
            ..Link::default()
        };
        let mut p = Policy::default();
        for cidr in [
            "2001:db8::/64",
            "2001:db8::/96",
            "fd01::/64",
            "2001:db8:1::8",
        ] {
            p.add_resource(
                pagalink_contracts::Protocol::Mihomo,
                &pagalink_contracts::Pattern::parse(cidr).unwrap(),
            );
        }
        let split = Plan::new(&p, &link, false).unwrap();
        let contains = |ip: &str| {
            split
                .v6
                .iter()
                .filter(|n| n.contains(&ip.parse::<Ipv6Addr>().unwrap()))
                .count()
        };
        for ip in ["2001:db8::1", "2001:db8::7", "fd01::2", "2001:db8:1::8"] {
            assert_eq!(contains(ip), 1, "{ip}");
        }
        for ip in ["2001:db8::53", "fd01::1", "2001:db8:1::9", "fe80::1"] {
            assert_eq!(contains(ip), 0, "{ip}");
        }
        let full = Plan::new(
            &p,
            &Link {
                v6: std::num::NonZeroU32::new(4),
                ..link.clone()
            },
            true,
        )
        .unwrap();
        assert!(
            full.v6
                .iter()
                .any(|net| net.contains(&"2001:db8::7".parse::<Ipv6Addr>().unwrap()))
        );
        assert!(
            !full
                .v6
                .iter()
                .any(|net| net.contains(&"fd03::5".parse::<Ipv6Addr>().unwrap()))
        );
        for cidrs in [
            ["fd7a:7061:6761:6c69::1/128", "fd00::/8"],
            ["::/0", "fd00::/8"],
            ["fc00::/8", "fd00::/8"],
            ["2000::/4", "3000::/4"],
        ] {
            p.ranges6 = cidrs.map(|n| n.parse().unwrap()).into();
            assert_eq!(Plan::new(&p, &link, false), Err(TOO_BROAD));
        }
    }

    #[test]
    fn full_capture_has_native_resolvers_and_endpoints_and_reverts_to_split() {
        let link = Link {
            v4: std::num::NonZeroU32::new(8),
            v6: std::num::NonZeroU32::new(8),
            router: Some([10, 0, 0, 1].into()),
            dns: resolvers(
                "resolver #1\n nameserver[0] : 10.0.0.53\n nameserver[1] : 2001:db8::53\n",
            ),
            bypass: [
                "203.0.113.77:443".parse().unwrap(),
                "[2001:db8::1]:443".parse().unwrap(),
            ]
            .into(),
            ..Link::default()
        };
        let p = policy(&["10.0.0.0/8", "192.0.2.7"]);
        let full = Plan::new(&p, &link, true).unwrap();
        let split = Plan::new(&p, &link, false).unwrap();
        assert!(split.v4.is_subset(&full.v4) && split.v6.is_empty());
        assert!(full.v4.iter().all(|n| n.prefix_len() >= 4));
        assert!(full.v6.iter().all(|n| n.prefix_len() >= 3));
        for ip in [
            "1.1.1.1",
            "192.0.2.1",
            "8.8.8.8",
            "203.0.113.76",
            "203.0.113.78",
        ] {
            assert!(covers(&full.v4, ip) && !covers(&split.v4, ip), "{ip}");
        }
        for ip in [
            "10.0.0.1",
            "10.0.0.53",
            "203.0.113.77",
            "127.0.0.1",
            "198.19.0.2",
            "169.254.1.2",
            "224.0.0.1",
        ] {
            assert!(!covers(&full.v4, ip), "{ip}");
        }
        let contains = |ip: &str| {
            full.v6
                .iter()
                .any(|n| n.contains(&ip.parse::<Ipv6Addr>().unwrap()))
        };
        assert!(contains("2001:db8::2") && contains("fd00::3"));
        for ip in ["::1", "fe80::1", "ff02::1", "2001:db8::1", "2001:db8::53"] {
            assert!(!contains(ip), "{ip}");
        }
        let small = Plan::new(
            &p,
            &Link {
                v6: std::num::NonZeroU32::new(8),
                ..Link::default()
            },
            true,
        )
        .unwrap();
        let table = "2000::/3 link#8 UCS utun8\nfc00::/7 link#8 UCS utun8";
        assert!(installed6(table, "utun8", &small.v6, &split.v6));
        assert!(!installed6(table, "utun8", &split.v6, &small.v6));
        assert!(installed6("", "utun8", &split.v6, &small.v6));
    }
    #[test]
    fn address_ranges_merge_without_capturing_neighbors() {
        let mut p = policy(&["10.0.0.4/30", "10.0.0.6/31", "10.0.0.11"]);
        p.ranges
            .insert(([10, 0, 0, 3].into(), [10, 0, 0, 8].into()));
        let routes = plan(&p, &Link::default()).unwrap();
        for i in 0..=255 {
            assert_eq!(
                covers(&routes, &format!("10.0.0.{i}")),
                (3..=8).contains(&i) || i == 11
            );
        }
        assert_eq!(routes.len(), 4);
    }

    #[test]
    fn all_internet_routes_even_when_split_are_rejected() {
        for p in [
            policy(&["0.0.0.0/0"]),
            policy(&["0.0.0.0/1", "128.0.0.0/1"]),
            policy(&["16.0.0.0/4", "64.0.0.0/4"]),
        ] {
            assert_eq!(plan(&p, &Link::default()), Err(TOO_BROAD));
        }
        let mut p = Policy::default();
        for i in 0..=MAX_ROUTES {
            let ip = Ipv4Addr::from_bits(0x0a00_0000 + 2 * i as u32);
            p.ranges.insert((ip, ip));
            if i == 1935 {
                assert_eq!(plan(&p, &Link::default()).unwrap().len(), 1936);
            }
        }
        assert_eq!(plan(&p, &Link::default()), Err(TOO_MANY));
    }

    #[test]
    fn require_active_routes_on_the_right_device_and_retire_old_prefixes() {
        let old = plan(&policy(&["10.0.0.0/8"]), &Link::default()).unwrap();
        let new = plan(&policy(&["172.16.2.0/24", "192.0.2.4"]), &Link::default()).unwrap();
        let rows = "default 192.0.2.1 UGScg en0\n198.19/16 link#9 UCS utun9\n172.16.2/24 link#9 U utun9\n192.0.2.4 link#9 UH utun9";
        assert!(installed(rows, "utun9", &new, &old));
        for bad in [
            rows.replace("UH utun9", "UHI utun9"),
            rows.replace("UH utun9", "UH utun8"),
            format!("{rows}\n10 link#9 UCS utun9"),
            format!("{rows}\n0/1 link#9 UCS utun9"),
            format!("{rows}\ndefault link#9 UCS utun9"),
            rows.replace("198.19/16", "198.18/16"),
        ] {
            assert!(!installed(&bad, "utun9", &new, &old));
        }
    }
}
