use crate::error::{AtrError, AtrResult};
use crate::types::{ProtocolKind, RouteDecision, RouteHit};
use ipnet::Ipv4Net;
use serde::Deserialize;
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{HashMap, hash_map::Entry};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpResource {
    pub ip_min: Ipv4Addr,
    pub ip_max: Ipv4Addr,
    pub port_min: u16,
    pub port_max: u16,
    pub protocol: String,
    pub app_id: String,
    pub node_group_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainResource {
    /// The gateway sets this on the application, not on individual A records.
    pub addr_pretend: Option<bool>,
    /// Exact application address, scoped to this entry's ports and group.
    pub static_ip: Option<Ipv4Addr>,
    pub port_min: u16,
    pub port_max: u16,
    pub protocol: String,
    pub app_id: String,
    pub node_group_id: String,
}

#[derive(Debug, Clone, Default)]
pub struct ResourceSnapshot {
    pub ip_resources: Vec<IpResource>,
    pub domain_resources: HashMap<String, DomainResource>,
    // PagaLink: a second application on the same name may own other ports.
    pub additional_domains: Vec<(String, DomainResource)>,
    pub dns_resource: HashMap<String, Ipv4Addr>,
    pub dns_server: Option<String>,
    pub dns_backup: Option<String>,
    pub dns_filters: Vec<String>,
    pub dns_exclusions: Vec<String>,
    pub major_node_group: String,
    pub node_groups: HashMap<String, Vec<String>>,
    pub best_nodes: HashMap<String, String>,
    pub excluded_ips: Vec<Ipv4Addr>,
}

#[derive(Debug, Deserialize)]
struct ClientResourceResponse {
    data: ClientResourceData,
}

#[derive(Debug, Deserialize)]
struct ClientResourceData {
    #[serde(rename = "appList")]
    app_list: AppListResponse,
    #[serde(default, rename = "sdpPolicy")]
    sdp_policy: Option<SdpPolicyResponse>,
}

#[derive(Debug, Deserialize)]
struct AppListResponse {
    data: AppListData,
}

#[derive(Debug, Deserialize)]
struct SdpPolicyResponse {
    #[serde(default)]
    data: Option<SdpPolicyData>,
}

#[derive(Debug, Deserialize)]
struct AppListData {
    #[serde(rename = "appInfo")]
    app_info: Vec<AppInfo>,
    config: AppConfig,
}

#[derive(Debug, Deserialize)]
struct AppInfo {
    apps: Vec<AppEntry>,
}

#[derive(Debug, Deserialize)]
struct AppEntry {
    id: String,
    #[serde(default, rename = "addrPretend", alias = "AddrPretend")]
    addr_pretend: serde_json::Value,
    #[serde(rename = "nodeGroupId")]
    node_group_id: String,
    #[serde(rename = "addressList")]
    address_list: Vec<AddressEntry>,
}

#[derive(Debug, Deserialize)]
struct AddressEntry {
    protocol: String,
    port: String,
    host: String,
    #[serde(default)]
    ip: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct AppConfig {
    #[serde(rename = "nodeGroupConf")]
    node_group_conf: NodeGroupConf,
}

#[derive(Debug, Deserialize)]
struct NodeGroupConf {
    #[serde(rename = "majorNodeGroup")]
    major_node_group: MajorNodeGroup,
    #[serde(rename = "nodeGroupList")]
    node_group_list: Vec<NodeGroupEntry>,
}

#[derive(Debug, Deserialize)]
struct MajorNodeGroup {
    id: String,
}

#[derive(Debug, Deserialize)]
struct NodeGroupEntry {
    id: String,
    #[serde(rename = "addressInfo")]
    address_info: Vec<NodeAddress>,
}

#[derive(Debug, Deserialize)]
struct NodeAddress {
    address: String,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Debug, Deserialize, Default)]
struct SdpPolicyData {
    #[serde(default, rename = "clientOption")]
    client_option: Option<ClientOption>,
}

#[derive(Debug, Deserialize, Default)]
struct ClientOption {
    #[serde(default, rename = "dnsOption")]
    dns_option: Option<DnsOption>,
    #[serde(default, rename = "dnsOptionV2")]
    dns_option_v2: Option<DnsOption>,
}

#[derive(Debug, Deserialize, Default)]
struct DnsOption {
    #[serde(default, rename = "firstDNS")]
    first_dns: Option<String>,
    #[serde(default, rename = "secondDNS")]
    second_dns: Option<String>,
    #[serde(default)]
    enable: serde_json::Value,
    #[serde(default, rename = "autoGenerateTunnelApp")]
    automatic: Option<AutomaticDns>,
    #[serde(flatten)]
    lists: DnsLists,
}

#[derive(Debug, Deserialize)]
struct AutomaticDns {
    #[serde(default)]
    enable: serde_json::Value,
    #[serde(default, rename = "dnsFilterConf")]
    filter: Option<DnsFilter>,
}

#[derive(Debug, Deserialize)]
struct DnsFilter {
    #[serde(default)]
    enable: serde_json::Value,
    #[serde(flatten)]
    lists: DnsLists,
}

#[derive(Debug, Deserialize, Default)]
struct DnsLists {
    #[serde(default, alias = "whiteList")]
    whitelist: serde_json::Value,
    #[serde(default, alias = "blackList")]
    blacklist: serde_json::Value,
}

fn enabled(value: &serde_json::Value) -> bool {
    use serde_json::Value;
    match value {
        Value::Null => true,
        Value::Bool(x) => *x,
        Value::Number(n) => n.as_u64() == Some(1),
        Value::String(s) => matches!(s.as_str(), "1" | "true"),
        _ => false,
    }
}

fn dns_names(value: serde_json::Value) -> Vec<String> {
    use serde_json::Value;
    match value {
        Value::String(s) => vec![s],
        Value::Array(items) => items
            .into_iter()
            .filter_map(|v| match v {
                Value::String(s) => Some(s),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

impl DnsOption {
    fn active(&self) -> bool {
        enabled(&self.enable)
    }

    fn apply(self, snapshot: &mut ResourceSnapshot) {
        snapshot.dns_server = self.first_dns.filter(|s| !s.trim().is_empty());
        snapshot.dns_backup = self.second_dns.filter(|s| !s.trim().is_empty());
        // A nested policy is authoritative. Never resurrect a stale flat
        // whitelist when automatic routing or its filter is disabled.
        let lists = match self.automatic {
            Some(auto) => match auto.filter {
                Some(filter) if enabled(&auto.enable) && enabled(&filter.enable) => filter.lists,
                _ => return,
            },
            None => self.lists,
        };
        snapshot.dns_filters = dns_names(lists.whitelist);
        snapshot.dns_exclusions = dns_names(lists.blacklist);
    }
}

pub fn parse_resource_bytes(resource: &[u8], service_host: &str) -> AtrResult<ResourceSnapshot> {
    let parsed: ClientResourceResponse = serde_json::from_slice(resource)?;
    let mut snapshot = ResourceSnapshot::default();
    let mut excluded = Vec::new();

    let app_list = parsed.data.app_list.data;
    let options = parsed
        .data
        .sdp_policy
        .and_then(|policy| policy.data)
        .and_then(|policy| policy.client_option)
        .unwrap_or_default();

    for app in app_list.app_info {
        for app_item in app.apps {
            for addr in app_item.address_list {
                let (port_min, port_max) = parse_port_range(&addr.port)?;
                // Keep the DNS key verbatim before reusing the owned host
                // string for the wildcard-stripped application selector.
                let static_ip = addr.ip.iter().find_map(|s| s.parse::<Ipv4Addr>().ok());
                if let Some(ip) = static_ip
                    && is_domain_like(&addr.host)
                {
                    snapshot.dns_resource.insert(addr.host.clone(), ip);
                }
                if let Some(entry) = parse_host_entry(
                    &addr.host,
                    &addr.protocol,
                    port_min,
                    port_max,
                    &app_item.id,
                    &app_item.node_group_id,
                )? {
                    match entry {
                        HostEntry::Ip(resource) => snapshot.ip_resources.push(resource),
                        HostEntry::Domain(mut resource) => {
                            // Only an explicit boolean false requests client
                            // resolution. Legacy and malformed fields keep names.
                            resource.addr_pretend = app_item.addr_pretend.as_bool();
                            if resource.addr_pretend == Some(false)
                                && !addr.host.starts_with(['.', '*'])
                            {
                                resource.static_ip = static_ip;
                            }
                            let mut domain = addr.host;
                            if domain.starts_with("*.") {
                                domain.remove(0);
                            }
                            if domain.contains('*') {
                                // Unsupported globs cannot become a different literal host.
                                continue;
                            }
                            match snapshot.domain_resources.entry(domain) {
                                Entry::Vacant(slot) => {
                                    slot.insert(resource);
                                }
                                Entry::Occupied(slot) => {
                                    snapshot
                                        .additional_domains
                                        .push((slot.key().clone(), resource));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Use one complete policy. Do not mix a legacy domain list with a
    // different resolver set from V2, or turn an empty V2 stub into a rule.
    if let Some(dns) = [options.dns_option_v2, options.dns_option]
        .into_iter()
        .flatten()
        .find(|dns| {
            dns.active()
                && [&dns.first_dns, &dns.second_dns]
                    .into_iter()
                    .flatten()
                    .any(|ip| !matches!(ip.trim(), "" | "0.0.0.0"))
        })
    {
        dns.apply(&mut snapshot);
    }

    snapshot.major_node_group = app_list.config.node_group_conf.major_node_group.id;
    for group in app_list.config.node_group_conf.node_group_list {
        let mut addresses = Vec::new();
        for addr in group.address_info {
            if addr.kind.eq_ignore_ascii_case("wan")
                && let Some(normalized) = node_endpoint(&addr.address, service_host)
                && !addresses.contains(&normalized)
            {
                if let Some((host, _)) = split_host_port(&normalized)
                    && let Ok(ip) = host.parse::<Ipv4Addr>()
                {
                    excluded.push(ip);
                }
                addresses.push(normalized);
            }
        }
        snapshot.node_groups.insert(group.id, addresses);
    }
    snapshot.excluded_ips = excluded;
    snapshot.best_nodes = snapshot
        .node_groups
        .iter()
        .filter_map(|(k, v)| v.first().map(|addr| (k.clone(), addr.clone())))
        .collect();
    Ok(snapshot)
}

// The gateway placeholder may carry a service port distinct from the
// controller's HTTPS port. Only substitute an entire host, never a suffix.
fn node_endpoint(address: &str, service_host: &str) -> Option<String> {
    let address = address.trim();
    let (host, port) = if let Ok(ip) = address.parse::<Ipv6Addr>() {
        return Some(format!("[{ip}]:441"));
    } else if address.ends_with(']') || !address.contains(':') {
        (address.trim_matches(['[', ']']), 441)
    } else {
        split_host_port(address)?
    };
    let host = if host == "{{sdpcHost}}" {
        service_host
    } else {
        host
    };
    if port == 0 || host.is_empty() {
        return None;
    }
    if let Ok(ip) = host.parse::<Ipv6Addr>() {
        return Some(format!("[{ip}]:{port}"));
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return None;
    }
    Some(format!("{}:{port}", host.to_ascii_lowercase()))
}

// Store locations, not a second copy of the application IDs and node groups.
// An ordinary lowercase primary key can be borrowed from the lookup itself.
#[derive(Debug)]
enum DomainEntry {
    Primary(Option<Box<str>>),
    Additional(usize),
}

// Most names have only one rule. Keep it inline and allocate a list only
// for multiple app/port entries or spellings sharing the same lookup key.
#[derive(Debug)]
struct DomainRules {
    first: DomainEntry,
    rest: Vec<DomainEntry>,
}

const INDEX_FROM: usize = 32;

fn lower(name: &str) -> Cow<'_, str> {
    if name.bytes().any(|c| c.is_ascii_uppercase()) {
        Cow::Owned(name.to_ascii_lowercase())
    } else {
        Cow::Borrowed(name)
    }
}

/// Built together with the immutable snapshot and shared by its dial clones.
/// Sorted start addresses and prefix maxima allow skipping disjoint IP ranges.
#[derive(Debug, Default)]
pub(crate) struct RouteIndex {
    ranges: Vec<(Ipv4Addr, Ipv4Addr, usize)>,
    nodes: std::collections::HashSet<(Ipv4Addr, u16)>,
    domains: HashMap<Box<str>, DomainRules>,
    dns: HashMap<Box<str>, Ipv4Addr>,
}

impl RouteIndex {
    pub fn new(snapshot: &ResourceSnapshot) -> Self {
        let mut ranges: Vec<_> = snapshot
            .ip_resources
            .iter()
            .enumerate()
            .map(|(i, r)| (r.ip_min, r.ip_max, i))
            .collect();
        ranges.sort_unstable();
        let mut max = Ipv4Addr::UNSPECIFIED;
        for (_, end, _) in &mut ranges {
            max = max.max(*end);
            *end = max;
        }
        let nodes = snapshot
            .node_groups
            .values()
            .flatten()
            .filter_map(|endpoint| {
                let (host, port) = split_host_port(endpoint)?;
                Some((host.parse().ok()?, port))
            })
            .collect();
        let mut index = Self {
            ranges,
            nodes,
            ..Self::default()
        };
        // For short lists keep the existing linear matcher. Longer lists
        // only need the exact name and its label-boundary suffixes per dial.
        if snapshot.domain_resources.len() + snapshot.additional_domains.len() >= INDEX_FROM {
            index.domains.reserve(snapshot.domain_resources.len());
            let key = |name: &str| {
                name.strip_prefix("*.")
                    .unwrap_or(name)
                    .trim_matches('.')
                    .to_ascii_lowercase()
                    .into_boxed_str()
            };
            for name in snapshot.domain_resources.keys() {
                let bare = key(name);
                let original = (bare.as_ref() != name).then(|| name.as_str().into());
                index.add_domain(bare, DomainEntry::Primary(original));
            }
            for (i, (name, _)) in snapshot.additional_domains.iter().enumerate() {
                index.add_domain(key(name), DomainEntry::Additional(i));
            }
        }
        if snapshot.dns_resource.len() >= INDEX_FROM {
            index.dns.reserve(snapshot.dns_resource.len());
            for (name, &ip) in &snapshot.dns_resource {
                // Preserve the first original entry for case or trailing-dot ties.
                index
                    .dns
                    .entry(
                        name.trim_end_matches('.')
                            .to_ascii_lowercase()
                            .into_boxed_str(),
                    )
                    .or_insert(ip);
            }
        }
        index
    }

    fn add_domain(&mut self, name: Box<str>, entry: DomainEntry) {
        match self.domains.entry(name) {
            Entry::Vacant(slot) => {
                slot.insert(DomainRules {
                    first: entry,
                    rest: Vec::new(),
                });
            }
            Entry::Occupied(mut slot) => slot.get_mut().rest.push(entry),
        }
    }

    pub fn static_dns(&self, snapshot: &ResourceSnapshot, host: &str) -> Option<Ipv4Addr> {
        let host = host.trim_end_matches('.');
        if self.dns.is_empty() {
            return snapshot
                .dns_resource
                .iter()
                .find(|(name, _)| name.trim_end_matches('.').eq_ignore_ascii_case(host))
                .map(|(_, ip)| *ip);
        }
        self.dns.get(lower(host).as_ref()).copied()
    }

    pub fn route_name(
        &self,
        snapshot: &ResourceSnapshot,
        host: &str,
        port: u16,
        protocol: ProtocolKind,
    ) -> RouteDecision {
        if self.domains.is_empty() {
            return route(snapshot, host, port, protocol);
        }
        route_with(snapshot, host, port, protocol, || {
            let normalized = lower(host.trim_end_matches('.'));
            let mut suffix = normalized.as_ref();
            loop {
                if let Some(entries) = self.domains.get(suffix) {
                    let candidates = std::iter::once(&entries.first).chain(&entries.rest).map(
                        |entry| match entry {
                            DomainEntry::Primary(key) => snapshot
                                .domain_resources
                                .get_key_value(key.as_deref().unwrap_or(suffix))
                                .expect("index belongs to this snapshot"),
                            DomainEntry::Additional(i) => {
                                let (name, resource) = &snapshot.additional_domains[*i];
                                (name, resource)
                            }
                        },
                    );
                    // The existing matcher rechecks the original name, protocol
                    // and port. A shorter suffix cannot outrank a valid hit.
                    if let Some(hit) = select_domain(candidates, host, Some(port), protocol) {
                        return Some(hit);
                    }
                }
                suffix = suffix.split_once('.')?.1;
            }
        })
    }

    pub fn lookup<'a>(
        &self,
        snapshot: &'a ResourceSnapshot,
        ip: Ipv4Addr,
        port: u16,
        protocol: ProtocolKind,
    ) -> Option<&'a IpResource> {
        if self.nodes.contains(&(ip, port)) {
            return None;
        }
        let end = self.ranges.partition_point(|r| r.0 <= ip);
        let start = self.ranges[..end].partition_point(|r| r.1 < ip);
        self.ranges[start..end]
            .iter()
            .map(|r| r.2)
            .filter(|&i| {
                let rule = &snapshot.ip_resources[i];
                ip <= rule.ip_max
                    && protocol_matches(&rule.protocol, protocol)
                    && ports_match(rule.port_min, rule.port_max, port, protocol)
            })
            .min()
            .map(|i| &snapshot.ip_resources[i])
    }
}

pub(crate) fn route(
    snapshot: &ResourceSnapshot,
    host: &str,
    port: u16,
    protocol: ProtocolKind,
) -> RouteDecision {
    route_with(snapshot, host, port, protocol, || {
        match_domain(snapshot, host, port, protocol)
    })
}

fn route_with(
    snapshot: &ResourceSnapshot,
    host: &str,
    port: u16,
    protocol: ProtocolKind,
    domain: impl FnOnce() -> Option<RouteHit>,
) -> RouteDecision {
    if is_node_endpoint(snapshot, host, port) {
        return RouteDecision::Direct;
    }

    // The tunnel only carries IPv4; IPv6 destinations always go direct.
    if is_ipv6_literal(host) {
        return RouteDecision::Direct;
    }

    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        if let Some(hit) = match_ip(snapshot, ip, port, protocol) {
            return RouteDecision::Managed(hit);
        }
        return RouteDecision::Direct;
    }

    if let Some(hit) = domain() {
        return RouteDecision::Managed(hit);
    }
    RouteDecision::Direct
}

fn is_node_endpoint(snapshot: &ResourceSnapshot, host: &str, port: u16) -> bool {
    let host = host.trim().trim_matches(['[', ']']);
    snapshot.node_groups.values().flatten().any(|endpoint| {
        let Some((node_host, node_port)) = split_host_port(endpoint) else {
            return false;
        };
        node_port == port && node_host.eq_ignore_ascii_case(host)
    })
}

fn split_host_port(endpoint: &str) -> Option<(&str, u16)> {
    let endpoint = endpoint.trim();
    let (host, port) = endpoint.rsplit_once(':')?;
    let host = host.trim().trim_matches(['[', ']']);
    if host.is_empty() {
        return None;
    }
    let port = port.trim().parse::<u16>().ok()?;
    Some((host, port))
}

#[allow(dead_code)]
pub(crate) fn ip_in_resources(
    snapshot: &ResourceSnapshot,
    ip: Ipv4Addr,
    port: u16,
    protocol: ProtocolKind,
) -> Option<RouteHit> {
    match_ip(snapshot, ip, port, protocol)
}

fn match_domain(
    snapshot: &ResourceSnapshot,
    host: &str,
    port: u16,
    protocol: ProtocolKind,
) -> Option<RouteHit> {
    match_domain_ports(snapshot, host, Some(port), protocol)
}

/// Matches a domain against the managed-domain resources. With `port: None`
/// the port range is ignored, which is what a DNS server needs: it learns the
/// name long before it learns which port the application will connect to.
fn match_domain_ports(
    snapshot: &ResourceSnapshot,
    host: &str,
    port: Option<u16>,
    protocol: ProtocolKind,
) -> Option<RouteHit> {
    let candidates = snapshot
        .domain_resources
        .iter()
        .chain(snapshot.additional_domains.iter().map(|(d, r)| (d, r)));
    select_domain(candidates, host, port, protocol)
}

fn select_domain<'a>(
    candidates: impl Iterator<Item = (&'a String, &'a DomainResource)>,
    host: &str,
    port: Option<u16>,
    protocol: ProtocolKind,
) -> Option<RouteHit> {
    let host = host.trim_end_matches('.');
    let mut best = None;
    for (domain, resource) in candidates {
        if !protocol_matches(&resource.protocol, protocol)
            || !port.is_none_or(|port| {
                ports_match(resource.port_min, resource.port_max, port, protocol)
            })
        {
            continue;
        }

        // Match the same application scope the adapter published. A literal
        // parent must never take a child's connection from a wildcard app.
        let domain = domain.trim_end_matches('.');
        let suffix = domain
            .strip_prefix("*.")
            .or_else(|| domain.strip_prefix('.'));
        let matched = match suffix {
            None => host.eq_ignore_ascii_case(domain),
            Some(base) => host.len().checked_sub(base.len()).is_some_and(|offset| {
                offset > 1
                    && host.as_bytes()[offset - 1] == b'.'
                    && host.as_bytes()[offset..].eq_ignore_ascii_case(base.as_bytes())
            }),
        };
        if !matched {
            continue;
        }
        let rank = (
            suffix.unwrap_or(domain).len(),
            suffix.is_none(),
            std::cmp::Reverse(resource.port_max.saturating_sub(resource.port_min)),
        );
        if best.as_ref().is_none_or(|(score, _)| rank > *score) {
            best = Some((rank, resource));
        }
    }
    best.map(|(_, resource)| RouteHit {
        app_id: resource.app_id.clone(),
        node_group_id: resource.node_group_id.clone(),
        addr_pretend: resource.addr_pretend,
        static_ip: resource.static_ip,
    })
}

/// True when `host` is covered by a managed-domain resource for `protocol`,
/// whatever the port.
pub(crate) fn domain_managed(
    snapshot: &ResourceSnapshot,
    host: &str,
    protocol: ProtocolKind,
) -> bool {
    match_domain_ports(snapshot, host, None, protocol).is_some()
}

/// True when `ip` falls inside any managed IP range that carries TCP.
pub(crate) fn ip_managed_for_tcp(snapshot: &ResourceSnapshot, ip: Ipv4Addr) -> bool {
    snapshot.ip_resources.iter().any(|resource| {
        ip_between(ip, resource.ip_min, resource.ip_max)
            && protocol_matches(&resource.protocol, ProtocolKind::Tcp)
    })
}

fn match_ip(
    snapshot: &ResourceSnapshot,
    ip: Ipv4Addr,
    port: u16,
    protocol: ProtocolKind,
) -> Option<RouteHit> {
    for resource in &snapshot.ip_resources {
        if ip_between(ip, resource.ip_min, resource.ip_max)
            && protocol_matches(&resource.protocol, protocol)
            && ports_match(resource.port_min, resource.port_max, port, protocol)
        {
            return Some(RouteHit {
                app_id: resource.app_id.clone(),
                node_group_id: resource.node_group_id.clone(),
                addr_pretend: None,
                static_ip: None,
            });
        }
    }
    None
}

/// ICMP has no transport-layer ports. Resource entries still carry a port
/// range because the server uses one common address-resource representation
/// for TCP, UDP, and ICMP, so the range must not constrain ICMP routing.
fn ports_match(port_min: u16, port_max: u16, port: u16, protocol: ProtocolKind) -> bool {
    match protocol {
        ProtocolKind::Icmp => true,
        ProtocolKind::Tcp | ProtocolKind::Udp => port_min <= port && port <= port_max,
    }
}

fn protocol_matches(rule: &str, protocol: ProtocolKind) -> bool {
    matches!(
        (rule, protocol),
        ("all", _)
            | ("tcp", ProtocolKind::Tcp)
            | ("udp", ProtocolKind::Udp)
            | ("icmp", ProtocolKind::Icmp)
    )
}

fn parse_port_range(port: &str) -> AtrResult<(u16, u16)> {
    if let Some((start, end)) = port.split_once('-') {
        let start = start
            .parse::<u16>()
            .map_err(|_| AtrError::ParseFailed(format!("invalid port range: {port}")))?;
        let end = end
            .parse::<u16>()
            .map_err(|_| AtrError::ParseFailed(format!("invalid port range: {port}")))?;
        Ok((start, end))
    } else {
        let value = port
            .parse::<u16>()
            .map_err(|_| AtrError::ParseFailed(format!("invalid port: {port}")))?;
        Ok((value, value))
    }
}

enum HostEntry {
    Ip(IpResource),
    Domain(DomainResource),
}

fn parse_host_entry(
    host: &str,
    protocol: &str,
    port_min: u16,
    port_max: u16,
    app_id: &str,
    node_group_id: &str,
) -> AtrResult<Option<HostEntry>> {
    // IPv6 resources cannot be tunnelled; ignore them instead of misreading
    // them as domain names.
    if is_ipv6_spec(host) {
        return Ok(None);
    }

    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(Some(HostEntry::Ip(IpResource {
            ip_min: ip,
            ip_max: ip,
            port_min,
            port_max,
            protocol: protocol.to_string(),
            app_id: app_id.to_string(),
            node_group_id: node_group_id.to_string(),
        })));
    }

    if let Ok(net) = host.parse::<Ipv4Net>() {
        let first = net.network();
        let last = net.broadcast();
        return Ok(Some(HostEntry::Ip(IpResource {
            ip_min: first,
            ip_max: last,
            port_min,
            port_max,
            protocol: protocol.to_string(),
            app_id: app_id.to_string(),
            node_group_id: node_group_id.to_string(),
        })));
    }

    if let Some((start, end)) = parse_ip_range(host)? {
        return Ok(Some(HostEntry::Ip(IpResource {
            ip_min: start,
            ip_max: end,
            port_min,
            port_max,
            protocol: protocol.to_string(),
            app_id: app_id.to_string(),
            node_group_id: node_group_id.to_string(),
        })));
    }

    if is_domain_like(host) {
        return Ok(Some(HostEntry::Domain(DomainResource {
            addr_pretend: None,
            static_ip: None,
            port_min,
            port_max,
            protocol: protocol.to_string(),
            app_id: app_id.to_string(),
            node_group_id: node_group_id.to_string(),
        })));
    }

    Ok(None)
}

fn parse_ip_range(host: &str) -> AtrResult<Option<(Ipv4Addr, Ipv4Addr)>> {
    // Hyphenated domain names (and anything else that is not an IPv4 range)
    // fall through to the domain handling instead of failing the whole parse.
    if let Some((start, end)) = host.split_once('-')
        && let (Ok(start), Ok(end)) = (
            start.trim().parse::<Ipv4Addr>(),
            end.trim().parse::<Ipv4Addr>(),
        )
    {
        return Ok(Some((start, end)));
    }
    Ok(None)
}

/// True for an IPv6 literal, with or without brackets.
fn is_ipv6_literal(host: &str) -> bool {
    host.trim()
        .trim_matches(['[', ']'])
        .parse::<Ipv6Addr>()
        .is_ok()
}

/// True for an IPv6 address, CIDR block, or address range.
fn is_ipv6_spec(host: &str) -> bool {
    let host = host.trim();
    if is_ipv6_literal(host) {
        return true;
    }
    if let Some((addr, _)) = host.split_once('/') {
        return matches!(addr.trim().parse::<IpAddr>(), Ok(IpAddr::V6(_)));
    }
    if let Some((start, end)) = host.split_once('-') {
        return is_ipv6_literal(start) || is_ipv6_literal(end);
    }
    false
}

fn is_domain_like(host: &str) -> bool {
    host.chars()
        .any(|c| !matches!(c, '0'..='9' | '.' | ':' | '-'))
        || host.contains('*')
}

fn ip_between(value: Ipv4Addr, min: Ipv4Addr, max: Ipv4Addr) -> bool {
    ip_order(value).cmp(&ip_order(min)) != Ordering::Less
        && ip_order(value).cmp(&ip_order(max)) != Ordering::Greater
}

fn ip_order(ip: Ipv4Addr) -> u32 {
    u32::from_be_bytes(ip.octets())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_dns_policy_is_atomic_and_respects_each_switch() {
        use serde_json::json;
        let mut options = json!({
            "dnsOption": {"firstDNS":"192.0.2.1","whiteList":"*.old.test","blackList":["old.test"]},
            "dnsOptionV2": {
                "enable":"1","firstDNS":"192.0.2.2","secondDNS":"192.0.2.3",
                "whiteList":"*.stale.test",
                "autoGenerateTunnelApp":{"enable":true,"dnsFilterConf":{
                    "enable":1,"whiteList":["*.corp.test","site.test"],"blackList":"*.skip.corp.test"
                }}
            }
        });
        let parse = |opts: &serde_json::Value| {
            let body = json!({"data":{
                "appList":{"data":{"appInfo":[],"config":{"nodeGroupConf":{
                    "majorNodeGroup":{"id":"n"},"nodeGroupList":[]
                }}}},
                "sdpPolicy":{"data":{"clientOption":opts}}
            }});
            parse_resource_bytes(&serde_json::to_vec(&body).unwrap(), "vpn.test").unwrap()
        };
        let s = parse(&options);
        assert_eq!(s.dns_server.as_deref(), Some("192.0.2.2"));
        assert_eq!(s.dns_backup.as_deref(), Some("192.0.2.3"));
        assert_eq!(s.dns_filters, ["*.corp.test", "site.test"]);
        assert_eq!(s.dns_exclusions, ["*.skip.corp.test"]);
        for path in [
            "/dnsOptionV2/autoGenerateTunnelApp/enable",
            "/dnsOptionV2/autoGenerateTunnelApp/dnsFilterConf/enable",
        ] {
            let mut disabled = options.clone();
            *disabled.pointer_mut(path).unwrap() = false.into();
            let s = parse(&disabled);
            assert!(s.dns_filters.is_empty() && s.dns_exclusions.is_empty());
        }
        options["dnsOptionV2"]["enable"] = 0.into();
        let old = parse(&options);
        assert_eq!(old.dns_server.as_deref(), Some("192.0.2.1"));
        assert!(old.dns_backup.is_none());
        assert_eq!(old.dns_filters, ["*.old.test"]);
        assert_eq!(old.dns_exclusions, ["old.test"]);
    }

    #[test]
    fn address_pretending_belongs_to_the_matched_application_in_both_indexes() {
        let apps: Vec<_> = (0..48)
            .map(|i| {
                let mut app = serde_json::json!({
                    "id":format!("app-{i}"),"nodeGroupId":"n",
                    "addressList":[{"protocol":"tcp","port":(1000+i).to_string(),
                        "host": if i < 6 { "*.lab.test".to_string() } else { format!("{i}.test") }}]
                });
                if let Some(value) = [
                    serde_json::json!(true),
                    serde_json::json!(false),
                    serde_json::json!(0),
                    serde_json::json!("false"),
                    serde_json::Value::Null,
                ]
                .get(i)
                {
                    app["addrPretend"] = value.clone();
                }
                app
            })
            .collect();
        let body = serde_json::json!({"data":{"appList":{"data":{
            "appInfo":[{"apps":apps}],
            "config":{"nodeGroupConf":{"majorNodeGroup":{"id":"n"},"nodeGroupList":[]}}
        }}}});
        let snap =
            parse_resource_bytes(&serde_json::to_vec(&body).unwrap(), "gateway.test").unwrap();
        let index = RouteIndex::new(&snap);
        for (offset, expected) in [Some(true), Some(false), None, None, None, None]
            .into_iter()
            .enumerate()
        {
            let port = 1000 + offset as u16;
            let linear = match_domain(&snap, "a.lab.test", port, ProtocolKind::Tcp).unwrap();
            assert_eq!(linear.addr_pretend, expected);
            assert_eq!(
                index.route_name(&snap, "a.lab.test", port, ProtocolKind::Tcp),
                RouteDecision::Managed(linear)
            );
        }
    }

    #[test]
    fn parsing_keeps_duplicate_domain_ports_groups_and_the_original_dns_key() {
        let app = |id: &str, port: &str, ip: &[&str]| {
            serde_json::json!({
                "id":id, "nodeGroupId":id,
                "addressList":[{"host":"*.lab.test","protocol":"tcp","port":port,"ip":ip}]
            })
        };
        let policy = serde_json::json!({"data":{"appList":{"data":{
            "appInfo":[{"apps":[
                app("web","443",&["invalid","192.0.2.1","192.0.2.2"]),
                app("ssh","22",&[]),
                app("db","5432",&[])
            ]}],
            "config":{"nodeGroupConf":{"majorNodeGroup":{"id":"web"},"nodeGroupList":[]}}
        }}}});
        let snap =
            parse_resource_bytes(&serde_json::to_vec(&policy).unwrap(), "gateway.test").unwrap();
        assert_eq!(snap.dns_resource["*.lab.test"], Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(snap.domain_resources[".lab.test"].app_id, "web");
        assert_eq!(snap.additional_domains.len(), 2);
        assert_eq!(snap.additional_domains[0].1.app_id, "ssh");
        assert_eq!(snap.additional_domains[1].1.app_id, "db");
        let lookup = |port| match_domain(&snap, "host.lab.test", port, ProtocolKind::Tcp);
        for (port, group) in [(443, "web"), (22, "ssh"), (5432, "db")] {
            assert_eq!(lookup(port).unwrap().node_group_id, group);
        }
        assert!(lookup(80).is_none());
        for (name, expected) in [
            ("a.b.lab.test", true),
            ("lab.test", false),
            ("notlab.test", false),
        ] {
            assert_eq!(
                match_domain(&snap, name, 443, ProtocolKind::Tcp).is_some(),
                expected
            );
        }
    }

    #[test]
    fn many_domain_routes_preserve_boundaries_and_narrow_ports() {
        let mut snapshot = ResourceSnapshot::default();
        for index in 0..350 {
            snapshot.domain_resources.insert(
                format!("X{index}.CoRp.TesT."),
                DomainResource {
                    addr_pretend: None,
                    static_ip: None,
                    port_min: 1,
                    port_max: 65535,
                    protocol: "tcp".into(),
                    app_id: index.to_string(),
                    node_group_id: "group".into(),
                },
            );
        }
        snapshot.additional_domains.push((
            ".x210.corp.test".into(),
            DomainResource {
                addr_pretend: None,
                static_ip: None,
                port_min: 443,
                port_max: 443,
                protocol: "tcp".into(),
                app_id: "web".into(),
                node_group_id: "specific".into(),
            },
        ));
        let lookup = |host, port| match_domain(&snapshot, host, port, ProtocolKind::Tcp);
        assert!(lookup("prefixx210.corp.test", 443).is_none());
        assert_eq!(lookup("x210.corp.test", 22).unwrap().app_id, "210");
        assert_eq!(lookup("x210.corp.test", 443).unwrap().app_id, "210");
        assert!(lookup("file.x210.corp.test", 22).is_none());
        assert_eq!(lookup("FiLe.X210.Corp.Test.", 443).unwrap().app_id, "web");
        let index = RouteIndex::new(&snapshot);
        for name in ["X210.Corp.Test.", "a.b.x210.corp.test", "db.x209.corp.test"] {
            for port in [22, 443] {
                assert_eq!(
                    index.route_name(&snapshot, name, port, ProtocolKind::Tcp),
                    route(&snapshot, name, port, ProtocolKind::Tcp)
                );
            }
        }
        let start = std::time::Instant::now();
        for _ in 0..1000 {
            let hit = lookup(std::hint::black_box("file.x210.corp.test"), 443).unwrap();
            assert_eq!(hit.node_group_id, "specific");
        }
        println!(
            "aTrust 1000 domain selections over 351 rules: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn domain_managed_ignores_ports_but_respects_protocol() {
        let mut snapshot = ResourceSnapshot::default();
        snapshot.domain_resources.insert(
            "example.com".into(),
            DomainResource {
                addr_pretend: None,
                static_ip: None,
                port_min: 443,
                port_max: 443,
                protocol: "tcp".into(),
                app_id: "app".into(),
                node_group_id: "group".into(),
            },
        );
        assert!(!domain_managed(
            &snapshot,
            "www.example.com",
            ProtocolKind::Tcp
        ));
        assert!(domain_managed(&snapshot, "example.com.", ProtocolKind::Tcp));
        assert!(!domain_managed(&snapshot, "example.com", ProtocolKind::Udp));
        assert!(!domain_managed(&snapshot, "example.org", ProtocolKind::Tcp));
        // Routing a concrete connection still honours the port range.
        assert!(matches!(
            route(&snapshot, "example.com", 80, ProtocolKind::Tcp),
            RouteDecision::Direct
        ));
    }

    #[test]
    fn ip_managed_for_tcp_checks_range_and_protocol() {
        let mut snapshot = ResourceSnapshot::default();
        snapshot.ip_resources.push(IpResource {
            ip_min: "10.0.0.1".parse().unwrap(),
            ip_max: "10.0.0.10".parse().unwrap(),
            port_min: 0,
            port_max: 65535,
            protocol: "udp".into(),
            app_id: "app".into(),
            node_group_id: "group".into(),
        });
        assert!(!ip_managed_for_tcp(&snapshot, "10.0.0.5".parse().unwrap()));
        snapshot.ip_resources[0].protocol = "all".into();
        assert!(ip_managed_for_tcp(&snapshot, "10.0.0.5".parse().unwrap()));
        assert!(!ip_managed_for_tcp(&snapshot, "10.0.0.11".parse().unwrap()));
    }

    #[test]
    fn ipv6_entries_are_skipped_not_treated_as_domains() {
        for host in [
            "2001:db8::1",
            "fd00::/8",
            "2001:db8::1-2001:db8::ff",
            "[2001:db8::1]",
        ] {
            let entry = parse_host_entry(host, "tcp", 0, 65535, "app", "group").unwrap();
            assert!(entry.is_none(), "{host} should be skipped");
        }
    }

    #[test]
    fn hyphenated_domain_is_a_domain_not_an_error() {
        let entry =
            parse_host_entry("my-host.example.com", "tcp", 0, 65535, "app", "group").unwrap();
        assert!(matches!(entry, Some(HostEntry::Domain(..))));
    }

    #[test]
    fn ipv6_destinations_route_direct() {
        let mut snapshot = ResourceSnapshot::default();
        snapshot.domain_resources.insert(
            "example.com".into(),
            DomainResource {
                addr_pretend: None,
                static_ip: None,
                port_min: 0,
                port_max: 65535,
                protocol: "tcp".into(),
                app_id: "app".into(),
                node_group_id: "group".into(),
            },
        );
        for host in ["2001:db8::1", "[2001:db8::1]", "::1"] {
            let hit = route(&snapshot, host, 443, ProtocolKind::Tcp);
            assert!(matches!(hit, RouteDecision::Direct), "{host}");
        }
    }

    #[test]
    fn routes_ipv4_range() {
        let mut snapshot = ResourceSnapshot::default();
        snapshot.ip_resources.push(IpResource {
            ip_min: "10.0.0.1".parse().unwrap(),
            ip_max: "10.0.0.10".parse().unwrap(),
            port_min: 80,
            port_max: 80,
            protocol: "tcp".into(),
            app_id: "app".into(),
            node_group_id: "group".into(),
        });
        let hit = route(&snapshot, "10.0.0.2", 80, ProtocolKind::Tcp);
        assert!(matches!(hit, RouteDecision::Managed(_)));
    }

    #[test]
    fn routes_icmp_without_a_port() {
        let mut snapshot = ResourceSnapshot::default();
        snapshot.ip_resources.push(IpResource {
            ip_min: "192.168.57.47".parse().unwrap(),
            ip_max: "192.168.244.254".parse().unwrap(),
            port_min: 1,
            port_max: u16::MAX,
            protocol: "all".into(),
            app_id: "app".into(),
            node_group_id: "group".into(),
        });

        let hit = route(&snapshot, "192.168.57.47", 0, ProtocolKind::Icmp);
        assert!(matches!(hit, RouteDecision::Managed(_)));
    }

    #[test]
    fn ports_still_constrain_tcp_and_udp() {
        let mut snapshot = ResourceSnapshot::default();
        snapshot.ip_resources.push(IpResource {
            ip_min: "10.0.0.1".parse().unwrap(),
            ip_max: "10.0.0.10".parse().unwrap(),
            port_min: 443,
            port_max: 443,
            protocol: "all".into(),
            app_id: "app".into(),
            node_group_id: "group".into(),
        });

        let tcp = route(&snapshot, "10.0.0.2", 80, ProtocolKind::Tcp);
        let udp = route(&snapshot, "10.0.0.2", 80, ProtocolKind::Udp);
        assert!(matches!(tcp, RouteDecision::Direct));
        assert!(matches!(udp, RouteDecision::Direct));
    }

    #[test]
    fn wildcard_domain_suffix_excludes_the_apex() {
        let mut snapshot = ResourceSnapshot::default();
        snapshot.domain_resources.insert(
            ".cnki.net".into(),
            DomainResource {
                addr_pretend: None,
                static_ip: None,
                port_min: 1,
                port_max: 65535,
                protocol: "tcp".into(),
                app_id: "app".into(),
                node_group_id: "group".into(),
            },
        );

        let apex = route(&snapshot, "cnki.net", 443, ProtocolKind::Tcp);
        let subdomain = route(&snapshot, "www.cnki.net", 443, ProtocolKind::Tcp);
        let unrelated = route(&snapshot, "notcnki.net", 443, ProtocolKind::Tcp);

        // Parsed "*.suffix" applications use a leading dot internally.
        assert!(matches!(apex, RouteDecision::Direct));
        assert!(matches!(subdomain, RouteDecision::Managed(_)));
        assert!(matches!(unrelated, RouteDecision::Direct));
    }

    #[test]
    fn routes_node_endpoint_directly() {
        let mut snapshot = ResourceSnapshot::default();
        snapshot.node_groups.insert(
            "group".into(),
            vec!["202.118.253.228:441".into(), "node.example.com:441".into()],
        );
        snapshot.ip_resources.push(IpResource {
            ip_min: "202.118.253.1".parse().unwrap(),
            ip_max: "202.118.253.254".parse().unwrap(),
            port_min: 1,
            port_max: u16::MAX,
            protocol: "tcp".into(),
            app_id: "app".into(),
            node_group_id: "group".into(),
        });

        let node_ip = route(&snapshot, "202.118.253.228", 441, ProtocolKind::Tcp);
        let node_host = route(&snapshot, "node.example.com", 441, ProtocolKind::Tcp);
        let managed = route(&snapshot, "202.118.253.10", 441, ProtocolKind::Tcp);

        assert!(matches!(node_ip, RouteDecision::Direct));
        assert!(matches!(node_host, RouteDecision::Direct));
        assert!(matches!(managed, RouteDecision::Managed(_)));
    }
}
