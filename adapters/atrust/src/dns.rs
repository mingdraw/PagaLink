//! Native TCP fakeIP tunnels take the original name. Client-side resolution
//! requires an explicit opt-out or a DNS-only name and a managed IPv4 service.
use super::{AtrClient, RouteDecision};
use libreatrust_core::{ProtocolKind, RouteHit, TcpTunnel};
use pagalink_contracts::{
    wire::{ATrustTcpPath, MAX_RESOURCES, SessionId},
    *,
};
use pagalink_transport::{
    blocking,
    dns::{Answer, Cache, Resolved, packet},
};
use std::{
    collections::{HashMap, HashSet},
    net::{Ipv4Addr, SocketAddrV4},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{io::AsyncReadExt, time::timeout};

/// Only coalesce DNS dials that can accept exactly the same node certificates.
/// Never retain the per-dial rejection slot or reuse an answer after an
/// exception is removed. Keep one cache rather than one per approval set.
pub(super) struct ScopedCache {
    approved: Option<HashMap<String, pagalink_gateway_tls::ExpiredPeer>>,
    entries: Arc<Mutex<Cache>>,
}
impl ScopedCache {
    pub fn new(session: SessionId) -> Self {
        Self {
            approved: None,
            entries: Arc::new(Mutex::new(Cache::new(session))),
        }
    }
    pub fn replace(&self, revision: u64) {
        self.entries.lock().unwrap().replace(revision);
    }
    pub fn for_dial(
        &mut self,
        revision: u64,
        reviews: Option<&libreatrust_core::NodeReviews>,
    ) -> Arc<Mutex<Cache>> {
        let approved = reviews.map(|r| &r.approved);
        if self.approved.as_ref() != approved {
            let fresh = self.entries.lock().unwrap().empty_at(revision);
            self.entries = Arc::new(Mutex::new(fresh));
            self.approved = approved.cloned();
        }
        self.entries.clone()
    }
}

fn managed(client: &AtrClient, decision: RouteDecision) -> bool {
    matches!(decision, RouteDecision::Managed(hit) if client.resource().is_some_and(|s|s.best_nodes.contains_key(&hit.node_group_id)))
}

fn resolver(client: &AtrClient, raw: &str) -> Option<(String, bool, bool)> {
    let raw = raw.trim();
    let ip = raw.parse::<Ipv4Addr>().ok().or_else(|| {
        let addr = raw.parse::<SocketAddrV4>().ok()?;
        (addr.port() == 53).then_some(*addr.ip())
    })?;
    if !packet::usable(ip) {
        return None;
    }
    let server = ip.to_string();
    let udp = managed(client, client.route_udp(&server, 53));
    let tcp = managed(client, client.route_tcp(&server, 53));
    (udp || tcp).then_some((server, udp, tcp))
}

fn resolvers(client: &AtrClient) -> Vec<(String, bool, bool)> {
    let Some(resource) = client.resource() else {
        return Vec::new();
    };
    let mut result = Vec::new();
    for raw in [&resource.dns_server, &resource.dns_backup]
        .into_iter()
        .flatten()
    {
        if let Some(server) = resolver(client, raw)
            && !result.contains(&server)
        {
            result.push(server);
        }
    }
    result
}

pub fn selectors(
    client: &AtrClient,
    rules: &[Resource],
    grants: &mut Vec<Resource>,
) -> Result<Arc<DnsExclusions>> {
    append_selectors(client, rules, grants)?;
    let mut excluded = DnsExclusions::default();
    if let Some(resource) = client.resource().filter(|r| !r.dns_exclusions.is_empty()) {
        excluded = DnsExclusions::parse(&resource.dns_exclusions)?;
        // Filter both gateway and manual DNS selectors. Native applications
        // have independent service and port grants, not DNS permissions.
        let mut total = 0;
        grants.retain_mut(|grant| {
            if !grant.dns_only() || total > MAX_RESOURCES {
                return true;
            }
            let Some(pattern) = excluded.restrict(grant.pattern.clone()) else {
                return false;
            };
            total += pattern.dns_exclusion_count();
            grant.pattern = pattern;
            true
        });
        if total > MAX_RESOURCES {
            return Err(Fault::Protocol);
        }
    }
    // Also stabilize snapshots without IP grants, where there is no DNS work.
    grants.sort_by_cached_key(|r| (r.pattern.to_string(), r.first, r.last));
    // Keep the complete set inside the session, including aliases outside
    // published suffixes that also have a native application grant.
    Ok(Arc::new(excluded))
}

fn append_selectors(
    client: &AtrClient,
    rules: &[Resource],
    grants: &mut Vec<Resource>,
) -> Result<()> {
    if !grants.iter().any(|r| r.pattern.interval().is_some()) {
        return Ok(());
    }
    let Some(resource) = client.resource() else {
        return Ok(());
    };
    let can_query =
        (!resource.dns_filters.is_empty() || !rules.is_empty()) && !resolvers(client).is_empty();
    if resource.dns_resource.is_empty() && !can_query {
        return Ok(());
    }
    if !resource.dns_resource.is_empty() || (can_query && !resource.dns_filters.is_empty()) {
        append_gateway_names(resource, can_query, grants)?;
    }
    if rules.is_empty() {
        return Ok(());
    }
    // Only index names in the manual list. One existing range must cover
    // the whole rule. Combining disjoint grants would change its meaning.
    let mut ranges: HashMap<_, Vec<(u16, u16)>> =
        rules.iter().map(|r| (&r.pattern, Vec::new())).collect();
    for grant in grants.iter() {
        // A service for just one transport cannot replace a DNS binding
        // used by the other. The resolved service still needs its own grant.
        if grant.channel.supports(Transport::Tcp)
            && grant.channel.supports(Transport::Udp)
            && let Some(ports) = ranges.get_mut(&grant.pattern)
        {
            ports.push((grant.first, grant.last));
        }
    }
    for rule in rules {
        let ports = ranges.entry(&rule.pattern).or_default();
        if !ports
            .iter()
            .any(|&(start, end)| start <= rule.first && end >= rule.last)
            && (can_query
                || matches!(&rule.pattern, Pattern::Exact(host) if client.static_dns_ip(host).is_some_and(packet::usable)))
        {
            if grants.len() >= MAX_RESOURCES {
                return Err(Fault::Protocol);
            }
            ports.push((rule.first, rule.last));
            grants.push(rule.clone());
        }
    }
    Ok(())
}

fn append_gateway_names(
    resource: &libreatrust_core::ResourceSnapshot,
    can_query: bool,
    grants: &mut Vec<Resource>,
) -> Result<()> {
    // Do not turn a named, port-specific application into a catch-all rule
    // merely because its address list also contains a static A record.
    let mut native = HashSet::new();
    if !resource.dns_resource.is_empty() {
        for grant in grants.iter() {
            if matches!(grant.channel, Channel::NativeTcp | Channel::NativeBoth)
                && let Pattern::Exact(host) = &grant.pattern
            {
                native.insert(host.as_str());
            }
        }
    }
    let mut names = HashSet::new();
    for (host, ip) in &resource.dns_resource {
        if packet::usable(*ip)
            && let Ok(host) = normalize(host)
            && host.parse::<Ipv4Addr>().is_err()
            && !native.contains(host.as_str())
        {
            names.insert(Pattern::Exact(host));
            if names.len() > MAX_RESOURCES {
                return Err(Fault::Protocol);
            }
        }
    }
    if can_query {
        for filter in &resource.dns_filters {
            for pattern in Pattern::dns_filter(filter) {
                names.insert(pattern);
                if names.len() > MAX_RESOURCES {
                    return Err(Fault::Protocol);
                }
            }
        }
    }
    // A DNS selector can also cover other names, ports and transports.
    // Decide which service owns a TCP dial only after the port is known.
    for pattern in names {
        if grants.len() >= MAX_RESOURCES {
            return Err(Fault::Protocol);
        }
        grants.push(Resource {
            pattern,
            first: 1,
            last: u16::MAX,
            channel: Channel::GatewayDns,
        });
    }
    Ok(())
}

async fn resolve(
    client: &AtrClient,
    cache: &Mutex<Cache>,
    revision: u64,
    target: &Target,
    static_ip: Option<Ipv4Addr>,
    allowed: impl Fn(&Target) -> bool,
) -> Result<Resolved> {
    // Static entries can be port-specific. They must never join a pending
    // host-wide lookup, use a cached A reply or populate the shared cache.
    if let Some(ip) = static_ip {
        if !packet::usable(ip) {
            return Err(Fault::AccessDenied);
        }
        let answer = Answer {
            addresses: vec![ip],
            cnames: vec![],
            ttl: Duration::ZERO,
        };
        return cache
            .lock()
            .unwrap()
            .insert(revision, target, answer, allowed);
    }
    Cache::resolve(
        cache,
        revision,
        target,
        allowed,
        lookup(client, &target.host),
    )
    .await
}

async fn lookup(client: &AtrClient, host: &str) -> Result<Answer> {
    for (server, udp, tcp) in resolvers(client) {
        match lookup_at(client, host, server, udp, tcp).await {
            Err(Fault::Dns) => continue,
            other => return other,
        }
    }
    Err(Fault::Dns)
}

async fn lookup_at(
    client: &AtrClient,
    host: &str,
    server: String,
    udp: bool,
    tcp: bool,
) -> Result<Answer> {
    let (id, body) = packet::query(host)?;
    if udp {
        let query = async {
            let (c, ip) = (client.clone(), server.clone());
            let socket = Arc::new(
                blocking(move || c.open_udp_tunnel(&ip, 53).map_err(|_| Fault::Dns)).await?,
            );
            let size = socket
                .send_datagram(body.clone())
                .await
                .map_err(|_| Fault::Dns)?;
            if size != body.len() {
                return Err(Fault::Dns);
            }
            let bytes = socket.recv_datagram().await.map_err(|_| Fault::Dns)?;
            packet::parse(&bytes, id, host)
        };
        match timeout(Duration::from_secs(5), query).await {
            Ok(Err(Fault::Dns)) | Err(_) if tcp => (),
            Ok(result) => return result,
            Err(_) => return Err(Fault::Dns),
        }
    }
    if !tcp {
        return Err(Fault::Dns);
    }
    let client = client.clone();
    let query = async move {
        let runtime = tokio::runtime::Handle::current();
        let (mut stream, sender) = blocking(move || {
            TcpTunnel::connect_on(&client, &server, 53, &runtime).map_err(
                |e| match super::classify(e) {
                    fault @ Fault::NodeValidity { expired: true, .. }
                        if client.node_reviews.is_some() =>
                    {
                        fault
                    }
                    _ => Fault::Dns,
                },
            )
        })
        .await?;
        // One DNS request needs no background upload task or TCP bridge.
        let request = [&(body.len() as u16).to_be_bytes()[..], &body].concat();
        let expected = request.len();
        if sender.send_chunk(request).await.map_err(|_| Fault::Dns)? != expected {
            return Err(Fault::Dns);
        }
        let length = stream.read_u16().await.map_err(|_| Fault::Dns)? as usize;
        if !(12..=4096).contains(&length) {
            return Err(Fault::Dns);
        }
        let mut reply = vec![0; length];
        stream
            .read_exact(&mut reply)
            .await
            .map_err(|_| Fault::Dns)?;
        packet::parse(&reply, id, host)
    };
    timeout(Duration::from_secs(5), query)
        .await
        .map_err(|_| Fault::Dns)?
}

fn native_tcp(grants: &Grants, target: &Target) -> bool {
    grants.allows_if(target, |g| {
        matches!(g.channel, Channel::NativeTcp | Channel::NativeBoth)
    })
}

fn gateway_dns(grants: &Grants, target: &Target) -> bool {
    grants.allows_if(target, |g| g.channel == Channel::GatewayDns)
}

fn same_group(client: &AtrClient, hit: &RouteHit, ip: Ipv4Addr, port: u16) -> bool {
    client
        .ipv4_resource(ip, port, ProtocolKind::Tcp)
        .is_some_and(|r| r.node_group_id == hit.node_group_id)
}

fn named_route(client: &AtrClient, target: &Target) -> Option<RouteHit> {
    let RouteDecision::Managed(hit) = client.route_tcp(&target.host, target.port) else {
        return None;
    };
    client
        .resource()?
        .best_nodes
        .contains_key(&hit.node_group_id)
        .then_some(hit)
}

pub(super) fn permits_tcp(
    client: &AtrClient,
    grants: &Grants,
    excluded: &DnsExclusions,
    named: Option<&RouteHit>,
    target: &Target,
    required: &[Target],
) -> bool {
    if let Some(hit) = named {
        if !native_tcp(grants, target) || named_route(client, target).as_ref() != Some(hit) {
            return false;
        }
        if hit.addr_pretend != Some(false) {
            return required.is_empty();
        }
    }
    let Some((address, aliases)) = required.split_last() else {
        return false;
    };
    if excluded.matches(&target.host)
        || !native_tcp(grants, address)
        || !aliases
            .iter()
            .all(|t| !excluded.matches(&t.host) && grants.allows_if(t, Resource::dns_only))
    {
        return false;
    }
    if let Some(hit) = named {
        return address.host.parse().is_ok_and(|ip| {
            same_group(client, hit, ip, target.port)
                && match hit.static_ip {
                    Some(current) => current == ip,
                    None => gateway_dns(grants, target),
                }
        });
    }
    !native_tcp(grants, target) && grants.allows_if(target, Resource::dns_only)
}

pub(super) struct TcpDestination {
    /// The name or IP whose application the data node must authorize.
    pub service: Target,
    pub named: Option<RouteHit>,
    pub resolved: Option<Ipv4Addr>,
    pub path: Option<ATrustTcpPath>,
    pub required: Vec<Target>,
}

pub(super) async fn destination(
    client: &AtrClient,
    grants: &Grants,
    excluded: &DnsExclusions,
    cache: &Mutex<Cache>,
    revision: u64,
    target: Target,
) -> Result<TcpDestination> {
    let named = if native_tcp(grants, &target) {
        if target.host.parse::<Ipv4Addr>().is_ok() {
            return Ok(TcpDestination {
                service: target,
                named: None,
                resolved: None,
                path: None,
                required: vec![],
            });
        }
        let hit = named_route(client, &target).ok_or(Fault::AccessDenied)?;
        // Address pretending is selected by the matched application and port.
        // Never consult DNS, including static or cached records, on this path.
        if hit.addr_pretend != Some(false) {
            let path = if hit.addr_pretend == Some(true) {
                ATrustTcpPath::FakeIpName
            } else {
                ATrustTcpPath::NativeName
            };
            return Ok(TcpDestination {
                service: target,
                named: Some(hit),
                resolved: None,
                path: Some(path),
                required: vec![],
            });
        }
        Some(hit)
    } else {
        None
    };
    let static_ip = match &named {
        Some(hit) => hit.static_ip,
        None => client
            .static_dns_ip(&target.host)
            .filter(|_| !client.is_managed_domain(&target.host, ProtocolKind::Tcp)),
    };
    // A manual DNS assignment cannot supply a native application's peer.
    let allowed = if named.is_some() {
        static_ip.is_some() || gateway_dns(grants, &target)
    } else {
        grants.allows_if(&target, Resource::dns_only)
    };
    if !allowed || excluded.matches(&target.host) {
        return Err(Fault::AccessDenied);
    }
    let result = resolve(client, cache, revision, &target, static_ip, |t| {
        if excluded.matches(&t.host) {
            return false;
        }
        if let Ok(ip) = t.host.parse::<Ipv4Addr>() {
            return packet::usable(ip)
                && native_tcp(grants, t)
                && named
                    .as_ref()
                    .is_none_or(|hit| same_group(client, hit, ip, t.port));
        }
        t == &target || grants.allows_if(t, Resource::dns_only)
    })
    .await?;
    let path = match (named.is_some(), static_ip.is_some()) {
        (true, true) => ATrustTcpPath::NativeStatic,
        (true, false) => ATrustTcpPath::NativeDns,
        (false, true) => ATrustTcpPath::StaticDns,
        (false, false) => ATrustTcpPath::TunnelDns,
    };
    let (service, resolved) = if named.is_some() {
        (target, Some(result.ip))
    } else {
        (Target::new(&result.ip.to_string(), target.port)?, None)
    };
    Ok(TcpDestination {
        service,
        named,
        resolved,
        path: Some(path),
        required: result.required,
    })
}

/// The native L3 UDP path needs an IPv4 peer. Never hand a business name to
/// the underlying library's host resolver. Both the name and the resulting
/// address must be authorized for UDP, including the published node group.
pub async fn udp_destination(
    client: &AtrClient,
    grants: &Grants,
    excluded: &DnsExclusions,
    cache: &Mutex<Cache>,
    revision: u64,
    target: Target,
) -> Result<(Target, Vec<Target>)> {
    let allowed = |t: &Target| grants.allows_for(t, Transport::Udp);
    let route = |t: &Target| match client.route_udp(&t.host, t.port) {
        RouteDecision::Managed(hit)
            if client
                .resource()
                .is_some_and(|s| s.best_nodes.contains_key(&hit.node_group_id)) =>
        {
            Some(hit.node_group_id)
        }
        _ => None,
    };
    if !allowed(&target) {
        return Err(Fault::AccessDenied);
    }
    let group = route(&target);
    if let Ok(ip) = target.host.parse::<Ipv4Addr>() {
        if group.is_none() || !packet::usable(ip) {
            return Err(Fault::AccessDenied);
        }
        return Ok((target, vec![]));
    }
    if excluded.matches(&target.host)
        || (group.is_none() && !grants.allows_if(&target, Resource::dns_only))
    {
        return Err(Fault::AccessDenied);
    }
    let result = resolve(
        client,
        cache,
        revision,
        &target,
        client.static_dns_ip(&target.host),
        |t| {
            !excluded.matches(&t.host)
                && allowed(t)
                && (t.host.parse::<Ipv4Addr>().is_err()
                    || route(t)
                        .is_some_and(|g| group.as_ref().is_none_or(|expected| expected == &g)))
        },
    )
    .await?;
    let ip = Target::new(&result.ip.to_string(), target.port)?;
    if !packet::usable(result.ip) || !allowed(&ip) || route(&ip).is_none() {
        return Err(Fault::AccessDenied);
    }
    Ok((ip, result.required))
}
