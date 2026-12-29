//! Imported and manual names are resolved only through this VPN's approved DNS
//! service. A hostname grant with a native TCP node takes precedence.
use super::{AtrClient, RouteDecision};
use libreatrust_core::TcpTunnel;
use pagalink_contracts::{
    wire::{MAX_RESOURCES, SessionId},
    *,
};
use pagalink_transport::{
    blocking,
    dns::{Answer, Cache, packet},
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

pub fn selectors(client: &AtrClient, rules: &[Resource], grants: &mut Vec<Resource>) -> Result<()> {
    append_selectors(client, rules, grants)?;
    // Also stabilize snapshots without IP grants, where there is no DNS work.
    grants.sort_by_cached_key(|r| (r.pattern.to_string(), r.first, r.last));
    Ok(())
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
    // Preserve the limit above, then remove already-covered names in place.
    // A large list of native IP ranges need not be indexed a second time.
    for grant in grants.iter() {
        if names.is_empty() {
            break;
        }
        if grant.first == 1
            && grant.last == u16::MAX
            && grant.channel.supports(Transport::Tcp)
            && grant.channel.supports(Transport::Udp)
            && matches!(grant.pattern, Pattern::Exact(_) | Pattern::Subdomains(_))
        {
            names.remove(&grant.pattern);
        }
    }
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

async fn lookup(client: &AtrClient, host: &str) -> Result<Answer> {
    if let Some(ip) = client.static_dns_ip(host) {
        if !packet::usable(ip) {
            return Err(Fault::AccessDenied);
        }
        return Ok(Answer {
            addresses: vec![ip],
            cnames: vec![],
            ttl: Duration::ZERO,
        });
    }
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

pub async fn destination(
    client: &AtrClient,
    grants: &Grants,
    cache: &Mutex<Cache>,
    revision: u64,
    target: Target,
) -> Result<(Target, Vec<Target>)> {
    let native = |t: &Target| {
        grants.allows_if(t, |g| {
            matches!(g.channel, Channel::NativeTcp | Channel::NativeBoth)
        })
    };
    if native(&target) {
        return Ok((target, vec![]));
    }
    if !grants.allows_if(&target, Resource::dns_only) {
        return Err(Fault::AccessDenied);
    }
    let result = Cache::resolve(
        cache,
        revision,
        &target,
        |t| grants.allows(t),
        lookup(client, &target.host),
    )
    .await?;
    let ip = Target::new(&result.ip.to_string(), target.port)?;
    if !native(&ip) {
        return Err(Fault::AccessDenied);
    }
    Ok((ip, result.required))
}

/// The native L3 UDP path needs an IPv4 peer. Never hand a business name to
/// the underlying library's host resolver. Both the name and the resulting
/// address must be authorized for UDP, including the published node group.
pub async fn udp_destination(
    client: &AtrClient,
    grants: &Grants,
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
    if group.is_none() && !grants.allows_if(&target, Resource::dns_only) {
        return Err(Fault::AccessDenied);
    }
    let result = Cache::resolve(
        cache,
        revision,
        &target,
        |t| {
            allowed(t)
                && (t.host.parse::<Ipv4Addr>().is_err()
                    || route(t)
                        .is_some_and(|g| group.as_ref().is_none_or(|expected| expected == &g)))
        },
        lookup(client, &target.host),
    )
    .await?;
    let ip = Target::new(&result.ip.to_string(), target.port)?;
    if !packet::usable(result.ip) || !allowed(&ip) || route(&ip).is_none() {
        return Err(Fault::AccessDenied);
    }
    Ok((ip, result.required))
}
