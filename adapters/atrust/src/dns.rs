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
    if !grants.iter().any(|r| r.pattern.interval().is_some()) {
        return Ok(());
    }
    let Some(resource) = client.resource() else {
        return Ok(());
    };
    let can_query = !resolvers(client).is_empty();
    // Do not turn a named, port-specific application into a catch-all rule
    // merely because its address list also contains a static A record.
    let native: HashSet<_> = grants
        .iter()
        .filter(|r| r.channel == Channel::NativeTcp && r.pattern.interval().is_none())
        .map(|r| r.pattern.clone())
        .collect();
    let full_names: HashSet<_> = grants
        .iter()
        .filter(|r| r.first == 1 && r.last == u16::MAX)
        .map(|r| r.pattern.clone())
        .collect();
    let mut names = HashSet::new();
    for (host, ip) in &resource.dns_resource {
        if packet::usable(*ip)
            && let Ok(host) = normalize(host)
            && host.parse::<Ipv4Addr>().is_err()
            && !native.contains(&Pattern::Exact(host.clone()))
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
    for pattern in names {
        if full_names.contains(&pattern) {
            continue;
        }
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
    for rule in rules {
        let has_static = matches!(&rule.pattern,Pattern::Exact(host) if client.static_dns_ip(host).is_some_and(packet::usable));
        if (can_query || has_static)
            && !grants
                .iter()
                .any(|g| g.pattern == rule.pattern && g.first <= rule.first && g.last >= rule.last)
        {
            if grants.len() >= MAX_RESOURCES {
                return Err(Fault::Protocol);
            }
            grants.push(rule.clone());
        }
    }
    grants.sort_by_cached_key(|r| (r.pattern.to_string(), r.first, r.last));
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
    let native = |t: &Target| grants.allows_if(t, |g| g.channel == Channel::NativeTcp);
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
