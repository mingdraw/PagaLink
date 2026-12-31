//! Split DNS uses local virtual addresses so the original hostname survives
//! the system resolver. The selected VPN resolves it when TCP is opened. No
//! correlation by a real IP shared between two private networks is necessary.
use pagalink_contracts::{
    ConnectionOptions, EgressAction, EntryKind, Pattern, Phase, Protocol, RuleKind, Settings,
    Transport, Uuid, normalize,
};
use pagalink_core::{LocalNetworks, ProfileStatus};
pub use pagalink_transport::egress::{Resolver, resolvers, virtual_ip};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::{IpAddr, Ipv4Addr},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

pub use pagalink_tun_protocol::RESOLVER;

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Policy {
    /// Persisted user preference; the exit can only widen the current plan.
    pub user_all: bool,
    pub all_traffic: bool,
    pub clash: bool,
    pub(crate) check_tcp_drop: bool,
    exact: BTreeSet<String>,
    suffix: BTreeSet<String>,
    // Independent selectors can cover the same parent with different exceptions.
    filtered: BTreeMap<String, Vec<Pattern>>,
    gateways: BTreeSet<String>,
    pub endpoints: BTreeSet<(String, u16)>,
    pub controls: BTreeSet<(String, u16)>,
    pub local: LocalNetworks,
    pub ranges: BTreeSet<(Ipv4Addr, Ipv4Addr)>,
    pub ranges6: BTreeSet<ipnet::Ipv6Net>,
    pub collision: bool,
}

impl Policy {
    pub fn new(
        settings: &Settings,
        sessions: &HashMap<Uuid, ProfileStatus>,
        local: &LocalNetworks,
    ) -> Self {
        let mut policy = Self {
            user_all: settings.tunnel_all,
            // A non-VPN port at an otherwise captured LAN address needs the
            // physical interface even when no Tailnet is currently active.
            local: local.clone(),
            ..Default::default()
        };
        for p in &settings.profiles {
            // The subscriber and Mihomo bind their own outbound sockets.
            // Never make a subscription URL a machine-wide bypass for another
            // VPN's hostname or IP, even if the TCP port also matches.
            if p.protocol.is_egress() {
                // Even when connected to an older plugin, its capture hints
                // are never enterprise routes or split DNS suffixes.
                policy.clash |= sessions.get(&p.id).is_some_and(|s| {
                    matches!(s.phase, Phase::Ready | Phase::Preparing) && s.clash.is_some()
                });
                continue;
            }
            if let Ok(address) = p.endpoint() {
                policy.gateways.insert(address.host.clone());
                if sessions.get(&p.id).is_some_and(|s| s.phase.active()) {
                    if let Ok(ip) = address.host.parse() {
                        policy.collision |= virtual_ip(ip);
                    }
                    let endpoint = (address.host, address.port);
                    if matches!(
                        p.options,
                        ConnectionOptions::Tailnet {
                            headscale: true,
                            ..
                        }
                    ) {
                        policy.controls.insert(endpoint.clone());
                    }
                    policy.endpoints.insert(endpoint);
                }
            }
            if let Some(session) = sessions
                .get(&p.id)
                .filter(|s| matches!(s.phase, Phase::Ready | Phase::Preparing))
                && let Some(snapshot) = &session.snapshot
            {
                for resource in snapshot.resources.iter() {
                    policy.add_resource(p.protocol, &resource.pattern);
                }
            }
        }
        policy.all_traffic = policy.user_all || policy.clash;
        // Only a local rule can be decided before the TCP handshake. This
        // flag is an optimization; the engine always verifies the live policy.
        policy.check_tcp_drop = policy.clash
            && settings.egress.rules.iter().any(|rule| {
                rule.enabled
                    && rule.transport != Some(Transport::Udp)
                    && rule.action == EgressAction::RejectDrop
            });
        // Offline explicit ownership still denies a direct connection. A
        // preference alone never claims an IP; manual IP grants come from
        // the live session snapshot, including active fixed mappings.
        for rule in &settings.rules {
            if rule.kind.is_explicit() || rule.kind == RuleKind::Confirmed {
                policy.add(&rule.pattern);
            }
        }
        for e in &settings.entries {
            if e.enabled
                && let EntryKind::Forward { target, .. } = &e.kind
                && target.host.parse::<IpAddr>().is_err()
            {
                policy.add(&Pattern::Exact(target.host.clone()));
            }
        }
        policy
    }

    pub fn add_resource(&mut self, protocol: Protocol, rule: &Pattern) {
        if let Pattern::Network(net) = rule
            && self.local.overlaps(protocol, rule)
        {
            // Clip before merging, so a separate VPN's grant or an explicit
            // assignment at the same address is still captured.
            self.ranges.extend(self.local.remote_ranges(*net));
        } else {
            self.add(rule);
        }
    }
    fn add(&mut self, rule: &Pattern) {
        if let Some((a, b)) = rule.interval() {
            self.collision |=
                a <= Ipv4Addr::new(198, 19, 255, 255) && b >= Ipv4Addr::new(198, 19, 0, 0);
            self.ranges.insert((a, b));
            return;
        }
        match rule {
            Pattern::Network6(net) => {
                self.ranges6.insert(*net);
            }
            Pattern::Exact(name) if name.parse::<IpAddr>().is_err() => {
                self.exact.insert(name.clone());
            }
            Pattern::Subdomains(name) => {
                self.suffix.insert(name.clone());
            }
            Pattern::SubdomainsExcept(name, _) => {
                self.filtered
                    .entry(name.clone())
                    .or_default()
                    .push(rule.clone());
            }
            _ => {}
        }
    }
    fn suffixes(&self) -> impl Iterator<Item = &String> {
        self.suffix.iter().chain(self.filtered.keys())
    }
    pub fn domains(&self) -> String {
        self.exact
            .iter()
            .chain(self.suffixes())
            .filter(|s| {
                !self.suffix_match(s)
                    && (!self.gateways.contains(*s)
                        || self.suffix.contains(*s)
                        || self.filtered.contains_key(*s))
            })
            .map(String::as_str)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join("\n")
    }
    /// NRPT distinguishes an exact hostname from a DNS suffix. Preserve that
    /// distinction instead of broadening every host into a subtree.
    #[cfg(any(windows, test))]
    pub(crate) fn nrpt_domains(&self, full: bool) -> String {
        let mut names = BTreeSet::new();
        if full && self.all_traffic && self.clash {
            names.insert(String::from("."));
        }
        for host in &self.exact {
            if !self.gateways.contains(host) && !self.suffix_match(host) {
                names.insert(host.clone());
            }
        }
        for suffix in self.suffixes() {
            if !self.suffix_match(suffix) {
                names.insert(format!(".{suffix}"));
            }
        }
        names.into_iter().collect::<Vec<_>>().join("\n")
    }
    /// The helper only accepts this marker after acknowledging a full plan.
    /// Explicit domains stay installed alongside it, including enterprise DNS.
    pub fn full_domains(&self) -> String {
        let mut domains = self.domains();
        if self.all_traffic && self.clash {
            let prefix = if domains.is_empty() { "." } else { ".\n" };
            domains.insert_str(0, prefix);
        }
        domains
    }
    fn suffix_match(&self, name: &str) -> bool {
        name.match_indices('.').any(|(n, _)| {
            let base = &name[n + 1..];
            self.suffix.contains(base)
                || self
                    .filtered
                    .get(base)
                    .is_some_and(|rules| rules.iter().any(|rule| rule.matches(name)))
        })
    }
    pub fn matches(&self, name: &str) -> bool {
        !self.gateways.contains(name) && (self.exact.contains(name) || self.suffix_match(name))
    }
    pub fn is_gateway(&self, name: &str) -> bool {
        self.gateways.contains(name)
    }
}

#[test]
fn nrpt_preserves_hosts_and_wildcards_and_excludes_gateways() {
    let mut p = Policy::default();
    p.add(&Pattern::Exact("login.test".into()));
    p.add(&Pattern::Exact("host.test".into()));
    p.add(&Pattern::Subdomains("corp.test".into()));
    p.add(&Pattern::Exact("sub.corp.test".into()));
    p.gateways.insert("login.test".into());
    assert_eq!(p.nrpt_domains(true), ".corp.test\nhost.test");
    p.add(&Pattern::Exact("corp.test".into()));
    p.clash = true;
    p.all_traffic = true;
    assert_eq!(p.nrpt_domains(false), ".corp.test\ncorp.test\nhost.test");
    assert_eq!(p.nrpt_domains(true), ".\n.corp.test\ncorp.test\nhost.test");
}

/// A default resolver is permitted only for the requested full Clash plan.
/// Never accept a mixed resolver containing another DNS server.
pub fn installed(config: &str, domains: &str) -> bool {
    let mut expected = domains.lines().collect::<BTreeSet<_>>();
    let global = config
        .split("DNS configuration (for scoped queries)")
        .next()
        .unwrap_or_default();
    let mut saw_default = false;
    for block in global.split("resolver #").skip(1) {
        let mut domain = None;
        let mut ours = false;
        let mut other = false;
        for line in block.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let key = key.trim();
            if key == "domain" {
                domain = Some(value.trim().trim_end_matches('.'));
            } else if key.starts_with("nameserver[") {
                ours |= value.trim() == "198.19.0.2";
                other |= value.trim() != "198.19.0.2";
            }
        }
        let root = domain.unwrap_or_default().is_empty();
        if ours
            && (other
                || (root && saw_default)
                || !expected.remove(if root { "." } else { domain.unwrap() }))
        {
            return false;
        }
        saw_default |= root && (ours || other);
    }
    expected.is_empty()
}

/// A datagram which does not fit the TUN must trigger a TCP DNS retry.
pub fn truncated_reply(packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < 17 || packet[2] & 0xf8 != 0x80 {
        return None;
    }
    let mut header = packet[..packet.len().min(271)].to_vec();
    header[2] &= !0x80;
    let (_, _, end) = question(&header)?;
    header.truncate(end);
    header[2] |= 0x82;
    header[3] &= !0x20;
    header[6..12].fill(0);
    Some(header)
}

#[derive(Default)]
struct Index {
    by_name: HashMap<String, Ipv4Addr>,
    by_address: HashMap<Ipv4Addr, (String, u64)>,
    clock: u64,
    first: u16,
    assigned: usize,
}

#[derive(Default)]
pub struct Names {
    pub(crate) profile: crate::MemoryProfile,
    index: Mutex<Index>,
    // The user's preference is not proof that the full plan was installed.
    // A failed check or a split fallback must also retire cached default names.
    full: AtomicBool,
}
impl Names {
    pub fn new(profile: crate::MemoryProfile) -> Self {
        Self {
            profile,
            ..Self::default()
        }
    }
    pub fn set_full(&self, enabled: bool) {
        self.full.store(enabled, Ordering::Release);
    }
    pub fn managed(&self, policy: &Policy, name: &str) -> bool {
        policy.matches(name)
            || (policy.all_traffic
                && policy.clash
                && self.full.load(Ordering::Acquire)
                && name.contains('.')
                && !name.contains('_')
                && ![".local", ".localhost", ".arpa"]
                    .iter()
                    .any(|s| name.ends_with(s))
                && !policy.is_gateway(name))
    }
    fn assign(&self, name: &str) -> Option<Ipv4Addr> {
        let mut index = self.index.lock().ok()?;
        index.clock = index.clock.saturating_add(1);
        let now = index.clock;
        if let Some(&ip) = index.by_name.get(name) {
            index.by_address.get_mut(&ip)?.1 = now;
            return Some(ip);
        }
        // Keep a randomized starting point, but never reuse a retired address.
        // Exhaustion must be SERVFAIL, even if the mobile LRU has spare space.
        const POOL: usize = 65535 - 256;
        if index.assigned >= POOL {
            return None;
        }
        if index.by_name.len() == self.profile.limits().names {
            if self.profile == crate::MemoryProfile::Desktop {
                return None;
            }
            let (&old, _) = index.by_address.iter().min_by_key(|(_, (_, tick))| *tick)?;
            let (name, _) = index.by_address.remove(&old)?;
            index.by_name.remove(&name);
        }
        if index.assigned == 0 {
            index.first = u16::from_be_bytes(Uuid::new_v4().as_bytes()[..2].try_into().ok()?);
        }
        let slot = 256 + (usize::from(index.first) + index.assigned) % POOL;
        index.assigned += 1;
        let [a, b] = (slot as u16).to_be_bytes();
        let ip = Ipv4Addr::new(198, 19, a, b);
        index.by_address.insert(ip, (name.into(), now));
        index.by_name.insert(name.into(), ip);
        Some(ip)
    }
    pub fn name(&self, ip: IpAddr) -> Option<String> {
        let IpAddr::V4(a) = ip else {
            return None;
        };
        let mut index = self.index.lock().ok()?;
        index.clock = index.clock.saturating_add(1);
        let now = index.clock;
        let (name, last) = index.by_address.get_mut(&a)?;
        *last = now;
        Some(name.clone())
    }

    /// Answer managed questions received on the tunnel. Supplemental DNS
    /// can also deliver non-matching names that require the original server.
    pub fn answer(&self, policy: &Policy, query: &[u8]) -> Option<Vec<u8>> {
        let (name, kind, end) = question(query)?;
        if !self.managed(policy, &name)
            || (!matches!(kind, 1 | 28 | 64 | 65) && !policy.matches(&name))
        {
            return None;
        }
        let mut reply = query[..end].to_vec();
        reply[2] = 0x80 | (query[2] & 1);
        reply[3] = 0x80;
        reply[6..12].fill(0);
        // AAAA/HTTPS and other types: NOERROR with zero answers. A lookup
        // must not be retried against a public resolver to acquire an IPv6.
        if kind == 1 && query[end - 2..end] == [0, 1] {
            if let Some(ip) = self.assign(&name) {
                reply[7] = 1;
                reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 2, 0, 4]);
                reply.extend_from_slice(&ip.octets());
            } else {
                reply[3] |= 2;
            }
        }
        Some(reply)
    }
}

// Only single standard questions; never follow compression pointers supplied
// by the client. The answer intentionally strips additional/EDNS records.
pub fn question(packet: &[u8]) -> Option<(String, u16, usize)> {
    if packet.len() < 17 || packet[2] & 0xf8 != 0 || packet[4..6] != [0, 1] {
        return None;
    }
    let mut pos = 12;
    let mut labels = Vec::new();
    loop {
        let len = *packet.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 || pos + len > 267 {
            return None;
        }
        let label = std::str::from_utf8(packet.get(pos..pos + len)?).ok()?;
        if !label
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return None;
        }
        labels.push(label);
        pos += len;
    }
    let raw = labels.join(".").to_ascii_lowercase();
    let name = if raw.contains('_') {
        raw
    } else {
        normalize(&raw).ok()?
    };
    let kind = u16::from_be_bytes(packet.get(pos..pos + 2)?.try_into().ok()?);
    packet.get(pos + 2..pos + 4)?;
    Some((name, kind, pos + 4))
}

#[test]
fn mobile_lru_does_not_reassign_stale_addresses() {
    let names = Names::new(crate::MemoryProfile::MobileLowMem);
    let hot = names.assign("first.test").unwrap();
    let cold = names.assign("second.test").unwrap();
    for i in 2..names.profile.limits().names {
        names.assign(&format!("host{i}.test")).unwrap();
    }
    assert_eq!(names.name(hot.into()).as_deref(), Some("first.test"));
    let new = names.assign("next.test").unwrap();
    assert_ne!(new, cold);
    assert!(names.name(cold.into()).is_none());
    assert_eq!(names.assign("first.test"), Some(hot));
    let mut index = names.index.lock().unwrap();
    assert_eq!(index.by_address.len(), 1024);
    index.assigned = 65535 - 256;
    drop(index);
    assert_eq!(names.assign("exhausted.test"), None);
}

#[cfg(test)]
pub(crate) fn query(name: &str, kind: u16) -> Vec<u8> {
    let mut buf = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&kind.to_be_bytes());
    buf.extend_from_slice(&[0, 1]);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    use pagalink_contracts::{
        Channel, Profile, Resource, Rule,
        wire::{SessionId, Snapshot},
    };

    #[test]
    fn only_requested_suffixes_can_use_the_tunnel_resolver() {
        let os = "resolver #1\n nameserver[0] : 192.0.2.1\n";
        let scoped = "resolver #2\n domain : corp.test\n nameserver[0] : 198.19.0.2\n";
        let both = format!("{os}{scoped}");
        assert!(installed(os, ""));
        assert!(installed(&both, "corp.test"));
        assert!(!installed(&both, "corp.test\nother.test"));
        assert!(!installed(&both, ""));
        assert!(!installed(
            &both.replace("192.0.2.1", "198.19.0.2"),
            "corp.test"
        ));
        assert!(!installed(&both.replace("corp.test", "."), "corp.test"));
    }

    #[test]
    fn clash_default_dns_only_captures_after_full_mode_and_retires_on_fallback() {
        let mut p = Policy {
            clash: true,
            ..Default::default()
        };
        p.add(&Pattern::parse("*.corp.test").unwrap());
        p.gateways.insert("vpn.example.test".into());
        let names = Names::default();
        let ordinary = query("web.example.test", 1);
        assert_eq!(p.full_domains(), "corp.test");
        assert!(names.answer(&p, &ordinary).is_none());
        p.all_traffic = true;
        assert_eq!(p.full_domains(), ".\ncorp.test");
        assert!(names.answer(&p, &ordinary).is_none());
        names.set_full(true);
        let reply = names.answer(&p, &ordinary).unwrap();
        let ip = IpAddr::from(<[u8; 4]>::try_from(&reply[reply.len() - 4..]).unwrap());
        let name = names.name(ip).unwrap();
        assert!(names.managed(&p, &name));
        assert_eq!(name, "web.example.test");
        for excluded in [
            "vpn.example.test",
            "router",
            "device.local",
            "home.localhost",
            "_smtp._tcp.test",
            "1.in-addr.arpa",
        ] {
            assert!(names.answer(&p, &query(excluded, 1)).is_none());
        }
        assert!(names.answer(&p, &query(&name, 16)).is_none());
        assert_eq!(names.answer(&p, &query(&name, 28)).unwrap()[7], 0);
        names.set_full(false);
        assert!(!names.managed(&p, &name));
        assert!(names.managed(&p, "private.corp.test"));
        names.set_full(true);
        p.clash = false;
        assert!(!names.managed(&p, &name));
        assert_eq!(p.full_domains(), "corp.test");
    }
    #[test]
    fn root_verification_requires_a_dedicated_first_default_resolver() {
        let native = "resolver #1\n nameserver[0] : 192.0.2.1\n";
        let root = "resolver #2\n nameserver[0] : 198.19.0.2\n";
        let suffix = "resolver #3\n domain : test.example\n nameserver[0] : 198.19.0.2\n";
        assert!(installed(
            &format!("{root}{native}{suffix}"),
            ".\ntest.example"
        ));
        assert!(!installed(&format!("{native}{root}"), "."));
        assert!(!installed(
            &format!("{root} nameserver[1] : 192.0.2.2\n"),
            "."
        ));
        assert!(!installed(&format!("{root}{suffix}"), "test.example"));
        assert!(!installed(&format!("{root}{native}"), ".\ntest.example"));
    }
    #[test]
    fn refreshed_and_disconnected_sessions_retire_only_their_own_routes() {
        let profiles = vec![Profile::demo(false), Profile::demo(true)];
        let (a, b) = (profiles[0].id, profiles[1].id);
        let cfg = Settings {
            profiles,
            rules: vec![
                Rule {
                    id: Uuid::new_v4(),
                    profile: a,
                    kind: RuleKind::Preferred { last: 443 },
                    pattern: Pattern::parse("10.10.0.0/16").unwrap(),
                    port: Some(443),
                },
                Rule {
                    id: Uuid::new_v4(),
                    profile: a,
                    kind: RuleKind::Preferred { last: 443 },
                    pattern: Pattern::parse("split.corp.test").unwrap(),
                    port: Some(443),
                },
                Rule {
                    id: Uuid::new_v4(),
                    profile: a,
                    kind: RuleKind::Explicit,
                    pattern: Pattern::parse("private.test").unwrap(),
                    port: None,
                },
            ],
            ..Settings::default()
        };
        let status = |profile, network: &str| ProfileStatus {
            id: SessionId {
                profile,
                generation: 1,
                boot: Uuid::new_v4(),
            },
            phase: Phase::Ready,
            error: None,
            clash: None,
            synced_at: Some(1),
            snapshot: Some(std::sync::Arc::new(Snapshot {
                revision: 1,
                refresh_epoch: 0,
                resources: [network, "split.corp.test", "10.10.0.0/16"]
                    .map(|s| Resource {
                        pattern: Pattern::parse(s).unwrap(),
                        first: 443,
                        last: 443,
                        channel: Channel::Simulated,
                    })
                    .into_iter()
                    .collect(),
            })),
            challenge: None,
            authenticated: true,
            login_path: None,
            last_grants: 3,
            opened: 0,
            last_tcp: None,
            atrust_tcp: None,
            derp_retry: None,
            idle_check: None,
            idle_schedule: None,
            flows: 0,
            sent: 0,
            received: 0,
            peak_queued: 0,
            pid: None,
            plugin_version: None,
            attempts: 0,
            since: None,
        };
        let mut sessions = HashMap::from([
            (a, status(a, "10.20.0.0/16")),
            (b, status(b, "10.30.0.0/16")),
        ]);
        let both = Policy::new(&cfg, &sessions, &LocalNetworks::default());
        assert_eq!(both.ranges.len(), 3);
        sessions.insert(b, status(b, "10.40.0.0/16"));
        sessions.get_mut(&a).unwrap().phase = Phase::Offline;
        let only_b = Policy::new(&cfg, &sessions, &LocalNetworks::default());
        assert_eq!(only_b.ranges.len(), 2);
        assert!(
            only_b
                .ranges
                .contains(&Pattern::parse("10.40.0.0/16").unwrap().interval().unwrap())
        );
        assert!(only_b.matches("split.corp.test"));
        sessions.clear();
        let offline = Policy::new(&cfg, &sessions, &LocalNetworks::default());
        assert!(offline.ranges.is_empty());
        assert_eq!(offline.domains(), "private.test");
        let mut cfg = cfg;
        cfg.profiles[1].protocol = Protocol::Mihomo;
        let mut exit = status(b, "10.40.0.0/16");
        exit.clash = Some(std::sync::Arc::new(pagalink_contracts::wire::ClashState {
            mode: pagalink_contracts::wire::ClashMode::Rule,
            rules: 1,
            nodes: 1,
            limited: false,
            groups: vec![],
            warning: None,
            catalog: None,
        }));
        for preference in [false, true] {
            cfg.tunnel_all = preference;
            sessions.insert(b, exit.clone());
            let active = Policy::new(&cfg, &sessions, &LocalNetworks::default());
            assert!(active.clash && active.all_traffic && active.ranges.is_empty());
            assert_eq!(active.user_all, preference);
            assert_eq!(active.full_domains(), ".\nprivate.test");
            assert!(!cfg.tunnel_enabled);
            sessions.clear();
            let stopped = Policy::new(&cfg, &sessions, &LocalNetworks::default());
            assert_eq!(stopped.all_traffic, preference);
            assert_eq!(stopped.full_domains(), "private.test");
        }
    }
    #[test]
    fn scoped_upstreams_and_truncation_preserve_the_question() {
        let records = resolvers(
            "DNS configuration\nresolver #1\n nameserver[0] : 192.0.2.1\n if_index : 5 (en0)\nresolver #2\n domain : lab.test\n nameserver[0] : 198.19.0.2\nresolver #3\n domain : lab.test\n nameserver[0] : 10.0.0.53\n if_index : 8 (utun3)\nDNS configuration (for scoped queries)\nresolver #1\n nameserver[0] : 192.0.2.99\n",
        );
        assert_eq!(records.len(), 2);
        let select = |name: &str| {
            records
                .iter()
                .find(|r| r.matches(name))
                .unwrap()
                .interface
                .unwrap()
                .get()
        };
        assert_eq!(select("db.lab.test"), 8);
        assert_eq!(select("lab.test"), 8);
        assert_eq!(select("otherlab.test"), 5);
        let mut msg = query("db.lab.test", 1);
        assert!(truncated_reply(&msg).is_none());
        msg[2] = 0x81;
        msg[7] = 1;
        let length = msg.len();
        msg.resize(2048, 0);
        let reply = truncated_reply(&msg).unwrap();
        assert_eq!(reply.len(), length);
        assert_eq!(reply[2], 0x83);
        assert_eq!(reply[7], 0);
        assert_eq!(&reply[12..], &msg[12..length]);
    }
    #[test]
    fn reject_conflicts_with_synthetic_space_only() {
        let mut p = Policy::default();
        p.add(&Pattern::parse("198.18.0.0/16").unwrap());
        assert!(!p.collision);
        p.add(&Pattern::parse("198.19.1.252").unwrap());
        assert!(p.collision);
    }
    #[test]
    fn split_dns_checks_exceptions_per_selector_and_rechecks_after_refresh() {
        let names = Names::default();
        let mut p = Policy::default();
        let filter = |exceptions: &str| {
            pagalink_contracts::DnsExclusions::parse(&[exceptions.into()])
                .unwrap()
                .restrict(Pattern::parse("*.corp.test").unwrap())
                .unwrap()
        };
        p.add(&filter("*.outside.corp.test;public.corp.test"));
        assert_eq!(p.domains(), "corp.test");
        assert_eq!(p.nrpt_domains(false), ".corp.test");
        let public = query("public.corp.test", 1);
        assert!(names.answer(&p, &public).is_none());
        assert!(
            names
                .answer(&p, &query("a.b.outside.corp.test", 1))
                .is_none()
        );
        assert!(names.answer(&p, &query("outside.corp.test", 1)).is_some());
        let mut other = p.clone();
        other.add(&filter("public.corp.test"));
        assert!(
            names
                .answer(&other, &query("db.outside.corp.test", 1))
                .is_some()
        );
        assert!(names.answer(&other, &public).is_none());
        other.add(&Pattern::parse("public.corp.test").unwrap());
        assert!(names.answer(&other, &public).is_some());
        assert!(!names.managed(&p, "public.corp.test"));
        assert!(names.answer(&p, &public).is_none());
    }
    #[test]
    fn split_dns_preserves_original_names_and_reserved_addresses() {
        let names = Names::default();
        let mut p = Policy::default();
        p.add(&Pattern::parse("*.corp.test").unwrap());
        p.add(&Pattern::parse("db.corp.test").unwrap());
        p.add(&Pattern::parse("git.other").unwrap());
        p.add(&Pattern::parse("10.0.0.1").unwrap());
        p.gateways.insert("vpn.corp.test".into());
        assert!(p.is_gateway("vpn.corp.test"));
        assert!(!p.is_gateway("other.vpn.corp.test"));
        assert!(p.matches("other.vpn.corp.test"));
        assert_eq!(p.domains(), "corp.test\ngit.other");
        let input = query("DB.Corp.Test", 1);
        let output = names.answer(&p, &input).unwrap();
        assert_eq!(&output[..8], &[0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1]);
        let ip = IpAddr::from(<[u8; 4]>::try_from(&output[output.len() - 4..]).unwrap());
        assert!(virtual_ip(ip));
        assert_eq!(names.name(ip).as_deref(), Some("db.corp.test"));
        assert_eq!(names.answer(&p, &input).unwrap(), output);
        assert_eq!(names.answer(&p, &query("git.other", 28)).unwrap()[7], 0);
        for public in ["corp.test", "nocorp.test", "vpn.corp.test", "sub.git.other"] {
            assert!(names.answer(&p, &query(public, 1)).is_none());
        }
        assert!(names.answer(&Policy::default(), &input).is_none());
        for n in 0..input.len() {
            assert!(question(&input[..n]).is_none());
        }
        let mut bad = input;
        bad[12] = 0xc0;
        assert!(question(&bad).is_none());
    }
}
