//! Active grants select the candidates. A preference never grants access.
use pagalink_contracts::*;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

mod live;
pub use live::{Conflict, Conflicts};
mod lan;
pub use lan::LocalNetworks;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Dedicated,
    Explicit,
    Confirmed,
    Automatic,
    Preferred,
    LocalNetwork,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub source: Option<Source>,
    pub owners: Vec<Uuid>,
    pub rules: Vec<Uuid>,
}
impl Decision {
    pub fn owner(&self) -> Result<Uuid> {
        match self.owners.as_slice() {
            [] => Err(Fault::NoRoute),
            [one] => Ok(*one),
            _ => Err(Fault::RouteAmbiguous),
        }
    }
}

// All spellings of a single IP must stay in the same group. In particular
// intersections produce Range(ip, ip), while user input can be an IP or /32.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Point<'a> {
    Name(&'a str),
    Ip(IpAddr),
}
fn point(pattern: &Pattern) -> Option<Point<'_>> {
    match pattern {
        Pattern::Exact(s) => Some(s.parse().map_or(Point::Name(s), Point::Ip)),
        Pattern::Network(n) if n.prefix_len() == 32 => Some(Point::Ip(n.addr().into())),
        Pattern::Network6(n) if n.prefix_len() == 128 => Some(Point::Ip(n.addr().into())),
        Pattern::Range(a, b) if a == b => Some(Point::Ip((*a).into())),
        _ => None,
    }
}

#[derive(Clone, Default)]
pub struct Router {
    explicit: Vec<Rule>,
    confirmed: Vec<Rule>,
    preferred: Box<[Rule]>,
    first_point: usize,
    manual: HashMap<Uuid, Vec<Resource>>,
    egress: EgressConfig,
    sources: HashMap<Uuid, Uuid>,
}

/// A local decision, never a prediction of the node an automatic group will use.
#[derive(Clone)]
pub struct EgressMatch {
    pub subscription: Uuid,
    pub mode: wire::ClashMode,
    pub rule: Option<EgressHit>,
}

#[derive(Clone)]
pub struct EgressHit {
    pub index: u32,
    pub label: String,
    pub action: Result<wire::ClashAction>,
}

impl std::fmt::Debug for EgressMatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EgressMatch")
            .field("mode", &self.mode)
            .field("index", &self.rule.as_ref().map(|r| r.index))
            .finish_non_exhaustive()
    }
}

impl EgressMatch {
    pub fn into_override(self) -> Result<Option<wire::ClashOverride>> {
        self.rule
            .map(|hit| {
                Ok(wire::ClashOverride {
                    rule_index: hit.index,
                    label: hit.label,
                    action: hit.action?,
                })
            })
            .transpose()
    }
}
impl Router {
    const LINEAR_LIMIT: usize = 16;

    /// A host-specific rule remains meaningful inside a broadly preferred
    /// VPN suffix. Resolve UI indications and actual new flows identically.
    fn ranked_rules(
        &self,
        key: Option<Point<'_>>,
        applicable: impl Fn(&Rule) -> bool,
    ) -> Option<&Rule> {
        let (scan, points) = self.preferred.split_at(self.first_point);
        let rank = |r: &&Rule| {
            let span = match r.pattern.ip_bounds() {
                Some((IpAddr::V6(a), IpAddr::V6(b))) => b.to_bits() - a.to_bits(),
                Some((IpAddr::V4(a), IpAddr::V4(b))) => u128::from(b.to_bits() - a.to_bits()),
                _ => u128::MAX - u128::from(r.pattern.specificity()),
            };
            let ports = match r.kind {
                RuleKind::Preferred { last } => last - r.port.unwrap_or(1),
                _ if r.port.is_some() => 0,
                _ => u16::MAX - 1,
            };
            (span, ports)
        };
        let eligible = |r: &&Rule| applicable(r);
        if points.is_empty() {
            return scan
                .iter()
                .chain(&self.explicit)
                .filter(eligible)
                .min_by_key(rank);
        }
        let start = points.partition_point(|r| point(&r.pattern) < key);
        let matching = points[start..]
            .iter()
            .take_while(|r| point(&r.pattern) == key);
        scan.iter()
            .chain(matching)
            .chain(&self.explicit)
            .filter(eligible)
            .min_by_key(rank)
    }
    /// Editors need the same errors as installation, without constructing a
    /// second sorted routing table just to discard it on the UI thread.
    pub fn validate(config: &Settings) -> Result<()> {
        Self::check_settings(config).map(drop)
    }

    fn check_settings(config: &Settings) -> Result<HashMap<Uuid, Vec<Resource>>> {
        config.validate_idle_targets()?;
        config.validate_clash_defaults()?;
        let mut profiles = HashMap::with_capacity(config.profiles.len());
        for p in &config.profiles {
            p.validate()?;
            if profiles.insert(p.id, p.protocol).is_some() {
                return Err(Fault::InvalidProfile);
            }
        }
        if config.entries.is_empty() && config.rules.is_empty() {
            return Ok(HashMap::new());
        }
        let mut ids = HashSet::with_capacity(config.entries.len() + config.rules.len());
        let mut ports = HashSet::new();
        for e in &config.entries {
            if !ports.insert(e.port) || e.port == 0 {
                return Err(Fault::PortInUse);
            }
            if e.id.is_nil()
                || !ids.insert(e.id)
                || e.kind
                    .profile()
                    .is_some_and(|id| !profiles.contains_key(&id))
            {
                return Err(Fault::InvalidProfile);
            }
            if let EntryKind::Forward { target, profile } = &e.kind {
                if target.is_ipv6() && !profiles[profile].plugin().ipv6_tcp {
                    return Err(Fault::UnsupportedAddress);
                }
                if !target.valid() || (target.is_ipv6() && !target.clash_destination()) {
                    return Err(Fault::InvalidTarget);
                }
                if config.forbid_forward && e.enabled {
                    return Err(Fault::AccessDenied);
                }
            }
        }
        let mut assignments = HashMap::new();
        // Reserve only the scopes we check. Growing this set would rehash
        // every earlier domain name several times during a large edit.
        let scopes = config
            .rules
            .iter()
            .filter(|r| matches!(r.kind, RuleKind::Preferred { .. }))
            .count();
        let mut preferred = HashSet::with_capacity(scopes);
        for rule in &config.rules {
            let protocol = profiles.get(&rule.profile).ok_or(Fault::InvalidProfile)?;
            if rule.id.is_nil() || !ids.insert(rule.id) {
                return Err(Fault::InvalidProfile);
            }
            if !rule.pattern.valid()
                || matches!(rule.pattern, Pattern::SubdomainsExcept(..))
                || rule.port == Some(0)
            {
                return Err(Fault::InvalidTarget);
            }
            if matches!(rule.pattern, Pattern::Network6(_)) {
                if !protocol.plugin().ipv6_tcp {
                    return Err(Fault::UnsupportedAddress);
                }
                if !rule.pattern.split_ipv6() {
                    return Err(Fault::InvalidTarget);
                }
            }
            match rule.kind {
                RuleKind::ClashGroup(_) => return Err(Fault::InvalidProfile),
                RuleKind::Explicit => {
                    if matches!(rule.pattern, Pattern::Range(_, _)) {
                        return Err(Fault::InvalidTarget);
                    }
                    if assignments
                        .insert(
                            (point(&rule.pattern).ok_or(&rule.pattern), rule.port),
                            (rule.profile, rule.kind),
                        )
                        .is_some_and(|prior| prior != (rule.profile, rule.kind))
                    {
                        return Err(Fault::RouteAmbiguous);
                    }
                }
                RuleKind::Confirmed => {}
                RuleKind::SupplementalBinding => {
                    if !rule
                        .manual_resource()
                        .is_some_and(|r| protocol.plugin().accepts_route(&r))
                    {
                        return Err(Fault::InvalidTarget);
                    }
                }
                RuleKind::Preferred { last } => {
                    if rule.port.is_none_or(|port| port > last)
                        || !preferred.insert((&rule.pattern, rule.port, last))
                    {
                        return Err(Fault::InvalidTarget);
                    }
                }
            }
        }
        drop((ids, assignments, preferred));
        // Preserve rules before mappings for each VPN. Do this after all
        // validation so an oversized group cannot mask an invalid rule.
        let mut manual = HashMap::new();
        if scopes == config.rules.len() && config.entries.is_empty() {
            return Ok(manual);
        }
        let routes = config
            .rules
            .iter()
            .filter(|r| r.kind.is_binding())
            .filter_map(|r| r.manual_resource().map(|route| (r.profile, route)));
        for (id, route) in routes.chain(config.entries.iter().filter_map(Entry::manual_resource)) {
            let protocol = profiles[&id];
            if protocol.is_demo() || !protocol.plugin().accepts_route(&route) {
                continue;
            }
            let group = manual.entry(id).or_insert_with(Vec::new);
            if group.len() == wire::MAX_RESOURCES {
                return Err(Fault::InvalidTarget);
            }
            group.push(route);
        }
        Ok(manual)
    }

    pub fn compile(config: &Settings) -> Result<Self> {
        let mut result = Self {
            manual: Self::check_settings(config)?,
            egress: config.egress.clone(),
            sources: config
                .profiles
                .iter()
                .filter_map(|p| p.clash_source().map(|s| (p.id, s)))
                .collect(),
            ..Self::default()
        };
        // A small preference-only list is already in lookup order.
        if config.rules.len() <= Self::LINEAR_LIMIT
            && config
                .rules
                .iter()
                .all(|r| matches!(r.kind, RuleKind::Preferred { .. }))
        {
            result.first_point = config.rules.len();
            result.preferred = config.rules.as_slice().into();
            return Ok(result);
        }
        let mut choices = Vec::new();
        for rule in &config.rules {
            match rule.kind {
                RuleKind::Explicit => result.explicit.push(rule.clone()),
                RuleKind::ClashGroup(_) => return Err(Fault::InvalidProfile),
                RuleKind::Confirmed => result.confirmed.push(rule.clone()),
                RuleKind::Preferred { .. } => choices.push((point(&rule.pattern), rule)),
                RuleKind::SupplementalBinding => {}
            }
        }
        // Sort borrowed keys, parsing each host only once. Stable sorting
        // retains configuration order for equal spans and ports.
        result.first_point = if choices.len() <= Self::LINEAR_LIMIT {
            choices.len()
        } else {
            choices.sort_by_key(|(key, _)| *key);
            choices.partition_point(|(key, _)| key.is_none())
        };
        result.preferred = choices.into_iter().map(|(_, rule)| rule.clone()).collect();
        result
            .explicit
            .sort_by_key(|r| std::cmp::Reverse((r.pattern.specificity(), r.port.is_some())));
        Ok(result)
    }

    pub(crate) fn manual_routes(&self, id: Uuid) -> &[Resource] {
        self.manual.get(&id).map_or(&[], Vec::as_slice)
    }
    pub(crate) fn egress_changed(&self, old: &Self, id: Uuid) -> bool {
        self.egress.rules != old.egress.rules
            || self.egress.subscriptions.get(&id) != old.egress.subscriptions.get(&id)
    }

    /// Keep the matching position even if its mapping was removed or expired.
    pub fn explain_egress(
        &self,
        subscription: Uuid,
        target: &Target,
        transport: Transport,
        state: &wire::ClashState,
    ) -> EgressMatch {
        let rule = (state.mode == wire::ClashMode::Rule)
            .then(|| self.egress.first_match(target, transport))
            .flatten()
            .map(|(index, rule)| {
                let resolve = |group| {
                    let source = *self
                        .sources
                        .get(&subscription)
                        .ok_or(Fault::InvalidProfile)?;
                    let default = EgressSubscriptionPolicy::default();
                    let policy = self
                        .egress
                        .subscriptions
                        .get(&subscription)
                        .unwrap_or(&default);
                    policy
                        .resolve(group, source, state)
                        .map(|name| wire::ClashAction::Group(name.to_owned()))
                };
                let action = match rule.action {
                    EgressAction::Direct => Ok(wire::ClashAction::Direct),
                    EgressAction::Reject => Ok(wire::ClashAction::Reject),
                    EgressAction::RejectDrop => Ok(wire::ClashAction::RejectDrop),
                    EgressAction::DefaultProxy => resolve(None),
                    EgressAction::Group(id) => resolve(Some(id)),
                };
                EgressHit {
                    index,
                    label: rule.label(),
                    action,
                }
            });
        EgressMatch {
            subscription,
            mode: state.mode,
            rule,
        }
    }

    pub fn match_egress(
        &self,
        subscription: Uuid,
        target: &Target,
        transport: Transport,
        state: &wire::ClashState,
    ) -> Result<Option<wire::ClashOverride>> {
        self.explain_egress(subscription, target, transport, state)
            .into_override()
    }
    // A saved preference can only rank eligible VPNs. An explicit assignment
    // or confirmed ownership, on the other hand, already claims the target.
    pub(crate) fn claims(&self, id: Uuid, target: &Target) -> bool {
        self.explicit.iter().chain(&self.confirmed).any(|r| {
            r.profile == id
                && r.port.is_none_or(|p| p == target.port)
                && r.pattern.matches(&target.host)
        })
    }

    pub fn decide_live(&self, bound: Option<Uuid>, target: &Target, online: Vec<Uuid>) -> Decision {
        self.live_selection(bound, target, online).0
    }

    /// Preserve the exact winning pattern for connection logs without looking
    /// up a rule by ID or repeating the selection after the network request.
    pub(crate) fn live_selection(
        &self,
        bound: Option<Uuid>,
        target: &Target,
        mut online: Vec<Uuid>,
    ) -> (Decision, Option<&Rule>) {
        if bound.is_some() || online.is_empty() {
            return (self.decide(bound, target), None);
        }
        online.sort_unstable();
        online.dedup();
        if self.preferred.is_empty() && self.explicit.is_empty() {
            return (
                Decision {
                    source: Some(Source::Automatic),
                    owners: online,
                    rules: vec![],
                },
                None,
            );
        }
        let ip = target.host.parse::<IpAddr>().ok();
        let key = ip.map_or(Point::Name(&target.host), Point::Ip);
        if let Some(r) = self.ranked_rules(Some(key), |r| {
            let end = match r.kind {
                RuleKind::Preferred { last } => last,
                _ => r.port.unwrap_or(u16::MAX),
            };
            online.contains(&r.profile)
                && (r.port.unwrap_or(1)..=end).contains(&target.port)
                && r.pattern.matches_with_ip(&target.host, ip)
        }) {
            return (
                Decision {
                    source: Some(if r.kind.is_explicit() {
                        Source::Explicit
                    } else {
                        Source::Preferred
                    }),
                    owners: vec![r.profile],
                    rules: vec![r.id],
                },
                Some(r),
            );
        }
        (
            Decision {
                source: Some(Source::Automatic),
                owners: online,
                rules: vec![],
            },
            None,
        )
    }

    pub fn decide(&self, bound: Option<Uuid>, target: &Target) -> Decision {
        if let Some(profile) = bound {
            return Decision {
                source: Some(Source::Dedicated),
                owners: vec![profile],
                rules: vec![],
            };
        }
        let ip = target.host.parse::<IpAddr>().ok();
        let matches = |r: &&Rule| {
            r.port.is_none_or(|p| p == target.port) && r.pattern.matches_with_ip(&target.host, ip)
        };
        if let Some(rule) = self.explicit.iter().find(matches) {
            return Decision {
                source: Some(Source::Explicit),
                owners: vec![rule.profile],
                rules: vec![rule.id],
            };
        }
        let mut owners = BTreeSet::new();
        let mut rules = vec![];
        for rule in self.confirmed.iter().filter(matches) {
            owners.insert(rule.profile);
            rules.push(rule.id);
        }
        Decision {
            source: (!rules.is_empty()).then_some(Source::Confirmed),
            owners: owners.into_iter().collect(),
            rules,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (Settings, Uuid, Uuid) {
        let profiles = vec![Profile::demo(false), Profile::demo(true)];
        let (a, b) = (profiles[0].id, profiles[1].id);
        (
            Settings {
                profiles,
                ..Settings::default()
            },
            a,
            b,
        )
    }
    fn rule(profile: Uuid, pat: &str, port: Option<u16>, kind: RuleKind) -> Rule {
        Rule {
            id: Uuid::new_v4(),
            profile,
            pattern: Pattern::parse(pat).unwrap(),
            port,
            kind,
        }
    }
    fn decide(config: &Settings, name: &str, port: u16) -> Result<Uuid> {
        Router::compile(config)?
            .decide(None, &Target::new(name, port)?)
            .owner()
    }
    #[test]
    fn egress_rules_are_ordered_and_do_not_grant_enterprise_routes() {
        let (mut cfg, id, _) = fixture();
        let subscription = Uuid::new_v4();
        cfg.profiles[0] = Profile {
            id,
            protocol: Protocol::Mihomo,
            gateway: "https://subscription.test".into(),
            options: ConnectionOptions::Mihomo { subscription },
            ..Profile::demo(false)
        };
        let group = Uuid::new_v4();
        cfg.egress.reconcile(&cfg.profiles);
        cfg.egress.groups.push(EgressGroup {
            id: group,
            name: "Media".into(),
        });
        let entry = |pat, transport, action| EgressRule {
            id: Uuid::new_v4(),
            enabled: true,
            matcher: EgressMatcher::parse(pat, false).unwrap(),
            port: Some(443),
            transport,
            action,
        };
        cfg.egress.rules = vec![
            entry("*.example.test", Some(Transport::Udp), EgressAction::Reject),
            entry("app.example.test", None, EgressAction::Group(group)),
            entry("app.example.test", None, EgressAction::Direct),
            entry("2001:db8::/32", None, EgressAction::DefaultProxy),
        ];
        let mut state = wire::ClashState {
            mode: wire::ClashMode::Rule,
            rules: 1,
            nodes: 1,
            limited: false,
            groups: vec![],
            warning: None,
            catalog: None,
        };
        let router = Router::compile(&cfg).unwrap();
        let target = Target::new("app.example.test", 443).unwrap();
        assert_eq!(router.decide(None, &target).owner(), Err(Fault::NoRoute));
        assert_eq!(
            router
                .match_egress(id, &target, Transport::Udp, &state)
                .unwrap()
                .unwrap()
                .rule_index,
            1
        );
        assert_eq!(
            router
                .match_egress(id, &target, Transport::Tcp, &state)
                .err(),
            Some(Fault::ClashGroupMissing)
        );
        let v6 = Target::new("2001:db8::1", 443).unwrap();
        assert!(
            matches!(router.match_egress(id, &v6, Transport::Tcp, &state).unwrap().unwrap().action, wire::ClashAction::Group(name) if name == "GLOBAL")
        );
        state.mode = wire::ClashMode::Global;
        assert!(
            router
                .match_egress(id, &target, Transport::Udp, &state)
                .unwrap()
                .is_none()
        );
        cfg.rules
            .push(rule(id, "app.example.test", None, RuleKind::Explicit));
        assert_eq!(Router::validate(&cfg), Err(Fault::InvalidProfile));
        cfg.rules.clear();
        cfg.entries.push(Entry {
            id: Uuid::new_v4(),
            enabled: true,
            port: 1080,
            kind: EntryKind::Forward {
                profile: id,
                target,
            },
        });
        assert_eq!(Router::validate(&cfg), Err(Fault::InvalidProfile));
    }

    #[test]
    fn ipv6_binding_and_fixed_mapping_require_an_ipv6_capable_plugin() {
        let (mut cfg, id, _) = fixture();
        cfg.profiles[0].protocol = Protocol::EasyConnect;
        cfg.profiles[0].gateway = "https://vpn.lab.test".into();
        let binding = rule(id, "2001:db8:42::/48", Some(8443), RuleKind::Explicit);
        cfg.rules.push(binding.clone());
        assert_eq!(Router::validate(&cfg), Err(Fault::UnsupportedAddress));
        cfg.rules.clear();
        for input in [
            "[2001:db8::1]",
            "2001:db8::1:443",
            "[example.test]:80",
            "[::ffff:127.0.0.1]:80",
        ] {
            assert!(Target::mapping(input).is_err(), "{input}");
        }
        let target = Target::mapping("[2001:db8:42::8]:443").unwrap();
        let mut mapping = Entry::forward(id, 2443, target.clone());
        mapping.enabled = true;
        cfg.entries.push(mapping);
        assert_eq!(Router::validate(&cfg), Err(Fault::UnsupportedAddress));
        cfg.profiles[0] = Profile {
            id,
            protocol: Protocol::Mihomo,
            gateway: "https://subscription.test".into(),
            options: ConnectionOptions::Mihomo {
                subscription: Uuid::new_v4(),
            },
            ..Profile::demo(false)
        };
        cfg.rules.push(binding);
        // IPv6 goes through the exit matcher, never a fixed VPN mapping.
        assert_eq!(Router::validate(&cfg), Err(Fault::InvalidProfile));
        cfg.entries.clear();
        assert_eq!(Router::validate(&cfg), Err(Fault::InvalidProfile));
    }

    #[test]
    fn grouped_manual_routes_match_each_profile_in_order_including_mappings() {
        let (mut cfg, a, b) = fixture();
        for (profile, protocol) in cfg
            .profiles
            .iter_mut()
            .zip([Protocol::ATrust, Protocol::EasyConnect])
        {
            profile.protocol = protocol;
            profile.gateway = "https://vpn.lab.test".into();
        }
        cfg.profiles.push(Profile::demo(false));
        let demo = cfg.profiles[2].id;
        cfg.rules = vec![
            rule(b, "10.0.0.0/24", None, RuleKind::SupplementalBinding),
            rule(a, "one.lab.test", Some(443), RuleKind::Explicit),
            rule(b, "two.lab.test", Some(80), RuleKind::Explicit),
            rule(a, "10.0.0.1", None, RuleKind::Explicit),
            rule(demo, "three.lab.test", None, RuleKind::Explicit),
            rule(b, "10.0.0.0/24", None, RuleKind::SupplementalBinding),
        ];
        for (i, id) in [a, b, demo].into_iter().enumerate() {
            for (j, host) in ["10.0.0.8", "map.lab.test", "disabled.lab.test"]
                .into_iter()
                .enumerate()
            {
                let mut entry = Entry::forward(
                    id,
                    22000 + (3 * i + j) as u16,
                    Target::new(host, 8080).unwrap(),
                );
                entry.enabled = j < 2;
                cfg.entries.push(entry);
            }
        }
        let router = Router::compile(&cfg).unwrap();
        for (id, len) in [(a, 2), (b, 5), (demo, 0)] {
            assert_eq!(router.manual_routes(id), cfg.manual_routes(id));
            assert_eq!(router.manual_routes(id).len(), len);
        }
        cfg.rules
            .push(rule(a, "10.1.0.8", None, RuleKind::SupplementalBinding));
        assert_eq!(Router::validate(&cfg), Err(Fault::InvalidTarget));
        assert!(matches!(Router::compile(&cfg), Err(Fault::InvalidTarget)));
    }

    #[test]
    fn manual_capacity_is_per_profile_and_checked_after_all_inputs() {
        let (mut cfg, a, b) = fixture();
        for profile in &mut cfg.profiles {
            profile.protocol = Protocol::EasyConnect;
            profile.gateway = "https://vpn.lab.test".into();
        }
        cfg.rules = (0..wire::MAX_RESOURCES)
            .map(|_| rule(a, "10.0.0.1", Some(22), RuleKind::SupplementalBinding))
            .collect();
        cfg.rules
            .push(rule(b, "10.0.0.1", Some(22), RuleKind::SupplementalBinding));
        assert_eq!(
            Router::compile(&cfg).unwrap().manual_routes(a).len(),
            wire::MAX_RESOURCES
        );
        let mut extra = Entry::forward(a, 22000, Target::new("map.lab.test", 80).unwrap());
        extra.enabled = true;
        cfg.entries.push(extra);
        assert_eq!(Router::validate(&cfg), Err(Fault::InvalidTarget));
        cfg.rules.push(rule(
            Uuid::nil(),
            "10.0.0.2",
            None,
            RuleKind::SupplementalBinding,
        ));
        assert_eq!(Router::validate(&cfg), Err(Fault::InvalidProfile));
    }

    #[test]
    fn indexed_preferences_match_the_ordered_scan_for_dials_and_conflicts() {
        let (mut config, a, b) = fixture();
        config.profiles.push(Profile::demo(false));
        let c = config.profiles[2].id;
        let prefer =
            |id, host: &str, first, last| rule(id, host, Some(first), RuleKind::Preferred { last });
        let mut range = prefer(c, "10.0.0.8", 440, 448);
        let ip = "10.0.0.8".parse().unwrap();
        range.pattern = Pattern::Range(ip, ip);
        config.rules = vec![
            prefer(a, "*.lab.test", 1, u16::MAX),
            prefer(b, "db.lab.test", 440, 448),
            prefer(c, "db.lab.test", 438, 446),
            prefer(a, "10.0.0.8/32", 440, 448),
            prefer(b, "10.0.0.8", 440, 448),
            range,
            prefer(b, "10.0.0.0/8", 1, u16::MAX),
            rule(a, "10.0.0.8", Some(444), RuleKind::Explicit),
            rule(c, "db.lab.test", None, RuleKind::Confirmed),
        ];
        for i in (0..32).rev() {
            config
                .rules
                .push(prefer(a, &format!("s{i}.lab.test"), 1, 443));
        }
        let grants: Vec<_> = config
            .rules
            .iter()
            .map(|r| Resource {
                pattern: r.pattern.clone(),
                first: r.port.unwrap_or(1),
                last: match r.kind {
                    RuleKind::Preferred { last } => last,
                    _ => r.port.unwrap_or(u16::MAX),
                },
                channel: Channel::Simulated,
            })
            .collect();
        let entries = || {
            [a, b, c]
                .into_iter()
                .flat_map(|id| grants.iter().map(move |r| (id, r)))
        };
        for _ in 0..2 {
            let router = Router::compile(&config).unwrap();
            let mut scan = router.clone();
            scan.preferred = config
                .rules
                .iter()
                .filter(|r| matches!(r.kind, RuleKind::Preferred { .. }))
                .cloned()
                .collect();
            scan.first_point = scan.preferred.len();
            assert_eq!(router.conflicts(entries()), scan.conflicts(entries()));
            for host in [
                "lab.test",
                "db.lab.test",
                "s9.lab.test",
                "10.0.0.8",
                "10.0.0.9",
                "other.test",
            ] {
                for port in [1, 438, 440, 443, 444, 446, 448, u16::MAX] {
                    let target = Target::new(host, port).unwrap();
                    for owners in [vec![], vec![c], vec![b, a], vec![c, a, b, a]] {
                        assert_eq!(
                            router.decide_live(None, &target, owners.clone()),
                            scan.decide_live(None, &target, owners),
                        );
                    }
                }
            }
            config.rules.reverse();
        }
    }

    #[test]
    fn duplicate_scope_checks_preserve_ownership_and_exact_port_bounds() {
        let (mut config, a, b) = fixture();
        let assign = |id| rule(id, "db.lab.test", Some(443), RuleKind::Explicit);
        config.rules = vec![assign(a), assign(a)];
        assert_eq!(Router::validate(&config), Ok(()));
        assert_eq!(decide(&config, "db.lab.test", 443), Ok(a));
        config.rules.push(assign(b));
        assert_eq!(Router::validate(&config), Err(Fault::RouteAmbiguous));
        assert!(matches!(
            Router::compile(&config),
            Err(Fault::RouteAmbiguous)
        ));
        config.rules = vec![
            rule(a, "192.0.2.1", None, RuleKind::Explicit),
            rule(b, "192.0.2.1/32", None, RuleKind::Explicit),
        ];
        assert_eq!(Router::validate(&config), Err(Fault::RouteAmbiguous));
        let prefer = |owner, port, last| {
            rule(
                owner,
                "*.lab.test",
                Some(port),
                RuleKind::Preferred { last },
            )
        };
        config.rules = vec![prefer(a, 80, 443), prefer(b, 444, 900)];
        let router = Router::compile(&config).unwrap();
        for (port, expected) in [(443, a), (444, b)] {
            let target = Target::new("db.lab.test", port).unwrap();
            assert_eq!(
                router.decide_live(None, &target, vec![b, a]).owner(),
                Ok(expected)
            );
        }
        config.rules.push(prefer(a, 444, 900));
        assert_eq!(Router::validate(&config), Err(Fault::InvalidTarget));
        assert!(matches!(
            Router::compile(&config),
            Err(Fault::InvalidTarget)
        ));
    }
    #[test]
    fn overlapping_ownership_never_uses_longest_prefix_or_login_order() {
        let (mut config, a, b) = fixture();
        assert_eq!(decide(&config, "db.corp.test", 443), Err(Fault::NoRoute));
        config.rules = vec![
            rule(a, "10.0.0.0/8", None, RuleKind::Confirmed),
            rule(b, "10.0.0.0/24", None, RuleKind::Confirmed),
        ];
        assert_eq!(decide(&config, "10.0.0.8", 22), Err(Fault::RouteAmbiguous));
        config
            .rules
            .push(rule(a, "10.0.0.8", Some(22), RuleKind::Explicit));
        assert_eq!(decide(&config, "10.0.0.8", 22), Ok(a));
        assert_eq!(decide(&config, "10.0.0.8", 443), Err(Fault::RouteAmbiguous));
        assert_eq!(
            Router::compile(&config)
                .unwrap()
                .decide(Some(b), &Target::new("10.0.0.8", 22).unwrap())
                .owner(),
            Ok(b)
        );
    }
    #[test]
    fn specific_domain_network_and_port_no_label_leaks() {
        let (mut config, a, b) = fixture();
        for (owner, pat, port) in [
            (a, "*.test", None),
            (b, "*.Corp.Test.", None),
            (a, "*.corp.test", Some(22)),
            (b, "ssh.corp.test", None),
            (b, "10.1.0.0/16", None),
            (a, "10.0.0.0/8", Some(22)),
        ] {
            config
                .rules
                .push(rule(owner, pat, port, RuleKind::Explicit));
        }
        for (host, port, owner) in [
            ("SSH.CORP.TEST.", 22, b),
            ("x.corp.test", 22, a),
            ("x.corp.test", 80, b),
            ("notcorp.test", 80, a),
            ("10.1.0.8", 22, b),
            ("10.2.0.8", 22, a),
        ] {
            assert_eq!(decide(&config, host, port), Ok(owner));
        }
        assert_eq!(decide(&config, "10.2.0.8", 80), Err(Fault::NoRoute));
        config
            .rules
            .push(rule(a, "*.corp.test", None, RuleKind::Explicit));
        assert!(matches!(
            Router::compile(&config),
            Err(Fault::RouteAmbiguous)
        ));
    }
}
