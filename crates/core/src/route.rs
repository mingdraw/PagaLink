//! Active grants select the candidates. A preference never grants access.
use pagalink_contracts::*;
use std::collections::{BTreeSet, HashMap, HashSet};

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

#[derive(Clone, Default)]
pub struct Router {
    explicit: Vec<Rule>,
    confirmed: Vec<Rule>,
    preferred: Vec<Rule>,
    manual: HashMap<Uuid, Vec<Resource>>,
}
impl Router {
    /// A host-specific rule remains meaningful inside a broadly preferred
    /// VPN suffix. Resolve UI indications and actual new flows identically.
    fn ranked_rules(&self, applicable: impl Fn(&Rule) -> bool) -> Option<&Rule> {
        self.preferred
            .iter()
            .chain(&self.explicit)
            .filter(|r| applicable(r))
            .min_by_key(|r| {
                let span = r
                    .pattern
                    .interval()
                    .map_or(u32::MAX - u32::from(r.pattern.specificity()), |(a, b)| {
                        u32::from(b) - u32::from(a)
                    });
                let ports = match r.kind {
                    RuleKind::Preferred { last } => last - r.port.unwrap_or(1),
                    _ if r.port.is_some() => 0,
                    _ => u16::MAX - 1,
                };
                (span, ports)
            })
    }
    pub fn compile(config: &Settings) -> Result<Self> {
        config.validate_idle_targets()?;
        let mut profiles = HashMap::new();
        let mut ids = HashSet::new();
        let mut ports = HashSet::new();
        let mut result = Self::default();
        for p in &config.profiles {
            p.validate()?;
            if profiles.insert(p.id, p.protocol.plugin()).is_some() {
                return Err(Fault::InvalidProfile);
            }
        }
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
            if let EntryKind::Forward { target, .. } = &e.kind {
                if !target.valid() {
                    return Err(Fault::InvalidTarget);
                }
                if config.forbid_forward && e.enabled {
                    return Err(Fault::AccessDenied);
                }
            }
        }
        let mut assignments = HashMap::new();
        let mut preferred = HashSet::new();
        for rule in &config.rules {
            let plugin = profiles.get(&rule.profile).ok_or(Fault::InvalidProfile)?;
            if rule.id.is_nil() || !ids.insert(rule.id) {
                return Err(Fault::InvalidProfile);
            }
            if !rule.pattern.valid() || rule.port == Some(0) {
                return Err(Fault::InvalidTarget);
            }
            match rule.kind {
                RuleKind::Explicit => {
                    if matches!(rule.pattern, Pattern::Range(_, _)) {
                        return Err(Fault::InvalidTarget);
                    }
                    if assignments
                        .insert((&rule.pattern, rule.port), rule.profile)
                        .is_some_and(|id| id != rule.profile)
                    {
                        return Err(Fault::RouteAmbiguous);
                    }
                    result.explicit.push(rule.clone());
                }
                RuleKind::Confirmed => result.confirmed.push(rule.clone()),
                RuleKind::Manual => {
                    if !rule
                        .manual_resource()
                        .is_some_and(|r| plugin.accepts_route(&r))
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
                    result.preferred.push(rule.clone());
                }
            }
        }
        result
            .explicit
            .sort_by_key(|r| std::cmp::Reverse((r.pattern.specificity(), r.port.is_some())));
        for profile in &config.profiles {
            let local = config.manual_routes(profile.id);
            if local.len() > wire::MAX_RESOURCES {
                return Err(Fault::InvalidTarget);
            }
            if !local.is_empty() {
                result.manual.insert(profile.id, local);
            }
        }
        Ok(result)
    }

    pub(crate) fn manual_routes(&self, id: Uuid) -> Vec<Resource> {
        self.manual.get(&id).cloned().unwrap_or_default()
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

    pub fn decide_live(
        &self,
        bound: Option<Uuid>,
        target: &Target,
        mut online: Vec<Uuid>,
    ) -> Decision {
        if bound.is_some() || online.is_empty() {
            return self.decide(bound, target);
        }
        online.sort_unstable();
        online.dedup();
        let ip = target.host.parse::<std::net::Ipv4Addr>().ok();
        if let Some(r) = self.ranked_rules(|r| {
            let end = match r.kind {
                RuleKind::Preferred { last } => last,
                _ => r.port.unwrap_or(u16::MAX),
            };
            online.contains(&r.profile)
                && (r.port.unwrap_or(1)..=end).contains(&target.port)
                && r.pattern.matches_with_ip(&target.host, ip)
        }) {
            return Decision {
                source: Some(if r.kind == RuleKind::Explicit {
                    Source::Explicit
                } else {
                    Source::Preferred
                }),
                owners: vec![r.profile],
                rules: vec![r.id],
            };
        }
        Decision {
            source: Some(Source::Automatic),
            owners: online,
            rules: vec![],
        }
    }

    pub fn decide(&self, bound: Option<Uuid>, target: &Target) -> Decision {
        if let Some(profile) = bound {
            return Decision {
                source: Some(Source::Dedicated),
                owners: vec![profile],
                rules: vec![],
            };
        }
        let ip = target.host.parse::<std::net::Ipv4Addr>().ok();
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
    fn duplicate_scope_checks_preserve_ownership_and_exact_port_bounds() {
        let (mut config, a, b) = fixture();
        let assign = |id| rule(id, "db.lab.test", Some(443), RuleKind::Explicit);
        config.rules = vec![assign(a), assign(a)];
        assert_eq!(decide(&config, "db.lab.test", 443), Ok(a));
        config.rules.push(assign(b));
        assert!(matches!(
            Router::compile(&config),
            Err(Fault::RouteAmbiguous)
        ));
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
