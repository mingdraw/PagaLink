//! Desktop egress is evaluated only after enterprise ownership is excluded.
//! Actual subscription group names stay in the encrypted policy cache.
use crate::wire::{ClashGroupKey, ClashState};
use crate::{Fault, Pattern, Profile, Result, Target, Transport, Uuid};
use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt,
    net::IpAddr,
};

pub const MAX_EGRESS_GROUPS: usize = 64;
pub const MAX_EGRESS_RULES: usize = 2048;
// Pre-v17 bindings did not share the editor's limits. Previously saved lists
// can shrink in place, up to the same absolute index bound as ClashTrace.
pub(crate) const IMPORTED_EGRESS_LIMIT: usize = 100_000;

#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressConfig {
    pub selected: Option<Uuid>,
    pub groups: Vec<EgressGroup>,
    pub rules: Vec<EgressRule>,
    pub subscriptions: HashMap<Uuid, EgressSubscriptionPolicy>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressGroup {
    pub id: Uuid,
    pub name: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressSubscriptionPolicy {
    pub default_proxy_group: Option<ClashGroupKey>,
    pub group_map: BTreeMap<Uuid, ClashGroupKey>,
}

impl EgressSubscriptionPolicy {
    pub fn resolve<'a>(
        &self,
        group: Option<Uuid>,
        source: Uuid,
        state: &'a ClashState,
    ) -> Result<&'a str> {
        let key = match group {
            Some(id) => *self.group_map.get(&id).ok_or(Fault::ClashGroupMissing)?,
            None => match self.default_proxy_group {
                Some(key) => key,
                None => {
                    return Ok(state
                        .groups
                        .iter()
                        .find(|g| g.name != "GLOBAL")
                        .map_or("GLOBAL", |g| g.name.as_str()));
                }
            },
        };
        state
            .group_names()
            .find(|name| ClashGroupKey::new(source, name) == key)
            .ok_or(Fault::ClashGroupMissing)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EgressMatcher {
    Exact(String),
    Subdomains(String),
    Keyword(String),
    Network(Ipv4Net),
    Network6(Ipv6Net),
}

impl EgressMatcher {
    pub fn parse(input: &str, keyword: bool) -> Result<Self> {
        let value = input.trim();
        if keyword {
            if value.is_empty()
                || value.len() > 253
                || value.contains("://")
                || value.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(Fault::InvalidTarget);
            }
            return Ok(Self::Keyword(value.to_ascii_lowercase()));
        }
        Self::from_pattern(Pattern::parse(value)?)
    }

    pub fn from_pattern(pattern: Pattern) -> Result<Self> {
        Ok(match pattern {
            Pattern::Exact(s) => match s.parse::<std::net::Ipv4Addr>() {
                Ok(ip) => Self::Network(ip.into()),
                Err(_) => Self::Exact(s),
            },
            Pattern::Subdomains(s) => Self::Subdomains(s),
            Pattern::Network(n) => Self::Network(n),
            Pattern::Network6(n) => Self::Network6(n),
            Pattern::Range(..) | Pattern::SubdomainsExcept(..) => return Err(Fault::InvalidTarget),
        })
    }

    fn matches(&self, host: &str, ip: Option<IpAddr>) -> bool {
        match self {
            Self::Exact(s) => ip.is_none() && host == s,
            Self::Subdomains(s) => {
                ip.is_none() && host.strip_suffix(s).is_some_and(|p| p.ends_with('.'))
            }
            Self::Keyword(s) => ip.is_none() && host.contains(s),
            Self::Network(net) => matches!(ip, Some(IpAddr::V4(ip)) if net.contains(&ip)),
            Self::Network6(net) => matches!(ip, Some(IpAddr::V6(ip)) if net.contains(&ip)),
        }
    }
}

impl fmt::Display for EgressMatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(s) | Self::Keyword(s) => f.write_str(s),
            Self::Subdomains(s) => write!(f, "*.{s}"),
            Self::Network(net) if net.prefix_len() == 32 => net.addr().fmt(f),
            Self::Network(net) => net.fmt(f),
            Self::Network6(net) if net.prefix_len() == 128 => net.addr().fmt(f),
            Self::Network6(net) => net.fmt(f),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EgressAction {
    Direct,
    Reject,
    RejectDrop,
    DefaultProxy,
    Group(Uuid),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressRule {
    pub id: Uuid,
    pub enabled: bool,
    pub matcher: EgressMatcher,
    pub port: Option<u16>,
    pub transport: Option<Transport>,
    pub action: EgressAction,
}

impl EgressRule {
    pub fn label(&self) -> String {
        let kind = match self.matcher {
            EgressMatcher::Exact(_) => "DOMAIN",
            EgressMatcher::Subdomains(_) => "SUBDOMAINS",
            EgressMatcher::Keyword(_) => "DOMAIN-KEYWORD",
            EgressMatcher::Network(_) => "IP-CIDR",
            EgressMatcher::Network6(_) => "IP-CIDR6",
        };
        let mut label = format!("EGRESS,{kind},{}", self.matcher);
        if let Some(transport) = self.transport {
            label.push_str(&format!(",{}", transport.label()));
        }
        if let Some(port) = self.port {
            label.push_str(&format!(",{port}"));
        }
        label
    }
}

impl EgressConfig {
    pub fn validate_growth(&self, previous: &Self) -> Result<()> {
        if self.groups.len() > MAX_EGRESS_GROUPS.max(previous.groups.len())
            || self.rules.len() > MAX_EGRESS_RULES.max(previous.rules.len())
        {
            return Err(Fault::InvalidProfile);
        }
        Ok(())
    }

    pub fn reconcile(&mut self, profiles: &[Profile]) {
        let mut exits = profiles
            .iter()
            .filter(|p| p.protocol.is_egress())
            .map(|p| p.id);
        let exists = |id| exits.clone().any(|p| p == id);
        self.subscriptions.retain(|&id, _| exists(id));
        self.selected = self
            .selected
            .filter(|&id| exists(id))
            .or_else(|| exits.next());
    }

    pub fn remove_group(&mut self, id: Uuid) -> Result<()> {
        if self
            .rules
            .iter()
            .any(|rule| rule.action == EgressAction::Group(id))
        {
            return Err(Fault::InvalidProfile);
        }
        self.groups.retain(|g| g.id != id);
        for policy in self.subscriptions.values_mut() {
            policy.group_map.remove(&id);
        }
        Ok(())
    }

    pub fn first_match(&self, target: &Target, transport: Transport) -> Option<(u32, &EgressRule)> {
        let ip = target.host.parse().ok();
        self.rules
            .iter()
            .enumerate()
            .find(|(_, rule)| {
                rule.enabled
                    && rule.port.is_none_or(|p| p == target.port)
                    && rule.transport.is_none_or(|t| t == transport)
                    && rule.matcher.matches(&target.host, ip)
            })
            .map(|(index, rule)| (index as u32 + 1, rule))
    }

    pub fn validate(&self, profiles: &[Profile]) -> Result<()> {
        let valid_subscription = |id| {
            profiles
                .iter()
                .any(|p| p.id == id && p.protocol.is_egress())
        };
        let name = |s: &str| {
            !s.trim().is_empty()
                && s.len() <= 256
                && !s.chars().any(char::is_control)
                && !s.contains("://")
        };
        if self.groups.len() > IMPORTED_EGRESS_LIMIT
            || self.rules.len() > IMPORTED_EGRESS_LIMIT
            || self.selected.is_some_and(|id| !valid_subscription(id))
        {
            return Err(Fault::InvalidProfile);
        }
        let mut groups = HashSet::new();
        let mut names = HashSet::new();
        for g in &self.groups {
            if !name(&g.name)
                || g.name.trim() != g.name
                || g.name.len() > 96
                || g.id.is_nil()
                || !groups.insert(g.id)
                || !names.insert(&g.name)
            {
                return Err(Fault::InvalidProfile);
            }
        }
        let mut rules = HashSet::new();
        for r in &self.rules {
            if r.port == Some(0)
                || r.id.is_nil()
                || !rules.insert(r.id)
                || matches!(r.action, EgressAction::Group(id) if !groups.contains(&id))
                || EgressMatcher::parse(
                    &r.matcher.to_string(),
                    matches!(r.matcher, EgressMatcher::Keyword(_)),
                )? != r.matcher
            {
                return Err(Fault::InvalidTarget);
            }
        }
        for (&id, policy) in &self.subscriptions {
            if !valid_subscription(id) || policy.group_map.keys().any(|g| !groups.contains(g)) {
                return Err(Fault::InvalidProfile);
            }
        }
        Ok(())
    }
}
