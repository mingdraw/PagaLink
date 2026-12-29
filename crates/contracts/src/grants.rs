//! One immutable policy per publication. The index is local and never crosses IPC.
use crate::{Pattern, Resource, Target};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    ops::Deref,
    sync::{Arc, OnceLock},
};

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Grants(Arc<Policy>);

impl std::fmt::Debug for Grants {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Grants")
            .field("count", &self.len())
            .finish()
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(transparent)]
struct Policy {
    rules: Vec<Resource>,
    #[serde(skip)]
    index: OnceLock<Index>,
}
impl Clone for Policy {
    fn clone(&self) -> Self {
        Self {
            rules: self.rules.clone(),
            ..Self::default()
        }
    }
}

impl From<Vec<Resource>> for Grants {
    fn from(rules: Vec<Resource>) -> Self {
        Self(Arc::new(Policy {
            rules,
            ..Default::default()
        }))
    }
}
impl FromIterator<Resource> for Grants {
    fn from_iter<T: IntoIterator<Item = Resource>>(src: T) -> Self {
        Vec::from_iter(src).into()
    }
}
impl Deref for Grants {
    type Target = [Resource];
    fn deref(&self) -> &Self::Target {
        &self.0.rules
    }
}
impl PartialEq for Grants {
    fn eq(&self, other: &Self) -> bool {
        self.same_instance(other) || self.0.rules == other.0.rules
    }
}
impl Eq for Grants {}

// Implicit balanced interval tree. Each slice's midpoint stores the largest
// end in that slice. An enclosing /8 cannot force a scan of all its /32s.
type Interval = (IpAddr, IpAddr, usize);

fn annotate(ranges: &mut [Interval]) -> IpAddr {
    let (left, rest) = ranges.split_at_mut(ranges.len() / 2);
    let Some((root, right)) = rest.split_first_mut() else {
        return Ipv4Addr::UNSPECIFIED.into();
    };
    root.1 = root.1.max(annotate(left)).max(annotate(right));
    root.1
}

fn contains(ranges: &[Interval], ip: IpAddr, matches: &impl Fn(usize) -> bool) -> bool {
    let (left, rest) = ranges.split_at(ranges.len() / 2);
    let Some((&(start, max_end, i), right)) = rest.split_first() else {
        return false;
    };
    ip <= max_end
        && ip >= ranges[0].0
        && ((ip >= start && (matches(i) || contains(right, ip, matches)))
            || contains(left, ip, matches))
}

#[derive(Default)]
struct Index {
    names: HashMap<Box<str>, Vec<usize>>,
    suffixes: bool,
    ranges: Vec<Interval>,
}
impl Index {
    fn new(rules: &[Resource]) -> Self {
        let mut index = Self::default();
        for (i, rule) in rules.iter().enumerate() {
            if let Some((start, end)) = rule.pattern.ip_bounds() {
                index.ranges.push((start, end, i));
            } else if let Pattern::Exact(name) | Pattern::Subdomains(name) = &rule.pattern {
                index.suffixes |= matches!(rule.pattern, Pattern::Subdomains(_));
                index.names.entry(name.as_str().into()).or_default().push(i);
            }
        }
        index.ranges.sort_unstable();
        annotate(&mut index.ranges);
        index
    }
}

impl Grants {
    /// Build the next policy without changing published copies or retaining stale offsets.
    pub fn edit(&mut self) -> &mut Vec<Resource> {
        let policy = Arc::make_mut(&mut self.0);
        policy.index.take();
        &mut policy.rules
    }
    pub fn same_instance(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
    pub fn allows(&self, target: &Target) -> bool {
        self.allows_for(target, crate::Transport::Tcp)
    }
    pub fn allows_for(&self, target: &Target, transport: crate::Transport) -> bool {
        self.allows_if(target, |r| r.channel.supports(transport))
    }
    /// Subset an IPC 20–30 host understands. Never convert a UDP-only
    /// resource into a legacy TCP grant.
    pub fn legacy_tcp(&mut self) {
        if self.iter().any(|r| r.channel.legacy() != Some(r.channel)) {
            self.edit().retain_mut(|r| {
                let Some(channel) = r.channel.legacy() else {
                    return false;
                };
                r.channel = channel;
                true
            });
        }
    }
    /// Only narrow the candidate list. Always check the original pattern, port
    /// and caller's channel restrictions, including DNS-only selectors.
    pub fn allows_if(&self, target: &Target, filter: impl Fn(&Resource) -> bool) -> bool {
        let Ok(ip) = target.checked_ip() else {
            return false;
        };
        let host = target.host.as_str();
        let matches = |r: &Resource| {
            (r.first..=r.last).contains(&target.port)
                && r.pattern.matches_with_ip(host, ip)
                && filter(r)
        };
        if self.len() < 32 {
            return self.iter().any(matches);
        }
        let index = self.0.index.get_or_init(|| Index::new(self));
        // Exact IPs are singleton intervals. A valid wildcard suffix always
        // has at least one non-numeric label, so cannot match an IP address.
        if let Some(ip) = ip {
            return contains(&index.ranges, ip, &|i| matches(&self[i]));
        }
        let named = |key: &str| {
            index
                .names
                .get(key)
                .is_some_and(|ids| ids.iter().any(|&i| matches(&self[i])))
        };
        named(host)
            || (index.suffixes && host.match_indices('.').any(|(i, _)| named(&host[i + 1..])))
    }
}

#[cfg(test)]
mod tests;
