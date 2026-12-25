//! A bounded UI index. Actual connection decisions always use the current
//! grants, even if a large policy has more conflicts than we can display.
use super::*;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap};

#[derive(Default)]
pub struct Conflicts {
    pub items: Vec<Conflict>,
    pub truncated: bool,
}

pub struct Conflict {
    pub pattern: Pattern,
    pub first: u16,
    pub last: u16,
    pub owners: Vec<Uuid>,
    pub selected: Option<Uuid>,
}
impl Conflict {
    pub fn same_scope(&self, rule: &Rule) -> bool {
        rule.kind == (RuleKind::Preferred { last: self.last })
            && rule.port == Some(self.first)
            && rule.pattern == self.pattern
    }

    pub fn preference(&self, profile: Uuid) -> Rule {
        Rule {
            id: Uuid::new_v4(),
            profile,
            pattern: self.pattern.clone(),
            port: Some(self.first),
            kind: RuleKind::Preferred { last: self.last },
        }
    }
    fn covered_by(&self, r: &Rule) -> bool {
        let end = match r.kind {
            RuleKind::Preferred { last } => last,
            _ => r.port.unwrap_or(u16::MAX),
        };
        self.owners.contains(&r.profile)
            && r.port.unwrap_or(1) <= self.first
            && self.last <= end
            && r.pattern.covers(&self.pattern)
    }
}

// Index by IPv4 interval or reversed DNS labels, so unrelated destinations
// never enter the pairwise port-range comparison.
fn keys(p: &Pattern) -> (String, String) {
    if let Some((a, b)) = p.interval() {
        return (
            format!("i{:08x}", u32::from(a)),
            format!("i{:08x}", u32::from(b)),
        );
    }
    let (Pattern::Exact(s) | Pattern::Subdomains(s)) = p else {
        unreachable!()
    };
    let start = format!("d.{}.", s.rsplit('.').collect::<Vec<_>>().join("."));
    let end = if matches!(p, Pattern::Subdomains(_)) {
        format!("{start}~")
    } else {
        start.clone()
    };
    (start, end)
}
impl Router {
    pub fn conflicts<'a>(&self, entries: impl Iterator<Item = (Uuid, &'a Resource)>) -> Conflicts {
        let mut out = Conflicts::default();
        let mut index = HashMap::new();
        let mut sorted = entries
            .map(|(id, r)| (keys(&r.pattern), id, r))
            .collect::<Vec<_>>();
        if sorted
            .first()
            .is_none_or(|first| sorted.iter().all(|entry| entry.1 == first.1))
        {
            return out;
        }
        sorted.sort_unstable_by(|a, b| {
            (&a.0, a.1, a.2.first, a.2.last).cmp(&(&b.0, b.1, b.2.first, b.2.last))
        });
        // Repeated grants and overlapping routes from the same gateway must
        // not consume the cross-VPN comparison budget.
        sorted.dedup_by(|a, b| {
            a.0 == b.0 && a.1 == b.1 && a.2.first == b.2.first && a.2.last == b.2.last
        });
        let mut active = BTreeMap::<Uuid, BTreeSet<usize>>::new();
        let mut expiry = BinaryHeap::<Reverse<(&str, usize)>>::new();
        let mut budget = 250_000;
        'scan: for (i, ((start, end), a, x)) in sorted.iter().enumerate() {
            while let Some(&Reverse((until, j))) = expiry.peek()
                && until < start.as_str()
            {
                expiry.pop();
                let owner = sorted[j].1;
                let positions = active.get_mut(&owner).unwrap();
                positions.remove(&j);
                if positions.is_empty() {
                    active.remove(&owner);
                }
            }
            for &j in active
                .iter()
                .filter(|(id, _)| *id != a)
                .flat_map(|(_, rows)| rows)
            {
                let (_, b, y) = &sorted[j];
                if budget == 0 {
                    out.truncated = true;
                    break 'scan;
                }
                budget -= 1;
                let (first, last) = (x.first.max(y.first), x.last.min(y.last));
                if first > last {
                    continue;
                }
                let Some(pattern) = x.pattern.intersection(&y.pattern) else {
                    continue;
                };
                let key = (pattern.clone(), first, last);
                if out.items.len() >= wire::MAX_RESOURCES && !index.contains_key(&key) {
                    out.truncated = true;
                    break 'scan;
                }
                let n = *index.entry(key).or_insert_with(|| {
                    out.items.push(Conflict {
                        pattern,
                        first,
                        last,
                        owners: vec![],
                        selected: None,
                    });
                    out.items.len() - 1
                });
                let item = &mut out.items[n];
                for id in [a, b] {
                    if !item.owners.contains(id) {
                        item.owners.push(*id);
                    }
                }
            }
            expiry.push(Reverse((end, i)));
            active.entry(*a).or_default().insert(i);
        }
        for item in &mut out.items {
            item.selected = self.ranked_rules(|r| item.covered_by(r)).map(|r| r.profile);
        }
        out.items.sort_by_key(|r| r.selected.is_some());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn duplicate_and_nested_grants_do_not_hide_later_conflicts() {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let resource = |port| Resource {
            pattern: Pattern::parse("10.0.0.0/8").unwrap(),
            first: port,
            last: port,
            channel: Channel::NativeTcp,
        };
        let mut all = (1..=1936).map(resource).collect::<Vec<_>>();
        all.extend((1..=1936).map(resource));
        let other = Resource {
            pattern: Pattern::parse("10.1.2.3").unwrap(),
            first: 1,
            last: 65535,
            channel: Channel::Userspace,
        };
        let routes = || all.iter().map(|r| (a, r));
        let single = Router::default().conflicts(routes());
        assert!(!single.truncated && single.items.is_empty());
        let both = Router::default().conflicts(routes().chain([(b, &other)]));
        assert!(!both.truncated);
        assert_eq!(both.items.len(), 1936);
        assert!(both.items.iter().any(|r| r.first == 1936 && r.last == 1936));
    }

    #[test]
    fn named_dns_binding_wins_inside_a_preferred_suffix_until_disconnected() {
        let profiles = vec![Profile::demo(false), Profile::demo(true)];
        let (a, b) = (profiles[0].id, profiles[1].id);
        let config = Settings {
            profiles,
            rules: vec![
                Rule {
                    id: Uuid::new_v4(),
                    profile: a,
                    kind: RuleKind::Preferred { last: u16::MAX },
                    pattern: Pattern::parse("*.corp.test").unwrap(),
                    port: Some(1),
                },
                Rule {
                    id: Uuid::new_v4(),
                    profile: b,
                    kind: RuleKind::Explicit,
                    pattern: Pattern::parse("db.corp.test").unwrap(),
                    port: None,
                },
            ],
            ..Default::default()
        };
        let router = Router::compile(&config).unwrap();
        let t = Target::new("db.corp.test", 5432).unwrap();
        assert_eq!(router.decide_live(None, &t, vec![a, b]).owner(), Ok(b));
        assert_eq!(router.decide_live(None, &t, vec![a]).owner(), Ok(a));
        let other = Target::new("other.corp.test", 5432).unwrap();
        assert_eq!(router.decide_live(None, &other, vec![a, b]).owner(), Ok(a));
    }
    #[test]
    fn select_only_intersection_and_recover_after_disconnect() {
        let profiles = vec![Profile::demo(false), Profile::demo(true)];
        let (a, b) = (profiles[0].id, profiles[1].id);
        let mut config = Settings {
            profiles,
            ..Default::default()
        };
        let grant = |name, first, last| Resource {
            pattern: Pattern::parse(name).unwrap(),
            first,
            last,
            channel: Channel::Simulated,
        };
        let entries = [
            (a, grant("10.0.0.0/16", 22, 500)),
            (b, grant("10.0.0.0/24", 80, 600)),
            (a, grant("*.office.test", 1, 65535)),
            (b, grant("db.office.test", 443, 443)),
            (b, grant("office.test", 443, 443)),
            (b, grant("db.otheroffice.test", 443, 443)),
        ];
        let iter = || entries.iter().map(|(id, r)| (*id, r));
        let conflicts = Router::compile(&config).unwrap().conflicts(iter());
        assert_eq!(conflicts.items.len(), 2);
        let ip = conflicts
            .items
            .iter()
            .find(|r| r.pattern.interval().is_some())
            .unwrap();
        assert_eq!((ip.first, ip.last), (80, 500));
        config.rules.push(ip.preference(b));
        assert!(ip.same_scope(&config.rules[0]));
        let r = Router::compile(&config).unwrap();
        assert_eq!(r.conflicts(iter()).items[1].selected, Some(b));
        let t = Target::new("10.0.0.1", 443).unwrap();
        for (available, expected) in [(vec![a, b], b), (vec![a], a), (vec![b, a], b)] {
            assert_eq!(r.decide_live(None, &t, available).owner(), Ok(expected));
        }
        assert_eq!(r.decide_live(Some(a), &t, vec![b]).owner(), Ok(a));
        assert_eq!(r.decide_live(None, &t, vec![]).owner(), Err(Fault::NoRoute));
        assert_eq!(
            r.decide_live(None, &Target::new("10.0.1.1", 443).unwrap(), vec![a, b])
                .owner(),
            Err(Fault::RouteAmbiguous)
        );
        assert_eq!(
            r.decide_live(None, &Target::new("10.0.0.1", 501).unwrap(), vec![a, b])
                .owner(),
            Err(Fault::RouteAmbiguous)
        );
    }
}
