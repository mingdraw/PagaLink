//! A bounded UI index. Actual connection decisions always use the current
//! grants, even if a large policy has more conflicts than we can display.
use super::*;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Conflicts {
    pub items: Vec<Conflict>,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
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
            && rule.pattern == self.pattern.scope()
    }

    pub fn preference(&self, profile: Uuid) -> Rule {
        Rule {
            id: Uuid::new_v4(),
            profile,
            pattern: self.pattern.scope(),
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

// Same order as (start, end): DNS, IPv4, IPv6. Apex before descendants.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Bounds {
    Name(String, Option<String>),
    Ip(IpAddr, IpAddr),
}
impl Bounds {
    fn new(p: &Pattern) -> Self {
        if let Some((a, b)) = p.ip_bounds() {
            return Self::Ip(a, b);
        }
        let (Pattern::Exact(s) | Pattern::Subdomains(s) | Pattern::SubdomainsExcept(s, _)) = p
        else {
            unreachable!()
        };
        let mut start = String::with_capacity(s.len() + 1);
        for label in s.rsplit('.') {
            start.push_str(label);
            start.push('.');
        }
        let end = (!matches!(p, Pattern::Exact(_))).then(|| format!("{start}~"));
        Self::Name(start, end)
    }

    fn endpoints(&self) -> (Point<'_>, Point<'_>) {
        match self {
            Self::Ip(a, b) => (Point::Ip(*a), Point::Ip(*b)),
            Self::Name(a, b) => (Point::Name(a), Point::Name(b.as_deref().unwrap_or(a))),
        }
    }
}
impl Router {
    fn selected(&self, item: &Conflict) -> Option<Uuid> {
        self.ranked_rules(point(&item.pattern), |r| item.covered_by(r))
            .map(|r| r.profile)
    }

    /// With unchanged grants, only rows covered by the old or new preference
    /// can change. Fall back to the full scan if a new position is ambiguous.
    pub fn reselect(&self, previous: &Conflicts, edit: PreferenceEdit<'_>) -> Option<Conflicts> {
        let mut next = previous.clone();
        let mut moved = None;
        for (index, item) in next.items.iter_mut().enumerate() {
            if edit.removed.is_some_and(|r| item.covered_by(r))
                || edit.appended.is_some_and(|r| item.covered_by(r))
            {
                let selected = self.selected(item);
                if selected.is_some() != item.selected.is_some() {
                    if moved.is_some() {
                        return None;
                    }
                    moved = Some(index);
                }
                item.selected = selected;
            }
        }
        if let Some(from) = moved {
            // An intersection starts at the later of its two starts. The
            // sweep therefore emits nondecreasing starts, and the stable
            // grouping below preserves that order within both groups. Ties
            // depend on the original grants and must go through the sweep.
            let split = previous.items.partition_point(|row| row.selected.is_none());
            let key = Bounds::new(&previous.items[from].pattern);
            let position = |group: &[Conflict]| {
                group
                    .binary_search_by(|row| {
                        Bounds::new(&row.pattern)
                            .endpoints()
                            .0
                            .cmp(&key.endpoints().0)
                    })
                    .err()
            };
            if from < split {
                let offset = position(&previous.items[split..])?;
                next.items[from..split + offset].rotate_left(1);
            } else {
                let offset = position(&previous.items[..split])?;
                next.items[offset..=from].rotate_right(1);
            }
        }
        Some(next)
    }

    pub fn conflicts<'a>(&self, entries: impl Iterator<Item = (Uuid, &'a Resource)>) -> Conflicts {
        let mut out = Conflicts::default();
        let mut index = HashMap::new();
        let mut sorted = entries
            .map(|(id, r)| {
                let mask = u8::from(r.channel.supports(Transport::Tcp))
                    | (u8::from(r.channel.supports(Transport::Udp)) << 1);
                (Bounds::new(&r.pattern), id, r, mask)
            })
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
            if a.0 == b.0
                && a.1 == b.1
                && a.2.first == b.2.first
                && a.2.last == b.2.last
                && (matches!(a.0, Bounds::Ip(..)) || a.2.pattern == b.2.pattern)
            {
                b.3 |= a.3;
                true
            } else {
                false
            }
        });
        let mut active = BTreeMap::<Uuid, BTreeSet<usize>>::new();
        let mut expiry = BinaryHeap::<Reverse<(Point<'_>, usize)>>::new();
        let mut budget = 250_000;
        'scan: for (i, (bounds, a, x, protocols)) in sorted.iter().enumerate() {
            let (start, end) = bounds.endpoints();
            while let Some(&Reverse((until, j))) = expiry.peek()
                && until < start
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
                let (_, b, y, other) = &sorted[j];
                if budget == 0 {
                    out.truncated = true;
                    break 'scan;
                }
                budget -= 1;
                let (first, last) = (x.first.max(y.first), x.last.min(y.last));
                if first > last || protocols & other == 0 {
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
            item.selected = self.selected(item);
        }
        out.items.sort_by_key(|r| r.selected.is_some());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflicts_require_a_shared_transport_before_and_after_deduplication() {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let tcp = Resource {
            pattern: Pattern::parse("echo.test").unwrap(),
            first: 443,
            last: 443,
            channel: Channel::NativeTcp,
        };
        let udp = Resource {
            channel: Channel::UserspaceUdp,
            ..tcp.clone()
        };
        let router = Router::default();
        assert!(
            router
                .conflicts([(a, &tcp), (b, &udp)].into_iter())
                .items
                .is_empty()
        );
        for entries in [
            [(a, &tcp), (a, &udp), (b, &udp)],
            [(a, &udp), (b, &tcp), (a, &tcp)],
        ] {
            let conflicts = router.conflicts(entries.into_iter());
            assert_eq!(conflicts.items.len(), 1);
            assert_eq!(conflicts.items[0].owners.len(), 2);
        }
    }
    #[test]
    fn compact_bounds_preserve_scan_and_expiry_order() {
        // Use the original text keys as a reference, including DNS label
        // punctuation and coincident IPv4 endpoints.
        let mut patterns = [
            "lab.test",
            "*.lab.test",
            "*.a.lab.test",
            "a.lab.test",
            "a-b.lab.test",
            "a.b.lab.test",
            "0.0.0.0/0",
            "10.0.0.8",
            "10.0.0.8/32",
            "10.0.0.0/24",
            "10.0.0.0/8",
            "255.255.255.255",
            "2001:db8::/32",
            "2001:db8::1",
            "fd00::/8",
        ]
        .map(|s| Pattern::parse(s).unwrap())
        .to_vec();
        patterns.push(Pattern::Range(
            "10.0.0.8".parse().unwrap(),
            "10.0.0.9".parse().unwrap(),
        ));
        let reference = |p: &Pattern| {
            if let Pattern::Network6(n) = p {
                return (
                    format!("v{:032x}", n.network().to_bits()),
                    format!("v{:032x}", n.broadcast().to_bits()),
                );
            }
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
        };
        for a in &patterns {
            for b in &patterns {
                let (x, y) = (Bounds::new(a), Bounds::new(b));
                assert_eq!(x.cmp(&y), reference(a).cmp(&reference(b)));
                assert_eq!(
                    x.endpoints().1 < y.endpoints().0,
                    reference(a).1 < reference(b).0
                );
            }
        }
    }

    #[test]
    fn reselect_covers_every_affected_row_and_falls_back_on_group_changes() {
        let profiles = vec![
            Profile::demo(false),
            Profile::demo(true),
            Profile::demo(false),
        ];
        let (a, b, c) = (profiles[0].id, profiles[1].id, profiles[2].id);
        let grants = ["a.lab.test", "b.lab.test", "db.lab.test", "lab.test"].map(|host| Resource {
            pattern: Pattern::parse(host).unwrap(),
            first: 443,
            last: 443,
            channel: Channel::Simulated,
        });
        let entries = || {
            [a, b, c]
                .into_iter()
                .flat_map(|id| grants.iter().map(move |r| (id, r)))
        };
        let mut old = Settings {
            profiles,
            ..Default::default()
        };
        let broad = Rule {
            id: Uuid::new_v4(),
            profile: a,
            kind: RuleKind::Preferred { last: 443 },
            pattern: Pattern::parse("*.lab.test").unwrap(),
            port: Some(443),
        };
        let narrow = Rule {
            id: Uuid::new_v4(),
            profile: c,
            pattern: grants[2].pattern.clone(),
            ..broad.clone()
        };
        old.rules = vec![broad.clone(), narrow.clone()];
        let mut new = old.clone();
        new.rules = vec![
            narrow,
            Rule {
                id: Uuid::new_v4(),
                profile: b,
                ..broad
            },
        ];
        let mut previous = Router::compile(&old).unwrap().conflicts(entries());
        let router = Router::compile(&new).unwrap();
        let edit = PreferenceEdit::between(&old.rules, &new.rules).unwrap();
        let result = router.reselect(&previous, edit).unwrap();
        assert_eq!(result, router.conflicts(entries()));
        assert_eq!(
            result
                .items
                .iter()
                .filter(|row| row.selected == Some(b))
                .count(),
            2
        );
        assert_eq!(
            previous
                .items
                .iter()
                .filter(|row| row.selected == Some(a))
                .count(),
            2
        );
        previous.truncated = true;
        assert!(router.reselect(&previous, edit).unwrap().truncated);

        let mut fewer = new.clone();
        fewer.rules.pop();
        let smaller = Router::compile(&fewer).unwrap();
        let remove = PreferenceEdit::between(&new.rules, &fewer.rules).unwrap();
        assert!(smaller.reselect(&result, remove).is_none());
        let add = PreferenceEdit::between(&fewer.rules, &new.rules).unwrap();
        assert!(
            router
                .reselect(&smaller.conflicts(entries()), add)
                .is_none()
        );
    }

    #[test]
    fn single_group_move_matches_the_sweep_and_tied_starts_force_a_rescan() {
        let profiles = vec![Profile::demo(false), Profile::demo(true)];
        let (a, b) = (profiles[0].id, profiles[1].id);
        let mut cfg = Settings {
            profiles,
            ..Default::default()
        };
        let mut grants = [
            "a.lab.test",
            "a-b.lab.test",
            "*.z.lab.test",
            "10.0.0.0/24",
            "10.0.1.5",
        ]
        .map(|host| Resource {
            pattern: Pattern::parse(host).unwrap(),
            first: 443,
            last: 443,
            channel: Channel::Simulated,
        })
        .to_vec();
        let rows = |resources: &[Resource], config: &Settings| {
            let router = Router::compile(config).unwrap();
            let items = router.conflicts(
                [a, b]
                    .into_iter()
                    .flat_map(|id| resources.iter().map(move |r| (id, r))),
            );
            (router, items)
        };
        let (_, all) = rows(&grants, &cfg);
        assert_eq!(all.items.len(), 5);
        for i in [3, 0, 4, 2, 1] {
            let (old_router, before) = rows(&grants, &cfg);
            let old_rules = cfg.rules.clone();
            cfg.rules.push(all.items[i].preference(b));
            let (router, after) = rows(&grants, &cfg);
            let add = PreferenceEdit::between(&old_rules, &cfg.rules).unwrap();
            let remove = PreferenceEdit::between(&cfg.rules, &old_rules).unwrap();
            assert_eq!(router.reselect(&before, add).unwrap(), after);
            assert_eq!(old_router.reselect(&after, remove).unwrap(), before);
        }
        // The same address at a second port has an indistinguishable start.
        grants.push(Resource {
            first: 80,
            last: 80,
            ..grants[0].clone()
        });
        let (_, before) = rows(&grants, &cfg);
        let old = cfg.rules.clone();
        cfg.rules.push(before.items[0].preference(b));
        let (router, _) = rows(&grants, &cfg);
        let edit = PreferenceEdit::between(&old, &cfg.rules).unwrap();
        assert!(router.reselect(&before, edit).is_none());
    }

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
