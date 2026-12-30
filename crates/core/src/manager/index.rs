//! Immutable cross-session prefilter. A bit is only a reason to inspect a
//! live slot. It is never an authorization, a choice of VPN or a DNS answer.
use super::*;
use std::{net::IpAddr, sync::MutexGuard};

type Mask = u16;
const _: () = assert!(MAX_SESSIONS <= Mask::BITS as usize);

#[derive(Default)]
pub(super) struct Cache {
    current: Option<Index>,
    building: bool,
    dirty: bool,
}

// Partition IP space at every inclusive start and exclusive end. Count
// overlaps *within* a VPN so ending a /32 cannot remove its covering subnet.
#[derive(Default)]
struct Ranges<K>(Vec<(K, Mask)>);

impl<K: Copy + Ord> Ranges<K> {
    fn compile(mut events: Vec<(K, usize, bool)>) -> Self {
        events.sort_unstable();
        let mut counts = [0usize; MAX_SESSIONS];
        let mut mask = 0;
        let mut points = Vec::new();
        let mut iter = events.into_iter().peekable();
        while let Some((key, i, add)) = iter.next() {
            if add {
                counts[i] += 1;
                mask |= 1 << i;
            } else {
                counts[i] -= 1;
                if counts[i] == 0 {
                    mask &= !(1 << i);
                }
            }
            if iter.peek().is_none_or(|e| e.0 != key)
                && points.last().is_none_or(|&(_, old)| old != mask)
            {
                points.push((key, mask));
            }
        }
        Self(points)
    }

    fn matches(&self, key: K) -> Mask {
        let n = self.0.partition_point(|e| e.0 <= key);
        self.0[..n].last().map_or(0, |e| e.1)
    }
}

struct Index {
    ids: Vec<SessionId>,
    dynamic: Mask,
    exact: HashMap<Box<str>, Mask>,
    suffix: HashMap<Box<str>, Mask>,
    v4: Ranges<u32>,
    v6: Ranges<u128>,
}

type Source = (SessionId, Grants, bool);

impl Index {
    fn new(sources: &[Source]) -> Option<Self> {
        // A single publication already has its own Grants index.
        if !(2..=MAX_SESSIONS).contains(&sources.len()) {
            return None;
        }
        let mut dynamic = 0;
        let (mut exact, mut suffix) = (HashMap::new(), HashMap::new());
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for (i, (_, rules, clash)) in sources.iter().enumerate() {
            let bit = 1 << i;
            if *clash {
                // Hints cannot express MATCH, rule sets or compound rules.
                dynamic |= bit;
                continue;
            }
            for rule in rules.iter() {
                match rule.pattern.ip_bounds() {
                    Some((IpAddr::V4(start), IpAddr::V4(end))) => {
                        v4.push((u32::from(start), i, true));
                        if let Some(next) = u32::from(end).checked_add(1) {
                            v4.push((next, i, false));
                        }
                    }
                    Some((IpAddr::V6(start), IpAddr::V6(end))) => {
                        v6.push((u128::from(start), i, true));
                        if let Some(next) = u128::from(end).checked_add(1) {
                            v6.push((next, i, false));
                        }
                    }
                    _ => match &rule.pattern {
                        Pattern::Exact(host) => {
                            *exact.entry(host.as_str().into()).or_default() |= bit
                        }
                        Pattern::Subdomains(host) => {
                            *suffix.entry(host.as_str().into()).or_default() |= bit
                        }
                        _ => return None, // Unrepresentable pattern: use the full scan.
                    },
                }
            }
        }
        Some(Self {
            ids: sources.iter().map(|s| s.0).collect(),
            dynamic,
            exact,
            suffix,
            v4: Ranges::compile(v4),
            v6: Ranges::compile(v6),
        })
    }

    fn matches(&self, lookup: GrantLookup<'_>) -> Mask {
        self.dynamic
            | match lookup.ip() {
                Ok(Some(IpAddr::V4(ip))) => self.v4.matches(ip.into()),
                Ok(Some(IpAddr::V6(ip))) => self.v6.matches(ip.into()),
                Err(_) => 0,
                Ok(None) => {
                    let host = lookup.target().host.as_str();
                    let mut mask = self.exact.get(host).copied().unwrap_or(0);
                    if !self.suffix.is_empty() {
                        for (dot, _) in host.match_indices('.') {
                            if let Some(bits) = self.suffix.get(&host[dot + 1..]) {
                                mask |= bits;
                            }
                        }
                    }
                    mask
                }
            }
    }
}

impl State {
    fn sources(&self) -> Vec<Source> {
        self.sessions
            .values()
            .filter_map(|s| {
                let snapshot = s.status.snapshot.as_ref()?;
                Some((
                    s.status.id,
                    snapshot.resources.clone(),
                    s.status.clash.is_some(),
                ))
            })
            .collect()
    }

    pub(super) fn relevant(
        &self,
        lookup: GrantLookup<'_>,
    ) -> impl Iterator<Item = (&Uuid, &Slot)> + Clone {
        let mut all = self.sessions.iter();
        let indexed = self
            .index
            .current
            .as_ref()
            .map(|index| (index, index.matches(lookup)));
        let mut selected =
            indexed.filter(|(_, bits)| bits.count_ones() as usize != self.sessions.len());
        std::iter::from_fn(move || {
            let Some((index, bits)) = &mut selected else {
                return all.next();
            };
            while *bits != 0 {
                let id = index.ids[bits.trailing_zeros() as usize];
                *bits &= *bits - 1;
                if let Some((key, slot)) = self.sessions.get_key_value(&id.profile)
                    && slot.status.id == id
                {
                    return Some((key, slot));
                }
            }
            None
        })
    }
}

impl Engine {
    /// Fence old lookups in the same critical section that publishes the new
    /// snapshot. All requests use the original scan until the rebuild wins.
    /// One builder per engine coalesces changes while dropping large tables
    /// and sorting ranges outside the manager lock.
    pub(super) fn reindex(&self, mut state: MutexGuard<'_, State>) {
        let old = state.index.current.take();
        if state.index.building {
            state.index.dirty = true;
            return;
        }
        state.index.building = true;
        drop(state);
        let shared = self.state.clone();
        let rebuild = move || {
            drop(old);
            loop {
                let sources = {
                    let mut state = shared.lock().unwrap();
                    state.index.dirty = false;
                    state.sources()
                };
                let next = Index::new(&sources);
                let mut state = shared.lock().unwrap();
                if !state.index.dirty {
                    state.index.current = next;
                    state.index.building = false;
                    break;
                }
            }
        };
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn_blocking(rebuild);
        } else {
            rebuild();
        }
    }
}

#[cfg(test)]
mod tests;
