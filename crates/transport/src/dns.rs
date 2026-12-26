//! Per-session A cache. The caller supplies a tunnel-only lookup, never a system resolver.
pub mod packet;
use pagalink_contracts::{Fault, Result, Target, wire::SessionId};
use std::{
    collections::HashMap,
    net::Ipv4Addr,
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};
use tokio::sync::OnceCell;

#[derive(Clone, Debug)]
pub struct Answer {
    pub addresses: Vec<Ipv4Addr>,
    pub cnames: Vec<String>,
    pub ttl: Duration,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Resolved {
    pub ip: Ipv4Addr,
    pub required: Vec<Target>,
}
impl Resolved {
    pub fn literal(ip: Ipv4Addr) -> Self {
        Self {
            ip,
            required: vec![],
        }
    }
}
/// Each table belongs to one session, one revision and A records only.
/// Replace both tables together on refresh. Hits can borrow the hostname.
pub struct Cache {
    session: SessionId,
    revision: u64,
    records: HashMap<String, (Instant, Answer)>,
    pending: HashMap<String, Weak<OnceCell<Result<Answer>>>>,
}
impl Cache {
    pub fn new(session: SessionId) -> Self {
        Self {
            session,
            revision: 0,
            records: HashMap::new(),
            pending: HashMap::new(),
        }
    }
    pub fn replace(&mut self, revision: u64) {
        self.records.clear();
        self.pending.clear();
        self.revision = revision;
    }
    /// A different certificate approval set must not reuse records or waiters.
    pub fn empty_at(&self, revision: u64) -> Self {
        Self {
            revision,
            ..Self::new(self.session)
        }
    }
    /// Share a tunneled A query across simultaneous dials to the same name.
    /// A cancelled leader releases the OnceCell for another waiter. No cache
    /// lock spans I/O, and each dial checks its own port and complete chain.
    pub async fn resolve(
        cache: &Mutex<Self>,
        revision: u64,
        target: &Target,
        allowed: impl Fn(&Target) -> bool,
        lookup: impl Future<Output = Result<Answer>>,
    ) -> Result<Resolved> {
        let query = {
            let mut c = cache.lock().unwrap();
            if c.revision != revision {
                return Err(Fault::Stale);
            }
            if let Some(hit) = c.lookup(target, &allowed)? {
                return Ok(hit);
            }
            if !allowed(target) {
                return Err(Fault::AccessDenied);
            }
            // Dead keys can remain when every waiter was cancelled.
            if c.pending.len() >= 1024 {
                c.pending.retain(|_, value| value.strong_count() > 0);
            }
            let slot = c.pending.entry(target.host.clone()).or_default();
            slot.upgrade().unwrap_or_else(|| {
                let cell = Arc::new(OnceCell::new());
                *slot = Arc::downgrade(&cell);
                cell
            })
        };
        // A node review carries certificate evidence in the initiating
        // dial's private slot. A waiter needs its own handshake in this case.
        let result = query
            .get_or_try_init(|| async {
                match lookup.await {
                    Err(error @ Fault::NodeValidity { expired: true, .. }) => Err(error),
                    other => Ok(other),
                }
            })
            .await;
        let mut c = cache.lock().unwrap();
        if c.revision != revision {
            return Err(Fault::Stale);
        }
        let result = result?;
        // Only the first finisher sets the TTL. Later waiters cannot extend
        // it, evict a newer query, or cache an error/zero-TTL response.
        if c.pending
            .get(&target.host)
            .is_some_and(|slot| slot.ptr_eq(&Arc::downgrade(&query)))
        {
            c.pending.remove(&target.host);
            return c.insert(
                revision,
                target,
                result.as_ref().map_err(|e| *e)?.clone(),
                allowed,
            );
        }
        verify(target, result.as_ref().map_err(|e| *e)?, allowed)
    }
    pub fn lookup(
        &self,
        target: &Target,
        allowed: impl Fn(&Target) -> bool,
    ) -> Result<Option<Resolved>> {
        let Some((end, answer)) = self.records.get(&target.host) else {
            return Ok(None);
        };
        if *end <= Instant::now() {
            return Ok(None);
        }
        verify(target, answer, allowed).map(Some)
    }
    pub fn insert(
        &mut self,
        revision: u64,
        target: &Target,
        answer: Answer,
        allowed: impl Fn(&Target) -> bool,
    ) -> Result<Resolved> {
        if self.revision != revision {
            return Err(Fault::Stale);
        }
        let ip = verify(target, &answer, allowed)?;
        if !answer.ttl.is_zero() {
            if self.records.len() >= 1024 {
                self.records.clear();
            }
            let deadline = Instant::now() + answer.ttl.min(Duration::from_secs(3600));
            self.records.insert(target.host.clone(), (deadline, answer));
        }
        Ok(ip)
    }
}
pub fn verify(
    target: &Target,
    answer: &Answer,
    allowed: impl Fn(&Target) -> bool,
) -> Result<Resolved> {
    if !allowed(target) || answer.cnames.len() > 8 {
        return Err(Fault::AccessDenied);
    }
    let mut required = Vec::with_capacity(answer.cnames.len() + 1);
    for cname in &answer.cnames {
        let alias = Target::new(cname, target.port)?;
        if !allowed(&alias) || alias == *target || required.contains(&alias) {
            return Err(Fault::AccessDenied);
        }
        required.push(alias);
    }
    for &ip in &answer.addresses {
        let addr = Target::new(&ip.to_string(), target.port)?;
        if allowed(&addr) {
            required.push(addr);
            return Ok(Resolved { ip, required });
        }
    }
    Err(Fault::AccessDenied)
}
#[cfg(test)]
mod tests {
    use super::*;
    use pagalink_contracts::Uuid;

    #[tokio::test]
    async fn parallel_a_queries_share_only_the_answer_and_never_the_port_grant() {
        use std::cell::Cell;
        let cache = Mutex::new(Cache::new(SessionId {
            profile: Uuid::new_v4(),
            generation: 1,
            boot: Uuid::new_v4(),
        }));
        let lookups = Cell::new(0);
        let run = async |port, revision| {
            let target = Target::new("db.corp.test", port).unwrap();
            Cache::resolve(
                &cache,
                revision,
                &target,
                |t| t.host == "db.corp.test" || t.port == 443,
                async {
                    lookups.set(lookups.get() + 1);
                    tokio::task::yield_now().await;
                    Ok(Answer {
                        addresses: vec![Ipv4Addr::new(10, 0, 0, 9)],
                        cnames: vec!["alias.corp.test".into()],
                        ttl: Duration::from_secs(30),
                    })
                },
            )
            .await
        };
        let (one, two, three, four, five, ssh) = tokio::join!(biased;
            run(443, 0),
            run(443, 0),
            run(443, 0),
            run(443, 0),
            run(443, 0),
            run(22, 0)
        );
        for answer in [one, two, three, four, five] {
            assert_eq!(answer.unwrap().required.len(), 2);
        }
        assert_eq!(ssh, Err(Fault::AccessDenied));
        assert!(run(443, 0).await.is_ok());
        assert_eq!(lookups.get(), 1);
        cache.lock().unwrap().replace(1);
        let (late, ()) =
            tokio::join!(biased; run(443, 1), async { cache.lock().unwrap().replace(2) });
        assert_eq!(late, Err(Fault::Stale));
        assert!(run(443, 2).await.is_ok());
        assert_eq!(lookups.get(), 3);
    }

    #[tokio::test]
    async fn dns_leader_cancellation_and_certificate_review_do_not_strand_waiters() {
        let cache = Mutex::new(Cache::new(SessionId {
            profile: Uuid::new_v4(),
            generation: 1,
            boot: Uuid::new_v4(),
        }));
        let target = Target::new("intranet.test", 443).unwrap();
        let review = Fault::NodeValidity {
            expired: true,
            boundary: Some(123),
            port: 441,
            published: 1,
            attempted: 1,
        };
        let leader = Cache::resolve(&cache, 0, &target, |_| true, std::future::pending());
        let challenged = Cache::resolve(&cache, 0, &target, |_| true, async { Err(review) });
        let waiter = Cache::resolve(&cache, 0, &target, |_| true, async {
            Ok(Answer {
                addresses: vec![Ipv4Addr::new(10, 0, 0, 8)],
                cnames: vec![],
                ttl: Duration::from_secs(60),
            })
        });
        let cancel = async {
            tokio::select! {
                biased;
                _ = leader => panic!("cancelled lookup completed"),
                _ = tokio::task::yield_now() => (),
            }
        };
        let ((), challenge, answer) = tokio::join!(biased; cancel, challenged, waiter);
        assert_eq!(challenge, Err(review));
        assert_eq!(answer.unwrap().ip, Ipv4Addr::new(10, 0, 0, 8));
        assert!(cache.lock().unwrap().pending.is_empty());
    }

    #[test]
    fn ttl_scope_revision_and_rechecks() {
        let id = SessionId {
            profile: Uuid::new_v4(),
            generation: 1,
            boot: Uuid::new_v4(),
        };
        let mut cache = Cache::new(id);
        let t = Target::new("db.corp.test", 5432).unwrap();
        let answer = || Answer {
            addresses: vec![Ipv4Addr::new(10, 0, 0, 7), Ipv4Addr::new(10, 0, 0, 8)],
            cnames: vec!["db2.corp.test".into()],
            ttl: Duration::from_secs(2),
        };
        cache.replace(1);
        assert_eq!(
            cache.insert(1, &t, answer(), |t| !t.host.starts_with("db2")),
            Err(Fault::AccessDenied)
        );
        assert_eq!(
            cache.insert(1, &t, answer(), |t| t.host.ends_with(".test")),
            Err(Fault::AccessDenied)
        );
        cache.insert(1, &t, answer(), |_| true).unwrap();
        let resolved = cache.lookup(&t, |t| t.host != "10.0.0.7").unwrap().unwrap();
        assert_eq!(resolved.ip, Ipv4Addr::new(10, 0, 0, 8));
        assert_eq!(
            resolved.required,
            [
                Target::new("db2.corp.test", 5432).unwrap(),
                Target::new("10.0.0.8", 5432).unwrap()
            ]
        );
        // Choices are re-evaluated for the destination port, even on a cache hit.
        let other = Target::new("db.corp.test", 22).unwrap();
        assert_eq!(
            cache.lookup(&other, |t| t.port == 22).unwrap().unwrap().ip,
            Ipv4Addr::new(10, 0, 0, 7)
        );
        assert_eq!(cache.lookup(&t, |_| false), Err(Fault::AccessDenied));
        cache.replace(2);
        assert_eq!(cache.insert(1, &t, answer(), |_| true), Err(Fault::Stale));
        cache
            .insert(
                2,
                &t,
                Answer {
                    ttl: Duration::ZERO,
                    ..answer()
                },
                |_| true,
            )
            .unwrap();
        assert_eq!(cache.lookup(&t, |_| true), Ok(None));
    }
}
