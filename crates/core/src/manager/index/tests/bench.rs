//! Opt-in. Compare the same live settings and warmed Grants with the index
//! installed and removed. No sockets, credentials or customer data involved.
use super::*;
use std::{hint::black_box, sync::Barrier, thread, time::Instant as Clock};

fn query(state: &State, t: &Target) {
    let mut route = ConnectionRoute::Blocked;
    let owner = state.open_owner(None, black_box(t), &mut route, Transport::Tcp);
    if matches!(owner, Ok(None)) {
        black_box(state.unowned_fault(t, Transport::Tcp));
    }
    let _ = black_box((owner, route));
}

fn quantiles(mut ns: Vec<u64>) -> [u64; 3] {
    ns.sort_unstable();
    [50, 95, 99].map(|q| ns[(ns.len() * q).div_ceil(100) - 1])
}

fn concurrent(state: &Mutex<State>, targets: &[Target], indexed: bool) {
    const TASKS: usize = 4;
    let ready = Barrier::new(TASKS + 1);
    let samples = thread::scope(|scope| {
        let jobs: Vec<_> = (0..TASKS)
            .map(|i| {
                let ready = &ready;
                scope.spawn(move || {
                    let mut waits = Vec::with_capacity(2048);
                    let mut holds = Vec::with_capacity(2048);
                    ready.wait();
                    for n in 0..2048 {
                        if n == 512 {
                            ready.wait();
                            ready.wait();
                        }
                        if n == 513 {
                            ready.wait();
                        }
                        let start = Clock::now();
                        let guard = state.lock().unwrap();
                        let acquired = Clock::now();
                        query(&guard, &targets[(i + n) % targets.len()]);
                        let hold = acquired.elapsed();
                        drop(guard);
                        waits.push((acquired - start).as_nanos() as u64);
                        holds.push(hold.as_nanos() as u64);
                    }
                    (waits, holds)
                })
            })
            .collect();
        ready.wait();
        // All workers perform an initial burst and one query while fenced.
        // The rest of the burst overlaps construction. Keep barriers out
        // of the timing samples, including in the full-scan control.
        ready.wait();
        let sources = indexed.then(|| {
            let mut s = state.lock().unwrap();
            let old = s.index.current.take();
            let sources = s.sources();
            drop(s);
            drop(old);
            sources
        });
        ready.wait();
        ready.wait();
        if let Some(sources) = sources {
            let index = Index::new(&sources);
            state.lock().unwrap().index.current = index;
        }
        jobs.into_iter()
            .map(|job| job.join().unwrap())
            .collect::<Vec<_>>()
    });
    let wait = quantiles(samples.iter().flat_map(|x| x.0.iter().copied()).collect());
    let hold = quantiles(samples.into_iter().flat_map(|x| x.1).collect());
    println!("burst indexed={indexed} wait_ns={wait:?} hold_ns={hold:?}");
}

impl Index {
    // Account for keys, masks and vector capacities, excluding allocator,
    // hash table control bytes, staging events and existing shared grants.
    fn payload(&self) -> usize {
        size_of::<Self>()
            + self.ids.capacity() * size_of::<SessionId>()
            + self.v4.0.capacity() * size_of::<(u32, Mask)>()
            + self.v6.0.capacity() * size_of::<(u128, Mask)>()
            + [&self.exact, &self.suffix]
                .into_iter()
                .map(|m| {
                    m.capacity() * size_of::<(Box<str>, Mask)>()
                        + m.keys().map(|k| k.len()).sum::<usize>()
                })
                .sum::<usize>()
    }
}

#[test]
#[ignore = "local candidate lookup, lock and rebuild cost; use --release"]
fn global_route_cost() {
    for count in [4, 31, 32, MAX_RESOURCES] {
        for size in [1, 4, 8, MAX_SESSIONS] {
            let (mut state, _) = population(size, count);
            let targets = ["a.p0.test", "10.0.0.99", "shared.test", "missing.test"]
                .map(|s| Target::new(s, 443).unwrap());
            let sources = state.sources();
            let start = Clock::now();
            let index = Index::new(&sources);
            let build = start.elapsed().as_micros();
            let bytes = index.as_ref().map_or(0, Index::payload);
            println!("VPN={size} rules={count} build_us={build} payload_bytes={bytes}");
            for t in &targets {
                query(&state, t);
            }
            for indexed in [false, true] {
                if indexed {
                    state.index.current = Index::new(&sources);
                }
                for (kind, target) in ["name", "ip", "overlap", "miss"].into_iter().zip(&targets) {
                    let relevant = state.relevant(GrantLookup::new(target)).count();
                    let mut samples = Vec::with_capacity(2048);
                    for _ in 0..2048 {
                        let start = Clock::now();
                        query(&state, target);
                        samples.push(start.elapsed().as_nanos() as u64);
                    }
                    println!(
                        "indexed={indexed} kind={kind} examined={relevant} ns={:?}",
                        quantiles(samples)
                    );
                }
                let shared = Mutex::new(state);
                concurrent(&shared, &targets, indexed);
                state = shared.into_inner().unwrap();
            }
        }
    }
}
