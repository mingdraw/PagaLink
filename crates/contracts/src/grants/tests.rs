use super::*;
use crate::{
    Channel,
    wire::{MAX_RESOURCES, Snapshot},
};

fn rule(pattern: Pattern, first: u16, last: u16) -> Resource {
    Resource {
        pattern,
        first,
        last,
        channel: Channel::Userspace,
    }
}

// Original build-39 lookup, kept independent of the index as a reference.
fn linear(rules: &[Resource], t: &Target) -> bool {
    if !t.valid() {
        return false;
    }
    let ip = t.host.parse().ok();
    rules
        .iter()
        .any(|r| (r.first..=r.last).contains(&t.port) && r.pattern.matches_with_ip(&t.host, ip))
}

fn policy(count: usize) -> Vec<Resource> {
    (0..count)
        .map(|n| {
            let ip = Ipv4Addr::from(0x0a000000 + n as u32 * 256);
            let p = match n % 4 {
                0 => Pattern::Exact(format!("service-{n}.lab.test")),
                1 => Pattern::Subdomains(format!("svc-{n}.lab.test")),
                2 => Pattern::Network(ipnet::Ipv4Net::new(ip, 24).unwrap()),
                _ => Pattern::Range(ip, Ipv4Addr::from(u32::from(ip) + 128)),
            };
            rule(p, 80, 443)
        })
        .collect()
}

fn queries(count: usize) -> Vec<Target> {
    (0..count * 2)
        .map(|i| {
            let n = (i * 173) % (count * 2);
            let host = match n % 4 {
                0 => format!("service-{n}.lab.test"),
                1 => format!("api.svc-{n}.lab.test"),
                _ => Ipv4Addr::from(0x0a000040 + n as u32 * 256).to_string(),
            };
            Target { host, port: 443 }
        })
        .collect()
}

#[test]
fn all_domains_can_be_excluded_but_never_implicitly_claimed() {
    let excluded = crate::DnsExclusions::parse(&["x.corp.test; *".into()]).unwrap();
    assert!(
        excluded
            .restrict(Pattern::parse("a.corp.test").unwrap())
            .is_none()
    );
    assert!(
        excluded
            .restrict(Pattern::parse("*.corp.test").unwrap())
            .is_none()
    );
    assert_eq!(Pattern::dns_filter("*").count(), 0);
}

#[test]
fn filtered_suffixes_are_scoped_in_both_lookup_paths() {
    let holes =
        crate::DnsExclusions::parse(&["blocked.corp.test,*.only.corp.test".into()]).unwrap();
    let wildcard = Pattern::parse("*.corp.test").unwrap();
    let filtered = holes.restrict(wildcard.clone()).unwrap();
    assert!(filtered.valid());
    assert!(wildcard.covers(&filtered) && !filtered.covers(&wildcard));
    assert_eq!(filtered.scope(), wildcard);
    assert!(
        holes
            .restrict(Pattern::parse("*.blocked.corp.test").unwrap())
            .is_none()
    );
    let other = crate::DnsExclusions::parse(&["*.other.corp.test".into()])
        .unwrap()
        .restrict(wildcard.clone())
        .unwrap();
    let shared = filtered.intersection(&other).unwrap();
    assert_eq!(other.intersection(&filtered).unwrap(), shared);
    assert!(filtered.covers(&shared) && other.covers(&shared));
    assert!(shared.matches("db.corp.test"));
    assert!(!shared.matches("db.other.corp.test") && !shared.matches("blocked.corp.test"));
    assert!(!filtered.overlaps(&Pattern::parse("*.only.corp.test").unwrap()));
    assert!(
        filtered
            .intersection(&Pattern::parse("blocked.corp.test").unwrap())
            .is_none()
    );
    for count in [0, 512] {
        let mut rules = policy(count);
        rules.push(Resource {
            channel: Channel::GatewayDns,
            ..rule(filtered.clone(), 1, u16::MAX)
        });
        let grants: Grants = rules.into();
        for (name, accepted) in [
            ("a.b.corp.test", true),
            ("corp.test", false),
            ("badcorp.test", false),
            ("only.corp.test", true),
            ("one.only.corp.test", false),
            ("blocked.corp.test", false),
            ("x.blocked.corp.test", false),
            ("notblocked.corp.test", true),
        ] {
            let target = Target::new(name, 443).unwrap();
            assert_eq!(grants.allows(&target), accepted, "{name}");
            assert_eq!(
                grants.allows_for(&target, crate::Transport::Udp),
                accepted,
                "{name}"
            );
            assert_eq!(
                GrantLookup::new(&target).managed_name(&grants),
                accepted,
                "{name}"
            );
        }
    }
}

#[test]
fn managed_name_distinguishes_private_dns_from_port_authorization() {
    for count in [2, 512] {
        let grants: Grants = policy(count).into();
        for (name, managed) in [
            ("service-0.lab.test", true),
            ("node.svc-1.lab.test", true),
            ("svc-1.lab.test", false),
            ("other.lab.test", false),
            ("10.0.2.1", false),
        ] {
            let target = Target::new(name, 22).unwrap();
            assert_eq!(GrantLookup::new(&target).managed_name(&grants), managed);
            assert!(!grants.allows(&target));
        }
    }
}

#[test]
fn indexed_and_linear_policies_agree_on_hits_misses_overlaps_and_channels() {
    let mut rules = policy(512);
    let outer = Pattern::parse("10.0.0.0/8").unwrap();
    rules.extend([
        rule(outer, 1, 22),
        rule(Pattern::parse("10.0.0.0/16").unwrap(), 443, 6000),
        rule(Pattern::parse("10.0.3.129").unwrap(), 1234, 1234),
        rule(Pattern::parse("svc-1.lab.test").unwrap(), 22, 22),
        rule(Pattern::Subdomains("lab.test".into()), 9000, 9010),
        Resource {
            channel: Channel::GatewayDns,
            ..rule(Pattern::parse("*.dns.test").unwrap(), 1, 65535)
        },
    ]);
    let grants: Grants = rules.clone().into();
    let mut cases = queries(512);
    for name in [
        "svc-1.lab.test",
        "x.svc-1.lab.test",
        "lab.test",
        "badlab.test",
        "x.dns.test",
        "dns.test",
        "0.0.0.0",
        "10.0.3.129",
        "10.1.255.128",
        "10.1.255.129",
        "10.255.255.255",
        "255.255.255.255",
        "a.b.svc-1.lab.test",
        "X.dns.test",
        "10.0.3.01",
        "",
        ".dns.test",
        "a..dns.test",
    ] {
        for port in [0, 1, 22, 80, 443, 1234, 6000, 9000, 9010, 65535] {
            cases.push(Target {
                host: name.into(),
                port,
            });
        }
    }
    for t in cases {
        assert_eq!(grants.allows(&t), linear(&rules, &t), "{t:?}");
        assert_eq!(
            grants.allows_if(&t, |r| !r.dns_only()),
            t.valid() && rules.iter().any(|r| !r.dns_only() && r.allows(&t)),
            "{t:?}"
        );
    }
}

#[test]
fn grants_are_wire_identical_and_indexes_do_not_cross_refresh_or_profiles() {
    let rules = policy(128);
    let old = Snapshot {
        revision: 11,
        refresh_epoch: 2,
        resources: rules.clone().into(),
    };
    let t = &queries(128)[0];
    assert!(old.allows(t));
    let bytes = postcard::to_allocvec(&(11u64, 2u64, rules)).unwrap();
    assert_eq!(postcard::to_allocvec(&old).unwrap(), bytes);
    let remote: Snapshot = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(old, remote);
    assert!(old.resources.same_instance(&old.clone().resources));
    assert!(!old.resources.same_instance(&remote.resources));
    assert!(remote.resources.0.index.get().is_none());
    let mut fresh = old.resources.clone();
    fresh.edit().remove(0);
    assert!(!fresh.allows(t));
    fresh.edit().push(old.resources[0].clone());
    assert!(fresh.allows(t));
    assert!(old.allows(t));
    assert!(!Grants::default().allows(t));
    assert!(remote.allows(t));
}

#[test]
#[ignore = "release-only lookup comparison, no timing assertion"]
fn compare_policy_lookup() {
    use std::{hint::black_box, time::Instant};
    for (size, nested) in [
        (16, false),
        (512, false),
        (MAX_RESOURCES, false),
        (MAX_RESOURCES, true),
    ] {
        let mut rules = policy(size);
        if nested {
            rules[0] = rule(Pattern::parse("10.0.0.0/8").unwrap(), 22, 22);
        }
        let queries = queries(size);
        let grants: Grants = rules.clone().into();
        let start = Instant::now();
        assert!(grants.allows(&queries[1]));
        let build = start.elapsed();
        let expected = queries
            .iter()
            .filter(|t| {
                let before = linear(&rules, t);
                assert_eq!(before, grants.allows(t), "{t:?}");
                before
            })
            .count();
        let measure = |f: &dyn Fn(&Target) -> bool| {
            let mut timings = [0.; 7];
            for t in &mut timings {
                let start = Instant::now();
                let rounds = (16384 / queries.len()).max(1);
                for _ in 0..rounds {
                    assert_eq!(queries.iter().filter(|q| f(black_box(q))).count(), expected);
                }
                *t = start.elapsed().as_secs_f64() * 1e9 / (queries.len() * rounds) as f64;
            }
            timings.sort_by(f64::total_cmp);
            timings[3]
        };
        let before = measure(&|t| linear(&rules, t));
        let after = measure(&|t| grants.allows(t));
        println!(
            "rules={size} nested={nested} first={build:?} median_ns before={before:.1} after={after:.1} speedup={:.2}x",
            before / after
        );
    }
}
