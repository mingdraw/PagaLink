use super::*;
use std::net::Ipv4Addr;

mod bench;

fn resource(pattern: Pattern, port: u16, channel: Channel) -> Resource {
    Resource {
        pattern,
        first: port,
        last: port,
        channel,
    }
}

fn tcp(name: &str) -> Resource {
    resource(Pattern::parse(name).unwrap(), 443, Channel::NativeTcp)
}

fn rules(i: usize, count: usize) -> Grants {
    (0..count)
        .map(|n| {
            let addr = |octet| {
                Ipv4Addr::new(
                    10,
                    (i + (n / 1024) * MAX_SESSIONS) as u8,
                    (n / 4) as u8,
                    octet,
                )
            };
            let pattern = match n {
                0 => Pattern::Exact("shared.test".into()),
                1 => Pattern::Subdomains(format!("p{i}.test")),
                _ if n % 4 == 2 => Pattern::Range(addr(32), addr(127)),
                _ if n % 4 == 3 => Pattern::Exact(addr(99).to_string()),
                _ => Pattern::Exact(format!("host-{n}.v{i}.test")),
            };
            resource(pattern, 443, Channel::NativeTcp)
        })
        .collect()
}

fn install(state: &mut State, id: SessionId, grants: Grants) {
    let mut slot = Slot::new(id, CancellationToken::new(), watch::channel(false).1);
    slot.datagrams = true;
    slot.status.phase = Phase::Ready;
    slot.status.snapshot = Some(Arc::new(Snapshot {
        revision: 1,
        refresh_epoch: 0,
        resources: grants,
    }));
    state.sessions.insert(id.profile, slot);
}

fn population(n: usize, count: usize) -> (State, Vec<Uuid>) {
    let mut state = State::default();
    let mut ids = Vec::new();
    for i in 0..n {
        let profile = Profile::demo(i % 2 == 0);
        let id = SessionId {
            profile: profile.id,
            generation: i as u64 + 1,
            boot: Uuid::new_v4(),
        };
        ids.push(profile.id);
        install(&mut state, id, rules(i, count));
        state.profiles.insert(profile.id, profile);
    }
    (state, ids)
}

#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    candidates: Vec<Uuid>,
    skipped: bool,
    decision: Decision,
    winning_rule: Option<Uuid>,
    selected: Result<Option<Uuid>>,
    authorization: Result<u64>,
    unowned: Option<Fault>,
    claimed: bool,
}

fn observe(s: &State, bound: Option<Uuid>, t: &Target, protocol: Transport) -> Outcome {
    let (mut candidates, skipped) = s.candidates(bound, t, protocol);
    let (decision, rule) = s.router.live_selection(bound, t, candidates.clone());
    candidates.sort_unstable();
    let selected = s.open_owner(bound, t, &mut ConnectionRoute::Blocked, protocol);
    let authorization = decision.owner().and_then(|id| {
        s.sessions
            .get(&id)
            .ok_or(Fault::ProfileOffline)?
            .authorize_for(t, protocol)
    });
    let unowned = s.unowned_fault(t, protocol);
    let lookup = GrantLookup::new(t);
    let claimed = s
        .relevant(lookup)
        .any(|(&id, slot)| s.claimed_by(id, slot, lookup))
        || s.egress_for(t).is_some();
    Outcome {
        candidates,
        skipped,
        decision,
        winning_rule: rule.map(|r| r.id),
        selected,
        authorization,
        unowned,
        claimed,
    }
}

fn compare(s: &mut State, bound: Option<Uuid>, target: &Target) {
    for protocol in [Transport::Tcp, Transport::Udp] {
        let indexed = observe(s, bound, target, protocol);
        let index = s.index.current.take().unwrap();
        let scan = observe(s, bound, target, protocol);
        s.index.current = Some(index);
        assert_eq!(indexed, scan, "{target:?} {protocol:?} {bound:?}");
    }
}

#[test]
fn dns_exceptions_do_not_remove_another_sessions_candidate() {
    let (mut state, ids) = population(2, 32);
    let a = state.sessions[&ids[0]].status.id;
    let b = state.sessions[&ids[1]].status.id;
    let filtered = pagalink_contracts::DnsExclusions::parse(&["*.except.corp.test".into()])
        .unwrap()
        .restrict(Pattern::parse("*.corp.test").unwrap())
        .unwrap();
    let selector = resource(filtered, 443, Channel::GatewayDns);
    let service = tcp("db.except.corp.test");
    assert!(
        Router::default()
            .conflicts([(ids[0], &selector), (ids[1], &service)].into_iter())
            .items
            .is_empty()
    );
    install(&mut state, a, vec![selector].into());
    install(&mut state, b, vec![service].into());
    state.index.current = Index::new(&state.sources());
    for (host, owners) in [
        ("ok.corp.test", vec![ids[0]]),
        ("db.except.corp.test", vec![ids[1]]),
        ("other.except.corp.test", vec![]),
    ] {
        let target = Target::new(host, 443).unwrap();
        compare(&mut state, None, &target);
        let result = observe(&state, None, &target, Transport::Tcp);
        assert_eq!(result.candidates, owners);
        assert_eq!(result.claimed, !owners.is_empty());
    }
}

#[test]
fn exact_suffix_range_overlap_protocol_and_dynamic_candidates_match_scan() {
    let (mut s, ids) = population(MAX_SESSIONS, 32);
    let a = ids[0];
    let b = ids[1];
    let extra = vec![
        tcp("*.lab.test"),
        tcp("10.0.0.0/24"),
        tcp("10.0.0.99"),
        tcp("255.255.255.255"),
        tcp("0.0.0.0"),
        resource(
            Pattern::Network6("2001:db8:1::/64".parse().unwrap()),
            443,
            Channel::Manual,
        ),
        resource(
            Pattern::Network6("ffff::/16".parse().unwrap()),
            443,
            Channel::Manual,
        ),
        resource(Pattern::Exact("only.dns".into()), 53, Channel::GatewayDns),
        resource(Pattern::Exact("split.test".into()), 443, Channel::NativeUdp),
        resource(Pattern::Exact("split.test".into()), 22, Channel::NativeTcp),
    ];
    let id = s.sessions[&a].status.id;
    install(&mut s, id, extra.into());
    s.router = Arc::new(
        Router::compile(&Settings {
            profiles: s.profiles.values().cloned().collect(),
            rules: vec![
                Rule {
                    id: Uuid::new_v4(),
                    profile: b,
                    pattern: Pattern::Exact("shared.test".into()),
                    port: Some(443),
                    kind: RuleKind::Preferred { last: 443 },
                },
                Rule {
                    id: Uuid::new_v4(),
                    profile: a,
                    pattern: Pattern::Exact("pinned.test".into()),
                    port: Some(22),
                    kind: RuleKind::Explicit,
                },
            ],
            ..Default::default()
        })
        .unwrap(),
    );
    s.profiles.get_mut(&ids[2]).unwrap().protocol = Protocol::Tailscale;
    let tail = s.sessions[&ids[2]].status.id;
    install(
        &mut s,
        tail,
        vec![tcp("192.0.2.0/24"), tcp("192.0.2.50")].into(),
    );
    s.local = LocalNetworks::new(["192.0.2.0/24".parse().unwrap()]);
    s.sessions.get_mut(&ids[3]).unwrap().datagrams = false;
    s.index.current = Index::new(&s.sources());
    let split = Target::new("split.test", 443).unwrap();
    assert_eq!(
        s.unowned_fault(&split, Transport::Tcp),
        Some(Fault::AccessDenied)
    );
    assert_eq!(s.candidates(None, &split, Transport::Udp).0, vec![a]);
    for i in 0..MAX_SESSIONS {
        for host in [
            format!("a.b.p{i}.test"),
            format!("p{i}.test"),
            format!("host-8.v{i}.test"),
        ] {
            compare(&mut s, None, &Target::new(&host, 443).unwrap());
        }
        for last in [0, 31, 32, 98, 99, 100, 127, 128, 255] {
            let t = Target::new(&format!("10.{i}.0.{last}"), 443).unwrap();
            compare(&mut s, None, &t);
        }
    }
    for phase in [None, Some(Phase::Ready), Some(Phase::Preparing)] {
        if let Some(phase) = phase {
            let slot = s.sessions.get_mut(&ids[4]).unwrap();
            slot.status.phase = phase;
            slot.status.clash = Some(Arc::new(ClashState {
                mode: ClashMode::Rule,
                rules: 1,
                nodes: 1,
                limited: false,
                groups: vec![],
                warning: None,
                catalog: Some(Arc::default()),
            }));
            s.index.current = Index::new(&s.sources());
        }
        for ready in [true, false, true] {
            s.sessions.get_mut(&b).unwrap().status.phase = if ready {
                Phase::Ready
            } else {
                Phase::Preparing
            };
            for host in [
                "shared.test",
                "pinned.test",
                "unowned.test",
                "split.test",
                "only.dns",
                "a.b.lab.test",
                "lab.test",
                "notlab.test",
                "192.0.2.49",
                "192.0.2.50",
                "10.3.0.99",
                "0.0.0.0",
                "255.255.255.255",
                "2001:db8:1::1",
                "2001:db8:2::1",
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            ] {
                for port in [22, 53, 443] {
                    let target = Target::new(host, port).unwrap();
                    compare(&mut s, None, &target);
                    compare(&mut s, Some(a), &target);
                }
            }
        }
    }
}

fn publication(revision: u64, epoch: u64, host: &str) -> Message {
    Message::Publish(
        Snapshot {
            revision,
            refresh_epoch: epoch,
            resources: vec![tcp(host)].into(),
        },
        None,
        None,
    )
}

#[tokio::test]
async fn virtual_tcp_uses_the_registered_protocol_when_a_second_vpn_joins() {
    let (mut state, ids) = population(2, 4);
    let engine = Engine::new(&Settings::default()).unwrap();
    let (a, b) = (ids[0], ids[1]);
    let mut attach = |profile, protocol| {
        state.profiles.get_mut(&profile).unwrap().protocol = protocol;
        let slot = state.sessions.get_mut(&profile).unwrap();
        let (writer, reader) = tokio::io::duplex(4096);
        let mux = Mux::new(Outbox::start(IpcSession::legacy(slot.status.id), writer));
        slot.mux = Some(mux.clone());
        (slot.status.id, mux, reader)
    };
    let (_, first, mut a_rx) = attach(a, Protocol::ATrust);
    let (second_id, second, mut b_rx) = attach(b, Protocol::EasyConnect);
    state.index.current = Index::new(&state.sources());
    *engine.state.lock().unwrap() = state;
    let t = Target::new("a.p0.test", 443).unwrap();
    let next = async |reader: &mut tokio::io::DuplexStream| {
        let frame = timeout(Duration::from_secs(2), Frame::read(reader))
            .await
            .unwrap()
            .unwrap();
        let Message::OpenTcp { flow, .. } = frame.msg else {
            panic!("expected OpenTcp")
        };
        flow
    };
    let (opened, ()) = tokio::join!(engine.transparent_with_protocol(t.clone()), async {
        let flow = next(&mut a_rx).await;
        engine.event(second_id, publication(2, 0, &t.host)).unwrap();
        first.dispatch(flow, Signal::Opened).unwrap();
    });
    let (live, protocol) = opened.unwrap().unwrap();
    assert_eq!(protocol, Protocol::ATrust);
    assert!(matches!(
        engine.transparent(t.clone()).await,
        Err(Fault::RouteAmbiguous)
    ));
    let (bound, ()) = tokio::join!(engine.open_with_protocol(Some(b), t), async {
        second
            .dispatch(next(&mut b_rx).await, Signal::Opened)
            .unwrap();
    });
    assert_eq!(bound.unwrap().1, Protocol::EasyConnect);
    assert!(!live.cancellation().is_cancelled());
}

#[test]
fn publication_fences_changes_without_reusing_an_old_identity() {
    let (state, ids) = population(3, 31);
    let engine = Engine::new(&Settings::default()).unwrap();
    let a = state.sessions[&ids[0]].status.id;
    let b = state.sessions[&ids[1]].status.id;
    *engine.state.lock().unwrap() = state;
    engine.event(a, publication(2, 0, "only.test")).unwrap();
    assert!(engine.state.lock().unwrap().index.current.is_some());
    let first = engine.status(a.profile).unwrap().snapshot.unwrap();
    engine.event(a, publication(3, 0, "only.test")).unwrap();
    let refreshed = engine.status(a.profile).unwrap().snapshot.unwrap();
    assert_eq!(refreshed.revision, 3);
    assert!(first.resources.same_instance(&refreshed.resources));
    let target = Target::new("only.test", 443).unwrap();
    let owner = || engine.diagnose(None, &target).decision.owner();
    assert_eq!(owner(), Ok(a.profile));
    engine.event(a, publication(1, 0, "stale.test")).unwrap();
    engine
        .scoped(a, |slot| slot.request_refresh(&[], true))
        .unwrap();
    engine.event(a, publication(3, 0, "old.test")).unwrap();
    assert_eq!(
        engine.diagnose(None, &target).authorization,
        Err(Fault::ProfileOffline)
    );
    assert!(!engine.unclaimed(&target));
    engine.event(a, publication(4, 1, "new.test")).unwrap();
    assert!(engine.unclaimed(&target));
    engine.event(b, publication(2, 0, "only.test")).unwrap();
    assert_eq!(owner(), Ok(b.profile));
    engine.begin_disconnect(b.profile).unwrap();
    assert!(engine.unclaimed(&target));
    let next = engine.id(b.profile);
    let mut slot = Slot::new(next, CancellationToken::new(), watch::channel(false).1);
    slot.status.phase = Phase::Preparing;
    engine
        .state
        .lock()
        .unwrap()
        .sessions
        .insert(next.profile, slot);
    assert_eq!(
        engine.event(b, publication(5, 0, "only.test")),
        Err(Fault::Stale)
    );
    engine.event(next, publication(1, 0, "only.test")).unwrap();
    assert_eq!(owner(), Ok(next.profile));
    engine.event(next, Message::SessionExpired(None)).unwrap();
    assert!(engine.unclaimed(&target));
}

#[test]
fn coalesced_publications_never_use_a_superseded_index() {
    let (state, ids) = population(4, 32);
    let engine = Engine::new(&Settings::default()).unwrap();
    let a = state.sessions[&ids[0]].status.id;
    let b = state.sessions[&ids[1]].status.id;
    *engine.state.lock().unwrap() = state;
    engine.event(a, publication(2, 0, "before.test")).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        // Hold the only blocking thread so a request is guaranteed to arrive
        // between the invalidation and the replacement, even on a fast host.
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let (started, ready) = tokio::sync::oneshot::channel();
        let busy = tokio::task::spawn_blocking(move || {
            started.send(()).unwrap();
            wait.recv_timeout(Duration::from_secs(5)).unwrap();
        });
        ready.await.unwrap();
        let target = Target::new("current.test", 443).unwrap();
        engine.event(a, publication(3, 0, "current.test")).unwrap();
        assert_eq!(
            engine.diagnose(None, &target).decision.owner(),
            Ok(a.profile)
        );
        engine.event(b, publication(2, 0, "current.test")).unwrap();
        assert_eq!(
            engine.diagnose(None, &target).decision.owner(),
            Err(Fault::RouteAmbiguous)
        );
        engine.event(a, publication(4, 0, "after.test")).unwrap();
        assert!(!engine.unclaimed(&target));
        assert_eq!(
            engine.diagnose(None, &target).decision.owner(),
            Ok(b.profile)
        );
        assert!(engine.state.lock().unwrap().index.current.is_none());
        release.send(()).unwrap();
        busy.await.unwrap();
        timeout(Duration::from_secs(5), async {
            while engine.state.lock().unwrap().index.building {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let mut state = engine.state.lock().unwrap();
        assert_eq!(state.relevant(GrantLookup::new(&target)).count(), 1);
        compare(&mut state, None, &target);
        compare(&mut state, None, &Target::new("before.test", 443).unwrap());
    });
}
