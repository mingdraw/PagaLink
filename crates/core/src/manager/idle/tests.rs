use super::*;
use tokio::io::{DuplexStream, duplex};
use tokio::time::advance;

const INTERVAL: Duration = Duration::from_secs(120);

fn profile(protocol: Protocol) -> Profile {
    Profile {
        protocol,
        gateway: "https://vpn.example".into(),
        username: "fixture".into(),
        ..Profile::demo(false)
    }
}

// Drive the real controller, framed IPC and mux. Only the other end of the
// pipe is simulated. Advance the scheduler explicitly instead of sleeping.
struct Peer {
    id: SessionId,
    pipe: DuplexStream,
    mux: Mux,
}

impl Peer {
    fn start(engine: &Engine, profile: Uuid, target: &Target) -> Self {
        let id = engine.id(profile);
        let (writer, pipe) = duplex(4096);
        let mux = Mux::new(Outbox::start(IpcSession::legacy(id), writer));
        let mut slot = Slot::new(id, CancellationToken::new(), watch::channel(false).1);
        slot.status.phase = Phase::Preparing;
        slot.mux = Some(mux.clone());
        engine.state.lock().unwrap().sessions.insert(profile, slot);
        let peer = Self { id, pipe, mux };
        peer.publish(engine, 1, Some(target));
        peer
    }
    fn publish(&self, engine: &Engine, revision: u64, grant: Option<&Target>) {
        let resources = grant
            .into_iter()
            .map(|t| Resource {
                pattern: Pattern::Exact(t.host.clone()),
                first: t.port,
                last: t.port,
                channel: Channel::Simulated,
            })
            .collect();
        engine
            .event(
                self.id,
                Message::Publish(
                    Snapshot {
                        revision,
                        refresh_epoch: 0,
                        resources,
                    },
                    None,
                    None,
                ),
            )
            .unwrap();
    }
    fn schedule(&self, engine: &Engine) -> Option<IdleSchedule> {
        engine.status(self.id.profile).unwrap().idle_schedule
    }
    async fn relay(&mut self, engine: &Engine, target: &Target) -> (u64, Flow) {
        let engine = engine.clone();
        let profile = self.id.profile;
        let destination = target.clone();
        let business =
            tokio::spawn(async move { engine.open(Some(profile), destination).await.unwrap() });
        let dial = self.expect_open(target, 1, TcpPurpose::Relay).await;
        self.mux.dispatch(dial, Signal::Opened).unwrap();
        (dial, business.await.unwrap())
    }
    async fn receive(&mut self) -> Message {
        timeout(Duration::from_secs(1), Frame::read(&mut self.pipe))
            .await
            .expect("missing IPC message")
            .unwrap()
            .accept(self.id)
            .unwrap()
    }
    async fn expect_open(&mut self, expected: &Target, version: u64, mode: TcpPurpose) -> u64 {
        let Message::OpenTcp {
            flow,
            target,
            revision,
            purpose,
            ..
        } = self.receive().await
        else {
            panic!("expected a single open")
        };
        assert_eq!(target, *expected);
        assert_eq!(revision, version);
        assert_eq!(purpose, mode);
        flow
    }
    async fn expect_close(&mut self, number: u64) {
        // No Stream::Data may precede close.
        assert!(matches!(self.receive().await,
            Message::Stream {flow, signal: Signal::Reset(Fault::Cancelled)} if flow == number));
        assert_eq!(self.mux.count(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn idle_checks_pin_profile_and_latest_grant_without_counting_business_traffic() {
    let a = profile(Protocol::ATrust);
    let b = profile(Protocol::EasyConnect);
    let target = Target::new("portal.example", 443).unwrap();
    let mut cfg = Settings {
        profiles: vec![a.clone(), b.clone()],
        ..Default::default()
    };
    let engine = Engine::new(&cfg).unwrap();
    let mut first = Peer::start(&engine, a.id, &target);
    let mut second = Peer::start(&engine, b.id, &target);
    let t = Instant::now();
    for peer in [&first, &second] {
        assert_eq!(peer.schedule(&engine), None);
        engine.tick_idle(peer.id, t);
        engine.tick_idle(peer.id, t + INTERVAL);
        assert_eq!(peer.mux.count(), 0);
    }
    cfg.idle_targets.insert(a.id, target.clone().into());
    engine.configure(&cfg).unwrap();
    engine.tick_idle(first.id, t);
    advance(Duration::from_secs(30)).await;
    first.publish(&engine, 2, Some(&target));
    assert_eq!(
        first.schedule(&engine),
        Some(IdleSchedule::Countdown(t + INTERVAL))
    );
    engine.tick_idle(first.id, t + INTERVAL - Duration::from_secs(1));
    assert_eq!(first.mux.count(), 0);
    engine.tick_idle(first.id, t + INTERVAL);
    let n = first.expect_open(&target, 2, TcpPurpose::IdleCheck).await;
    assert_eq!(first.schedule(&engine), Some(IdleSchedule::Checking));
    assert_eq!(engine.status(a.id).unwrap().flows, 0);
    assert_eq!(second.mux.count(), 0);
    engine.tick_idle(first.id, t + INTERVAL + Duration::from_secs(1));
    assert_eq!(first.mux.count(), 1);
    first.mux.dispatch(n, Signal::Opened).unwrap();
    engine.tick_idle(first.id, t + INTERVAL + Duration::from_secs(2));
    assert_eq!(first.mux.count(), 0);
    let status = engine.status(a.id).unwrap();
    assert_eq!(
        status.idle_schedule,
        Some(IdleSchedule::Countdown(t + 2 * INTERVAL))
    );
    assert!(matches!(status.idle_check, Some((_, Ok(())))));
    assert!(status.last_tcp.is_none());
    assert_eq!(
        (status.opened, status.sent, status.received, status.flows),
        (0, 0, 0, 0)
    );

    first.publish(&engine, 3, None);
    assert_eq!(first.schedule(&engine), None);
    cfg.idle_targets.insert(b.id, target.clone().into());
    engine.configure(&cfg).unwrap();
    for peer in [&first, &second] {
        engine.tick_idle(peer.id, t + 3 * INTERVAL);
    }
    assert_eq!(first.mux.count(), 0);
    assert!(engine.status(a.id).unwrap().idle_check.is_none());
    let n = second.expect_open(&target, 1, TcpPurpose::IdleCheck).await;
    cfg.idle_targets.clear();
    engine.configure(&cfg).unwrap();
    assert_eq!(second.schedule(&engine), None);
    second.expect_close(n).await;
    second.mux.dispatch(n, Signal::Opened).unwrap();
    assert!(engine.status(b.id).unwrap().idle_check.is_none());
    assert_eq!(engine.status(b.id).unwrap().phase, Phase::Ready);
}

#[tokio::test(start_paused = true)]
async fn idle_timers_yield_to_real_flows_and_cancel_on_revoke_or_replacement() {
    let p = profile(Protocol::EasyConnect);
    let target = Target::new("192.0.2.44", 8080).unwrap();
    let mut cfg = Settings {
        profiles: vec![p.clone()],
        idle_targets: [(p.id, target.clone().into())].into(),
        ..Default::default()
    };
    let engine = Engine::new(&cfg).unwrap();
    let mut peer = Peer::start(&engine, p.id, &target);
    let t = Instant::now();
    engine.tick_idle(peer.id, t);
    let (dial, real) = peer.relay(&engine, &target).await;
    engine.tick_idle(peer.id, t + INTERVAL);
    assert_eq!(peer.mux.count(), 1);
    assert_eq!(peer.schedule(&engine), None);
    advance(2 * INTERVAL).await;
    drop(real);
    peer.expect_close(dial).await;
    assert_eq!(
        peer.schedule(&engine),
        Some(IdleSchedule::Countdown(t + 3 * INTERVAL))
    );
    engine.tick_idle(peer.id, t + 2 * INTERVAL);
    assert_eq!(peer.mux.count(), 0);
    engine.tick_idle(peer.id, t + 3 * INTERVAL);
    let n = peer.expect_open(&target, 1, TcpPurpose::IdleCheck).await;
    cfg.idle_targets
        .insert(p.id, Target::new("192.0.2.44", 9090).unwrap().into());
    engine.configure(&cfg).unwrap();
    peer.expect_close(n).await;
    assert_eq!(peer.schedule(&engine), None);
    engine.tick_idle(peer.id, t + 5 * INTERVAL);
    assert_eq!(peer.mux.count(), 0); // same IP, ungranted port
    advance(4 * INTERVAL).await;
    cfg.idle_targets.insert(p.id, target.clone().into());
    engine.configure(&cfg).unwrap();
    engine.tick_idle(peer.id, t + 6 * INTERVAL);
    engine.tick_idle(peer.id, t + 7 * INTERVAL);
    let n = peer.expect_open(&target, 1, TcpPurpose::IdleCheck).await;
    peer.publish(&engine, 2, None);
    assert_eq!(peer.schedule(&engine), None);
    assert!(
        matches!(peer.receive().await, Message::Stream {flow,signal:Signal::Reset(Fault::AccessDenied)} if flow == n)
    );
    engine.tick_idle(peer.id, t + 8 * INTERVAL);
    assert_eq!(engine.status(p.id).unwrap().opened, 1);
    assert!(engine.status(p.id).unwrap().idle_check.is_none());
    engine.request_disconnect(p.id);
    engine.tick_idle(peer.id, t + 9 * INTERVAL);
    assert!(engine.status(p.id).unwrap().snapshot.is_none());
}

#[tokio::test(start_paused = true)]
async fn idle_countdown_restarts_at_last_close_even_between_supervisor_ticks() {
    let p = profile(Protocol::ATrust);
    let target = Target::new("portal.example", 443).unwrap();
    let cfg = Settings {
        profiles: vec![p.clone()],
        idle_targets: [(p.id, target.clone().into())].into(),
        ..Default::default()
    };
    let engine = Engine::new(&cfg).unwrap();
    let mut peer = Peer::start(&engine, p.id, &target);
    let id = peer.id;
    let check = || engine.tick_idle(id, Instant::now());
    let first_due = Instant::now() + INTERVAL;
    assert_eq!(
        peer.schedule(&engine),
        Some(IdleSchedule::Countdown(first_due))
    );
    advance(INTERVAL - Duration::from_secs(1)).await;
    let (first, a) = peer.relay(&engine, &target).await;
    let (second, b) = peer.relay(&engine, &target).await;
    assert_eq!(engine.status(p.id).unwrap().flows, 2);
    assert_eq!(peer.schedule(&engine), None);
    drop(a);
    assert!(
        matches!(peer.receive().await, Message::Stream {flow, signal: Signal::Reset(Fault::Cancelled)} if flow == first)
    );
    advance(2 * INTERVAL).await;
    check();
    assert_eq!(engine.status(p.id).unwrap().flows, 1);
    assert_eq!(peer.schedule(&engine), None);
    drop(b);
    peer.expect_close(second).await;
    let due = Instant::now() + INTERVAL;
    assert_eq!(peer.schedule(&engine), Some(IdleSchedule::Countdown(due)));

    advance(INTERVAL - Duration::from_secs(1)).await;
    check();
    let (third, short) = peer.relay(&engine, &target).await;
    advance(Duration::from_millis(100)).await;
    drop(short);
    peer.expect_close(third).await;
    let next = Instant::now() + INTERVAL;
    assert_eq!(peer.schedule(&engine), Some(IdleSchedule::Countdown(next)));
    advance(INTERVAL - Duration::from_millis(1)).await;
    check();
    assert_eq!(peer.mux.count(), 0);
    advance(Duration::from_millis(1)).await;
    check();
    peer.expect_open(&target, 1, TcpPurpose::IdleCheck).await;
    assert_eq!(peer.schedule(&engine), Some(IdleSchedule::Checking));
    assert_eq!(engine.status(p.id).unwrap().flows, 0);
}

#[tokio::test(start_paused = true)]
async fn idle_periods_are_independent_and_editing_one_resets_only_its_timer() {
    let a = profile(Protocol::ATrust);
    let b = profile(Protocol::EasyConnect);
    let target = Target::new("portal.example", 443).unwrap();
    let at_minutes = |minutes: u16| IdleTarget {
        target: target.clone(),
        interval_minutes: minutes.try_into().unwrap(),
    };
    let mut cfg = Settings {
        profiles: vec![a.clone(), b.clone()],
        idle_targets: [(a.id, at_minutes(1)), (b.id, at_minutes(3))].into(),
        ..Default::default()
    };
    let engine = Engine::new(&cfg).unwrap();
    let mut first = Peer::start(&engine, a.id, &target);
    let mut second = Peer::start(&engine, b.id, &target);
    let t = Instant::now();
    let ids = [first.id, second.id];
    let tick = |seconds| {
        for id in ids {
            engine.tick_idle(id, t + Duration::from_secs(seconds));
        }
    };
    tick(0);
    tick(59);
    assert_eq!((first.mux.count(), second.mux.count()), (0, 0));
    tick(60);
    let check = first.expect_open(&target, 1, TcpPurpose::IdleCheck).await;
    assert_eq!(second.mux.count(), 0);
    first.mux.dispatch(check, Signal::Opened).unwrap();
    tick(62);
    tick(119);
    assert_eq!(first.mux.count(), 0);
    tick(120);
    let pending = first.expect_open(&target, 1, TcpPurpose::IdleCheck).await;
    advance(Duration::from_secs(122)).await;
    cfg.idle_targets.insert(a.id, at_minutes(4));
    engine.configure(&cfg).unwrap();
    first.expect_close(pending).await;
    assert_eq!(
        first.schedule(&engine),
        Some(IdleSchedule::Countdown(t + Duration::from_secs(362)))
    );
    assert_eq!(
        second.schedule(&engine),
        Some(IdleSchedule::Countdown(t + Duration::from_secs(180)))
    );
    tick(122);
    tick(179);
    assert_eq!((first.mux.count(), second.mux.count()), (0, 0));
    tick(180);
    let other = second.expect_open(&target, 1, TcpPurpose::IdleCheck).await;
    second.mux.dispatch(other, Signal::Opened).unwrap();
    tick(182);
    tick(359);
    assert_eq!((first.mux.count(), second.mux.count()), (0, 0));
    tick(360);
    second.expect_open(&target, 1, TcpPurpose::IdleCheck).await;
    assert_eq!(first.mux.count(), 0);
    tick(362);
    first.expect_open(&target, 1, TcpPurpose::IdleCheck).await;
    for id in ids {
        assert_eq!(engine.status(id.profile).unwrap().id, id);
    }
}

#[tokio::test]
async fn idle_check_moves_off_a_refresh_tick_and_reauthorizes_the_next_attempt() {
    let p = profile(Protocol::ATrust);
    let target = Target::new("portal.example", 443).unwrap();
    let cfg = Settings {
        profiles: vec![p.clone()],
        idle_targets: [(p.id, target.clone().into())].into(),
        ..Default::default()
    };
    let engine = Engine::new(&cfg).unwrap();
    let mut peer = Peer::start(&engine, p.id, &target);
    let t = Instant::now();
    engine.tick_idle(peer.id, t);
    engine.tick_idle(peer.id, t + INTERVAL);
    let n = peer.expect_open(&target, 1, TcpPurpose::IdleCheck).await;
    peer.mux.dispatch(n, Signal::Reset(Fault::Stale)).unwrap();
    let rejected = t + INTERVAL + Duration::from_secs(2);
    engine.tick_idle(peer.id, rejected);
    peer.publish(&engine, 2, Some(&target));
    engine.tick_idle(peer.id, t + 2 * INTERVAL);
    assert_eq!(peer.mux.count(), 0);
    engine.tick_idle(peer.id, rejected + INTERVAL);
    peer.expect_open(&target, 2, TcpPurpose::IdleCheck).await;
}

#[tokio::test(start_paused = true)]
async fn idle_timeout_does_not_disconnect_or_retry_and_a_foreground_open_cancels_a_pending_check() {
    let p = profile(Protocol::ATrust);
    let target = Target::new("portal.example", 443).unwrap();
    let cfg = Settings {
        profiles: vec![p.clone()],
        idle_targets: [(p.id, target.clone().into())].into(),
        ..Default::default()
    };
    let engine = Engine::new(&cfg).unwrap();
    let mut peer = Peer::start(&engine, p.id, &target);
    let t = Instant::now();
    engine.tick_idle(peer.id, t);
    engine.tick_idle(peer.id, t + INTERVAL);
    let n = peer.expect_open(&target, 1, TcpPurpose::IdleCheck).await;
    engine.tick_idle(peer.id, t + INTERVAL + LIMIT);
    peer.expect_close(n).await;
    let status = engine.status(p.id).unwrap();
    assert!(matches!(status.idle_check, Some((_, Err(Fault::Timeout)))));
    assert_eq!(status.phase, Phase::Ready);
    engine.tick_idle(peer.id, t + INTERVAL + 2 * LIMIT);
    assert_eq!(peer.mux.count(), 0);
    engine.tick_idle(peer.id, t + 2 * INTERVAL);
    let n = peer.expect_open(&target, 1, TcpPurpose::IdleCheck).await;
    let user = tokio::spawn({
        let engine = engine.clone();
        let target = target.clone();
        async move { engine.open(Some(p.id), target).await.unwrap() }
    });
    assert!(
        matches!(peer.receive().await, Message::Stream{flow,signal:Signal::Reset(Fault::Cancelled)} if flow == n)
    );
    let real = peer.expect_open(&target, 1, TcpPurpose::Relay).await;
    peer.mux.dispatch(real, Signal::Opened).unwrap();
    advance(4 * INTERVAL).await;
    drop(user.await.unwrap());
    peer.expect_close(real).await;
    engine.tick_idle(peer.id, t + 4 * INTERVAL);
    assert_eq!(peer.mux.count(), 0);
    assert_eq!(engine.status(p.id).unwrap().opened, 1);
    assert_eq!(
        peer.schedule(&engine),
        Some(IdleSchedule::Countdown(t + 5 * INTERVAL))
    );
}
