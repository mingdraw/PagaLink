use super::*;

const REFRESH: Fault = Fault::EasyRefreshTimeout(EasyStage::Status);

fn fixture() -> (Engine, Profile, SessionId, CancellationToken) {
    let profile = Profile {
        protocol: Protocol::EasyConnect,
        username: "local-user".into(),
        gateway: "https://vpn.example".into(),
        ..Profile::demo(false)
    };
    let engine = Engine::new(&Settings {
        profiles: vec![profile.clone()],
        ..Settings::default()
    })
    .unwrap();
    let id = engine.id(profile.id);
    let cancel = CancellationToken::new();
    let slot = Slot::new(id, cancel.clone(), watch::channel(false).1);
    engine
        .state
        .lock()
        .unwrap()
        .sessions
        .insert(id.profile, slot);
    (engine, profile, id, cancel)
}

#[test]
fn terminal_phase_distinguishes_remote_logout_from_network_and_prompt_errors() {
    for (reason, phase) in [
        (SessionEnd::Timeout, Phase::SessionTimedOut),
        (SessionEnd::DeviceExpired, Phase::SessionTimedOut),
        (SessionEnd::DeviceRemoved, Phase::ForcedOffline),
        (SessionEnd::OtherLogin, Phase::ForcedOffline),
        (SessionEnd::Administrator, Phase::ForcedOffline),
        (SessionEnd::Replaced, Phase::ForcedOffline),
        (SessionEnd::OutsideHours, Phase::SessionEnded),
        (SessionEnd::Ended, Phase::SessionEnded),
    ] {
        for error in [Fault::EasySessionEnded(reason), Fault::SessionEnded(reason)] {
            assert_eq!(terminal_phase(error), phase);
            assert!(!phase.active());
            assert!(!retryable(Protocol::ATrust, true, 0, error));
            assert!(!retryable(Protocol::EasyConnect, true, 0, error));
        }
    }
    for error in [
        Fault::Expired,
        Fault::Authentication,
        Fault::PasswordRequired,
        Fault::Reauthenticate,
    ] {
        assert_eq!(terminal_phase(error), Phase::Reauthenticate);
    }
    for error in [
        Fault::Timeout,
        Fault::GatewayTimeout,
        Fault::Network,
        Fault::ProcessLost,
        REFRESH,
    ] {
        assert_eq!(terminal_phase(error), Phase::Failed);
    }
}

#[test]
fn only_established_easyconnect_sessions_start_recovery_on_gateway_timeouts() {
    for error in [
        REFRESH,
        Fault::EasyRefreshTimeout(EasyStage::Session),
        Fault::EasyRefreshTimeout(EasyStage::Resources),
        Fault::GatewayTimeout,
        Fault::GatewayConnect,
        Fault::GatewayTransfer,
    ] {
        assert!(retryable(Protocol::EasyConnect, true, 0, error));
        assert!(!retryable(Protocol::ATrust, true, 0, error));
        for attempt in [0, 1] {
            assert!(!retryable(Protocol::EasyConnect, false, attempt, error));
        }
    }
    for error in [Fault::EasySetupTimeout, Fault::EasySetupInterrupted] {
        assert!(!retryable(Protocol::EasyConnect, false, 0, error));
        assert!(!retryable(Protocol::ATrust, false, 1, error));
        assert!(!retryable(
            Protocol::EasyConnect,
            false,
            MAX_RECONNECTS,
            error
        ));
    }
}

#[tokio::test(start_paused = true)]
async fn reconnect_reads_fresh_credentials_changes_generation_and_limits_backoff() {
    let (engine, mut profile, mut id, cancel) = fixture();
    let reads = Arc::new(AtomicU64::new(0));
    let count = reads.clone();
    let owner = id.profile;
    let engine = engine.with_password_source(Arc::new(move |requested| {
        assert_eq!(requested, owner);
        Ok(Secret::new(
            count.fetch_add(1, Ordering::Relaxed).to_string(),
        ))
    }));
    for (attempt, error) in [
        REFRESH,
        Fault::EasySetupTimeout,
        Fault::EasySetupInterrupted,
        Fault::EasySetupTimeout,
        Fault::EasySetupTimeout,
    ]
    .into_iter()
    .enumerate()
    {
        let start = Instant::now();
        let (next, password) = engine
            .reconnect(id, &mut profile, attempt == 0, error, &cancel)
            .await
            .unwrap();
        let delay = Duration::from_secs(1 << attempt);
        assert!((delay..delay + Duration::from_millis(300)).contains(&start.elapsed()));
        assert!(password.matches(attempt.to_string().as_bytes()));
        assert_eq!(next.profile, owner);
        assert_ne!(next.boot, id.boot);
        assert!(next.generation > id.generation);
        assert_eq!(
            engine.event(id, Message::Phase(Phase::Preparing)),
            Err(Fault::Stale)
        );
        let status = engine.status(owner).unwrap();
        assert_eq!(status.attempts as usize, attempt + 1);
        assert_eq!(status.phase, Phase::Starting);
        assert!(status.snapshot.is_none() && status.challenge.is_none());
        id = next;
    }
    assert_eq!(
        engine
            .reconnect(id, &mut profile, true, REFRESH, &cancel)
            .await
            .err(),
        Some(REFRESH)
    );
    assert_eq!(reads.load(Ordering::Relaxed), 5);
}

#[tokio::test(start_paused = true)]
async fn explicit_ends_and_rejections_never_touch_saved_passwords() {
    let (engine, mut profile, id, cancel) = fixture();
    let engine = engine.with_password_source(Arc::new(|_| panic!("unexpected vault read")));
    let ends = [
        EasySessionEnd::Administrator,
        EasySessionEnd::OtherLogin,
        EasySessionEnd::Timeout,
        EasySessionEnd::OutsideHours,
        EasySessionEnd::Replaced,
        EasySessionEnd::Ended,
    ]
    .map(Fault::EasySessionEnded);
    for error in ends.into_iter().chain([
        Fault::EasyRejected,
        Fault::EasySessionUnconfirmed,
        Fault::EasyPolicy,
        Fault::EasyCredentials,
        Fault::EasyLocked,
        Fault::EasyHttp(EasyStage::Status, 403),
        Fault::EasyRefreshTimeout(EasyStage::Password),
        Fault::CertificateChanged,
        Fault::Authentication,
        Fault::Reauthenticate,
        Fault::Cancelled,
        Fault::Expired,
    ]) {
        assert_eq!(
            engine
                .reconnect(id, &mut profile, true, error, &cancel)
                .await
                .err(),
            Some(error)
        );
    }
    assert_eq!(engine.status(id.profile).unwrap().attempts, 0);
}

#[tokio::test(start_paused = true)]
async fn sleep_during_vault_read_holds_generation_until_resume() {
    let (engine, mut profile, id, cancel) = fixture();
    let probe = engine.clone();
    let read = Arc::new(tokio::sync::Notify::new());
    let signal = read.clone();
    let engine = engine.with_password_source(Arc::new(move |_| {
        probe.suspend();
        signal.notify_one();
        Ok(Secret::new("fixture"))
    }));
    let mut attempt = std::pin::pin!(engine.reconnect(id, &mut profile, true, REFRESH, &cancel));
    tokio::select! {
        _ = &mut attempt => panic!("reconnected during sleep"),
        _ = read.notified() => {}
    }
    assert!(
        timeout(Duration::from_secs(60), &mut attempt)
            .await
            .is_err()
    );
    assert_eq!(engine.status(id.profile).unwrap().id, id);
    engine.resume(None);
    let (next, _) = attempt.await.unwrap();
    assert_ne!(next, id);
    assert_eq!(engine.status(id.profile).unwrap().attempts, 1);
}

#[tokio::test(start_paused = true)]
async fn forgetting_before_first_authentication_also_cancels_a_parked_login() {
    let (engine, _, id, cancel) = fixture();
    engine.suspend();
    let mut setup = std::pin::pin!(engine.with_login_slot(id, &cancel, |_| -> Result<()> {
        panic!("forgotten password submitted")
    }));
    assert!(timeout(Duration::from_secs(1), &mut setup).await.is_err());
    engine.stop_saving_session(id.profile);
    engine.resume(None);
    assert_eq!(setup.await, Err(Fault::Reauthenticate));
}

#[tokio::test(start_paused = true)]
async fn forgetting_credentials_during_vault_read_discards_the_read() {
    let (engine, mut profile, id, cancel) = fixture();
    let probe = engine.clone();
    let engine = engine.with_password_source(Arc::new(move |owner| {
        probe.stop_saving_session(owner);
        Ok(Secret::new("stale fixture"))
    }));
    assert_eq!(
        engine
            .reconnect(id, &mut profile, true, REFRESH, &cancel)
            .await
            .err(),
        Some(Fault::Reauthenticate)
    );
    assert_eq!(engine.status(id.profile).unwrap().id, id);
}

#[tokio::test(start_paused = true)]
async fn disconnect_or_missing_credentials_stop_recovery_before_spawn() {
    let (engine, mut profile, id, cancel) = fixture();
    let engine = engine.with_password_source(Arc::new(|_| Err(Fault::Reauthenticate)));
    assert_eq!(
        engine
            .reconnect(id, &mut profile, true, REFRESH, &cancel)
            .await
            .err(),
        Some(Fault::Reauthenticate)
    );
    assert_eq!(engine.status(id.profile).unwrap().id, id);

    let (engine, mut profile, id, cancel) = fixture();
    let engine = engine.with_password_source(Arc::new(|_| panic!("cancelled recovery")));
    let (result, ()) = tokio::join!(
        biased;
        engine.reconnect(id, &mut profile, true, REFRESH, &cancel),
        async {
            let status = engine.status(id.profile).unwrap();
            assert_eq!(status.phase, Phase::Reconnecting);
            assert_eq!(status.error, Some(REFRESH));
            engine.request_disconnect(id.profile);
        }
    );
    assert_eq!(result.err(), Some(Fault::Cancelled));
    assert_eq!(engine.status(id.profile).unwrap().id, id);
}
