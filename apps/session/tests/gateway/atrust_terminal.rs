//! Current host and real aTrust subprocess with a pinned, local HTTPS peer.
use super::*;
use pagalink_core::{Engine, ProfileStatus, SessionUpdate};

const REPORT: &str = "POST /controller/v1/public/reportEnv";
const CHECK: &str = "GET /passport/v1/auth/authCheck";
const BIND: &str = "POST /passport/v1/auth/bindAuthDevice";
const ASK: &str = r#"{"code":0,"data":{"nextService":"auth/bindAuthDevice"}}"#;
const BOUND: &str = r#"{"code":0,"data":{"nextService":"auth/authCheck"}}"#;
const DONE: &str = r#"{"code":0,"data":{}}"#;

async fn wait_for(engine: &Engine, id: SessionId, phase: Phase) -> ProfileStatus {
    timeout(WAIT, async {
        loop {
            let s = engine.status(id.profile).unwrap();
            assert_eq!(s.id, id);
            if s.phase == phase {
                return s;
            }
            assert!(s.phase.active(), "unexpected {:?} {:?}", s.phase, s.error);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("aTrust session did not reach the expected phase")
}

async fn begin(g: &Gateway, check: &str) -> (Engine, SessionId) {
    let login = report(g, "200 OK", r#"{"code":0}"#).await;
    g.exchange(CHECK, "200 OK", check).await;
    login
}

async fn report(g: &Gateway, http: &str, response: &str) -> (Engine, SessionId) {
    let (engine, session) = start_password(g).await;
    g.exchange(PASSWORD_PATH, "200 OK", ACCEPTED).await;
    check_report(g, http, response).await;
    (engine, session)
}

async fn start_password(g: &Gateway) -> (Engine, SessionId) {
    login_with(g, fixture_profile(g), support::plugin_dir()).await
}

fn fixture_profile(g: &Gateway) -> Profile {
    let mut profile = Profile {
        alias: "fixture".into(),
        protocol: Protocol::ATrust,
        gateway: format!("https://{}", g.socket.local_addr().unwrap()),
        username: "employee".into(),
        auto_connect: true,
        device_id: Some(Uuid::from_u128(0xbeef)),
        ..Profile::demo(false)
    };
    profile.certificate = Some(GatewayCertificate {
        profile: profile.id,
        protocol: profile.protocol,
        target: profile.https_endpoint().unwrap(),
        sha256: g.fingerprint,
        not_after: now() + 3600,
        name_matches: true,
    });
    profile
}

async fn login_with(
    g: &Gateway,
    profile: Profile,
    plugins: std::path::PathBuf,
) -> (Engine, SessionId) {
    let id = profile.id;
    let engine = Engine::new(&Settings {
        profiles: vec![profile],
        ..Default::default()
    })
    .unwrap()
    .with_test_plugins(plugins)
    .with_password_source(Arc::new(|_| panic!("must not retry a terminal decision")));
    let session = engine.connect(id, Secret::new(SYNTHETIC_PASSWORD)).unwrap();
    g.exchange(CONFIG_PATH, "200 OK", &LOGIN_CONFIG).await;
    (engine, session)
}

async fn password_step(g: &Gateway, next: &str) -> Value {
    let reply = json!({"code":0, "data":{"ticket":"fixture-ticket", "nextService":next}});
    let body = g
        .exchange_cookie(
            PASSWORD_PATH,
            "200 OK",
            &reply.to_string(),
            false,
            "Set-Cookie: sid=local-session; Path=/; Secure; HttpOnly\r\n",
        )
        .await;
    serde_json::from_slice(&body).unwrap()
}

async fn check_report(g: &Gateway, http: &str, response: &str) {
    let body = g.exchange(REPORT, http, response).await;
    let report: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        report["deviceId"],
        g.expected_terminal
            .unwrap_or(Uuid::from_u128(0xbeef))
            .simple()
            .to_string()
    );
    assert_eq!(report["env"]["endpoint"]["device_id"], report["deviceId"]);
    assert!(report["env"]["endpoint"].get("mac_addresses").is_none());
}

async fn quiet(g: &Gateway) {
    assert!(
        timeout(Duration::from_millis(50), g.socket.accept())
            .await
            .is_err()
    );
}

async fn approve(g: &Gateway, engine: &Engine, id: SessionId, response: &str) {
    approve_reply(g, engine, id, "200 OK", response).await;
}

async fn approve_reply(g: &Gateway, engine: &Engine, id: SessionId, http: &str, response: &str) {
    let s = wait_for(engine, id, Phase::Waiting).await;
    let q = s.challenge.unwrap();
    assert_eq!(q.kind, ChallengeKind::ATrustBind { report_link: false });
    assert!(s.snapshot.is_none() && !s.authenticated);
    assert_eq!(
        engine.answer_atrust_captcha_with_link(id, q.id, Secret::new("fixture-answer")),
        Err(Fault::Authentication)
    );
    for wrong in [SEND_ATRUST_SMS, REPORT_AND_BIND_ATRUST_DEVICE, "123456"] {
        assert_eq!(
            engine.answer(id, q.id, Secret::new(wrong)),
            Err(Fault::Authentication)
        );
    }
    quiet(g).await;
    engine
        .answer(id, q.id, Secret::new(BIND_ATRUST_DEVICE))
        .unwrap();
    assert_eq!(
        engine.answer(id, q.id, Secret::new(BIND_ATRUST_DEVICE)),
        Err(Fault::Stale)
    );
    let body = g.exchange(BIND, http, response).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"reason":"", "unbindList":"[]"})
    );
}

async fn online(g: &Gateway, engine: &Engine, id: SessionId) {
    g.exchange(
        "GET /passport/v1/user/onlineInfo",
        "200 OK",
        r#"{"data":{"username":"employee"}}"#,
    )
    .await;
    g.exchange(RESOURCE_PATH, "200 OK", r#"{"code":0}"#).await;
    let s = wait_for(engine, id, Phase::Ready).await;
    assert!(s.authenticated && s.snapshot.is_some());
    assert!(matches!(
        engine.take_session_update(id),
        Some(SessionUpdate::Active(_))
    ));
}

#[tokio::test]
async fn stored_terminal_matches_in_password_and_report_after_plugin_upgrade() {
    for legacy in [false, true] {
        let mut g = Gateway::new().await;
        let mut saved = fixture_profile(&g);
        if legacy {
            saved.device_id = None;
        }
        g.expected_terminal = Some(saved.terminal_id());
        let mut stored = serde_json::to_value(saved).unwrap();
        if legacy {
            stored.as_object_mut().unwrap().remove("device_id");
        }
        for (first, dir) in [
            (true, support::previous_plugin_dir()),
            (false, support::plugin_dir()),
        ] {
            let profile = serde_json::from_value(stored.clone()).unwrap();
            let (engine, id) = login_with(&g, profile, dir).await;
            g.exchange(PASSWORD_PATH, "200 OK", ACCEPTED).await;
            check_report(&g, "200 OK", r#"{"code":0}"#).await;
            if first {
                g.exchange(CHECK, "200 OK", ASK).await;
                approve(&g, &engine, id, BOUND).await;
            }
            g.exchange(CHECK, "200 OK", DONE).await;
            online(&g, &engine, id).await;
            engine.disconnect(id.profile).await;
            stored["alias"] = json!("renamed");
        }
    }
}

#[tokio::test]
async fn automatic_link_reporting_never_uses_loopback_or_replays_a_replaced_captcha() {
    for replace in [false, true] {
        let g = Gateway::new().await;
        let (engine, id) = start_password(&g).await;
        let ask = async || {
            g.exchange(
                PASSWORD_PATH,
                REJECTED,
                r#"{"code":1,"data":{"graphCheckCodeEnable":1}}"#,
            )
            .await;
            g.exchange("GET /passport/v1/public/checkCode", "200 OK", "GIF89a-test")
                .await;
            let q = wait_for(&engine, id, Phase::Waiting)
                .await
                .challenge
                .unwrap();
            assert_eq!(q.kind, ChallengeKind::Captcha);
            q.id
        };
        let question = ask().await;
        assert_eq!(
            engine.answer_atrust_captcha_with_link(id, question, Secret::new("wrong-kind")),
            Err(Fault::Authentication)
        );
        engine
            .answer(id, question, Secret::new("fixture-answer"))
            .unwrap();
        g.exchange(CONFIG_PATH, "200 OK", &LOGIN_CONFIG).await;
        if replace {
            let fresh = ask().await;
            assert_ne!(fresh, question);
            assert_eq!(
                engine.answer_atrust_captcha_with_link(id, question, Secret::new("stale")),
                Err(Fault::Stale)
            );
            engine
                .answer(id, fresh, Secret::new(REPORT_AND_BIND_ATRUST_DEVICE))
                .unwrap();
            g.exchange(CONFIG_PATH, "200 OK", &LOGIN_CONFIG).await;
        }
        g.exchange(PASSWORD_PATH, "200 OK", ACCEPTED).await;
        check_report(&g, "200 OK", r#"{"code":0}"#).await;
        g.exchange(CHECK, "200 OK", DONE).await;
        online(&g, &engine, id).await;
        engine.disconnect(id.profile).await;
    }
}

#[tokio::test]
async fn captcha_then_terminal_check_follows_the_offered_binding_without_replaying_the_ticket() {
    let g = Gateway::new().await;
    let (engine, id) = start_password(&g).await;
    g.exchange(
        PASSWORD_PATH,
        REJECTED,
        r#"{"code":1,"data":{"graphCheckCodeEnable":1}}"#,
    )
    .await;
    g.exchange("GET /passport/v1/public/checkCode", "200 OK", "GIF89a-test")
        .await;
    let captcha = wait_for(&engine, id, Phase::Waiting)
        .await
        .challenge
        .unwrap();
    assert_eq!(captcha.image, b"GIF89a-test");
    engine
        .answer(id, captcha.id, Secret::new("fixture-answer"))
        .unwrap();
    g.exchange(CONFIG_PATH, "200 OK", &LOGIN_CONFIG).await;
    let answer = password_step(&g, "auth/authCheck").await;
    assert_eq!(answer["graphCheckCode"], "fixture-answer");
    check_report(&g, "200 OK", r#"{"code":0}"#).await;
    // A nonzero result can route the user to the binding page. It grants no
    // access and does not make the just-used ticket valid for another report.
    g.exchange(
        CHECK,
        "200 OK",
        r#"{"code":75500503,"data":{
        "currentService":"auth/authCheck","type":"trustDevice","nextService":"auth/bindAuthDevice",
        "nextServiceList":[{"authType":"auth/bindAuthDevice","authId":"fixture-step"}]}}"#,
    )
    .await;
    approve(
        &g,
        &engine,
        id,
        r#"{"code":0,"data":{"bindStatus":1,"curBindNum":1,"bindNumLimit":1,
        "trustedDeviceList":[{"id":"old-id","deviceName":"Workstation","os":"Windows"}]}}"#,
    )
    .await;
    let waiting = wait_for(&engine, id, Phase::Waiting).await;
    assert!(waiting.snapshot.is_none() && !waiting.authenticated);
    let q = waiting.challenge.unwrap();
    let ChallengeKind::ATrustReplace(offer) = &q.kind else {
        panic!()
    };
    assert_ne!(captcha.id, q.id);
    assert_eq!(
        (offer.limit, offer.required, offer.devices.len()),
        (1, 1, 1)
    );
    assert_eq!(offer.devices[0].name, "Workstation");
    assert_eq!(offer.devices[0].platform, "Windows");
    quiet(&g).await;
    engine
        .answer(id, q.id, offer.answer(&[0]).unwrap())
        .unwrap();
    let sent = g.exchange(BIND, "200 OK", BOUND).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&sent).unwrap(),
        json!({"reason":"", "unbindList":r#"["old-id"]"#})
    );
    g.exchange(CHECK, "200 OK", DONE).await;
    online(&g, &engine, id).await;
    engine.disconnect(id.profile).await;
}

#[tokio::test]
async fn a_quota_supplied_by_auth_check_does_not_require_an_extra_binding_post() {
    for (http, response) in [
        (
            REJECTED,
            r#"{"code":"75500311","data":{"bindNumLimit":1,
            "trustedDeviceList":[{"id":"existing","deviceName":"Desktop","deviceType":"Windows"}]}}"#,
        ),
        (
            "200 OK",
            r#"{"code":0,"data":{"nextService":"auth/bindAuthDevice","bindStatus":"1","curBindNum":"1","bindNumLimit":"1",
            "trustedDeviceList":[{"id":"existing","deviceName":"Desktop","deviceType":"Windows"}]}}"#,
        ),
    ] {
        let g = Gateway::new().await;
        let (engine, id) = report(&g, "200 OK", r#"{"code":0}"#).await;
        g.exchange(CHECK, http, response).await;
        let q = wait_for(&engine, id, Phase::Waiting)
            .await
            .challenge
            .unwrap();
        assert_eq!(q.kind, ChallengeKind::ATrustBind { report_link: false });
        engine
            .answer(id, q.id, Secret::new(BIND_ATRUST_DEVICE))
            .unwrap();
        let selection = wait_for(&engine, id, Phase::Waiting)
            .await
            .challenge
            .unwrap();
        assert_ne!(q.id, selection.id);
        let ChallengeKind::ATrustReplace(offer) = &selection.kind else {
            panic!()
        };
        assert_eq!(
            (offer.limit, offer.required, offer.devices.len()),
            (1, 1, 1)
        );
        assert_eq!(
            engine.answer(id, q.id, offer.answer(&[0]).unwrap()),
            Err(Fault::Stale)
        );
        quiet(&g).await;
        engine
            .answer(id, selection.id, offer.answer(&[0]).unwrap())
            .unwrap();
        let body = g.exchange(BIND, "200 OK", BOUND).await;
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["unbindList"],
            r#"["existing"]"#
        );
        g.exchange(CHECK, "200 OK", DONE).await;
        online(&g, &engine, id).await;
        engine.disconnect(id.profile).await;
    }
}

#[tokio::test]
async fn accepted_password_can_name_the_binding_step_before_auth_check() {
    let g = Gateway::new().await;
    let (engine, id) = start_password(&g).await;
    password_step(&g, "auth/bindAuthDevice").await;
    check_report(&g, "200 OK", r#"{"code":0}"#).await;
    approve(&g, &engine, id, BOUND).await;
    g.exchange(CHECK, "200 OK", DONE).await;
    online(&g, &engine, id).await;
    engine.disconnect(id.profile).await;
}

#[tokio::test]
async fn explicit_binding_requires_one_click_then_gateway_and_account_confirmation() {
    let g = Gateway::new().await;
    let (engine, id) = begin(&g, ASK).await;
    approve(
        &g,
        &engine,
        id,
        r#"{"code":0,"data":{"nextService":"auth/enhancedConfirm"}}"#,
    )
    .await;
    g.exchange("GET /passport/v1/auth/enhancedConfirm", "200 OK", BOUND)
        .await;
    g.exchange(CHECK, "200 OK", DONE).await;
    online(&g, &engine, id).await;
    engine.disconnect(id.profile).await;
    assert_eq!(engine.status(id.profile).unwrap().phase, Phase::Offline);
}

#[tokio::test]
async fn binding_quota_requires_a_second_explicit_selection_and_only_removes_that_row() {
    let g = Gateway::new().await;
    let (engine, id) = begin(&g, ASK).await;
    approve(
        &g,
        &engine,
        id,
        r#"{"code":0,"data":{"bindStatus":1,"curBindNum":2,"bindNumLimit":2,
        "trustedDeviceList":[{"id":"keep-this","deviceName":"Desk","deviceType":"Linux"},
        {"id":"chosen-only","deviceName":"Office","os":"Windows","bindTime":"2026-05-12"}]}}"#,
    )
    .await;
    let waiting = wait_for(&engine, id, Phase::Waiting).await;
    let q = waiting.challenge.unwrap();
    let ChallengeKind::ATrustReplace(offer) = &q.kind else {
        panic!()
    };
    assert_eq!((offer.limit, offer.required), (2, 1));
    assert_eq!(offer.devices[1].name, "Office");
    assert_eq!(offer.devices[1].platform, "Windows");
    assert_eq!(offer.devices[1].bound_at, "2026-05-12");
    assert!(!format!("{offer:?}").contains("Office"));
    assert!(waiting.snapshot.is_none() && !waiting.authenticated);
    for wrong in [
        BIND_ATRUST_DEVICE,
        SEND_ATRUST_SMS,
        "chosen-only",
        "1",
        "replace-atrust-devices:2",
        "replace-atrust-devices:1,1",
        "replace-atrust-devices:0,1",
        "replace-atrust-devices:+1",
    ] {
        assert_eq!(
            engine.answer(id, q.id, Secret::new(wrong)),
            Err(Fault::Authentication)
        );
    }
    assert_eq!(
        engine.answer(id, Uuid::new_v4(), offer.answer(&[1]).unwrap()),
        Err(Fault::Stale)
    );
    quiet(&g).await;
    engine
        .answer(id, q.id, offer.answer(&[1]).unwrap())
        .unwrap();
    assert_eq!(
        engine.answer(id, q.id, offer.answer(&[1]).unwrap()),
        Err(Fault::Stale)
    );
    let body = g.exchange(BIND, "200 OK", BOUND).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"reason":"", "unbindList":r#"["chosen-only"]"#})
    );
    g.exchange(CHECK, "200 OK", DONE).await;
    online(&g, &engine, id).await;
    engine.disconnect(id.profile).await;
}

#[tokio::test]
async fn reduced_quota_only_removes_the_requested_pair_and_never_sends_sms() {
    let quota = r#"{"code":75500311,"success":false,"data":{"curBindNum":"3","bindNumLimit":"2",
        "trustedDeviceList":[{"id":"first","deviceName":"Desk"},{"id":"keep","deviceName":"Office"},
        {"id":"last","deviceName":"Laptop"}]}}"#;
    let g = Gateway::new().await;
    let (engine, id) = begin(&g, ASK).await;
    approve_reply(&g, &engine, id, REJECTED, quota).await;
    let q = wait_for(&engine, id, Phase::Waiting)
        .await
        .challenge
        .unwrap();
    let ChallengeKind::ATrustReplace(offer) = &q.kind else {
        panic!()
    };
    assert_eq!((offer.limit, offer.required), (2, 2));
    for wrong in ["0", "0,0", "0,3", "2,0", "0,1,2"] {
        assert_eq!(
            engine.answer(
                id,
                q.id,
                Secret::new(format!("replace-atrust-devices:{wrong}"))
            ),
            Err(Fault::Authentication)
        );
    }
    quiet(&g).await;
    engine
        .answer(id, q.id, offer.answer(&[0, 2]).unwrap())
        .unwrap();
    let body = g
        .exchange(
            BIND,
            "200 OK",
            r#"{"code":0,"data":{"nextService":"auth/sms"}}"#,
        )
        .await;
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["unbindList"],
        r#"["first","last"]"#
    );
    let sms = wait_for(&engine, id, Phase::Waiting)
        .await
        .challenge
        .unwrap();
    assert_eq!(sms.kind, ChallengeKind::ATrustSmsDispatch);
    assert_eq!(engine.cancel_challenge(id, q.id), Err(Fault::Stale));
    assert_eq!(
        engine.answer(id, sms.id, offer.answer(&[0, 2]).unwrap()),
        Err(Fault::Authentication)
    );
    engine.disconnect(id.profile).await;
    quiet(&g).await;

    let (engine, id) = begin(&g, ASK).await;
    approve_reply(&g, &engine, id, "403 Forbidden", quota).await;
    let denied = wait_for(&engine, id, Phase::Failed).await;
    assert!(denied.challenge.is_none() && denied.snapshot.is_none());
    assert_eq!(
        denied.error,
        Some(Fault::AuthRejected(
            AuthProblem::TerminalLimit,
            Some(75_500_311)
        ))
    );
    quiet(&g).await;
}

#[tokio::test]
async fn single_terminal_is_never_preselected_replayed_or_removed_after_cancel() {
    const QUOTA: &str = r#"{"code":"75500311","data":{"curBindNum":1,"bindNumLimit":1,
        "trustedDeviceList":[{"id":"only-binding","deviceName":"Laptop","deviceType":"Windows"}]}}"#;
    for cancel in [true, false] {
        let g = Gateway::new().await;
        let (engine, id) = begin(&g, ASK).await;
        approve(&g, &engine, id, QUOTA).await;
        let q = wait_for(&engine, id, Phase::Waiting)
            .await
            .challenge
            .unwrap();
        let ChallengeKind::ATrustReplace(offer) = &q.kind else {
            panic!()
        };
        assert_eq!(
            (offer.limit, offer.required, offer.devices.len()),
            (1, 1, 1)
        );
        assert!(offer.answer(&[]).is_none());
        assert_eq!(
            engine.cancel_challenge(id, Uuid::new_v4()),
            Err(Fault::Stale)
        );
        assert_eq!(
            engine.cancel_challenge(
                SessionId {
                    generation: id.generation + 1,
                    ..id
                },
                q.id
            ),
            Err(Fault::Stale)
        );
        assert_eq!(engine.status(id.profile).unwrap().phase, Phase::Waiting);
        quiet(&g).await;
        if cancel {
            engine.cancel_challenge(id, q.id).unwrap();
            wait_for(&engine, id, Phase::Offline).await;
            assert_eq!(engine.cancel_challenge(id, q.id), Err(Fault::Stale));
            assert!(
                engine
                    .answer(id, q.id, offer.answer(&[0]).unwrap())
                    .is_err()
            );
        } else {
            engine
                .answer(id, q.id, offer.answer(&[0]).unwrap())
                .unwrap();
            let body = g.exchange(BIND, "200 OK", QUOTA).await;
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap()["unbindList"],
                r#"["only-binding"]"#
            );
            let failed = wait_for(&engine, id, Phase::Failed).await;
            assert_eq!(
                failed.error,
                Some(Fault::AuthRejected(
                    AuthProblem::TerminalLimit,
                    Some(75_500_311)
                ))
            );
            assert!(
                failed.challenge.is_none() && failed.snapshot.is_none() && failed.attempts == 0
            );
        }
        quiet(&g).await;
    }
}

#[tokio::test]
async fn binding_never_grants_access_for_another_account() {
    let g = Gateway::new().await;
    let (engine, id) = begin(&g, ASK).await;
    approve(&g, &engine, id, DONE).await;
    g.exchange(CHECK, "200 OK", DONE).await;
    g.exchange(
        "GET /passport/v1/user/onlineInfo",
        "200 OK",
        r#"{"data":{"username":"different-account"}}"#,
    )
    .await;
    let s = wait_for(&engine, id, Phase::Reauthenticate).await;
    assert_eq!(s.error, Some(Fault::Reauthenticate));
    assert!(s.snapshot.is_none() && !s.authenticated && s.attempts == 0);
    assert!(!matches!(
        engine.take_session_update(id),
        Some(SessionUpdate::Active(_))
    ));
    quiet(&g).await;
}

#[tokio::test]
async fn binding_never_dispatches_sms_implicitly_or_confuses_confirmation_ids() {
    let g = Gateway::new().await;
    let (engine, id) = begin(&g, r#"{"code":"75500500","data":null}"#).await;
    approve(
        &g,
        &engine,
        id,
        r#"{"code":0,"data":{"nextService":"auth/sms"}}"#,
    )
    .await;
    let q = wait_for(&engine, id, Phase::Waiting)
        .await
        .challenge
        .unwrap();
    assert_eq!(q.kind, ChallengeKind::ATrustSmsDispatch);
    assert_eq!(
        engine.answer(id, q.id, Secret::new(BIND_ATRUST_DEVICE)),
        Err(Fault::Authentication)
    );
    quiet(&g).await;
    engine.disconnect(id.profile).await;
}

#[tokio::test]
async fn binding_from_the_report_still_needs_a_click_and_mismatched_services_stop() {
    let g = Gateway::new().await;
    let (engine, id) = report(
        &g,
        REJECTED,
        r#"{"code":75500503,"data":{"nextService":"auth/bindAuthDevice"}}"#,
    )
    .await;
    approve(&g, &engine, id, BOUND).await;
    g.exchange(CHECK, "200 OK", DONE).await;
    online(&g, &engine, id).await;
    engine.disconnect(id.profile).await;

    let g = Gateway::new().await;
    let (engine, id) = begin(&g, r#"{"code":75500503,"data":{"nextService":"auth/sms"}}"#).await;
    let failed = wait_for(&engine, id, Phase::Failed).await;
    assert_eq!(
        failed.error,
        Some(Fault::AuthRejected(
            AuthProblem::TerminalClient,
            Some(75_500_503)
        ))
    );
    assert!(failed.challenge.is_none() && failed.snapshot.is_none());
    quiet(&g).await;
}

#[tokio::test]
async fn terminal_report_only_prompts_on_explicit_requests_and_cancellation_is_final() {
    for (reply, report_link) in [
        (r#"{"code":75500500}"#, false),
        (r#"{"code":"75500503"}"#, true),
    ] {
        let g = Gateway::new().await;
        let (engine, id) = report(&g, REJECTED, reply).await;
        let q = wait_for(&engine, id, Phase::Waiting)
            .await
            .challenge
            .unwrap();
        assert_eq!(q.kind, ChallengeKind::ATrustBind { report_link });
        engine.disconnect(id.profile).await;
        assert_eq!(engine.status(id.profile).unwrap().phase, Phase::Offline);
        let answer = q.kind.confirmation().unwrap();
        assert!(engine.answer(id, q.id, Secret::new(answer)).is_err());
        quiet(&g).await;
    }
    for (http, reply, phase, error) in [
        (
            "403 Forbidden",
            r#"{"code":75500503}"#,
            Phase::Failed,
            Fault::AuthHttp(403),
        ),
        (
            "200 OK",
            r#"{"code":0,"success":false}"#,
            Phase::Failed,
            Fault::AuthRejected(AuthProblem::ReportRejected, None),
        ),
        (
            REJECTED,
            r#"{"code":"10000006","message":"must-not-be-logged"}"#,
            Phase::Failed,
            Fault::AuthRejected(AuthProblem::ReportRejected, Some(10_000_006)),
        ),
    ] {
        let g = Gateway::new().await;
        let (engine, id) = report(&g, http, reply).await;
        let s = wait_for(&engine, id, phase).await;
        assert_eq!(s.error, Some(error));
        assert!(s.challenge.is_none() && s.snapshot.is_none());
        quiet(&g).await;
    }
}

#[tokio::test]
async fn rejected_terminal_steps_never_blame_the_password_or_retry() {
    const REFUSED: &str = r#"{"code":10000006,"message":"must-not-be-logged","data":{"nextService":"auth/bindAuthDevice"}}"#;
    for issue in [
        AuthProblem::CheckRejected,
        AuthProblem::BindingRejected,
        AuthProblem::ReplacementRejected,
    ] {
        let g = Gateway::new().await;
        let (engine, id) = begin(&g, ASK).await;
        match issue {
            AuthProblem::CheckRejected => {
                approve(&g, &engine, id, BOUND).await;
                g.exchange(CHECK, "200 OK", REFUSED).await;
            }
            AuthProblem::BindingRejected => approve(&g, &engine, id, REFUSED).await,
            AuthProblem::ReplacementRejected => {
                approve(
                    &g,
                    &engine,
                    id,
                    r#"{"code":0,"data":{"bindStatus":1,"bindNumLimit":1,
                    "trustedDeviceList":[{"id":"test-old","deviceName":"Desk"}]}}"#,
                )
                .await;
                let q = wait_for(&engine, id, Phase::Waiting)
                    .await
                    .challenge
                    .unwrap();
                let ChallengeKind::ATrustReplace(offer) = &q.kind else {
                    panic!()
                };
                engine
                    .answer(id, q.id, offer.answer(&[0]).unwrap())
                    .unwrap();
                g.exchange(BIND, REJECTED, REFUSED).await;
            }
            _ => unreachable!(),
        }
        let stopped = wait_for(&engine, id, Phase::Failed).await;
        assert_eq!(
            stopped.error,
            Some(Fault::AuthRejected(issue, Some(10_000_006)))
        );
        let text = stopped.error.unwrap().to_string();
        assert!(
            text.contains("10000006")
                && !text.contains("密码")
                && !text.contains("must-not-be-logged")
        );
        assert!(stopped.snapshot.is_none() && stopped.challenge.is_none() && stopped.attempts == 0);
        quiet(&g).await;
    }
}

#[tokio::test]
async fn unrecognized_terminal_needs_separate_consent_and_never_reports_loopback() {
    let g = Gateway::new().await;
    let (engine, id) = begin(&g, r#"{"code":75500503,"data":null}"#).await;
    let q = wait_for(&engine, id, Phase::Waiting)
        .await
        .challenge
        .unwrap();
    assert_eq!(q.kind, ChallengeKind::ATrustBind { report_link: true });
    assert_eq!(
        engine.answer(id, q.id, Secret::new(BIND_ATRUST_DEVICE)),
        Err(Fault::Authentication)
    );
    quiet(&g).await;
    engine
        .answer(id, q.id, Secret::new(REPORT_AND_BIND_ATRUST_DEVICE))
        .unwrap();
    let stopped = wait_for(&engine, id, Phase::Failed).await;
    assert_eq!(
        stopped.error,
        Some(Fault::AuthRejected(AuthProblem::TerminalReport, None))
    );
    assert!(stopped.snapshot.is_none() && stopped.attempts == 0);
    quiet(&g).await;
}

#[tokio::test]
async fn approval_limit_and_repeat_binding_cannot_publish_or_unbind_devices() {
    for (reply, issue, code) in [
        (
            r#"{"code":75500501,"data":null}"#,
            AuthProblem::TerminalPending,
            Some(75_500_501),
        ),
        (
            r#"{"code":75500505,"data":null}"#,
            AuthProblem::TerminalApproved,
            Some(75_500_505),
        ),
        (
            r#"{"code":0,"data":{"bindStatus":1,"trustedDeviceList":[{"id":"private"}]}}"#,
            AuthProblem::TerminalLimit,
            None,
        ),
        (
            r#"{"code":0,"data":{"bindStatus":1,"bindNumLimit":2,"curBindNum":2,
            "trustedDeviceList":[{"id":"id-a","deviceName":"Laptop"},{"id":"id-b","deviceName":"Laptop"}]}}"#,
            AuthProblem::TerminalLimit,
            None,
        ),
        (ASK, AuthProblem::TerminalRequired, None),
    ] {
        let g = Gateway::new().await;
        let (engine, id) = begin(&g, ASK).await;
        approve(&g, &engine, id, reply).await;
        let s = wait_for(&engine, id, Phase::Failed).await;
        assert_eq!(s.error, Some(Fault::AuthRejected(issue, code)));
        assert!(s.snapshot.is_none() && !s.authenticated && s.challenge.is_none());
        assert!(engine.take_session_update(id).is_none());
        quiet(&g).await;
    }
}

#[tokio::test]
async fn live_logout_retires_saved_session_and_preserves_only_the_reported_reason() {
    for (tag, reason, phase) in [
        (
            "user.logout_by_admin",
            SessionEnd::Administrator,
            Phase::ForcedOffline,
        ),
        (
            "user.logout_by_relogin",
            SessionEnd::OtherLogin,
            Phase::ForcedOffline,
        ),
        (
            "user.logout_by_session_timeout",
            SessionEnd::Timeout,
            Phase::SessionTimedOut,
        ),
        ("unknown", SessionEnd::Ended, Phase::SessionEnded),
    ] {
        let g = Gateway::new().await;
        let (engine, id) = begin(&g, DONE).await;
        online(&g, &engine, id).await;
        engine.refresh(id).unwrap();
        let reply =
            json!({"code":0, "data":{"isLogin":0, "subType":tag, "msg":"private"}}).to_string();
        g.exchange(CONFIG_PATH, "200 OK", &reply).await;
        let s = wait_for(&engine, id, phase).await;
        assert_eq!(s.error, Some(Fault::SessionEnded(reason)));
        assert!(s.snapshot.is_none() && s.pid.is_none() && s.attempts == 0 && !phase.active());
        assert!(matches!(
            engine.take_session_update(id),
            Some(SessionUpdate::Expired(_))
        ));
        assert_eq!(engine.refresh(id), Err(Fault::ProfileOffline));
        quiet(&g).await;
    }
}

#[tokio::test]
async fn refresh_distinguishes_session_revocation_from_resource_errors() {
    for (path, http, body, phase, error, expired) in [
        (
            RESOURCE_PATH,
            "401 Unauthorized",
            r#"{"data":{"reason":"LOGOUT_ADMINKICK"}}"#,
            Phase::ForcedOffline,
            Fault::SessionEnded(SessionEnd::Administrator),
            true,
        ),
        (
            RESOURCE_PATH,
            "200 OK",
            r#"{"success":false,"reason":"session_timeout"}"#,
            Phase::SessionTimedOut,
            Fault::SessionEnded(SessionEnd::Timeout),
            true,
        ),
        (
            CONFIG_PATH,
            "200 OK",
            r#"{"code":1,"data":{"subType":"user.logout_by_relogin"}}"#,
            Phase::ForcedOffline,
            Fault::SessionEnded(SessionEnd::OtherLogin),
            true,
        ),
        (
            CONFIG_PATH,
            REJECTED,
            r#"{"data":{"logoutReason":"user.logout_by_session_timeout"}}"#,
            Phase::SessionTimedOut,
            Fault::SessionEnded(SessionEnd::Timeout),
            true,
        ),
        (
            RESOURCE_PATH,
            "403 Forbidden",
            r#"{"data":{"subType":"user.logout_by_admin"}}"#,
            Phase::ForcedOffline,
            Fault::SessionEnded(SessionEnd::Administrator),
            true,
        ),
        (
            RESOURCE_PATH,
            "403 Forbidden",
            r#"{"message":"access denied"}"#,
            Phase::Failed,
            Fault::AuthHttp(403),
            false,
        ),
        (
            RESOURCE_PATH,
            "200 OK",
            r#"{"code":500,"message":"gateway timeout"}"#,
            Phase::Failed,
            Fault::ResourceResponse,
            false,
        ),
    ] {
        let g = Gateway::new().await;
        let (engine, id) = begin(&g, DONE).await;
        online(&g, &engine, id).await;
        engine.refresh(id).unwrap();
        if path == RESOURCE_PATH {
            g.exchange(CONFIG_PATH, "200 OK", r#"{"data":{"isLogin":1}}"#)
                .await;
        }
        g.exchange(path, http, body).await;
        let s = wait_for(&engine, id, phase).await;
        assert_eq!(s.error, Some(error));
        assert!(s.snapshot.is_none() && s.pid.is_none() && s.attempts == 0);
        let update = engine.take_session_update(id);
        if expired {
            assert!(matches!(update, Some(SessionUpdate::Expired(_))));
        } else {
            assert!(update.is_none());
        }
        quiet(&g).await;
    }
}

#[tokio::test]
async fn baseline_host_still_stops_before_an_unrepresentable_binding_request() {
    for (reply, error, code) in [
        (ASK, AuthProblem::TerminalRequired, None),
        (
            r#"{"code":"75500503","data":null}"#,
            AuthProblem::TerminalClient,
            Some(75_500_503),
        ),
    ] {
        let g = Gateway::new().await;
        g.expect_failure("employee", "", Fault::AuthRejected(error, code), async {
            g.exchange(CONFIG_PATH, "200 OK", &LOGIN_CONFIG).await;
            g.exchange(PASSWORD_PATH, "200 OK", ACCEPTED).await;
            g.exchange(REPORT, "200 OK", r#"{"code":0}"#).await;
            g.exchange(CHECK, "200 OK", reply).await;
        })
        .await;
        quiet(&g).await;
    }
}
