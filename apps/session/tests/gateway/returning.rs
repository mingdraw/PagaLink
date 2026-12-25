//! A loopback gateway controls every response. A surprise password, captcha
//! or SMS request fails the test at the next expected HTTP path.
use super::*;

const ONLINE: &str = "GET /passport/v1/user/onlineInfo";
const ACCOUNT: &str = r#"{"data":{"username":"employee"}}"#;
const DEVICE: &str =
    "Set-Cookie: fixture-device=scoped; Secure; Path=/passport; HttpOnly; Max-Age=300\r\n";
const REVOKE: &str = "Set-Cookie: fixture-device=; Secure; Path=/passport; Max-Age=0\r\n";
const SESSION: &str = "Set-Cookie: sid=local-session-new; Path=/; Secure; HttpOnly\r\n";

fn domains() -> String {
    methods(json!([
        {"loginDomain":"one","authType":"auth/psw"},
        {"loginDomain":"staff","authType":"auth/psw"}
    ]))
}

async fn password_accepted(g: &Gateway, recognized: bool) {
    let body = g
        .exchange_checked(
            PASSWORD_PATH,
            "200 OK",
            ACCEPTED,
            false,
            DEVICE,
            Some((false, recognized)),
        )
        .await;
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["username"],
        "employee@staff"
    );
    g.exchange(
        "POST /controller/v1/public/reportEnv",
        "200 OK",
        r#"{"code":0}"#,
    )
    .await;
    g.exchange(
        "GET /passport/v1/auth/authCheck",
        "200 OK",
        r#"{"code":0,"data":{}}"#,
    )
    .await;
}

async fn expire_live(g: &Gateway, profile: Uuid, revoked: bool) -> Secret {
    let (id, mut child, mut input, mut output) =
        g.start_login("employee", "", Some(profile), None).await;
    g.exchange(CONFIG_PATH, "200 OK", &domains()).await;
    let q = next_question(&mut output, id).await;
    assert!(matches!(q.kind, ChallengeKind::LoginRealm(_)));
    Frame::new(
        id,
        Message::Answer {
            id: q.id,
            value: Secret::new("1"),
        },
    )
    .write(&mut input)
    .await
    .unwrap();
    password_accepted(g, false).await;
    g.exchange_checked(ONLINE, "200 OK", ACCOUNT, false, DEVICE, Some((true, true)))
        .await;
    g.exchange(RESOURCE_PATH, "200 OK", r#"{"code":0}"#).await;
    loop {
        match Frame::read(&mut output).await.unwrap().msg {
            Message::Phase(_) => (),
            Message::Publish(_, Some(active), Some(LoginPath::Password)) => {
                assert!(active.expose().contains("local-session"));
                break;
            }
            _ => panic!("expected a confirmed login"),
        }
    }
    Frame::new(id, Message::Refresh(1))
        .write(&mut input)
        .await
        .unwrap();
    g.exchange_checked(
        CONFIG_PATH,
        "200 OK",
        &domains(),
        false,
        if revoked { REVOKE } else { "" },
        Some((true, true)),
    )
    .await;
    let Message::SessionExpired(Some(device)) = Frame::read(&mut output).await.unwrap().msg else {
        panic!("no terminal state after live expiry")
    };
    assert_eq!(device.expose().contains("fixture-device"), !revoked);
    for forbidden in [
        "local-session",
        "fixture-ticket",
        "sign_key_hex",
        "connection_id",
        SYNTHETIC_PASSWORD,
    ] {
        assert!(!device.expose().contains(forbidden));
    }
    assert!(matches!(
        Frame::read(&mut output).await.unwrap().msg,
        Message::Failure(Fault::Reauthenticate)
    ));
    assert!(matches!(
        Frame::read(&mut output).await.unwrap().msg,
        Message::Stopped
    ));
    assert!(!child.wait().await.unwrap().success());
    device
}

async fn restart(
    g: &Gateway,
    id: Uuid,
    record: &Secret,
) -> (SessionId, Child, ChildStdin, ChildStdout) {
    let profile = Profile {
        id,
        alias: "fixture".into(),
        protocol: Protocol::ATrust,
        username: "employee".into(),
        gateway: format!("https://{}", g.socket.local_addr().unwrap()),
        device_id: Some(Uuid::from_u128(0xBEEF)),
        auto_connect: true,
        ..Profile::demo(false)
    };
    let session = SessionId {
        profile: id,
        boot: Uuid::new_v4(),
        generation: 2,
    };
    let (child, mut input, output) = g.child(session).await;
    for msg in [
        Message::Init(profile),
        Message::ResumeLogin {
            material: Secret::new(record.expose()),
            password: Secret::new(SYNTHETIC_PASSWORD),
            review: false,
        },
    ] {
        Frame::new(session, msg).write(&mut input).await.unwrap();
    }
    (session, child, input, output)
}

async fn failed(mut child: Child, mut output: ChildStdout, fault: Fault) {
    loop {
        match Frame::read(&mut output).await.unwrap().msg {
            Message::Phase(_) => (),
            Message::Failure(reason) => {
                assert_eq!(reason, fault);
                break;
            }
            _ => panic!("unexpected password, challenge or successful session"),
        }
    }
    assert!(!child.wait().await.unwrap().success());
}

#[tokio::test]
async fn online_terminal_restores_without_password_or_challenges_only_for_the_verified_account() {
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let profile = Uuid::new_v4();
        let record = expire_live(&gateway, profile, false).await;
        // A gateway that confirms online status can omit all password fields.
        let config = json!({"data":{"isLogin":1}}).to_string();
        for case in [
            "different-profile",
            "wrong-account",
            "missing-session",
            "without-password",
            "accepted",
        ] {
            let key = if case == "different-profile" {
                Uuid::new_v4()
            } else {
                profile
            };
            let (id, child, input, output) = if case == "without-password" {
                gateway
                    .start_login(
                        "employee",
                        "",
                        Some(key),
                        Some(Secret::new(record.expose())),
                    )
                    .await
            } else {
                restart(&gateway, key, &record).await
            };
            if key != profile {
                failed(child, output, Fault::Reauthenticate).await;
                continue;
            }
            gateway
                .exchange_checked(
                    CONFIG_PATH,
                    "200 OK",
                    &config,
                    false,
                    if case == "missing-session" {
                        ""
                    } else {
                        SESSION
                    },
                    Some((false, true)),
                )
                .await;
            if matches!(case, "accepted" | "without-password") {
                let active = finish_terminal_login(
                    &gateway,
                    id,
                    child,
                    input,
                    output,
                    LoginPath::GatewaySession,
                )
                .await;
                assert!(active.expose().contains("local-session-new"));
            } else {
                let username = if case == "wrong-account" {
                    "different"
                } else {
                    "employee"
                };
                gateway
                    .exchange(
                        ONLINE,
                        "200 OK",
                        &json!({"data":{"username":username}}).to_string(),
                    )
                    .await;
                failed(child, output, Fault::Reauthenticate).await;
            }
        }
    })
    .await
    .expect("returning terminal timed out");
}

#[tokio::test]
async fn older_saves_can_restore_or_receive_a_new_session_on_the_same_click() {
    timeout(WAIT, async {
        let g = Gateway::new().await;
        let profile = Uuid::new_v4();
        let origin = g.socket.local_addr().unwrap();
        let device = Uuid::from_u128(0xBEEF).simple().to_string();
        let material = json!({
            "username":"employee", "sid":"local-session-old", "device_id":device,
            "connection_id":"", "sign_key_hex":"",
            "cookies":[
                {"host":origin.to_string(), "scheme":"https", "name":"sid",
                 "value":"local-session-old", "path":"/"},
                {"host":origin.to_string(), "scheme":"https", "name":"fixture-device",
                 "value":"scoped","path":"/passport", "expires_unix":now() + 300,
                 "from_trust_request":true}
            ]
        });
        let online = r#"{"data":{"isLogin":1}}"#;
        for (expired, saved) in [
            (false, json!([origin.to_string(), "employee", material])),
            (true, json!([origin.to_string(), "employee", "", material])),
        ] {
            let (id, child, input, mut output) = g
                .start_login(
                    "employee",
                    "",
                    Some(profile),
                    Some(Secret::new(saved.to_string())),
                )
                .await;
            g.exchange_checked(
                CONFIG_PATH,
                "200 OK",
                if expired {
                    r#"{"data":{"isLogin":0}}"#
                } else {
                    online
                },
                false,
                "",
                Some((true, true)),
            )
            .await;
            let path = if expired {
                loop {
                    match Frame::read(&mut output).await.unwrap().msg {
                        Message::Phase(Phase::Authenticating) => (),
                        Message::SessionExpired(Some(state)) => {
                            assert!(!state.expose().contains("local-session-old"));
                            break;
                        }
                        _ => panic!("expected the obsolete session to be retired"),
                    }
                }
                g.exchange_checked(
                    CONFIG_PATH,
                    "200 OK",
                    online,
                    false,
                    SESSION,
                    Some((false, true)),
                )
                .await;
                LoginPath::GatewaySession
            } else {
                LoginPath::Restored
            };
            let active = finish_terminal_login(&g, id, child, input, output, path).await;
            assert!(active.expose().contains(&device));
            assert_eq!(active.expose().contains("local-session-old"), !expired);
            assert_eq!(active.expose().contains("local-session-new"), expired);
        }
    })
    .await
    .expect("upgrade login timed out");
}

#[tokio::test]
async fn logged_out_terminal_without_saved_password_returns_to_manual_login() {
    timeout(WAIT, async {
        let g = Gateway::new().await;
        let profile = Uuid::new_v4();
        let device = expire_live(&g, profile, false).await;
        let (_, child, _input, output) = g
            .start_login("employee", "", Some(profile), Some(device))
            .await;
        g.exchange_checked(
            CONFIG_PATH,
            "200 OK",
            r#"{"data":{"isLogin":0}}"#,
            false,
            "",
            Some((false, true)),
        )
        .await;
        failed(child, output, Fault::PasswordRequired).await;
    })
    .await
    .expect("signed-out terminal check timed out");
}

#[tokio::test]
async fn same_domain_is_reused_by_value_only_and_a_deleted_terminal_cookie_stays_deleted() {
    timeout(WAIT, async {
        let g = Gateway::new().await;
        let profile = Uuid::new_v4();
        for revoked in [false, true] {
            let record = expire_live(&g, profile, revoked).await;
            let (_, child, _input, output) = restart(&g, profile, &record).await;
            g.exchange_checked(
                CONFIG_PATH,
                "200 OK",
                &LOGIN_CONFIG,
                false,
                "",
                Some((false, !revoked)),
            )
            .await;
            failed(child, output, Fault::RealmChanged).await;
            let (id, child, input, output) = restart(&g, profile, &record).await;
            let reordered = methods(json!([
                {"loginDomain":"staff","authType":"auth/psw"},
                {"loginDomain":"one","authType":"auth/psw"}
            ]));
            g.exchange_checked(
                CONFIG_PATH,
                "200 OK",
                &reordered,
                false,
                "",
                Some((false, !revoked)),
            )
            .await;
            password_accepted(&g, !revoked).await;
            finish_terminal_login(&g, id, child, input, output, LoginPath::Password).await;
        }
    })
    .await
    .expect("renewed login timed out");
}
