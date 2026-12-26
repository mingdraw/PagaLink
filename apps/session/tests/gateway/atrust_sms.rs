//! Exercise each second-factor SMS route with a real session process and a
//! one-shot, loopback-only TLS peer. No SMS provider or user credentials.
use super::*;

pub(super) const SEND: &str = "GET /passport/v1/auth/sms";
pub(super) const CUSTOM: &str = "POST /passport/v1/auth/customSms";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode {
    Standard,
    WithId,
    Custom,
}

async fn require_sms(gw: &Gateway, mode: Mode) {
    gw.exchange(CONFIG_PATH, "200 OK", &LOGIN_CONFIG).await;
    gw.exchange(PASSWORD_PATH, "200 OK", ACCEPTED).await;
    gw.exchange(
        "POST /controller/v1/public/reportEnv",
        "200 OK",
        r#"{"code":0}"#,
    )
    .await;
    let step = match mode {
        Mode::Standard => json!({"nextService":"auth/sms"}),
        Mode::WithId => json!({"nextServiceList":[{"authType":"auth/sms","authId":"sms-fixture"}]}),
        Mode::Custom => json!({"nextService":"auth/customSms"}),
    };
    gw.exchange(
        "GET /passport/v1/auth/authCheck",
        "200 OK",
        &json!({"code":0,"data":step}).to_string(),
    )
    .await;
}

pub(super) async fn approve(
    gw: &Gateway,
    id: SessionId,
    input: &mut ChildStdin,
    output: &mut ChildStdout,
) {
    let question = next_question(output, id).await;
    assert_eq!(question.kind, ChallengeKind::ATrustSmsDispatch);
    assert!(question.image.is_empty() && question.expires_at > now());
    assert!(
        timeout(Duration::from_millis(20), gw.socket.accept())
            .await
            .is_err(),
        "no dispatch or phone lookup before confirmation"
    );
    Frame::new(
        id,
        Message::Answer {
            id: question.id,
            value: Secret::new(SEND_ATRUST_SMS),
        },
    )
    .write(input)
    .await
    .unwrap();
}

async fn request(
    gw: &Gateway,
    mode: Mode,
    io: (SessionId, &mut ChildStdin, &mut ChildStdout),
    status: &str,
    reply: &str,
    headers: &str,
) {
    require_sms(gw, mode).await;
    approve(gw, io.0, io.1, io.2).await;
    if mode == Mode::WithId {
        gw.exchange(CONFIG_PATH, "200 OK", &LOGIN_CONFIG).await;
    }
    if mode != Mode::Custom {
        gw.exchange(
            "GET /passport/v1/public/phoneNumber",
            "200 OK",
            r#"{"code":0,"data":{"phoneNumber":["fixture-recipient"]}}"#,
        )
        .await;
    }
    let path = if mode == Mode::Custom { CUSTOM } else { SEND };
    let data = gw
        .exchange_checked(path, status, reply, false, headers, Some((true, false)))
        .await;
    if mode == Mode::Custom {
        assert_eq!(
            serde_json::from_slice::<Value>(&data).unwrap(),
            json!({"isPrevEffect":"0","taskId":""})
        );
    } else {
        assert!(data.is_empty());
    }
}

#[tokio::test]
async fn cancellation_wrong_answer_and_stale_confirmation_never_send_an_sms() {
    LazyLock::force(&LOGIN_CONFIG);
    for mode in [Mode::Standard, Mode::WithId, Mode::Custom] {
        let gw = Gateway::new().await;
        timeout(WAIT, async {
            let (id, mut child, mut input, mut output) = gw.start("fixture", "").await;
            require_sms(&gw, mode).await;
            let q = next_question(&mut output, id).await;
            assert_eq!(q.kind, ChallengeKind::ATrustSmsDispatch);
            let msg = match mode {
                Mode::Standard => Message::Stop,
                Mode::WithId => Message::Answer {
                    id: q.id,
                    value: Secret::new("123456"),
                },
                Mode::Custom => Message::Answer {
                    id: Uuid::new_v4(),
                    value: Secret::new(SEND_ATRUST_SMS),
                },
            };
            Frame::new(id, msg).write(&mut input).await.unwrap();
            loop {
                match Frame::read(&mut output).await.unwrap().accept(id).unwrap() {
                    Message::Stopped => break,
                    Message::Phase(Phase::Authenticating)
                    | Message::Failure(Fault::Stale | Fault::Cancelled) => (),
                    _ => panic!("unexpected activity after cancellation or stale send"),
                }
            }
            child.wait().await.unwrap();
            assert!(
                timeout(Duration::from_millis(25), gw.socket.accept())
                    .await
                    .is_err()
            );
        })
        .await
        .expect("a cancelled confirmation cannot start a gateway request");
    }
}

#[tokio::test]
async fn one_dispatch_after_confirmation_and_no_silent_resend() {
    let _ = LOGIN_CONFIG.as_str();
    for mode in [Mode::Standard, Mode::WithId, Mode::Custom] {
        let gateway = Gateway::new().await;
        timeout(WAIT, async {
            let (id, mut session, mut input, mut output) = gateway.start("fixture", "").await;
            let previous = mode == Mode::WithId;
            let reply =
                json!({"code":0,"data":{"isPrevEffect":previous,"tips":"fixture-recipient"}})
                    .to_string();
            request(
                &gateway,
                mode,
                (id, &mut input, &mut output),
                "200 OK",
                &reply,
                "",
            )
            .await;
            if mode == Mode::Standard {
                gateway.exchange(CONFIG_PATH, "200 OK", &LOGIN_CONFIG).await;
            }
            loop {
                let msg = Frame::read(&mut output).await.unwrap().accept(id).unwrap();
                match msg {
                    Message::Phase(Phase::Authenticating) => (),
                    Message::Challenge(q) => {
                        assert_eq!(
                            q.kind,
                            ChallengeKind::ATrustSms {
                                custom: mode == Mode::Custom,
                                previous,
                                status: 200
                            }
                        );
                        assert!(q.image.is_empty() && q.expires_at > now());
                        break;
                    }
                    _ => panic!("expected an SMS receipt"),
                }
            }
            Frame::new(id, Message::Stop)
                .write(&mut input)
                .await
                .unwrap();
            session.wait().await.unwrap();
            assert!(
                timeout(Duration::from_millis(20), gateway.socket.accept())
                    .await
                    .is_err()
            );
        })
        .await
        .expect("SMS loopback test timed out");
    }
}

#[tokio::test]
async fn standard_sms_requests_recognition_with_the_answer_and_respects_pending_approval() {
    LazyLock::force(&LOGIN_CONFIG);
    for mode in [Mode::Standard, Mode::WithId] {
        let gateway = Gateway::new().await;
        timeout(WAIT, async {
            let (id, mut session, mut input, mut output) = gateway.start("fixture", "").await;
            request(
                &gateway,
                mode,
                (id, &mut input, &mut output),
                "200 OK",
                r#"{"code":0,"data":{}}"#,
                "",
            )
            .await;
            if mode == Mode::Standard {
                gateway.exchange(CONFIG_PATH, "200 OK", &LOGIN_CONFIG).await;
            }
            let question = loop {
                match Frame::read(&mut output).await.unwrap().accept(id).unwrap() {
                    Message::Phase(Phase::Authenticating) => (),
                    Message::Challenge(q)
                        if matches!(q.kind, ChallengeKind::ATrustSms { custom: false, .. }) =>
                    {
                        break q;
                    }
                    _ => panic!("expected an SMS challenge"),
                }
            };
            Frame::new(
                id,
                Message::Answer {
                    id: question.id,
                    value: Secret::new("123456"),
                },
            )
            .write(&mut input)
            .await
            .unwrap();
            let body = gateway
                .exchange(
                    "POST /passport/v1/auth/sms",
                    "200 OK",
                    r#"{"code":75500501,"data":null,"message":"fixture"}"#,
                )
                .await;
            if mode == Mode::Standard {
                assert_eq!(body, b"code=123456&skipSecondaryAuth=1");
            } else {
                let body: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(body["authId"], "sms-fixture");
                assert_eq!(body["code"], "123456");
                assert_eq!(body["skipSecondaryAuth"], "1");
            }
            loop {
                match Frame::read(&mut output).await.unwrap().accept(id).unwrap() {
                    Message::Phase(Phase::Authenticating) => (),
                    Message::Failure(Fault::AuthRejected(
                        AuthProblem::TerminalPending,
                        Some(75_500_501),
                    )) => break,
                    _ => panic!("approval must come from the gateway"),
                }
            }
            assert!(matches!(
                Frame::read(&mut output).await.unwrap().msg,
                Message::Stopped
            ));
            assert!(!session.wait().await.unwrap().success());
        })
        .await
        .expect("local SMS response test timed out");
    }
}

#[tokio::test]
async fn sms_recognition_keeps_following_the_gateway_until_it_finishes_authentication() {
    LazyLock::force(&LOGIN_CONFIG);
    for mode in [Mode::Standard, Mode::WithId] {
        let gateway = Gateway::new().await;
        timeout(WAIT, async {
            let (id, child, mut input, mut output) = gateway
                .start_login("employee", "", Some(Uuid::new_v4()), None).await;
            request(&gateway, mode, (id, &mut input, &mut output), "200 OK", r#"{"code":0,"data":{}}"#, "").await;
            if mode == Mode::Standard {
                gateway.exchange(CONFIG_PATH, "200 OK", &LOGIN_CONFIG).await;
            }
            let first = next_question(&mut output, id).await;
            assert!(matches!(first.kind, ChallengeKind::ATrustSms { custom: false, .. }));
            Frame::new(id, Message::Answer { id: first.id, value: Secret::new("345678") })
                .write(&mut input).await.unwrap();
            let body = gateway.exchange(
                "POST /passport/v1/auth/sms", "200 OK",
                r#"{"code":0,"data":{"nextService":"auth/customSms"}}"#,
            ).await;
            if mode == Mode::Standard {
                assert_eq!(body, b"code=345678&skipSecondaryAuth=1");
            } else {
                let answer: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(answer["skipSecondaryAuth"], "1");
                assert_eq!(answer["authId"], "sms-fixture");
            }
            approve(&gateway, id, &mut input, &mut output).await;
            let dispatch = gateway.exchange(CUSTOM, "200 OK", r#"{"code":0,"data":{}}"#).await;
            assert_eq!(serde_json::from_slice::<Value>(&dispatch).unwrap(),
                json!({"isPrevEffect":"0","taskId":""}));
            let next = next_question(&mut output, id).await;
            assert_ne!(first.id, next.id);
            assert!(matches!(next.kind, ChallengeKind::ATrustSms { custom: true, .. }));
            Frame::new(id, Message::Answer { id: next.id, value: Secret::new("654321") })
                .write(&mut input).await.unwrap();
            let answer = gateway.exchange_cookie(CUSTOM, "200 OK", r#"{"code":0,"data":{}}"#, false,
                "Set-Cookie: fixture-device=scoped; Secure; Path=/passport; HttpOnly; Max-Age=300\r\n").await;
            let answer: Value = serde_json::from_slice(&answer).unwrap();
            assert_eq!(answer["customCode"], "654321");
            assert_eq!(answer["skipSecondaryAuth"], "1");
            finish_terminal_login(&gateway, id, child, input, output, LoginPath::SmsVerified).await;
        }).await.expect("local chained SMS fixture timed out");
    }
}

#[tokio::test]
async fn refusal_or_ambiguous_receipt_does_not_prompt_for_an_unsent_code() {
    let _ = LOGIN_CONFIG.as_str();
    for (mode, status, body, headers, problem, code, retry_after) in [
        (
            Mode::Standard,
            "200 OK",
            r#"{"code":0,"message":"ok","data":{"tips":"验证码发送次数已达上限 fixture-recipient"}}"#,
            "",
            SmsProblem::Quota,
            None,
            None,
        ),
        (
            Mode::Custom,
            REJECTED,
            r#"{"code":75500000,"message":"验证码发送过于频繁 fixture-recipient","data":null}"#,
            "",
            SmsProblem::RateLimited,
            Some(75_500_000),
            None,
        ),
        (
            Mode::WithId,
            "429 Too Many Requests",
            "<html>fixture-recipient</html>",
            "Retry-After: 55\r\n",
            SmsProblem::RateLimited,
            None,
            Some(55),
        ),
        (
            Mode::Custom,
            "200 OK",
            r#"{"code":0,"data":{"tips":"发送短信失败 fixture-recipient"}}"#,
            "",
            SmsProblem::Rejected,
            None,
            None,
        ),
        (
            Mode::Standard,
            "200 OK",
            r#"{"code":75500401,"message":"fixture-recipient","data":{}}"#,
            "",
            SmsProblem::Unconfirmed,
            Some(75_500_401),
            None,
        ),
        (
            Mode::WithId,
            "200 OK",
            r#"{"code":0,"message":"ok","data":{"graphCheckCodeEnable":1}}"#,
            "",
            SmsProblem::Captcha,
            None,
            None,
        ),
        (
            Mode::Custom,
            "200 OK",
            r#"{"data":{"tips":"fixture-recipient"}}"#,
            "",
            SmsProblem::Unconfirmed,
            None,
            None,
        ),
        (
            Mode::Standard,
            REJECTED,
            r#"{"code":75000000,"data":null}"#,
            "",
            SmsProblem::NoPhone,
            Some(75_000_000),
            None,
        ),
    ] {
        let gateway = Gateway::new().await;
        let fault = Fault::SmsRequest {
            problem,
            http: status[..3].parse().unwrap(),
            code,
            retry_after,
        };
        assert!(!fault.to_string().contains("fixture-recipient"));
        timeout(WAIT, async {
            let (id, mut child, mut input, mut output) = gateway.start("fixture", "").await;
            request(
                &gateway,
                mode,
                (id, &mut input, &mut output),
                status,
                body,
                headers,
            )
            .await;
            loop {
                match Frame::read(&mut output).await.unwrap().accept(id).unwrap() {
                    Message::Phase(Phase::Authenticating) => (),
                    Message::Failure(actual) => {
                        assert_eq!(actual, fault);
                        break;
                    }
                    _ => panic!("rejected request must not prompt for a code"),
                }
            }
            assert!(matches!(
                Frame::read(&mut output).await.unwrap().msg,
                Message::Stopped
            ));
            assert!(!child.wait().await.unwrap().success());
        })
        .await
        .expect("local SMS refusal test timed out");
        assert!(
            timeout(Duration::from_millis(20), gateway.socket.accept())
                .await
                .is_err()
        );
    }
}
