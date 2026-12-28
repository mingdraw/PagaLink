use super::*;
use rustls::{ServerConfig, ServerConnection, StreamOwned, pki_types::PrivatePkcs8KeyDer};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener};

fn parameters() -> ReportParameters {
    ReportParameters {
        modulus: "test-modulus".into(),
        exponent: "65537".into(),
        challenge: "test-challenge".into(),
    }
}

#[test]
fn replacement_requires_identifiable_rows_and_exact_distinct_positions() {
    let data = json!({
        "bindNumLimit":"2", "curBindNum":3,
        "trustedDeviceList":[
            {"id":"id-a","deviceName":"office","os":"Windows","deviceType":"PC"},
            {"id":"id-b","deviceName":"desk","deviceType":"Linux"},
            {"id":"id-c","deviceName":"home"}
        ]
    });
    let (offer, prompt) = Replacement::from_quota(&data).unwrap();
    assert!(!format!("{offer:?} {prompt:?}").contains("id-a"));
    assert!(!format!("{prompt:?}").contains("office"));
    let AuthChallenge::SelectTrustedDevices {
        limit,
        required,
        devices,
    } = prompt
    else {
        panic!()
    };
    assert_eq!((limit, required), (2, 2));
    assert_eq!(devices[0].platform, "Windows");
    assert_eq!(devices[1].platform, "Linux");
    assert_eq!(offer.selected(&[0, 2]).unwrap(), ["id-a", "id-c"]);
    for bad in [&[][..], &[0], &[2, 2], &[2, 1], &[0, 3], &[0, 1, 2]] {
        assert!(offer.selected(bad).is_none());
    }
    for (path, wrong) in [
        ("/bindNumLimit", json!(0)),
        ("/curBindNum", json!(1)),
        ("/curBindNum", json!(9)),
        ("/trustedDeviceList/1/id", json!("id-a")),
        ("/trustedDeviceList/0/id", json!("")),
        ("/trustedDeviceList/2", json!({"id":"unknown"})),
        ("/trustedDeviceList", json!([])),
    ] {
        let mut bad = data.clone();
        *bad.pointer_mut(path).unwrap() = wrong;
        assert!(Replacement::from_quota(&bad).is_none());
    }
}

#[test]
fn only_an_explicit_binding_service_redirects_an_unrecognized_client() {
    let routes_to_binding = |body: &Value| {
        Enrollment::default()
            .binding_reply(StatusCode::OK, body, Source::Check)
            .is_some_and(|step| step.service == BIND && !step.report_link)
    };
    let offered = json!({"authType":BIND});
    for data in [
        json!({"nextService": BIND, "type":"trustDevice"}),
        json!({"nextServiceList":[offered]}),
    ] {
        assert!(routes_to_binding(&json!({"code":"75500503","data":data})));
    }
    for body in [
        json!({"code":75500503,"message":BIND}),
        json!({"code":75500503,"data":{"nextService":"auth/sms","nextServiceList":[offered]}}),
        json!({"code":75500503,"data":{"nextServiceList":[offered,{"authType":"auth/sms"}]}}),
        json!({"code":75500503,"data":{"nextService":"https://example.test/auth/bindAuthDevice"}}),
        json!({"code":75500503,"data":{"nextService":BIND,"currentService":"auth/sms"}}),
        json!({"code":10000006,"data":{"nextService":BIND}}),
    ] {
        assert!(!routes_to_binding(&body));
    }
}

#[test]
fn explicit_report_can_continue_to_binding_but_cannot_request_the_address_twice() {
    let mut enrollment = Enrollment::default();
    let report = Source::Report { with_link: true };
    let receipt =
        json!({"code":75500503,"data":{"currentService":"public/reportEnv","nextService":BIND}});
    let step = enrollment
        .binding_reply(StatusCode::UNPROCESSABLE_ENTITY, &receipt, report)
        .unwrap();
    assert_eq!(step.service, BIND);
    assert!(!step.report_link);
    assert!(
        enrollment
            .binding_reply(StatusCode::OK, &json!({"code":75500503}), Source::Check)
            .is_none()
    );
    for body in [
        json!({"code":75500503,"data":{"nextService":"auth/sms"}}),
        json!({"code":75500503,"data":{"nextServiceList":[{"authType":BIND},{"authType":"auth/sms"}]}}),
        json!({"code":75500503,"data":{"currentService":"auth/sms","nextService":BIND}}),
    ] {
        assert!(
            Enrollment::default()
                .binding_reply(StatusCode::OK, &body, Source::Check)
                .is_none()
        );
    }
    assert!(
        Enrollment::default()
            .binding_reply(StatusCode::FORBIDDEN, &receipt, Source::Check)
            .is_none()
    );
}

#[test]
fn only_auth_check_accepts_legacy_success_shapes() {
    for body in [
        json!({"code":0}),
        json!({"data":{"nextService":"auth/sms"}}),
    ] {
        assert!(step_data(body.clone(), true).is_ok());
        assert!(step_data(body, false).is_err());
    }
    for body in [
        json!({}),
        json!({"code":0,"data":null}),
        json!({"code":0,"success":false,"data":{"nextService":BIND}}),
        json!({"code":"00","data":{}}),
        json!({"code":1,"data":{"nextService":BIND}}),
        json!({"code":0,"data":{"nextServiceList":"invalid"}}),
    ] {
        assert!(step_data(body.clone(), true).is_err());
        assert!(step_data(body, false).is_err());
    }
    assert_eq!(
        step_data(json!({"code":"0","data":{"nextService":BIND}}), false)
            .unwrap()
            .service,
        BIND
    );
}

#[test]
fn report_signature_covers_the_transmitted_query_and_body_and_rotates() {
    let url = Url::parse("https://example.test/controller/v1/public/reportEnv?clientType=SDPClient&lang=en-US&platform=Mac").unwrap();
    let body = br#"{"ticket":"test-ticket"}"#;
    let mut state = Enrollment::default();
    assert_eq!(state.signature(&url, body), None);
    state.set_parameters(Some(parameters()));
    let signed = state.signature(&url, body).unwrap();
    assert_eq!(
        signed,
        "D26698E6B497A312BD957B542AB1623AFAD8E4ADE393BB14BC7C608BC97732BD"
    );
    assert_ne!(state.signature(&url, b"{}").unwrap(), signed);
    state.set_parameters(Some(ReportParameters {
        challenge: "fresh".into(),
        ..parameters()
    }));
    assert_ne!(state.signature(&url, body).unwrap(), signed);
    state.set_parameters(None);
    assert!(state.signature(&url, body).is_none());
}

#[test]
fn initial_link_requires_local_policy_and_ticket_and_never_persists() {
    let mut auth = AuthSession::new(AuthConfig {
        server_host: "fixture.test".into(),
        report_terminal_mac: true,
        request_terminal_trust: true,
        ..Default::default()
    })
    .unwrap();
    auth.enrollment.local = Some(Ipv4Addr::LOCALHOST.into());
    let unexpected = |_| panic!("unexpected link lookup");
    assert_eq!(auth.password_report_link(false, unexpected).unwrap(), None);
    auth.ticket = "fixture".into();
    auth.config.request_terminal_trust = false;
    assert_eq!(auth.password_report_link(false, unexpected).unwrap(), None);
    auth.config.request_terminal_trust = true;
    let mut serialized = serde_json::to_value(&auth.config).unwrap();
    assert!(serialized.get("report_terminal_mac").is_none());
    serialized["report_terminal_mac"] = json!(true);
    assert!(
        !serde_json::from_value::<AuthConfig>(serialized)
            .unwrap()
            .report_terminal_mac
    );
    assert!(auth.password_retry().unwrap().config.report_terminal_mac);
    // If the HTTPS link is ambiguous, a normal login can still proceed.
    assert_eq!(auth.password_report_link(false, |_| None).unwrap(), None);
    assert!(auth.enrollment.local.is_none());
    // A build 54 host choosing the explicit option still requires the link.
    auth.config.report_terminal_mac = false;
    auth.enrollment.local = Some(Ipv4Addr::LOCALHOST.into());
    assert_eq!(auth.password_report_link(false, unexpected).unwrap(), None);
    assert!(matches!(
        auth.password_report_link(true, |_| None),
        Err(AtrError::Http(HttpFailure::LinkUnavailable))
    ));
    auth.enrollment.local = Some(Ipv4Addr::LOCALHOST.into());
    let expected = [2, 0, 0, 0, 1, 55];
    assert_eq!(
        auth.password_report_link(true, |_| Some(expected)).unwrap(),
        Some(expected)
    );
    assert!(auth.enrollment.local.is_none());
}

#[test]
fn signed_report_after_503_uses_only_the_confirmed_link_and_binds_once() {
    signed_report(Login::Supplement);
}

#[test]
fn signed_report_followed_by_a_full_quota_requires_a_fresh_decision() {
    signed_report(Login::SupplementThenReplace);
}

#[test]
fn initial_link_report_and_explicit_binding_need_only_one_ticket_and_one_check() {
    signed_report(Login::Replace);
}

#[test]
fn recognized_link_completes_password_and_captcha_logins_without_rebinding() {
    for answer in ["", "fixture-code"] {
        signed_report(Login::Recognized(answer));
    }
}

#[derive(Clone, Copy)]
enum Login {
    Supplement,
    SupplementThenReplace,
    Replace,
    Recognized(&'static str),
}

fn signed_report(login: Login) {
    use rsa::traits::PublicKeyParts;
    static PUBLIC: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        rsa::RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 2048)
            .unwrap()
            .to_public_key()
            .n()
            .to_str_radix(16)
    });
    let public = PUBLIC.as_str();
    let recognized = matches!(login, Login::Recognized(_));
    let full = matches!(login, Login::SupplementThenReplace | Login::Replace);
    let initial_link = recognized || matches!(login, Login::Replace);
    let answer = match login {
        Login::Recognized(value) => value,
        _ => "",
    };
    // A loopback peer and a synthetic link lookup only. Production lookups
    // deliberately decline loopback, missing, tunnel and ambiguous addresses.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let pair = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let pin = Sha256::digest(pair.cert.der()).into();
    #[expect(deprecated, reason = "match the test gateway TLS provider")]
    let provider = rustls::crypto::ring::default_provider();
    let server = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![pair.cert.der().clone()],
                PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der()).into(),
            )
            .unwrap(),
    );
    let worker = std::thread::spawn(move || {
        let config = json!({"data":{
            "isLogin":0,"authServerInfoList":[],"pubKey":public,"pubKeyExp":"65537",
            "antiReplayRand":"test","antiMITMAttackData":{
                "devicePubKeyMod":"test-modulus","devicePubKeyExp":"65537","challenge":"test-challenge"
            }
        }}).to_string();
        let mut signer = Enrollment::default();
        signer.set_parameters(Some(parameters()));
        let mut reports = 0;
        let mut steps = vec![
            ("GET /passport/v1/public/authConfig", config.as_str()),
            (
                "POST /passport/v1/auth/psw",
                r#"{"code":0,"data":{"ticket":"test-ticket"}}"#,
            ),
            ("POST /controller/v1/public/reportEnv", r#"{"code":0}"#),
            (
                "GET /passport/v1/auth/authCheck",
                if recognized {
                    r#"{"code":0,"data":{}}"#
                } else if initial_link {
                    r#"{"code":"75500503","data":{"nextService":"auth/bindAuthDevice"}}"#
                } else {
                    r#"{"code":"75500503","data":null}"#
                },
            ),
        ];
        if recognized {
            steps.push((
                "GET /passport/v1/user/onlineInfo",
                r#"{"code":0,"data":{"username":"fixture"}}"#,
            ));
        } else if full {
            if !initial_link {
                steps.push((
                    "POST /controller/v1/public/reportEnv",
                    r#"{"code":75500500}"#,
                ));
            }
            steps.push(("POST /passport/v1/auth/bindAuthDevice", r#"{"code":0,"data":{"bindStatus":"1","curBindNum":1,"bindNumLimit":1,"trustedDeviceList":[{"id":"selected","deviceName":"office","deviceType":"Windows"}]}}"#));
        } else {
            steps.extend([
                ("POST /controller/v1/public/reportEnv", r#"{"code":0}"#),
                (
                    "GET /passport/v1/auth/authCheck",
                    r#"{"code":0,"data":{"nextService":"auth/bindAuthDevice"}}"#,
                ),
            ]);
        }
        if !recognized {
            steps.extend([
                (
                    "POST /passport/v1/auth/bindAuthDevice",
                    r#"{"code":0,"data":{"bindStatus":0}}"#,
                ),
                (
                    "GET /passport/v1/auth/authCheck",
                    r#"{"code":0,"data":{"nextService":"auth/customSms"}}"#,
                ),
            ]);
        }
        let mut bindings = 0;
        for (path, reply) in steps {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let tls = ServerConnection::new(server.clone()).unwrap();
            let mut stream = BufReader::new(StreamOwned::new(tls, socket));
            let mut line = String::new();
            stream.read_line(&mut line).unwrap();
            assert_eq!(line.split('?').next(), Some(path));
            let url = Url::parse(&format!(
                "https://{addr}{}",
                line.split_whitespace().nth(1).unwrap()
            ))
            .unwrap();
            let mut size = 0;
            let mut signature = None;
            loop {
                line.clear();
                assert_ne!(stream.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                let (name, value) = line.split_once(':').unwrap();
                match name.to_ascii_lowercase().as_str() {
                    "content-length" => size = value.trim().parse::<usize>().unwrap(),
                    "x-request-sig" => signature = Some(value.trim().to_owned()),
                    _ => {}
                }
            }
            assert!(size < 4096);
            let mut body = vec![0; size];
            stream.read_exact(&mut body).unwrap();
            if path.ends_with("reportEnv") {
                assert_eq!(signature, signer.signature(&url, &body));
                let data: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(data["deviceId"], "stable-test-device");
                assert_eq!(data["env"]["endpoint"]["device_id"], data["deviceId"]);
                let link = data.pointer("/env/endpoint/mac_addresses");
                if reports == 0 && !initial_link {
                    assert!(link.is_none());
                } else {
                    assert_eq!(link, Some(&json!(["02:00:00:00:01:37"])));
                }
                reports += 1;
            } else {
                assert!(signature.is_none());
                assert!(!String::from_utf8_lossy(&body).contains("02:00:00:00:01:37"));
                if path.ends_with("/psw") {
                    let password: Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(password["graphCheckCode"].as_str().unwrap_or(""), answer);
                }
                if path.ends_with("bindAuthDevice") {
                    let removed = if bindings == 0 {
                        "[]"
                    } else {
                        r#"["selected"]"#
                    };
                    assert_eq!(
                        serde_json::from_slice::<Value>(&body).unwrap(),
                        json!({"reason":"","unbindList":removed})
                    );
                    bindings += 1;
                }
            }
            let mut stream = stream.into_inner();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            )
            .unwrap();
            stream.flush().unwrap();
        }
        assert_eq!(reports, if initial_link { 1 } else { 2 });
        assert_eq!(
            bindings,
            if recognized {
                0
            } else if full {
                2
            } else {
                1
            }
        );
    });
    let mut auth = AuthSession::new(AuthConfig {
        server_host: addr.ip().to_string(),
        server_port: addr.port(),
        gateway_sha256: Some(pin),
        request_terminal_trust: true,
        report_terminal_mac: initial_link,
        io_timeout_ms: 5000,
        ..Default::default()
    })
    .unwrap();
    auth.prepare_password_login("stable-test-device".into())
        .unwrap();
    let link = [2, 0, 0, 0, 1, 55];
    let password = PasswordLoginInput {
        username: "fixture".into(),
        password: "local-fixture".into(),
        login_domain: String::new(),
    };
    let next = auth
        .continue_password(&password, answer, false, |local| {
            assert!(initial_link);
            assert_eq!(local, addr.ip());
            Some(link)
        })
        .unwrap();
    if recognized {
        let AuthChallenge::Done(material) = next else {
            panic!("an already recognized terminal should not require binding")
        };
        assert_eq!(material.username, "fixture");
        assert_eq!(material.device_id, "stable-test-device");
        assert!(
            !serde_json::to_string(&material)
                .unwrap()
                .contains("02:00:00:00:01:37")
        );
        worker.join().unwrap();
        return;
    }
    assert!(matches!(next,
        AuthChallenge::ConfirmDeviceBinding { report_link } if report_link != initial_link));
    assert!(auth.request_sms_code().is_err());
    let next = auth
        .confirm_binding_with(|local| {
            assert!(!initial_link);
            assert!(local.is_loopback());
            Some(link)
        })
        .unwrap();
    let next = if full {
        assert!(matches!(
            next,
            AuthChallenge::SelectTrustedDevices {
                limit: 1,
                required: 1,
                ..
            }
        ));
        assert!(auth.submit_captcha("unrelated").is_err());
        assert!(auth.submit_sms_code("unrelated").is_err());
        assert!(auth.request_sms_code().is_err());
        assert!(auth.replace_trusted_devices(&[]).is_err());
        auth.replace_trusted_devices(&[0]).unwrap()
    } else {
        next
    };
    assert!(matches!(next, AuthChallenge::ConfirmSmsDispatch));
    assert!(auth.replace_trusted_devices(&[0]).is_err());
    assert!(
        auth.confirm_binding_with(|_| panic!("binding consent was reused"))
            .is_err()
    );
    worker.join().unwrap();
}
