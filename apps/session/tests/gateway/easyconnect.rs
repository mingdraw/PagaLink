//! The worker sees only loopback endpoints and a process-local test issuer.
use super::*;

const DISCOVERY: &str = "GET /por/login_auth.csp?apiversion=1";
const SETUP: &str = "GET /public/psw_config?apiversion=1";
const LOGIN: &str = "POST /por/login_psw.csp?anti_replay=1&encrypt=1&apiversion=1";
const CONFIG: &str = "GET /por/conf.csp?apiversion=1";
const RESOURCES: &str = "GET /por/rclist.csp?apiversion=1";
const LOGOUT: &str = "GET /por/logout.csp?apiversion=1";
const DISCOVERED: &str = "<Auth><ErrorCode>1</ErrorCode><TwfID>0123456789abcdef</TwfID></Auth>";
const OK: &str = "200 OK";

fn params(captcha: bool) -> String {
    let cfg: Value = serde_json::from_str(&LOGIN_CONFIG).unwrap();
    let modulus = cfg["data"]["pubKey"].as_str().unwrap();
    format!(
        "<Config><RSA_ENCRYPT_KEY>{modulus}</RSA_ENCRYPT_KEY><RSA_ENCRYPT_EXP>65537</RSA_ENCRYPT_EXP><CSRF_RAND_CODE>fixture-nonce</CSRF_RAND_CODE><MID_ATK_CHECK>0</MID_ATK_CHECK><USE_RAND_CODE>{}</USE_RAND_CODE></Config>",
        u8::from(captcha)
    )
}

impl Gateway {
    async fn easy() -> Self {
        Self {
            protocol: Protocol::EasyConnect,
            ..Self::new().await
        }
    }

    async fn ec_exchange(&self, path: &str, status: &str, response: &str) {
        let (tcp, peer) = self.socket.accept().await.unwrap();
        assert!(peer.ip().is_loopback());
        let mut reader = BufReader::new(self.tls.accept(tcp).await.unwrap().take(32 * 1024));
        let mut headers = String::new();
        while !headers.ends_with("\r\n\r\n") {
            assert_ne!(reader.read_line(&mut headers).await.unwrap(), 0);
        }
        assert_eq!(headers.lines().next().unwrap(), format!("{path} HTTP/1.1"));
        let lower = headers.to_ascii_lowercase();
        assert!(lower.contains(&format!(
            "\r\nhost: {}\r\n",
            self.socket.local_addr().unwrap()
        )));
        for needle in [
            "authorization:",
            "alex.z",
            SYNTHETIC_PASSWORD,
            "transfer-encoding:",
        ] {
            assert!(!lower.contains(needle));
        }
        if path == DISCOVERY {
            let platform = if cfg!(target_os = "macos") {
                "mac"
            } else {
                std::env::consts::OS
            };
            assert!(lower.contains(&format!("\r\nuser-agent: easyconnect_{platform}\r\n")));
            assert!(!lower.contains("cookie:"));
        } else if path == SETUP || path == LOGIN {
            assert!(lower.contains("cookie: twfid=0123456789abcdef"));
        }
        let len = lower
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))
            .map(|v| v.trim().parse::<usize>().unwrap())
            .unwrap_or_default();
        assert!(len < 4096);
        if path == LOGIN {
            let mut body = vec![0; len];
            reader.read_exact(&mut body).await.unwrap();
            let form = std::str::from_utf8(&body).unwrap();
            assert!(form.split('&').any(|pair| pair == "svpn_name=alex.z"));
            assert!(
                form.split('&')
                    .any(|pair| pair == "svpn_req_randcode=fixture-nonce")
            );
            assert!(
                form.split('&')
                    .filter_map(|pair| pair.strip_prefix("svpn_password="))
                    .any(|value| !value.is_empty() && value.bytes().all(|b| b.is_ascii_hexdigit()))
            );
            assert!(!form.contains(SYNTHETIC_PASSWORD) && !form.contains("pagalink"));
        } else {
            assert_eq!(len, 0);
        }
        let mut stream = reader.into_inner().into_inner();
        let reply = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
            response.len()
        );
        stream.write_all(reply.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
    }

    async fn ec_setup(&self, cfg: &str) {
        self.ec_exchange(DISCOVERY, OK, DISCOVERED).await;
        self.ec_exchange(SETUP, OK, cfg).await;
    }

    async fn ec_check(&self, serve: impl Future<Output = ()>) -> Result<bool> {
        timeout(WAIT, async {
            let id = SessionId {
                profile: Uuid::new_v4(),
                generation: 1,
                boot: Uuid::new_v4(),
            };
            let (mut child, mut input, mut output) = self.child(id).await;
            let gateway = format!("https://{}", self.socket.local_addr().unwrap());
            Frame::new(
                id,
                Message::CheckGateway {
                    protocol: Protocol::EasyConnect,
                    gateway,
                    pin: None,
                },
            )
            .write(&mut input)
            .await
            .unwrap();
            serve.await;
            let reply = Frame::read(&mut output).await.unwrap().accept(id).unwrap();
            assert!(child.wait().await.unwrap().success());
            assert_eq!(output.read(&mut [0; 1]).await.unwrap(), 0);
            match reply {
                Message::GatewayInfo(GatewayInfo::PasswordSetup { captcha }) => Ok(captcha),
                Message::GatewayInfo(GatewayInfo::Untrusted(review)) => {
                    assert_eq!(review.profile, id.profile);
                    assert_eq!(review.sha256, self.fingerprint);
                    assert!(!review.name_matches);
                    Err(Fault::CertificateName)
                }
                Message::Failure(error) => Err(error),
                _ => panic!("check cannot issue a challenge, start login, or create a tunnel"),
            }
        })
        .await
        .expect("gateway check cannot retry or wait for credentials")
    }

    async fn reject_certificate(&self) {
        let (tcp, peer) = self.socket.accept().await.unwrap();
        assert!(peer.ip().is_loopback());
        assert!(self.tls.accept(tcp).await.is_err());
    }
}

#[tokio::test]
async fn parallel_easyconnect_profiles_keep_separate_login_challenges() {
    let setup = params(false);
    timeout(WAIT, async {
        let (a, b) = tokio::join!(Gateway::easy(), Gateway::easy());
        let profile = |server: &Gateway, alias: &str| {
            let mut p = Profile {
                alias: alias.into(),
                protocol: Protocol::EasyConnect,
                username: "alex.z".into(),
                gateway: format!("https://{}", server.socket.local_addr().unwrap()),
                ..Profile::demo(false)
            };
            p.certificate = Some(GatewayCertificate {
                profile: p.id,
                protocol: p.protocol,
                target: p.https_endpoint().unwrap(),
                sha256: server.fingerprint,
                not_after: now() + 3600,
                name_matches: true,
            });
            p
        };
        let cfg = Settings {
            profiles: vec![profile(&a, "A"), profile(&b, "B")],
            ..Settings::default()
        };
        let engine = pagalink_core::Engine::new(&cfg).unwrap().with_test_plugins(support::plugin_dir());
        let login = async |index: usize, server: &Gateway| {
            let id = engine.connect(cfg.profiles[index].id, Secret::new(SYNTHETIC_PASSWORD)).unwrap();
            server.ec_setup(&setup).await;
            server.ec_exchange(LOGIN, OK,
                "<Auth><ErrorCode>2</ErrorCode><NextService>auth/token</NextService><NextServiceSubType>totp</NextServiceSubType></Auth>"
            ).await;
            let mut changes = engine.subscribe();
            loop {
                let status = engine.status(id.profile).unwrap();
                assert_eq!(status.error, None);
                if let Some(question) = status.challenge {
                    assert!(matches!(question.kind, ChallengeKind::Otp));
                    return (id, status.pid.unwrap(), question.id);
                }
                changes.changed().await.unwrap();
            }
        };
        let ((left, pa, qa), (right, pb, qb)) = tokio::join!(login(0, &a), login(1, &b));
        assert_ne!(pa, pb);
        assert_ne!(qa, qb);
        assert_eq!(engine.answer(left, qb, Secret::new("fixture")), Err(Fault::Stale));
        engine.disconnect(left.profile).await;
        let remaining = engine.status(right.profile).unwrap();
        assert_eq!(remaining.pid, Some(pb));
        assert_eq!(remaining.phase, Phase::Waiting);
        assert_eq!(remaining.challenge.unwrap().id, qb);
        assert_eq!(engine.answer(right, qa, Secret::new("fixture")), Err(Fault::Stale));
        engine.shutdown().await;
    }).await.expect("parallel EasyConnect login stalled");
}

/// Exercise the same initial login that the desktop starts. No separate check,
/// process-local trust root or second submission of the password is involved.
#[tokio::test]
async fn t13_direct_connection_certificate_cancel_once_remember_and_rotation() {
    let setup = params(false);
    for protocol in [Protocol::ATrust, Protocol::EasyConnect] {
        let mut server = Gateway::with_certificate("internal-gateway.test", false).await;
        server.protocol = protocol;
        let mut profile = Profile::demo(false);
        profile.protocol = protocol;
        profile.gateway = format!("https://{}", server.socket.local_addr().unwrap());
        profile.username = "alex.z".into();
        let id = profile.id;
        let mut cfg = Settings {
            profiles: vec![profile],
            ..Default::default()
        };
        let engine = pagalink_core::Engine::new(&cfg)
            .unwrap()
            .with_certificate_prompts()
            .with_test_plugins(support::plugin_dir())
            .with_password_source(Arc::new(|_| panic!("unexpected password lookup")));
        let login = || engine.connect(id, Secret::new(SYNTHETIC_PASSWORD)).unwrap();
        let wait = async |session, pending| {
            loop {
                let state = engine.status(id).unwrap();
                assert_eq!(state.id, session);
                if !state.phase.active() || (pending && state.challenge.is_some()) {
                    return state;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        timeout(WAIT, async {
            let digest = server.fingerprint;
            let mut previous = None;
            for attempt in 0..4 {
                let session = login();
                if attempt < 3 {
                    server.reject_certificate().await;
                    let state = wait(session, true).await;
                    assert_eq!(state.phase, Phase::Waiting, "{:?}", state.error);
                    let challenge = state.challenge.unwrap();
                    let question = challenge.id;
                    let ChallengeKind::Certificate(cert) = &challenge.kind else {
                        panic!()
                    };
                    assert!(!state.authenticated && cert.applies_to(&cfg.profiles[0]));
                    assert_eq!(cert.sha256, digest);
                    assert_eq!(
                        engine.answer(session, question, Secret::new("confirmed")),
                        Err(Fault::Stale)
                    );
                    assert_eq!(
                        engine.decide_certificate(session, Uuid::new_v4(), digest, true),
                        Err(Fault::Stale)
                    );
                    let mut wrong = digest;
                    wrong[0] ^= 1;
                    assert_eq!(
                        engine.decide_certificate(session, question, wrong, true),
                        Err(Fault::Stale)
                    );
                    if let Some(old) = previous {
                        assert_eq!(
                            engine.decide_certificate(old, question, digest, true),
                            Err(Fault::Stale)
                        );
                    }
                    previous = Some(session);
                    assert!(
                        timeout(Duration::from_millis(50), server.socket.accept())
                            .await
                            .is_err()
                    );
                    let decision = engine
                        .decide_certificate(session, question, digest, attempt != 0)
                        .unwrap();
                    assert_eq!(
                        engine.decide_certificate(session, question, digest, true),
                        Err(Fault::Stale)
                    );
                    if attempt == 0 {
                        assert!(decision.is_none());
                        assert_eq!(wait(session, false).await.phase, Phase::Offline);
                        assert!(
                            timeout(Duration::from_millis(50), server.socket.accept())
                                .await
                                .is_err()
                        );
                        continue;
                    }
                    let approved = decision.unwrap();
                    assert_eq!(approved.certificate.as_ref(), Some(cert));
                    if attempt == 2 {
                        cfg.profiles[0] = approved;
                        engine.configure(&cfg).unwrap();
                    }
                }
                // Deliberately reject the single login to end the fixture at the
                // password step. The same worker must reach it after consent.
                let expected = if protocol == Protocol::EasyConnect {
                    server.ec_setup(&setup).await;
                    server
                        .ec_exchange(LOGIN, OK, "<Auth><ErrorCode>20004</ErrorCode></Auth>")
                        .await;
                    Fault::EasyCredentials
                } else {
                    server.exchange(CONFIG_PATH, OK, &LOGIN_CONFIG).await;
                    let body = server
                        .exchange(
                            PASSWORD_PATH,
                            REJECTED,
                            r#"{"message":"invalid login domain"}"#,
                        )
                        .await;
                    assert_eq!(
                        serde_json::from_slice::<Value>(&body).unwrap()["username"],
                        "alex.z"
                    );
                    Fault::AuthRejected(AuthProblem::Realm, None)
                };
                assert_eq!(wait(session, false).await.error, Some(expected));
            }
            // A switch after the dialog was populated must fail even if the new
            // certificate now matches the IP. Never offer a second click.
            cfg.profiles[0].certificate = None;
            engine.configure(&cfg).unwrap();
            let session = login();
            server.reject_certificate().await;
            let q = wait(session, true).await.challenge.unwrap();
            server.tls = Gateway::new().await.tls;
            engine
                .decide_certificate(session, q.id, digest, true)
                .unwrap();
            server.reject_certificate().await;
            let state = wait(session, true).await;
            assert!(state.challenge.is_none() && !state.authenticated);
            assert_eq!(state.error, Some(Fault::CertificateChanged));
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn t12_project_certificate_review_login_change_and_revocation_are_scoped() {
    let config = LOGIN_CONFIG.as_str();
    let setup = params(false);
    for protocol in [Protocol::ATrust, Protocol::EasyConnect] {
        let mut server = Gateway::with_certificate("internal-gateway.test", false).await;
        server.protocol = protocol;
        let mut p = Profile::demo(false);
        p.protocol = protocol;
        p.gateway = format!("https://{}", server.socket.local_addr().unwrap());
        p.username = "alex.z".into();
        let id = p.id;
        let mut other = p.clone();
        other.id = Uuid::new_v4();
        let second = other.id;
        let mut cfg = Settings {
            profiles: vec![p, other],
            ..Default::default()
        };
        // Real desktop/worker protocol. No ephemeral CA installed or injected.
        let engine = pagalink_core::Engine::new(&cfg)
            .unwrap()
            .with_test_plugins(support::plugin_dir())
            .with_password_source(Arc::new(|_| panic!("unexpected credential access")));
        timeout(WAIT, async {
            let (first, ()) = tokio::join!(engine.check_gateway(id), server.reject_certificate());
            let GatewayInfo::Untrusted(review) = first.unwrap() else {
                panic!("missing review")
            };
            assert!(review.applies_to(&cfg.profiles[0]));
            assert!(!review.applies_to(&cfg.profiles[1]));
            assert_eq!(review.sha256, server.fingerprint);
            assert!(!review.name_matches && review.not_after > now());
            assert!(engine.statuses().is_empty());
            assert!(
                timeout(Duration::from_millis(50), server.socket.accept())
                    .await
                    .is_err()
            );
            cfg.profiles[0].certificate = Some(review.clone());
            engine.configure(&cfg).unwrap();
            let (second_result, ()) =
                tokio::join!(engine.check_gateway(second), server.reject_certificate());
            assert!(
                matches!(second_result, Ok(GatewayInfo::Untrusted(cert)) if cert.profile == second)
            );
            let preview = async |server: &Gateway| {
                if protocol == Protocol::EasyConnect {
                    server.ec_setup(&setup).await;
                } else {
                    server.exchange_request(CONFIG_PATH, OK, config, true).await;
                }
            };
            let (checked, ()) = tokio::join!(engine.check_gateway(id), preview(&server));
            assert!(matches!(
                (protocol, &checked),
                (
                    Protocol::EasyConnect,
                    Ok(GatewayInfo::PasswordSetup { captcha: false })
                ) | (Protocol::ATrust, Ok(GatewayInfo::LoginMethods(_)))
            ));
            assert!(engine.statuses().is_empty());
            engine.connect(id, Secret::new(SYNTHETIC_PASSWORD)).unwrap();
            let expected = if protocol == Protocol::EasyConnect {
                server.ec_setup(&setup).await;
                server.ec_exchange(LOGIN, OK, DISCOVERED).await;
                server
                    .ec_exchange(CONFIG, OK, "<Conf><L3VPN/></Conf>")
                    .await;
                server
                    .ec_exchange(
                        RESOURCES,
                        OK,
                        r#"<Resource><Rc type="tcp" host="192.0.2.10" port="443"/></Resource>"#,
                    )
                    .await;
                let (tcp, _) = server.socket.accept().await.unwrap();
                let mut token = server.tls.accept(tcp).await.unwrap();
                let mut data = vec![0; 2048];
                let n = token.read(&mut data).await.unwrap();
                assert!(data[..n].starts_with(b"GET /por/conf.csp HTTP/1.1"));
                token
                    .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
                server.ec_exchange(LOGOUT, OK, "<Auth/>").await;
                Fault::EasyHttp(EasyStage::Token, 401)
            } else {
                server.exchange(CONFIG_PATH, OK, config).await;
                let body = server
                    .exchange(
                        PASSWORD_PATH,
                        REJECTED,
                        r#"{"message":"invalid login domain"}"#,
                    )
                    .await;
                assert_eq!(
                    serde_json::from_slice::<Value>(&body).unwrap()["username"],
                    "alex.z"
                );
                Fault::AuthRejected(AuthProblem::Realm, None)
            };
            loop {
                let state = engine.status(id).unwrap();
                if !state.phase.active() {
                    assert_eq!(state.error, Some(expected));
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // Same address, different leaf. No request or automatic replacement.
            let rotated = Gateway::new().await;
            server.tls = rotated.tls;
            let (changed, ()) = tokio::join!(engine.check_gateway(id), server.reject_certificate());
            assert_eq!(changed, Err(Fault::CertificateChanged));
            // A rotation between inspection and login must stop the actual
            // authentication path, even if the new certificate matches the IP.
            let login = engine.connect(id, Secret::new(SYNTHETIC_PASSWORD)).unwrap();
            server.reject_certificate().await;
            loop {
                let state = engine.status(id).unwrap();
                assert_eq!(state.id, login);
                if !state.phase.active() {
                    assert_eq!(state.phase, Phase::Failed);
                    assert_eq!(state.error, Some(Fault::CertificateChanged));
                    assert_eq!(state.attempts, 0);
                    assert!(!state.authenticated && state.snapshot.is_none());
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            cfg.profiles[0].certificate = None;
            engine.configure(&cfg).unwrap();
            assert!(engine.statuses().is_empty());
            let (revoked, ()) = tokio::join!(engine.check_gateway(id), server.reject_certificate());
            let Ok(GatewayInfo::Untrusted(cert)) = revoked else {
                panic!("expected a fresh issuer-only review")
            };
            assert!(cert.name_matches);
            assert_eq!(cert.sha256, rotated.fingerprint);
            assert_ne!(cert.sha256, review.sha256);
            cfg.profiles[0].certificate = Some(cert);
            engine.configure(&cfg).unwrap();
            let (rechecked, ()) = tokio::join!(engine.check_gateway(id), preview(&server));
            assert_eq!(rechecked.unwrap(), checked.unwrap());
            assert!(engine.statuses().is_empty());
        })
        .await
        .unwrap();
        engine.shutdown().await;
    }
}

#[tokio::test]
async fn t12_check_and_login_validate_ip_and_certificate_time() {
    for (name, expired, fault) in [
        ("wrong-host.test", false, Fault::CertificateName),
        ("127.0.0.1", true, Fault::CertificateTime),
    ] {
        let server = Gateway {
            protocol: Protocol::EasyConnect,
            ..Gateway::with_certificate(name, expired).await
        };
        assert_eq!(
            server.ec_check(server.reject_certificate()).await,
            Err(fault)
        );
        server
            .expect_failure("alex.z", "", fault, server.reject_certificate())
            .await;
    }
}

#[tokio::test]
async fn t02_check_uses_two_gets_on_the_configured_port_and_a_fresh_cookie_jar() {
    let server = Gateway::easy().await;
    for captcha in [false, true] {
        let cfg = params(captcha);
        assert_eq!(server.ec_check(server.ec_setup(&cfg)).await, Ok(captcha));
    }
}

#[tokio::test]
async fn t02_invalid_or_rejected_discovery_never_proceeds_to_password_setup() {
    let server = Gateway::easy().await;
    for (body, fault) in [
        ("not XML", Fault::EasyResponse(EasyStage::Discovery)),
        (
            "<html>private login page</html>",
            Fault::EasyResponse(EasyStage::Discovery),
        ),
        (
            "<Auth><ErrorCode>20040</ErrorCode></Auth>",
            Fault::EasyLocked,
        ),
        (
            "<Auth><ErrorCode>20048</ErrorCode></Auth>",
            Fault::EasySetupRejected(EasyStage::Discovery),
        ),
    ] {
        assert_eq!(
            server
                .ec_check(server.ec_exchange(DISCOVERY, OK, body))
                .await,
            Err(fault)
        );
        server
            .expect_failure("alex.z", "", fault, server.ec_exchange(DISCOVERY, OK, body))
            .await;
    }
}

#[tokio::test]
async fn t02_redirect_http_and_unusable_password_config_stop_before_credentials() {
    let server = Gateway::easy().await;
    let redirect = "302 Found\r\nLocation: /not-a-login";
    assert_eq!(
        server
            .ec_check(server.ec_exchange(DISCOVERY, redirect, "private"))
            .await,
        Err(Fault::EasyRedirect(EasyStage::Discovery, 302))
    );
    let deny = || async {
        server.ec_exchange(DISCOVERY, OK, DISCOVERED).await;
        server
            .ec_exchange(SETUP, "403 Forbidden", "private failure response")
            .await;
    };
    let denied = Fault::EasyHttp(EasyStage::PasswordConfig, 403);
    assert_eq!(server.ec_check(deny()).await, Err(denied));
    server.expect_failure("alex.z", "", denied, deny()).await;
    let cfg = params(false);
    for (invalid, fault) in [
        (
            "not xml".into(),
            Fault::EasyResponse(EasyStage::PasswordConfig),
        ),
        ("<Config/>".into(), Fault::EasyPasswordConfig),
        (
            cfg.replace("<Config>", "<Config><ErrorCode>20048</ErrorCode>"),
            Fault::EasySetupRejected(EasyStage::PasswordConfig),
        ),
        (cfg.replace("CHECK>0", "CHECK>1"), Fault::EasyPasswordConfig),
        (
            cfg.replacen("KEY>", "KEY>invalid", 1),
            Fault::EasyPasswordConfig,
        ),
    ] {
        assert_eq!(server.ec_check(server.ec_setup(&invalid)).await, Err(fault));
        server
            .expect_failure("alex.z", "", fault, server.ec_setup(&invalid))
            .await;
    }
}

#[tokio::test]
async fn t02_login_separates_password_denial_lockout_policy_and_http_errors_without_retry() {
    let server = Gateway::easy().await;
    let cfg = params(false);
    for (status, body, fault) in [
        (
            OK,
            "<Auth><ErrorCode>20004</ErrorCode></Auth>",
            Fault::EasyCredentials,
        ),
        (
            OK,
            "<Auth><ErrorCode>20020</ErrorCode></Auth>",
            Fault::EasyLocked,
        ),
        (
            OK,
            "<Auth><ErrorCode>20048</ErrorCode></Auth>",
            Fault::EasyPolicy,
        ),
        (
            OK,
            "<Auth><ErrorCode>20017</ErrorCode></Auth>",
            Fault::Unsupported,
        ),
        (
            OK,
            "<html>private</html>",
            Fault::EasyResponse(EasyStage::Password),
        ),
        (
            REJECTED,
            "private",
            Fault::EasyHttp(EasyStage::Password, 422),
        ),
    ] {
        server
            .expect_failure("alex.z", "", fault, async {
                server.ec_setup(&cfg).await;
                server.ec_exchange(LOGIN, status, body).await;
            })
            .await;
    }
}

#[tokio::test]
async fn t02_session_configuration_and_authorization_failures_log_out_before_exit() {
    let server = Gateway::easy().await;
    let cfg = params(false);
    for (config, resources, fault) in [
        ("<Conf/>", None, Fault::EasyNoLayer3),
        ("<html/>", None, Fault::EasyResponse(EasyStage::Session)),
        (
            "<Conf><L3VPN/></Conf>",
            Some(("403 Forbidden", "private")),
            Fault::EasyHttp(EasyStage::Resources, 403),
        ),
        (
            "<Conf><L3VPN/></Conf>",
            Some((OK, "invalid XML")),
            Fault::EasyResponse(EasyStage::Resources),
        ),
    ] {
        server
            .expect_failure("alex.z", "", fault, async {
                server.ec_setup(&cfg).await;
                server.ec_exchange(LOGIN, OK, DISCOVERED).await;
                server.ec_exchange(CONFIG, OK, config).await;
                if let Some((status, xml)) = resources {
                    server.ec_exchange(RESOURCES, status, xml).await;
                }
                server.ec_exchange(LOGOUT, OK, "<Auth/>").await;
            })
            .await;
    }
}

#[tokio::test]
async fn t02_verified_token_channel_preserves_custom_port_and_fails_closed() {
    let server = Gateway::easy().await;
    let cfg = params(false);
    for (resources, reply, expected) in [
        (
            "<Resource/>",
            "NOT-HTTP\r\n\r\n",
            Fault::EasyResponse(EasyStage::Token),
        ),
        (
            r#"<Resource><Route network="10.0.0.0/24"/></Resource>"#,
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n",
            Fault::EasyHttp(EasyStage::Token, 401),
        ),
        (
            r#"<Resource><Rc type="tcp" host="192.0.2.10" port="443"/></Resource>"#,
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbodyHTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
            Fault::EasyHttp(EasyStage::Token, 403),
        ),
    ] {
        server
            .expect_failure("alex.z", "", expected, async {
                server.ec_setup(&cfg).await;
                server.ec_exchange(LOGIN, OK, DISCOVERED).await;
                server
                    .ec_exchange(CONFIG, OK, "<Conf><L3VPN/></Conf>")
                    .await;
                server.ec_exchange(RESOURCES, OK, resources).await;
                let (tcp, peer) = server.socket.accept().await.unwrap();
                assert!(peer.ip().is_loopback());
                let mut reader = BufReader::new(server.tls.accept(tcp).await.unwrap().take(8192));
                for path in ["/por/conf.csp", "/por/rclist.csp"] {
                    let mut headers = String::new();
                    while !headers.ends_with("\r\n\r\n") {
                        assert_ne!(reader.read_line(&mut headers).await.unwrap(), 0);
                    }
                    assert!(headers.starts_with(&format!(
                        "GET {path} HTTP/1.1\r\nHost: {}\r\n",
                        server.socket.local_addr().unwrap()
                    )));
                    assert!(!headers.contains("alex.z") && !headers.contains(SYNTHETIC_PASSWORD));
                }
                // Stop before any data connection. An invalid response must lead to
                // logout, never another password submission or an online indication.
                reader
                    .get_mut()
                    .get_mut()
                    .write_all(reply.as_bytes())
                    .await
                    .unwrap();
                server.ec_exchange(LOGOUT, OK, "<Auth/>").await;
            })
            .await;
    }
}
