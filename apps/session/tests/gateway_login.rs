//! Exercise the actual aTrust and EasyConnect workers and inspect what the local HTTPS
//! peer receives. Only the spawned test child trusts this ephemeral certificate.
#[path = "gateway/atrust_sms.rs"]
mod atrust_sms;
#[path = "gateway/atrust_tcp.rs"]
mod atrust_tcp;
#[path = "gateway/atrust_terminal.rs"]
mod atrust_terminal;
#[path = "gateway/easyconnect.rs"]
mod easyconnect;
#[path = "gateway/returning.rs"]
mod returning;
mod support;
use pagalink_contracts::{wire::*, *};
use rsa::traits::PublicKeyParts;
use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    net::Ipv4Addr,
    process::Stdio,
    sync::{Arc, LazyLock},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    process::{Child, ChildStdin, ChildStdout, Command},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

const SYNTHETIC_PASSWORD: &str = "local-only-test-password";
const WAIT: Duration = Duration::from_secs(10);
static LOGIN_CONFIG: LazyLock<String> = LazyLock::new(|| {
    let local_key = rsa::RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 2048)
        .unwrap()
        .to_public_key();
    json!({"data":{
        "authServerInfoList":[{"loginDomain":"", "authType":"auth/psw"}],
        "isLogin":0, "pubKey":local_key.n().to_str_radix(16),
        "pubKeyExp":local_key.e().to_string(), "antiReplayRand":"test-nonce"
    }})
    .to_string()
});
const ACCEPTED: &str = r#"{"code":0,"data":{"ticket":"fixture-ticket"}}"#;
const RESOURCE_PATH: &str = "POST /controller/v1/user/clientResource";
const CONFIG_PATH: &str = "GET /passport/v1/public/authConfig";
const PASSWORD_PATH: &str = "POST /passport/v1/auth/psw";
const REJECTED: &str = "422 Unprocessable Content";

async fn send_gateway_reply(mut stream: impl tokio::io::AsyncWrite + Unpin, reply: &str) {
    stream.write_all(reply.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    // On Windows the client can close after reading Content-Length,
    // before the fixture finishes sending TLS close_notify.
    if let Err(error) = stream.shutdown().await {
        assert!(
            cfg!(windows) && error.kind() == std::io::ErrorKind::ConnectionReset,
            "fixture shutdown failed: {error}"
        );
    }
}

fn methods(list: Value) -> String {
    let mut config: Value = serde_json::from_str(&LOGIN_CONFIG).unwrap();
    config["data"]["authServerInfoList"] = list;
    config.to_string()
}

struct Gateway {
    protocol: Protocol,
    expected_terminal: Option<Uuid>,
    skip_node_certificate_check: bool,
    socket: TcpListener,
    tls: TlsAcceptor,
    certificate: tempfile::TempPath,
    fingerprint: [u8; 32],
}

impl Gateway {
    async fn new() -> Self {
        Self::with_certificate("127.0.0.1", false).await
    }

    async fn with_certificate(host: &str, expired: bool) -> Self {
        let mut params = rcgen::CertificateParams::new(vec![host.to_owned()]).unwrap();
        if expired {
            params.not_after = rcgen::date_time_ymd(2010, 1, 1);
        }
        Self::with_params(params).await
    }

    async fn with_params(params: rcgen::CertificateParams) -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let certificate = tempfile::NamedTempFile::new().unwrap().into_temp_path();
        std::fs::write(&certificate, cert.pem()).unwrap();
        #[expect(deprecated, reason = "same ring provider as the pinned client")]
        let provider = rustls::crypto::ring::default_provider();
        let tls = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
        Self {
            protocol: Protocol::ATrust,
            expected_terminal: None,
            skip_node_certificate_check: false,
            socket: TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap(),
            tls: TlsAcceptor::from(Arc::new(tls)),
            certificate,
            fingerprint: Sha256::digest(cert.der()).into(),
        }
    }

    async fn exchange(&self, path: &str, status: &str, response: &str) -> Vec<u8> {
        self.exchange_request(path, status, response, false).await
    }

    async fn exchange_request(
        &self,
        path: &str,
        status: &str,
        response: &str,
        preview: bool,
    ) -> Vec<u8> {
        self.exchange_cookie(path, status, response, preview, "")
            .await
    }

    async fn exchange_cookie(
        &self,
        path: &str,
        status: &str,
        response: &str,
        preview: bool,
        extra_cookie: &str,
    ) -> Vec<u8> {
        self.exchange_checked(path, status, response, preview, extra_cookie, None)
            .await
    }

    async fn exchange_checked(
        &self,
        path: &str,
        status: &str,
        response: &str,
        preview: bool,
        extra_cookie: &str,
        expected_cookies: Option<(bool, bool)>,
    ) -> Vec<u8> {
        let (tcp, peer) = timeout(Duration::from_secs(5), self.socket.accept())
            .await
            .unwrap_or_else(|_| panic!("missing fixture request for {path}"))
            .unwrap();
        assert!(peer.ip().is_loopback());
        let stream = self.tls.accept(tcp).await.unwrap();
        let mut reader = BufReader::new(stream.take(32768));
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert_eq!(line.split('?').next(), Some(path));
        assert!(!line.contains(SYNTHETIC_PASSWORD));
        // Model a case-sensitive control API, including the configuration
        // request made before any user/realm or password is involved.
        let query = line
            .split_once('?')
            .unwrap()
            .1
            .split_whitespace()
            .next()
            .unwrap();
        let values = |key: &str| {
            query
                .split('&')
                .filter_map(|pair| pair.split_once('='))
                .filter_map(|(k, v)| (k == key).then_some(v))
                .collect::<Vec<_>>()
        };
        let platform = match std::env::consts::OS {
            "macos" => "Mac",
            "windows" => "Windows",
            "linux" => "Linux",
            other => other,
        };
        let (status, response) = if values("platform") == [platform] {
            (status, response)
        } else {
            (
                REJECTED,
                r#"{"code":10000001,"message":"invalid_param in query"}"#,
            )
        };
        assert_eq!(values("clientType"), ["SDPClient"]);
        assert!(values("skipSecondaryAuth").is_empty());
        let custom_answer = path == atrust_sms::CUSTOM && values("action") == ["checkcustomcode"];
        if path == atrust_sms::SEND {
            assert_eq!(values("action"), ["sendsms"]);
            assert!(values("code").is_empty());
            if !values("authId").is_empty() {
                assert_eq!(values("authId"), ["sms-fixture"]);
                assert_eq!(values("isPrevEffect"), ["0"]);
                assert_eq!(values("taskId"), [""]);
            }
        } else if path == "POST /passport/v1/auth/sms" {
            assert_eq!(values("action"), ["checkcode"]);
        } else if path == atrust_sms::CUSTOM {
            assert!(matches!(
                values("action").as_slice(),
                ["sendcustomsms"] | ["checkcustomcode"]
            ));
        }
        if preview {
            assert_eq!(values("needTicket"), ["1"]);
            assert!(values("mod").is_empty());
        }
        if path == CONFIG_PATH {
            for field in ["username", "password", "alex.z", "loginDomain", "ticket="] {
                assert!(!line.contains(field));
            }
        }
        let mut size = 0;
        let mut session_cookie = false;
        let mut recognition = false;
        let mut checked_env = false;
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            if preview {
                let header = line.to_ascii_lowercase();
                assert!(!header.starts_with("authorization:"));
                assert!(!header.starts_with("cookie:"));
                assert!(!header.contains("alex.z") && !header.contains(SYNTHETIC_PASSWORD));
            }
            if let Some(len) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                size = len.trim().parse::<usize>().unwrap();
            }
            if path == PASSWORD_PATH
                && let Some(device) = self.expected_terminal
                && let Some((header, value)) = line.split_once(':')
                && header.eq_ignore_ascii_case("x-sdp-env")
            {
                use base64::Engine as _;
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(value.trim())
                    .unwrap();
                assert_eq!(
                    serde_json::from_slice::<Value>(&raw).unwrap()["deviceId"],
                    device.simple().to_string()
                );
                assert!(!checked_env);
                checked_env = true;
            }
            if line.to_ascii_lowercase().starts_with("cookie:") {
                session_cookie |= line.contains("sid=local-session");
                recognition |= line.contains("fixture-device=scoped");
            }
        }
        if let Some(expected) = expected_cookies {
            assert_eq!((session_cookie, recognition), expected);
        }
        if path == RESOURCE_PATH {
            assert!(session_cookie, "resource request lost the test session");
        }
        assert!(size < 16384);
        let mut body = vec![0; size];
        reader.read_exact(&mut body).await.unwrap();
        if path == PASSWORD_PATH {
            assert!(self.expected_terminal.is_none() || checked_env);
            let answer: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(answer["skipSecondaryAuth"], "1");
            assert_eq!(answer["rememberPwd"], "0");
        } else if !custom_answer && path != "POST /passport/v1/auth/sms" {
            assert!(!String::from_utf8_lossy(&body).contains("skipSecondaryAuth"));
        }
        let stream = reader.into_inner().into_inner();
        let cookie = if response == ACCEPTED {
            "Set-Cookie: sid=local-session; Path=/; Secure; HttpOnly\r\n"
        } else {
            ""
        };
        let reply = format!(
            "HTTP/1.1 {status}\r\n{cookie}{extra_cookie}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
            response.len()
        );
        send_gateway_reply(stream, &reply).await;
        body
    }

    async fn login(
        &self,
        username: &str,
        realm: &str,
        config: (&str, &str),
        password_step: Option<(&str, &str)>,
        expected: Fault,
    ) {
        self.expect_failure(username, realm, expected, async {
            let body = self
                .exchange("GET /passport/v1/public/authConfig", config.0, config.1)
                .await;
            assert!(body.is_empty());
            if let Some((name, reply)) = password_step {
                let body = self
                    .exchange("POST /passport/v1/auth/psw", "200 OK", reply)
                    .await;
                let data: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(data["username"], name);
                assert_ne!(data["username"], "pagalink");
                assert!(!data["password"].as_str().unwrap().is_empty());
                assert!(!data.to_string().contains(SYNTHETIC_PASSWORD));
            }
        })
        .await;
    }

    async fn start(
        &self,
        username: &str,
        realm: &str,
    ) -> (SessionId, Child, ChildStdin, ChildStdout) {
        self.start_login(username, realm, None, None).await
    }
    async fn start_login(
        &self,
        username: &str,
        realm: &str,
        automatic: Option<Uuid>,
        resume: Option<Secret>,
    ) -> (SessionId, Child, ChildStdin, ChildStdout) {
        let profile = Profile {
            id: automatic.unwrap_or_else(Uuid::new_v4),
            alias: "test".into(),
            protocol: self.protocol,
            gateway: format!("https://{}", self.socket.local_addr().unwrap()),
            username: username.into(),
            realm: realm.into(),
            realm_selected: false,
            demo_mfa: false,
            auto_connect: automatic.is_some(),
            certificate: None,
            node_certificates: vec![],
            device_id: automatic.map(|_| Uuid::from_u128(0xBEEF)),
            skip_node_certificate_check: self.skip_node_certificate_check,
            options: Default::default(),
        };
        let id = SessionId {
            profile: profile.id,
            boot: Uuid::new_v4(),
            generation: 1,
        };
        let (session, mut input, output) = self.child(id).await;
        for msg in [
            Message::Init(profile),
            match resume {
                Some(material) => Message::ResumeLogin {
                    material,
                    password: Secret::new(""),
                    review: false,
                },
                None => Message::Authenticate(Secret::new(SYNTHETIC_PASSWORD)),
            },
        ] {
            Frame::new(id, msg).write(&mut input).await.unwrap();
        }
        (id, session, input, output)
    }

    async fn child(&self, id: SessionId) -> (Child, ChildStdin, ChildStdout) {
        let mut session =
            Command::new(support::plugin_dir().join(self.protocol.plugin().executable()))
                .env("NO_PROXY", "*")
                .env("no_proxy", "*")
                .env("SSL_CERT_FILE", &self.certificate)
                .env_remove("SSL_CERT_DIR")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
        let mut input = session.stdin.take().unwrap();
        let mut output = session.stdout.take().unwrap();
        support::identify(id, self.protocol, &mut input, &mut output).await;
        (session, input, output)
    }

    async fn check_gateway(
        &self,
        protocol: Protocol,
        serve: impl Future<Output = ()>,
    ) -> (SessionId, Message) {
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
                protocol,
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
        (id, reply)
    }

    async fn preview(&self, status: &str, response: &str) -> Result<LoginMethods> {
        let check = self.check_gateway(Protocol::ATrust, async {
            assert!(
                self.exchange_request(CONFIG_PATH, status, response, true)
                    .await
                    .is_empty()
            );
        });
        let (_, reply) = timeout(WAIT, check)
            .await
            .expect("preview must finish without a second request");
        match reply {
            Message::GatewayInfo(GatewayInfo::LoginMethods(list)) => Ok(list),
            Message::Failure(fault) => Err(fault),
            _ => panic!("preview may not start a login or tunnel"),
        }
    }

    async fn expect_failure(
        &self,
        username: &str,
        realm: &str,
        expected: Fault,
        serve: impl Future<Output = ()>,
    ) {
        timeout(WAIT, async {
            let (id, mut session, _input, mut output) = self.start(username, realm).await;
            serve.await;
            let mut failure = None;
            loop {
                let frame = Frame::read(&mut output).await.unwrap();
                assert_eq!(frame.session, id);
                match frame.msg {
                    Message::Phase(Phase::Authenticating) => {}
                    Message::Phase(Phase::Preparing)
                        if self.protocol == Protocol::EasyConnect
                            && matches!(
                                expected,
                                Fault::EasyTunnel
                                    | Fault::EasyResponse(EasyStage::Resources | EasyStage::Token)
                                    | Fault::EasyHttp(EasyStage::Resources | EasyStage::Token, _)
                            ) => {}
                    Message::Failure(e) => assert!(failure.replace(e).is_none()),
                    Message::Stopped => break,
                    _ => panic!("a rejected login cannot issue a session or start a tunnel"),
                }
            }
            assert_eq!(failure, Some(expected));
            assert!(!session.wait().await.unwrap().success());
        })
        .await
        .expect("local gateway exchange timed out");
    }
}

#[tokio::test]
async fn t02_preview_accepts_the_platform_name_required_by_the_desktop_api() {
    let server = Gateway::new().await;
    let response = r#"{"data":{"authServerInfoList":[{"authType":"auth/psw","authName":"员工登录","loginDomain":"staff"}]}}"#;
    let methods = server.preview("200 OK", response).await;
    assert_eq!(
        methods,
        Ok(LoginMethods {
            passwords: vec![LoginRealm {
                name: "员工登录".into(),
                domain: "staff".into()
            }],
            other: vec![],
        })
    );
}

#[tokio::test]
async fn t02_preview_reads_display_names_and_domains_without_authentication_or_following_urls() {
    let server = Gateway::new().await;
    let data = json!({"data":{
        "authServerInfoList":[
          {"authType":"auth/cas","authName":"企业门户","loginUrl":"https://127.0.0.1:1/?secret=do-not-forward"},
          {"authType":"auth/psw","loginDomain":"staff"},
          {"authType":"auth/psw","authName":"员工统一认证","loginDomain":"staff"},
          {"authType":"auth/psw","authName":"本地密码认证","loginDomain":""}
        ],
        "csrfToken":"private-token", "ticket":"private-ticket"
    }});
    let list = server.preview("200 OK", &data.to_string()).await.unwrap();
    assert_eq!(
        list,
        LoginMethods {
            passwords: vec![
                LoginRealm {
                    name: "员工统一认证".into(),
                    domain: "staff".into()
                },
                LoginRealm {
                    name: "本地密码认证".into(),
                    domain: String::new()
                },
            ],
            other: vec!["企业门户".into()],
        }
    );
    let external =
        r#"{"data":{"authServerInfoList":[{"authType":"auth/cas","authName":"统一登录"}]}}"#;
    let list = server.preview("200 OK", external).await.unwrap();
    assert!(list.passwords.is_empty());
    assert_eq!(list.other, ["统一登录"]);
    let empty = r#"{"data":{"authServerInfoList":[]}}"#;
    assert_eq!(
        server.preview("200 OK", empty).await,
        Ok(LoginMethods::default())
    );
}

#[tokio::test]
async fn t12_preview_rejects_unsafe_or_ambiguous_fields_and_identifies_config_failures() {
    let server = Gateway::new().await;
    for invalid in [
        json!([{"authType":"auth/psw"}]),
        json!([{"authType":"auth/psw","loginDomain":"a@b"}]),
        json!([{"authType":"auth/cas","authName":"bad\u{202e}label"}]),
        json!([{"authType":"auth/cas","authName":"https://example.test/?token=x"}]),
        json!(vec![
            json!({"authType":"auth/cas"});
            LoginRealm::MAX_CHOICES + 1
        ]),
    ] {
        let config = json!({"data":{"authServerInfoList":invalid}});
        assert_eq!(
            server.preview("200 OK", &config.to_string()).await,
            Err(Fault::AuthConfig)
        );
    }
    assert_eq!(
        server
            .preview(REJECTED, r#"{"code":70000001,"message":"unused"}"#)
            .await,
        Err(Fault::AuthRejected(
            AuthProblem::Configuration,
            Some(70000001)
        ))
    );
    assert_eq!(
        server.preview("302 Found", "").await,
        Err(Fault::AuthRedirect(302))
    );
}

#[tokio::test]
async fn t02_preview_through_the_manager_never_reads_a_password_or_alters_session_state() {
    let portal = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut cfg = Settings::default();
    let mut profile = Profile::demo(false);
    profile.protocol = Protocol::ATrust;
    profile.gateway = format!("http://{}", portal.local_addr().unwrap());
    profile.username = "alex.z".into();
    let id = profile.id;
    cfg.profiles.push(profile);
    let engine = pagalink_core::Engine::new(&cfg)
        .unwrap()
        .with_test_plugins(support::plugin_dir())
        .with_password_source(Arc::new(|_| panic!("unexpected credential access")));
    let serve = || async {
        let (stream, _) = portal.accept().await.unwrap();
        let mut socket = BufReader::new(stream.take(8192));
        let mut request = String::new();
        while !request.ends_with("\r\n\r\n") {
            assert_ne!(socket.read_line(&mut request).await.unwrap(), 0);
        }
        assert!(request.starts_with("GET / HTTP/1.1\r\n"));
        for word in ["alex.z", "authorization:", "cookie:", "password"] {
            assert!(!request.to_ascii_lowercase().contains(word));
        }
        socket
            .get_mut()
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    };
    for protocol in [Protocol::ATrust, Protocol::EasyConnect] {
        cfg.profiles[0].protocol = protocol;
        engine.configure(&cfg).unwrap();
        let (reply, ()) = timeout(WAIT, async {
            tokio::join!(engine.check_gateway(id), serve())
        })
        .await
        .unwrap();
        assert_eq!(reply, Err(Fault::GatewayUpgrade));
        assert!(engine.statuses().is_empty());
    }
    engine.shutdown().await;
    assert_eq!(engine.check_gateway(id).await, Err(Fault::Cancelled));
}

#[tokio::test]
async fn t12_atrust_checks_the_host_and_validity_even_for_a_trusted_test_issuer() {
    for (host, expired, fault) in [
        ("wrong-host.test", false, Fault::CertificateName),
        ("127.0.0.1", true, Fault::CertificateTime),
    ] {
        let mut gateway = Gateway::with_certificate(host, expired).await;
        for skip in [false, true] {
            gateway.skip_node_certificate_check = skip;
            gateway
                .expect_failure("alex.z", "", fault, async {
                    let (tcp, peer) = gateway.socket.accept().await.unwrap();
                    assert!(peer.ip().is_loopback());
                    assert!(gateway.tls.accept(tcp).await.is_err());
                })
                .await;
        }
    }
}

#[tokio::test]
async fn t02_atrust_sends_configured_login_to_https_not_the_local_proxy_name() {
    let gateway = Gateway::new().await;
    let config = LOGIN_CONFIG.as_str();
    let rejected = r#"{"code":1,"message":"synthetic refusal"}"#;
    for (username, realm, name) in [
        ("alex.z", "", "alex.z"),
        ("alex.z", "dept", "alex.z@dept"),
        ("alex.z@dept", "dept", "alex.z@dept"),
        ("alex.z@example.org", "", "alex.z@example.org"),
    ] {
        gateway
            .login(
                username,
                realm,
                ("200 OK", config),
                Some((name, rejected)),
                Fault::Authentication,
            )
            .await;
    }
    gateway
        .login(
            "alex.z",
            "",
            ("200 OK", config),
            Some(("alex.z", "<html>login</html>")),
            Fault::AuthResponse,
        )
        .await;
}

#[tokio::test]
async fn atrust_password_and_graphic_answers_request_terminal_trust() {
    let gateway = Gateway::new().await;
    let config = LOGIN_CONFIG.as_str();
    for graphic in [false, true] {
        timeout(WAIT, async {
            let profile = Profile {
                alias: "test".into(),
                protocol: Protocol::ATrust,
                username: "employee".into(),
                gateway: format!("https://{}", gateway.socket.local_addr().unwrap()),
                device_id: Some(Uuid::from_u128(0xBEEF)),
                auto_connect: true,
                ..Profile::demo(false)
            };
            let (id, child, mut input, mut output) =
                gateway.start_login("employee", "", Some(profile.id), None).await;
            gateway.exchange(CONFIG_PATH, "200 OK", config).await;
            if graphic {
                let q = gateway.captcha(&mut output, id).await;
                Frame::new(id, Message::Answer { id:q.id, value:Secret::new("fixture-text") })
                    .write(&mut input).await.unwrap();
                gateway.exchange(CONFIG_PATH, "200 OK", config).await;
            }
            let body = gateway.exchange_cookie(
                PASSWORD_PATH, "200 OK", ACCEPTED, false,
                "Set-Cookie: fixture-device=scoped; Secure; Path=/passport; HttpOnly; Max-Age=300\r\n",
            ).await;
            let payload: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(payload["graphCheckCode"].as_str(), graphic.then_some("fixture-text"));
            gateway.exchange("POST /controller/v1/public/reportEnv", "200 OK", r#"{"code":0}"#).await;
            gateway.exchange("GET /passport/v1/auth/authCheck", "200 OK", r#"{"code":0,"data":{}}"#).await;
            let saved = finish_terminal_login(&gateway, id, child, input, output, LoginPath::Password).await;
            assert!(!saved.expose().contains("fixture-text"));
            retry_terminal_login(&gateway, &profile, saved).await;
        }).await.expect("local password login test timed out");
    }
}

#[tokio::test]
async fn atrust_terminal_replies_are_distinct_from_success_and_sms_dispatch() {
    LazyLock::force(&LOGIN_CONFIG);
    for (status, code, issue) in [
        ("403 Forbidden", 75_500_311, AuthProblem::TerminalLimit),
        (REJECTED, 75_500_312, AuthProblem::TerminalInUse),
        (REJECTED, 75_500_500, AuthProblem::TerminalRequired),
        ("200 OK", 75_500_501, AuthProblem::TerminalPending),
        (REJECTED, 75_500_502, AuthProblem::TerminalReport),
        ("200 OK", 75_500_503, AuthProblem::TerminalClient),
        ("200 OK", 75_500_505, AuthProblem::TerminalApproved),
    ] {
        let gw = Gateway::new().await;
        gw.expect_failure(
            "employee",
            "",
            Fault::AuthRejected(issue, Some(code)),
            async {
                gw.exchange(CONFIG_PATH, "200 OK", &LOGIN_CONFIG).await;
                let reply =
                    json!({"code":code.to_string(),"message":"private-fixture","data":null});
                gw.exchange(PASSWORD_PATH, status, &reply.to_string()).await;
            },
        )
        .await;
        assert!(
            timeout(Duration::from_millis(15), gw.socket.accept())
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn atrust_sms_requests_terminal_trust_but_approval_is_not_login() {
    let gateway = Gateway::new().await;
    let config = LOGIN_CONFIG.as_str();
    let profile = Profile {
        alias: "test".into(),
        protocol: Protocol::ATrust,
        username: "employee".into(),
        gateway: format!("https://{}", gateway.socket.local_addr().unwrap()),
        device_id: Some(Uuid::new_v4()),
        auto_connect: true,
        ..Profile::demo(false)
    };
    timeout(WAIT, async {
        for (status, code, issue) in [
            (REJECTED, 75_500_500, Some(AuthProblem::TerminalRequired)),
            ("200 OK", 75_500_501, Some(AuthProblem::TerminalPending)),
            ("200 OK", 75_500_505, Some(AuthProblem::TerminalApproved)),
            ("200 OK", 0, None),
        ] {
            let id = SessionId {
                profile: profile.id,
                boot: Uuid::new_v4(),
                generation: 1,
            };
            let (mut child, mut input, mut output) = gateway.child(id).await;
            for msg in [
                Message::Init(profile.clone()),
                Message::Authenticate(Secret::new(SYNTHETIC_PASSWORD)),
            ] {
                Frame::new(id, msg).write(&mut input).await.unwrap();
            }
            gateway.exchange(CONFIG_PATH, "200 OK", config).await;
            gateway.exchange(PASSWORD_PATH, "200 OK", ACCEPTED).await;
            let report = gateway
                .exchange(
                    "POST /controller/v1/public/reportEnv",
                    "200 OK",
                    r#"{"code":0,"message":"ok"}"#,
                )
                .await;
            let report: Value = serde_json::from_slice(&report).unwrap();
            assert_eq!(
                report["deviceId"],
                profile.terminal_id().simple().to_string()
            );
            gateway
                .exchange(
                    "GET /passport/v1/auth/authCheck",
                    "200 OK",
                    r#"{"code":0,"data":{"nextService":"auth/customSms"}}"#,
                )
                .await;
            let sms = "POST /passport/v1/auth/customSms";
            atrust_sms::approve(&gateway, id, &mut input, &mut output).await;
            let send = gateway
                .exchange(sms, "200 OK", r#"{"code":0,"data":{}}"#)
                .await;
            assert_eq!(serde_json::from_slice::<Value>(&send).unwrap(),
                       json!({"isPrevEffect":"0","taskId":""}));
            let challenge = loop {
                match Frame::read(&mut output).await.unwrap().msg {
                    Message::Phase(Phase::Authenticating) => (),
                    Message::Challenge(q) if matches!(q.kind, ChallengeKind::ATrustSms {
                        custom: true, previous: false, status: 200,
                    }) => break q,
                    _ => panic!("gateway challenge was not honored"),
                }
            };
            Frame::new(
                id,
                Message::Answer {
                    id: challenge.id,
                    value: Secret::new("123456"),
                },
            )
            .write(&mut input)
            .await
            .unwrap();
            let reply = if issue.is_none() {
                json!({"code":0,"data":{}}).to_string()
            } else {
                json!({"code":code,"data":null,"message":"fixture-only"}).to_string()
            };
            let body = gateway
                .exchange_cookie(sms, status, &reply, false,
                    "Set-Cookie: fixture-device=scoped; Secure; Path=/passport; HttpOnly; Max-Age=300\r\n")
                .await;
            let body: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["customCode"], "123456");
            assert_eq!(body["skipSecondaryAuth"], "1");
            let Some(issue) = issue else {
                let saved = finish_terminal_login(&gateway, id, child, input, output, LoginPath::SmsVerified).await;
                retry_terminal_login(&gateway, &profile, saved).await;
                continue;
            };
            loop {
                match Frame::read(&mut output).await.unwrap().msg {
                    Message::Phase(Phase::Authenticating) => (),
                    Message::Failure(fault) => {
                        assert_eq!(fault, Fault::AuthRejected(issue, Some(code)));
                        break;
                    }
                    _ => panic!("terminal response must not grant access"),
                }
            }
            assert!(matches!(
                Frame::read(&mut output).await.unwrap().msg,
                Message::Stopped
            ));
            assert!(!child.wait().await.unwrap().success());
        }
    })
    .await
    .expect("local terminal flow timed out");
}

async fn finish_terminal_login(
    gateway: &Gateway,
    id: SessionId,
    mut child: Child,
    mut input: ChildStdin,
    mut output: ChildStdout,
    path: LoginPath,
) -> Secret {
    gateway
        .exchange_checked(
            "GET /passport/v1/user/onlineInfo",
            "200 OK",
            r#"{"data":{"username":"employee"}}"#,
            false,
            "",
            Some((true, true)),
        )
        .await;
    gateway
        .exchange_checked(
            RESOURCE_PATH,
            "200 OK",
            r#"{"data":{"appList":{"data":{"appInfo":[]}}}}"#,
            false,
            "",
            Some((true, false)),
        )
        .await;
    let saved = loop {
        match Frame::read(&mut output).await.unwrap().msg {
            Message::Phase(_) => (),
            Message::Publish(_, Some(material), Some(actual)) => {
                assert_eq!(path, actual);
                assert!(!material.expose().contains(SYNTHETIC_PASSWORD));
                assert!(!material.expose().contains("customCode"));
                break material;
            }
            _ => panic!("unexpected challenge or login failure"),
        }
    };
    Frame::new(id, Message::Stop)
        .write(&mut input)
        .await
        .unwrap();
    assert!(matches!(
        Frame::read(&mut output).await.unwrap().msg,
        Message::Stopped
    ));
    assert!(child.wait().await.unwrap().success());
    saved
}

async fn retry_terminal_login(gateway: &Gateway, profile: &Profile, saved: Secret) {
    // These attempts create a fresh process each time. A profile mismatch or
    // policy rejection must never silently fall back to a password submission.
    for case in ["realm", "device", "denied", "expired"] {
        let mut cfg = profile.clone();
        if case == "realm" {
            cfg.realm = "other".into();
        }
        if case == "device" {
            cfg.device_id = Some(Uuid::new_v4());
        }
        let id = SessionId {
            profile: cfg.id,
            boot: Uuid::new_v4(),
            generation: 2,
        };
        let (mut child, mut input, mut output) = gateway.child(id).await;
        for msg in [
            Message::Init(cfg),
            Message::ResumeLogin {
                material: Secret::new(saved.expose()),
                password: Secret::new(SYNTHETIC_PASSWORD),
                review: false,
            },
        ] {
            Frame::new(id, msg).write(&mut input).await.unwrap();
        }
        if case == "expired" {
            gateway
                .exchange_checked(
                    CONFIG_PATH,
                    "401 Unauthorized",
                    "{}",
                    false,
                    "",
                    Some((true, true)),
                )
                .await;
            loop {
                match Frame::read(&mut output).await.unwrap().msg {
                    Message::Phase(Phase::Authenticating) => (),
                    Message::SessionExpired(Some(device)) => {
                        assert!(device.expose().contains("fixture-device"));
                        assert!(!device.expose().contains("local-session"));
                        break;
                    }
                    _ => panic!("expiry must retire the session before password fallback"),
                }
            }
            gateway
                .exchange_checked(
                    CONFIG_PATH,
                    "200 OK",
                    &LOGIN_CONFIG,
                    false,
                    "",
                    Some((false, true)),
                )
                .await;
            gateway
                .exchange_checked(
                    PASSWORD_PATH,
                    "200 OK",
                    ACCEPTED,
                    false,
                    "",
                    Some((false, true)),
                )
                .await;
            let report = gateway
                .exchange(
                    "POST /controller/v1/public/reportEnv",
                    "200 OK",
                    r#"{"code":0}"#,
                )
                .await;
            assert_eq!(
                serde_json::from_slice::<Value>(&report).unwrap()["deviceId"],
                profile.terminal_id().simple().to_string()
            );
            // Only the test gateway chooses to stop asking for a second factor.
            gateway
                .exchange(
                    "GET /passport/v1/auth/authCheck",
                    "200 OK",
                    r#"{"code":0,"data":{}}"#,
                )
                .await;
            finish_terminal_login(gateway, id, child, input, output, LoginPath::Password).await;
            continue;
        }
        let expect = if case == "denied" {
            gateway.exchange(CONFIG_PATH, "403 Forbidden", "{}").await;
            Fault::AuthHttp(403)
        } else {
            Fault::Reauthenticate
        };
        loop {
            match Frame::read(&mut output).await.unwrap().msg {
                Message::Phase(_) => (),
                Message::Failure(error) => {
                    assert_eq!(error, expect);
                    break;
                }
                _ => panic!("mismatched or denied login accepted"),
            }
        }
        assert!(matches!(
            Frame::read(&mut output).await.unwrap().msg,
            Message::Stopped
        ));
        assert!(!child.wait().await.unwrap().success());
    }
}

#[tokio::test]
async fn t02_atrust_can_publish_and_refresh_local_grants_after_login() {
    let gateway = Gateway::new().await;
    let config = LOGIN_CONFIG.as_str();
    let mut resumed: Value = serde_json::from_str(config).unwrap();
    resumed["data"]["isLogin"] = 1.into();
    let resumed = resumed.to_string();
    let grants = |port: u16| {
        json!({"data":{"appList":{"data":{
            "appInfo":[{"apps":[{"id":"db","nodeGroupId":"n","addressList":[
                {"protocol":"tcp","port":port.to_string(),"host":"db.corp.test"}
            ]}]}],
            "config":{"nodeGroupConf":{
                "majorNodeGroup":{"id":"n"},
                "nodeGroupList":[{"id":"n","addressInfo":[{"type":"wan","address":"127.0.0.1"}]}]
            }}
        }}}})
        .to_string()
    };
    timeout(WAIT, async {
        let profile = Uuid::new_v4();
        let mut saved = None;
        let (id, mut child, mut input, mut output) = gateway.start_login("alex.z", "", Some(profile), None).await;
        for (path, reply) in [
            ("GET /passport/v1/public/authConfig", config),
            ("POST /passport/v1/auth/psw", ACCEPTED),
            ("POST /controller/v1/public/reportEnv", r#"{"code":0,"message":"ok"}"#),
            ("GET /passport/v1/auth/authCheck", r#"{"code":0,"data":{}}"#),
            ("GET /passport/v1/user/onlineInfo", r#"{"data":{"username":"alex.z"}}"#),
        ] {
            let body = gateway.exchange(path, "200 OK", reply).await;
            if reply == ACCEPTED {
                let data: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(data["username"], "alex.z");
            } else if path.contains("reportEnv") {
                let data: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(data["deviceId"], Uuid::from_u128(0xBEEF).simple().to_string());
                assert_eq!(data["deviceId"], data["env"]["endpoint"]["device_id"]);
            }
        }
        // Exercise the real adapter and IPC only. Never issue OpenTcp or
        // resolve the fictitious business name on the host.
        for (epoch, allowed, denied) in [(0, 0, 5432), (1, 5432, 15432), (2, 0, 5432), (3, 15432, 5432)] {
            if epoch > 0 {
                Frame::new(id, Message::Refresh(epoch)).write(&mut input).await.unwrap();
                gateway.exchange("GET /passport/v1/public/authConfig", "200 OK", &resumed).await;
            }
            let response = if allowed == 0 { r#"{"data":{"appList":{"data":{"appInfo":[]}}}}"#.to_owned() } else { grants(allowed) };
            if epoch == 2 {
                gateway.exchange_cookie(RESOURCE_PATH, "200 OK", &response, false, "Set-Cookie: sid=local-session-rotated; Secure; Path=/; HttpOnly\r\n").await;
            } else {
                gateway.exchange(RESOURCE_PATH, "200 OK", &response).await;
            }
            if epoch == 0 {
                for step in [Phase::Authenticating, Phase::Preparing] {
                    assert!(matches!(Frame::read(&mut output).await.unwrap().msg, Message::Phase(phase) if phase==step));
                }
            }
            let frame = Frame::read(&mut output).await.unwrap();
            assert_eq!(frame.session, id);
            let Message::Publish(snapshot, update, Some(LoginPath::Password)) = frame.msg else {
                panic!("expected initial or refreshed authorization");
            };
            assert!(update.is_some());
            if let Some(secret)=update {
                assert!(!secret.expose().contains(SYNTHETIC_PASSWORD));
                assert_eq!(secret.expose().contains("local-session-rotated"),epoch>=2);
                saved = Some(secret);
            }
            assert_eq!(snapshot.revision, epoch+1);
            assert_eq!(snapshot.refresh_epoch, epoch);
            snapshot.validate().unwrap();
            assert_eq!(snapshot.resources.len(), usize::from(allowed != 0));
            if allowed != 0 {assert!(snapshot.allows(&Target::new("db.corp.test", allowed).unwrap()));}
            assert!(!snapshot.allows(&Target::new("db.corp.test", denied).unwrap()));
        }
        Frame::new(id, Message::Stop).write(&mut input).await.unwrap();
        assert!(matches!(Frame::read(&mut output).await.unwrap().msg, Message::Stopped));
        assert!(child.wait().await.unwrap().success());
        // A new process, no password. The gateway has to confirm the existing
        // account and return current resources before a new snapshot is issued.
        let (id, mut child, mut input, mut output) = gateway.start_login("alex.z", "", Some(profile), saved).await;
        gateway.exchange(CONFIG_PATH,"200 OK",r#"{"data":{"isLogin":1}}"#).await;
        gateway.exchange("GET /passport/v1/user/onlineInfo","200 OK",r#"{"data":{"username":"alex.z"}}"#).await;
        gateway.exchange(RESOURCE_PATH,"200 OK",&grants(443)).await;
        let rotated = loop {
            match Frame::read(&mut output).await.unwrap().msg {
                Message::Phase(_) => (),
                Message::Publish(snapshot, secret, Some(LoginPath::Restored)) => {
                    assert!(secret.as_ref().is_some_and(|s| s.expose().contains("local-session-rotated")));
                    assert!(snapshot.allows(&Target::new("db.corp.test",443).unwrap()));
                    break secret;
                }
                _ => panic!("a still-valid local session required a second login"),
            }
        };
        Frame::new(id,Message::Stop).write(&mut input).await.unwrap();
        assert!(matches!(Frame::read(&mut output).await.unwrap().msg, Message::Stopped));
        assert!(child.wait().await.unwrap().success());
        assert!(rotated.is_some());
        let (_, mut child, _input, mut output) = gateway.start_login("alex.z", "", Some(profile), rotated).await;
        gateway.exchange(CONFIG_PATH,"200 OK",config).await;
        let mut retired = false;
        loop {
            match Frame::read(&mut output).await.unwrap().msg {
                Message::Phase(_) => (),
                Message::SessionExpired(_) => retired = true,
                Message::Failure(Fault::PasswordRequired) if retired => break,
                _ => panic!("expired session should require fresh authentication"),
            }
        }
        assert!(!child.wait().await.unwrap().success());
    }).await.expect("local aTrust authorization timed out");
}

#[tokio::test]
async fn t02_atrust_uses_only_the_unique_password_domain_without_retrying_credentials() {
    let server = Gateway::new().await;
    let config = methods(json!([
        {"loginDomain":"sso","authType":"auth/cas"},
        {"loginDomain":"Staff","authType":"auth/psw","authName":"员工账号"},
        {"loginDomain":"Staff","authType":"auth/psw"}
    ]));
    let denied = r#"{"code":1,"message":"denied"}"#;
    for (username, realm, name) in [
        ("alex.z", "", "alex.z@Staff"),
        ("alex.z", "custom", "alex.z@custom"),
        ("alex.z@Staff", "", "alex.z@Staff"),
        ("alex.z@example.org", "", "alex.z@example.org"),
    ] {
        server
            .login(
                username,
                realm,
                ("200 OK", &config),
                Some((name, denied)),
                Fault::Authentication,
            )
            .await;
    }
    let sso = methods(json!([{"loginDomain":"other","authType":"auth/cas"}]));
    server
        .login(
            "alex.z",
            "",
            ("200 OK", &sso),
            None,
            Fault::NoPasswordMethod,
        )
        .await;
    let bad = methods(json!([{"loginDomain":"a@b","authType":"auth/psw"}]));
    server
        .login("alex.z", "", ("200 OK", &bad), None, Fault::AuthConfig)
        .await;
}

#[tokio::test]
async fn t02_atrust_selected_local_method_and_one_time_certificate_are_rechecked() {
    let server = Gateway::with_certificate("untrusted.test", false).await;
    let mut profile = Profile::demo(false);
    profile.protocol = Protocol::ATrust;
    profile.gateway = format!("https://{}", server.socket.local_addr().unwrap());
    let id = profile.id;
    let mut cfg = Settings {
        profiles: vec![profile],
        ..Default::default()
    };
    let engine = pagalink_core::Engine::new(&cfg)
        .unwrap()
        .with_certificate_prompts()
        .with_test_plugins(support::plugin_dir())
        .with_password_source(Arc::new(|_| {
            panic!("should never fetch stored credentials")
        }));
    let both = methods(json!([
        {"loginDomain":"staff","authType":"auth/psw"},
        {"loginDomain":"","authType":"auth/psw","authName":"本地账号"}
    ]));
    let only_staff = methods(json!([{"loginDomain":"staff","authType":"auth/psw"}]));
    timeout(WAIT, async {
        let reject = async || {
            let (tcp, _) = server.socket.accept().await.unwrap();
            assert!(server.tls.accept(tcp).await.is_err());
        };
        let (result, ()) = tokio::join!(engine.check_gateway(id), reject());
        let GatewayInfo::Untrusted(cert) = result.unwrap() else {
            panic!("missing certificate")
        };
        let (result, body) = tokio::join!(
            engine.check_gateway_with_certificate(id, Some(&cert)),
            server.exchange_request(CONFIG_PATH, "200 OK", &both, true)
        );
        let GatewayInfo::LoginMethods(methods) = result.unwrap() else {
            panic!("missing methods")
        };
        assert!(body.is_empty() && engine.status(id).is_none());
        assert_eq!(methods.passwords[1].domain, "");
        cfg.profiles[0].realm_selected = true;
        cfg.profiles[0].username = "alex.z".into();
        engine.configure(&cfg).unwrap();
        for (config, expected) in [
            (&both, Fault::Authentication),
            (&only_staff, Fault::RealmChanged),
        ] {
            engine
                .connect_approved(id, Secret::new(SYNTHETIC_PASSWORD), None, Some(&cert))
                .unwrap();
            server.exchange(CONFIG_PATH, "200 OK", config).await;
            if expected == Fault::Authentication {
                let body = server
                    .exchange(PASSWORD_PATH, "200 OK", r#"{"code":1,"message":"denied"}"#)
                    .await;
                assert_eq!(
                    serde_json::from_slice::<Value>(&body).unwrap()["username"],
                    "alex.z"
                );
            }
            loop {
                let state = engine.status(id).unwrap();
                assert!(state.challenge.is_none(), "must not ask twice");
                if !state.phase.active() {
                    assert_eq!(state.error, Some(expected));
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        // Changing the list must have stopped before POST. The accepted leaf
        // must also be forgotten once the unpinned profile is checked again.
        let (again, ()) = tokio::join!(engine.check_gateway(id), reject());
        assert_eq!(again, Ok(GatewayInfo::Untrusted(cert)));
    })
    .await
    .unwrap();
}

impl Gateway {
    async fn captcha(&self, output: &mut ChildStdout, id: SessionId) -> Challenge {
        self.exchange(
            PASSWORD_PATH,
            REJECTED,
            r#"{"code":1,"data":{"graphCheckCodeEnable":1}}"#,
        )
        .await;
        self.exchange("GET /passport/v1/public/checkCode", "200 OK", "GIF89a-test")
            .await;
        let q = next_question(output, id).await;
        assert_eq!(q.kind, ChallengeKind::Captcha);
        q
    }

    async fn manual_answer(
        &self,
        input: &mut ChildStdin,
        id: SessionId,
        question: Uuid,
        value: Secret,
    ) {
        assert!(
            timeout(Duration::from_millis(80), self.socket.accept())
                .await
                .is_err()
        );
        Frame::new(
            id,
            Message::Answer {
                id: question,
                value,
            },
        )
        .write(input)
        .await
        .unwrap();
    }

    async fn reject_realm(&self) -> Value {
        let body = self
            .exchange(
                PASSWORD_PATH,
                REJECTED,
                r#"{"message":"invalid login domain"}"#,
            )
            .await;
        serde_json::from_slice(&body).unwrap()
    }
}

async fn expect_realm_rejection(output: &mut ChildStdout, child: &mut Child) {
    assert!(matches!(
        Frame::read(output).await.unwrap().msg,
        Message::Phase(Phase::Authenticating)
    ));
    assert!(matches!(
        Frame::read(output).await.unwrap().msg,
        Message::Failure(Fault::AuthRejected(AuthProblem::Realm, None))
    ));
    assert!(matches!(
        Frame::read(output).await.unwrap().msg,
        Message::Stopped
    ));
    assert!(!child.wait().await.unwrap().success());
}

#[tokio::test]
async fn t02_atrust_asks_before_sending_to_one_of_several_password_realms() {
    let server = Gateway::new().await;
    let config = methods(json!([
        {"loginDomain":"one","authType":"auth/psw","authName":"研发"},
        {"loginDomain":"sso","authType":"auth/cas"},
        {"loginDomain":"two","authType":"auth/psw","authName":"测试"}
    ]));
    timeout(WAIT, async {
        let (id, mut child, mut input, mut output) = server.start("alex.z", "").await;
        server.exchange(CONFIG_PATH, "200 OK", &config).await;
        let challenge = next_question(&mut output, id).await;
        let ChallengeKind::LoginRealm(options) = challenge.kind else {
            panic!("expected domain choice")
        };
        assert_eq!(options.len(), 2);
        assert_eq!(options[0].domain, "one");
        assert_eq!(options[1].name, "测试");
        server
            .manual_answer(&mut input, id, challenge.id, Secret::new("1"))
            .await;
        let data = server.reject_realm().await;
        assert_eq!(data["username"], "alex.z@two");
        expect_realm_rejection(&mut output, &mut child).await;
    })
    .await
    .unwrap();
}

async fn next_question(output: &mut ChildStdout, id: SessionId) -> Challenge {
    loop {
        let f = Frame::read(output).await.unwrap();
        assert_eq!(f.session, id);
        match f.msg {
            Message::Phase(Phase::Authenticating) => {}
            Message::Challenge(q) => return q,
            _ => panic!("expected a scoped login prompt"),
        }
    }
}

#[tokio::test]
async fn t02_atrust_reports_422_stage_without_exposing_the_response_or_accepting_a_ticket() {
    let server = Gateway::new().await;
    let config = LOGIN_CONFIG.as_str();
    let cfg_err = Fault::AuthRejected(AuthProblem::Configuration, Some(70000001));
    server
        .login(
            "alex.z",
            "",
            (
                REJECTED,
                r#"{"code":70000001,"message":"private-response"}"#,
            ),
            None,
            cfg_err,
        )
        .await;
    assert!(
        cfg_err.to_string().contains("配置") && !cfg_err.to_string().contains("private-response")
    );
    for (reply, problem, code) in [
        (
            r#"{"code":70000002,"message":"登录域不存在 private-response"}"#,
            AuthProblem::Realm,
            Some(70000002),
        ),
        (
            r#"{"code":123456,"message":"invalid credentials private-response"}"#,
            AuthProblem::Credentials,
            None,
        ),
        (
            r#"{"code":"private-response","message":"账号锁定"}"#,
            AuthProblem::Locked,
            None,
        ),
        ("<html>private-response</html>", AuthProblem::Password, None),
        (ACCEPTED, AuthProblem::Password, None),
    ] {
        let expected = Fault::AuthRejected(problem, code);
        server
            .expect_failure("alex.z", "", expected, async {
                server.exchange(CONFIG_PATH, "200 OK", config).await;
                server.exchange(PASSWORD_PATH, REJECTED, reply).await;
            })
            .await;
        let display = expected.to_string();
        assert!(display.contains("422"));
        assert!(!display.contains("private-response") && !display.contains("123456"));
        if let Some(code) = code {
            assert!(display.contains(&code.to_string()));
        }
    }
}

#[tokio::test]
async fn t08_atrust_422_prompts_only_for_an_explicit_graphic_challenge() {
    let server = Gateway::new().await;
    let config = LOGIN_CONFIG.as_str();
    timeout(WAIT, async {
        let (id, mut child, mut input, mut output) = server.start("alex.z", "").await;
        server.exchange(CONFIG_PATH, "200 OK", config).await;
        let q = server.captcha(&mut output, id).await;
        assert_eq!(q.image, b"GIF89a-test");
        Frame::new(id, Message::Stop)
            .write(&mut input)
            .await
            .unwrap();
        assert!(matches!(
            Frame::read(&mut output).await.unwrap().msg,
            Message::Stopped
        ));
        assert!(child.wait().await.unwrap().success());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn t08_atrust_manual_points_reach_graph_check_code_as_a_string() {
    let server = Gateway::new().await;
    let config = LOGIN_CONFIG.as_str();
    timeout(WAIT, async {
        let (id, mut child, mut input, mut output) = server.start("alex.z", "").await;
        server.exchange(CONFIG_PATH, "200 OK", config).await;
        let q = server.captcha(&mut output, id).await;
        let clicks = json!({"width":320,"height":250,"coordinates":[[80,50],[240,200],[160,150]]});
        server
            .manual_answer(&mut input, id, q.id, Secret::new(clicks.to_string()))
            .await;
        server.exchange(CONFIG_PATH, "200 OK", config).await;
        let data = server.reject_realm().await;
        assert_eq!(
            serde_json::from_str::<Value>(data["graphCheckCode"].as_str().unwrap()).unwrap(),
            clicks
        );
        assert_eq!(data["username"], "alex.z");
        expect_realm_rejection(&mut output, &mut child).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn t02_atrust_reports_gateway_failures_before_password_submission() {
    let gateway = Gateway::new().await;
    for (status, body, error) in [
        ("302 Found", "", Fault::AuthRedirect(302)),
        ("403 Forbidden", "denied", Fault::AuthHttp(403)),
        ("503 Service Unavailable", "", Fault::AuthHttp(503)),
        ("200 OK", "<html>portal</html>", Fault::AuthConfig),
    ] {
        gateway
            .login("alex.z", "", (status, body), None, error)
            .await;
    }
}
