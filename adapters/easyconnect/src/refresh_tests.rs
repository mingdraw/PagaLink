//! Exercise the same HTTPS authentication and periodic refresh as a real
//! session. No OS routes, live gateways, stored credentials or timer sleeps.
use super::*;
use rsa::traits::PublicKeyParts;
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{self, ServerConfig, pki_types::PrivatePkcs8KeyDer},
};

#[test]
fn read_retry_is_bounded_to_one_transient_failure_per_refresh() {
    use ec_compat::{Error, TransportFailure as Kind};
    let mut reads = PolicyReads::new(true);
    let mut limits = Vec::new();
    reads
        .get(EasyStage::Status, |limit| {
            limits.push(limit.as_secs());
            if limits.len() == 1 {
                Err(Error::Transport(Kind::Timeout))
            } else {
                Ok(())
            }
        })
        .unwrap();
    assert_eq!(limits, [3, 6]);
    let mut attempts = 0;
    let failure = reads.get::<()>(EasyStage::Resources, |_| {
        attempts += 1;
        Err(Error::Transport(Kind::Transfer))
    });
    assert_eq!(failure, Err(Fault::GatewayTransfer));
    assert_eq!(attempts, 1);

    for (refresh, error) in [
        (false, Error::Transport(Kind::Timeout)),
        (true, Error::Transport(Kind::CertificateChanged)),
        (true, Error::Http("session status", 403)),
        (true, Error::Response("resource_list")),
    ] {
        let mut failure = Some(error);
        let _ = PolicyReads::new(refresh).get::<()>(EasyStage::Status, |_| {
            Err(failure.take().expect("unexpected retry"))
        });
    }
    let mut expired = PolicyReads::new(true);
    expired.deadline = Instant::now();
    assert!(matches!(
        expired.get::<()>(EasyStage::Resources, |_| panic!("read after deadline")),
        Err(Fault::EasyRefreshTimeout(EasyStage::Resources))
    ));
}

#[test]
fn a_slow_refresh_is_distinct_from_login_timeout_and_an_explicit_session_end() {
    for stage in [EasyStage::Status, EasyStage::Session, EasyStage::Resources] {
        let mut calls = 0;
        let mut timeout = |_| {
            calls += 1;
            Err::<(), _>(ec_compat::Error::Transport(
                ec_compat::TransportFailure::Timeout,
            ))
        };
        assert_eq!(
            PolicyReads::new(true).get(stage, &mut timeout),
            Err(Fault::EasyRefreshTimeout(stage))
        );
        assert_eq!(
            PolicyReads::new(false).get(stage, &mut timeout),
            Err(Fault::GatewayTimeout)
        );
        assert_eq!(calls, 3);
    }
    let mut reads = PolicyReads::new(true);
    let mut calls = 0;
    assert!(matches!(
        reads.get(EasyStage::Status, |_| {
            calls += 1;
            Ok(SessionStatus::Ended(SessionEndReason::Timeout))
        }),
        Ok(SessionStatus::Ended(SessionEndReason::Timeout))
    ));
    assert_eq!(calls, 1);
}

#[tokio::test]
async fn recheck_uses_fresh_authorized_policy_when_timequery_is_incompatible() {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let pin = Sha256::digest(cert.der()).into();
    #[expect(deprecated, reason = "same provider as the client")]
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
    let tls = TlsAcceptor::from(Arc::new(tls));
    let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let gateway = Target::new("127.0.0.1", socket.local_addr().unwrap().port()).unwrap();
    let public = rsa::RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 1024)
        .unwrap()
        .to_public_key();
    let setup = format!(
        "<Config><RSA_ENCRYPT_KEY>{}</RSA_ENCRYPT_KEY><RSA_ENCRYPT_EXP>65537</RSA_ENCRYPT_EXP><CSRF_RAND_CODE>test</CSRF_RAND_CODE><MID_ATK_CHECK>0</MID_ATK_CHECK><USE_RAND_CODE>0</USE_RAND_CODE></Config>",
        public.n().to_str_radix(16)
    );
    let auth = "<Auth><ErrorCode>1</ErrorCode><TwfID>0123456789abcdef</TwfID></Auth>";
    let conf = "GET /por/conf.csp?apiversion=1";
    let resources = "GET /por/rclist.csp?apiversion=1";
    let status = "GET /por/timequery.csp";
    let reason = "GET /por/getlogoutinfo.csp?exdata=";
    let login = [
        ("GET /por/login_auth.csp?apiversion=1", auth),
        ("GET /public/psw_config?apiversion=1", setup.as_str()),
        (
            "POST /por/login_psw.csp?anti_replay=1&encrypt=1&apiversion=1",
            auth,
        ),
    ];
    let initial = r#"<Conf><L3VPN iptunRoute="10.0.0.0/24"/></Conf>"#;
    let next = r#"<Conf><L3VPN iptunRoute="10.1.0.0/24"><Dns filter="corp.test" dnsserver="10.1.0.53" data="a:git.example:10.1.0.7"/></L3VPN></Conf>"#;
    let serve = async {
        let mut script = login.to_vec();
        script.extend([
            (conf, initial),
            (resources, "<Resource/>"),
            // A broken connection on the first timequery must not drop
            // the authenticated session or repeat the login POST.
            (status, "drop connection"),
            (
                status,
                "<Auth><ErrorCode>1</ErrorCode><data>unknown</data></Auth>",
            ),
            (conf, next),
            (resources, "<Resource/>"),
            (status, r#"{"ErrorCode":1,"data":42}"#),
            (conf, initial),
            (resources, "<Resource/>"),
            (status, "unknown"),
            (conf, "<html/>"),
            (status, "unknown"),
            (conf, "<Conf><ErrorCode>0</ErrorCode><L3VPN/></Conf>"),
            (status, "unknown"),
            (conf, "<Conf/>"),
            (status, "unknown"),
            (conf, initial),
            (resources, "<Resource><ErrorCode>0</ErrorCode></Resource>"),
            // When the data channel dies, still ask about the current session.
            (status, "drop connection"),
            (status, r#"{"ErrorCode":1,"data":42}"#),
            (status, "unknown"),
            (conf, initial),
            (resources, "<Resource/>"),
            (status, "unknown"),
            (conf, "<html/>"),
            (
                status,
                "<Auth><ErrorCode>1</ErrorCode><data>externsession#oldsessid=private</data></Auth>",
            ),
        ]);
        for body in [
            r#"{"ErrorCode":1,"data":{"reason":"LOGOUT_ADMINKICK"}}"#,
            r#"{"ErrorCode":1,"data":{"reason":"LOGOUT_TIMEOUT"}}"#,
            "drop connection",
        ] {
            script.extend(login);
            script.extend([
                (conf, initial),
                (status, r#"{"ErrorCode":0,"data":-1}"#),
                (
                    "GET /por/randtick.csp",
                    "<Auth><ErrorCode>1</ErrorCode><RandTick>1700000000</RandTick></Auth>",
                ),
                (reason, body),
            ]);
        }
        for (path, body) in script {
            let (tcp, peer) = socket.accept().await.unwrap();
            assert!(peer.ip().is_loopback());
            let mut io = BufReader::new(tls.accept(tcp).await.unwrap());
            let mut request = String::new();
            while !request.ends_with("\r\n\r\n") {
                assert!(io.read_line(&mut request).await.unwrap() > 0);
                assert!(request.len() < 32768);
            }
            if path == reason {
                assert!(request.starts_with(reason));
            } else {
                assert_eq!(request.lines().next().unwrap(), format!("{path} HTTP/1.1"));
            }
            let headers = request.to_ascii_lowercase();
            if [conf, resources, status].contains(&path) {
                assert!(headers.contains("cookie: twfid=0123456789abcdef"));
            }
            let size = headers
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .map(|s| s.trim().parse::<usize>().unwrap())
                .unwrap_or(0);
            assert!(size < 4096);
            io.read_exact(&mut vec![0; size]).await.unwrap();
            if body == "drop connection" {
                io.shutdown().await.unwrap();
                continue;
            }
            io.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
            io.shutdown().await.unwrap();
        }
    };
    let client = tokio::task::spawn_blocking(move || {
        let login = || {
            AuthenticatedEngineSession::authenticate(
                &config(&gateway, Some(pin)),
                "local-user",
                "test-only",
            )
            .unwrap()
        };
        let session = login();
        let first = policy(&session, &mut PolicyReads::new(false)).unwrap();
        let old = Target::new("10.0.0.8", 443).unwrap();
        assert!(first.allows(&old));
        let mut portal = Some(session);
        let mut refreshed = refresh_policy(&mut portal).unwrap();
        refreshed.with_manual(&[]).unwrap();
        assert!(!refreshed.allows(&old));
        assert!(refreshed.allows(&Target::new("10.1.0.8", 443).unwrap()));
        assert!(refreshed.allows(&Target::new("db.corp.test", 443).unwrap()));
        assert_eq!(refreshed.hosts["git.example"], Ipv4Addr::new(10, 1, 0, 7));
        assert_eq!(
            refreshed.servers_for("db.corp.test"),
            [Ipv4Addr::new(10, 1, 0, 53)]
        );
        let mut replaced = refresh_policy(&mut portal).unwrap();
        replaced.with_manual(&[]).unwrap();
        assert!(replaced.allows(&old));
        assert!(!replaced.allows(&Target::new("db.corp.test", 443).unwrap()));
        for expected in [
            Fault::EasySessionUnconfirmed,
            Fault::EasySessionUnconfirmed,
            Fault::EasyNoLayer3,
            Fault::EasyRejected,
        ] {
            assert_eq!(refresh_policy(&mut portal).err(), Some(expected));
        }
        let check = |portal, failure| {
            tokio::runtime::Handle::current().block_on(lost_channel_reason(portal, failure))
        };
        let portal = Arc::new(Mutex::new(portal));
        let original = Fault::EasyRefreshTimeout(EasyStage::Resources);
        for expected in [
            original,
            original,
            original,
            Fault::EasySessionUnconfirmed,
            Fault::EasySessionEnded(EasySessionEnd::Replaced),
        ] {
            assert_eq!(check(portal.clone(), original), expected);
        }
        assert!(portal.lock().unwrap().is_none());
        let kicked = Arc::new(Mutex::new(Some(login())));
        assert_eq!(
            check(kicked.clone(), Fault::Timeout),
            Fault::EasySessionEnded(EasySessionEnd::Administrator)
        );
        assert!(kicked.lock().unwrap().is_none());
        let mut expired = Some(login());
        assert_eq!(
            refresh_policy(&mut expired).err(),
            Some(Fault::EasySessionEnded(EasySessionEnd::Timeout))
        );
        assert!(expired.is_none());
        let ended = Arc::new(Mutex::new(Some(login())));
        assert_eq!(
            check(ended.clone(), Fault::Network),
            Fault::EasySessionEnded(EasySessionEnd::Ended)
        );
        assert!(ended.lock().unwrap().is_none());
    });
    tokio::time::timeout(std::time::Duration::from_secs(8), async {
        tokio::join!(serve, async { client.await.unwrap() });
    })
    .await
    .unwrap();
}
