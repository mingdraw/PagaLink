//! Optional real Headscale control-plane interoperability, entirely on
//! loopback. No public DERP map, system certificate install or user data.
use super::*;
use std::{fs, path::PathBuf, process::Stdio};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

const LOCAL_TEST: &str =
    "headscale::local_headscale_enroll_peer_update_and_restore_no_second_auth_key";

struct Control {
    _dir: tempfile::TempDir,
    bin: PathBuf,
    config: PathBuf,
    pin: [u8; 32],
    server: Child,
    url: String,
}

impl Control {
    async fn launch() -> Self {
        Self::with_relay(None).await
    }

    async fn with_relay(relay: Option<&Endpoint>) -> Self {
        let bin = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/interop")
            .join(format!("headscale{}", std::env::consts::EXE_SUFFIX))
            .canonicalize()
            .unwrap();
        // Keep the Unix socket path short on macOS.
        let dir = tempfile::Builder::new()
            .prefix("pl-hs-")
            .tempdir_in(std::env::temp_dir())
            .unwrap();
        let path = dir.path();
        let pem = path.join("cert.pem");
        let key = path.join("key.pem");
        let config = path.join("config.yaml");
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        fs::write(&pem, cert.cert.pem()).unwrap();
        fs::write(&key, cert.signing_key.serialize_pem()).unwrap();
        let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen = local.local_addr().unwrap();
        let url = format!("https://{listen}");
        let root = path.display();
        // A control certificate exception must not become trust for arbitrary
        // relay servers. Publish the embedded relay's own leaf in the local map.
        let fingerprint = Sha256::digest(cert.cert.der().as_ref());
        let (relay_host, relay_port, relay_pin) = match relay {
            Some(endpoint) => (
                "selected-relay.test",
                endpoint.listen.local_addr().unwrap().port(),
                endpoint.fingerprint.map(|b| format!("{b:02x}")).concat(),
            ),
            None => ("127.0.0.1", listen.port(), format!("{fingerprint:x}")),
        };
        fs::write(
            path.join("derp.yaml"),
            format!(
                r#"regions:
  999:
    regionid: 999
    regioncode: lab
    regionname: Lab
    nodes:
      - name: 999a
        regionid: 999
        hostname: {relay_host}
        ipv4: 127.0.0.1
        ipv6: none
        certname: "sha256-raw:{relay_pin}"
        derpport: {relay_port}
        stunport: -1
"#
            ),
        )
        .unwrap();
        fs::write(
            &config,
            format!(
                r#"server_url: {url}
listen_addr: {listen}
metrics_listen_addr: 127.0.0.1:0
grpc_listen_addr: 127.0.0.1:0
unix_socket: {root}/hs.sock
noise:
  private_key_path: {root}/noise.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
  allocation: sequential
derp:
  server:
    enabled: true
    region_id: 999
    region_code: lab
    region_name: Lab
    verify_clients: true
    stun_listen_addr: 127.0.0.1:0
    private_key_path: {root}/derp.key
    automatically_add_embedded_derp_region: false
    ipv4: 127.0.0.1
  urls: []
  paths: ["{root}/derp.yaml"]
  auto_update_enabled: false
disable_check_updates: true
node:
  ephemeral:
    inactivity_timeout: 30m
database:
  type: sqlite
  sqlite:
    path: {root}/db.sqlite
tls_cert_path: {root}/cert.pem
tls_key_path: {root}/key.pem
log:
  level: error
dns:
  magic_dns: true
  base_domain: tail.test
  override_local_dns: false
  nameservers:
    global: []
logtail:
  enabled: false
taildrop:
  enabled: false
"#
            ),
        )
        .unwrap();
        drop(local);
        let mut server = Command::new(&bin)
            .env_clear()
            .current_dir(path)
            .arg("--config")
            .arg(&config)
            .arg("serve")
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        timeout(WAIT, async {
            while !path.join("hs.sock").exists() {
                assert!(
                    server.try_wait().unwrap().is_none(),
                    "Headscale did not start"
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        let control = Self {
            _dir: dir,
            bin,
            config,
            pin: fingerprint.into(),
            server,
            url,
        };
        control.admin(&["users", "create", "fixture"]).await;
        control
    }

    async fn admin(&self, args: &[&str]) -> serde_json::Value {
        let out = Command::new(&self.bin)
            .env_clear()
            .arg("--config")
            .arg(&self.config)
            .args(args)
            .args(["--output", "json"])
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert!(out.status.success(), "Headscale fixture setup failed");
        serde_json::from_slice(&out.stdout).expect("Headscale JSON")
    }
    async fn key(&self) -> Secret {
        let data = self
            .admin(&["preauthkeys", "create", "--user", "1", "--expiration", "5m"])
            .await;
        Secret::new(data["key"].as_str().unwrap())
    }

    // Run the echo peer with private roots and keys in a separate test
    // process. Never mutate the test runner's environment or system trust.
    async fn echo_peer(&self, marker: &str) -> (Child, std::net::Ipv4Addr) {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .env_clear()
            .args(["--ignored", "--exact", LOCAL_TEST, "--nocapture"])
            .env("TS_RS_EXPERIMENT", "this_is_unstable_software")
            .env(
                "PAGALINK_LOCAL_CERT",
                self.pin.map(|b| format!("{b:02x}")).concat(),
            )
            .env("PAGALINK_LOCAL_PEER", &self.url)
            .env("PAGALINK_PEER_MARKER", marker)
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin
            .write_all(self.key().await.expose().as_bytes())
            .await
            .unwrap();
        drop(stdin);
        let mut stdout = BufReader::new(child.stdout.take().unwrap()).lines();
        while let Some(line) = stdout.next_line().await.unwrap() {
            if let Some((_, address)) = line.split_once("echo listening ") {
                tokio::spawn(
                    async move { while stdout.next_line().await.ok().flatten().is_some() {} },
                );
                return (child, address.trim().parse().unwrap());
            }
        }
        panic!("local test peer did not start");
    }
}

async fn serve_echo(url: &str) {
    assert!(
        url.strip_prefix("https://127.0.0.1:")
            .is_some_and(|s| s.parse::<u16>().is_ok())
    );
    let mut key = String::new();
    tokio::io::stdin().read_to_string(&mut key).await.unwrap();
    let marker = std::env::var("PAGALINK_PEER_MARKER").unwrap();
    let cfg = tailscale::Config {
        requested_hostname: Some("lab-echo".into()),
        control_server_url: url.parse().unwrap(),
        disable_port_mapper: true,
        accept_dns: false,
        // Only the isolated fixture peer offers a documentation-only
        // prefix to its local control server. No host forwarding or TUN.
        advertise_routes: if marker == "pong" {
            vec!["192.0.2.0/24".parse().unwrap()]
        } else {
            vec![]
        },
        auto_update_check: false,
        ..Default::default()
    };
    let pin = relay_fingerprint(&std::env::var("PAGALINK_LOCAL_CERT").unwrap()).unwrap();
    let verifier = pagalink_gateway_tls::control_verifier("127.0.0.1", Some(pin)).unwrap();
    ts_tls_util::set_control_verifier(&cfg.control_server_url, verifier).unwrap();
    let device = tailscale::Device::new(&cfg, Some(key)).await.unwrap();
    device.wait_until_running(Some(WAIT)).await.unwrap();
    let address = device.ipv4_addr().await.unwrap();
    let server = device.tcp_listen((address, 8443).into()).await.unwrap();
    let udp = if marker == "pong" {
        Some(device.udp_bind((address, 8443).into()).await.unwrap())
    } else {
        None
    };
    println!("echo listening {address}");
    let mut tcp = timeout(WAIT, server.accept()).await.unwrap().unwrap();
    async fn reply(
        tcp: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
        marker: &str,
    ) {
        let mut buf = [0; 4];
        timeout(WAIT, tcp.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"ping");
        tcp.write_all(marker.as_bytes()).await.unwrap();
    }
    reply(&mut tcp, &marker).await;
    if let Some(socket) = udp {
        // The test peer is a userspace tailnet device. No local machine port
        // or system route is involved in this exchange.
        for n in [4, 1200] {
            let (from, request) = timeout(WAIT, socket.recv_from_bytes())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(request.as_ref(), vec![7; n]);
            socket.send_to(from, &vec![9; n]).await.unwrap();
        }
    }
    if marker != "pong" {
        assert!(matches!(marker.as_str(), "west" | "east"));
        {
            let (rx, mut tx) = tokio::io::split(&mut tcp);
            let mut frame = rx.take(BULK as u64);
            let bytes = timeout(WAIT, tokio::io::copy(&mut frame, &mut tx))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(bytes, BULK as u64);
        }
        let mut by_ip = timeout(WAIT, server.accept()).await.unwrap().unwrap();
        reply(&mut by_ip, &marker).await;
        by_ip.shutdown().await.unwrap();
        if marker == "east" {
            reply(&mut tcp, &marker).await;
        }
    }
    tcp.shutdown().await.unwrap();
    let _ = timeout(Duration::from_secs(3), tcp.read_to_end(&mut vec![])).await;
    device.shutdown(Some(Duration::from_secs(1))).await;
}

fn profile(url: &str, name: &str) -> Profile {
    Profile {
        alias: name.into(),
        username: name.into(),
        protocol: Protocol::Tailscale,
        gateway: url.into(),
        auto_connect: true,
        options: ConnectionOptions::Tailnet {
            headscale: url != TAILSCALE_CONTROL,
            accept_routes: false,
        },
        ..Profile::demo(false)
    }
}

#[tokio::test]
async fn component_rechecks_only_the_exact_headscale_origin() {
    let ep = Endpoint::new().await;
    let url = ep.origin().parse().unwrap();
    let verifier =
        pagalink_gateway_tls::control_verifier("127.0.0.1", Some(ep.fingerprint)).unwrap();
    ts_tls_util::set_control_verifier(&url, verifier.clone()).unwrap();
    assert!(ts_tls_util::set_control_verifier(&url, verifier).is_err());
    let addr = ep.listen.local_addr().unwrap();
    let wrong_port = if addr.port() == 443 { 8443 } else { 443 };
    for (origin, allow) in [
        (ep.origin(), true),
        (format!("{}/key?v=1", ep.origin()), true),
        (format!("{}/ts2021", ep.origin()), true),
        (format!("https://127.0.0.1:{wrong_port}/key"), false),
        (format!("https://localhost:{}/key", addr.port()), false),
        (format!("{}/somewhere", ep.origin()), false),
    ] {
        let name = ts_tls_util::server_name(&origin.parse().unwrap()).unwrap();
        let conn = TcpStream::connect(addr).await.unwrap();
        let (checked, peer) = tokio::join!(ts_tls_util::connect_alpn(name, conn, []), ep.accept());
        assert_eq!(checked.is_ok(), allow);
        assert_eq!(peer.is_ok(), allow);
    }
    let raw = ts_tls_util::host_server_name("127.0.0.1").unwrap();
    let (checked, peer) = tokio::join!(
        ts_tls_util::connect(raw, TcpStream::connect(addr).await.unwrap()),
        ep.accept()
    );
    assert!(checked.is_err() && peer.is_err());
}

#[tokio::test]
async fn headscale_trust_is_scoped_before_registration_and_cannot_override_the_official_service() {
    let ep = Endpoint::new().await;
    let local = profile(&ep.origin(), "local-node");
    let other = profile(&ep.origin(), "other-node");
    let official = profile(TAILSCALE_CONTROL, "official-node");
    let probe = engine(vec![local.clone(), other.clone(), official.clone()], vec![])
        .with_certificate_prompts();
    assert_eq!(
        probe.check_gateway(official.id).await,
        Err(Fault::Unsupported)
    );
    let (info, rejected) = tokio::join!(probe.check_gateway(local.id), ep.accept());
    assert!(rejected.is_err());
    let GatewayInfo::Untrusted(cert) = info.unwrap() else {
        panic!("untrusted local control")
    };
    assert_eq!(cert.sha256, ep.fingerprint);
    assert!(cert.confirmed_profile(&other).is_err());
    assert!(cert.confirmed_profile(&official).is_err());
    let (check, accepted) = tokio::join!(
        probe.check_gateway_with_certificate(local.id, Some(&cert)),
        ep.accept()
    );
    assert!(accepted.is_ok());
    assert_eq!(check, Ok(GatewayInfo::Tls));
    let mut wrong = cert.clone();
    wrong.sha256[0] ^= 1;
    let (check, refused) = tokio::join!(
        probe.check_gateway_with_certificate(local.id, Some(&wrong)),
        ep.accept()
    );
    assert!(refused.is_err());
    assert_eq!(check, Err(Fault::CertificateChanged));
    let session = probe.connect(local.id, Secret::new("test-only")).unwrap();
    let (waiting, rejected) = tokio::join!(
        status(&probe, session, |s| s.phase == Phase::Waiting),
        ep.accept()
    );
    assert!(rejected.is_err());
    let question = waiting.challenge.unwrap();
    assert_eq!(question.kind, ChallengeKind::Certificate(cert.clone()));
    assert!(
        probe
            .decide_certificate(session, question.id, wrong.sha256, true)
            .is_err()
    );
    assert_eq!(
        probe.decide_certificate(session, question.id, cert.sha256, false),
        Ok(None)
    );
    probe.shutdown().await;
}

async fn until_peer(engine: &Engine, id: SessionId, name: &str) -> std::sync::Arc<Snapshot> {
    let host = Target::new(name, 443).unwrap();
    status(engine, id, |s| {
        s.phase == Phase::Ready && s.snapshot.as_ref().is_some_and(|r| r.allows(&host))
    })
    .await
    .snapshot
    .unwrap()
}

#[tokio::test]
#[ignore = "requires the official Headscale server at target/interop/headscale"]
async fn local_headscale_enroll_peer_update_and_restore_no_second_auth_key() {
    if let Ok(url) = std::env::var("PAGALINK_LOCAL_PEER") {
        return serve_echo(&url).await;
    }
    timeout(Duration::from_secs(75), async {
        let mut lab = Control::launch().await;
        let mut first = profile(&lab.url, "lab-one");
        first.options = ConnectionOptions::Tailnet {
            headscale: true,
            accept_routes: true,
        };
        let other = profile(&lab.url, "lab-two");
        let app = engine(vec![first.clone(), other.clone()], vec![]).with_certificate_prompts();
        let GatewayInfo::Untrusted(cert) = app.check_gateway(first.id).await.unwrap() else {
            panic!("expected private Headscale certificate")
        };
        assert_eq!(cert.sha256, lab.pin);
        let first = cert.confirmed_profile(&first).unwrap();
        app.configure(&Settings {
            profiles: vec![first.clone(), other.clone()],
            ..Default::default()
        })
        .unwrap();
        let a = app.connect(first.id, lab.key().await).unwrap();
        let empty = ready(&app, a).await.snapshot.unwrap();
        let Some(pagalink_core::SessionUpdate::Active(saved)) = app.take_session_update(a) else {
            panic!("no saved device identity")
        };
        assert!(saved.expose().encode_utf16().count() <= 1280);
        assert!(empty.resources.is_empty());
        let b = app.connect(other.id, lab.key().await).unwrap();
        let q = status(&app, b, |s| s.phase == Phase::Waiting)
            .await
            .challenge
            .unwrap();
        let ChallengeKind::Certificate(other_cert) = &q.kind else {
            panic!("expected separate confirmation")
        };
        assert_eq!(other_cert.profile, other.id);
        app.decide_certificate(b, q.id, lab.pin, true).unwrap();
        let both = ready(&app, b).await.snapshot.unwrap();
        assert!(
            app.take_session_update(b).is_none(),
            "one-time trust cannot persist a device"
        );
        assert!(both.allows(&Target::new("lab-one.tail.test", 443).unwrap()));
        let map = until_peer(&app, a, "lab-two").await;
        assert!(map.allows(&Target::new("lab-two.tail.test", 443).unwrap()));
        assert!(!map.allows(&Target::new("lab-one", 443).unwrap()));
        app.disconnect(first.id).await;
        assert_eq!(app.status(other.id).unwrap().phase, Phase::Ready);
        let resumed = app
            .connect_with_session(first.id, Secret::new(""), Some(saved))
            .unwrap();
        let after = ready(&app, resumed).await.snapshot.unwrap();
        assert!(after.allows(&Target::new("lab-two", 443).unwrap()));
        let nodes = lab.admin(&["nodes", "list"]).await;
        assert_eq!(nodes.as_array().unwrap().len(), 2);
        let offered = lab.admin(&["nodes", "list-routes"]).await;
        assert!(
            offered.as_array().unwrap().is_empty(),
            "PagaLink clients must never offer a subnet or exit node"
        );
        let (mut peer, _) = lab.echo_peer("pong").await;
        until_peer(&app, resumed, "lab-echo").await;
        let offered = lab.admin(&["nodes", "list-routes"]).await;
        let [router] = offered.as_array().unwrap().as_slice() else {
            panic!("expected only the fixture subnet router")
        };
        let router_id = router["id"]
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| router["id"].as_u64().unwrap().to_string());
        let home = Target::new("192.0.2.10", 443).unwrap();
        let remote = Target::new("192.0.2.150", 443).unwrap();
        assert!(app.diagnose(None, &home).decision.owners.is_empty());
        app.set_local_networks(
            pagalink_core::LocalNetworks::new(["192.0.2.0/25".parse().unwrap()]),
            false,
        );
        lab.admin(&[
            "nodes",
            "approve-routes",
            "-i",
            &router_id,
            "-r",
            "192.0.2.0/24",
        ])
        .await;
        until_peer(&app, resumed, &remote.host).await;
        assert_eq!(app.diagnose(None, &remote).decision.owner(), Ok(first.id));
        assert_eq!(
            app.diagnose(None, &home).decision.source,
            Some(pagalink_core::Source::LocalNetwork)
        );
        assert!(app.transparent(home.clone()).await.unwrap().is_none());
        assert!(app.transparent_udp(home.clone()).await.unwrap().is_none());
        assert!(app.diagnose(Some(first.id), &home).authorization.is_ok());
        assert_eq!(
            app.diagnose(Some(other.id), &home).authorization,
            Err(Fault::AccessDenied)
        );
        app.set_local_networks(Default::default(), true);
        let revalidated = until_peer(&app, resumed, &remote.host).await;
        assert!(revalidated.refresh_epoch > 0);
        assert_eq!(app.diagnose(None, &home).decision.owner(), Ok(first.id));
        let mut tcp = open(
            &app,
            first.id,
            &Target::new("lab-echo.tail.test", 8443).unwrap(),
        )
        .await;
        tcp.write_all(b"ping").await.unwrap();
        let mut result = [0; 4];
        tcp.read_exact(&mut result).await.unwrap();
        assert_eq!(&result, b"pong");
        let dest = Target::new("lab-echo.tail.test", 8443).unwrap();
        app.configure(&Settings {
            profiles: vec![first.clone(), other.clone()],
            rules: vec![Rule {
                id: Uuid::new_v4(),
                profile: first.id,
                kind: RuleKind::Preferred { last: dest.port },
                port: Some(dest.port),
                pattern: Pattern::Exact(dest.host.clone()),
            }],
            ..Default::default()
        })
        .unwrap();
        let mut association = app.transparent_udp(dest).await.unwrap().unwrap();
        let (tx, mut rx) = association.split();
        for n in [4, 1200] {
            tx.send(vec![7; n]).await.unwrap();
            assert_eq!(
                &*timeout(WAIT, rx.recv()).await.unwrap().unwrap(),
                vec![9; n]
            );
        }
        drop(association);
        tcp.shutdown().await.unwrap();
        assert!(timeout(WAIT, peer.wait()).await.unwrap().unwrap().success());
        app.shutdown().await;
        lab.server.kill().await.unwrap();
    })
    .await
    .expect("Headscale registration deadline exceeded");
}

#[tokio::test]
#[ignore = "requires the local Headscale fixture at target/interop/headscale"]
async fn refused_derp_does_not_restart_the_session_or_repeat_the_upgrade() {
    timeout(Duration::from_secs(90), async {
        let relay = Endpoint::new().await;
        let mut lab = Control::with_relay(Some(&relay)).await;
        let profile = profile(&lab.url, "lab-client");
        let app = engine(vec![profile.clone()], vec![]).with_certificate_prompts();
        let GatewayInfo::Untrusted(cert) = app.check_gateway(profile.id).await.unwrap() else {
            panic!("expected local control certificate")
        };
        let profile = cert.confirmed_profile(&profile).unwrap();
        app.configure(&Settings { profiles: vec![profile.clone()], ..Default::default() }).unwrap();
        let id = app.connect(profile.id, lab.key().await).unwrap();
        let observe = async {
            let mut probes = 0;
            let mut refusals = 0;
            loop {
                let (at, request) = derp::serve_response(&relay, derp::REFUSED, true).await;
                match request.as_str() {
                    "GET /derp/latency-check HTTP/1.1\r\n" => {
                        probes += 1;
                        assert!(probes <= 3, "too many latency probes");
                    }
                    "POST /derp HTTP/1.1\r\n" => {
                        refusals += 1;
                        // Cover a full cooldown, including the session's
                        // periodic refresh, then watch the next refusal too.
                        let quiet = if refusals == 1 { 30 } else { 6 };
                        tokio::select! {
                            biased;
                            _ = tokio::time::sleep_until(at + Duration::from_secs(quiet)) => {},
                            _ = relay.listen.accept() => panic!("contacted the relay again during cooldown"),
                        }
                        if refusals == 2 {
                            return;
                        }
                    }
                    _ => panic!("unexpected request to the relay"),
                }
            }
        };
        let check = async {
            let initial = ready(&app, id).await;
            let state = status(&app, id, |s| s.derp_retry.is_some()).await;
            assert_eq!(state.derp_retry, Some(DerpRetry {
                failure: DerpFailure::Http(403), failures: 1, wait_seconds: 30,
            }));
            assert_eq!(state.pid, initial.pid);
            assert_eq!(state.phase, Phase::Ready);
            assert!(state.error.is_none() && state.snapshot.is_some());
            initial.pid
        };
        let ((), pid) = tokio::join!(observe, check);
        let state = status(&app, id, |s| s.derp_retry.is_some_and(|r| r.failures == 2)).await;
        assert_eq!(state.derp_retry, Some(DerpRetry {
            failure: DerpFailure::Http(403), failures: 2, wait_seconds: 120,
        }));
        assert_eq!(state.pid, pid);
        assert_eq!(state.id, id);
        assert_eq!(state.phase, Phase::Ready);
        assert!(matches!(app.take_session_update(id), Some(pagalink_core::SessionUpdate::Active(_))));
        app.shutdown().await;
        lab.server.kill().await.unwrap();
    }).await.expect("local relay test exceeded its deadline");
}

#[tokio::test]
#[ignore = "requires two loopback instances of target/interop/headscale"]
async fn two_headscale_services_isolate_the_same_magicdns_name_ip_and_port() {
    async fn ping(tcp: &mut DuplexStream, expected: &[u8; 4]) {
        let mut reply = [0; 4];
        tcp.write_all(b"ping").await.unwrap();
        timeout(WAIT, tcp.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply, expected);
    }
    timeout(Duration::from_secs(75), async {
        let mut west = Control::launch().await;
        let mut east = Control::launch().await;
        assert_ne!(west.pin, east.pin);
        let mut a = profile(&west.url, "lab-client");
        let mut b = profile(&east.url, "lab-client");
        a.alias = "West".into();
        b.alias = "East".into();
        let app = engine(vec![a.clone(), b.clone()], vec![]).with_certificate_prompts();
        for (p, lab) in [(&mut a, &west), (&mut b, &east)] {
            let GatewayInfo::Untrusted(cert) = app.check_gateway(p.id).await.unwrap() else {
                panic!("expected independent control certificates")
            };
            assert_eq!(cert.sha256, lab.pin);
            *p = cert.confirmed_profile(p).unwrap();
        }
        app.configure(&Settings {
            profiles: vec![a.clone(), b.clone()],
            ..Default::default()
        })
        .unwrap();
        let one = app.connect(a.id, west.key().await).unwrap();
        let two = app.connect(b.id, east.key().await).unwrap();
        let (first, second) = tokio::join!(ready(&app, one), ready(&app, two));
        assert_ne!(first.pid, second.pid);
        let ((mut left, ip), (mut right, other_ip)) =
            tokio::join!(west.echo_peer("west"), east.echo_peer("east"));
        assert_eq!(ip, other_ip);
        let name = Target::new("lab-echo.tail.test", 8443).unwrap();
        let address = Target::new(&ip.to_string(), 8443).unwrap();
        let (west_map, east_map) = tokio::join!(
            until_peer(&app, one, &name.host),
            until_peer(&app, two, &name.host)
        );
        for target in [&name, &address] {
            assert!(west_map.allows(target) && east_map.allows(target));
            assert!(matches!(
                app.open(None, target.clone()).await,
                Err(Fault::RouteAmbiguous)
            ));
        }
        let (mut west_tcp, mut east_tcp) =
            tokio::join!(open(&app, a.id, &name), open(&app, b.id, &name));
        tokio::join!(ping(&mut west_tcp, b"west"), ping(&mut east_tcp, b"east"));
        tokio::join!(
            bulk_echo(&mut west_tcp, "west"),
            bulk_echo(&mut east_tcp, "east")
        );
        // Exercise the overlapping IP on new streams while the original
        // name-based streams stay open in both plugin processes.
        let (mut x, mut y) = tokio::join!(open(&app, a.id, &address), open(&app, b.id, &address));
        tokio::join!(ping(&mut x, b"west"), ping(&mut y, b"east"));
        tokio::try_join!(x.shutdown(), y.shutdown()).unwrap();
        west_tcp.shutdown().await.unwrap();
        assert!(timeout(WAIT, left.wait()).await.unwrap().unwrap().success());
        app.disconnect(a.id).await;
        west.server.kill().await.unwrap();
        assert!(app.open(Some(a.id), address).await.is_err());
        assert_eq!(app.status(b.id).unwrap().pid, second.pid);
        ping(&mut east_tcp, b"east").await;
        east_tcp.shutdown().await.unwrap();
        assert!(
            timeout(WAIT, right.wait())
                .await
                .unwrap()
                .unwrap()
                .success()
        );
        app.shutdown().await;
        east.server.kill().await.unwrap();
    })
    .await
    .expect("independent Headscale services did not finish");
}
