//! A client and two SSH servers live in PagaShell's optional test process.
//! The addresses below are synthetic VPN targets, never system destinations.
use super::*;
use pagalink_core::Entrances;
use tokio::io::copy_bidirectional;

const SSH: u16 = 22;
const SECOND: &str = "10.42.7.9";

async fn listener() -> TcpListener {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap()
}

fn port(listener: &TcpListener) -> u16 {
    listener.local_addr().unwrap().port()
}

async fn node(gateway: &Gateway, host: &str) -> TlsStream<TcpStream> {
    let (socket, peer) = gateway.socket.accept().await.unwrap();
    assert!(peer.ip().is_loopback());
    socket.set_nodelay(true).unwrap();
    let (mut tls, _) = accept_target(gateway, socket, host, SSH).await;
    authorize(&mut tls, 0).await;
    tls
}

struct Pair {
    engine: Engine,
    cfg: Settings,
    listeners: Entrances,
    nodes: [Gateway; 2],
    ids: [SessionId; 2],
    hosts: [&'static str; 2],
    ports: [u16; 2],
}

impl Pair {
    async fn start(mode: &str) -> Self {
        let tun = mode == "tun";
        let mapped = !tun && !mode.starts_with("auto");
        let (a, b) = tokio::join!(Gateway::new(), Gateway::new());
        let hosts = [
            BUSINESS,
            if mapped || mode == "auto-tie" {
                BUSINESS
            } else {
                SECOND
            },
        ];
        let mut cfg = config(&a);
        cfg.profiles.extend(config(&b).profiles);
        cfg.profiles[0].alias = "A".into();
        cfg.profiles[1].alias = "B".into();
        cfg.tunnel_enabled = tun;
        let mut ports = [SSH; 2];
        let mut reserved = Vec::new();
        if mapped {
            for i in 0..2 {
                let local = listener().await;
                ports[i] = port(&local);
                reserved.push(local);
                let mut e = Entry::forward(
                    cfg.profiles[i].id,
                    ports[i],
                    Target::new(hosts[i], SSH).unwrap(),
                );
                e.enabled = true;
                cfg.entries.push(e);
            }
        }
        let engine = Engine::new(&cfg)
            .unwrap()
            .with_test_plugins(support::plugin_dir());
        let ids = [0, 1].map(|i| {
            engine
                .connect(cfg.profiles[i].id, Secret::new(SYNTHETIC_PASSWORD))
                .unwrap()
        });
        let nodes_a = [&a];
        let nodes_b = [&b];
        tokio::join!(
            serve_target(&engine, ids[0], &a, &nodes_a, hosts[0], SSH),
            serve_target(&engine, ids[1], &b, &nodes_b, hosts[1], SSH),
        );
        let mut listeners = Entrances::default();
        drop(reserved);
        if mapped {
            assert_eq!(
                engine
                    .diagnose(None, &Target::new(BUSINESS, SSH).unwrap())
                    .decision
                    .owner(),
                Err(Fault::RouteAmbiguous)
            );
            listeners.synchronize(&cfg, &engine).await.unwrap();
            for e in &cfg.entries {
                assert!(listeners.active(e.id));
                assert_eq!(listeners.bound_port(e.id), Some(e.port));
            }
        } else {
            assert!(cfg.entries.is_empty());
        }
        Self {
            engine,
            cfg,
            listeners,
            nodes: [a, b],
            ids,
            hosts,
            ports,
        }
    }

    async fn shutdown(mut self) {
        self.listeners.shutdown().await;
        self.engine.shutdown().await;
    }

    async fn probe(&self, which: usize) -> (TcpStream, TlsStream<TcpStream>) {
        let (app, tls) = tokio::join!(
            TcpStream::connect((Ipv4Addr::LOCALHOST, self.ports[which])),
            node(&self.nodes[which], self.hosts[which])
        );
        let mut pair = (app.unwrap(), tls);
        exchange(&mut pair, 37).await;
        pair
    }

    async fn auto_probe(&self, which: usize) -> (tokio::io::DuplexStream, TlsStream<TcpStream>) {
        let pin = self.ids[which].profile;
        let dest = Target::new(self.hosts[which], SSH).unwrap();
        let (result, tls) = tokio::join!(
            self.engine.open_file_transfer(dest, Some(pin)),
            node(&self.nodes[which], self.hosts[which])
        );
        let (flow, id) = result.unwrap().unwrap();
        assert_eq!(id, pin);
        let (local, remote) = tokio::io::duplex(128);
        tokio::spawn(flow.relay(remote));
        let mut pair = (local, tls);
        exchange(&mut pair, 49).await;
        pair
    }

    async fn stop_leg(&self, which: usize, revoke: bool) {
        let id = self.ids[which];
        if revoke {
            let gateway = &self.nodes[which];
            self.engine.refresh(id).unwrap();
            gateway
                .exchange(CONFIG_PATH, "200 OK", r#"{"data":{"isLogin":1}}"#)
                .await;
            gateway
                .exchange(
                    RESOURCE_PATH,
                    "200 OK",
                    r#"{"data":{"appList":{"data":{"appInfo":[]}}}}"#,
                )
                .await;
            let mut changes = self.engine.subscribe();
            loop {
                let status = self.engine.status(id.profile).unwrap();
                if let Some(snapshot) = &status.snapshot
                    && snapshot.revision > 1
                {
                    assert_eq!(status.id, id);
                    assert_eq!(status.phase, Phase::Ready);
                    assert!(snapshot.resources.is_empty());
                    break;
                }
                changes.changed().await.unwrap();
            }
        } else {
            self.engine.disconnect(id.profile).await;
        }
        let surviving = self.ids[1 - which].profile;
        let remaining = Target::new(self.hosts[1 - which], SSH).unwrap();
        assert_eq!(
            self.engine.diagnose(None, &remaining).decision.owner(),
            Ok(surviving)
        );
        // A reconnect may neither dial the other VPN nor return unclaimed.
        for host in self.hosts {
            let target = Target::new(host, SSH).unwrap();
            assert!(
                self.engine
                    .open_file_transfer(target, Some(id.profile))
                    .await
                    .is_err()
            );
        }
        if self.cfg.entries.is_empty() {
            return;
        }
        // The fixed listener must still refuse, even with a unique alternative.
        let mut refused = TcpStream::connect((Ipv4Addr::LOCALHOST, self.ports[which]))
            .await
            .unwrap();
        closed(&mut refused).await;
    }
}

async fn closed(socket: &mut TcpStream) {
    match socket.read(&mut [0]).await {
        Ok(0) => (),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => (),
        other => panic!("unauthorized mapping did not close: {other:?}"),
    }
}

async fn exchange(
    pair: &mut (
        impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        TlsStream<TcpStream>,
    ),
    marker: u8,
) {
    let (app, server) = pair;
    app.write_u8(marker).await.unwrap();
    assert_eq!(server.read_u32().await.unwrap(), 0x01000001);
    assert_eq!(server.read_u8().await.unwrap(), marker);
    server.write_all(&[1, 0, 0, 1, marker]).await.unwrap();
    assert_eq!(app.read_u8().await.unwrap(), marker);
}

#[tokio::test]
async fn file_transfer_rechecks_existing_owners_and_refuses_unresolved_ties() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let pair = Pair::start("auto-tie").await;
        assert!(pair.cfg.entries.is_empty());
        let shared = Target::new(BUSINESS, SSH).unwrap();
        assert!(matches!(
            pair.engine.open_file_transfer(shared.clone(), None).await,
            Err(Fault::RouteAmbiguous)
        ));
        assert!(matches!(
            pair.engine
                .open_file_transfer(
                    Target::new(BUSINESS, SSH + 1).unwrap(),
                    Some(pair.ids[0].profile)
                )
                .await,
            Err(Fault::Stale)
        ));
        assert!(matches!(
            pair.engine
                .open_file_transfer(shared.clone(), Some(Uuid::new_v4()))
                .await,
            Err(Fault::Stale)
        ));
        let (mut left, mut right) = tokio::join!(pair.auto_probe(0), pair.auto_probe(1));
        tokio::join!(exchange(&mut left, 11), exchange(&mut right, 22));
        assert!(matches!(
            pair.engine.open_file_transfer(shared.clone(), None).await,
            Err(Fault::RouteAmbiguous)
        ));
        pair.stop_leg(0, true).await;
        assert_eq!(
            pair.engine.diagnose(None, &shared).decision.owner(),
            Ok(pair.ids[1].profile)
        );
        assert_eq!(left.0.read(&mut [0]).await.unwrap(), 0);
        exchange(&mut right, 33).await;
        pair.auto_probe(1).await;
        pair.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn overlapping_fixed_ssh_mappings_never_switch_when_a_vpn_drops() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let pair = Pair::start("mapped").await;
        let shared = Target::new(BUSINESS, SSH).unwrap();
        assert!(matches!(
            pair.engine.open_file_transfer(shared, None).await,
            Err(Fault::RouteAmbiguous)
        ));
        let (mut left, mut right) = tokio::join!(pair.probe(0), pair.probe(1));
        tokio::join!(exchange(&mut left, 11), exchange(&mut right, 22));
        pair.stop_leg(0, false).await;
        closed(&mut left.0).await;
        exchange(&mut right, 33).await;
        pair.probe(1).await;
        pair.shutdown().await;
    })
    .await
    .expect("fixed SSH mappings stalled");
}

#[tokio::test]
async fn fixed_ssh_loses_its_stream_on_revocation_while_both_vpns_stay_online() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let pair = Pair::start("mapped").await;
        let (mut left, mut right) = tokio::join!(pair.probe(0), pair.probe(1));
        pair.stop_leg(1, true).await;
        closed(&mut right.0).await;
        exchange(&mut left, 61).await;
        pair.probe(0).await;
        pair.shutdown().await;
    })
    .await
    .expect("SSH mapping was not revoked");
}

fn interrupted_leg(mode: &str) -> Option<usize> {
    match mode.trim_start_matches("auto-") {
        "drop-a" | "revoke-a" => Some(0),
        "drop-b" | "revoke-b" => Some(1),
        _ => None,
    }
}

struct Shell {
    child: Child,
    output: tokio::io::Lines<BufReader<ChildStdout>>,
    ssh: [u16; 2],
    _home: tempfile::TempDir,
}

impl Shell {
    async fn start() -> Self {
        let program = std::env::var_os("PAGALINK_PAGASHELL_TEST_BIN").expect(
            "set PAGALINK_PAGASHELL_TEST_BIN to the absolute PagaShell Rust test executable",
        );
        let home = tempfile::tempdir().unwrap();
        let mut child = Command::new(program)
            .env_clear()
            .env("HOME", home.path())
            .env("TMPDIR", home.path())
            .current_dir(home.path())
            .kill_on_drop(true)
            .args([
                "pagalink_sftp_fixture",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
        let ssh = loop {
            let line = output
                .next_line()
                .await
                .unwrap()
                .expect("missing PagaShell fixture");
            if let Some(ports) = line.strip_prefix("PAGALINK_FIXTURE ") {
                let (a, b) = ports.split_once(' ').unwrap();
                break [a.parse().unwrap(), b.parse().unwrap()];
            }
        };
        Self {
            child,
            output,
            ssh,
            _home: home,
        }
    }

    async fn run(mut self, mode: &str, ports: [u16; 2], pair: Option<&Pair>) {
        let mut input = self.child.stdin.take().unwrap();
        // Simulate the owner IDs of two already authenticated file sessions.
        // The first unbound attempt must fail before any SSH handshake.
        let pins = if mode == "auto-tie" {
            let [a, b] = pair.unwrap().ids;
            format!(" {} {}", a.profile.simple(), b.profile.simple())
        } else {
            String::new()
        };
        input
            .write_all(format!("{mode} {} {}{pins}\n", ports[0], ports[1]).as_bytes())
            .await
            .unwrap();
        drop(input);
        let mut result = false;
        let mut dropped = None;
        while let Some(line) = self.output.next_line().await.unwrap() {
            if line == "PAGALINK_WRITING" {
                assert!(dropped.is_none());
                let leg = interrupted_leg(mode).expect("unexpected fault injection");
                dropped = Some(Instant::now());
                pair.unwrap().stop_leg(leg, mode.contains("revoke-")).await;
            } else if let Some(stopped) = line.strip_prefix("PAGALINK_STOPPED ") {
                assert_eq!(stopped, mode);
                let elapsed = dropped.unwrap().elapsed();
                assert!(elapsed < WAIT);
                println!("{line} elapsed_ms={}", elapsed.as_millis());
                result = true;
            } else if line.starts_with("PAGALINK_RESULT ") {
                assert!(interrupted_leg(mode).is_none());
                assert_eq!(line.split_whitespace().nth(1), Some(mode));
                println!("{line}");
                result = true;
            }
        }
        assert!(self.child.wait().await.unwrap().success());
        assert!(result, "missing copy or interruption confirmation");
    }
}

async fn relay_node(gateway: &Gateway, host: &str, port: u16) {
    let tls = node(gateway, host).await;
    let peer = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    peer.set_nodelay(true).unwrap();
    // Either the SSH client or the VPN may close first. The SFTP fixture
    // verifies content and the interrupted user's result independently.
    let _ = forward_node(tls, peer).await;
}

async fn sample(mode: &str) {
    let shell = Shell::start().await;
    let ssh = shell.ssh;
    if mode == "direct" {
        shell.run(mode, ssh, None).await;
        return;
    }
    let pair = Pair::start(mode).await;
    let auto = mode.starts_with("auto");
    let sibling = if !auto && let Some(leg) = interrupted_leg(mode) {
        Some(pair.probe(1 - leg).await)
    } else {
        None
    };
    let auto_sibling = if auto && let Some(leg) = interrupted_leg(mode) {
        Some(pair.auto_probe(1 - leg).await)
    } else {
        None
    };
    let copy = async {
        if auto {
            assert!(!pair.cfg.tunnel_enabled && pair.cfg.entries.is_empty());
            let server = pagalink_pagashell::bind_fixture(
                pair.engine.clone(),
                &shell._home.path().join("link"),
                shell.child.id().unwrap(),
            )
            .unwrap();
            tokio::select! {
                () = server => panic!("automatic file entrance stopped"),
                () = shell.run(mode, pair.ports, Some(&pair)) => (),
            }
        } else if mode == "tun" {
            with_stack(pair.engine.clone(), pair.cfg.clone(), async |channel| {
                // A small TCP adapter lets the unmodified SSH client use the
                // userspace stack. The two destinations must be unambiguous.
                let clients = [listener().await, listener().await];
                let ports = clients.each_ref().map(port);
                let bridge = async |i: usize| {
                    let (mut local, _) = clients[i].accept().await.unwrap();
                    local.set_nodelay(true).unwrap();
                    let mut app = channel
                        .tcp_connect(
                            (LOCAL, 29610 + i as u16).into(),
                            (pair.hosts[i].parse::<IpAddr>().unwrap(), SSH).into(),
                        )
                        .await
                        .unwrap();
                    let _ = copy_bidirectional(&mut local, &mut app).await;
                };
                tokio::join!(shell.run(mode, ports, None), bridge(0), bridge(1));
            })
            .await;
        } else {
            shell.run(mode, pair.ports, Some(&pair)).await;
        }
        if let Some(mut stream) = sibling {
            exchange(&mut stream, 91).await;
            pair.probe(1 - interrupted_leg(mode).unwrap()).await;
        }
        if let Some(mut stream) = auto_sibling {
            exchange(&mut stream, 92).await;
            pair.auto_probe(1 - interrupted_leg(mode).unwrap()).await;
        }
    };
    let relays = async {
        tokio::join!(
            relay_node(&pair.nodes[0], pair.hosts[0], ssh[0]),
            relay_node(&pair.nodes[1], pair.hosts[1], ssh[1])
        );
        std::future::pending::<()>().await
    };
    tokio::select! { () = copy => (), () = relays => unreachable!() }
    pair.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the PagaShell Rust SFTP fixture, see docs/cross-vpn-transfer.md"]
async fn pagashell_sftp_across_two_atrust_sessions() {
    LazyLock::force(&LOGIN_CONFIG);
    let filter = std::env::var("PAGALINK_SFTP_CASE").ok();
    let mut ran = false;
    for mode in [
        "direct",
        "mapped",
        "auto",
        "auto-tie",
        "tun",
        "staged",
        "drop-a",
        "drop-b",
        "revoke-a",
        "revoke-b",
        "auto-drop-a",
        "auto-drop-b",
        "auto-revoke-a",
        "auto-revoke-b",
    ] {
        if filter.as_deref().is_none_or(|case| case == mode) {
            ran = true;
            timeout(Duration::from_secs(40), sample(mode))
                .await
                .unwrap_or_else(|_| panic!("{mode} stalled"));
        }
    }
    assert!(ran, "unknown SFTP case");
}
