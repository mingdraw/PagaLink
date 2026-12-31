//! T02–T12 over real child processes, loopback sockets and in-memory project services.
//! No customer addresses, gateways, credentials or DNS queries.
#[path = "support/https.rs"]
mod https;
mod support;
use pagalink_contracts::{wire::*, *};
use pagalink_core::{Engine, Entrances, LocalAuth, ProfileStatus};
use std::{net::Ipv4Addr, process::Stdio, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{Instant, sleep, timeout},
};

const DB: &str = "db.corp.test";
const WAIT: Duration = Duration::from_secs(8);
// A test may spawn a process while another test closes its listening socket.
// Isolate the fixture lifetimes, retaining concurrent clients and sessions within each case.
static LAB: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
fn rule(id: Uuid, pat: &str, kind: RuleKind, port: Option<u16>) -> Rule {
    Rule {
        id: Uuid::new_v4(),
        profile: id,
        pattern: Pattern::parse(pat).unwrap(),
        kind,
        port,
    }
}

struct Lab {
    engine: Engine,
    entries: Entrances,
    cfg: Settings,
    a: Uuid,
    b: Uuid,
    _guard: tokio::sync::MutexGuard<'static, ()>,
}
enum Ingress {
    Mixed,
    Unified,
    #[cfg(target_os = "macos")]
    Tunnel,
}
impl Lab {
    async fn new(mfa: bool) -> Self {
        Self::setup(mfa, Ingress::Mixed).await
    }
    async fn unified() -> Self {
        Self::setup(false, Ingress::Unified).await
    }
    async fn setup(mfa: bool, ingress: Ingress) -> Self {
        Self::launch(mfa, ingress, false).await
    }
    async fn launch(mfa: bool, ingress: Ingress, embedded: bool) -> Self {
        let _guard = LAB.lock().await;
        let mut profiles = vec![Profile::demo(false), Profile::demo(true)];
        let (a, b) = (profiles[0].id, profiles[1].id);
        for p in &mut profiles {
            p.demo_mfa = mfa;
        }
        let mut reserved = vec![];
        // Avoid the OS ephemeral range used by concurrently connecting test clients.
        static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(20120);
        let count = match ingress {
            Ingress::Mixed => 5,
            Ingress::Unified => 1,
            #[cfg(target_os = "macos")]
            Ingress::Tunnel => 0,
        };
        while reserved.len() < count {
            let port = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            assert!(port < 30000);
            if let Ok(listener) = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
                reserved.push(listener);
            }
        }
        let port = |i: usize| reserved[i].local_addr().unwrap().port();
        let mut entries = match ingress {
            #[cfg(target_os = "macos")]
            Ingress::Tunnel => vec![],
            Ingress::Unified => vec![Entry::socks(None, port(0))],
            Ingress::Mixed => vec![
                Entry::forward(a, port(0), Target::new(DB, 5432).unwrap()),
                Entry::forward(b, port(1), Target::new(DB, 5432).unwrap()),
                Entry::socks(Some(a), port(2)),
                Entry::socks(Some(b), port(3)),
                Entry::socks(None, port(4)),
            ],
        };
        for entry in &mut entries {
            entry.enabled = true;
        }
        let cfg = Settings {
            profiles,
            entries,
            ..Default::default()
        };
        let engine = if embedded {
            Engine::with_launcher(
                &cfg,
                pagalink_core::InProcessLauncher(pagalink_session::embedded),
            )
            .unwrap()
        } else {
            Engine::new(&cfg)
                .unwrap()
                .with_test_plugins(support::plugin_dir())
        };
        drop(reserved);
        let mut entries = Entrances::default();
        entries.synchronize(&cfg, &engine).await.unwrap();
        Self {
            engine,
            entries,
            cfg,
            a,
            b,
            _guard,
        }
    }
    async fn wait(&self, id: Uuid, check: impl Fn(&ProfileStatus) -> bool) -> ProfileStatus {
        let start = Instant::now();
        loop {
            let s = self.engine.status(id).unwrap();
            if check(&s) {
                return s;
            }
            assert!(s.phase != Phase::Failed, "session failed: {:?}", s.error);
            assert!(
                start.elapsed() < WAIT,
                "unexpected session state {:?}, error {:?}",
                s.phase,
                s.error
            );
            sleep(Duration::from_millis(5)).await;
        }
    }
    async fn phase(&self, id: Uuid, phase: Phase) -> ProfileStatus {
        self.wait(id, |s| s.phase == phase).await
    }
    async fn start(&self, id: Uuid) -> ProfileStatus {
        self.engine.connect(id, Secret::new("")).unwrap();
        self.phase(id, Phase::Ready).await
    }
    async fn both(&self) {
        let (a, b) = tokio::join!(self.start(self.a), self.start(self.b));
        assert_ne!(a.pid, b.pid);
    }
    async fn update(&self, action: DemoAction) {
        let s = self.engine.status(self.a).unwrap();
        let rev = s.snapshot.unwrap().revision;
        self.engine.demo_action(s.id, action).unwrap();
        self.wait(self.a, |s| {
            s.snapshot.as_ref().is_some_and(|n| n.revision > rev)
        })
        .await;
    }
    fn auth(&self, i: usize) -> Arc<LocalAuth> {
        self.entries.auth(self.cfg.entries[i].id).unwrap()
    }
    async fn socket(&self, i: usize) -> TcpStream {
        let s = TcpStream::connect((Ipv4Addr::LOCALHOST, self.cfg.entries[i].port))
            .await
            .unwrap();
        s.set_nodelay(true).unwrap();
        s
    }
    async fn socks(&self, i: usize, name: &str, port: u16, expected: u8) -> TcpStream {
        let mut s = self.socket(i).await;
        let auth = self.auth(i);
        let mut req = vec![5, 1, 2, 1, auth.username().len() as u8];
        req.extend(auth.username().as_bytes());
        req.push(auth.password().len() as u8);
        req.extend(auth.password().as_bytes());
        req.extend([5, 1, 0]);
        if let Ok(ip) = name.parse::<Ipv4Addr>() {
            req.push(1);
            req.extend(ip.octets());
        } else {
            req.extend([3, name.len() as u8]);
            req.extend(name.as_bytes());
        }
        req.extend(port.to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut response = [0; 14];
        timeout(WAIT, s.read_exact(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&response[..6], &[5, 2, 1, 0, 5, expected]);
        s
    }
    async fn authenticate_with(
        &self,
        entrance: usize,
        auth: &LocalAuth,
        accepted: bool,
    ) -> TcpStream {
        let mut socket = self.socket(entrance).await;
        let mut request = vec![5, 1, 2, 1, auth.username().len() as u8];
        request.extend(auth.username().as_bytes());
        request.push(auth.password().len() as u8);
        request.extend(auth.password().as_bytes());
        socket.write_all(&request).await.unwrap();
        let mut reply = [0; 4];
        timeout(WAIT, socket.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, [5, 2, 1, u8::from(!accepted)]);
        socket
    }
    async fn authenticated(&self, entrance: usize, credential: usize) -> TcpStream {
        self.authenticate_with(entrance, &self.auth(credential), entrance == credential)
            .await
    }
    async fn finish(mut self) {
        self.entries.shutdown().await;
        self.engine.shutdown().await;
        for entry in self.cfg.entries {
            assert!(
                TcpListener::bind((Ipv4Addr::LOCALHOST, entry.port))
                    .await
                    .is_ok()
            );
        }
    }
}

async fn greeting(s: &mut TcpStream, expected: &str) {
    let mut buf = vec![0; expected.len()];
    timeout(WAIT, s.read_exact(&mut buf))
        .await
        .expect("greeting timeout")
        .unwrap();
    assert_eq!(buf, expected.as_bytes());
}
async fn echo(s: &mut TcpStream, text: &str) {
    s.write_all(text.as_bytes()).await.unwrap();
    greeting(s, text).await;
}
async fn closed(s: &mut TcpStream) {
    let mut buf = [0; 1];
    let n = timeout(Duration::from_secs(2), s.read(&mut buf))
        .await
        .expect("did not close");
    assert!(matches!(n, Ok(0) | Err(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn t04_two_orders_each_100_requests_per_project() {
    let mut lab = Lab::new(false).await;
    let exit = attach_exit(&mut lab).await;
    lab.phase(exit, Phase::Ready).await;
    check_markers(lab).await;
}

async fn attach_exit(lab: &mut Lab) -> Uuid {
    let server = https::Endpoint::new().await;
    let mut p = Profile {
        protocol: Protocol::Mihomo,
        alias: "Loopback exit".into(),
        gateway: server.origin(),
        options: ConnectionOptions::Mihomo {
            subscription: Uuid::new_v4(),
        },
        ..Profile::demo(false)
    };
    let id = p.id;
    p.certificate = Some(GatewayCertificate {
        profile: id,
        protocol: p.protocol,
        target: p.https_endpoint().unwrap(),
        sha256: server.fingerprint,
        not_after: now() + 3600,
        name_matches: true,
    });
    let link = Secret::new(format!("{}/policy", p.gateway));
    lab.cfg.profiles.push(p);
    lab.cfg.egress.selected = Some(id);
    lab.engine.configure(&lab.cfg).unwrap();
    tokio::spawn(async move {
        let Ok(mut stream) = server.accept().await else {
            return;
        };
        let mut request = [0; 4096];
        let mut n = 0;
        while !request[..n].windows(4).any(|w| w == b"\r\n\r\n") {
            let read = stream.read(&mut request[n..]).await.unwrap();
            assert!(read > 0, "missing or oversized subscription request");
            n += read;
        }
        assert!(request[..n].starts_with(b"GET /policy "));
        let doc = "rules: ['DOMAIN-SUFFIX,corp.test,REJECT','MATCH,REJECT']";
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            doc.len(),
            doc
        );
        stream.write_all(reply.as_bytes()).await.unwrap();
        stream.shutdown().await.ok();
    });
    lab.engine.connect(id, link).unwrap();
    id
}

#[tokio::test]
async fn switching_remaining_traffic_keeps_both_vpn_streams_and_offline_claims() {
    let mut lab = Lab::new(false).await;
    lab.both().await;
    let (mut a, mut b) = tokio::join!(lab.socket(0), lab.socket(1));
    greeting(&mut a, "A 10.0.0.8:5432\n").await;
    greeting(&mut b, "B 10.0.0.8:5432\n").await;
    let target = Target::new(DB, 5432).unwrap();
    let other = Target::new("other.test", 443).unwrap();
    for _ in 0..2 {
        let exit = attach_exit(&mut lab).await;
        lab.phase(exit, Phase::Ready).await;
        let diag = lab.engine.diagnose(None, &target);
        assert_eq!(diag.decision.owner(), Err(Fault::RouteAmbiguous));
        assert!(diag.egress_match.is_none());
        assert_eq!(
            lab.engine
                .diagnose(None, &other)
                .egress_match
                .unwrap()
                .subscription,
            exit
        );
        assert!(matches!(
            lab.engine.transparent(other.clone()).await,
            Err(Fault::ClashRejected)
        ));
        echo(&mut a, "A retained").await;
        echo(&mut b, "B retained").await;
        lab.engine.disconnect(exit).await;
        echo(&mut a, "A during switch").await;
        echo(&mut b, "B during switch").await;
    }
    lab.cfg
        .rules
        .push(rule(lab.a, DB, RuleKind::Explicit, Some(5432)));
    lab.engine.configure(&lab.cfg).unwrap();
    lab.engine.disconnect_many([lab.a, lab.b]).await;
    let exit = attach_exit(&mut lab).await;
    lab.phase(exit, Phase::Ready).await;
    for kind in [RuleKind::Explicit, RuleKind::Confirmed] {
        lab.cfg.rules[0].kind = kind;
        lab.engine.configure(&lab.cfg).unwrap();
        assert!(matches!(
            lab.engine.transparent(target.clone()).await,
            Err(Fault::ProfileOffline)
        ));
        assert!(lab.engine.diagnose(None, &target).egress_match.is_none());
    }
    lab.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn embedded_two_orders_400_same_address_and_half_close() {
    check_markers(Lab::launch(false, Ingress::Mixed, true).await).await;
}

async fn check_markers(lab: Lab) {
    for order in [[lab.a, lab.b], [lab.b, lab.a]] {
        for id in order {
            lab.start(id).await;
        }
        for i in 0..100 {
            for (index, marker) in ["A", "B"].iter().enumerate() {
                let mut s = match i % 3 {
                    0 => lab.socket(index).await,
                    1 => lab.socks(index + 2, "DB.CORP.TEST.", 5432, 0).await,
                    _ => lab.socks(index + 2, "10.0.0.8", 5432, 0).await,
                };
                greeting(&mut s, &format!("{marker} 10.0.0.8:5432\n")).await;
                s.write_all(b"half-close").await.unwrap();
                s.shutdown().await.unwrap();
                greeting(&mut s, "half-close").await;
                closed(&mut s).await;
            }
        }
        for id in order {
            lab.engine.disconnect(id).await;
        }
    }
    lab.finish().await;
}

#[tokio::test]
async fn desktop_demo_requires_matching_protocol_generation_and_marker() {
    let lab = Lab::new(false).await;
    lab.both().await;
    let a = lab.engine.status(lab.a).unwrap().id;
    let b = lab.engine.status(lab.b).unwrap().id;
    tokio::try_join!(
        lab.engine.verify_demo(a, Protocol::DemoA),
        lab.engine.verify_demo(b, Protocol::DemoB)
    )
    .unwrap();
    for id in [a, b] {
        let s = lab.engine.status(id.profile).unwrap();
        assert_eq!((s.sent, s.received, s.flows), (16, 32, 0));
    }
    assert_eq!(
        lab.engine.verify_demo(b, Protocol::DemoA).await,
        Err(Fault::InvalidProfile)
    );
    assert_eq!(
        lab.engine.verify_demo(a, Protocol::ATrust).await,
        Err(Fault::Unsupported)
    );
    lab.engine.disconnect(lab.a).await;
    lab.start(lab.a).await;
    assert_eq!(
        lab.engine.verify_demo(a, Protocol::DemoA).await,
        Err(Fault::Stale)
    );
    assert_eq!(lab.engine.status(lab.a).unwrap().sent, 0);
    lab.finish().await;
}

#[tokio::test]
async fn t03_t05_confirmed_overlap_explicit_override_and_split_dns() {
    let mut lab = Lab::new(false).await;
    lab.both().await;
    for (i, expected) in [(2, "A 10.0.0.11:443\n"), (3, "B 10.0.0.12:443\n")] {
        greeting(&mut lab.socks(i, "split.corp.test", 443, 0).await, expected).await;
    }
    lab.socks(4, DB, 5432, 2).await;
    lab.cfg.rules = vec![
        rule(lab.a, "10.0.0.0/8", RuleKind::Confirmed, None),
        rule(lab.b, "10.0.0.0/24", RuleKind::Confirmed, None),
    ];
    lab.engine.configure(&lab.cfg).unwrap();
    lab.socks(4, "10.0.0.8", 5432, 2).await;
    lab.cfg
        .rules
        .push(rule(lab.a, "10.0.0.8", RuleKind::Explicit, Some(5432)));
    lab.cfg
        .rules
        .push(rule(lab.b, DB, RuleKind::Explicit, None));
    lab.engine.configure(&lab.cfg).unwrap();
    greeting(
        &mut lab.socks(4, "10.0.0.8", 5432, 0).await,
        "A 10.0.0.8:5432\n",
    )
    .await;
    greeting(&mut lab.socks(4, DB, 5432, 0).await, "B 10.0.0.8:5432\n").await;
    lab.socks(4, "10.0.0.8", 22, 2).await;
    lab.socks(4, DB, 23, 2).await;
    lab.socks(2, "unknown.example", 5432, 2).await;
    lab.engine.disconnect(lab.a).await;
    greeting(
        &mut lab.socks(4, "10.0.0.8", 5432, 0).await,
        "B 10.0.0.8:5432\n",
    )
    .await;
    lab.start(lab.a).await;
    greeting(
        &mut lab.socks(4, "10.0.0.8", 5432, 0).await,
        "A 10.0.0.8:5432\n",
    )
    .await;
    lab.cfg.rules.push(rule(
        lab.a,
        "split.corp.test",
        RuleKind::Preferred { last: 443 },
        Some(443),
    ));
    lab.engine.configure(&lab.cfg).unwrap();
    greeting(
        &mut lab.socks(4, "split.corp.test", 443, 0).await,
        "A 10.0.0.11:443\n",
    )
    .await;
    lab.engine.disconnect(lab.a).await;
    greeting(
        &mut lab.socks(4, "split.corp.test", 443, 0).await,
        "B 10.0.0.12:443\n",
    )
    .await;
    lab.socks(2, "split.corp.test", 443, 3).await;
    lab.finish().await;
}

#[tokio::test]
async fn t15_one_listener_routes_ip_and_hostname_to_independent_sessions() {
    let mut lab = Lab::unified().await;
    let entry = lab.cfg.entries[0].clone();
    let credentials = lab.auth(0);
    lab.both().await;
    lab.socks(0, "split.corp.test", 443, 2).await;
    lab.cfg.rules = vec![
        rule(
            lab.a,
            "split.corp.test",
            RuleKind::Preferred { last: 443 },
            Some(443),
        ),
        rule(
            lab.b,
            "10.0.0.8",
            RuleKind::Preferred { last: 5432 },
            Some(5432),
        ),
    ];
    lab.engine.configure(&lab.cfg).unwrap();
    let (mut name, mut ip) = tokio::join!(
        lab.socks(0, "split.corp.test", 443, 0),
        lab.socks(0, "10.0.0.8", 5432, 0)
    );
    greeting(&mut name, "A 10.0.0.11:443\n").await;
    greeting(&mut ip, "B 10.0.0.8:5432\n").await;
    lab.engine.disconnect(lab.a).await;
    closed(&mut name).await;
    echo(&mut ip, "active").await;
    greeting(
        &mut lab.socks(0, "split.corp.test", 443, 0).await,
        "B 10.0.0.12:443\n",
    )
    .await;
    lab.start(lab.a).await;
    greeting(
        &mut lab.socks(0, "split.corp.test", 443, 0).await,
        "A 10.0.0.11:443\n",
    )
    .await;
    assert_eq!(lab.entries.bound_port(entry.id), Some(entry.port));
    assert!(Arc::ptr_eq(&credentials, &lab.auth(0)));
    lab.finish().await;
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn t14_virtual_dns_to_tunnel_and_failover_without_system_routes() {
    use etherparse::{PacketBuilder, SlicedPacket, TransportSlice};
    use tokio::net::UnixDatagram;
    const SOURCE: [u8; 4] = [198, 19, 0, 1];
    let mut lab = Lab::setup(false, Ingress::Tunnel).await;
    assert!(lab.cfg.entries.is_empty());
    lab.cfg.tunnel_enabled = true;
    lab.cfg.tunnel_all = true;
    lab.both().await;
    // Exercise the exact intersections saved by the unified route picker,
    // including its canonical single-address IPv4 range representation.
    let sessions = lab.engine.statuses();
    let choices =
        pagalink_core::Router::compile(&lab.cfg)
            .unwrap()
            .conflicts(sessions.iter().flat_map(|(id, s)| {
                s.snapshot
                    .as_ref()
                    .unwrap()
                    .resources
                    .iter()
                    .map(|r| (*id, r))
            }));
    for (name, port, owner) in [
        ("split.corp.test", 443, lab.b),
        ("10.0.0.8", 5432, lab.a),
        ("192.0.2.53", 53, lab.b),
    ] {
        let overlap = choices
            .items
            .iter()
            .find(|r| r.pattern.matches(name) && r.first == port && r.last == port)
            .unwrap();
        lab.cfg.rules.push(overlap.preference(owner));
    }
    lab.engine.configure(&lab.cfg).unwrap();
    let (app, host) = UnixDatagram::pair().unwrap();
    let network = pagalink_tun::test_packets(app, lab.engine.clone(), &lab.cfg);
    let client = async {
        let mut frame = vec![0, 0, 0, 2];
        let question=b"\x46\x20\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05split\x04corp\x04test\x00\x00\x01\x00\x01";
        PacketBuilder::ipv4(SOURCE, [198, 19, 0, 2], 64)
            .udp(33211, 53)
            .write(&mut frame, question)
            .unwrap();
        // A single malformed UDP packet/fragment must not end the pump.
        let mut malformed = frame.clone();
        malformed[28..30].copy_from_slice(&u16::MAX.to_be_bytes());
        host.send(&malformed).await.unwrap();
        let mut fragment = frame.clone();
        fragment[10] |= 0x20;
        host.send(&fragment).await.unwrap();
        host.send(&frame).await.unwrap();
        let mut reply = [0u8; 1504];
        let len = host.recv(&mut reply).await.unwrap();
        assert_eq!(&reply[..4], &[0, 0, 0, 2]);
        let Some(TransportSlice::Udp(udp)) =
            SlicedPacket::from_ip(&reply[4..len]).unwrap().transport
        else {
            panic!("no UDP DNS response")
        };
        assert_eq!((udp.source_port(), udp.destination_port()), (53, 33211));
        let response = udp.payload();
        assert_eq!(&response[..8], b"\x46\x20\x81\x80\x00\x01\x00\x01");
        let address: [u8; 4] = response[response.len() - 4..].try_into().unwrap();
        assert_eq!(&address[..2], &[198, 19]);
        for (port, destination, service, greeting) in [
            (34100, [10, 0, 0, 8], 5432, "A 10.0.0.8:5432\n"),
            (34101, address, 443, "B 10.0.0.12:443\n"),
            (34111, [192, 0, 2, 53], 53, "B"),
            (34102, address, 443, "A 10.0.0.11:443\n"),
            (34112, [192, 0, 2, 53], 53, "A"),
            (34103, address, 443, "B 10.0.0.12:443\n"),
            (34113, [192, 0, 2, 53], 53, "B"),
        ] {
            if port == 34102 {
                lab.engine.disconnect(lab.b).await;
            } else if port == 34103 {
                lab.start(lab.b).await;
            }
            frame.truncate(4);
            PacketBuilder::ipv4(SOURCE, destination, 64)
                .tcp(port, service, 5100, 65535)
                .syn()
                .write(&mut frame, &[])
                .unwrap();
            host.send(&frame).await.unwrap();
            loop {
                let len = host.recv(&mut reply).await.unwrap();
                let Some(TransportSlice::Tcp(tcp)) =
                    SlicedPacket::from_ip(&reply[4..len]).unwrap().transport
                else {
                    continue;
                };
                if tcp.destination_port() != port {
                    continue;
                }
                assert!(!tcp.rst());
                if tcp.syn() {
                    assert!(tcp.ack());
                    frame.truncate(4);
                    let dns = b"\x00\x1a\x46\x20\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03lab\x04test\x00\x00\x01\x00\x01";
                    PacketBuilder::ipv4(SOURCE, destination, 64)
                        .tcp(port, service, 5101, 65535)
                        .ack(tcp.sequence_number().wrapping_add(1))
                        .write(&mut frame, if service == 53 { dns } else { &[] })
                        .unwrap();
                    host.send(&frame).await.unwrap();
                } else if !tcp.payload().is_empty() {
                    if service == 53 {
                        let ip = if greeting == "B" { 12 } else { 11 };
                        assert_eq!(&tcp.payload()[..6], &[0, 42, 0x46, 0x20, 0x81, 0x80]);
                        assert_eq!(&tcp.payload()[40..], &[10, 0, 0, ip]);
                    } else {
                        assert_eq!(tcp.payload(), greeting.as_bytes());
                    }
                    break;
                }
            }
        }
    };
    tokio::select! {
        r=network=>panic!("unexpected packet pump exit: {r:?}"),
        done=tokio::time::timeout(Duration::from_secs(5),client)=>done.expect("virtual DNS/TCP packet timeout"),
    }
    lab.finish().await;
}

#[tokio::test]
async fn t06_t07_one_sided_faults_revocation_and_crash_preserve_other_streams() {
    let lab = Lab::new(false).await;
    lab.both().await;
    revoke_and_reconnect(lab).await;
}

#[tokio::test]
async fn embedded_revocation_and_failed_task_leave_peer_and_host_running() {
    let lab = Lab::launch(false, Ingress::Mixed, true).await;
    let (a, b) = tokio::join!(lab.start(lab.a), lab.start(lab.b));
    assert!(a.pid.is_none() && b.pid.is_none());
    assert_eq!(a.plugin_version.unwrap().ipc, b.plugin_version.unwrap().ipc);
    revoke_and_reconnect(lab).await;
}

async fn revoke_and_reconnect(lab: Lab) {
    let mut b = lab.socket(1).await;
    greeting(&mut b, "B 10.0.0.8:5432\n").await;
    let mut a = lab.socket(0).await;
    greeting(&mut a, "A 10.0.0.8:5432\n").await;
    let mut ssh = lab.socks(2, "ssh.corp.test", 22, 0).await;
    greeting(&mut ssh, "A 10.0.0.8:22\n").await;
    lab.update(DemoAction::TimeoutDns).await;
    lab.socks(2, DB, 5432, 4).await;
    lab.update(DemoAction::OnlyIpv6).await;
    lab.socks(2, DB, 5432, 8).await;
    lab.update(DemoAction::Recover).await;
    lab.update(DemoAction::RevokeDbAddress).await;
    assert!(
        lab.engine
            .status(lab.a)
            .unwrap()
            .snapshot
            .unwrap()
            .allows(&Target::new(DB, 5432).unwrap())
    );
    closed(&mut a).await;
    lab.socks(2, DB, 5432, 2).await;
    echo(&mut ssh, "still authorized on port 22").await;
    echo(&mut b, "unrelated peer").await;
    lab.update(DemoAction::Recover).await;
    let mut a = lab.socket(0).await;
    greeting(&mut a, "A 10.0.0.8:5432\n").await;
    lab.update(DemoAction::RevokeDb).await;
    closed(&mut a).await;
    lab.socks(2, DB, 5432, 2).await;
    echo(&mut ssh, "unchanged").await;
    echo(&mut b, "live").await;
    let old = lab.engine.status(lab.a).unwrap().id;
    lab.engine.demo_action(old, DemoAction::Exit).unwrap();
    lab.phase(lab.a, Phase::Failed).await;
    closed(&mut ssh).await;
    closed(&mut lab.socket(0).await).await;
    lab.socks(2, DB, 5432, 3).await;
    echo(&mut b, "still B").await;
    let fresh = lab.start(lab.a).await.id;
    assert_ne!(fresh.generation, old.generation);
    assert_eq!(
        lab.engine.demo_action(old, DemoAction::Exit),
        Err(Fault::Stale)
    );
    echo(&mut b, "still B again").await;
    lab.finish().await;
}

#[tokio::test]
async fn t08_mfa_cannot_be_replayed_or_cross_profiles() {
    let lab = Lab::new(true).await;
    for id in [lab.a, lab.b] {
        lab.engine.connect(id, Secret::new("")).unwrap();
    }
    let (a, b) = tokio::join!(
        lab.phase(lab.a, Phase::Waiting),
        lab.phase(lab.b, Phase::Waiting)
    );
    let (qa, qb) = (a.challenge.unwrap().id, b.challenge.unwrap().id);
    let code = || Secret::new("246810");
    assert_eq!(lab.engine.answer(a.id, qb, code()), Err(Fault::Stale));
    lab.engine.answer(b.id, qb, code()).unwrap();
    assert_eq!(lab.engine.answer(b.id, qb, code()), Err(Fault::Stale));
    lab.engine.disconnect(lab.a).await;
    lab.engine.connect(lab.a, Secret::new("")).unwrap();
    let next = lab.phase(lab.a, Phase::Waiting).await;
    assert_eq!(lab.engine.answer(a.id, qa, code()), Err(Fault::Stale));
    lab.engine
        .answer(next.id, next.challenge.unwrap().id, code())
        .unwrap();
    lab.phase(lab.a, Phase::Ready).await;
    lab.phase(lab.b, Phase::Ready).await;
    lab.finish().await;
}

#[tokio::test]
async fn repeated_tcp_outcomes_keep_target_diagnostics_without_per_open_notifications() {
    let lab = Lab::new(false).await;
    lab.start(lab.a).await;
    let mut events = lab.engine.subscribe();
    let db = Target::new(DB, 5432).unwrap();
    let ssh = Target::new("ssh.corp.test", 22).unwrap();
    drop(lab.engine.open(Some(lab.a), db.clone()).await.unwrap());
    assert!(events.has_changed().unwrap());
    events.borrow_and_update();
    let first = lab.engine.diagnose(Some(lab.a), &db).recent_tcp.unwrap();
    for _ in 0..8 {
        drop(lab.engine.open(Some(lab.a), ssh.clone()).await.unwrap());
    }
    assert!(!events.has_changed().unwrap());
    let status = lab.engine.status(lab.a).unwrap();
    assert_eq!(status.opened, 9);
    assert_eq!(
        lab.engine.diagnose(Some(lab.a), &db).recent_tcp,
        Some(first)
    );
    assert_eq!(
        lab.engine.diagnose(Some(lab.a), &ssh).recent_tcp,
        status.last_tcp
    );
    assert!(
        status
            .last_tcp
            .is_some_and(|a| a.when >= first.when && a.result.is_ok())
    );
    drop(lab.engine.open(None, ssh.clone()).await.unwrap());
    assert!(events.has_changed().unwrap());
    assert!(lab.engine.diagnose(None, &ssh).recent_tcp.unwrap().unified);
    lab.finish().await;
}

#[tokio::test]
async fn t09_sleep_fences_dials_retains_streams_and_never_restarts_a_stopped_vpn() {
    let lab = Lab::new(false).await;
    lab.both().await;
    let before = lab.engine.statuses();
    let mut peer = lab.socket(1).await;
    greeting(&mut peer, "B 10.0.0.8:5432\n").await;
    let db = Target::new(DB, 5432).unwrap();
    lab.engine.suspend();
    lab.engine.suspend();
    lab.engine.controller_tick();
    for id in [lab.a, lab.b] {
        let status = lab.engine.status(id).unwrap();
        assert_eq!(status.phase, Phase::Preparing);
        assert!(status.snapshot.unwrap().allows(&db));
        assert_eq!(
            lab.engine.diagnose(Some(id), &db).authorization,
            Err(Fault::ProfileOffline)
        );
        assert!(matches!(
            lab.engine.open(Some(id), db.clone()).await,
            Err(Fault::ProfileOffline)
        ));
    }
    assert!(!lab.engine.unclaimed(&db));
    assert!(matches!(
        lab.engine.transparent(db.clone()).await,
        Err(Fault::ProfileOffline)
    ));
    lab.engine.resume(None);
    for id in [lab.a, lab.b] {
        let next = lab.phase(id, Phase::Ready).await;
        assert_eq!(next.id, before[&id].id);
        assert_eq!(next.pid, before[&id].pid);
        assert!(next.snapshot.unwrap().refresh_epoch > 0);
    }
    echo(&mut peer, "same address, healthy after wake").await;
    lab.engine.suspend();
    lab.engine.disconnect(lab.a).await;
    lab.engine.resume(None);
    lab.phase(lab.b, Phase::Ready).await;
    assert_eq!(lab.engine.status(lab.a).unwrap().phase, Phase::Offline);
    assert!(lab.engine.open(Some(lab.a), db).await.is_err());
    echo(&mut peer, "still on B").await;
    lab.finish().await;
}

#[tokio::test]
async fn t09_wake_recovers_only_the_broken_channel_and_respects_server_logout() {
    let lab = Lab::new(false).await;
    lab.both().await;
    let a = lab.engine.status(lab.a).unwrap().id;
    let b = lab.engine.status(lab.b).unwrap().id;
    let mut peer = lab.socket(1).await;
    greeting(&mut peer, "B 10.0.0.8:5432\n").await;
    lab.engine.demo_action(a, DemoAction::DropChannel).unwrap();
    lab.phase(lab.a, Phase::Reconnecting).await;
    lab.engine.suspend();
    // Longer than the first reconnect delay, including the full jitter.
    sleep(Duration::from_millis(1300)).await;
    assert_eq!(lab.engine.status(lab.a).unwrap().id, a);
    assert_eq!(lab.engine.status(lab.a).unwrap().phase, Phase::Reconnecting);
    lab.engine.resume(None);
    let reconnected = lab.phase(lab.a, Phase::Ready).await;
    assert_ne!(reconnected.id, a);
    assert_eq!(reconnected.attempts, 1);
    assert_eq!(lab.phase(lab.b, Phase::Ready).await.id, b);
    echo(&mut peer, "unaffected after A reconnect").await;
    lab.engine
        .demo_action(reconnected.id, DemoAction::Kick)
        .unwrap();
    lab.engine.demo_action(b, DemoAction::Expire).unwrap();
    lab.phase(lab.a, Phase::ForcedOffline).await;
    lab.phase(lab.b, Phase::SessionTimedOut).await;
    lab.engine.suspend();
    lab.engine.resume(None);
    assert_eq!(
        lab.engine.status(lab.a).unwrap().phase,
        Phase::ForcedOffline
    );
    assert_eq!(
        lab.engine.status(lab.b).unwrap().phase,
        Phase::SessionTimedOut
    );
    lab.finish().await;
}

#[tokio::test]
async fn t09_multiple_network_changes_await_latest_health_confirmation() {
    let lab = Lab::new(false).await;
    lab.both().await;
    let mut socket = lab.socket(0).await;
    greeting(&mut socket, "A 10.0.0.8:5432\n").await;
    for _ in 0..3 {
        lab.engine.network_changed();
    }
    for id in [lab.a, lab.b] {
        let status = lab.phase(id, Phase::Ready).await;
        assert_eq!(status.snapshot.unwrap().refresh_epoch, 3);
    }
    echo(&mut socket, "active connection retained").await;
    lab.finish().await;
}

#[tokio::test]
async fn t09_transient_reconnect_does_not_replay_streams_or_retry_expiry() {
    let lab = Lab::new(false).await;
    let s = lab.start(lab.a).await;
    let other = lab.start(lab.b).await;
    let mut peer = lab.socket(1).await;
    greeting(&mut peer, "B 10.0.0.8:5432\n").await;
    let mut socket = lab.socket(0).await;
    greeting(&mut socket, "A 10.0.0.8:5432\n").await;
    lab.engine
        .demo_action(s.id, DemoAction::DropChannel)
        .unwrap();
    let offline = lab.phase(lab.a, Phase::Reconnecting).await;
    assert!(offline.snapshot.is_none() && offline.pid.is_none());
    closed(&mut socket).await;
    echo(&mut peer, "B during recovery").await;
    let next = lab.phase(lab.a, Phase::Ready).await;
    assert!(next.id.generation > s.id.generation);
    assert_eq!(next.attempts, 1);
    assert_eq!(next.flows, 0);
    let mut new_socket = lab.socket(0).await;
    greeting(&mut new_socket, "A 10.0.0.8:5432\n").await;
    lab.engine.demo_action(next.id, DemoAction::Expire).unwrap();
    let stopped = lab.phase(lab.a, Phase::SessionTimedOut).await;
    assert_eq!(
        stopped.error,
        Some(Fault::SessionEnded(SessionEnd::Timeout))
    );
    assert!(stopped.snapshot.is_none() && stopped.pid.is_none());
    assert_eq!(stopped.id, next.id);
    assert_eq!(stopped.attempts, 1);
    closed(&mut new_socket).await;
    assert_eq!(lab.engine.status(lab.b).unwrap().id, other.id);
    echo(&mut peer, "B after expiry").await;
    let fresh = lab.start(lab.a).await;
    assert_ne!(fresh.id, stopped.id);
    let mut kicked = lab.socket(0).await;
    greeting(&mut kicked, "A 10.0.0.8:5432\n").await;
    lab.engine.demo_action(fresh.id, DemoAction::Kick).unwrap();
    let forced = lab.phase(lab.a, Phase::ForcedOffline).await;
    assert_eq!(
        forced.error,
        Some(Fault::SessionEnded(SessionEnd::Administrator))
    );
    assert_eq!(forced.id, fresh.id);
    assert_eq!(forced.attempts, 0);
    assert!(forced.snapshot.is_none() && forced.pid.is_none() && !forced.phase.active());
    closed(&mut kicked).await;
    echo(&mut peer, "B after forced logout").await;
    assert_eq!(lab.engine.status(lab.b).unwrap().id, other.id);
    lab.finish().await;
}

#[tokio::test]
async fn unified_port_collision_skips_reserved_ports_and_keeps_the_real_listener() {
    let mut lab = Lab::new(false).await;
    let held = (37000u16..38000)
        .find_map(|p| std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, p)).ok())
        .unwrap();
    let start = held.local_addr().unwrap().port();
    let mut reserved = Entry::socks(Some(lab.a), start + 1);
    reserved.enabled = false;
    lab.cfg.entries.push(reserved);
    let entry = &mut lab.cfg.entries[4];
    entry.port = start;
    let id = entry.id;
    let port = pagalink_core::suggest_unified_port(&lab.cfg, start, None).unwrap();
    assert!(port >= start + 2);
    lab.entries
        .synchronize(&lab.cfg, &lab.engine)
        .await
        .unwrap();
    assert_eq!(lab.entries.bound_port(id), Some(port));
    assert!(
        TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .await
            .is_err()
    );
    let auth = lab.entries.auth(id).unwrap();
    lab.cfg.entries[4].port = port;
    lab.entries
        .synchronize(&lab.cfg, &lab.engine)
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&auth, &lab.entries.auth(id).unwrap()));
    let mut peer = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    peer.write_all(&[5, 1, 2]).await.unwrap();
    let mut method = [0; 2];
    peer.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 2]);
    let mut terminal = Entry::socks(Some(lab.a), u16::MAX);
    terminal.enabled = false;
    lab.cfg.entries.push(terminal);
    assert_eq!(
        pagalink_core::suggest_unified_port(&lab.cfg, u16::MAX, None),
        Err(Fault::PortInUse)
    );
    lab.finish().await;
}

#[tokio::test]
async fn prepared_bind_rechecks_ports_and_rejected_retry_keeps_running_listeners() {
    let mut lab = Lab::new(false).await;
    let auth = lab.auth(2);
    let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let entry = Entry::socks(Some(lab.a), held.local_addr().unwrap().port());
    lab.cfg.entries.push(entry.clone());
    let prepared = Engine::prepare(&lab.cfg).unwrap();
    lab.engine.configure_prepared(&prepared).unwrap();
    assert_eq!(
        lab.entries
            .synchronize_prepared(&prepared, &lab.engine)
            .await,
        Err(Fault::PortInUse)
    );
    let mut invalid = lab.cfg.clone();
    invalid.entries[2].enabled = false;
    invalid.entries[0].port = 0;
    assert_eq!(
        lab.entries.synchronize(&invalid, &lab.engine).await,
        Err(Fault::PortInUse)
    );
    assert_eq!(lab.entries.error(entry.id), Some(Fault::PortInUse));
    assert!(Arc::ptr_eq(&auth, &lab.auth(2)));
    drop(held);
    lab.entries
        .synchronize(&lab.cfg, &lab.engine)
        .await
        .unwrap();
    assert!(lab.entries.active(entry.id));
    assert!(Arc::ptr_eq(&auth, &lab.auth(2)));
    lab.finish().await;
}

#[tokio::test]
async fn t11_conflict_keeps_port_and_refuses_no_auth() {
    let mut lab = Lab::new(false).await;
    let mut socket = lab.socket(2).await;
    socket.write_all(&[5, 1, 0]).await.unwrap();
    let mut resp = [0; 2];
    socket.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [5, 255]);
    let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let e = Entry::socks(Some(lab.a), held.local_addr().unwrap().port());
    lab.cfg.entries.push(e.clone());
    assert_eq!(
        lab.entries.synchronize(&lab.cfg, &lab.engine).await,
        Err(Fault::PortInUse)
    );
    assert_eq!(lab.entries.error(e.id), Some(Fault::PortInUse));
    drop(held);
    lab.entries
        .synchronize(&lab.cfg, &lab.engine)
        .await
        .unwrap();
    assert!(lab.entries.active(e.id));
    lab.finish().await;
}

#[tokio::test]
async fn t11_disabling_entries_revokes_flows_pending_socks_and_local_password() {
    let mut lab = Lab::new(false).await;
    lab.both().await;
    let old = lab.auth(2);
    let peer_auth = lab.auth(3);
    let mut forwarded = lab.socket(0).await;
    let mut proxied = lab.socks(2, DB, 5432, 0).await;
    let mut pending = lab.authenticated(2, 2).await;
    let mut peer = lab.socks(3, DB, 5432, 0).await;
    greeting(&mut forwarded, "A 10.0.0.8:5432\n").await;
    greeting(&mut proxied, "A 10.0.0.8:5432\n").await;
    greeting(&mut peer, "B 10.0.0.8:5432\n").await;

    for enabled in [false, true] {
        for i in [0, 2] {
            lab.cfg.entries[i].enabled = enabled;
        }
        lab.engine.configure(&lab.cfg).unwrap();
        lab.entries
            .synchronize(&lab.cfg, &lab.engine)
            .await
            .unwrap();
        if !enabled {
            tokio::join!(
                closed(&mut forwarded),
                closed(&mut proxied),
                closed(&mut pending)
            );
            lab.wait(lab.a, |s| s.flows == 0).await;
            for i in [0, 2] {
                let entry = &lab.cfg.entries[i];
                assert!(!lab.entries.active(entry.id));
                assert!(
                    TcpListener::bind((Ipv4Addr::LOCALHOST, entry.port))
                        .await
                        .is_ok()
                );
            }
        }
        assert!(Arc::ptr_eq(&peer_auth, &lab.auth(3)));
        echo(&mut peer, "unchanged").await;
    }
    // Reopening the same port must not reinstate the revoked password.
    closed(&mut lab.authenticate_with(2, &old, false).await).await;
    greeting(&mut lab.socks(2, DB, 5432, 0).await, "A 10.0.0.8:5432\n").await;
    lab.finish().await;
}

async fn raw_session() -> (
    SessionId,
    tokio::process::Child,
    tokio::process::ChildStdin,
    tokio::process::ChildStdout,
) {
    let profile = Profile::demo(true);
    let id = SessionId {
        profile: profile.id,
        generation: 7,
        boot: Uuid::new_v4(),
    };
    let mut child = tokio::process::Command::new(
        support::plugin_dir().join(profile.protocol.plugin().executable()),
    )
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .kill_on_drop(true)
    .spawn()
    .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    support::identify(id, profile.protocol, &mut input, &mut output).await;
    for msg in [
        Message::Init(profile),
        Message::Authenticate(Secret::new("")),
    ] {
        Frame::new(id, msg).write(&mut input).await.unwrap();
    }
    loop {
        let f = timeout(WAIT, Frame::read(&mut output))
            .await
            .unwrap()
            .unwrap();
        if matches!(f.msg, Message::Publish(_, None, None)) {
            break;
        }
    }
    (id, child, input, output)
}

#[tokio::test]
async fn t11_stalled_session_exits_after_losing_its_parent() {
    let _guard = LAB.lock().await;
    let (id, mut child, mut input, _output) = raw_session().await;
    Frame::new(id, Message::Demo(DemoAction::Stall))
        .write(&mut input)
        .await
        .unwrap();
    sleep(Duration::from_millis(100)).await;
    assert!(child.try_wait().unwrap().is_none());
    drop(input);
    let status = timeout(WAIT, child.wait())
        .await
        .expect("stalled orphan session")
        .unwrap();
    assert!(!status.success());
}

#[tokio::test]
async fn t11_parent_pipe_closure_and_stale_resource_request() {
    let _guard = LAB.lock().await;
    let (id, mut child, mut input, mut output) = raw_session().await;
    Frame::new(
        id,
        Message::OpenTcp {
            flow: 1,
            purpose: TcpPurpose::Relay,
            revision: 999,
            target: Target::new(DB, 5432).unwrap(),
            nodes: None,
        },
    )
    .write(&mut input)
    .await
    .unwrap();
    assert!(matches!(
        timeout(WAIT, Frame::read(&mut output))
            .await
            .unwrap()
            .unwrap()
            .msg,
        Message::Stream {
            flow: 1,
            signal: Signal::Reset(Fault::Stale)
        }
    ));
    drop(input);
    timeout(WAIT, child.wait())
        .await
        .expect("orphan session")
        .unwrap();
}

#[tokio::test]
#[ignore = "uses the full interactive challenge lifetime (120 s)"]
async fn t08_expired_code_cannot_resume_login_while_peer_remains_usable() {
    let lab = Lab::new(true).await;
    for profile in [lab.a, lab.b] {
        lab.engine.connect(profile, Secret::new("")).unwrap();
    }
    let a = lab.phase(lab.a, Phase::Waiting).await;
    let b = lab.phase(lab.b, Phase::Waiting).await;
    let code = || Secret::new("246810");
    let previous = a.challenge.unwrap();
    lab.engine
        .answer(b.id, b.challenge.unwrap().id, code())
        .unwrap();
    lab.phase(lab.b, Phase::Ready).await;
    let mut peer = lab.socket(1).await;
    greeting(&mut peer, "B 10.0.0.8:5432\n").await;
    timeout(Duration::from_secs(CODE_TTL + 12), async {
        while lab.engine.status(lab.a).unwrap().phase == Phase::Waiting {
            echo(&mut peer, "B during challenge").await;
            sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .expect("challenge must expire");
    let expired = lab.phase(lab.a, Phase::Reauthenticate).await;
    assert!(now() >= previous.expires_at);
    assert_eq!(expired.error, Some(Fault::Expired));
    assert!(expired.challenge.is_none() && expired.pid.is_none());
    assert_eq!(
        lab.engine.answer(a.id, previous.id, code()),
        Err(Fault::Stale)
    );
    lab.engine.connect(lab.a, Secret::new("")).unwrap();
    let next = lab.phase(lab.a, Phase::Waiting).await;
    assert_ne!(next.id, a.id);
    lab.engine
        .answer(next.id, next.challenge.unwrap().id, code())
        .unwrap();
    lab.phase(lab.a, Phase::Ready).await;
    echo(&mut peer, "B after retry").await;
    assert_eq!(lab.engine.status(lab.b).unwrap().id, b.id);
    lab.finish().await;
}

#[tokio::test]
async fn t08_wrong_code_requires_manual_retry() {
    let lab = Lab::new(true).await;
    let id = lab.engine.connect(lab.a, Secret::new("")).unwrap();
    let prompt = lab.phase(lab.a, Phase::Waiting).await.challenge.unwrap();
    lab.engine
        .answer(id, prompt.id, Secret::new("000000"))
        .unwrap();
    let ended = lab.phase(lab.a, Phase::Reauthenticate).await;
    assert_eq!(ended.error, Some(Fault::Authentication));
    assert_eq!(ended.attempts, 0);
    assert!(ended.challenge.is_none() && ended.pid.is_none());
    assert_eq!(
        lab.engine.answer(id, prompt.id, Secret::new("246810")),
        Err(Fault::Stale)
    );
    lab.finish().await;
}

#[tokio::test]
async fn t11_stalled_worker_is_reaped_without_dropping_peer() {
    let lab = Lab::new(false).await;
    lab.both().await;
    let mut peer = lab.socket(1).await;
    greeting(&mut peer, "B 10.0.0.8:5432\n").await;
    let a = lab.engine.status(lab.a).unwrap();
    lab.engine.demo_action(a.id, DemoAction::Stall).unwrap();
    sleep(Duration::from_millis(75)).await;
    let stop = lab.engine.disconnect(lab.a);
    let live = async {
        for _ in 0..8 {
            echo(&mut peer, "alive").await;
            sleep(Duration::from_millis(100)).await;
        }
    };
    let (bounded, _) = tokio::join!(timeout(WAIT, stop), live);
    bounded.expect("unresponsive child exceeded cleanup deadline");
    let status = lab.phase(lab.a, Phase::Offline).await;
    assert!(status.pid.is_none() && status.snapshot.is_none());
    echo(&mut peer, "still alive").await;
    lab.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn t09_twenty_cycles_release_streams_children_and_cache() {
    let lab = Lab::new(false).await;
    let mut generation = 0;
    for round in 0..20 {
        lab.both().await;
        let a = lab.engine.status(lab.a).unwrap();
        assert!(a.id.generation > generation);
        generation = a.id.generation;
        let mut s = lab.socket(0).await;
        greeting(&mut s, "A 10.0.0.8:5432\n").await;
        let mut b = lab.socket(1).await;
        greeting(&mut b, "B 10.0.0.8:5432\n").await;
        if round % 2 == 0 {
            lab.update(DemoAction::TimeoutDns).await;
            lab.socks(2, DB, 5432, 4).await;
        } else {
            lab.engine.refresh(a.id).unwrap();
            let next = lab.phase(lab.a, Phase::Ready).await;
            assert!(next.snapshot.unwrap().revision > a.snapshot.unwrap().revision);
        }
        tokio::join!(lab.engine.disconnect(lab.a), lab.engine.disconnect(lab.b));
        closed(&mut s).await;
        closed(&mut b).await;
        for state in lab.engine.statuses().values() {
            assert_eq!(state.phase, Phase::Offline);
            assert!(state.pid.is_none() && state.snapshot.is_none() && state.challenge.is_none());
            assert_eq!(state.flows, 0);
        }
    }
    lab.finish().await;
}

#[tokio::test]
async fn t12_endpoint_password_scope_no_bind_udp_or_ipv6() {
    let lab = Lab::new(false).await;
    lab.both().await;
    let mut rejected = lab.authenticated(2, 3).await;
    closed(&mut rejected).await;
    for (cmd, atyp, expected) in [(2, 1, 7), (3, 1, 7), (1, 4, 8), (1, 9, 8)] {
        let mut s = lab.authenticated(2, 2).await;
        s.write_all(&[5, cmd, 0, atyp]).await.unwrap();
        let mut response = [0; 10];
        timeout(WAIT, s.read_exact(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&response[..2], &[5, expected]);
        closed(&mut s).await;
    }
    assert_eq!(lab.engine.status(lab.a).unwrap().flows, 0);
    lab.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t02_both_adapters_distinguish_refused_port_and_timeout_without_login_retries() {
    let _guard = LAB.lock().await;
    // A bound, non-listening socket can silently drop SYNs on macOS. Release
    // a loopback port for refusal, then hold a listener open without TLS.
    for (protocol, expected) in [
        (Protocol::ATrust, Fault::GatewayRefused),
        (Protocol::EasyConnect, Fault::GatewayRefused),
        (Protocol::ATrust, Fault::GatewayTimeout),
        (Protocol::EasyConnect, Fault::EasySetupTimeout),
    ] {
        let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut profile = Profile::demo(false);
        profile.protocol = protocol;
        profile.gateway = format!("https://{}", socket.local_addr().unwrap());
        let _silent =
            matches!(expected, Fault::GatewayTimeout | Fault::EasySetupTimeout).then_some(socket);
        profile.username = "alex.z".into();
        let id = profile.id;
        let cfg = Settings {
            profiles: vec![profile],
            ..Default::default()
        };
        let engine = Engine::new(&cfg)
            .unwrap()
            .with_test_plugins(support::plugin_dir());
        engine
            .connect(id, Secret::new("synthetic-never-sent-over-http"))
            .unwrap();
        timeout(Duration::from_secs(20), async {
            loop {
                let state = engine.status(id).unwrap();
                if !state.phase.active() {
                    assert_eq!(state.phase, Phase::Failed);
                    assert_eq!(state.error, Some(expected));
                    assert_eq!(state.attempts, 0);
                    assert!(state.snapshot.is_none() && state.pid.is_none());
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        engine.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t12_both_adapters_refuse_untrusted_direct_and_upgraded_gateways_before_login() {
    use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
    use tokio_rustls::TlsAcceptor;
    let _guard = LAB.lock().await;
    let key = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    // The loopback fixture must match the adapters' existing rustls provider.
    // It presents an untrusted certificate and never completes a TLS session.
    #[expect(deprecated, reason = "test-only ring provider from pinned rustls 0.23")]
    let provider = rustls::crypto::ring::default_provider();
    let tls = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![key.cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()).into(),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    for (protocol, via_http) in [
        (Protocol::ATrust, false),
        (Protocol::EasyConnect, false),
        (Protocol::ATrust, true),
        (Protocol::EasyConnect, true),
    ] {
        let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let portal = if via_http {
            Some(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap())
        } else {
            None
        };
        let mut profile = Profile::demo(false);
        profile.protocol = protocol;
        profile.gateway = match &portal {
            Some(http) => format!("http://{}/", http.local_addr().unwrap()),
            None => format!("https://{}", server.local_addr().unwrap()),
        };
        profile.username = "local-test".into();
        let id = profile.id;
        let cfg = Settings {
            profiles: vec![profile],
            ..Default::default()
        };
        let engine = Engine::new(&cfg)
            .unwrap()
            .with_test_plugins(support::plugin_dir());
        engine
            .connect(id, Secret::new("synthetic-never-sent-over-http"))
            .unwrap();
        if let Some(http) = portal {
            let (mut stream, peer) = timeout(WAIT, http.accept()).await.unwrap().unwrap();
            assert!(peer.ip().is_loopback());
            let mut request = Vec::new();
            timeout(WAIT, async {
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    assert!(request.len() < 4096);
                    assert_ne!(stream.read_buf(&mut request).await.unwrap(), 0);
                }
            })
            .await
            .unwrap();
            let request = String::from_utf8(request).unwrap().to_ascii_lowercase();
            assert!(request.starts_with("get / http/1.1\r\n"));
            assert!(request.contains(&format!("\r\nhost: {}\r\n", http.local_addr().unwrap())));
            assert!(request.ends_with("\r\n\r\n"));
            for forbidden in [
                "authorization",
                "cookie",
                "local-test",
                "synthetic",
                "transfer-encoding",
            ] {
                assert!(!request.contains(forbidden));
            }
            let reply = format!(
                "HTTP/1.1 302 Found\r\nLocation: https://{}/portal?ignored=1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                server.local_addr().unwrap()
            );
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
        let (tcp, peer) = timeout(WAIT, server.accept())
            .await
            .expect("expected local TLS connection")
            .unwrap();
        assert!(peer.ip().is_loopback());
        let outcome = timeout(WAIT, acceptor.accept(tcp)).await.unwrap();
        let Err(alert) = outcome else {
            panic!("untrusted {protocol:?} gateway accepted")
        };
        assert!(
            matches!(
                alert
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<rustls::Error>()),
                Some(rustls::Error::AlertReceived(
                    rustls::AlertDescription::UnknownCA
                        | rustls::AlertDescription::BadCertificate
                        | rustls::AlertDescription::CertificateUnknown
                ))
            ),
            "TLS must end with a certificate rejection for {protocol:?}: {alert}"
        );
        timeout(WAIT, async {
            loop {
                let state = engine.status(id).unwrap();
                if !state.phase.active() {
                    assert_eq!(state.phase, Phase::Failed);
                    assert_eq!(state.error, Some(Fault::CertificateIssuer));
                    assert!(state.snapshot.is_none() && state.pid.is_none());
                    assert_eq!(state.attempts, 0);
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("expected terminal TLS failure");
        engine.shutdown().await;
    }
}

#[tokio::test]
async fn t07_probe_is_pinned_to_a_single_authorized_revision_and_profile() {
    let lab = Lab::new(false).await;
    lab.both().await;
    let a = lab.engine.status(lab.a).unwrap();
    let rev = a.snapshot.unwrap().revision;
    let db = Target::new(DB, 5432).unwrap();
    let other = Target::new(DB, 22).unwrap();
    // Picking the unified route must not turn into a forced binding to A
    // when both projects claim the same address.
    assert_eq!(
        lab.engine.probe_path(None, a.id, rev, db.clone()).await,
        Err(Fault::RouteAmbiguous)
    );
    assert_eq!(lab.engine.status(lab.a).unwrap().opened, 0);
    assert_eq!(lab.engine.status(lab.b).unwrap().opened, 0);
    assert_eq!(
        lab.engine.probe(a.id, rev, other).await,
        Err(Fault::AccessDenied)
    );
    lab.engine.probe(a.id, rev, db.clone()).await.unwrap();
    lab.wait(lab.a, |s| s.flows == 0).await;
    let observed = lab.engine.status(lab.a).unwrap();
    assert!(observed.authenticated && observed.last_grants > 0);
    assert_eq!(observed.opened, 1);
    lab.update(DemoAction::Refresh).await;
    assert_eq!(
        lab.engine.probe(a.id, rev, db.clone()).await,
        Err(Fault::Stale)
    );
    lab.engine.disconnect(lab.a).await;
    let new = lab.start(lab.a).await;
    assert_eq!(new.opened, 0);
    assert_eq!(new.snapshot.unwrap().revision, rev);
    assert_eq!(lab.engine.probe(a.id, rev, db).await, Err(Fault::Stale));
    assert_eq!(lab.engine.status(lab.b).unwrap().sent, 0);
    lab.finish().await;
}

#[tokio::test]
async fn t11_concurrent_limit_and_slow_handshake_do_not_block_another_project() {
    let lab = Lab::new(false).await;
    lab.both().await;
    let mut stall = lab.socket(2).await;
    stall.write_all(&[5, 1]).await.unwrap();
    let mut held = Vec::with_capacity(MAX_FLOWS);
    for _ in 0..MAX_FLOWS {
        let mut s = lab.socket(0).await;
        greeting(&mut s, "A 10.0.0.8:5432\n").await;
        held.push(s);
    }
    assert!(matches!(
        lab.engine
            .open(Some(lab.a), Target::new(DB, 5432).unwrap())
            .await,
        Err(Fault::Busy)
    ));
    let mut b = lab.socket(1).await;
    greeting(&mut b, "B 10.0.0.8:5432\n").await;
    echo(&mut b, "separate budget").await;
    drop(held);
    lab.wait(lab.a, |s| s.flows == 0).await;
    lab.finish().await;
    closed(&mut stall).await;
}

#[tokio::test]
async fn vpn_flow_limit_changes_live_per_session_without_closing_existing_connections() {
    let mut lab = Lab::new(false).await;
    lab.both().await;
    let session = lab.engine.status(lab.a).unwrap().id;
    // Exceed both the old session limit (64) and the listener's pending
    // handshake budget (96) through the same fixed mapping.
    lab.cfg.vpn_flow_limit = 100.try_into().unwrap();
    lab.engine.configure(&lab.cfg).unwrap();
    let mut held = Vec::new();
    for _ in 0..100 {
        let mut s = lab.socket(0).await;
        greeting(&mut s, "A 10.0.0.8:5432\n").await;
        held.push(s);
    }
    let db = Target::new(DB, 5432).unwrap();
    assert!(matches!(
        lab.engine.open(Some(lab.a), db.clone()).await,
        Err(Fault::Busy)
    ));
    lab.cfg.vpn_flow_limit = 2.try_into().unwrap();
    lab.engine.configure(&lab.cfg).unwrap();
    assert_eq!(lab.engine.status(lab.a).unwrap().flows, 100);
    echo(&mut held[99], "still open after lowering").await;
    assert!(matches!(
        lab.engine.open(Some(lab.a), db.clone()).await,
        Err(Fault::Busy)
    ));
    let mut b = lab.socket(1).await;
    greeting(&mut b, "B 10.0.0.8:5432\n").await;
    held.truncate(1);
    lab.wait(lab.a, |s| s.flows == 1).await;
    let mut a = lab.socket(0).await;
    greeting(&mut a, "A 10.0.0.8:5432\n").await;
    assert!(matches!(
        lab.engine.open(Some(lab.a), db).await,
        Err(Fault::Busy)
    ));
    assert_eq!(lab.engine.status(lab.a).unwrap().id, session);
    echo(&mut held[0], "original").await;
    echo(&mut a, "reused capacity").await;
    echo(&mut b, "independent budget").await;
    drop((a, b, held));
    lab.finish().await;
}

// Local first-byte and interactive latency. Keep correctness assertions
// deterministic, and report timings separately from the bulk/slow-peer case.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_parallel_opens_and_interactive_echo() {
    let lab = Lab::new(false).await;
    lab.start(lab.a).await;
    let mut ssh = lab.socks(2, "ssh.corp.test", 22, 0).await;
    greeting(&mut ssh, "A 10.0.0.8:22\n").await;
    let mut opens = vec![];
    let mut replies = vec![];
    let open = || async {
        let start = Instant::now();
        let mut s = lab.socket(0).await;
        greeting(&mut s, "A 10.0.0.8:5432\n").await;
        let first = start.elapsed().as_micros();
        echo(&mut s, "request").await;
        s.shutdown().await.unwrap();
        closed(&mut s).await;
        first
    };
    for _ in 0..20 {
        let (a, b, c, d, e, f) = tokio::join!(open(), open(), open(), open(), open(), open());
        opens.extend([a, b, c, d, e, f]);
    }
    for _ in 0..200 {
        let start = Instant::now();
        echo(&mut ssh, "a").await;
        replies.push(start.elapsed().as_micros());
    }
    opens.sort_unstable();
    replies.sort_unstable();
    println!(
        "T10 local: 6 parallel opens, first byte p50={} us p95={} us, 1-byte echo p50={} us p95={} us",
        opens[59], opens[113], replies[99], replies[189]
    );
    drop(ssh);
    lab.finish().await;
}

const COPY_MIB: usize = 32;
async fn verify_copy(
    stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
) -> Duration {
    let total = COPY_MIB * 1024 * 1024 / CHUNK;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let start = Instant::now();
    let upload = async {
        let mut data = vec![0x5a; CHUNK];
        for counter in 0..total {
            data[..8].copy_from_slice(&(counter as u64).to_le_bytes());
            writer.write_all(&data).await.unwrap();
        }
        writer.shutdown().await.unwrap();
    };
    let download = async {
        let mut record = vec![0; CHUNK];
        let expected = vec![0x5a; CHUNK - 8];
        for counter in 0..total {
            reader.read_exact(&mut record).await.unwrap();
            assert_eq!(&record[..8], &(counter as u64).to_le_bytes());
            assert_eq!(&record[8..], &expected);
        }
        assert_eq!(reader.read(&mut record).await.unwrap(), 0);
    };
    timeout(Duration::from_secs(60), async {
        tokio::join!(upload, download);
    })
    .await
    .expect("bounded bulk copy");
    start.elapsed()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_copy_interactive_slow_consumer_and_priority_control() {
    use pagalink_transport::{Adapter, Prompts};
    let lab = Lab::new(false).await;
    let profile = Profile::demo(false);
    let direct = pagalink_fixtures::Demo
        .authenticate(
            SessionId {
                profile: profile.id,
                generation: 1,
                boot: Uuid::new_v4(),
            },
            profile,
            Secret::new(""),
            Prompts::channel().0,
        )
        .await
        .unwrap();
    direct.resources().await.unwrap();
    let mut connection = direct
        .dial_tcp(Target::new(DB, 5432).unwrap())
        .await
        .unwrap();
    let raw = connection.stream();
    let mut hello = [0; b"A 10.0.0.8:5432\n".len()];
    raw.read_exact(&mut hello).await.unwrap();
    assert_eq!(&hello, b"A 10.0.0.8:5432\n");
    let baseline = verify_copy(raw).await;
    drop(connection);
    direct.shutdown().await;

    let started = Instant::now();
    lab.both().await;
    let mut single = lab.socket(0).await;
    greeting(&mut single, "A 10.0.0.8:5432\n").await;
    let first = started.elapsed();
    let ipc = verify_copy(single).await;

    let mut slow = lab.socket(0).await;
    greeting(&mut slow, "A 10.0.0.8:5432\n").await;
    let slow_sender = tokio::spawn(async move {
        // Never read the echo. Eventually both ends must apply backpressure.
        let block = vec![0u8; CHUNK];
        while slow.write_all(&block).await.is_ok() {}
    });
    let mut ssh = lab.socks(2, "ssh.corp.test", 22, 0).await;
    greeting(&mut ssh, "A 10.0.0.8:22\n").await;
    let mut bulk = lab.socket(0).await;
    greeting(&mut bulk, "A 10.0.0.8:5432\n").await;
    let mut sibling = lab.socket(1).await;
    greeting(&mut sibling, "B 10.0.0.8:5432\n").await;
    let interactive = async {
        let mut latencies = Vec::new();
        for i in 0..100 {
            let now = Instant::now();
            echo(&mut ssh, "ping-0123456789").await;
            latencies.push(now.elapsed().as_micros());
            if i == 10 {
                lab.update(DemoAction::Refresh).await;
                echo(&mut sibling, "independent").await;
            }
        }
        latencies.sort_unstable();
        latencies[94]
    };
    let (loaded, p95) = tokio::join!(verify_copy(bulk), interactive);
    assert!(!slow_sender.is_finished());
    let stats = lab.engine.status(lab.a).unwrap();
    assert!(stats.peak_queued > 0 && stats.peak_queued <= (4 * WINDOW * CHUNK) as u64);
    let stop = Instant::now();
    timeout(WAIT, lab.engine.disconnect(lab.a)).await.unwrap();
    timeout(WAIT, slow_sender).await.unwrap().unwrap();
    let elapsed = stop.elapsed();
    closed(&mut ssh).await;
    echo(&mut sibling, "peer after cancellation").await;
    let rate = |d: Duration| COPY_MIB as f64 / d.as_secs_f64();
    println!(
        "T10: {COPY_MIB} MiB echo per direction, direct={:.2} MiB/s, loopback+IPC={:.2} MiB/s, loaded={:.2} MiB/s, first={} us, p95={} us, parent_peak={} bytes, cancel={} us",
        rate(baseline),
        rate(ipc),
        rate(loaded),
        first.as_micros(),
        p95,
        stats.peak_queued,
        elapsed.as_micros()
    );
    lab.finish().await;
}
