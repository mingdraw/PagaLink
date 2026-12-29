//! The gateway end produces and consumes raw IPv4 packets itself. No system
//! DNS lookup, system tunnel, peer TCP socket, or installed VPN is involved.
use super::*;
use etherparse::{PacketBuilder, SlicedPacket, TransportSlice};
use tokio::io::{AsyncBufReadExt, BufReader};

type Server = BufReader<TlsStream<TcpStream>>;
const CLIENT: [u8; 4] = [10, 44, 0, 2];
const HOST: [u8; 4] = [10, 55, 0, 8];
const DNS: [u8; 4] = [10, 55, 0, 53];
const LCP: u16 = 0xc021;
const IPCP: u16 = 0x8021;
const IP: u16 = 0x0021;

fn profile(protocol: Protocol, ep: &Endpoint) -> Profile {
    Profile {
        alias: protocol.label().into(),
        protocol,
        gateway: ep.origin(),
        username: "fixture".into(),
        realm: "Lab".into(),
        ..Profile::demo(false)
    }
}

async fn request(s: &mut Server, expected: &str) -> (String, String) {
    let mut header = String::new();
    while !header.ends_with("\r\n\r\n") {
        assert!(s.read_line(&mut header).await.unwrap() > 0);
        assert!(header.len() < 65536);
    }
    assert_eq!(
        header.lines().next().unwrap(),
        format!("{expected} HTTP/1.1")
    );
    let len = header
        .lines()
        .find_map(|l| l.strip_prefix("Content-Length: "))
        .unwrap_or("0")
        .parse()
        .unwrap();
    assert!(len < 65536);
    let mut body = vec![0; len];
    s.read_exact(&mut body).await.unwrap();
    (header, String::from_utf8(body).unwrap())
}

async fn send(s: &mut Server, bytes: &[u8]) {
    s.write_all(bytes).await.unwrap();
    s.flush().await.unwrap();
}

async fn http(s: &mut Server, headers: &str, body: &str) {
    send(
        s,
        format!(
            "HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )
    .await;
}

async fn anyconnect(ep: &Endpoint) -> Server {
    let mut s = BufReader::new(ep.accept().await.unwrap());
    let (headers, init) = request(&mut s, "POST /").await;
    assert!(
        headers.contains("X-Aggregate-Auth: 1")
            && init.contains("<group-select>Lab</group-select>")
    );
    assert!(!init.contains("fixture") && !init.contains("<password>"));
    http(&mut s,"",r#"<config-auth type="auth-request"><opaque><nonce>1</nonce></opaque><auth id="main"><form action="/login" method="post"><select name="group_list"><option value="a">Other</option><option value="b">Lab</option></select><input name="username"/><input type="password" name="password"/></form></auth></config-auth>"#).await;
    let (_, login) = request(&mut s, "POST /login").await;
    for item in [
        "<nonce>1</nonce>",
        "<group-select>b</group-select>",
        "<username>fixture</username>",
        "<password>p&amp;&lt;</password>",
    ] {
        assert!(login.contains(item));
    }
    http(&mut s,"",r#"<config-auth type="auth-request"><auth id="challenge"><form action="/otp"><input name="secondary_password" type="password"/></form></auth></config-auth>"#).await;
    let (_, otp) = request(&mut s, "POST /otp").await;
    assert!(otp.contains("<secondary_password>001122</secondary_password>"));
    assert!(!otp.contains("<password>"));
    http(&mut s,"",r#"<config-auth type="complete"><session-token>fixture-only</session-token><auth id="success"/></config-auth>"#).await;
    let (headers, _) = request(&mut s, "CONNECT /CSCOSSLC/tunnel").await;
    assert!(headers.contains("Cookie: webvpn=fixture-only\r\n"));
    send(&mut s,b"HTTP/1.1 200 CONNECTED\r\nX-CSTP-Version: 1\r\nX-CSTP-MTU: 1320\r\nX-CSTP-Address: 10.44.0.2\r\nX-CSTP-DNS: 10.55.0.53\r\nX-CSTP-Split-DNS: corp.test\r\nX-CSTP-Split-Include: 10.55.0.0/255.255.0.0\r\nX-CSTP-Split-Exclude: 10.55.1.0/24\r\n\r\nSTF\x01\x00\x03\x03\x00abc").await;
    s
}

async fn receive_ppp(s: &mut Server) -> (u16, Vec<u8>) {
    let len = usize::from(s.read_u16().await.unwrap());
    assert!((10..=4096).contains(&len));
    assert_eq!(s.read_u16().await.unwrap(), 0x5050);
    assert_eq!(s.read_u16().await.unwrap() as usize, len - 6);
    assert_eq!(s.read_u16().await.unwrap(), 0xff03);
    let proto = s.read_u16().await.unwrap();
    let mut bytes = vec![0; len - 10];
    s.read_exact(&mut bytes).await.unwrap();
    (proto, bytes)
}

async fn ppp(s: &mut Server, proto: u16, bytes: &[u8]) {
    let mut frame = vec![];
    frame.extend_from_slice(&((bytes.len() + 10) as u16).to_be_bytes());
    frame.extend_from_slice(b"PP");
    frame.extend_from_slice(&((bytes.len() + 4) as u16).to_be_bytes());
    frame.extend_from_slice(&[255, 3]);
    frame.extend_from_slice(&proto.to_be_bytes());
    frame.extend_from_slice(bytes);
    send(s, &frame).await;
}

async fn allocation(ep: &Endpoint, withdraw: bool) -> Server {
    let mut s = BufReader::new(ep.accept().await.unwrap());
    let (headers, _) = request(&mut s, "GET /remote/fortisslvpn_xml").await;
    assert!(headers.contains("SVPNCOOKIE=fixture-only"));
    assert!(headers.contains("Accept-Encoding: identity\r\n"));
    assert!(!headers.contains("credential="));
    let subnet = if withdraw { "10.66.0.0" } else { "10.55.0.0" };
    let body = format!(
        r#"<sslvpn-tunnel mtu="1320"><ipv6><assigned-addr ipv6="2001:db8::1"/></ipv6><ipv4><assigned-addr ipv4="10.44.0.2"/><dns ip="10.55.0.53" domain="corp.test"/><split-tunnel-info><addr ip="{subnet}" mask="255.255.0.0"/></split-tunnel-info><split-tunnel-info negate="1"><addr ip="10.55.1.0" mask="255.255.255.0"/></split-tunnel-info></ipv4></sslvpn-tunnel>"#
    );
    http(&mut s, "", &body).await;
    s
}

async fn forti(ep: &Endpoint) -> Server {
    let mut s = BufReader::new(ep.accept().await.unwrap());
    let (_, body) = request(&mut s, "POST /remote/logincheck").await;
    assert!(
        body.contains("username=fixture")
            && body.contains("credential=p%26%3C")
            && body.contains("realm=Lab")
    );
    http(
        &mut s,
        "",
        "ret=4,tokeninfo=ftm,reqid=12,polid=2,grp=g,portal=vpn",
    )
    .await;
    let (_, body) = request(&mut s, "POST /remote/logincheck").await;
    assert!(
        body.contains("reqid=12")
            && body.contains("polid=2")
            && body.contains("code=001122")
            && !body.contains("credential=")
    );
    http(
        &mut s,
        "Set-Cookie: SVPNCOOKIE=fixture-only; Secure; Path=/\r\n",
        "ret=1",
    )
    .await;
    forti_tunnel(ep).await
}

async fn forti_tunnel(ep: &Endpoint) -> Server {
    let mut s = allocation(ep, false).await;
    let (headers, _) = request(&mut s, "GET /remote/sslvpn-tunnel").await;
    let host = format!("Host: {}\r\n", ep.listen.local_addr().unwrap());
    assert!(headers.contains(&host) && headers.contains("SVPNCOOKIE=fixture-only"));
    for proto in [LCP, IPCP] {
        let (found, mut ack) = receive_ppp(&mut s).await;
        assert_eq!(found, proto);
        assert_eq!(ack[0], 1);
        ack[0] = 2;
        ppp(&mut s, proto, &ack).await;
        let mut peer = if proto == LCP {
            vec![1, 8, 0, 8, 1, 4, 5, 120]
        } else {
            vec![1, 9, 0, 10, 3, 6, 10, 44, 0, 1]
        };
        ppp(&mut s, proto, &peer).await;
        peer[0] = 2;
        assert_eq!(receive_ppp(&mut s).await, (proto, peer));
    }
    ppp(&mut s, LCP, &[9, 33, 0, 8, 1, 2, 3, 4]).await;
    s
}

async fn password_login(ep: &Endpoint) -> Server {
    let mut s = BufReader::new(ep.accept().await.unwrap());
    let (headers, body) = request(&mut s, "POST /remote/logincheck").await;
    assert!(headers.contains("Accept-Encoding: identity\r\n"));
    assert!(!headers.contains("SV1") && !headers.contains("Cookie:"));
    assert!(body.contains("username=fixture") && body.contains("credential=p%26%3C"));
    assert!(body.contains("&realm=&ajax=1") && !body.contains("&code="));
    s
}

async fn password_success(s: &mut Server) {
    // A tunnel-only portal. No browser landing page, HTML config, or OTP.
    let redir = ",redir=/remote/index";
    send(s, format!(
        "HTTP/1.1 200 OK\r\nSet-Cookie: SVPNTMPCOOKIE=; Path=/; Secure\r\nSet-Cookie: SVPNCOOKIE=fixture-only; Secure; HttpOnly; Path=/\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5    \r\nret=1\r\n{:x}  \r\n{redir}\r\n0\r\n\r\n",
        redir.len()
    ).as_bytes()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forti_password_only_with_bare_address_and_padded_chunks_reaches_ppp() {
    timeout(WAIT, async {
        let ep = Endpoint::new().await;
        let mut p = tls_profile(&ep, Protocol::FortiClient).await;
        p.gateway = ep.listen.local_addr().unwrap().to_string();
        p.realm.clear();
        assert!(p.certificate.as_ref().unwrap().applies_to(&p));
        let engine = engine(vec![p.clone()], vec![]);
        let task = tokio::spawn(async move {
            let mut login = password_login(&ep).await;
            password_success(&mut login).await;
            drop(login);
            let socket = forti_tunnel(&ep).await;
            let logout = async {
                let mut s = BufReader::new(ep.accept().await.unwrap());
                request(&mut s, "GET /remote/logout").await;
                http(&mut s, "", "").await;
            };
            tokio::join!(data(socket, true, b'F'), logout);
        });
        let id = engine.connect(p.id, Secret::new("p&<")).unwrap();
        let current = ready(&engine, id).await;
        assert!(current.authenticated && current.attempts == 0);
        let mut flow = open(&engine, p.id, &Target::new("db.corp.test", 5432).unwrap()).await;
        echo(&mut flow, b"FFFF").await;
        engine.shutdown().await;
        task.await.unwrap();
    })
    .await
    .expect("password-only FortiGate fixture timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forti_distinguishes_login_failure_from_post_login_failure_without_replay() {
    for (authenticated, error) in [
        (false, Fault::Authentication),
        (false, Fault::GatewayTransfer),
        (true, Fault::GatewayTransfer),
    ] {
        timeout(WAIT, async {
            let ep = Endpoint::new().await;
            let mut p = tls_profile(&ep, Protocol::FortiClient).await;
            p.realm.clear();
            let engine = engine(vec![p.clone()], vec![]);
            let id = engine.connect(p.id, Secret::new("p&<")).unwrap();
            let mut socket = password_login(&ep).await;
            if authenticated {
                password_success(&mut socket).await;
                socket = BufReader::new(ep.accept().await.unwrap());
                request(&mut socket, "GET /remote/fortisslvpn_xml").await;
            }
            if error == Fault::Authentication {
                http(
                    &mut socket,
                    "Set-Cookie: SVPNCOOKIE=fixture-only; Secure\r\n",
                    "ret=0,redir=/remote/login",
                )
                .await;
            } else {
                send(
                    &mut socket,
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\ninvalid\r\n",
                )
                .await;
            }
            drop(socket);
            if authenticated {
                let mut logout = BufReader::new(ep.accept().await.unwrap());
                request(&mut logout, "GET /remote/logout").await;
                http(&mut logout, "", "").await;
            }
            let state = status(&engine, id, |s| !s.phase.active()).await;
            assert_eq!(state.error, Some(error));
            assert_eq!(state.authenticated, authenticated);
            assert!(state.snapshot.is_none() && state.attempts == 0);
            engine.shutdown().await;
            assert!(
                timeout(Duration::from_millis(50), ep.listen.accept())
                    .await
                    .is_err()
            );
        })
        .await
        .expect("FortiGate login failure fixture timed out");
    }
}

// Use the offset from SYN for the echo, even if several segments arrive
// before the client can ACK the previous response.
fn packet_reply(
    bytes: &[u8],
    mark: u8,
    starts: &mut std::collections::HashMap<u16, u32>,
) -> Option<Vec<u8>> {
    let mut response = vec![];
    assert_eq!(bytes[12..16], CLIENT);
    match SlicedPacket::from_ip(bytes).unwrap().transport.unwrap() {
        TransportSlice::Udp(udp) if udp.destination_port() == 5432 => {
            assert_eq!(bytes[16..20], HOST);
            assert!(udp.payload().iter().all(|&b| b == mark), "UDP crossed VPNs");
            PacketBuilder::ipv4(HOST, CLIENT, 64)
                .udp(5432, udp.source_port())
                .write(&mut response, udp.payload())
                .unwrap();
        }
        TransportSlice::Udp(udp) => {
            assert_eq!(bytes[16..20], DNS);
            assert_eq!(udp.destination_port(), 53);
            let query = udp.payload();
            assert!(query[12..].starts_with(b"\x02db\x04corp\x04test\x00"));
            let mut answer = query.to_vec();
            answer[2..4].copy_from_slice(&[0x81, 0x80]);
            answer[6..8].copy_from_slice(&[0, 1]);
            answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]);
            answer.extend_from_slice(&HOST);
            PacketBuilder::ipv4(DNS, CLIENT, 64)
                .udp(53, udp.source_port())
                .write(&mut response, &answer)
                .unwrap();
        }
        TransportSlice::Tcp(tcp) => {
            assert_eq!(bytes[16..20], HOST);
            assert_eq!(tcp.destination_port(), 5432);
            let builder = PacketBuilder::ipv4(HOST, CLIENT, 64);
            let seq = tcp.sequence_number();
            if tcp.syn() {
                starts.insert(tcp.source_port(), seq.wrapping_add(1));
                builder
                    .tcp(5432, tcp.source_port(), 200, 65535)
                    .syn()
                    .ack(seq.wrapping_add(1))
                    .write(&mut response, &[])
                    .unwrap();
            } else if !tcp.payload().is_empty() {
                let pos = seq.wrapping_sub(starts[&tcp.source_port()]);
                if mark != 0 {
                    assert!(
                        tcp.payload().iter().all(|&b| b == mark),
                        "stream crossed VPNs"
                    );
                }
                builder
                    .tcp(5432, tcp.source_port(), 201u32.wrapping_add(pos), 65535)
                    .ack(seq.wrapping_add(tcp.payload().len() as u32))
                    .write(&mut response, tcp.payload())
                    .unwrap();
            } else {
                return None;
            }
        }
        _ => panic!("unexpected protocol"),
    }
    Some(response)
}

async fn data(mut s: Server, forti: bool, marker: u8) {
    let mut starts = std::collections::HashMap::new();
    // Once the tunnel is up, an authorized IP packet can race the response
    // to our probe. Check both without assuming which one arrives first.
    let mut pong = false;
    s.get_ref().get_ref().0.set_nodelay(true).unwrap();
    loop {
        if forti {
            let (proto, bytes) = receive_ppp(&mut s).await;
            if proto == LCP {
                match bytes.as_slice() {
                    [5, _, 0, 4] => {
                        assert!(pong, "missing PPP echo reply");
                        return;
                    }
                    // A long transfer can span a client heartbeat. Its request
                    // does not acknowledge our independent login probe.
                    [9, id, 0, 8, _, _, _, _] => {
                        ppp(&mut s, LCP, &[10, *id, 0, 8, 1, 2, 3, 4]).await;
                    }
                    [10, 33, 0, 8, _, _, _, _] if !pong => pong = true,
                    _ => panic!("unexpected LCP control packet"),
                }
                continue;
            }
            assert_eq!(proto, IP);
            if let Some(reply) = packet_reply(&bytes, marker, &mut starts) {
                ppp(&mut s, IP, &reply).await;
            }
        } else {
            let mut header = [0; 8];
            s.read_exact(&mut header).await.unwrap();
            assert_eq!(&header[..4], b"STF\x01");
            if header[6] == 5 {
                assert!(pong, "missing CSTP probe reply");
                return;
            }
            if header[6] == 3 {
                assert_eq!(&header[4..], &[0, 0, 3, 0]);
                header[6] = 4;
                send(&mut s, &header).await;
                continue;
            }
            if header[6] == 4 {
                assert!(!pong);
                assert_eq!(&header[4..], &[0, 3, 4, 0]);
                let mut body = [0; 3];
                s.read_exact(&mut body).await.unwrap();
                assert_eq!(&body, b"abc");
                pong = true;
                continue;
            }
            assert_eq!(header[6], 0);
            let mut ip = vec![0; u16::from_be_bytes([header[4], header[5]]) as usize];
            s.read_exact(&mut ip).await.unwrap();
            if let Some(reply) = packet_reply(&ip, marker, &mut starts) {
                header[4..6].copy_from_slice(&(reply.len() as u16).to_be_bytes());
                send(&mut s, &[&header[..], &reply].concat()).await;
            }
        }
    }
}

pub(super) async fn tls_profile(ep: &Endpoint, protocol: Protocol) -> Profile {
    let p = profile(protocol, ep);
    let probe = engine(vec![p.clone()], vec![]);
    let (result, accept) = tokio::join!(probe.check_gateway(p.id), ep.accept());
    assert!(accept.is_err());
    let GatewayInfo::Untrusted(cert) = result.unwrap() else {
        panic!("expected scoped TLS review")
    };
    assert_eq!(cert.sha256, ep.fingerprint);
    let p = cert.confirmed_profile(&p).unwrap();
    let settings = Settings {
        profiles: vec![p.clone()],
        ..Default::default()
    };
    probe.configure(&settings).unwrap();
    let (result, accept) = tokio::join!(probe.check_gateway(p.id), ep.accept());
    assert!(accept.is_ok());
    assert_eq!(result, Ok(GatewayInfo::Tls));
    probe.shutdown().await;
    p
}

pub(super) async fn otp(engine: &Engine, p: &Profile) -> ProfileStatus {
    let id = engine.connect(p.id, Secret::new("p&<")).unwrap();
    let challenge = status(engine, id, |s| s.phase == Phase::Waiting)
        .await
        .challenge
        .unwrap();
    assert_eq!(challenge.kind, ChallengeKind::Otp);
    engine
        .answer(id, challenge.id, Secret::new("001122"))
        .unwrap();
    ready(engine, id).await
}

#[tokio::test]
async fn live_cstp_and_ppp_termination_frames_end_only_the_signalled_session() {
    timeout(WAIT, async {
        let any_ep = Endpoint::new().await;
        let forti_ep = Endpoint::new().await;
        let (a, f) = tokio::join!(
            tls_profile(&any_ep, Protocol::AnyConnect),
            tls_profile(&forti_ep, Protocol::FortiClient)
        );
        let engine = engine(vec![a.clone(), f.clone()], vec![]);
        let (any, forti_session, mut cstp, mut tunnel) = tokio::join!(
            otp(&engine, &a),
            otp(&engine, &f),
            anyconnect(&any_ep),
            forti(&forti_ep)
        );
        let stopped = |s: &ProfileStatus| !s.phase.active();
        let check = |s: ProfileStatus| {
            assert_eq!(s.phase, Phase::SessionEnded);
            assert_eq!(s.error, Some(Fault::SessionEnded(SessionEnd::Ended)));
            assert!(s.snapshot.is_none() && s.pid.is_none() && s.attempts == 0);
        };
        send(&mut cstp, b"STF\x01\x00\x00\x09\x00").await;
        check(status(&engine, any.id, stopped).await);
        let remaining = engine.status(f.id).unwrap();
        assert_eq!(remaining.phase, Phase::Ready);
        assert_eq!(remaining.id, forti_session.id);

        ppp(&mut tunnel, LCP, &[5, 77, 0, 4]).await;
        let logout = async {
            let mut s = BufReader::new(forti_ep.accept().await.unwrap());
            request(&mut s, "GET /remote/logout").await;
            http(&mut s, "", "").await;
        };
        let (end, ()) = tokio::join!(status(&engine, forti_session.id, stopped), logout);
        check(end);
        engine.shutdown().await;
    })
    .await
    .expect("server termination did not reach the host");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simultaneous_cstp_and_ppp_authenticate_then_resolve_and_dial_the_same_service() {
    timeout(Duration::from_secs(35), async {
        let any_ep = Endpoint::new().await;
        let forti_ep = Endpoint::new().await;
        let (a, f) = tokio::join!(
            tls_profile(&any_ep, Protocol::AnyConnect),
            tls_profile(&forti_ep, Protocol::FortiClient)
        );
        let engine = engine(vec![a.clone(), f.clone()], vec![]);
        let any_task = tokio::spawn(async move {
            let socket = anyconnect(&any_ep).await;
            data(socket, false, b'A').await;
        });
        let forti_task = tokio::spawn(async move {
            let socket = forti(&forti_ep).await;
            let serve = async {
                drop(allocation(&forti_ep, true).await);
                let mut logout = BufReader::new(forti_ep.accept().await.unwrap());
                request(&mut logout, "GET /remote/logout").await;
                http(&mut logout, "", "").await;
            };
            tokio::join!(data(socket, true, b'F'), serve);
        });
        let (any, forti) = tokio::join!(otp(&engine, &a), otp(&engine, &f));
        assert_ne!(any.pid, forti.pid);
        let target = Target::new("db.corp.test", 5432).unwrap();
        let address = Target::new("10.55.0.8", 5432).unwrap();
        for s in [&any, &forti] {
            let routes = s.snapshot.as_ref().unwrap();
            assert!(routes.allows(&target) && routes.allows(&address));
            assert!(!routes.allows(&Target::new("10.55.1.8", 5432).unwrap()));
        }
        assert!(matches!(
            engine.open(None, target.clone()).await,
            Err(Fault::RouteAmbiguous)
        ));
        let (mut any_flow, mut forti_flow) =
            tokio::join!(open(&engine, a.id, &target), open(&engine, f.id, &target));
        tokio::join!(echo(&mut any_flow, b"AAA"), echo(&mut forti_flow, b"FFF"));
        assert!(matches!(
            engine.transparent_udp(target.clone()).await,
            Err(Fault::RouteAmbiguous)
        ));
        let diagnose = |scope| engine.diagnose_for(scope, &target, Transport::Udp);
        assert_eq!(diagnose(None).authorization, Err(Fault::RouteAmbiguous));
        for session in [&any, &forti] {
            let scope = Some(session.id.profile);
            let revision = diagnose(scope).authorization.unwrap();
            let probe = engine
                .verify_path_for(scope, session.id, revision, target.clone(), Transport::Udp)
                .await;
            assert!(probe.result.is_ok());
            assert!(probe.clash.is_none() && diagnose(scope).recent_udp.is_none());
        }
        let prefer = |profile| {
            engine
                .configure(&Settings {
                    profiles: vec![a.clone(), f.clone()],
                    rules: vec![Rule {
                        id: Uuid::new_v4(),
                        profile,
                        pattern: Pattern::Exact(target.host.clone()),
                        port: Some(target.port),
                        kind: RuleKind::Preferred { last: target.port },
                    }],
                    ..Default::default()
                })
                .unwrap();
        };
        prefer(a.id);
        assert_eq!(diagnose(None).decision.owner(), Ok(a.id));
        let mut first = engine
            .transparent_udp(target.clone())
            .await
            .unwrap()
            .unwrap();
        let before = diagnose(None);
        assert_eq!(before.recent_udp.unwrap().result, Ok(()));
        prefer(f.id);
        assert_eq!(diagnose(None).decision.owner(), Ok(f.id));
        assert!(diagnose(None).recent_udp.is_none());
        let stale = engine
            .verify_path_for(
                None,
                any.id,
                before.authorization.unwrap(),
                target.clone(),
                Transport::Udp,
            )
            .await;
        assert_eq!(stale.result, Err(Fault::Stale));
        let mut second = engine
            .transparent_udp(target.clone())
            .await
            .unwrap()
            .unwrap();
        let (send_a, mut recv_a) = first.split();
        let (send_f, mut recv_f) = second.split();
        for len in [3, 1200, 1] {
            send_a.send(vec![b'A'; len]).await.unwrap();
            send_f.send(vec![b'F'; len]).await.unwrap();
            assert_eq!(&*recv_a.recv().await.unwrap(), vec![b'A'; len]);
            assert_eq!(&*recv_f.recv().await.unwrap(), vec![b'F'; len]);
        }
        engine.refresh(forti.id).unwrap();
        let refreshed = status(&engine, forti.id, |s| {
            s.snapshot.as_ref().is_some_and(|v| v.refresh_epoch > 0)
        })
        .await;
        assert!(!refreshed.snapshot.unwrap().allows(&address));
        // Only the IP grant was withdrawn. The split DNS rule still owns
        // the name, so an active check must fail on Forti, never try Any.
        assert_eq!(
            engine
                .diagnose_for(None, &address, Transport::Udp)
                .decision
                .owner(),
            Ok(a.id)
        );
        let restricted = diagnose(None);
        assert_eq!(restricted.decision.owner(), Ok(f.id));
        let check = engine
            .verify_path_for(
                None,
                forti.id,
                restricted.authorization.unwrap(),
                target.clone(),
                Transport::Udp,
            )
            .await;
        assert!(check.result.is_err());
        assert!(recv_f.recv().await.is_err());
        assert!(send_f.send(vec![b'F']).await.is_err());
        send_a.send(vec![b'A'; 4]).await.unwrap();
        assert_eq!(&*recv_a.recv().await.unwrap(), b"AAAA");
        assert!(
            timeout(WAIT, forti_flow.read(&mut [0]))
                .await
                .unwrap()
                .is_ok_and(|n| n == 0)
        );
        engine.disconnect(f.id).await;
        assert_eq!(diagnose(None).decision.owner(), Ok(a.id));
        assert_eq!(diagnose(None).recent_udp, before.recent_udp);
        echo(&mut any_flow, b"AAAA").await;
        engine.shutdown().await;
        any_task.await.unwrap();
        forti_task.await.unwrap();
    })
    .await
    .expect("gateway fixture timed out");
}

pub(super) async fn same_type_gateway(ep: Endpoint, protocol: Protocol, marker: u8) {
    if protocol == Protocol::FortiClient {
        let socket = forti(&ep).await;
        let logout = async {
            let mut s = BufReader::new(ep.accept().await.unwrap());
            request(&mut s, "GET /remote/logout").await;
            http(&mut s, "", "").await;
        };
        tokio::join!(data(socket, true, marker), logout);
    } else {
        data(anyconnect(&ep).await, false, marker).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "local bulk TLS + userspace TCP measurement, use --release"]
async fn bulk_ssl_echo() {
    for protocol in [Protocol::AnyConnect, Protocol::FortiClient] {
        timeout(Duration::from_secs(25), async {
            let ep = Endpoint::new().await;
            let p = tls_profile(&ep, protocol).await;
            let e = engine(vec![p.clone()], vec![]);
            let server = tokio::spawn(same_type_gateway(ep, protocol, 0));
            otp(&e, &p).await;
            let mut flow = open(&e, p.id, &Target::new("db.corp.test", 5432).unwrap()).await;
            bulk_echo(&mut flow, protocol).await;
            e.shutdown().await;
            server.await.unwrap();
        })
        .await
        .expect("local SSL bulk transfer timed out");
    }
}

/// Run two real protocol plugins against loopback fixtures. Only temporary
/// copies are renamed. No signed bundle or running process is replaced.
#[cfg(unix)]
async fn replace_one_plugin(old: &std::path::Path, initial_ipc: u16, replacement_ipc: u16) {
    let new = support::plugin_dir();
    let tmp = tempfile::tempdir().unwrap();
    let install = |src: &std::path::Path, from: Protocol, to: Protocol| {
        let staged = tmp.path().join("next");
        std::fs::copy(src.join(from.plugin().executable()), &staged).unwrap();
        std::fs::rename(staged, tmp.path().join(to.plugin().executable())).unwrap();
    };
    let (any, fort) = (Protocol::AnyConnect, Protocol::FortiClient);
    install(old, any, any);
    install(old, fort, fort);
    let (a, f, next) = tokio::join!(Endpoint::new(), Endpoint::new(), Endpoint::new());
    let (left, right, mut fresh) = tokio::join!(
        tls_profile(&a, any),
        tls_profile(&f, fort),
        tls_profile(&next, fort)
    );
    fresh.alias.push_str(" new");
    let e = engine(vec![left.clone(), right.clone(), fresh.clone()], vec![])
        .with_test_plugins(tmp.path());
    let a = tokio::spawn(same_type_gateway(a, any, b'A'));
    let f = tokio::spawn(same_type_gateway(f, fort, b'F'));
    let next = tokio::spawn(same_type_gateway(next, fort, b'N'));
    let (first, second) = tokio::join!(otp(&e, &left), otp(&e, &right));
    let target = Target::new("db.corp.test", 5432).unwrap();
    let (mut x, mut y) = tokio::join!(open(&e, left.id, &target), open(&e, right.id, &target));
    tokio::join!(echo(&mut x, b"AA"), echo(&mut y, b"FF"));
    // A bad replacement may neither borrow another adapter nor touch either stream.
    install(&new, any, fort);
    assert_eq!(e.check_plugin(fort).await, Err(Fault::PluginMismatch));
    let bad = e.connect(fresh.id, Secret::new("synthetic")).unwrap();
    let refused = status(&e, bad, |s| !s.phase.active()).await;
    assert_eq!(refused.error, Some(Fault::PluginMismatch));
    assert!(refused.pid.is_none() && refused.snapshot.is_none());
    assert_eq!(e.check_plugin_with_ipc(any).await.unwrap().1, initial_ipc);
    tokio::join!(echo(&mut x, b"AAA"), echo(&mut y, b"FFF"));
    install(&new, fort, fort);
    assert_eq!(
        e.check_plugin_with_ipc(fort).await.unwrap().1,
        replacement_ipc
    );
    let third = otp(&e, &fresh).await;
    assert_eq!(third.plugin_version.as_ref().unwrap().ipc, replacement_ipc);
    let mut z = open(&e, fresh.id, &target).await;
    assert!(matches!(
        e.open(None, target).await,
        Err(Fault::RouteAmbiguous)
    ));
    for _ in 0..8 {
        tokio::join!(
            echo(&mut x, b"AAAA"),
            echo(&mut y, b"FFFF"),
            echo(&mut z, b"NNNN")
        );
    }
    for original in [first, second] {
        let live = e.status(original.id.profile).unwrap();
        assert_eq!(live.id, original.id);
        assert!(live.pid.is_some() && live.pid == original.pid && live.pid != third.pid);
        assert_eq!(live.plugin_version, original.plugin_version);
        assert_eq!(live.plugin_version.unwrap().ipc, initial_ipc);
    }
    e.disconnect(fresh.id).await;
    tokio::join!(echo(&mut x, b"A"), echo(&mut y, b"F"));
    e.shutdown().await;
    a.await.unwrap();
    f.await.unwrap();
    next.await.unwrap();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replacing_forticlient_preserves_existing_anyconnect_and_forti_streams() {
    let e = engine(vec![], vec![]);
    let (_, ipc) = e
        .check_plugin_with_ipc(Protocol::FortiClient)
        .await
        .unwrap();
    e.shutdown().await;
    timeout(
        Duration::from_secs(40),
        replace_one_plugin(&support::plugin_dir(), ipc, ipc),
    )
    .await
    .expect("single plugin replacement timed out");
}

#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the retained build 38 and current plugins"]
async fn upgrading_only_forticlient_from_build_38_keeps_live_ipc20_streams() {
    let old = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../dist/build-38/PagaLink.app/Contents/MacOS")
        .canonicalize()
        .unwrap();
    timeout(
        Duration::from_secs(40),
        replace_one_plugin(&old, BASELINE, VERSION),
    )
    .await
    .expect("mixed-version replacement timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_gateways_of_each_ssl_type_keep_identical_addresses_and_sockets_separate() {
    for protocol in [Protocol::FortiClient, Protocol::AnyConnect] {
        timeout(Duration::from_secs(35), async {
            let (one, two) = tokio::join!(Endpoint::new(), Endpoint::new());
            let (a, mut b) = tokio::join!(tls_profile(&one, protocol), tls_profile(&two, protocol));
            b.alias.push_str(" B");
            let e = engine(vec![a.clone(), b.clone()], vec![]);
            let one = tokio::spawn(same_type_gateway(one, protocol, b'1'));
            let two = tokio::spawn(same_type_gateway(two, protocol, b'2'));
            let (left, right) = tokio::join!(otp(&e, &a), otp(&e, &b));
            assert_ne!(left.pid, right.pid);
            let dest = Target::new("db.corp.test", 5432).unwrap();
            assert!(matches!(
                e.open(None, dest.clone()).await,
                Err(Fault::RouteAmbiguous)
            ));
            let (mut x, mut y) = tokio::join!(open(&e, a.id, &dest), open(&e, b.id, &dest));
            for _ in 0..8 {
                tokio::join!(echo(&mut x, b"1111"), echo(&mut y, b"2222"));
            }
            e.disconnect(a.id).await;
            assert!(e.open(Some(a.id), dest).await.is_err());
            echo(&mut y, b"222222").await;
            e.shutdown().await;
            one.await.unwrap();
            two.await.unwrap();
        })
        .await
        .expect("same type gateways timed out");
    }
}
