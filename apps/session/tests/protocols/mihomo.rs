use super::*;
use pagalink_contracts::SubscriptionFailure as Failure;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

#[path = "mihomo_udp.rs"]
mod datagrams;

fn subscription(server: &Endpoint) -> Profile {
    let mut p = Profile {
        protocol: Protocol::Mihomo,
        alias: "测试订阅".into(),
        gateway: server.origin(),
        options: ConnectionOptions::Mihomo {
            subscription: Uuid::new_v4(),
        },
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
}

fn connect(engine: &Engine, p: &Profile) -> SessionId {
    engine
        .connect(
            p.id,
            Secret::new(format!("{}/policy.yml?test=only", p.gateway)),
        )
        .unwrap()
}

fn serve(endpoint: Endpoint, policy: String) -> Arc<Mutex<String>> {
    serve_formats(endpoint, policy, None)
}

fn serve_formats(endpoint: Endpoint, policy: String, nodes: Option<String>) -> Arc<Mutex<String>> {
    serve_counted(endpoint, policy, nodes, Arc::default())
}

fn serve_counted(
    endpoint: Endpoint,
    policy: String,
    nodes: Option<String>,
    requests: Arc<AtomicUsize>,
) -> Arc<Mutex<String>> {
    let data = Arc::new(Mutex::new(policy));
    let documents = data.clone();
    tokio::spawn(async move {
        while let Ok(mut s) = endpoint.accept().await {
            requests.fetch_add(1, SeqCst);
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") && request.len() < 8192 {
                request.push(s.read_u8().await.unwrap());
            }
            let text = String::from_utf8(request).unwrap();
            assert!(text.starts_with("GET /policy.yml?test=only HTTP/1.1\r\n"));
            let headers = text.to_ascii_lowercase();
            let clash = headers.contains("\r\nuser-agent: clash-verge/v2.6.1\r\n");
            // Earlier plugin builds used a Mihomo-only product token.
            assert!(
                headers.contains("\r\nuser-agent: clash-verge/v")
                    || headers.contains("\r\nuser-agent: mihomo/")
            );
            let body = match &nodes {
                Some(nodes) if !clash => nodes.clone(),
                _ => documents.lock().unwrap().clone(),
            };
            let status = match body.as_str() {
                "unavailable" => "503 Service Unavailable",
                "revoked" => "403 Forbidden",
                _ => "200 OK",
            };
            s.write_all(
                format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            s.shutdown().await.unwrap();
        }
    });
    data
}

async fn proxy(marker: u8) -> u16 {
    proxy_for(marker, None).await
}

async fn proxy_for(marker: u8, ipv6: Option<(std::net::Ipv6Addr, u16)>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                assert_eq!(s.read_u8().await.unwrap(), 5);
                let count = s.read_u8().await.unwrap();
                s.read_exact(&mut vec![0; usize::from(count)])
                    .await
                    .unwrap();
                s.write_all(&[5, 0]).await.unwrap();
                let mut head = [0; 4];
                s.read_exact(&mut head).await.unwrap();
                if let Some((ip, port)) = ipv6 {
                    assert_eq!(head, [5, 1, 0, 4], "must hand IPv6 to the node");
                    assert_eq!(s.read_u128().await.unwrap(), ip.to_bits());
                    assert_eq!(s.read_u16().await.unwrap(), port);
                } else {
                    assert_eq!(head, [5, 1, 0, 3], "must hand the domain to the node");
                    let size = s.read_u8().await.unwrap();
                    let mut host = vec![0; usize::from(size)];
                    s.read_exact(&mut host).await.unwrap();
                    assert_eq!(host, b"app.site.test");
                    assert_eq!(s.read_u16().await.unwrap(), 443);
                }
                s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0, marker])
                    .await
                    .unwrap();
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    port
}

fn config(one: u16, two: u16) -> String {
    format!(
        r#"
proxies:
  - {{name: Alpha, type: socks5, server: 127.0.0.1, port: {one}}}
  - {{name: Beta, type: socks5, server: 127.0.0.1, port: {two}}}
proxy-groups:
  - {{name: Web, type: select, proxies: [Alpha, Beta]}}
rules:
  - DOMAIN,deny.site.test,REJECT
  - DOMAIN-SUFFIX,site.test,Web
  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
  - MATCH,REJECT
"#
    )
}

async fn select(engine: &Engine, id: SessionId, choice: ClashChoice) -> ProfileStatus {
    let version = ready(engine, id).await.snapshot.unwrap().revision;
    engine.select_clash(id, version, choice).unwrap();
    status(engine, id, |s| {
        s.snapshot.as_ref().is_some_and(|v| v.revision > version)
    })
    .await
}

async fn marked(engine: &Engine, profile: Uuid, expected: u8) -> DuplexStream {
    let mut app = open(engine, profile, &Target::new("app.site.test", 443).unwrap()).await;
    assert_eq!(
        timeout(WAIT, app.read_u8()).await.unwrap().unwrap(),
        expected
    );
    echo(&mut app, &[expected, 42]).await;
    app
}

#[tokio::test]
async fn node_only_subscription_marks_the_selected_proxy_and_keeps_identical_refreshes() {
    let server = Endpoint::new().await;
    let p = subscription(&server);
    let body = serve(server, String::new());
    let engine = engine(vec![p.clone()], vec![]);
    let target = Target::new("app.site.test", 443).unwrap();
    for &mark in b"AB" {
        let port = proxy(mark).await;
        let name = char::from(mark).to_string();
        *body.lock().unwrap() = format!("socks5://127.0.0.1:{port}#{name}");
        let id = connect(&engine, &p);
        let state = ready(&engine, id).await;
        assert_eq!(state.clash.unwrap().nodes, 1);
        assert!(engine.diagnose(Some(p.id), &target).recent_clash.is_none());
        let mut app = marked(&engine, p.id, mark).await;
        let d = engine.diagnose(Some(p.id), &target);
        let hit = d.recent_clash.unwrap();
        assert_eq!(hit.groups, ["GLOBAL"]);
        assert!(matches!(&hit.exit,ClashExit::Node(value) if value==&name));
        assert_eq!(hit.rule.as_ref().unwrap().index, 0);
        assert!(d.recent_tcp.unwrap().result.is_ok());
        assert!(engine.diagnose(None, &target).recent_clash.is_none());
        engine.refresh(id).unwrap();
        assert!(ready(&engine, id).await.clash.unwrap().warning.is_none());
        echo(&mut app, b"same subscription").await;
        engine.disconnect(p.id).await;
    }
    engine.shutdown().await;
}

#[tokio::test]
async fn preview_review_checks_only_the_unsaved_subscription_origin_before_approval() {
    let server = Endpoint::new().await;
    let mut draft = subscription(&server);
    let pin = draft.certificate.take().unwrap();
    let engine = engine(vec![], vec![]);
    let link = || Secret::new(format!("{}/policy.yml?test=only", draft.gateway));
    assert_eq!(
        engine.check_clash_site(&Profile::demo(false)).await,
        Err(Fault::InvalidProfile)
    );
    let (result, handshake) = tokio::join!(
        engine.preview_clash(&draft, link()),
        timeout(WAIT, server.accept())
    );
    assert!(handshake.unwrap().is_err());
    assert!(
        matches!(
            result,
            Err(Fault::GatewayConnect
                | Fault::GatewayTls
                | Fault::Certificate
                | Fault::CertificateName
                | Fault::CertificateIssuer)
        ),
        "{result:?}"
    );
    let (review, handshake) = tokio::join!(
        engine.check_clash_site(&draft),
        timeout(WAIT, server.accept())
    );
    assert!(handshake.unwrap().is_err());
    let GatewayInfo::Untrusted(cert) = review.unwrap() else {
        panic!("untrusted site must be reviewed")
    };
    assert_eq!(cert.sha256, pin.sha256);
    let verified = cert.confirmed_profile(&draft).unwrap();
    assert_eq!(
        engine.check_clash_site(&verified).await,
        Err(Fault::InvalidProfile)
    );
    serve(server, config(proxy(b'A').await, proxy(b'B').await));
    let state = engine.preview_clash(&verified, link()).await.unwrap();
    assert_eq!(state.groups[0].name, "Web");
    assert!(draft.certificate.is_none() && engine.statuses().is_empty());
    engine.shutdown().await;
}

#[tokio::test]
async fn subscription_download_reports_only_safe_status_and_body_categories() {
    let server = Endpoint::new().await;
    let p = subscription(&server);
    let engine = engine(vec![p.clone()], vec![]);
    let link = || Secret::new(format!("{}/policy.yml?private-query", p.gateway));
    let cases = [
        ("401 Unauthorized", "", "private-body", Failure::Http(401)),
        ("403 Forbidden", "", "private-body", Failure::Http(403)),
        ("404 Not Found", "", "private-body", Failure::Http(404)),
        ("410 Gone", "", "private-body", Failure::Http(410)),
        (
            "429 Too Many Requests",
            "",
            "private-body",
            Failure::Http(429),
        ),
        (
            "503 Service Unavailable",
            "",
            "private-body",
            Failure::Http(503),
        ),
        (
            "302 Found",
            "Location: http://example.invalid/private-query\r\n",
            "",
            Failure::Redirect(302),
        ),
        ("200 OK", "", "", Failure::Empty),
        (
            "200 OK",
            "",
            "\u{feff} \r\n<!DOCTYPE HTML><html>private-body",
            Failure::WebPage,
        ),
        (
            "200 OK",
            "Content-Encoding: br\r\n",
            "private-body",
            Failure::Encoding,
        ),
        (
            "200 OK",
            "Content-Encoding: gzip\r\n",
            "private-body",
            Failure::Encoding,
        ),
        (
            "200 OK",
            "Content-Length: 8388609\r\n",
            "",
            Failure::TooLarge,
        ),
        (
            "200 OK",
            "Content-Length: 1000\r\n",
            "private-body",
            Failure::Interrupted,
        ),
    ];
    for (status, headers, body, expected) in cases {
        let answer = async {
            let mut stream = server.accept().await.unwrap();
            let mut request = vec![];
            while !request.ends_with(b"\r\n\r\n") && request.len() < 8192 {
                request.push(stream.read_u8().await.unwrap());
            }
            let headers = if headers.contains("Content-Length:") {
                headers.to_owned()
            } else {
                format!("{headers}Content-Length: {}\r\n", body.len())
            };
            stream
                .write_all(
                    format!("HTTP/1.1 {status}\r\n{headers}Connection: close\r\n\r\n{body}")
                        .as_bytes(),
                )
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
        };
        let (reply, ()) = tokio::join!(engine.preview_clash(&p, link()), async {
            timeout(WAIT, answer).await.unwrap()
        });
        let fault = reply.unwrap_err();
        assert_eq!(fault, Fault::Subscription(expected));
        let text = format!("{fault} {fault:?}");
        assert!(!text.contains("private-") && !text.contains(&p.gateway));
        if let Failure::Http(code) | Failure::Redirect(code) = expected {
            assert!(fault.to_string().contains(&format!("HTTP {code}")));
        }
    }
    assert!(engine.statuses().is_empty());
    engine.shutdown().await;
}

#[tokio::test]
async fn subscription_supports_compressed_profiles_and_tolerates_html_mime_type() {
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    let server = Endpoint::new().await;
    let p = subscription(&server);
    let engine = engine(vec![p.clone()], vec![]);
    let profile = config(1080, 1081);
    let mut encoder = GzEncoder::new(vec![], Compression::fast());
    encoder.write_all(profile.as_bytes()).unwrap();
    let gzip = encoder.finish().unwrap();
    let handler = tokio::spawn(async move {
        for (header, body) in [
            ("Content-Encoding: GZip\r\n", gzip.as_slice()),
            ("", gzip.as_slice()),
            ("", profile.as_bytes()),
        ] {
            let mut stream = server.accept().await.unwrap();
            let mut request = vec![];
            while !request.ends_with(b"\r\n\r\n") && request.len() < 8192 {
                request.push(stream.read_u8().await.unwrap());
            }
            let req = String::from_utf8(request).unwrap().to_ascii_lowercase();
            assert!(req.contains("\r\naccept-encoding: gzip\r\n"));
            assert!(req.starts_with("get /policy.yml?test=only http/1.1\r\n"));
            stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{header}Content-Length: {}\r\nConnection: close\r\n\r\n",body.len()).as_bytes()).await.unwrap();
            stream.write_all(body).await.unwrap();
            stream.shutdown().await.unwrap();
        }
    });
    for _ in 0..3 {
        let link = Secret::new(format!("{}/policy.yml?test=only", p.gateway));
        let state = engine.preview_clash(&p, link).await.unwrap();
        assert_eq!((state.nodes, state.rules), (2, 4));
        assert_eq!(state.groups[0].name, "Web");
    }
    timeout(WAIT, handler).await.unwrap().unwrap();
    engine.shutdown().await;
}

#[tokio::test]
async fn subscription_rules_after_the_display_limit_still_decide_the_actual_exit() {
    let server = Endpoint::new().await;
    let p = subscription(&server);
    let engine = engine(vec![p.clone()], vec![]);
    let before = (0..17_000)
        .map(|i| format!("  - DOMAIN,resource-{i:05}.example.test,REJECT\n"))
        .collect::<String>();
    let after = "  - DOMAIN,late.example.test,REJECT\n".repeat(20);
    let full = config(proxy(b'A').await, proxy(b'B').await)
        .replace("rules:\n", &format!("rules:\n{before}"))
        .replace(
            "  - MATCH,REJECT",
            &format!("{after}  - GEOIP,CN,REJECT,no-resolve\n  - MATCH,REJECT"),
        );
    assert!((730_000..820_000).contains(&full.len()));
    serve(server, full);
    let state = engine
        .preview_clash(
            &p,
            Secret::new(format!("{}/policy.yml?test=only", p.gateway)),
        )
        .await
        .unwrap();
    assert_eq!(state.rules, 17_025);
    let catalog = state.catalog.as_ref().unwrap();
    assert!(catalog.truncated && catalog.routes.len() <= 16_384);
    assert!(catalog.routes.iter().all(|r| r.hit.index != 17_002));
    assert!(
        catalog
            .routes
            .windows(2)
            .all(|r| r[0].hit.index < r[1].hit.index)
    );
    let tail = &catalog.routes[catalog.routes.len() - 2..];
    assert_eq!(tail[0].hit.text, "GEOIP,CN,REJECT,no-resolve");
    assert_eq!(tail[1].hit.index, 17_025);
    assert_eq!(tail[1].hit.text, "MATCH,REJECT");
    let id = connect(&engine, &p);
    assert_eq!(ready(&engine, id).await.clash.as_deref(), Some(&state));
    drop(marked(&engine, p.id, b'A').await);
    let trace = engine
        .diagnose(Some(p.id), &Target::new("app.site.test", 443).unwrap())
        .recent_clash
        .unwrap();
    assert_eq!(trace.rule.as_ref().unwrap().index, 17_002);
    assert_eq!(trace.groups, ["Web"]);
    assert!(matches!(&trace.exit, ClashExit::Node(name) if name == "Alpha"));
    // All literal IPs are rejected before dialing. The trace must distinguish
    // the native GeoIP match from the final fallback on both families.
    for (host, index) in [
        ("223.5.5.5", 17_024),
        ("2400:3200::1", 17_024),
        ("192.0.2.1", 17_025),
        ("2001:db8::1", 17_025),
    ] {
        let target = Target::new(host, 443).unwrap();
        assert!(matches!(
            engine.open(Some(p.id), target.clone()).await,
            Err(Fault::ClashRejected)
        ));
        let trace = engine.diagnose(Some(p.id), &target).recent_clash.unwrap();
        assert_eq!(trace.rule.as_ref().unwrap().index, index);
        assert!(matches!(trace.exit, ClashExit::Reject));
    }
    engine.shutdown().await;
}

#[tokio::test]
async fn subscription_requests_the_full_clash_document_on_preview_login_and_refresh() {
    let server = Endpoint::new().await;
    let p = subscription(&server);
    let first = proxy(b'A').await;
    let second = proxy(b'B').await;
    let nodes = format!(
        "proxies:\n{}",
        (1..=18)
            .map(|i| {
                let port = if i == 2 { second } else { first };
                format!("  - {{name: N{i:02}, type: socks5, server: 127.0.0.1, port: {port}}}\n")
            })
            .collect::<String>()
    );
    let full = format!(
        "{nodes}{}",
        r#"
proxy-groups:
  - { name: 🚀 节点选择, type: select, include-all-proxies: true }
  - { name: 🤖 ChatGPT, type: select, proxies: [N02, 🚀 节点选择] }
  - { name: 🤖 Claude, type: select, proxies: [N01, N02] }
  - { name: 🤖 Gemini, type: select, proxies: [🚀 节点选择, N02] }
  - { name: 🎯 全球直连, type: select, proxies: [DIRECT, 🚀 节点选择] }
  - { name: 🐟 漏网之鱼, type: select, proxies: [DIRECT, 🚀 节点选择] }
rules:
  - DOMAIN,app.site.test,🤖 ChatGPT
  - DOMAIN,docs.site.test,🤖 Claude
  - DOMAIN,search.site.test,🤖 Gemini
  - DOMAIN,local.site.test,🎯 全球直连
  - GEOIP,CN,🎯 全球直连,no-resolve
  - MATCH,🐟 漏网之鱼
"#
    );
    let routes = (0..9128)
        .map(|i| format!("  - DOMAIN-SUFFIX,resource-{i:05}.example.test,🚀 节点选择\n"))
        .collect::<String>();
    let full = full.replace("  - GEOIP,CN,", &format!("{routes}  - GEOIP,CN,"));
    let body = serve_formats(server, full.clone(), Some(nodes.clone()));
    let engine = engine(vec![p.clone()], vec![]);
    let link = || Secret::new(format!("{}/policy.yml?test=only", p.gateway));
    let state = engine.preview_clash(&p, link()).await.unwrap();
    assert_eq!((state.nodes, state.rules), (18, 9134));
    let catalog = state.catalog.as_ref().unwrap();
    assert!(!catalog.truncated);
    assert_eq!(catalog.routes.len(), 9134);
    assert_eq!(catalog.routes[9132].hit.index, 9133);
    assert_eq!(catalog.routes[9133].target, "🐟 漏网之鱼");
    let names = state
        .groups
        .iter()
        .map(|g| g.name.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        names,
        [
            "🚀 节点选择",
            "🤖 ChatGPT",
            "🤖 Claude",
            "🤖 Gemini",
            "🎯 全球直连",
            "🐟 漏网之鱼",
            "GLOBAL"
        ]
    );
    assert_eq!(
        state.catalog.as_ref().unwrap().routes[0].target,
        "🤖 ChatGPT"
    );
    let id = connect(&engine, &p);
    let live = ready(&engine, id).await;
    assert_eq!(live.clash.as_deref(), Some(&state));
    drop(marked(&engine, p.id, b'B').await);
    *body.lock().unwrap() = full.replace("app.site.test,🤖 ChatGPT", "app.site.test,🤖 Claude");
    let previous = live.snapshot.unwrap().revision;
    engine.refresh(id).unwrap();
    let updated = status(&engine, id, |s| {
        s.phase == Phase::Ready && s.snapshot.as_ref().is_some_and(|r| r.revision > previous)
    })
    .await;
    assert_eq!(updated.clash.unwrap().groups.len(), 7);
    drop(marked(&engine, p.id, b'A').await);
    *body.lock().unwrap() = nodes;
    let bare = engine.preview_clash(&p, link()).await.unwrap();
    assert_eq!((bare.nodes, bare.rules, bare.groups.len()), (18, 1, 1));
    assert_eq!(bare.groups[0].name, "GLOBAL");
    assert_eq!(bare.catalog.unwrap().routes[0].hit.index, 0);
    engine.shutdown().await;
}

#[tokio::test]
async fn cached_connections_and_wake_keep_the_saved_exit_without_requesting_the_subscription() {
    use pagalink_core::ClashUpdate;
    let server = Endpoint::new().await;
    let p = subscription(&server);
    let requests = Arc::new(AtomicUsize::new(0));
    let alpha = proxy(b'A').await;
    let original = config(alpha, proxy(b'B').await);
    let body = serve_counted(server, original, None, requests.clone());
    let engine = engine(vec![p.clone()], vec![]);
    let link = || Secret::new(format!("{}/policy.yml?test=only", p.gateway));
    let (base, cache) = engine.pull_clash(&p, link()).await.unwrap();
    assert_eq!(requests.load(SeqCst), 1);
    assert_eq!(cache.editor_state(&base).unwrap(), base);
    let hash = |s: &str| format!("{:x}", Sha256::digest(s.as_bytes()));
    engine
        .configure(&Settings {
            profiles: vec![p.clone()],
            clash_defaults: [(
                p.id,
                ClashDefaults {
                    mode: Some(ClashMode::Rule),
                    choices: [(hash("Web"), hash("Beta"))].into(),
                },
            )]
            .into(),
            ..Settings::default()
        })
        .unwrap();
    let disk = Arc::new(Mutex::new(Some(cache)));
    let read = disk.clone();
    let engine = engine.with_clash_cache_source(Arc::new(move |_| {
        let data = read.lock().unwrap();
        ClashCache::decode(
            data.as_ref()
                .ok_or(Fault::ClashCacheMissing)?
                .encoded()
                .to_vec()
                .into(),
        )
    }));
    *body.lock().unwrap() = "unavailable".into();
    for _ in 0..2 {
        let id = connect(&engine, &p);
        assert_eq!(
            ready(&engine, id).await.clash.unwrap().groups[0].selected,
            Some(1)
        );
        let mut socket = marked(&engine, p.id, b'B').await;
        engine.suspend();
        engine.resume(None);
        assert!(ready(&engine, id).await.clash.unwrap().warning.is_none());
        engine.network_changed();
        ready(&engine, id).await;
        echo(&mut socket, b"still on beta").await;
        assert_eq!(requests.load(SeqCst), 1);
        assert!(engine.take_clash_update(id).is_none());
        engine.disconnect(p.id).await;
    }
    let id = connect(&engine, &p);
    ready(&engine, id).await;
    engine.refresh(id).unwrap();
    assert!(ready(&engine, id).await.clash.unwrap().warning.is_some());
    assert!(engine.take_clash_update(id).is_none());
    drop(marked(&engine, p.id, b'B').await);
    assert_eq!(requests.load(SeqCst), 2);
    // A temporary choice belongs only to this running session.
    select(
        &engine,
        id,
        ClashChoice::Select {
            group: 0,
            member: 0,
        },
    )
    .await;
    drop(marked(&engine, p.id, b'A').await);
    let fresh = config(alpha, proxy(b'C').await).replace("[Alpha, Beta]", "[Beta, Alpha]");
    *body.lock().unwrap() = fresh;
    engine.refresh(id).unwrap();
    assert!(ready(&engine, id).await.clash.unwrap().warning.is_none());
    drop(marked(&engine, p.id, b'A').await);
    let Some(ClashUpdate::Policy(editor, cache)) = engine.take_clash_update(id) else {
        panic!("missing refreshed cache")
    };
    assert_eq!(editor.groups[0].selected, Some(0));
    assert_eq!(editor.groups[0].members[0], "Beta");
    *disk.lock().unwrap() = Some(cache);
    assert!(engine.take_clash_update(id).is_none());
    engine.disconnect(p.id).await;
    *body.lock().unwrap() = "revoked".into();
    let id = connect(&engine, &p);
    ready(&engine, id).await;
    drop(marked(&engine, p.id, b'C').await);
    assert_eq!(requests.load(SeqCst), 3);
    engine.refresh(id).unwrap();
    let failed = status(&engine, id, |s| !s.phase.active()).await;
    assert!(matches!(failed.error,Some(Fault::Subscription(reason)) if reason.denied()));
    assert!(
        matches!(engine.take_clash_update(id),Some(ClashUpdate::Revoked(source)) if Some(source)==p.clash_source())
    );
    *disk.lock().unwrap() = None;
    let id = connect(&engine, &p);
    let missing = status(&engine, id, |s| !s.phase.active()).await;
    assert_eq!(missing.error, Some(Fault::ClashCacheMissing));
    assert_eq!(requests.load(SeqCst), 4);
    engine.shutdown().await;
}

#[tokio::test]
async fn preview_does_not_connect_and_saved_choices_follow_names_across_reordering() {
    let server = Endpoint::new().await;
    let p = subscription(&server);
    let doc = config(proxy(b'A').await, proxy(b'B').await);
    let body = serve(server, doc.clone());
    let engine = engine(vec![], vec![]);
    let link = || Secret::new(format!("{}/policy.yml?test=only", p.gateway));
    let preview = engine.preview_clash(&p, link()).await.unwrap();
    assert!(engine.statuses().is_empty());
    assert_eq!(preview.groups[0].selected, Some(0));
    let catalog = preview.catalog.unwrap();
    assert_eq!(catalog.routes[1].target, "Web");
    assert_eq!(catalog.routes[1].hit.index, 2);
    assert_eq!(catalog.routes[1].hit.text, "DOMAIN-SUFFIX,site.test,Web");
    let hash = |s: &str| format!("{:x}", Sha256::digest(s.as_bytes()));
    let settings = Settings {
        profiles: vec![p.clone()],
        clash_defaults: [(
            p.id,
            ClashDefaults {
                mode: Some(ClashMode::Rule),
                choices: [(hash("Web"), hash("Beta"))].into(),
            },
        )]
        .into(),
        ..Settings::default()
    };
    engine.configure(&settings).unwrap();
    for (index, order) in [(1, "[Alpha, Beta]"), (0, "[Beta, Alpha]")] {
        *body.lock().unwrap() = format!("mode: direct\n{}", doc.replace("[Alpha, Beta]", order));
        let id = connect(&engine, &p);
        let state = ready(&engine, id).await.clash.unwrap();
        assert_eq!(state.mode, ClashMode::Rule);
        assert_eq!(state.groups[0].selected, Some(index));
        let mut app = marked(&engine, p.id, b'B').await;
        let another = engine.preview_clash(&p, link()).await.unwrap();
        assert_eq!(another.mode, ClashMode::Direct);
        assert_eq!(ready(&engine, id).await.clash.unwrap(), state);
        echo(&mut app, b"preview is isolated").await;
        engine.disconnect(p.id).await;
    }
    *body.lock().unwrap() = doc.replace("[Alpha, Beta]", "[DIRECT, Alpha]");
    let id = connect(&engine, &p);
    let failed = status(&engine, id, |s| !s.phase.active()).await;
    assert_eq!(failed.error, Some(Fault::ClashChoiceMissing));
    engine.shutdown().await;
}

fn exit_settings(
    p: &Profile,
    transport: Transport,
    rules: &[(&str, Option<u16>, &str)],
) -> Settings {
    let mut settings = Settings {
        profiles: vec![p.clone()],
        ..Default::default()
    };
    settings.egress.reconcile(&settings.profiles);
    for &(pattern, port, name) in rules {
        let group = Uuid::new_v4();
        settings.egress.groups.push(EgressGroup {
            id: group,
            name: name.into(),
        });
        settings
            .egress
            .subscriptions
            .entry(p.id)
            .or_default()
            .group_map
            .insert(group, ClashGroupKey::new(p.clash_source().unwrap(), name));
        settings.egress.rules.push(EgressRule {
            id: Uuid::new_v4(),
            enabled: true,
            matcher: EgressMatcher::parse(pattern, false).unwrap(),
            port,
            transport: Some(transport),
            action: EgressAction::Group(group),
        });
    }
    settings
}

#[tokio::test]
async fn ordered_exit_actions_override_only_matching_flows_and_keep_real_traces() {
    let server = Endpoint::new().await;
    let p = subscription(&server);
    serve(server, config(proxy(b'A').await, proxy(b'B').await));
    let mut settings = exit_settings(&p, Transport::Tcp, &[("app.site.test", Some(443), "Web")]);
    let policy = settings.egress.subscriptions.get_mut(&p.id).unwrap();
    policy.group_map.clear();
    let engine = Engine::new(&settings)
        .unwrap()
        .with_test_plugins(support::plugin_dir());
    let id = connect(&engine, &p);
    let rev = ready(&engine, id).await.snapshot.unwrap().revision;
    let target = Target::new("app.site.test", 443).unwrap();
    assert_eq!(
        engine
            .verify_path(None, id, rev, target.clone())
            .await
            .result,
        Err(Fault::ClashGroupMissing)
    );
    assert_eq!(
        engine.diagnose(None, &target).authorization,
        Err(Fault::ClashGroupMissing)
    );
    settings.egress.rules[0].action = EgressAction::DefaultProxy;
    engine.configure(&settings).unwrap();
    let probe = engine.verify_path(None, id, rev, target.clone()).await;
    assert!(probe.result.is_ok());
    assert_eq!(probe.clash.unwrap().groups, ["Web"]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = Target::new("127.0.0.1", listener.local_addr().unwrap().port()).unwrap();
    let rule = &mut settings.egress.rules[0];
    rule.matcher = EgressMatcher::parse("127.0.0.1", false).unwrap();
    rule.port = Some(local.port);
    rule.transport = None;
    for (action, exit) in [
        (EgressAction::Reject, ClashExit::Reject),
        (EgressAction::RejectDrop, ClashExit::RejectDrop),
        (EgressAction::Direct, ClashExit::Direct),
    ] {
        settings.egress.rules[0].action = action;
        engine.configure(&settings).unwrap();
        for transport in [Transport::Tcp, Transport::Udp] {
            let probe = engine
                .verify_path_for(None, id, rev, local.clone(), transport)
                .await;
            if action == EgressAction::Direct {
                assert!(probe.result.is_ok(), "{:?}", probe.result);
            } else {
                assert_eq!(probe.result, Err(Fault::ClashRejected));
            }
            let trace = probe.clash.unwrap();
            assert!(trace.exit == exit && trace.groups.is_empty());
            let hit = trace.rule.as_ref().unwrap();
            assert_eq!(hit.index, 1);
            assert_eq!(hit.text, settings.egress.rules[0].label());
        }
    }
    timeout(WAIT, listener.accept()).await.unwrap().unwrap();
    assert!(
        timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err()
    );
    assert_eq!(engine.status(p.id).unwrap().id, id);
    engine.shutdown().await;
}

#[tokio::test]
async fn group_bindings_are_per_flow_follow_selections_and_reject_missing_groups() {
    let server = Endpoint::new().await;
    let p = subscription(&server);
    let v6 = "2001:db8:3::5".parse().unwrap();
    let port = proxy_for(b'6', Some((v6, 8443))).await;
    let doc = config(proxy(b'A').await, proxy(b'B').await)
        .replace("proxy-groups:", &format!("  - {{name: Six, type: socks5, server: 127.0.0.1, port: {port}}}\nproxy-groups:"))
        .replace("rules:", "  - {name: Video, type: select, proxies: [Beta, Web]}\n  - {name: IPv6, type: select, proxies: [Six]}\n  - {name: Deny, type: select, proxies: [REJECT]}\nrules:");
    let document = serve(server, doc.clone());
    let mut settings = exit_settings(
        &p,
        Transport::Tcp,
        &[
            ("app.site.test", Some(443), "Video"),
            ("*.site.test", None, "Deny"),
            ("2001:db8:3::/64", Some(8443), "IPv6"),
        ],
    );
    let engine = Engine::new(&settings)
        .unwrap()
        .with_test_plugins(support::plugin_dir());
    let id = connect(&engine, &p);
    let rev = ready(&engine, id).await.snapshot.unwrap().revision;
    let target = Target::new("app.site.test", 443).unwrap();
    let other = Target::new("2001:db8:3::5", 8443).unwrap();
    engine.connections().clear();
    let (mut app, mut six) = tokio::join!(marked(&engine, p.id, b'B'), open(&engine, p.id, &other));
    assert_eq!(timeout(WAIT, six.read_u8()).await.unwrap().unwrap(), b'6');
    let trace = engine.diagnose(Some(p.id), &other).recent_clash.unwrap();
    assert_eq!(trace.groups, ["IPv6"]);
    assert_eq!(
        trace.rule.as_ref().unwrap().text,
        "EGRESS,IP-CIDR6,2001:db8:3::/64,TCP,8443"
    );
    let probe = engine.verify_path(None, id, rev, target.clone()).await;
    assert!(probe.result.is_ok(), "{:?}", probe.result);
    let trace = probe.clash.unwrap();
    assert_eq!(trace.groups, ["Video"]);
    assert_eq!(
        trace.rule.as_ref().unwrap().text,
        "EGRESS,DOMAIN,app.site.test,TCP,443"
    );
    assert!(matches!(&trace.exit, ClashExit::Node(n) if n == "Beta"));
    let denied = Target::new("app.site.test", 80).unwrap();
    assert!(matches!(
        engine.transparent(denied.clone()).await,
        Err(Fault::ClashRejected)
    ));
    let log = engine.connections().snapshot();
    let last = log.iter().find(|e| e.target == "app.site.test:80").unwrap();
    assert_eq!(last.path.clash.as_ref().unwrap().groups, ["Deny"]);
    assert!(matches!(
        &last.path.clash.as_ref().unwrap().exit,
        ClashExit::Reject
    ));
    select(
        &engine,
        id,
        ClashChoice::Select {
            group: 1,
            member: 1,
        },
    )
    .await;
    drop(marked(&engine, p.id, b'A').await);
    assert_eq!(
        engine
            .diagnose(Some(p.id), &target)
            .recent_clash
            .unwrap()
            .groups,
        ["Video", "Web"]
    );
    echo(&mut app, b"existing connection").await;
    // Reordering rules changes priority even when a narrower rule also matches.
    settings.egress.rules.swap(0, 1);
    engine.configure(&settings).unwrap();
    assert!(matches!(
        engine.open(None, target.clone()).await,
        Err(Fault::ClashRejected)
    ));
    assert_eq!(timeout(WAIT, app.read(&mut [0])).await.unwrap().unwrap(), 0);
    echo(&mut six, b"other route").await;
    select(&engine, id, ClashChoice::Mode(ClashMode::Global)).await;
    drop(marked(&engine, p.id, b'A').await);
    let global = engine.diagnose(Some(p.id), &target).recent_clash.unwrap();
    assert_eq!(global.mode, ClashMode::Global);
    assert!(global.rule.is_none() && global.groups[0] == "GLOBAL");
    select(&engine, id, ClashChoice::Mode(ClashMode::Rule)).await;
    assert!(matches!(
        engine.open(None, target.clone()).await,
        Err(Fault::ClashRejected)
    ));
    settings.egress.rules.swap(0, 1);
    engine.configure(&settings).unwrap();
    let web = "  - {name: Web, type: select, proxies: [Alpha, Beta]}\n";
    let previous = ready(&engine, id).await.snapshot.unwrap().revision;
    *document.lock().unwrap() = doc
        .replace(web, "")
        .replace("rules:", &format!("{web}rules:"));
    engine.refresh(id).unwrap();
    let rotated = status(&engine, id, |s| {
        s.phase == Phase::Ready && s.snapshot.as_ref().is_some_and(|r| r.revision > previous)
    })
    .await;
    assert_eq!(rotated.clash.unwrap().groups[0].name, "Video");
    drop(marked(&engine, p.id, b'A').await);
    assert_eq!(
        engine
            .diagnose(Some(p.id), &target)
            .recent_clash
            .unwrap()
            .groups,
        ["Video", "Web"]
    );
    let previous = ready(&engine, id).await.snapshot.unwrap().revision;
    *document.lock().unwrap() = doc.replace("name: Video", "name: Renamed");
    engine.refresh(id).unwrap();
    status(&engine, id, |s| {
        s.phase == Phase::Ready && s.snapshot.as_ref().is_some_and(|r| r.revision > previous)
    })
    .await;
    assert!(matches!(
        engine.open(Some(p.id), target.clone()).await,
        Err(Fault::ClashGroupMissing)
    ));
    let missing = engine.diagnose(Some(p.id), &target);
    assert_eq!(missing.authorization, Err(Fault::ClashGroupMissing));
    let rule = missing.egress_match.unwrap().rule.unwrap();
    assert_eq!(rule.index, 1);
    assert!(matches!(rule.action, Err(Fault::ClashGroupMissing)));
    // Deleting the bindings restores the untouched subscription rule.
    settings.egress.rules.clear();
    engine.configure(&settings).unwrap();
    ready(&engine, id).await;
    drop(marked(&engine, p.id, b'A').await);
    assert_eq!(
        engine
            .diagnose(Some(p.id), &target)
            .recent_clash
            .unwrap()
            .groups,
        ["Web"]
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn ipv6_cidr_keeps_the_original_tcp_authority_without_advertising_split_routes() {
    let server = Endpoint::new().await;
    let p = subscription(&server);
    let ip = "2001:db8:1::9".parse::<std::net::Ipv6Addr>().unwrap();
    let target = Target::diagnostic("https://[2001:db8:1::9]:8443/path?ignored").unwrap();
    let port = proxy_for(b'6', Some((ip, 8443))).await;
    let doc = config(port, port).replace(
        "  - MATCH,REJECT",
        "  - IP-CIDR6,2001:db8:1::/64,Web,no-resolve\n  - MATCH,REJECT",
    );
    let engine = engine(vec![p.clone()], vec![]);
    assert!(engine.transparent(target.clone()).await.unwrap().is_none());
    serve(server, doc);
    let preview = engine
        .preview_clash(
            &p,
            Secret::new(format!("{}/policy.yml?test=only", p.gateway)),
        )
        .await
        .unwrap();
    assert_eq!(preview.catalog.as_ref().unwrap().routes[3].hit.index, 4);
    let id = connect(&engine, &p);
    let snapshot = ready(&engine, id).await.snapshot.unwrap();
    assert!(snapshot.resources.is_empty());
    let diag = engine.diagnose(None, &target);
    assert!(diag.decision.rules.is_empty());
    assert_eq!(diag.egress_match.unwrap().subscription, p.id);
    let probe = engine
        .verify_path(None, id, snapshot.revision, target.clone())
        .await;
    assert!(probe.result.is_ok(), "{:?}", probe.result);
    let trace = probe.clash.unwrap();
    assert_eq!(trace.rule.as_ref().unwrap().index, 4);
    assert_eq!(trace.groups, ["Web"]);
    assert!(matches!(&trace.exit,ClashExit::Node(n) if n=="Alpha"));
    engine.connections().clear();
    let flow = engine.transparent(target.clone()).await.unwrap().unwrap();
    let (mut app, peer) = tokio::io::duplex(8192);
    tokio::spawn(flow.relay(peer));
    assert_eq!(timeout(WAIT, app.read_u8()).await.unwrap().unwrap(), b'6');
    echo(&mut app, b"IPv6").await;
    assert_eq!(engine.diagnose(None, &target).recent_clash.unwrap(), trace);
    let events = engine.connections().snapshot();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].target, "[2001:db8:1::9]:8443");
    assert_eq!(events[0].path.clash.as_ref().unwrap(), &trace);
    let rejected = Target::diagnostic("http://[2001:db8:2::1]").unwrap();
    assert!(matches!(
        engine.transparent(rejected).await,
        Err(Fault::ClashRejected)
    ));
    engine.shutdown().await;
}

#[tokio::test]
async fn diagnostic_follows_the_real_nested_group_and_preserves_app_history() {
    let server = Endpoint::new().await;
    let p = subscription(&server);
    let doc = config(proxy(b'A').await, proxy(b'B').await)
        .replace(
            "rules:\n",
            "  - {name: Top, type: select, proxies: [Web]}\nrules:\n",
        )
        .replace("site.test,Web", "site.test,Top");
    let engine = engine(vec![p.clone()], vec![]);
    serve(server, doc);
    let id = connect(&engine, &p);
    let before = ready(&engine, id).await.snapshot.unwrap().revision;
    let target = Target::new("app.site.test", 443).unwrap();
    let denied = Target::new("deny.site.test", 443).unwrap();
    let scope = Some(p.id);
    let (mut app, blocked) = tokio::join!(
        marked(&engine, p.id, b'A'),
        engine.open(None, denied.clone())
    );
    assert!(matches!(blocked, Err(Fault::ClashRejected)));
    let old = engine.diagnose(scope, &target).recent_clash.unwrap();
    assert_eq!(old.mode, ClashMode::Rule);
    assert_eq!(old.groups, ["Top", "Web"]);
    assert!(matches!(&old.exit,ClashExit::Node(s) if s=="Alpha"));
    let rule = old.rule.as_ref().unwrap();
    assert_eq!(rule.index, 2);
    assert_eq!(rule.text, "DOMAIN-SUFFIX,site.test,Top");
    let blocked = engine.diagnose(None, &denied);
    assert_eq!(
        blocked.recent_tcp.unwrap().result,
        Err(Fault::ClashRejected)
    );
    let blocked = blocked.recent_clash.unwrap();
    assert!(matches!(blocked.exit, ClashExit::Reject));
    assert_eq!(blocked.rule.as_ref().unwrap().index, 1);
    assert!(blocked.groups.is_empty());
    let rev = select(
        &engine,
        id,
        ClashChoice::Select {
            group: 0,
            member: 1,
        },
    )
    .await
    .snapshot
    .unwrap()
    .revision;
    let stale = engine.verify_path(scope, id, before, target.clone()).await;
    assert_eq!(stale.result, Err(Fault::Stale));
    assert!(stale.clash.is_none());
    let (probe, denial) = tokio::join!(
        engine.verify_path(scope, id, rev, target.clone()),
        engine.verify_path(None, id, rev, denied)
    );
    assert!(probe.result.is_ok());
    assert!(matches!(&probe.clash.unwrap().exit,ClashExit::Node(s) if s=="Beta"));
    assert_eq!(denial.result, Err(Fault::ClashRejected));
    assert!(matches!(denial.clash.unwrap().exit, ClashExit::Reject));
    assert_eq!(engine.diagnose(scope, &target).recent_clash.unwrap(), old);
    echo(&mut app, b"original still open").await;
    drop(marked(&engine, p.id, b'B').await);
    assert!(
        matches!(&engine.diagnose(scope,&target).recent_clash.unwrap().exit,ClashExit::Node(s) if s=="Beta")
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = Target::new("127.0.0.1", listener.local_addr().unwrap().port()).unwrap();
    let direct = engine.verify_path(None, id, rev, local).await;
    assert!(direct.result.is_ok());
    let trace = direct.clash.unwrap();
    assert!(matches!(trace.exit, ClashExit::Direct));
    assert_eq!(trace.rule.as_ref().unwrap().index, 3);
    assert!(trace.groups.is_empty());
    engine.shutdown().await;
}

#[tokio::test]
async fn unreachable_subscription_node_reports_attempted_route_and_does_not_fall_back() {
    let server = Endpoint::new().await;
    let p = subscription(&server);
    let engine = engine(vec![p.clone()], vec![]);
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = Target::new("127.0.0.1", target_listener.local_addr().unwrap().port()).unwrap();
    let doc = format!(
        r#"
proxies:
  - {{type: socks5, name: Edge, server: 127.0.0.1, port: {}}}
proxy-groups:
  - {{type: select, name: Office, proxies: [Edge, DIRECT]}}
sub-rules:
  service:
    - DST-PORT,{},Office
    - MATCH,REJECT-DROP
rules:
  - SUB-RULE,(NETWORK,TCP),service
  - MATCH,DIRECT
"#,
        upstream.local_addr().unwrap().port(),
        target.port
    );
    serve(server, doc);
    let id = connect(&engine, &p);
    let rev = ready(&engine, id).await.snapshot.unwrap().revision;
    let reset = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut stream, _) = upstream.accept().await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), 5);
            stream.shutdown().await.unwrap();
        }
    });
    let (probe, app) = tokio::join!(
        engine.verify_path(Some(p.id), id, rev, target.clone()),
        engine.open(None, target.clone())
    );
    assert_eq!(probe.result, Err(Fault::Network));
    assert!(matches!(app, Err(Fault::Network)));
    timeout(WAIT, reset).await.unwrap().unwrap();
    let trace = probe.clash.unwrap();
    assert_eq!(
        trace.rule.as_ref().unwrap().text,
        "SUB-RULE,(NETWORK,TCP),service"
    );
    let sub = trace.sub_rule.as_ref().unwrap();
    assert_eq!((&*sub.table, sub.index), ("service", 1));
    assert_eq!(sub.text, format!("DST-PORT,{},Office", target.port));
    assert_eq!(trace.groups, ["Office"]);
    assert!(matches!(&trace.exit,ClashExit::Node(n) if n=="Edge"));
    assert_eq!(engine.diagnose(None, &target).recent_clash.unwrap(), trace);
    assert!(engine.diagnose(Some(p.id), &target).recent_tcp.is_none());
    let other = Target::new("other.test", if target.port == 80 { 443 } else { 80 }).unwrap();
    let rejected = engine.verify_path(Some(p.id), id, rev, other).await;
    assert_eq!(rejected.result, Err(Fault::ClashRejected));
    let trace = rejected.clash.unwrap();
    assert!(matches!(trace.exit, ClashExit::RejectDrop));
    assert_eq!(trace.sub_rule.as_ref().unwrap().index, 2);
    assert!(
        timeout(Duration::from_millis(50), target_listener.accept())
            .await
            .is_err()
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn negotiated_subscription_respects_previous_plugin_capabilities() {
    let server = Endpoint::new().await;
    let p = subscription(&server);
    serve(server, config(proxy(b'A').await, proxy(b'B').await));
    let settings = Settings {
        profiles: vec![p.clone()],
        ..Settings::default()
    };
    let engine = Engine::new(&settings)
        .unwrap()
        .with_test_plugins(support::previous_plugin_dir());
    let id = connect(&engine, &p);
    let state = ready(&engine, id).await;
    let ipc = state.plugin_version.unwrap().ipc;
    assert!((25..=VERSION).contains(&ipc));
    assert_eq!(state.clash.unwrap().catalog.is_some(), ipc >= 27);
    let mut first = marked(&engine, p.id, b'A').await;
    let target = Target::new("app.site.test", 443).unwrap();
    if ipc < 31 {
        assert!(!engine.unclaimed(&target));
        for scope in [None, Some(p.id)] {
            let d = engine.diagnose_for(scope, &target, Transport::Udp);
            assert_eq!(d.authorization, Err(Fault::UdpUnsupported));
            assert!(d.recent_clash.is_none());
        }
        assert!(matches!(
            engine.transparent_udp(target.clone()).await,
            Err(Fault::UdpUnsupported)
        ));
    }
    let actual = engine.diagnose(Some(p.id), &target).recent_clash;
    assert_eq!(actual.is_some(), ipc >= 26);
    if let Some(trace) = actual {
        assert_eq!(trace.groups, ["Web"]);
        assert!(matches!(&trace.exit, ClashExit::Node(n) if n=="Alpha"));
    }
    select(
        &engine,
        id,
        ClashChoice::Select {
            group: 0,
            member: 1,
        },
    )
    .await;
    drop(marked(&engine, p.id, b'B').await);
    let preview = engine
        .preview_clash(
            &p,
            Secret::new(format!("{}/policy.yml?test=only", p.gateway)),
        )
        .await;
    let v6 = Target::new("2001:db8::9", 443).unwrap();
    if ipc < 27 {
        assert_eq!(preview, Err(Fault::PluginVersion));
        assert_eq!(
            engine.diagnose(Some(p.id), &v6).authorization,
            Err(Fault::PluginVersion)
        );
        assert!(matches!(
            engine.open(Some(p.id), v6).await,
            Err(Fault::PluginVersion)
        ));
    } else {
        assert!(preview.unwrap().catalog.is_some());
        assert!(matches!(
            engine.open(Some(p.id), v6).await,
            Err(Fault::ClashRejected)
        ));
    }
    echo(&mut first, b"existing connection").await;
    let mut mapped = exit_settings(&p, Transport::Tcp, &[("app.site.test", Some(443), "Web")]);
    mapped.egress.rules[0].action = EgressAction::Reject;
    engine.configure(&mapped).unwrap();
    let expected = if ipc < 32 {
        Fault::PluginVersion
    } else {
        Fault::ClashRejected
    };
    assert!(matches!(engine.open(None,target.clone()).await,Err(e) if e == expected));
    if ipc < 32 {
        assert_eq!(
            engine.diagnose(None, &target).authorization,
            Err(Fault::PluginVersion)
        );
    }
    engine.configure(&settings).unwrap();
    if ipc < 30 {
        let strict = engine.clone().with_clash_cache_source(Arc::new(|_| {
            panic!("old plugin must not see cached material")
        }));
        assert!(matches!(
            strict.check_plugin(Protocol::Mihomo).await,
            Err(Fault::PluginVersion)
        ));
        assert!(matches!(
            strict
                .pull_clash(
                    &p,
                    Secret::new(format!("{}/policy.yml?test=only", p.gateway))
                )
                .await,
            Err(Fault::PluginVersion)
        ));
        engine.disconnect(p.id).await;
        let id = connect(&strict, &p);
        let failed = status(&strict, id, |s| !s.phase.active()).await;
        assert_eq!(failed.error, Some(Fault::PluginVersion));
    }
    engine.shutdown().await;
}

#[tokio::test]
async fn subscription_order_selection_reject_direct_and_reload() {
    let server = Endpoint::new().await;
    let p = subscription(&server);
    let config = config(proxy(b'A').await, proxy(b'B').await);
    let body = serve(server, config.clone());
    let engine = engine(vec![p.clone()], vec![]);
    let id = connect(&engine, &p);
    let state = ready(&engine, id).await;
    let unmatched = Target::new("203.0.113.1", 443).unwrap();
    assert!(
        !engine.unclaimed(&unmatched),
        "MATCH must also prevent an unfiltered direct relay"
    );
    assert_eq!(state.plugin_version.unwrap().ipc, VERSION);
    let clash = state.clash.unwrap();
    assert_eq!((clash.nodes, clash.rules), (2, 4));
    let mut original = marked(&engine, p.id, b'A').await;
    let trace = engine
        .diagnose(Some(p.id), &Target::new("app.site.test", 443).unwrap())
        .recent_clash
        .unwrap();
    assert_eq!(trace.groups, ["Web"]);
    assert!(matches!(&trace.exit,ClashExit::Node(n) if n=="Alpha"));
    let choice = ClashChoice::Select {
        group: 0,
        member: 1,
    };
    let selected = select(&engine, id, choice).await;
    assert_eq!(selected.clash.unwrap().groups[0].selected, Some(1));
    assert_eq!(engine.select_clash(id, 1, choice), Err(Fault::Stale));
    let mut other = marked(&engine, p.id, b'B').await;
    echo(&mut original, b"unchanged").await;
    for host in ["deny.site.test", "unmatched.test"] {
        assert!(matches!(
            engine.transparent(Target::new(host, 443).unwrap()).await,
            Err(Fault::ClashRejected)
        ));
    }
    let direct = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let t = Target::new("127.0.0.1", direct.local_addr().unwrap().port()).unwrap();
    let handle = tokio::spawn(async move {
        let mut s = direct.accept().await.unwrap().0;
        let mut input = vec![];
        s.read_to_end(&mut input).await.unwrap();
        assert_eq!(input, b"half close");
        s.write_all(b"reply").await.unwrap();
    });
    let mut socket = open(&engine, p.id, &t).await;
    socket.write_all(b"half close").await.unwrap();
    socket.shutdown().await.unwrap();
    let mut reply = [0; 5];
    timeout(WAIT, socket.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"reply");
    handle.await.unwrap();
    engine.refresh(id).unwrap();
    ready(&engine, id).await;
    echo(&mut other, b"after refresh").await;
    *body.lock().unwrap() = "rules: ['MATCH,unknown']".to_owned();
    engine.refresh(id).unwrap();
    let retained = ready(&engine, id).await.clash.unwrap();
    assert_eq!(retained.warning, Some(ClashWarning::UpdateFailed));
    assert_eq!(retained.groups[0].selected, Some(1));
    echo(
        &mut other,
        b"invalid subscription leaves previous policy in place",
    )
    .await;
    drop(marked(&engine, p.id, b'B').await);
    *body.lock().unwrap() = config.replace(
        "DOMAIN-SUFFIX,site.test,Web",
        "DOMAIN-SUFFIX,site.test,REJECT",
    );
    engine.refresh(id).unwrap();
    assert!(ready(&engine, id).await.clash.unwrap().warning.is_none());
    assert!(matches!(
        engine
            .open(None, Target::new("app.site.test", 443).unwrap())
            .await,
        Err(Fault::ClashRejected)
    ));
    assert!(timeout(WAIT, original.read_u8()).await.unwrap().is_err());
    engine.disconnect(p.id).await;
    assert!(engine.unclaimed(&unmatched));
    engine.shutdown().await;
}

#[tokio::test]
async fn rule_global_direct_only_affect_new_streams() {
    let server = Endpoint::new().await;
    let p = subscription(&server);
    let doc = config(proxy(b'A').await, proxy(b'B').await)
        .replace(
            "DOMAIN-SUFFIX,site.test,Web",
            "DOMAIN-SUFFIX,site.test,REJECT",
        )
        .replace("127.0.0.0/8,DIRECT", "127.0.0.0/8,REJECT");
    let body = serve(server, format!("mode: direct\n{doc}"));
    let engine = engine(vec![p.clone()], vec![]);
    let id = connect(&engine, &p);
    assert_eq!(
        ready(&engine, id).await.clash.unwrap().mode,
        ClashMode::Direct
    );
    *body.lock().unwrap() = doc.clone();
    engine.refresh(id).unwrap();
    assert_eq!(
        ready(&engine, id).await.clash.unwrap().mode,
        ClashMode::Rule
    );
    let host = Target::new("app.site.test", 443).unwrap();
    assert!(matches!(
        engine.open(None, host).await,
        Err(Fault::ClashRejected)
    ));

    let global = select(&engine, id, ClashChoice::Mode(ClashMode::Global)).await;
    assert_eq!(global.clash.unwrap().mode, ClashMode::Global);
    let mut proxied = marked(&engine, p.id, b'A').await;
    let trace = engine
        .diagnose(Some(p.id), &Target::new("app.site.test", 443).unwrap())
        .recent_clash
        .unwrap();
    assert_eq!(trace.groups, ["GLOBAL", "Web"]);
    assert!(trace.rule.is_none());
    assert_eq!(trace.mode, ClashMode::Global);
    let direct = select(&engine, id, ClashChoice::Mode(ClashMode::Direct)).await;
    assert_eq!(direct.clash.unwrap().mode, ClashMode::Direct);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = Target::new("127.0.0.1", listener.local_addr().unwrap().port()).unwrap();
    let mut socket = open(&engine, p.id, &local).await;
    let trace = engine.diagnose(Some(p.id), &local).recent_clash.unwrap();
    assert!(matches!(trace.exit, ClashExit::Direct));
    assert!(trace.rule.is_none());
    assert_eq!(trace.mode, ClashMode::Direct);
    let (mut peer, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();

    let rule = select(&engine, id, ClashChoice::Mode(ClashMode::Rule)).await;
    assert_eq!(rule.clash.unwrap().mode, ClashMode::Rule);
    assert!(matches!(
        engine.open(None, local).await,
        Err(Fault::ClashRejected)
    ));
    socket.write_all(b"tcp").await.unwrap();
    let mut data = [0; 3];
    timeout(WAIT, peer.read_exact(&mut data))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&data, b"tcp");
    echo(&mut proxied, b"retained across mode changes").await;

    *body.lock().unwrap() = format!("mode: direct\n{doc}");
    engine.refresh(id).unwrap();
    assert_eq!(
        ready(&engine, id).await.clash.unwrap().mode,
        ClashMode::Rule
    );
    assert!(matches!(
        engine
            .open(None, Target::new("app.site.test", 443).unwrap())
            .await,
        Err(Fault::ClashRejected)
    ));
    engine.shutdown().await;
}

#[tokio::test]
async fn disappearing_choice_needs_reselection_even_if_group_starts_with_direct() {
    let server = Endpoint::new().await;
    let p = subscription(&server);
    let config = config(proxy(b'A').await, proxy(b'B').await);
    let body = serve(server, config.clone());
    let engine = engine(vec![p.clone()], vec![]);
    let id = connect(&engine, &p);
    select(
        &engine,
        id,
        ClashChoice::Select {
            group: 0,
            member: 1,
        },
    )
    .await;
    *body.lock().unwrap() = config.replace("[Alpha, Beta]", "[DIRECT, Alpha]");
    engine.refresh(id).unwrap();
    let state = ready(&engine, id).await;
    assert_eq!(state.clash.unwrap().groups[0].selected, None);
    assert!(matches!(
        engine
            .open(None, Target::new("app.site.test", 443).unwrap())
            .await,
        Err(Fault::ClashRejected)
    ));
    select(
        &engine,
        id,
        ClashChoice::Select {
            group: 0,
            member: 1,
        },
    )
    .await;
    drop(marked(&engine, p.id, b'A').await);
    engine.shutdown().await;
}

#[tokio::test]
async fn parked_reads_do_not_starve_new_dials_writes_or_refresh() {
    let server = Endpoint::new().await;
    let p = subscription(&server);
    let body = serve(server, config(proxy(b'A').await, proxy(b'B').await));
    let engine = engine(vec![p.clone()], vec![]);
    let id = connect(&engine, &p);
    ready(&engine, id).await;
    let mut parked = Vec::new();
    // More than the session's entire blocking thread budget.
    for _ in 0..24 {
        parked.push(marked(&engine, p.id, b'A').await);
    }
    *body.lock().unwrap() = "unavailable".into();
    engine.refresh(id).unwrap();
    assert_eq!(
        ready(&engine, id).await.clash.unwrap().warning,
        Some(ClashWarning::Download(Failure::Http(503)))
    );
    for stream in &mut parked {
        echo(stream, b"still available").await;
    }
    *body.lock().unwrap() = "revoked".into();
    engine.refresh(id).unwrap();
    let closed = status(&engine, id, |s| !s.phase.active()).await;
    assert_eq!(closed.error, Some(Fault::Subscription(Failure::Http(403))));
    assert!(timeout(WAIT, parked[0].read_u8()).await.unwrap().is_err());
    engine.shutdown().await;
}

#[tokio::test]
async fn two_subscriptions_never_share_an_outbound_or_leak_an_offline_binding() {
    let a = Endpoint::new().await;
    let b = Endpoint::new().await;
    let left = subscription(&a);
    let right = subscription(&b);
    let ports = (proxy(b'A').await, proxy(b'B').await);
    serve(a, config(ports.0, ports.1));
    serve(b, config(ports.1, ports.0));
    let offline = Profile::demo(false);
    let reserved = Target::new("private.test", 443).unwrap();
    let rule = Rule {
        id: Uuid::new_v4(),
        profile: offline.id,
        pattern: Pattern::Exact(reserved.host.clone()),
        port: Some(443),
        kind: RuleKind::Explicit,
    };
    let engine = engine(vec![left.clone(), right.clone(), offline], vec![rule]);
    let id = connect(&engine, &left);
    let second_login = || {
        engine.connect(
            right.id,
            Secret::new(format!("{}/policy.yml?test=only", right.gateway)),
        )
    };
    assert_eq!(second_login(), Err(Fault::Busy));
    ready(&engine, id).await;
    assert_eq!(second_login(), Err(Fault::Busy));
    assert!(matches!(
        engine.transparent(reserved).await,
        Err(Fault::ProfileOffline)
    ));
    let name = Target::new("app.site.test", 443).unwrap();
    assert_eq!(engine.diagnose(None, &name).decision.owner(), Ok(left.id));
    let mut first = marked(&engine, left.id, b'A').await;
    engine.disconnect(left.id).await;
    assert_eq!(
        timeout(WAIT, first.read(&mut [0])).await.unwrap().unwrap(),
        0
    );
    let id = second_login().unwrap();
    ready(&engine, id).await;
    let mut second = marked(&engine, right.id, b'B').await;
    assert!(matches!(
        engine.open(Some(left.id), name.clone()).await,
        Err(Fault::ProfileOffline)
    ));
    echo(&mut second, b"survives the other disconnect").await;
    assert_eq!(engine.diagnose(None, &name).decision.owner(), Ok(right.id));
    engine.shutdown().await;
}

#[tokio::test]
async fn enterprise_routes_always_win_over_clash_even_for_an_explicit_exit_probe() {
    let server = Endpoint::new().await;
    let p = subscription(&server);
    let office = Profile::demo(false);
    let target = Target::new("db.corp.test", 5432).unwrap();
    let doc = "rules: ['DOMAIN-SUFFIX,corp.test,REJECT','MATCH,REJECT']";
    serve(server, doc.into());
    let mut cfg = Settings {
        profiles: vec![p.clone(), office.clone()],
        ..Default::default()
    };
    let engine = engine(cfg.profiles.clone(), vec![]);
    let id = connect(&engine, &p);
    ready(&engine, id).await;
    let login = engine.connect(office.id, Secret::new("")).unwrap();
    ready(&engine, login).await;
    assert_eq!(
        engine.diagnose(None, &target).decision.owner(),
        Ok(office.id)
    );
    let flow = engine.transparent(target.clone()).await.unwrap().unwrap();
    let (mut app, peer) = tokio::io::duplex(1024);
    tokio::spawn(flow.relay(peer));
    let mut greeting = [0; 16];
    timeout(WAIT, app.read_exact(&mut greeting))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&greeting, b"A 10.0.0.8:5432\n");
    assert!(matches!(
        engine.open(Some(p.id), target.clone()).await,
        Err(Fault::AccessDenied)
    ));
    cfg.rules.push(Rule {
        id: Uuid::new_v4(),
        profile: p.id,
        pattern: Pattern::Exact(target.host.clone()),
        port: Some(target.port),
        kind: RuleKind::Preferred { last: target.port },
    });
    assert_eq!(engine.configure(&cfg), Err(Fault::InvalidProfile));
    assert_eq!(
        engine.diagnose(None, &target).decision.owner(),
        Ok(office.id)
    );
    assert_eq!(
        engine.diagnose(Some(p.id), &target).authorization,
        Err(Fault::AccessDenied)
    );
    echo(&mut app, b"previous enterprise session stays open").await;
    engine.disconnect(p.id).await;
    assert_eq!(
        engine.diagnose(None, &target).decision.owner(),
        Ok(office.id)
    );
    echo(&mut app, b"after subscription disconnected").await;
    engine.shutdown().await;
}

#[tokio::test]
async fn socks5h_passes_the_original_domain_and_reports_a_policy_denial() {
    use pagalink_core::Entrances;
    let server = Endpoint::new().await;
    let p = subscription(&server);
    let port = proxy(b'M').await;
    serve(
        server,
        format!(
            "proxies: [{{name: Route, type: socks5, server: 127.0.0.1, port: {port}}}]\nrules: ['DOMAIN-KEYWORD,app,Route','MATCH,REJECT']"
        ),
    );
    let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut entry = Entry::socks(None, reserved.local_addr().unwrap().port());
    entry.enabled = true;
    let cfg = Settings {
        profiles: vec![p.clone()],
        entries: vec![entry.clone()],
        ..Default::default()
    };
    let engine = Engine::new(&cfg)
        .unwrap()
        .with_test_plugins(support::plugin_dir());
    let mut ingress = Entrances::default();
    drop(reserved);
    ingress.synchronize(&cfg, &engine).await.unwrap();
    let auth = ingress.auth(entry.id).unwrap();
    let id = connect(&engine, &p);
    ready(&engine, id).await;
    for (name, expected) in [
        ("app.site.test", 0),
        ("other.site.test", 2),
        ("2001:db8::8", 2),
    ] {
        let mut s = TcpStream::connect(("127.0.0.1", ingress.bound_port(entry.id).unwrap()))
            .await
            .unwrap();
        let mut request = vec![5, 1, 2, 1, auth.username().len() as u8];
        request.extend(auth.username().as_bytes());
        request.push(auth.password().len() as u8);
        request.extend(auth.password().as_bytes());
        if let Ok(ip) = name.parse::<std::net::Ipv6Addr>() {
            request.extend([5, 1, 0, 4]);
            request.extend(ip.octets());
        } else {
            request.extend([5, 1, 0, 3, name.len() as u8]);
            request.extend(name.as_bytes());
        }
        request.extend(443u16.to_be_bytes());
        s.write_all(&request).await.unwrap();
        let mut reply = [0; 14];
        timeout(WAIT, s.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply[..6], &[5, 2, 1, 0, 5, expected]);
        if expected == 0 {
            assert_eq!(timeout(WAIT, s.read_u8()).await.unwrap().unwrap(), b'M');
            echo(&mut s, b"SOCKS5h domain").await;
        }
    }
    engine.shutdown().await;
}

#[cfg(target_os = "macos")]
async fn virtual_tcp(
    host: &tokio::net::UnixDatagram,
    dst: std::net::IpAddr,
    port: u16,
    marker: u8,
) {
    use etherparse::{PacketBuilder, SlicedPacket, TransportSlice};
    use std::net::{IpAddr, Ipv6Addr};
    let packet = || match dst {
        IpAddr::V4(ip) => PacketBuilder::ipv4([198, 19, 0, 1], ip.octets(), 64),
        IpAddr::V6(ip) => PacketBuilder::ipv6(
            "fd7a:7061:6761:6c69::1"
                .parse::<Ipv6Addr>()
                .unwrap()
                .octets(),
            ip.octets(),
            64,
        ),
    };
    // Darwin utun prefixes IP packets with AF_INET or AF_INET6 in network byte order.
    let mut frame = vec![0, 0, 0, if dst.is_ipv6() { 30 } else { 2 }];
    packet()
        .tcp(42001, port, 110, 65535)
        .syn()
        .write(&mut frame, &[])
        .unwrap();
    host.send(&frame).await.unwrap();
    let mut reply = [0; 1504];
    loop {
        let len = host.recv(&mut reply).await.unwrap();
        let Some(TransportSlice::Tcp(tcp)) =
            SlicedPacket::from_ip(&reply[4..len]).unwrap().transport
        else {
            continue;
        };
        assert_eq!(&reply[..4], &frame[..4]);
        assert!(!tcp.rst());
        if tcp.syn() {
            frame.truncate(4);
            packet()
                .tcp(42001, port, 111, 65535)
                .ack(tcp.sequence_number().wrapping_add(1))
                .write(&mut frame, &[])
                .unwrap();
            host.send(&frame).await.unwrap();
        } else if !tcp.payload().is_empty() {
            assert_eq!(tcp.payload(), [marker]);
            break;
        }
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn local_drop_suppresses_syn_ack_but_never_claims_an_enterprise_binding() {
    let server = Endpoint::new().await;
    let p = subscription(&server);
    serve(server, config(proxy(b'A').await, proxy(b'B').await));
    let mut settings = exit_settings(&p, Transport::Tcp, &[("192.0.2.0/24", None, "Web")]);
    settings.egress.rules[0].action = EgressAction::RejectDrop;
    let office = Profile::demo(false);
    settings.rules.push(Rule {
        id: Uuid::new_v4(),
        profile: office.id,
        kind: RuleKind::Explicit,
        pattern: Pattern::Network("192.0.2.9/32".parse().unwrap()),
        port: Some(8443),
    });
    settings.profiles.push(office);
    settings.tunnel_enabled = true;
    let engine = Engine::new(&settings)
        .unwrap()
        .with_test_plugins(support::plugin_dir());
    let id = connect(&engine, &p);
    ready(&engine, id).await;
    assert!(!engine.discard_egress_syn(&Target::new("192.0.2.9", 8443).unwrap()));
    let (device, host) = tokio::net::UnixDatagram::pair().unwrap();
    let attempt = async {
        let mut frame = vec![0, 0, 0, 2];
        etherparse::PacketBuilder::ipv4([198, 19, 0, 1], [192, 0, 2, 9], 64)
            .tcp(42001, 443, 110, 65535)
            .syn()
            .write(&mut frame, &[])
            .unwrap();
        host.send(&frame).await.unwrap();
        while engine.connections().snapshot().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let mut reply = [0; 1504];
        assert!(
            timeout(Duration::from_millis(100), host.recv(&mut reply))
                .await
                .is_err()
        );
    };
    tokio::select! {
        r=pagalink_tun::test_packets(device,engine.clone(),&settings)=>panic!("packet pump exited: {r:?}"),
        done=timeout(WAIT,attempt)=>done.expect("silent drop timed out"),
    }
    let log = engine.connections().snapshot();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].result, Err(Fault::ClashRejected));
    let trace = log[0].path.clash.as_ref().unwrap();
    assert!(matches!(trace.exit, ClashExit::RejectDrop));
    assert_eq!(trace.rule.as_ref().unwrap().index, 1);
    let path = engine.diagnose(None, &Target::new("192.0.2.9", 443).unwrap());
    assert_eq!(path.recent_clash.as_ref(), Some(trace));
    engine.shutdown().await;
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn full_ipv6_packet_uses_egress_cidr_and_reports_one_real_decision() {
    let server = Endpoint::new().await;
    let p = subscription(&server);
    let ip = "fd37:1234::9".parse::<std::net::Ipv6Addr>().unwrap();
    let proxy_port = proxy_for(b'6', Some((ip, 8443))).await;
    let mut settings = exit_settings(
        &p,
        Transport::Tcp,
        &[("fd37:1234::/64", Some(8443), "Route")],
    );
    settings.tunnel_enabled = true;
    let engine = Engine::new(&settings)
        .unwrap()
        .with_test_plugins(support::plugin_dir());
    let doc = format!(
        "proxies: [{{name: Six, type: socks5, server: 127.0.0.1, port: {proxy_port}}}]\nproxy-groups: [{{name: Route, type: select, proxies: [Six]}}]\nrules: ['MATCH,REJECT']"
    );
    serve(server, doc);
    let session = connect(&engine, &p);
    let snapshot = ready(&engine, session).await.snapshot.unwrap();
    assert!(snapshot.resources.is_empty());
    let (device, host) = tokio::net::UnixDatagram::pair().unwrap();
    tokio::select! {
        r=pagalink_tun::test_packets(device,engine.clone(),&settings)=>panic!("unexpected packet pump exit: {r:?}"),
        done=timeout(WAIT,virtual_tcp(&host,ip.into(),8443,b'6'))=>done.expect("IPv6 TCP timeout"),
    }
    let events = engine.connections().snapshot();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].target, "[fd37:1234::9]:8443");
    assert!(matches!(
        &events[0].path.route,
        pagalink_core::connections::ConnectionRoute::Egress {
            rule_index: Some(1),
            ..
        }
    ));
    let trace = events[0].path.clash.as_ref().unwrap();
    assert_eq!(trace.groups, ["Route"]);
    assert_eq!(
        trace.rule.as_ref().unwrap().text,
        "EGRESS,IP-CIDR6,fd37:1234::/64,TCP,8443"
    );
    assert!(matches!(&trace.exit, ClashExit::Node(n) if n=="Six"));
    engine.shutdown().await;
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn full_capture_preserves_host_for_rules_with_no_split_route() {
    use etherparse::{PacketBuilder, SlicedPacket, TransportSlice};
    use tokio::net::UnixDatagram;
    const SOURCE: [u8; 4] = [198, 19, 0, 1];
    let server = Endpoint::new().await;
    let p = subscription(&server);
    let port = proxy(b'K').await;
    serve(
        server,
        format!(
            "proxies: [{{name: Web, type: socks5, server: 127.0.0.1, port: {port}}}]\nrules: ['DOMAIN-KEYWORD,app,Web','MATCH,REJECT']"
        ),
    );
    let settings = Settings {
        profiles: vec![p.clone()],
        tunnel_enabled: true,
        tunnel_all: true,
        ..Default::default()
    };
    let engine = engine(vec![p.clone()], vec![]);
    let id = connect(&engine, &p);
    let snapshot = ready(&engine, id).await.snapshot.unwrap();
    assert!(snapshot.resources.is_empty());
    let (device, host) = UnixDatagram::pair().unwrap();
    let pump = pagalink_tun::test_packets(device, engine.clone(), &settings);
    let client = async {
        let query=b"\x12\x23\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03app\x04site\x04test\x00\x00\x01\x00\x01";
        let mut frame = vec![0, 0, 0, 2];
        PacketBuilder::ipv4(SOURCE, [198, 19, 0, 2], 64)
            .udp(33211, 53)
            .write(&mut frame, query)
            .unwrap();
        host.send(&frame).await.unwrap();
        let mut reply = [0; 1504];
        let len = host.recv(&mut reply).await.unwrap();
        let Some(TransportSlice::Udp(udp)) =
            SlicedPacket::from_ip(&reply[4..len]).unwrap().transport
        else {
            panic!("missing DNS answer")
        };
        let answer = udp.payload();
        let address: [u8; 4] = answer[answer.len() - 4..].try_into().unwrap();
        assert_eq!(&address[..2], &[198, 19]);
        virtual_tcp(&host, address.into(), 443, b'K').await;
    };
    tokio::select! {
        r=pump=>panic!("unexpected packet pump exit: {r:?}"),
        done=timeout(WAIT,client)=>done.expect("virtual DNS/TCP timeout"),
    }
    let events = engine.connections().snapshot();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].target, "app.site.test:443");
    let trace = events[0].path.clash.as_ref().unwrap();
    assert_eq!(trace.rule.as_ref().unwrap().index, 1);
    assert!(
        matches!(&trace.exit, pagalink_contracts::wire::ClashExit::Node(name) if name == "Web")
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn redirects_stay_with_the_approved_subscription_site_without_referrers() {
    let server = Endpoint::new().await;
    let blocked = Endpoint::new().await;
    let p = subscription(&server);
    let external = blocked.origin();
    let handler = tokio::spawn(async move {
        for (path, redirect) in [
            ("/policy.yml?test=only", Some("/current.yml")),
            ("/current.yml", None),
            ("/policy.yml?test=only", Some(external.as_str())),
        ] {
            let mut stream = server.accept().await.unwrap();
            let mut request = vec![];
            while !request.ends_with(b"\r\n\r\n") && request.len() < 8192 {
                request.push(stream.read_u8().await.unwrap());
            }
            let request = String::from_utf8(request).unwrap();
            assert!(request.starts_with(&format!("GET {path} HTTP/1.1")));
            assert!(!request.to_ascii_lowercase().contains("referer:"));
            let response = if let Some(location) = redirect {
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
            } else {
                let body = "rules: ['MATCH,REJECT']";
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            };
            stream.write_all(response.as_bytes()).await.unwrap();
            stream.shutdown().await.unwrap();
        }
    });
    let engine = engine(vec![p.clone()], vec![]);
    let id = connect(&engine, &p);
    ready(&engine, id).await;
    engine.refresh(id).unwrap();
    assert_eq!(
        ready(&engine, id).await.clash.unwrap().warning,
        Some(ClashWarning::Download(Failure::Redirect(302)))
    );
    timeout(WAIT, handler).await.unwrap().unwrap();
    assert!(
        timeout(
            std::time::Duration::from_millis(50),
            blocked.listen.accept()
        )
        .await
        .is_err()
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn subscription_origin_cannot_be_replaced_by_credential() {
    let server = Endpoint::new().await;
    let p = subscription(&server);
    let engine = engine(vec![p.clone()], vec![]);
    let id = engine
        .connect(p.id, Secret::new("https://wrong.example.test/policy"))
        .unwrap();
    let state = status(&engine, id, |s| !s.phase.active()).await;
    assert_eq!(state.error, Some(Fault::InvalidGateway));
    engine.shutdown().await;
}
