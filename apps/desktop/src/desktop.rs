use crate::{
    backend::{Action, Backend, Client},
    tray::{Destination, Tray},
    ui::Dashboard,
};
use gpui_kit::{
    component::{Theme, ThemeMode},
    *,
};
use pagalink_contracts::{Appearance, Entry, Fault, Profile, Settings};
use pagalink_platform::{Store, data_directory};
use std::{
    cell::Cell,
    rc::Rc,
    time::{Duration, Instant},
};

gpui_kit::actions!(pagalink, [Quit, ShowMain, CloseMain]);

// Compile-time opt-in. A normal user profile is never eligible for rendering.
fn preview() -> bool {
    cfg!(all(feature = "visual-check", debug_assertions))
        && std::env::args().any(|a| a == "--render-check")
}

#[cfg(all(feature = "visual-check", debug_assertions))]
struct DemoRoot(Entity<Dashboard>);
#[cfg(all(feature = "visual-check", debug_assertions))]
impl Global for DemoRoot {}

#[cfg(all(feature = "visual-check", debug_assertions))]
fn render_demo(view: &crate::backend::View, w: &mut Window, cx: &mut App) {
    use crate::ui::Page;
    use gpui_kit::test::TestWindowExt;
    use pagalink_contracts::{
        ConnectionOptions, Phase, Protocol, TAILSCALE_CONTROL, Target, Uuid,
        wire::{
            Challenge, ChallengeKind, LoginPath, LoginRealm, TerminalSelection, TrustedTerminal,
            now,
        },
    };
    assert!(
        view.temporary
            && view.config.profiles.len() == 2
            && view.config.profiles.iter().all(|p| p.protocol.is_demo())
    );
    let dir = std::path::PathBuf::from("target/visual-check").join(
        if std::env::args().any(|a| a == "--small") {
            "small"
        } else {
            "normal"
        },
    );
    std::fs::create_dir_all(&dir).unwrap();
    use crate::tray::Badge;
    let symbol = crate::tray::render_symbol(&cx.svg_renderer()).expect("render tray SVG");
    for (name, badge) in [
        ("tray", Badge::Off),
        ("tray-vpn", Badge::Vpn),
        ("tray-tunnel", Badge::Tunnel),
    ] {
        badge
            .paint(symbol.clone())
            .save(dir.join(format!("{name}.png")))
            .unwrap();
    }
    let dashboard = cx.global::<DemoRoot>().0.clone();
    let id = view.config.profiles[0].id;
    cx.set_window_appearance(Some(WindowAppearance::Light));
    let mut capture = |name: &str, page: Page, client: Option<Client>| {
        dashboard.update(cx, |d, cx| {
            if let Some(client) = client {
                *d = Dashboard::new(client, w, cx);
            }
            d.go(page, w, cx);
            match name {
                "routes-conflicts" | "routes-preferred" => {
                    d.preview_routes(name == "routes-preferred")
                }
                "missing-name" => d.preview_missing_name(w, cx),
                "diagnosis-tcp" => d.preview_tcp(id, w, cx),
                "login-methods" | "login" | "login-dark" | "realms" => {
                    d.preview_methods(id, name, w, cx)
                }
                "easy-check" | "easy-certificate" | "easy-trust" => d.preview_easy_check(id, name),
                _ => {}
            }
            cx.notify();
        });
        let dark = dashboard.read(cx).is_dark(w);
        set_theme(dark, cx);
        w.render_frame(cx);
        if matches!(
            name,
            "connect-all" | "disconnect-all" | "disconnect-all-dark"
        ) {
            w.click(
                if name == "connect-all" {
                    "all-on"
                } else {
                    "all-off"
                },
                cx,
            );
            assert!(w.find("confirm-batch").visible() && w.find("cancel-batch").visible());
        }
        if name == "text-captcha" {
            dashboard.update(cx, |d, cx| d.preview_text_captcha(w, cx));
            w.render_frame(cx);
        }
        if name == "logs" {
            dashboard.update(cx, |d, cx| {
                d.preview_scroll_bottom();
                cx.notify();
            });
            w.render_frame(cx);
        }
        let pixels = w.render_to_image().expect("render local GPUI scene");
        println!("rendered {name} {}x{}", pixels.width(), pixels.height());
        pixels.save(dir.join(format!("{name}.png"))).unwrap();
    };
    for (name, page) in [
        ("overview", Page::Home),
        ("details", Page::Details(id)),
        ("mapping", Page::Mapping(Some(id), None)),
        ("diagnosis", Page::Diagnose),
        ("diagnosis-tcp", Page::Diagnose),
        ("rules", Page::Rules),
        ("rule", Page::Rule(id)),
        ("settings", Page::Preferences),
    ] {
        capture(name, page, None);
    }

    // The remaining views use disconnected, synthetic clients. They have no
    // command receiver, access to the user's store or ability to log in.
    let detached = |cfg| Client::for_test(cfg).0;
    let update = detached(Settings::default());
    update.test_update(crate::update::Status::preview());
    capture("update-banner", Page::Home, Some(update));
    capture("update", Page::Preferences, None);
    capture("welcome", Page::Home, Some(detached(Settings::default())));
    capture("add", Page::Edit(None), None);
    capture("missing-name", Page::Edit(None), None);
    let mut config = view.copy_config();
    config.profiles[0].demo_mfa = true;
    let challenged = |kind, image| {
        Some(std::sync::Arc::new(Challenge {
            id: Uuid::new_v4(),
            kind,
            expires_at: now() + 120,
            image,
        }))
    };
    let challenge = detached(config.clone());
    let mut status = view.sessions[&id].clone();
    status.phase = Phase::Waiting;
    status.authenticated = false;
    status.login_path = None;
    status.snapshot = None;
    status.synced_at = None;
    status.last_grants = 0;
    status.opened = 0;
    status.sent = 0;
    status.received = 0;
    status.since = None;
    status.challenge = challenged(ChallengeKind::Demo, vec![]);
    challenge.test_status(status.clone());
    capture("challenge", Page::Details(id), Some(challenge));
    config.profiles.truncate(1);
    config.entries.retain(|e| e.kind.profile().is_none());
    config.profiles[0] = Profile {
        id,
        alias: "研发环境".into(),
        protocol: Protocol::ATrust,
        gateway: "https://vpn.example.com".into(),
        username: "alex.z".into(),
        realm: String::new(),
        realm_selected: false,
        demo_mfa: false,
        auto_connect: false,
        certificate: None,
        node_certificates: vec![],
        device_id: Some(Uuid::new_v4()),
        skip_node_certificate_check: false,
        options: Default::default(),
    };
    let failed_tcp = detached(config.clone());
    let mut dial = view.sessions[&id].clone();
    let node_client = detached(config.clone());
    node_client.test_status(dial.clone());
    let expired_node = pagalink_contracts::NodeCertificate {
        profile: id,
        gateway: config.profiles[0].https_endpoint().unwrap(),
        endpoint: "edge.example.com:441".into(),
        sha256: std::array::from_fn(|i| (i * 17 + 57) as u8),
        chain_sha256: [0; 32],
        expired_at: 1_262_304_000,
        name_matches: false,
    };
    node_client.test_node_question(Some(pagalink_core::NodeQuestion {
        session: dial.id,
        id: Uuid::new_v4(),
        cert: expired_node.clone(),
        expires_at: now() + 120,
    }));
    capture("node-dialog", Page::Diagnose, Some(node_client));
    let mut relaxed_config = config.clone();
    relaxed_config.profiles[0].skip_node_certificate_check = true;
    let relaxed = detached(relaxed_config);
    relaxed.test_status(dial.clone());
    capture("node-policy", Page::Edit(Some(id)), Some(relaxed.clone()));
    capture("node-policy-details", Page::Details(id), Some(relaxed));
    let mut remembered = config.clone();
    remembered.profiles[0].node_certificates.push(expired_node);
    capture("node-saved", Page::Details(id), Some(detached(remembered)));
    dial.opened = 0;
    dial.sent = 0;
    dial.received = 0;
    dial.last_tcp = Some(pagalink_core::TcpAttempt {
        when: tokio::time::Instant::now(),
        elapsed: Duration::from_millis(52),
        result: Err(Fault::NodeValidity {
            expired: false,
            boundary: Some(1_893_456_000),
            port: 441,
            published: 1,
            attempted: 1,
        }),
        unified: true,
    });
    failed_tcp.test_status(dial);
    capture("tcp-error", Page::Details(id), Some(failed_tcp));
    let realm = detached(config.clone());
    status.challenge = challenged(
        ChallengeKind::LoginRealm(vec![
            LoginRealm {
                name: "员工账号".into(),
                domain: "Staff".into(),
            },
            LoginRealm {
                name: "合作伙伴".into(),
                domain: "Partner".into(),
            },
        ]),
        vec![],
    );
    realm.test_status(status.clone());
    capture("legacy-realms", Page::Details(id), Some(realm));
    status.challenge = challenged(ChallengeKind::ATrustSmsDispatch, vec![]);
    for (name, appearance) in [
        ("sms-confirm", Appearance::Light),
        ("sms-confirm-dark", Appearance::Dark),
    ] {
        let sms = detached(Settings {
            appearance,
            ..config.clone()
        });
        sms.test_status(status.clone());
        capture(name, Page::Details(id), Some(sms));
    }
    let sms = detached(config.clone());
    status.challenge = challenged(
        ChallengeKind::ATrustSms {
            custom: false,
            previous: false,
            status: 200,
        },
        vec![],
    );
    sms.test_status(status.clone());
    capture("sms-receipt", Page::Details(id), Some(sms));
    let clicks = detached(config.clone());
    status.challenge = challenged(ChallengeKind::Captcha, crate::ui::test_image());
    clicks.test_status(status.clone());
    capture("click-captcha", Page::Details(id), Some(clicks.clone()));
    capture("text-captcha", Page::Details(id), Some(clicks));
    for (name, report_link) in [("terminal-bind", false), ("terminal-report", true)] {
        let terminal = detached(config.clone());
        status.challenge = challenged(ChallengeKind::ATrustBind { report_link }, vec![]);
        terminal.test_status(status.clone());
        capture(name, Page::Details(id), Some(terminal));
    }
    let replacement = detached(config.clone());
    status.challenge = challenged(
        ChallengeKind::ATrustReplace(TerminalSelection {
            limit: 1,
            required: 1,
            devices: vec![TrustedTerminal {
                name: "办公电脑".into(),
                platform: "Windows".into(),
                bound_at: "2026-05-12 09:40".into(),
            }],
        }),
        vec![],
    );
    replacement.test_status(status.clone());
    capture("terminal-replace", Page::Details(id), Some(replacement));
    for (name, phase, reason) in [
        (
            "session-timeout",
            Phase::SessionTimedOut,
            pagalink_contracts::SessionEnd::Timeout,
        ),
        (
            "forced-offline",
            Phase::ForcedOffline,
            pagalink_contracts::SessionEnd::Administrator,
        ),
        (
            "session-ended",
            Phase::SessionEnded,
            pagalink_contracts::SessionEnd::Ended,
        ),
    ] {
        let offline = detached(config.clone());
        let mut ended = status.clone();
        ended.phase = phase;
        ended.pid = None;
        ended.challenge = None;
        ended.authenticated = true;
        ended.login_path = Some(LoginPath::Password);
        ended.error = Some(Fault::SessionEnded(reason));
        offline.test_status(ended);
        capture(name, Page::Details(id), Some(offline));
    }
    let failed = detached(config.clone());
    status.phase = Phase::Failed;
    status.error = Some(Fault::CertificateIssuer);
    status.challenge = None;
    status.pid = None;
    failed.test_status(status.clone());
    capture("account", Page::Details(id), Some(failed.clone()));
    status.error = Some(Fault::AuthRejected(
        pagalink_contracts::AuthProblem::Password,
        Some(70000001),
    ));
    failed.test_status(status.clone());
    capture("password-422", Page::Details(id), Some(failed));
    for (name, code) in [
        ("terminal-pending", 75_500_501),
        ("terminal-approved", 75_500_505),
    ] {
        let terminal = detached(config.clone());
        status.error = Some(Fault::AuthRejected(
            pagalink_contracts::AuthProblem::terminal_reply(code).unwrap(),
            Some(code),
        ));
        terminal.test_status(status.clone());
        capture(name, Page::Details(id), Some(terminal));
    }
    let limited = detached(config.clone());
    status.error = Some(Fault::SmsRequest {
        problem: pagalink_contracts::SmsProblem::RateLimited,
        http: 429,
        code: None,
        retry_after: Some(60),
    });
    limited.test_status(status.clone());
    capture("sms-limit", Page::Details(id), Some(limited));
    let methods = detached(config.clone());
    capture("login-methods", Page::Details(id), Some(methods));
    let mut easy_config = config.clone();
    easy_config.profiles[0].protocol = Protocol::EasyConnect;
    easy_config.profiles[0].device_id = None;
    easy_config.profiles[0].gateway = "https://192.0.2.10:4430".into();
    capture(
        "easy-edit",
        Page::Edit(Some(id)),
        Some(detached(easy_config.clone())),
    );
    for (name, protocol, gateway, identity, realm, options) in [
        (
            "forticlient",
            Protocol::FortiClient,
            "https://vpn.example.test:10443",
            "",
            "staff",
            ConnectionOptions::Standard,
        ),
        (
            "anyconnect",
            Protocol::AnyConnect,
            "https://vpn.example.test",
            "",
            "engineering",
            ConnectionOptions::Standard,
        ),
        (
            "tailscale",
            Protocol::Tailscale,
            TAILSCALE_CONTROL,
            "pagalink-studio",
            "",
            ConnectionOptions::Tailnet {
                headscale: false,
                accept_routes: false,
            },
        ),
        (
            "headscale",
            Protocol::Tailscale,
            "https://headscale.example.test",
            "pagalink-studio",
            "",
            ConnectionOptions::Tailnet {
                headscale: true,
                accept_routes: true,
            },
        ),
        (
            "pagagateway",
            Protocol::PagaGateway,
            "https://relay.example.test:8443",
            "lab-gateway",
            "",
            ConnectionOptions::Relay {
                fingerprint: [0x3a; 32],
                check: Target::parse("db.corp.test:5432", None).unwrap(),
            },
        ),
    ] {
        let mut p = pagalink_contracts::Profile::demo(false);
        p.id = id;
        p.alias = "研发环境".into();
        p.protocol = protocol;
        p.gateway = gateway.into();
        p.username = identity.into();
        p.realm = realm.into();
        p.options = options;
        p.validate().unwrap();
        let cfg = Settings {
            profiles: vec![p],
            ..Default::default()
        };
        for (suffix, page) in [
            ("edit", Page::Edit(Some(id))),
            ("login", Page::Login(id)),
            ("details", Page::Details(id)),
        ] {
            capture(
                &format!("{name}-{suffix}"),
                page,
                Some(detached(cfg.clone())),
            );
        }
        if name == "headscale" {
            use pagalink_contracts::{
                Channel, Pattern, Resource,
                wire::{DerpFailure, DerpRetry, Snapshot},
            };
            let client = detached(cfg.clone());
            client.test_networks(pagalink_core::LocalNetworks::new(["192.168.2.0/24"
                .parse()
                .unwrap()]));
            let mut online = view.sessions[&id].clone();
            let resources: Vec<_> = [
                "100.64.0.8",
                "storage.lab.test",
                "192.168.0.0/16",
                "10.20.0.0/16",
            ]
            .into_iter()
            .map(|s| Resource {
                pattern: Pattern::parse(s).unwrap(),
                first: 1,
                last: u16::MAX,
                channel: Channel::Userspace,
            })
            .collect();
            online.last_grants = resources.len();
            online.snapshot = Some(std::sync::Arc::new(Snapshot {
                revision: 1,
                refresh_epoch: 0,
                resources: resources.into(),
            }));
            online.login_path = None;
            client.test_status(online.clone());
            capture("headscale-lan", Page::Details(id), Some(client));
            let client = detached(cfg);
            online.derp_retry = Some(DerpRetry {
                failure: DerpFailure::Http(403),
                failures: 1,
                wait_seconds: 30,
            });
            client.test_status(online);
            capture("headscale-derp", Page::Details(id), Some(client));
        }
    }
    config.profiles[0].realm = "Staff".into();
    config.profiles[0].realm_selected = true;
    capture("realms", Page::Login(id), Some(detached(config.clone())));
    capture("login", Page::Login(id), Some(detached(config.clone())));
    let empty = detached(easy_config.clone());
    let mut connected = view.sessions[&id].clone();
    connected.snapshot = Some(std::sync::Arc::new(pagalink_contracts::wire::Snapshot {
        revision: 1,
        refresh_epoch: 0,
        resources: Default::default(),
    }));
    connected.last_grants = 0;
    connected.opened = 0;
    connected.sent = 0;
    connected.received = 0;
    empty.test_status(connected);
    capture("empty-routes", Page::Details(id), Some(empty));
    let mut offline_config = easy_config.clone();
    for (target, port, kind) in [
        ("*.corp.test", None, pagalink_contracts::RuleKind::Explicit),
        (
            "10.24.0.0/16",
            Some(443),
            pagalink_contracts::RuleKind::Manual,
        ),
    ] {
        offline_config.rules.push(pagalink_contracts::Rule {
            id: Uuid::new_v4(),
            profile: id,
            pattern: pagalink_contracts::Pattern::parse(target).unwrap(),
            port,
            kind,
        });
    }
    let offline = detached(offline_config);
    capture("offline-routes", Page::Details(id), Some(offline));
    capture("add-route", Page::Rule(id), None);
    let shared = config
        .entries
        .iter_mut()
        .find(|e| e.kind.profile().is_none())
        .map(|entry| {
            entry.enabled = false;
            entry.id
        });
    capture(
        "unified-default",
        Page::Home,
        Some(detached(config.clone())),
    );
    capture("connect-all", Page::Home, None);
    if let Some(shared) = shared {
        capture("unified-port", Page::Mapping(None, Some(shared)), None);
    } else {
        let install = detached(config.clone());
        install.test_service(pagalink_tun::ServiceState::Missing);
        capture("install-service", Page::Home, Some(install));
        let mut full = config.clone();
        full.tunnel_all = true;
        capture("unified-full", Page::Home, Some(detached(full)));
    }
    // Exercise pagination and online state without changing the system network.
    let live = |appearance, conflicts| {
        use pagalink_contracts::{Channel, Pattern, Resource, wire::Snapshot};
        let mut cfg = config.clone();
        cfg.appearance = appearance;
        cfg.profiles[0].auto_connect = true;
        cfg.tunnel_enabled = cfg!(target_os = "macos");
        let second = view.config.profiles[1].id;
        let mut easy = easy_config.profiles[0].clone();
        easy.id = second;
        easy.alias = "集成环境".into();
        cfg.profiles.push(easy);
        if conflicts {
            cfg.rules.push(pagalink_contracts::Rule {
                id: Uuid::new_v4(),
                profile: id,
                pattern: Pattern::parse("code.example.com").unwrap(),
                port: Some(443),
                kind: pagalink_contracts::RuleKind::Preferred { last: 443 },
            });
        }
        let client = detached(cfg);
        client.test_plugins(view.plugins.clone());
        if cfg!(target_os = "macos") {
            client.test_tunnel(pagalink_tun::Status::Running);
        }
        let route = |addr: &str, first, last, channel| Resource {
            pattern: Pattern::parse(addr).unwrap(),
            first,
            last,
            channel,
        };
        let dev = vec![
            route("*.dev.example.com", 1, 65535, Channel::GatewayDns),
            route("code.example.com", 443, 443, Channel::NativeTcp),
            route("172.20.8.0/24", 8080, 8090, Channel::NativeTcp),
            route("10.16.8.20", 5432, 5432, Channel::NativeTcp),
        ];
        let mut qa = vec![
            route("*.qa.example.com", 1, 65535, Channel::ManualDns),
            route("10.26.0.0/16", 1, 65535, Channel::Manual),
            route("192.168.16.20", 22, 22, Channel::Userspace),
        ];
        if conflicts {
            qa.extend([
                route("code.example.com", 443, 443, Channel::Userspace),
                route("172.20.8.20", 8090, 8090, Channel::Userspace),
                route("api.dev.example.com", 1, 65535, Channel::GatewayDns),
            ]);
        }
        qa.extend(
            (1..=16).map(|n| route(&format!("10.42.{n}.0/24"), 1, 65535, Channel::GatewayRoute)),
        );
        for (owner, resources) in [(id, dev), (second, qa)] {
            let mut online = view.sessions[&owner].clone();
            online.login_path = (owner == id).then_some(LoginPath::SmsVerified);
            online.last_grants = resources.len();
            online.snapshot = Some(std::sync::Arc::new(Snapshot {
                revision: 3,
                refresh_epoch: 0,
                resources: resources.into(),
            }));
            online.opened = 12;
            online.sent = 456_706;
            online.received = 4_199_218;
            online.flows = 2;
            client.test_status(online);
        }
        client
    };
    capture(
        "overview-live",
        Page::Home,
        Some(live(Appearance::Auto, false)),
    );
    capture("disconnect-all", Page::Home, None);
    capture("resources-live", Page::Details(id), None);
    capture("logs", Page::Preferences, None);
    capture(
        "plugins",
        Page::Plugins,
        Some(live(Appearance::Light, false)),
    );
    let sample = live(Appearance::Auto, false).view();
    let mut idle = sample.copy_config();
    idle.idle_targets.insert(
        id,
        pagalink_contracts::Target::new("code.example.com", 443)
            .unwrap()
            .into(),
    );
    let checking = detached(idle);
    let mut checked = sample.sessions[&id].clone();
    checked.flows = 0;
    checked.since = tokio::time::Instant::now().checked_sub(Duration::from_secs(180));
    checked.idle_check = Some((now().saturating_sub(60), Ok(())));
    checked.idle_schedule = Some(pagalink_core::IdleSchedule::Countdown(
        tokio::time::Instant::now() + Duration::from_secs(60),
    ));
    checking.test_status(checked.clone());
    capture("idle-enabled", Page::Edit(Some(id)), Some(checking.clone()));
    capture("idle-status", Page::Details(id), None);
    checked.flows = 2;
    checked.idle_schedule = None;
    checking.test_status(checked);
    capture("idle-paused", Page::Details(id), Some(checking));
    let returning = live(Appearance::Auto, false);
    let mut direct = returning.view().sessions[&id].clone();
    direct.id.generation += 1;
    direct.login_path = Some(LoginPath::GatewaySession);
    returning.test_status(direct);
    capture("terminal-returning", Page::Details(id), Some(returning));
    capture(
        "routes-live",
        Page::Rules,
        Some(live(Appearance::Auto, true)),
    );
    capture("routes-conflicts", Page::Rules, None);
    capture("routes-preferred", Page::Rules, None);
    capture("routes-empty", Page::Rules, Some(detached(config.clone())));
    let dark_client = live(Appearance::Dark, true);
    for name in ["easy-check", "easy-certificate", "easy-trust"] {
        let client = detached(easy_config.clone());
        capture(name, Page::Details(id), Some(client));
    }
    let consent = detached(easy_config.clone());
    status.phase = Phase::Waiting;
    status.error = None;
    status.challenge = challenged(
        ChallengeKind::Certificate(pagalink_contracts::GatewayCertificate {
            profile: id,
            protocol: Protocol::EasyConnect,
            target: easy_config.profiles[0].https_endpoint().unwrap(),
            sha256: std::array::from_fn(|i| (i * 17 + 57) as u8),
            not_after: 1_925_078_400,
            name_matches: true,
        }),
        vec![],
    );
    consent.test_status(status);
    capture("certificate-dialog", Page::Details(id), Some(consent));
    capture("overview-dark", Page::Home, Some(dark_client));
    capture("disconnect-all-dark", Page::Home, None);
    capture("plugins-dark", Page::Plugins, None);
    capture("routes-dark", Page::Rules, None);
    capture("settings-dark", Page::Preferences, None);
    config.appearance = Appearance::Dark;
    capture("login-dark", Page::Login(id), Some(detached(config)));
}

#[cfg(test)]
pub fn demo(cfg: &mut Settings) -> [pagalink_contracts::Uuid; 2] {
    let profiles = [Profile::demo(false), Profile::demo(true)];
    let ids = [profiles[0].id, profiles[1].id];
    cfg.profiles.extend(profiles);
    crate::backend::prepare_entries(cfg);
    ids
}

// The packaged acceptance scripts opt in twice. Neither a stale environment
// variable nor a command-line argument alone may replace a user's profiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Launch {
    Normal,
    Verify,
    Measure(usize),
}

fn launch_mode(
    options: &[&str],
    harness: bool,
    render: bool,
) -> pagalink_contracts::Result<Launch> {
    match options {
        [] => Ok(Launch::Normal),
        ["--render-check"] | ["--render-check", "--small"] if render => Ok(Launch::Verify),
        ["--smoke"] if harness => Ok(Launch::Verify),
        ["--smoke=0"] if harness => Ok(Launch::Measure(0)),
        ["--smoke=1"] if harness => Ok(Launch::Measure(1)),
        ["--smoke=2"] if harness => Ok(Launch::Measure(2)),
        ["--smoke=4"] if harness => Ok(Launch::Measure(4)),
        _ => Err(Fault::Unsupported),
    }
}

async fn wait_signal(
    rx: &async_channel::Receiver<()>,
    timer: Option<impl std::future::Future<Output = ()>>,
) -> bool {
    match timer {
        Some(timer) => tokio::select! {
            biased;
            _ = rx.recv() => false,
            _ = timer => true,
        },
        None => {
            let _ = rx.recv().await;
            false
        }
    }
}

pub fn run() -> pagalink_contracts::Result<()> {
    let launched = Instant::now();
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let check_update = args.first().is_some_and(|s| s == "--check-update");
    if check_update
        && (args != ["--check-update", concat!("v", env!("CARGO_PKG_VERSION"))]
            || crate::update::check_current_layout().is_err())
    {
        return Err(Fault::InvalidProfile);
    }
    if args == ["--check-plugins"] || check_update {
        // Used by the packager, including when replacing just one component.
        // Do not open the user's store, take the app lock or start the UI.
        let engine = pagalink_core::Engine::new(&Settings::default())?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        for &protocol in pagalink_contracts::Protocol::SUPPORTED {
            let (info, ipc) = runtime
                .block_on(engine.check_plugin_with_ipc(protocol))
                .inspect_err(|error| {
                    eprintln!("{} 插件检查失败，{error}", protocol.label());
                })?;
            println!("{} {} IPC {ipc}", info.id, info.version);
        }
        return Ok(());
    }
    let flags = args
        .iter()
        .map(String::as_str)
        .filter(|s| s.starts_with("--"))
        .collect::<Vec<_>>();
    let mode = launch_mode(
        &flags,
        std::env::var("PAGALINK_ACCEPTANCE").as_deref() == Ok("1"),
        preview(),
    )?;
    let verify_reopen = mode == Launch::Verify;
    let smoke = match mode {
        Launch::Normal => None,
        Launch::Verify => Some(2),
        Launch::Measure(n) => Some(n),
    };
    let temp = if smoke.is_some() {
        Some(tempfile::tempdir().map_err(|_| Fault::Storage)?)
    } else {
        None
    };
    let dir = match temp.as_ref() {
        Some(d) => d.path().to_path_buf(),
        None => data_directory()?,
    };
    let mut store = Store::open(&dir)?;
    if let Some(count) = smoke {
        let mut settings = Settings::default();
        // The temporary store never starts the privileged system tunnel.
        if !cfg!(target_os = "macos") && count > 0 {
            settings
                .entries
                .push(Entry::socks(None, pagalink_core::DEFAULT_UNIFIED_PORT));
        }
        for i in 0..count {
            let mut p = Profile::demo(i % 2 == 1);
            if i >= 2 {
                p.alias.push_str(" · 2");
            }
            settings.profiles.push(p);
        }
        store.save(&settings)?;
    }
    let mut backend = Backend::start(store, temp, &dir)?;
    let client = backend.client.clone();
    if smoke.is_some() {
        for profile in &client.view().config.profiles {
            client.send(Action::Start {
                profile: profile.id,
                password: None,
                remember: false,
            })?;
        }
    }
    let app = gpui_kit::application()
        .with_assets(gpui_kit::assets::AllAssets)
        .with_quit_mode(QuitMode::Explicit);
    let opening = Rc::new(Cell::new(None));
    let reopened = client.clone();
    let pending = opening.clone();
    app.on_reopen(move |cx| show(cx, reopened.clone(), pending.clone(), Destination::Main));
    app.run(move |cx| {
        gpui_kit::init(cx);
        let power = client.clone();
        cx.on_system_sleep(move |_| power.system_sleep(true)).detach();
        let power = client.clone();
        cx.on_system_wake(move |_| power.system_sleep(false)).detach();
        let mut tray = Tray::new(&client, &cx.svg_renderer());
        let tray_online = tray.as_ref().map(Tray::availability).unwrap_or_default();
        let can_hide = tray_online.clone();
        let mut appearance = client.view().config.appearance;
        apply_appearance(appearance, cx);
        let q = client.clone();
        cx.on_action(move |_: &Quit, _| q.quit());
        let q = client.clone();
        cx.on_app_quit(move |cx| {
            q.quit();
            // Normal quit waits asynchronously in the main loop. Native
            // termination can bypass it, and GPUI only gives returned futures
            // 200 ms. Keep the process alive for bounded backend cleanup here.
            if !q.view().stopped {
                let done = q.wake_sender();
                let _ = cx.foreground_executor().block_with_timeout(Duration::from_secs(6), done.closed());
            }
            std::future::ready(())
        })
        .detach();
        let c = client.clone();
        let pending = opening.clone();
        cx.on_action(move |_: &ShowMain, cx| show(cx, c.clone(), pending.clone(), Destination::Main));
        cx.on_action(|_: &CloseMain, cx| {
            if let Some(w) = cx.windows().first() {
                let _ = w.update(cx, |_, window, _| window.remove_window());
            }
        });
        cx.bind_keys([
            KeyBinding::new("cmd-q", Quit, None),
            KeyBinding::new("cmd-w", CloseMain, None),
        ]);
        cx.set_menus([Menu {
            name: "PagaLink".into(),
            disabled: false,
            items: vec![
                MenuItem::action("显示主窗口", ShowMain),
                MenuItem::separator(),
                MenuItem::action("退出 PagaLink", Quit),
            ],
        }]);
        let fallback = client.clone();
        cx.on_window_closed(move |cx, _| {
            if !cx.windows().is_empty() {
                return;
            }
            if !can_hide.load(std::sync::atomic::Ordering::Acquire) {
                fallback.quit();
            } else {
                // Only closing the last window enters tray mode. Minimizing the
                // window or switching to another application keeps the Dock icon.
                #[cfg(target_os = "macos")]
                cx.set_activation_policy(ActivationPolicy::Accessory);
            }
        })
        .detach();
        show(cx, client.clone(), opening.clone(), Destination::Main);
        if smoke.is_none() {
            let _ = client.send(Action::Update(crate::update::Command::Startup));
        }
        let updates = client.updates();
        cx.spawn(async move |cx| {
            let start = Instant::now();
            let mut checked = false;
            let mut reported = false;
            let mut close_started = false;
            let mut slept = false;
            let mut reopened = false;
            let mut verifying = false;
            let mut live_before = Vec::new();
            let mut last_view = client.view();
            loop {
                let timer = if smoke.is_some() {
                    Some(cx.background_executor().timer(Duration::from_millis(100)))
                } else if client.tick_needed() {
                    let has_window = cx.update(|cx| !cx.windows().is_empty());
                    has_window.then(|| cx.background_executor().timer(Duration::from_secs(1)))
                } else {
                    None
                };
                let ticked = wait_signal(&updates, timer).await;
                let view = client.view();
                let tray_ok = tray_online.load(std::sync::atomic::Ordering::Acquire);
                let reveal = tray.as_mut().and_then(|t| t.poll(&client, &view)).or_else(|| {
                    view.node_question.as_ref().filter(|q| {
                        last_view.node_question.as_ref().map(|old| old.id) != Some(q.id)
                    }).map(|_| Destination::Main)
                });
                let done = cx.update(|cx| {
                    if view.stopped {
                        if let Some(count) = smoke {
                            if !checked || view.sessions.values().any(|s| s.pid.is_some() || s.phase.active() || s.snapshot.is_some())
                                || view.config.tunnel_enabled || view.tun != pagalink_tun::Status::Off || !view.socks.is_empty() {
                                eprintln!("PagaLink smoke failed: tray={tray_ok} expected={count} port_errors={}", view.ports.len());
                                std::process::exit(1);
                            }
                            println!("PagaLink smoke OK: GPUI window, tray, {count} isolated sessions, shutdown");
                        }
                        cx.quit();
                        return true;
                    }
                    if !reported && let Some(count) = smoke
                        && tray_ok && !cx.windows().is_empty() && view.socks.len() == usize::from(!cfg!(target_os = "macos") && count > 0)
                        && view.sessions.len() == count && view.ports.is_empty()
                        && view.sessions.values().all(|s|s.phase == pagalink_contracts::Phase::Ready) {
                        reported = true;
                        println!("Local ready observation {} ms",launched.elapsed().as_millis());
                    }
                    if verify_reopen && !close_started && start.elapsed() > Duration::from_millis(900)
                        && tray_ok && let Some(handle) = cx.windows().first().copied()
                        && view.sessions.values().all(|s| s.phase == pagalink_contracts::Phase::Ready)
                        && view.sessions.len() == 2 {
                        live_before.extend(view.sessions.values().map(|s| (s.id,s.pid)));
                        let _ = handle.update(cx, |_, w, _| w.remove_window());
                        close_started = true;
                        // Drive the same wake path while tray-hidden, without
                        // actually suspending the computer or touching utun.
                        client.system_sleep(true);
                    } else if verify_reopen && close_started && !slept && cx.windows().is_empty()
                        && view.sessions.values().all(|s| s.phase == pagalink_contracts::Phase::Preparing && s.snapshot.is_some()) {
                        slept = true;
                        client.system_sleep(false);
                    } else if verify_reopen && slept && !reopened && cx.windows().is_empty()
                        && view.sessions.values().all(|s| s.phase == pagalink_contracts::Phase::Ready && s.snapshot.as_ref().is_some_and(|snap|snap.refresh_epoch>0)) {
                        reopened = true;
                        #[cfg(target_os="macos")]
                        assert!(tray.as_ref().is_some_and(Tray::vpn_badge_visible), "missing live VPN tray indicator");
                        println!("Tray-hidden sleep and wake revalidated both demo sessions");
                        show(cx, client.clone(), opening.clone(), Destination::Main);
                        let _ = client.send(Action::ReadPluginVersions);
                    } else if let Some(destination) = reveal {
                        show(cx, client.clone(), opening.clone(), destination);
                    }
                    if verify_reopen && reopened && !verifying
                        && view.plugins.read_at.is_some() && let Some(pair) = view.demo_pair() {
                        verifying = client.send(Action::VerifyDemo(pair)).is_ok();
                    }
                    if view.config.appearance != appearance {
                        appearance = view.config.appearance;
                        apply_appearance(appearance, cx);
                    }
                    if !std::sync::Arc::ptr_eq(&view, &last_view) {
                        for handle in cx.windows() {
                            let _ = handle.update(cx, |_, w, cx| refresh_view(&last_view, &view, w, cx));
                        }
                        last_view = view.clone();
                    } else if ticked && client.tick_needed() && !cx.windows().is_empty() {
                        cx.refresh_windows();
                    }
                    if let Some(count) = smoke && !checked && start.elapsed() > Duration::from_secs(3) {
                        let ready = view
                            .sessions
                            .values()
                            .filter(|s| s.phase == pagalink_contracts::Phase::Ready)
                            .count();
                        let verified = !verify_reopen || (view.demo_test.is_some_and(|t|matches!(t.outcome,Some(Ok(_))))
                            && view.plugins.read_at.is_some()
                            && view.plugins.available() == pagalink_contracts::Protocol::SUPPORTED.len());
                        if ready == count && verified || start.elapsed() > Duration::from_secs(12) {
                            checked = tray_ok && ready == count && view.ports.is_empty()
                                && verified
                                && view.socks.len() == usize::from(!cfg!(target_os = "macos") && count > 0) && !cx.windows().is_empty()
                                && (!verify_reopen || (reopened && live_before.iter().all(|(key, pid)|
                                    view.sessions.get(&key.profile).is_some_and(|s| s.id == *key && s.pid == *pid))));
                            if checked && verify_reopen {
                                println!("Read {} installed plugin versions with both sessions online",view.plugins.available());
                                println!("Main window restored with both original session processes, same-address markers and echoes verified");
                                #[cfg(all(feature="visual-check",debug_assertions))]
                                if preview() {
                                    let handle = cx.windows()[0];
                                    handle.update(cx, |_, w, cx| render_demo(&view,w,cx)).unwrap();
                                }
                            }
                            client.quit();
                        }
                    }
                    false
                });
                if done {
                    break;
                }
            }
        })
        .detach();
    });
    backend.join();
    Ok(())
}
pub(crate) fn refresh_view(
    old: &crate::backend::View,
    new: &crate::backend::View,
    w: &mut Window,
    cx: &mut App,
) {
    if let Some(root) = w.root::<gpui_kit::base::Root>().flatten()
        && let Ok(dashboard) = root.read(cx).view().clone().downcast::<Dashboard>()
    {
        dashboard.update(cx, |d, cx| d.refresh_view(old, new, w, cx));
    } else {
        w.refresh();
    }
}

pub(crate) fn is_system_dark(appearance: WindowAppearance) -> bool {
    matches!(
        appearance,
        WindowAppearance::Dark | WindowAppearance::VibrantDark
    )
}

pub(crate) fn set_theme(dark: bool, cx: &mut App) {
    Theme::change(
        if dark {
            ThemeMode::Dark
        } else {
            ThemeMode::Light
        },
        None,
        cx,
    );
    crate::ui::style_controls(dark, cx);
}

fn apply_appearance(appearance: Appearance, cx: &mut App) {
    cx.set_window_appearance(match appearance {
        Appearance::Auto => None,
        Appearance::Light => Some(WindowAppearance::Light),
        Appearance::Dark => Some(WindowAppearance::Dark),
    });
    let dark = appearance.is_dark(is_system_dark(cx.window_appearance()));
    set_theme(dark, cx);
}

fn show(
    cx: &mut App,
    client: Client,
    opening: Rc<Cell<Option<Destination>>>,
    destination: Destination,
) {
    if opening.get().is_some() {
        if destination != Destination::Main {
            opening.set(Some(destination));
        }
        return;
    }
    #[cfg(target_os = "macos")]
    if cx.windows().is_empty() {
        cx.set_activation_policy(ActivationPolicy::Regular);
    }
    if !preview() {
        cx.activate(true);
    }
    if let Some(handle) = cx.windows().first().copied() {
        let _ = handle.update(cx, |root, w, cx| {
            w.activate_window();
            if destination != Destination::Main
                && let Ok(root) = root.downcast::<gpui_kit::base::Root>()
                && let Ok(dashboard) = root.read(cx).view().clone().downcast::<Dashboard>()
            {
                dashboard.update(cx, |d, cx| d.open_from_tray(destination, w, cx));
            }
        });
        return;
    }
    opening.set(Some(destination));
    apply_appearance(client.view().config.appearance, cx);
    let options = WindowOptions {
        show: !preview(),
        focus: !preview(),
        window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
            None,
            if preview() && std::env::args().any(|a| a == "--small") {
                size(px(860.), px(600.))
            } else {
                size(px(1080.), px(725.))
            },
            cx,
        ))),
        window_min_size: Some(size(px(860.), px(600.))),
        titlebar: Some(TitlebarOptions {
            title: Some("PagaLink".into()),
            ..Default::default()
        }),
        ..Default::default()
    };
    let pending = opening.clone();
    let result = gpui_kit::open_window(options, cx, move |w, cx| {
        cx.new(|cx| {
            let mut dashboard = Dashboard::new(client, w, cx);
            dashboard.open_from_tray(pending.take().unwrap_or(Destination::Main), w, cx);
            dashboard
        })
    });
    cx.spawn(async move |cx| {
        let opened = result.await;
        #[cfg(all(feature = "visual-check", debug_assertions))]
        if preview()
            && let Ok((_, d)) = &opened
        {
            cx.update(|cx| cx.set_global(DemoRoot(d.clone())));
        }
        let ok = opened.is_ok();
        if !ok {
            cx.update(|cx| cx.quit());
        } else if std::env::var_os("PAGALINK_UPDATE_LAUNCH").is_some() {
            cx.background_executor()
                .spawn(async { crate::update::confirm_launch() })
                .detach();
        }
    })
    .detach();
}

#[cfg(test)]
mod tests {
    use super::{Fault, Launch, launch_mode};

    #[test]
    fn ordinary_launch_cannot_enable_local_fixtures() {
        for flag in [
            "--demo",
            "--render-demo",
            "--render-check",
            "--smoke",
            "--smoke=0",
            "--smoke=1",
            "--smoke=2",
            "--smoke=4",
        ] {
            assert_eq!(launch_mode(&[flag], false, false), Err(Fault::Unsupported));
        }
        for extra in [false, true] {
            assert_eq!(launch_mode(&[], extra, false), Ok(Launch::Normal));
            assert_eq!(
                launch_mode(&["--demo"], extra, true),
                Err(Fault::Unsupported)
            );
        }
        assert_eq!(launch_mode(&["--smoke"], true, false), Ok(Launch::Verify));
        assert_eq!(
            launch_mode(&["--smoke=2"], true, false),
            Ok(Launch::Measure(2))
        );
        assert_eq!(
            launch_mode(&["--render-check", "--small"], false, true),
            Ok(Launch::Verify)
        );
        assert_eq!(
            launch_mode(&["--smoke", "--smoke=1"], true, false),
            Err(Fault::Unsupported)
        );
    }
}
