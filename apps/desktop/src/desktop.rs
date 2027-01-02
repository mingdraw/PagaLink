use crate::{
    backend::{Action, Backend, Client},
    tray::{Destination, Tray, TraySignal},
    ui::{Dashboard, Telemetry},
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
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

gpui_kit::actions!(pagalink, [Quit, ShowMain, CloseMain, OpenPalette]);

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
fn render_demo(
    view: &crate::backend::View,
    demo_engine: &pagalink_core::Engine,
    w: &mut Window,
    cx: &mut App,
) {
    use crate::ui::Page;
    use gpui_kit::test::TestWindowExt;
    use pagalink_contracts::{
        ConnectionOptions, Phase, Protocol, TAILSCALE_CONTROL, Target, Transport, Uuid,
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
    let saved_policy = Cell::new(None);
    cx.set_window_appearance(Some(WindowAppearance::Light));
    let mut capture = |name: &str, page: Page, client: Option<Client>| {
        dashboard.update(cx, |d, cx| {
            if let Some(client) = client {
                *d = Dashboard::new(client, w, cx);
                if matches!(
                    name,
                    "overview-live" | "overview-dark" | "overview-grid-dark"
                ) {
                    d.seed_preview_telemetry();
                }
            }
            d.go(page, w, cx);
            match name {
                "routes-conflicts" | "routes-preferred" => {
                    d.preview_routes(name == "routes-preferred")
                }
                "missing-name" => d.preview_missing_name(w, cx),
                "config-export" | "config-import" => {
                    d.open_transfer(name == "config-export", w, cx)
                }
                "connection-log" => d.preview_connections(),
                "mihomo-offline" => d.preview_clash_draft(id, saved_policy.take(), cx),
                "mihomo-route" => d.preview_clash_binding(id, w, cx),
                "mihomo-edit" | "mihomo-link" => d.preview_saved_link(w, cx),
                "mihomo-error" => {
                    d.preview_saved_link(w, cx);
                    d.preview_clash_failure(cx);
                }
                "mihomo-add" | "mihomo-preview" => {
                    d.preview_mihomo_editor(w, cx);
                }
                "diagnosis-ipv6" => d.preview_ipv6(w, cx),
                "diagnosis-tcp" => d.preview_path(id, false, Transport::Tcp, w, cx),
                "diagnosis-mihomo" => d.preview_path(id, true, Transport::Tcp, w, cx),
                "diagnosis-udp" => d.preview_path(id, true, Transport::Udp, w, cx),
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
        let tab = match name {
            "egress-rules" => Some("exit-tab-出口路由规则"),
            "egress-builtin" => Some("exit-tab-订阅内置规则"),
            "egress-catalog" => Some("show-egress"),
            "egress-dropdown" => Some("exit-select-menu"),
            _ => None,
        };
        if let Some(id) = tab {
            w.click(id, cx);
            w.render_frame(cx);
        }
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
        if name == "command-palette" {
            dashboard.update(cx, |d, cx| d.preview_palette(w, cx));
            w.render_frame(cx);
        }
        if name == "update" {
            dashboard.update(cx, |d, cx| d.dismiss_update_dialog(w, cx));
            w.render_frame(cx);
        }
        if matches!(
            name,
            "update-dialog" | "update-dialog-dark" | "update-blocked" | "plugin-update-dialog"
        ) {
            dashboard.update(cx, |d, cx| d.preview_update_dialog(w, cx));
            w.render_frame(cx);
        }
        if matches!(name, "mihomo-preview" | "mihomo-edit" | "mihomo-link") {
            dashboard.update(cx, |d, cx| {
                d.preview_clash_draft(id, None, cx);
                cx.notify();
            });
            w.render_frame(cx);
        }
        if matches!(
            name,
            "logs" | "mihomo-preview" | "mihomo-edit" | "mihomo-error"
        ) {
            dashboard.update(cx, |d, cx| {
                d.preview_scroll_bottom();
                cx.notify();
            });
            w.render_frame(cx);
        }
        let pixels = w.render_to_image().expect("render local GPUI scene");
        println!("rendered {name} {}x{}", pixels.width(), pixels.height());
        pixels.save(dir.join(format!("{name}.png"))).unwrap();
        if name == "diagnosis-udp" {
            // Switch protocols while the synthetic receiver holds each reply.
            w.click("diagnose-tcp", cx);
            w.click("check-path-tcp", cx);
            w.click("diagnose-udp", cx);
            w.click("check-path-udp", cx);
            w.click("diagnose-tcp", cx);
        }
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
    update.test_update(crate::update::preview());
    capture("update-banner", Page::Home, Some(update));
    capture("update-dialog", Page::Home, None);
    capture("update", Page::Preferences, None);
    capture("config-import", Page::Preferences, None);
    let blocked = detached(Settings::default());
    blocked.test_update(crate::update::preview_blocked());
    capture("update-blocked", Page::Home, Some(blocked));
    let update_current = detached(Settings {
        appearance: Appearance::Dark,
        ..Default::default()
    });
    update_current.test_update(pagalink_app_core::update::Status {
        desktop: pagalink_app_core::update::Task {
            message: "当前已是最新版本。",
            ..Default::default()
        },
        ..Default::default()
    });
    capture("update-current", Page::Preferences, Some(update_current));
    let update_dark = detached(Settings {
        appearance: Appearance::Dark,
        ..Default::default()
    });
    update_dark.test_update(crate::update::preview());
    capture("update-dialog-dark", Page::Home, Some(update_dark));
    capture("welcome", Page::Home, Some(detached(Settings::default())));
    capture("add", Page::Edit(None), None);
    capture("missing-name", Page::Edit(None), None);
    capture("mihomo-add", Page::Edit(None), None);
    capture(
        "diagnosis-ipv6",
        Page::Diagnose,
        Some(detached(Settings::default())),
    );
    {
        use pagalink_contracts::wire::{
            ClashAutomatic, ClashCatalog, ClashGroup, ClashHit, ClashMode, ClashRoute, ClashState,
        };
        let mut cfg = Settings::default();
        cfg.profiles.push(pagalink_contracts::Profile {
            alias: "个人订阅".into(),
            id,
            protocol: Protocol::Mihomo,
            gateway: "https://subscription.example.test".into(),
            options: ConnectionOptions::Mihomo {
                subscription: Uuid::new_v4(),
            },
            ..pagalink_contracts::Profile::demo(false)
        });
        use pagalink_contracts::{EgressAction, EgressGroup, EgressMatcher, EgressRule};
        let work = Uuid::new_v4();
        let media = Uuid::new_v4();
        cfg.egress.groups = vec![
            EgressGroup {
                id: work,
                name: "协作服务".into(),
            },
            EgressGroup {
                id: media,
                name: "影音".into(),
            },
        ];
        for (pattern, action, transport, port) in [
            (
                "*.team.example.test",
                EgressAction::Group(work),
                None,
                Some(443),
            ),
            (
                "video.example.test",
                EgressAction::Group(media),
                Some(Transport::Udp),
                None,
            ),
            ("2001:db8::/32", EgressAction::Direct, None, None),
            (
                "*.ads.example.test",
                EgressAction::Reject,
                Some(Transport::Tcp),
                None,
            ),
        ] {
            cfg.egress.rules.push(EgressRule {
                id: Uuid::new_v4(),
                matcher: EgressMatcher::parse(pattern, false).unwrap(),
                enabled: true,
                action,
                transport,
                port,
            });
        }
        cfg.egress.selected = Some(id);
        cfg.egress
            .subscriptions
            .entry(id)
            .or_default()
            .group_map
            .insert(
                work,
                pagalink_contracts::wire::ClashGroupKey::new(
                    cfg.profiles[0].clash_source().unwrap(),
                    "工作",
                ),
            );
        for name in ["旅行订阅", "备用线路"] {
            let mut extra = cfg.profiles[0].clone();
            extra.id = Uuid::new_v4();
            extra.alias = name.into();
            extra.options = ConnectionOptions::Mihomo {
                subscription: Uuid::new_v4(),
            };
            cfg.profiles.push(extra);
        }
        cfg.egress.reconcile(&cfg.profiles);
        cfg.tunnel_enabled = true;
        let mut many = cfg.clone();
        let mut fourth = many.profiles[0].clone();
        fourth.id = Uuid::new_v4();
        fourth.alias = "家庭线路".into();
        fourth.options = ConnectionOptions::Mihomo {
            subscription: Uuid::new_v4(),
        };
        many.profiles.push(fourth);
        for i in 1..=14 {
            let mut profile = Profile::demo(false);
            profile.id = Uuid::new_v4();
            profile.alias = format!("研发环境 {i:02}");
            profile.protocol = Protocol::EasyConnect;
            profile.gateway = format!("https://vpn-{i}.example.test");
            many.profiles.push(profile);
        }
        many.egress.reconcile(&many.profiles);
        let mut client = detached(cfg);
        client.test_saved_link(id);
        let mut status = view.sessions[&id].clone();
        let catalog = ClashCatalog {
            automatic: vec![ClashAutomatic {
                name: "自动选择".into(),
                kind: "url-test".into(),
                members: ["香港 01", "香港 02", "东京 01"].map(String::from).to_vec(),
                total: 3,
            }],
            routes: [
                ("DOMAIN-SUFFIX,media.example.test,流媒体", "流媒体"),
                ("RULE-SET,office,工作", "工作"),
                ("NETWORK,UDP,工作", "工作"),
                ("IP-CIDR,10.0.0.0/24,工作,no-resolve", "工作"),
                ("IP-CIDR6,2001:db8::/48,节点选择,no-resolve", "节点选择"),
                ("DOMAIN,cdn.example.test,自动选择", "自动选择"),
                ("DOMAIN-SUFFIX,video.example.test,流媒体", "流媒体"),
                ("DOMAIN,docs.example.test,工作", "工作"),
                ("DOMAIN-SUFFIX,news.example.test,节点选择", "节点选择"),
                ("DOMAIN,music.example.test,流媒体", "流媒体"),
                ("GEOIP,LAN,本地直连,no-resolve", "本地直连"),
                ("MATCH,其他流量", "其他流量"),
            ]
            .into_iter()
            .enumerate()
            .map(|(i, (text, target))| ClashRoute {
                target: target.into(),
                hit: ClashHit {
                    table: String::new(),
                    index: i as u32 + 1,
                    text: text.into(),
                },
            })
            .collect(),
            truncated: false,
        };
        status.clash = Some(std::sync::Arc::new(ClashState {
            mode: ClashMode::Rule,
            nodes: 5,
            rules: catalog.routes.len() as u32,
            catalog: Some(std::sync::Arc::new(catalog)),
            warning: None,
            limited: false,
            groups: [
                ("节点选择", 2),
                ("流媒体", 4),
                ("工作", 5),
                ("本地直连", 1),
                ("其他流量", 0),
                ("GLOBAL", 2),
            ]
            .into_iter()
            .map(|(name, selected)| ClashGroup {
                name: name.into(),
                selected: Some(selected),
                members: [
                    "自动选择",
                    "DIRECT",
                    "香港 01",
                    "香港 02",
                    "东京 01",
                    "新加坡 01",
                    "新加坡 02",
                ]
                .map(String::from)
                .to_vec(),
            })
            .collect(),
        }));
        saved_policy.set(status.clash.as_deref().cloned());
        capture("mihomo-offline", Page::Egress, Some(client.clone()));
        status.last_grants = 0;
        status.snapshot = Some(Arc::new(pagalink_contracts::wire::Snapshot {
            revision: 17,
            refresh_epoch: 0,
            resources: Default::default(),
        }));
        let mut hidden = many.clone();
        hidden.show_egress = false;
        let hidden_client = detached(hidden);
        hidden_client.test_status(status.clone());
        hidden_client.test_tunnel(pagalink_tun::Status::Full);
        let matrix = detached(many);
        matrix.test_status(status.clone());
        matrix.test_tunnel(pagalink_tun::Status::Full);
        capture("config-export", Page::Preferences, Some(matrix.clone()));
        capture("egress-pinned", Page::Home, Some(matrix.clone()));
        capture("egress-dropdown", Page::Home, Some(matrix));
        capture("overview-no-egress", Page::Home, Some(hidden_client));
        client.test_status(status);
        client.test_tunnel(pagalink_tun::Status::Full);
        capture("egress-only", Page::Home, Some(client.clone()));
        capture("egress-rules", Page::Egress, Some(client.clone()));
        capture("egress-builtin", Page::Egress, Some(client.clone()));
        capture("egress-catalog", Page::Rules, Some(client.clone()));
        capture("mihomo-preview", Page::Edit(None), Some(client.clone()));
        capture("mihomo-link", Page::Edit(Some(id)), Some(client.clone()));
        capture("mihomo-edit", Page::Edit(Some(id)), Some(client.clone()));
        capture("mihomo-error", Page::Edit(Some(id)), Some(client.clone()));
        capture("mihomo-route", Page::EgressRule(None), Some(client.clone()));
        capture("mihomo", Page::Egress, Some(client.clone()));
        // Reuse the live fixture's ownership for its synthetic diagnostic target.
        client.engine = demo_engine.clone();
        let (mut interactive, actions) = Client::for_test(client.view().copy_config());
        interactive.test_status(client.view().sessions[&id].clone());
        interactive.engine = demo_engine.clone();
        capture("diagnosis-mihomo", Page::Diagnose, Some(client));
        capture("diagnosis-udp", Page::Diagnose, Some(interactive));
        for expected in [Transport::Tcp, Transport::Udp] {
            let Action::CheckPath {
                bound,
                transport,
                target,
                reply,
                ..
            } = actions.try_recv().unwrap()
            else {
                panic!("expected a path check");
            };
            assert_eq!(bound, Some(id));
            assert_eq!(transport, expected);
            assert_eq!(target.to_string(), "10.0.0.8:5432");
            assert!(
                reply.is_closed(),
                "switching must cancel pending verification"
            );
        }
        assert!(actions.is_empty());
    }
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
            pagalink_contracts::RuleKind::Explicit,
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
    // Exercise the two-entry desktop layout with synthetic capabilities,
    // without installing services or ever opening a real listener.
    let portable = |enabled, service, status| {
        let mut cfg = config.clone();
        cfg.tunnel_enabled = enabled;
        cfg.tunnel_all = matches!(status, pagalink_tun::Status::Fallback(_));
        let client = detached(cfg);
        client.test_capabilities(pagalink_app_core::Capabilities {
            supports_socks: false,
            supports_tunnel: true,
            supports_service_install: true,
            supports_plugin_upgrade: true,
        });
        client.test_service(service);
        client.test_tunnel(status);
        client
    };
    {
        use pagalink_tun::{ServiceState, Status};
        capture(
            "portable-install",
            Page::Home,
            Some(portable(false, ServiceState::Missing, Status::Off)),
        );
        capture(
            "portable-ready",
            Page::Home,
            Some(portable(false, ServiceState::Ready, Status::Off)),
        );
        capture(
            "portable-signature",
            Page::Home,
            Some(portable(false, ServiceState::UntrustedPackage, Status::Off)),
        );
        capture(
            "portable-dns",
            Page::Home,
            Some(portable(false, ServiceState::UnsupportedDns, Status::Off)),
        );
        let active = portable(true, ServiceState::Ready, Status::Running);
        capture("portable-tunnel", Page::Home, Some(active));
        capture(
            "portable-fallback",
            Page::Home,
            Some(portable(
                true,
                ServiceState::Ready,
                Status::Fallback("全部流量检查失败，已恢复仅 VPN 流量"),
            )),
        );
    }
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
        cfg.tunnel_enabled = view.capabilities.supports_tunnel;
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
        if view.capabilities.supports_tunnel {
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
            route("code.example.com", 443, 443, Channel::NativeBoth),
            route("172.20.8.0/24", 8080, 8090, Channel::NativeUdp),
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
        "connection-log",
        Page::Connections,
        Some(live(Appearance::Light, false)),
    );
    let plugins = live(Appearance::Light, false);
    plugins.test_update(crate::update::preview_plugins(false));
    capture("plugins", Page::Plugins, Some(plugins));
    let plugin_update = live(Appearance::Light, false);
    plugin_update.test_update(crate::update::preview_plugins(true));
    capture("plugin-update-dialog", Page::Plugins, Some(plugin_update));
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
    let grid_client = {
        use pagalink_contracts::{Channel, Pattern, Resource, wire::Snapshot};
        let second = view.config.profiles[1].id;
        let mut p1 = Profile::demo(false);
        p1.id = id;
        p1.alias = "公司".into();
        p1.protocol = Protocol::ATrust;
        p1.gateway = "https://vpn.example.com".into();
        p1.device_id = Some(Uuid::new_v4());
        let mut p2 = Profile::demo(false);
        p2.id = second;
        p2.alias = "生产集群".into();
        p2.protocol = Protocol::EasyConnect;
        p2.gateway = "https://192.0.2.10:4430".into();
        let mut p3 = Profile::demo(false);
        p3.id = Uuid::new_v4();
        p3.alias = "测试环境".into();
        p3.protocol = Protocol::EasyConnect;
        p3.gateway = "https://198.51.100.12:4430".into();
        let mut p4 = Profile::demo(false);
        p4.id = Uuid::new_v4();
        p4.alias = "家庭".into();
        p4.protocol = Protocol::Tailscale;
        p4.gateway = TAILSCALE_CONTROL.into();
        p4.username = "home-mac".into();
        p4.options = ConnectionOptions::Tailnet {
            headscale: false,
            accept_routes: false,
        };
        let mut p5 = Profile::demo(false);
        p5.id = Uuid::new_v4();
        p5.alias = "研发网关".into();
        p5.protocol = Protocol::FortiClient;
        p5.gateway = "https://vpn.example.test:10443".into();
        p5.realm = "staff".into();
        let mut p6 = Profile::demo(false);
        p6.id = Uuid::new_v4();
        p6.alias = "分支节点".into();
        p6.protocol = Protocol::ATrust;
        p6.gateway = "https://edge.example.com".into();
        p6.device_id = Some(Uuid::new_v4());
        let profiles = vec![p1, p2, p3, p4, p5, p6];
        for p in &profiles {
            p.validate().unwrap();
        }
        let cfg = Settings {
            appearance: Appearance::Dark,
            tunnel_enabled: true,
            profiles,
            ..Default::default()
        };
        let client = detached(cfg);
        client.test_plugins(view.plugins.clone());
        client.test_tunnel(pagalink_tun::Status::Running);
        let route = |addr: &str| Resource {
            pattern: Pattern::parse(addr).unwrap(),
            first: 443,
            last: 443,
            channel: Channel::NativeTcp,
        };
        for (owner, res) in [
            (id, vec![route("code.example.com")]),
            (second, vec![route("code.example.com")]),
        ] {
            let mut online = view.sessions[&owner].clone();
            online.last_grants = res.len();
            online.snapshot = Some(Arc::new(Snapshot {
                revision: 3,
                refresh_epoch: 0,
                resources: res.into(),
            }));
            online.opened = 8;
            online.received = 4_199_218;
            online.sent = 456_706;
            online.flows = 2;
            client.test_status(online);
        }
        let resumable: Vec<Uuid> = client
            .view()
            .config
            .profiles
            .iter()
            .take(4)
            .map(|p| p.id)
            .collect();
        for pid in resumable {
            client.test_resumable(pid, true);
        }
        client
    };
    capture("overview-grid-dark", Page::Home, Some(grid_client));
    capture("settings-many-dark", Page::Preferences, None);
    capture("command-palette", Page::Home, None);
    capture("disconnect-all-dark", Page::Home, None);
    capture("plugins-dark", Page::Plugins, None);
    capture("add-dark", Page::Edit(None), None);
    capture("routes-dark", Page::Rules, None);
    capture("settings-dark", Page::Preferences, None);
    config.appearance = Appearance::Dark;
    capture("login-dark", Page::Login(id), Some(detached(config)));
}

#[cfg(all(feature = "visual-check", debug_assertions))]
struct PopoverPreview {
    view: crate::backend::View,
    telemetry: Arc<Mutex<Telemetry>>,
    dark: bool,
}

#[cfg(all(feature = "visual-check", debug_assertions))]
impl Render for PopoverPreview {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        crate::tray::popover::preview_card(
            &self.view,
            &self.telemetry.lock().unwrap(),
            self.dark,
            cx,
        )
    }
}

#[cfg(all(feature = "visual-check", debug_assertions))]
fn render_popover_previews(cx: &mut App, base_view: &crate::backend::View, quit_client: Client) {
    use gpui_kit::test::TestWindowExt;
    use pagalink_contracts::{
        Channel, ConnectionOptions, Pattern, Protocol, Resource, Uuid, wire::Snapshot,
    };
    let dir = std::path::PathBuf::from("target/visual-check").join(
        if std::env::args().any(|a| a == "--small") {
            "small"
        } else {
            "normal"
        },
    );
    let _ = std::fs::create_dir_all(&dir);
    let mut a = Profile::demo(false);
    a.id = base_view.config.profiles[0].id;
    a.alias = "公司".into();
    a.protocol = Protocol::ATrust;
    a.gateway = "https://vpn.example.com".into();
    a.device_id = Some(Uuid::new_v4());
    let mut b = Profile::demo(false);
    b.id = base_view.config.profiles[1].id;
    b.alias = "生产集群".into();
    b.protocol = Protocol::EasyConnect;
    b.gateway = "https://192.0.2.10:4430".into();
    let mut p3 = Profile::demo(false);
    p3.id = Uuid::new_v4();
    p3.alias = "测试环境".into();
    p3.protocol = Protocol::EasyConnect;
    p3.gateway = "https://198.51.100.12:4430".into();
    let mut p4 = Profile::demo(false);
    p4.id = Uuid::new_v4();
    p4.alias = "家庭".into();
    p4.protocol = Protocol::Tailscale;
    p4.gateway = pagalink_contracts::TAILSCALE_CONTROL.into();
    p4.username = "home-mac".into();
    p4.options = ConnectionOptions::Tailnet {
        headscale: false,
        accept_routes: false,
    };
    let mut p5 = Profile::demo(false);
    p5.id = Uuid::new_v4();
    p5.alias = "研发网关".into();
    p5.protocol = Protocol::FortiClient;
    p5.gateway = "https://vpn.example.test:10443".into();
    p5.realm = "staff".into();
    let mut p6 = Profile::demo(false);
    p6.id = Uuid::new_v4();
    p6.alias = "分支节点".into();
    p6.protocol = Protocol::ATrust;
    p6.gateway = "https://edge.example.com".into();
    p6.device_id = Some(Uuid::new_v4());
    let exit = Profile {
        id: Uuid::new_v4(),
        alias: "个人订阅".into(),
        protocol: Protocol::Mihomo,
        gateway: "https://subscription.example.test".into(),
        options: ConnectionOptions::Mihomo {
            subscription: Uuid::new_v4(),
        },
        ..Profile::demo(false)
    };
    let profiles = vec![a.clone(), b.clone(), p3, p4, p5, p6, exit.clone()];
    for p in &profiles {
        p.validate().unwrap();
    }

    let cfg = Settings {
        profiles: profiles.clone(),
        tunnel_enabled: true,
        ..Default::default()
    };
    let client = Client::for_test(cfg).0;
    let mut status = base_view.sessions[&a.id].clone();
    status.id.profile = exit.id;
    status.clash = Some(Arc::new(pagalink_contracts::wire::ClashState {
        mode: pagalink_contracts::wire::ClashMode::Rule,
        nodes: 2,
        rules: 1,
        groups: vec![],
        catalog: None,
        limited: false,
        warning: None,
    }));
    status.snapshot = Some(Arc::new(Snapshot {
        revision: 1,
        refresh_epoch: 0,
        resources: Default::default(),
    }));
    client.test_status(status);
    client.test_tunnel(pagalink_tun::Status::Full);
    let route = |addr: &str| Resource {
        pattern: Pattern::parse(addr).unwrap(),
        first: 443,
        last: 443,
        channel: Channel::NativeTcp,
    };
    for (p, res) in [
        (&a, vec![route("code.example.com")]),
        (&b, vec![route("code.example.com")]),
    ] {
        let mut s = base_view.sessions[&p.id].clone();
        s.last_grants = res.len();
        s.snapshot = Some(Arc::new(Snapshot {
            revision: 3,
            refresh_epoch: 0,
            resources: res.into(),
        }));
        s.received = 4_199_218;
        s.sent = 456_706;
        client.test_status(s);
    }
    let live_view = (*client.view()).clone();
    let live_telemetry = Telemetry::shared();
    live_telemetry.lock().unwrap().seed_preview(&[a.id, b.id]);

    let offline_cfg = Settings {
        profiles,
        tunnel_enabled: false,
        ..Default::default()
    };
    let offline_client = Client::for_test(offline_cfg).0;
    offline_client.test_service(pagalink_tun::ServiceState::Missing);
    let offline_view = (*offline_client.view()).clone();
    let offline_telemetry = Telemetry::shared();

    let w = crate::tray::popover::POPOVER_WIDTH;
    let cases = [
        (
            "tray-popover-dark",
            true,
            live_view.clone(),
            live_telemetry.clone(),
        ),
        ("tray-popover", false, live_view, live_telemetry),
        (
            "tray-popover-offline-dark",
            true,
            offline_view,
            offline_telemetry,
        ),
    ];
    cx.spawn(async move |cx| {
        for (name, dark, v, t) in cases {
            let h = crate::tray::popover::popover_height(&v);
            let options = WindowOptions {
                show: false,
                focus: false,
                window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                    point(px(0.), px(0.)),
                    size(px(w), px(h)),
                ))),
                titlebar: None,
                window_decorations: Some(WindowDecorations::Client),
                ..Default::default()
            };
            let task = cx.update(|cx| {
                set_theme(dark, cx);
                gpui_kit::open_window(options, cx, move |_, cx| {
                    cx.new(|_| PopoverPreview {
                        view: v,
                        telemetry: t,
                        dark,
                    })
                })
            });
            if let Ok((handle, _)) = task.await {
                let save_path = dir.join(format!("{name}.png"));
                cx.update(|cx| {
                    let _ = handle.update(cx, |_, win, cx| {
                        win.render_frame(cx);
                        let pixels = win.render_to_image().expect("render popover preview");
                        println!("rendered {name} {}x{}", pixels.width(), pixels.height());
                        pixels.save(save_path).unwrap();
                        win.remove_window();
                    });
                });
            }
        }
        quit_client.quit();
    })
    .detach();
}

#[cfg(test)]
pub use pagalink_app_core::demo;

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
        if pagalink_app_core::Capabilities::native().supports_socks && count > 0 {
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
    let updater = crate::update::Controller::new(store.check_updates_on_startup()?);
    let mut backend = Backend::with_updater(store, temp, &dir, updater)?;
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
    let windows = WindowState::new();
    let telemetry = Telemetry::shared();
    let reopened = client.clone();
    let reopen_windows = windows.clone();
    let reopen_tel = telemetry.clone();
    app.on_reopen(move |cx| {
        show(
            cx,
            reopened.clone(),
            reopen_tel.clone(),
            reopen_windows.clone(),
            Destination::Main,
        )
    });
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
        let show_main_windows = windows.clone();
        let show_main_tel = telemetry.clone();
        cx.on_action(move |_: &ShowMain, cx| {
            show(
                cx,
                c.clone(),
                show_main_tel.clone(),
                show_main_windows.clone(),
                Destination::Main,
            )
        });
        let close_main_handle = windows.main.clone();
        cx.on_action(move |_: &CloseMain, cx| {
            if let Some(w) = close_main_handle.get() {
                let _ = w.update(cx, |_, window, _| window.remove_window());
            }
        });
        let (quit_key, close_key, palette_key) = if cfg!(target_os = "macos") {
            ("cmd-q", "cmd-w", "cmd-k")
        } else {
            ("ctrl-q", "ctrl-w", "ctrl-k")
        };
        cx.bind_keys([
            KeyBinding::new(quit_key, Quit, None),
            KeyBinding::new(close_key, CloseMain, None),
            KeyBinding::new(palette_key, OpenPalette, None),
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
        install_window_close_handler(cx, windows.clone(), can_hide, client.clone());
        show(
            cx,
            client.clone(),
            telemetry.clone(),
            windows.clone(),
            Destination::Main,
        );
        if smoke.is_none() {
            let _ = client.send(Action::Update(crate::update::Command::Startup));
            let view = client.view();
            if view.update.automatic
                && view.capabilities.supports_plugin_upgrade
                && !view.temporary
            {
                let _ = client.send(Action::ReadPluginVersions);
            }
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
            let mut last_ui_tick = Instant::now();
            loop {
                let has_window = cx.update(|cx| !cx.windows().is_empty());
                let has_ready_vpn = last_view
                    .sessions
                    .values()
                    .any(|s| s.phase == pagalink_contracts::Phase::Ready);
                let telemetry_tick = smoke.is_none() && has_window && has_ready_vpn;
                let timer = if smoke.is_some() {
                    Some(cx.background_executor().timer(Duration::from_millis(100)))
                } else if telemetry_tick {
                    Some(cx.background_executor().timer(Duration::from_millis(500)))
                } else if client.tick_needed() && has_window {
                    Some(cx.background_executor().timer(Duration::from_secs(1)))
                } else {
                    None
                };
                let ticked = wait_signal(&updates, timer).await;
                let view = client.view();
                let tray_ok = tray_online.load(std::sync::atomic::Ordering::Acquire);
                let tray_signal = tray.as_mut().and_then(|t| t.poll(&client, &view)).or_else(|| {
                    view.node_question
                        .as_ref()
                        .filter(|q| {
                            last_view.node_question.as_ref().map(|old| old.id) != Some(q.id)
                        })
                        .map(|_| TraySignal::Open(Destination::Main))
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
                        && tray_ok && windows.main.get().is_some() && view.socks.len() == usize::from(view.capabilities.supports_socks && count > 0)
                        && view.sessions.len() == count && view.ports.is_empty()
                        && view.sessions.values().all(|s|s.phase == pagalink_contracts::Phase::Ready) {
                        reported = true;
                        println!("Local ready observation {} ms",launched.elapsed().as_millis());
                    }
                    if verify_reopen && !close_started && start.elapsed() > Duration::from_millis(900)
                        && tray_ok && let Some(handle) = windows.main.get()
                        && view.sessions.values().all(|s| s.phase == pagalink_contracts::Phase::Ready)
                        && view.sessions.len() == 2 {
                        live_before.extend(view.sessions.values().map(|s| (s.id,s.pid)));
                        let _ = handle.update(cx, |_, w, _| w.remove_window());
                        close_started = true;
                        // Drive the same wake path while tray-hidden, without
                        // actually suspending the computer or touching utun.
                        client.system_sleep(true);
                    } else if verify_reopen && close_started && !slept && windows.main.get().is_none()
                        && view.sessions.values().all(|s| s.phase == pagalink_contracts::Phase::Preparing && s.snapshot.is_some()) {
                        slept = true;
                        client.system_sleep(false);
                    } else if verify_reopen && slept && !reopened && windows.main.get().is_none()
                        && view.sessions.values().all(|s| s.phase == pagalink_contracts::Phase::Ready && s.snapshot.as_ref().is_some_and(|snap|snap.refresh_epoch>0)) {
                        reopened = true;
                        #[cfg(target_os="macos")]
                        assert!(tray.as_ref().is_some_and(Tray::vpn_badge_visible), "missing live VPN tray indicator");
                        println!("Tray-hidden sleep and wake revalidated both demo sessions");
                        show(cx, client.clone(), telemetry.clone(), windows.clone(), Destination::Main);
                        let _ = client.send(Action::ReadPluginVersions);
                    } else if let Some(signal) = tray_signal {
                        match signal {
                            TraySignal::Open(destination) => {
                                show(cx, client.clone(), telemetry.clone(), windows.clone(), destination);
                            }
                            #[cfg(not(target_os = "linux"))]
                            TraySignal::TogglePopover(anchor) => {
                                toggle_popover(
                                    cx,
                                    client.clone(),
                                    telemetry.clone(),
                                    windows.clone(),
                                    anchor,
                                );
                            }
                        }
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
                        if let Ok(mut t) = telemetry.lock() {
                            t.record(&view);
                        }
                        if let Some(handle) = windows.main.get() {
                            let _ = handle.update(cx, |_, w, cx| refresh_view(&last_view, &view, w, cx));
                        }
                        #[cfg(any(
                            not(target_os = "linux"),
                            test,
                            all(feature = "visual-check", debug_assertions)
                        ))]
                        if let Some(handle) = windows.popover.get() {
                            let _ = handle.update(cx, |_, w, cx| {
                                refresh_popover(&last_view, &view, w, cx)
                            });
                        }
                        last_view = view.clone();
                    } else if ticked {
                        if telemetry_tick {
                            if let Ok(mut t) = telemetry.lock() {
                                t.record(&view);
                            }
                            #[cfg(any(
                                not(target_os = "linux"),
                                test,
                                all(feature = "visual-check", debug_assertions)
                            ))]
                            if let Some(handle) = windows.popover.get() {
                                let _ = handle.update(cx, |_, w, cx| {
                                    refresh_popover_telemetry(w, cx)
                                });
                            }
                            if let Some(handle) = windows.main.get() {
                                let _ = handle.update(cx, |_, w, cx| {
                                    refresh_view(&last_view, &view, w, cx)
                                });
                            }
                        }
                        if client.tick_needed()
                            && last_ui_tick.elapsed() >= Duration::from_secs(1)
                        {
                            last_ui_tick = Instant::now();
                            if let Some(handle) = windows.main.get() {
                                let _ = handle.update(cx, |_, w, _| w.refresh());
                            }
                        }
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
                                && view.socks.len() == usize::from(view.capabilities.supports_socks && count > 0) && windows.main.get().is_some()
                                && (!verify_reopen || (reopened && live_before.iter().all(|(key, pid)|
                                    view.sessions.get(&key.profile).is_some_and(|s| s.id == *key && s.pid == *pid))));
                            if checked && verify_reopen {
                                println!("Read {} installed plugin versions with both sessions online",view.plugins.available());
                                println!("Main window restored with both original session processes, same-address markers and echoes verified");
                                #[cfg(all(feature="visual-check",debug_assertions))]
                                if preview() {
                                    if let Some(handle) = windows.main.get() {
                                        handle.update(cx, |_, w, cx| render_demo(&view,&client.engine,w,cx)).unwrap();
                                    }
                                    render_popover_previews(cx, &view, client.clone());
                                    return false;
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

#[derive(Clone)]
struct WindowState {
    opening: Rc<Cell<Option<Destination>>>,
    main: Rc<Cell<Option<AnyWindowHandle>>>,
    popover: Rc<Cell<Option<AnyWindowHandle>>>,
    last_popover_dismiss: Rc<Cell<Option<Instant>>>,
    activation_policy: Rc<Cell<ActivationPolicy>>,
}

impl WindowState {
    fn new() -> Self {
        Self {
            opening: Rc::new(Cell::new(None)),
            main: Rc::new(Cell::new(None)),
            popover: Rc::new(Cell::new(None)),
            last_popover_dismiss: Rc::new(Cell::new(None)),
            activation_policy: Rc::new(Cell::new(ActivationPolicy::Regular)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CloseAction {
    Ignore,
    PopoverClosed,
    EnterTray,
    Quit,
}

fn classify_window_close(id: WindowId, state: &WindowState, can_hide: bool) -> CloseAction {
    if state.popover.get().is_some_and(|h| h.window_id() == id) {
        state.popover.set(None);
        return CloseAction::PopoverClosed;
    }
    if state.main.get().is_some_and(|h| h.window_id() == id) {
        state.main.set(None);
        if state.opening.get().is_some() {
            return CloseAction::Ignore;
        }
        return if can_hide {
            CloseAction::EnterTray
        } else {
            CloseAction::Quit
        };
    }
    // Ignore closes for already-cleared popovers or temporary preview windows.
    CloseAction::Ignore
}

fn ensure_regular_policy(state: &WindowState, cx: &mut App) -> bool {
    let was_accessory = state.activation_policy.get() != ActivationPolicy::Regular;
    if was_accessory {
        state.activation_policy.set(ActivationPolicy::Regular);
        #[cfg(target_os = "macos")]
        cx.set_activation_policy(ActivationPolicy::Regular);
    }
    let _ = cx;
    was_accessory
}

fn install_window_close_handler(
    cx: &mut App,
    state: WindowState,
    can_hide: Arc<std::sync::atomic::AtomicBool>,
    fallback: Client,
) {
    cx.on_window_closed(move |_cx, id| {
        match classify_window_close(
            id,
            &state,
            can_hide.load(std::sync::atomic::Ordering::Acquire),
        ) {
            CloseAction::Ignore => {}
            CloseAction::PopoverClosed => {
                state.last_popover_dismiss.set(Some(Instant::now()));
            }
            CloseAction::Quit => fallback.quit(),
            CloseAction::EnterTray => {
                // Only closing the last main window enters tray mode. Minimizing
                // or closing the popover keeps the Dock policy independent.
                state.activation_policy.set(ActivationPolicy::Accessory);
                #[cfg(target_os = "macos")]
                _cx.set_activation_policy(ActivationPolicy::Accessory);
            }
        }
    })
    .detach();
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

#[cfg(any(
    not(target_os = "linux"),
    test,
    all(feature = "visual-check", debug_assertions)
))]
pub(crate) fn refresh_popover(
    old: &crate::backend::View,
    new: &Arc<crate::backend::View>,
    w: &mut Window,
    cx: &mut App,
) {
    if let Some(root) = w.root::<gpui_kit::base::Root>().flatten()
        && let Ok(popover) = root
            .read(cx)
            .view()
            .clone()
            .downcast::<crate::tray::popover::TrayPopover>()
    {
        popover.update(cx, |p, cx| p.refresh_view(old, new, cx));
    } else {
        w.refresh();
    }
}

#[cfg(any(
    not(target_os = "linux"),
    test,
    all(feature = "visual-check", debug_assertions)
))]
pub(crate) fn refresh_popover_telemetry(w: &mut Window, cx: &mut App) {
    if let Some(root) = w.root::<gpui_kit::base::Root>().flatten()
        && let Ok(popover) = root
            .read(cx)
            .view()
            .clone()
            .downcast::<crate::tray::popover::TrayPopover>()
    {
        popover.update(cx, |p, cx| p.refresh_telemetry(cx));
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

#[cfg(any(not(target_os = "linux"), test))]
fn popover_bounds(
    anchor: Option<Bounds<Pixels>>,
    display_bounds: Bounds<Pixels>,
    visible_bounds: Bounds<Pixels>,
    panel: Size<Pixels>,
    is_macos: bool,
) -> Bounds<Pixels> {
    let margin = px(8.);
    let gap = px(6.);
    let min_x = visible_bounds.left() + margin;
    let max_x = (visible_bounds.right() - panel.width - margin).max(min_x);
    let min_y = visible_bounds.top() + margin;
    let max_y = (visible_bounds.bottom() - panel.height - margin).max(min_y);
    let (x, y) = if let Some(rect) = anchor {
        if is_macos {
            (rect.center().x - panel.width / 2., rect.bottom() + gap)
        } else if visible_bounds.top() > display_bounds.top() + px(1.) {
            // Top taskbar.
            (rect.center().x - panel.width / 2., rect.bottom() + gap)
        } else if visible_bounds.left() > display_bounds.left() + px(1.) {
            // Left taskbar.
            (rect.right() + gap, rect.center().y - panel.height / 2.)
        } else if visible_bounds.right() < display_bounds.right() - px(1.) {
            // Right taskbar.
            (
                rect.left() - panel.width - gap,
                rect.center().y - panel.height / 2.,
            )
        } else {
            // Bottom taskbar (default).
            (
                rect.center().x - panel.width / 2.,
                rect.top() - panel.height - gap,
            )
        }
    } else if is_macos {
        (max_x, min_y)
    } else {
        (max_x, max_y)
    };
    Bounds::new(point(x.clamp(min_x, max_x), y.clamp(min_y, max_y)), panel)
}

#[cfg(any(target_os = "macos", test))]
fn match_macos_display(
    displays: &[(DisplayId, Size<Pixels>, Bounds<Pixels>)],
    index: usize,
    target_size: Size<Pixels>,
    target_visible: Bounds<Pixels>,
) -> Option<DisplayId> {
    let size_eq = |a: Size<Pixels>, b: Size<Pixels>| {
        (f32::from(a.width) - f32::from(b.width)).abs() <= 1.
            && (f32::from(a.height) - f32::from(b.height)).abs() <= 1.
    };
    let vis_eq = |a: Bounds<Pixels>, b: Bounds<Pixels>| {
        (f32::from(a.origin.x) - f32::from(b.origin.x)).abs() <= 2.
            && (f32::from(a.origin.y) - f32::from(b.origin.y)).abs() <= 2.
            && (f32::from(a.size.width) - f32::from(b.size.width)).abs() <= 2.
            && (f32::from(a.size.height) - f32::from(b.size.height)).abs() <= 2.
    };
    if let Some(&(id, sz, vis)) = displays.get(index)
        && size_eq(sz, target_size)
        && vis_eq(vis, target_visible)
    {
        return Some(id);
    }
    if let Some(&(id, _, _)) = displays
        .iter()
        .find(|&&(_, sz, vis)| size_eq(sz, target_size) && vis_eq(vis, target_visible))
    {
        return Some(id);
    }
    if let Some(&(id, _, _)) = displays
        .iter()
        .find(|&&(_, sz, _)| size_eq(sz, target_size))
    {
        return Some(id);
    }
    displays.get(index).map(|&(id, _, _)| id)
}

#[cfg(any(target_os = "windows", test))]
fn resolve_physical_anchor(
    raw_px: Bounds<Pixels>,
    displays: &[(DisplayId, Bounds<Pixels>, Bounds<Pixels>)],
) -> Option<(DisplayId, Bounds<Pixels>)> {
    const SCALES: [f32; 10] = [1.0, 1.25, 1.5, 1.75, 2.0, 2.25, 2.5, 3.0, 3.5, 4.0];
    let scale_rect = |scale: f32| {
        Bounds::new(
            point(raw_px.origin.x / scale, raw_px.origin.y / scale),
            size(raw_px.size.width / scale, raw_px.size.height / scale),
        )
    };
    // Pass 1: strictly inside a monitor's taskbar strip (inside full bounds, outside visible bounds).
    let mut best_strip: Option<(f32, DisplayId, Bounds<Pixels>)> = None;
    for scale in SCALES {
        let scaled = scale_rect(scale);
        let center = scaled.center();
        for &(id, full, visible) in displays {
            if full.contains(&center) && !visible.contains(&center) {
                let score = (f32::from(scaled.size.height) - 32.).abs();
                if best_strip.is_none_or(|(best, _, _)| score < best) {
                    best_strip = Some((score, id, scaled));
                }
            }
        }
    }
    if let Some((_, id, rect)) = best_strip {
        return Some((id, rect));
    }
    // Pass 2: auto-hide taskbar near any monitor edge with reasonable icon height.
    for scale in SCALES {
        let scaled = scale_rect(scale);
        let center = scaled.center();
        let h = f32::from(scaled.size.height);
        if !(14.0..=56.0).contains(&h) {
            continue;
        }
        for &(id, full, _) in displays {
            if !full.contains(&center) {
                continue;
            }
            let near_edge = (center.x - full.left()).abs() <= px(64.)
                || (full.right() - center.x).abs() <= px(64.)
                || (center.y - full.top()).abs() <= px(64.)
                || (full.bottom() - center.y).abs() <= px(64.);
            if near_edge {
                return Some((id, scaled));
            }
        }
    }
    // Pass 3: try unscaled inside full bounds.
    let center = raw_px.center();
    displays
        .iter()
        .find(|&&(_, full, _)| full.contains(&center))
        .map(|&(id, _, _)| (id, raw_px))
}

#[cfg(not(target_os = "linux"))]
fn toggle_popover(
    cx: &mut App,
    client: Client,
    telemetry: Arc<Mutex<Telemetry>>,
    state: WindowState,
    anchor: Option<crate::tray::PopoverAnchor>,
) {
    use crate::tray::{DisplayTarget, popover};

    if let Some(handle) = state.popover.get() {
        let _ = handle.update(cx, |_, w, _| w.remove_window());
        state.popover.set(None);
        return;
    }
    if state
        .last_popover_dismiss
        .get()
        .is_some_and(|when| when.elapsed() < Duration::from_millis(220))
    {
        return;
    }
    let view = client.view();
    let panel = size(
        px(popover::POPOVER_WIDTH),
        px(popover::popover_height(&view)),
    );
    let displays = cx.displays();
    let (display, anchor_rect) = match anchor {
        #[cfg(target_os = "macos")]
        Some(a) => match a.target {
            DisplayTarget::LocalScreen {
                index,
                size: screen_size,
                visible,
            } => {
                let infos: Vec<_> = displays
                    .iter()
                    .map(|d| (d.id(), d.bounds().size, d.visible_bounds()))
                    .collect();
                let found = match_macos_display(&infos, index, screen_size, visible)
                    .and_then(|id| displays.iter().find(|d| d.id() == id).cloned());
                (found.or_else(|| cx.primary_display()), Some(a.rect))
            }
            DisplayTarget::PhysicalRect => (cx.primary_display(), Some(a.rect)),
        },
        #[cfg(target_os = "windows")]
        Some(a) => match a.target {
            DisplayTarget::PhysicalRect => {
                let infos: Vec<_> = displays
                    .iter()
                    .map(|d| (d.id(), d.bounds(), d.visible_bounds()))
                    .collect();
                if let Some((id, logical_rect)) = resolve_physical_anchor(a.rect, &infos) {
                    let found = displays.iter().find(|d| d.id() == id).cloned();
                    (found.or_else(|| cx.primary_display()), Some(logical_rect))
                } else {
                    (cx.primary_display(), Some(a.rect))
                }
            }
            DisplayTarget::LocalScreen { .. } => (cx.primary_display(), Some(a.rect)),
        },
        None => (cx.primary_display(), None),
    };
    let (display_bounds, visible_bounds) = display
        .as_ref()
        .map(|d| (d.bounds(), d.visible_bounds()))
        .unwrap_or_else(|| {
            let full = Bounds::new(point(px(0.), px(0.)), size(px(1440.), px(900.)));
            (full, full)
        });
    let bounds = popover_bounds(
        anchor_rect,
        display_bounds,
        visible_bounds,
        panel,
        cfg!(target_os = "macos"),
    );
    apply_appearance(view.config.appearance, cx);
    let options = WindowOptions {
        kind: WindowKind::PopUp,
        titlebar: None,
        window_decorations: Some(WindowDecorations::Client),
        window_background: if cfg!(target_os = "macos") {
            WindowBackgroundAppearance::Blurred
        } else {
            WindowBackgroundAppearance::Opaque
        },
        is_resizable: false,
        is_minimizable: false,
        is_movable: false,
        focus: true,
        show: true,
        display_id: display.as_ref().map(|d| d.id()),
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        ..Default::default()
    };
    let open_client = client.clone();
    let open_tel = telemetry.clone();
    let open_state = state.clone();
    let on_open: popover::OpenCallback = Rc::new(move |dest, cx| {
        let client = open_client.clone();
        let telemetry = open_tel.clone();
        let state = open_state.clone();
        // Defer until the popover's remove_window() finishes tearing down so
        // main window creation and activation run strictly after popover close.
        cx.defer(move |cx| show(cx, client, telemetry, state, dest));
    });
    let close_cell = state.popover.clone();
    let close_at = state.last_popover_dismiss.clone();
    let on_close: popover::CloseCallback = Rc::new(move |window, _| {
        close_cell.set(None);
        close_at.set(Some(Instant::now()));
        window.remove_window();
    });
    let popover_in_build = state.popover.clone();
    gpui_kit::open_window(options, cx, move |w, cx| {
        popover_in_build.set(Some(w.window_handle()));
        cx.new(|cx| popover::TrayPopover::new(client, telemetry, on_open, on_close, w, cx))
    })
    .detach();
}

fn show(
    cx: &mut App,
    client: Client,
    telemetry: Arc<Mutex<Telemetry>>,
    state: WindowState,
    destination: Destination,
) {
    #[cfg_attr(any(not(target_os = "macos"), test), allow(unused_variables))]
    let was_accessory = ensure_regular_policy(&state, cx);
    if state.opening.get().is_some() {
        if destination != Destination::Main {
            state.opening.set(Some(destination));
        }
        if !preview() {
            cx.activate(true);
        }
        return;
    }
    if !preview() {
        cx.activate(true);
    }
    if let Some(handle) = state.main.get() {
        let _ = handle.update(cx, |root, w, cx| {
            if !preview() {
                w.activate_window();
            }
            if destination != Destination::Main
                && let Ok(root) = root.downcast::<gpui_kit::base::Root>()
                && let Ok(dashboard) = root.read(cx).view().clone().downcast::<Dashboard>()
            {
                dashboard.update(cx, |d, cx| d.open_from_tray(destination, w, cx));
            }
        });
        if !preview() {
            let state_after = state.clone();
            cx.spawn(async move |cx| {
                cx.update(|cx| {
                    if state_after.main.get() == Some(handle) {
                        ensure_regular_policy(&state_after, cx);
                        cx.activate(true);
                        let _ = handle.update(cx, |_, w, _| w.activate_window());
                    }
                });
            })
            .detach();
        }
        return;
    }
    state.opening.set(Some(destination));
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
        window_background: if cfg!(target_os = "macos") {
            WindowBackgroundAppearance::Blurred
        } else {
            WindowBackgroundAppearance::Opaque
        },
        titlebar: Some(TitlebarOptions {
            title: Some("PagaLink".into()),
            appears_transparent: cfg!(any(target_os = "macos", target_os = "windows")),
            traffic_light_position: cfg!(target_os = "macos").then(|| point(px(16.), px(20.))),
        }),
        app_owns_titlebar_drag: cfg!(target_os = "macos"),
        ..Default::default()
    };
    let pending = state.opening.clone();
    let main_in_build = state.main.clone();
    let result = gpui_kit::open_window(options, cx, move |w, cx| {
        main_in_build.set(Some(w.window_handle()));
        cx.new(|cx| {
            let mut dashboard = Dashboard::with_telemetry(client, telemetry, w, cx);
            dashboard.open_from_tray(pending.take().unwrap_or(Destination::Main), w, cx);
            dashboard
        })
    });
    let state_after = state.clone();
    cx.spawn(async move |cx| match result.await {
        Ok((handle, _view)) => {
            #[cfg(all(feature = "visual-check", debug_assertions))]
            if preview() {
                cx.update(|cx| cx.set_global(DemoRoot(_view)));
            }
            if !preview() && state_after.main.get() == Some(handle) {
                cx.update(|cx| {
                    ensure_regular_policy(&state_after, cx);
                    cx.activate(true);
                    let _ = handle.update(cx, |_, w, _| w.activate_window());
                });
                #[cfg(all(target_os = "macos", not(test)))]
                if was_accessory {
                    cx.background_executor()
                        .timer(Duration::from_millis(60))
                        .await;
                    cx.update(|cx| {
                        if state_after.main.get() == Some(handle)
                            && state_after.activation_policy.get() == ActivationPolicy::Regular
                        {
                            cx.activate(true);
                            let _ = handle.update(cx, |_, w, _| w.activate_window());
                        }
                    });
                }
            }
            if std::env::var_os("PAGALINK_UPDATE_LAUNCH").is_some() {
                cx.background_executor()
                    .spawn(async { crate::update::confirm_launch() })
                    .detach();
            }
        }
        Err(_) => {
            state_after.opening.set(None);
            cx.update(|cx| cx.quit());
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

    #[test]
    fn popover_bounds_adapts_to_macos_and_windows_taskbar_edges_and_secondary_monitor() {
        use super::popover_bounds;
        use gpui_kit::{Bounds, point, px, size};

        let panel = size(px(360.), px(400.));
        let full = Bounds::new(point(px(0.), px(0.)), size(px(1440.), px(900.)));

        // macOS menu bar at top, clamped to right margin.
        let mac_vis = Bounds::new(point(px(0.), px(28.)), size(px(1440.), px(872.)));
        let mac_anchor = Bounds::new(point(px(1380.), px(2.)), size(px(28.), px(24.)));
        let mac_pos = popover_bounds(Some(mac_anchor), full, mac_vis, panel, true);
        assert_eq!(mac_pos.origin, point(px(1072.), px(36.)));

        // macOS secondary display uses display-local coordinates (origin 0,0).
        let mac_sec_full = Bounds::new(point(px(0.), px(0.)), size(px(2560.), px(1440.)));
        let mac_sec_vis = Bounds::new(point(px(0.), px(25.)), size(px(2560.), px(1415.)));
        let mac_sec_anchor = Bounds::new(point(px(2388.), px(0.)), size(px(28.), px(24.)));
        let mac_sec_pos =
            popover_bounds(Some(mac_sec_anchor), mac_sec_full, mac_sec_vis, panel, true);
        assert_eq!(mac_sec_pos.origin, point(px(2192.), px(33.)));

        // Windows bottom taskbar.
        let bot_vis = Bounds::new(point(px(0.), px(0.)), size(px(1440.), px(852.)));
        let bot_anchor = Bounds::new(point(px(1200.), px(860.)), size(px(24.), px(24.)));
        let bot_pos = popover_bounds(Some(bot_anchor), full, bot_vis, panel, false);
        assert_eq!(bot_pos.origin, point(px(1032.), px(444.)));

        // Windows top taskbar.
        let top_vis = Bounds::new(point(px(0.), px(48.)), size(px(1440.), px(852.)));
        let top_anchor = Bounds::new(point(px(1200.), px(10.)), size(px(24.), px(24.)));
        let top_pos = popover_bounds(Some(top_anchor), full, top_vis, panel, false);
        assert_eq!(top_pos.origin, point(px(1032.), px(56.)));

        // Windows left taskbar.
        let left_vis = Bounds::new(point(px(64.), px(0.)), size(px(1376.), px(900.)));
        let left_anchor = Bounds::new(point(px(16.), px(700.)), size(px(24.), px(24.)));
        let left_pos = popover_bounds(Some(left_anchor), full, left_vis, panel, false);
        assert_eq!(left_pos.origin, point(px(72.), px(492.)));

        // Windows right taskbar.
        let right_vis = Bounds::new(point(px(0.), px(0.)), size(px(1376.), px(900.)));
        let right_anchor = Bounds::new(point(px(1400.), px(700.)), size(px(24.), px(24.)));
        let right_pos = popover_bounds(Some(right_anchor), full, right_vis, panel, false);
        assert_eq!(right_pos.origin, point(px(1008.), px(492.)));

        // Secondary monitor with negative x origin.
        let sec_full = Bounds::new(point(px(-1920.), px(0.)), size(px(1920.), px(1080.)));
        let sec_vis = Bounds::new(point(px(-1920.), px(0.)), size(px(1920.), px(1032.)));
        let sec_anchor = Bounds::new(point(px(-200.), px(1040.)), size(px(24.), px(24.)));
        let sec_pos = popover_bounds(Some(sec_anchor), sec_full, sec_vis, panel, false);
        assert_eq!(sec_pos.origin, point(px(-368.), px(624.)));

        // Fallback when no anchor rect is available.
        assert_eq!(
            popover_bounds(None, full, mac_vis, panel, true).origin,
            point(px(1072.), px(36.))
        );
        assert_eq!(
            popover_bounds(None, full, bot_vis, panel, false).origin,
            point(px(1072.), px(444.))
        );
    }

    #[test]
    fn match_macos_display_prefers_index_and_handles_reordered_screens() {
        use super::match_macos_display;
        use gpui_kit::{Bounds, DisplayId, point, px, size};

        let d1 = DisplayId::new(10);
        let d2 = DisplayId::new(20);
        let identical = [
            (
                d1,
                size(px(2560.), px(1440.)),
                Bounds::new(point(px(0.), px(25.)), size(px(2560.), px(1415.))),
            ),
            (
                d2,
                size(px(2560.), px(1440.)),
                Bounds::new(point(px(0.), px(25.)), size(px(2560.), px(1415.))),
            ),
        ];
        assert_eq!(
            match_macos_display(
                &identical,
                1,
                size(px(2560.), px(1440.)),
                Bounds::new(point(px(0.), px(25.)), size(px(2560.), px(1415.))),
            ),
            Some(d2)
        );

        let mixed = [
            (
                d1,
                size(px(2560.), px(1440.)),
                Bounds::new(point(px(0.), px(25.)), size(px(2560.), px(1415.))),
            ),
            (
                d2,
                size(px(1512.), px(982.)),
                Bounds::new(point(px(0.), px(37.)), size(px(1512.), px(945.))),
            ),
        ];
        // Reordered relative to NSScreen index 0.
        assert_eq!(
            match_macos_display(
                &mixed,
                0,
                size(px(1512.), px(982.)),
                Bounds::new(point(px(0.), px(37.)), size(px(1512.), px(945.))),
            ),
            Some(d2)
        );
    }

    #[test]
    fn resolve_physical_anchor_handles_windows_dpi_scales_and_taskbar_edges() {
        use super::resolve_physical_anchor;
        use gpui_kit::{Bounds, DisplayId, point, px, size};

        let d1 = DisplayId::new(1);
        let d2 = DisplayId::new(2);
        let primary = (
            d1,
            Bounds::new(point(px(0.), px(0.)), size(px(1440.), px(900.))),
            Bounds::new(point(px(0.), px(0.)), size(px(1440.), px(852.))),
        );
        let secondary_left = (
            d2,
            Bounds::new(point(px(-1920.), px(0.)), size(px(1920.), px(1080.))),
            Bounds::new(point(px(-1920.), px(0.)), size(px(1920.), px(1032.))),
        );
        for scale in [1.0_f32, 1.25, 1.5, 2.0] {
            let raw = Bounds::new(
                point(px(1280. * scale), px(860. * scale)),
                size(px(24. * scale), px(32. * scale)),
            );
            let (id, logical) = resolve_physical_anchor(raw, &[primary, secondary_left]).unwrap();
            assert_eq!(id, d1, "scale={scale}");
            assert_eq!(logical.origin, point(px(1280.), px(860.)), "scale={scale}");
        }
        // Secondary monitor with negative X origin at 150% DPI.
        let sec_raw = Bounds::new(
            point(px(-200. * 1.5), px(1040. * 1.5)),
            size(px(24. * 1.5), px(32. * 1.5)),
        );
        let (id, logical) = resolve_physical_anchor(sec_raw, &[primary, secondary_left]).unwrap();
        assert_eq!(id, d2);
        assert_eq!(logical.origin, point(px(-200.), px(1040.)));
    }

    #[gpui_kit::test]
    fn window_close_classification_ignores_popover_and_tracks_main_only(
        cx: &mut gpui_kit::TestAppContext,
    ) {
        use super::{CloseAction, Destination, WindowState, classify_window_close};
        use gpui_kit::{EmptyView, px, size};

        let first = cx.open_window(size(px(100.), px(100.)), |_, _| EmptyView);
        let second = cx.open_window(size(px(100.), px(100.)), |_, _| EmptyView);
        let h1: gpui_kit::AnyWindowHandle = first.into();
        let h2: gpui_kit::AnyWindowHandle = second.into();

        // Closing a tracked popover only reports PopoverClosed even when can_hide is false.
        let state = WindowState::new();
        state.popover.set(Some(h1));
        assert_eq!(
            classify_window_close(h1.window_id(), &state, false),
            CloseAction::PopoverClosed
        );
        assert!(state.popover.get().is_none());

        // Closing a popover whose handle was already cleared while main is None is ignored.
        assert_eq!(
            classify_window_close(h1.window_id(), &state, true),
            CloseAction::Ignore
        );
        assert_eq!(
            classify_window_close(h1.window_id(), &state, false),
            CloseAction::Ignore
        );

        // Closing the tracked main window enters tray when can_hide=true, quits when false.
        state.main.set(Some(h2));
        assert_eq!(
            classify_window_close(h2.window_id(), &state, true),
            CloseAction::EnterTray
        );
        assert!(state.main.get().is_none());

        state.main.set(Some(h2));
        assert_eq!(
            classify_window_close(h2.window_id(), &state, false),
            CloseAction::Quit
        );
        assert!(state.main.get().is_none());

        // Closing main while a replacement window is opening is ignored.
        state.main.set(Some(h2));
        state.opening.set(Some(Destination::Main));
        assert_eq!(
            classify_window_close(h2.window_id(), &state, true),
            CloseAction::Ignore
        );
        assert!(state.main.get().is_none());
    }

    #[cfg(not(target_os = "linux"))]
    #[gpui_kit::test]
    fn tray_popover_navigation_restores_dock_and_opens_main_on_first_click(
        cx: &mut gpui_kit::TestAppContext,
    ) {
        use super::{
            ActivationPolicy, Client, Dashboard, Settings, Telemetry, WindowState,
            install_window_close_handler, toggle_popover,
        };
        use crate::ui::Page;
        use gpui_kit::{AppContext as _, base::Root, test::TestWindowExt as _};
        use std::sync::{Arc, atomic::AtomicBool};

        cx.update(gpui_kit::init);
        let (client, _rx) = Client::for_test(Settings::default());
        let telemetry = Telemetry::shared();
        let state = WindowState::new();
        state.activation_policy.set(ActivationPolicy::Accessory);
        let can_hide = Arc::new(AtomicBool::new(true));
        cx.update(|cx| {
            install_window_close_handler(cx, state.clone(), can_hide, client.clone());
        });

        for (button_id, expected_page) in [
            ("tray-open-main", Page::Home),
            ("tray-open-diagnose", Page::Diagnose),
            ("tray-open-prefs", Page::Preferences),
            ("tray-egress-manage", Page::Egress),
        ] {
            state.last_popover_dismiss.set(None);
            cx.update(|cx| {
                toggle_popover(cx, client.clone(), telemetry.clone(), state.clone(), None);
            });
            cx.run_until_parked();
            let popover = state.popover.get().expect("popover opened");
            assert!(state.main.get().is_none(), "case {button_id}");
            assert_eq!(
                state.activation_policy.get(),
                ActivationPolicy::Accessory,
                "case {button_id}"
            );

            cx.update_window(popover, |_, w, cx| {
                w.render_frame(cx);
                w.click(button_id, cx);
            })
            .unwrap();
            cx.run_until_parked();

            assert!(
                state.popover.get().is_none(),
                "popover should close on {button_id}"
            );
            assert_eq!(
                state.activation_policy.get(),
                ActivationPolicy::Regular,
                "Dock policy should restore on first click for {button_id}"
            );
            let main = state.main.get().unwrap_or_else(|| {
                panic!("main window should open on first click for {button_id}")
            });
            let page = cx
                .update_window(main, |root, _, cx| {
                    root.downcast::<Root>()
                        .unwrap()
                        .read(cx)
                        .view()
                        .clone()
                        .downcast::<Dashboard>()
                        .unwrap()
                        .read(cx)
                        .current_page()
                })
                .unwrap();
            assert!(page == expected_page, "case {button_id}");

            cx.update_window(main, |_, w, _| w.remove_window()).unwrap();
            cx.run_until_parked();
            assert!(state.main.get().is_none(), "case {button_id}");
            assert_eq!(
                state.activation_policy.get(),
                ActivationPolicy::Accessory,
                "closing main should re-enter tray mode for {button_id}"
            );
        }

        // Existing main window while policy is still Accessory must restore Regular on first click.
        state.last_popover_dismiss.set(None);
        cx.update(|cx| {
            toggle_popover(cx, client.clone(), telemetry.clone(), state.clone(), None);
        });
        cx.run_until_parked();
        let popover = state.popover.get().unwrap();
        cx.update_window(popover, |_, w, cx| {
            w.render_frame(cx);
            w.click("tray-open-main", cx);
        })
        .unwrap();
        cx.run_until_parked();
        let existing_main = state.main.get().unwrap();

        state.activation_policy.set(ActivationPolicy::Accessory);
        state.last_popover_dismiss.set(None);
        cx.update(|cx| {
            toggle_popover(cx, client.clone(), telemetry.clone(), state.clone(), None);
        });
        cx.run_until_parked();
        let popover = state.popover.get().unwrap();
        cx.update_window(popover, |_, w, cx| {
            w.render_frame(cx);
            w.click("tray-open-prefs", cx);
        })
        .unwrap();
        cx.run_until_parked();

        assert_eq!(state.activation_policy.get(), ActivationPolicy::Regular);
        assert_eq!(state.main.get(), Some(existing_main));
        let page = cx
            .update_window(existing_main, |root, _, cx| {
                root.downcast::<Root>()
                    .unwrap()
                    .read(cx)
                    .view()
                    .clone()
                    .downcast::<Dashboard>()
                    .unwrap()
                    .read(cx)
                    .current_page()
            })
            .unwrap();
        assert!(page == Page::Preferences);
    }
}
