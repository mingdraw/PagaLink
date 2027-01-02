//! Component tests use GPUI's in-memory platform. No desktop events or live credentials.
use super::{Dashboard, Protocol, Settings};
use crate::backend::{
    Action, Client, PluginInventory, clash::DraftEvent, empty_status, ready_status,
};
use async_channel::Receiver;
use pagalink_contracts::{Entry, Pattern, Phase, Profile, Rule, RuleKind, Uuid, wire::*};
use pagalink_core::ProfileStatus;
use std::sync::Arc;

mod clash;
mod plugin_updates;

#[gpui_kit::test]
fn configuration_transfer_scrolls_to_the_last_profile_in_a_small_window(cx: &mut TestAppContext) {
    use gpui_kit::{ScrollDelta, point};
    let cfg = Settings {
        profiles: (1..=18)
            .map(|i| Profile {
                alias: format!("VPN {i}"),
                ..Profile::demo(false)
            })
            .collect(),
        ..Default::default()
    };
    let last = SharedString::from(format!("transfer-item-{}", cfg.profiles[17].id));
    mount(cx, 860., 600., cfg, |w, _, _, cx| {
        w.click("prefs", cx);
        w.click("export-config", cx);
        let list = w.find("transfer-items").bounds();
        assert!(w.find(last.clone()).bounds().top() > list.bottom());
        w.scroll(
            "transfer-items",
            ScrollDelta::Pixels(point(px(0.), px(-960.))),
            cx,
        );
        w.render_frame(cx);
        assert!(w.find(last.clone()).bounds().bottom() <= list.bottom());
        w.click(last.clone(), cx);
        assert!(w.find(last).label().unwrap().starts_with("选择"));
        assert!(w.find("transfer-submit").bounds().bottom() <= px(600.));
    });
}

#[gpui_kit::test]
fn configuration_transfer_keeps_passwords_optional_and_requires_a_file(cx: &mut TestAppContext) {
    let mut cfg = Settings::default();
    let [a, b] = crate::desktop::demo(&mut cfg);
    let sub = Profile {
        protocol: Protocol::Mihomo,
        alias: "示例订阅".into(),
        gateway: "https://subscription.test".into(),
        options: pagalink_contracts::ConnectionOptions::Mihomo {
            subscription: Uuid::new_v4(),
        },
        ..Profile::demo(false)
    };
    let exit = sub.id;
    cfg.profiles.push(sub);
    mount(cx, 860., 600., cfg, |w, _, rx, cx| {
        let item = |id| SharedString::from(format!("transfer-item-{id}"));
        w.click("prefs", cx);
        w.click("export-config", cx);
        assert_eq!(w.find("transfer-select-all").label(), Some("取消全选"));
        w.click("transfer-select-all", cx);
        assert!(w.try_find("transfer-passwords").is_none());
        w.click("transfer-submit", cx);
        assert_eq!(w.find("transfer-error").label(), Some("请至少勾选一项配置"));
        w.click(item(a), cx);
        w.click(item(exit), cx);
        assert!(w.find("transfer-passwords").visible());
        w.click("transfer-passwords", cx);
        w.click("transfer-egress", cx);
        assert!(w.try_find("transfer-passwords").is_none());
        assert!(w.try_find(item(a)).is_none());
        assert_eq!(w.find("transfer-select-all").label(), Some("取消全选"));
        w.click("transfer-vpn", cx);
        assert!(w.try_find(item(exit)).is_none());
        assert_eq!(w.find("transfer-select-all").label(), Some("全选"));
        w.click("transfer-all", cx);
        assert!(w.find(item(a)).label().unwrap().starts_with("取消选择"));
        assert!(w.find(item(b)).label().unwrap().starts_with("选择"));
        assert!(w.find(item(exit)).label().unwrap().starts_with("取消选择"));
        assert!(w.find("transfer-confirm").visible());
        w.click("transfer-submit", cx);
        assert_eq!(w.find("transfer-error").label(), Some("请先选择保存位置"));
        w.click("transfer-cancel", cx);
        w.click("import-config", cx);
        assert!(w.find("transfer-password").visible());
        assert!(w.try_find("transfer-confirm").is_none());
        w.press("escape", cx);
        assert!(w.try_find("transfer-submit").is_none());
        assert!(rx.is_empty());
    });
}

#[test]
fn tcp_node_dates_distinguish_expired_future_and_missing_timestamps() {
    use super::{Fault, certificate::node_note};
    let summary = |expired, boundary| Fault::NodeValidity {
        expired,
        boundary,
        port: 441,
        published: 2,
        attempted: 3,
    };
    let expired = summary(true, Some(1_262_304_000));
    assert!(expired.to_string().contains("已过期"));
    assert!(expired.to_string().contains("441"));
    let note = node_note(expired).unwrap();
    assert!(note.contains("到期时间 2010-01-01 00:00:00 UTC"));
    assert!(note.contains("2 个入口") && note.contains("3 个地址"));
    let future = summary(false, Some(1_893_456_000));
    assert!(future.to_string().contains("尚未生效"));
    assert!(
        node_note(future)
            .unwrap()
            .contains("生效时间 2030-01-01 00:00:00 UTC")
    );
    for boundary in [None, Some(u64::MAX)] {
        assert!(!node_note(summary(true, boundary)).unwrap().contains(" UTC"));
    }
    assert!(node_note(Fault::NodeIssuer).is_none());
}

#[test]
fn shipping_assets_include_every_navigation_and_action_icon() {
    use gpui_kit::AssetSource;
    let logo =
        image_codec::load_from_memory_with_format(super::BRAND_PNG, image_codec::ImageFormat::Png)
            .expect("embedded PagaLink logo");
    assert_eq!(logo.width(), logo.height());
    assert!(
        logo.width() >= 120,
        "welcome logo needs a 2x representation"
    );
    for name in [
        "activity",
        "arrow-down-left",
        "arrow-up-right",
        "blocks",
        "cable",
        "check",
        "chevron-first",
        "chevron-last",
        "chevron-left",
        "chevron-right",
        "circle-alert",
        "clock",
        "copy",
        "database",
        "download",
        "ellipsis",
        "flask-conical",
        "folder",
        "folder-open",
        "globe",
        "grip-vertical",
        "info",
        "key-round",
        "layout-dashboard",
        "list",
        "lock",
        "network",
        "pencil",
        "play",
        "plus",
        "power",
        "refresh-cw",
        "route",
        "search",
        "server",
        "settings",
        "shield-check",
        "square",
        "square-check",
        "toggle-left",
        "toggle-right",
        "trash",
        "unplug",
        "x",
    ] {
        let icon = gpui_kit::assets::AllAssets
            .load(&format!("icons/{name}.svg"))
            .unwrap();
        assert!(
            icon.is_some_and(|bytes| !bytes.is_empty()),
            "missing icon {name}"
        );
    }
}
use gpui_kit::{
    App, AppContext, SharedString, TestAppContext, Window, base::Root, px, size,
    test::TestWindowExt,
};

fn mount(
    cx: &mut TestAppContext,
    width: f32,
    height: f32,
    config: Settings,
    run: impl FnOnce(&mut Window, &Client, Receiver<Action>, &mut App),
) {
    let (client, rx, window) = open_dashboard(cx, width, height, config);
    cx.update_window(window, |_, window, cx| {
        window.render_frame(cx);
        run(window, &client, rx, cx);
    })
    .unwrap();
}

fn open_dashboard(
    cx: &mut TestAppContext,
    width: f32,
    height: f32,
    mut config: Settings,
) -> (Client, Receiver<Action>, gpui_kit::AnyWindowHandle) {
    cx.update(gpui_kit::init);
    crate::backend::prepare_entries(&mut config);
    let (client, rx) = Client::for_test(config);
    let handle = cx.open_window(size(px(width), px(height)), |window, cx| {
        let content = cx.new(|cx| Dashboard::new(client.clone(), window, cx));
        Root::new(content, window, cx)
    });
    (client, rx, handle.into())
}

fn select_all(window: &mut Window, cx: &mut App) {
    let key = if cx.platform_info().is_mac() {
        "cmd-a"
    } else {
        "ctrl-a"
    };
    window.press(key, cx);
}

#[gpui_kit::test]
fn overview_hover_and_traffic_repaint_only_the_affected_rows(cx: &mut TestAppContext) {
    use gpui_kit::{InputEvent, MouseMoveEvent};
    let mut cfg = Settings::default();
    let [a, b] = crate::desktop::demo(&mut cfg);
    let (client, _rx, handle) = open_dashboard(cx, 1080., 800., cfg);
    client.test_status(ready_status(a, 1, vec![]));
    cx.update_window(handle, |_, w, cx| w.render_frame(cx))
        .unwrap();
    cx.update_window(handle, |_, w, cx| {
        let main = w
            .root::<Root>()
            .flatten()
            .unwrap()
            .read(cx)
            .view()
            .clone()
            .downcast::<Dashboard>()
            .unwrap();
        let counts = |cx: &App| main.read(cx).overview.as_ref().unwrap().paint_counts(cx);
        let positions = [a, b].map(|id| {
            w.find(SharedString::from(format!("detail{id}")))
                .bounds()
                .center()
        });
        let first = counts(cx);
        for (i, position) in positions.into_iter().enumerate() {
            w.dispatch_event(
                MouseMoveEvent {
                    position,
                    pressed_button: None,
                    modifiers: w.modifiers(),
                }
                .to_platform_input(),
                cx,
            );
            w.draw(cx).clear(cx);
            assert_eq!(counts(cx), vec![first[0], first[1] + i + 1, first[2] + i]);
        }
        let hovered = counts(cx);
        let old = client.view();
        client.test_traffic(456_123, 17_876, 6);
        crate::desktop::refresh_view(&old, &client.view(), w, cx);
        w.draw(cx).clear(cx);
        assert_eq!(counts(cx), vec![hovered[0], hovered[1] + 1, hovered[2]]);
        let old = client.view();
        client.test_status(ready_status(b, 1, vec![]));
        crate::desktop::refresh_view(&old, &client.view(), w, cx);
        w.draw(cx).clear(cx);
        assert_eq!(
            w.find(SharedString::from(format!("start{b}"))).label(),
            Some("断开")
        );
        assert!(counts(cx)[0] > hovered[0]);
    })
    .unwrap();
}

#[gpui_kit::test]
fn overview_buttons_survive_traffic_between_mouse_down_and_up(cx: &mut TestAppContext) {
    use gpui_kit::{InputEvent, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent};
    let mut cfg = Settings::default();
    let [a, b] = crate::desktop::demo(&mut cfg);
    mount(cx, 1080., 800., cfg, |w, client, rx, cx| {
        client.test_status(ready_status(a, 1, vec![]));
        w.render_frame(cx);
        let start = w
            .find(SharedString::from(format!("start{a}")))
            .bounds()
            .center();
        let check = w
            .find(SharedString::from(format!("check{b}")))
            .bounds()
            .center();
        for (i, position) in [start, check].into_iter().enumerate() {
            let modifiers = w.modifiers();
            let button = MouseButton::Left;
            w.dispatch_event(
                MouseMoveEvent {
                    position,
                    pressed_button: None,
                    modifiers,
                }
                .to_platform_input(),
                cx,
            );
            w.draw(cx).clear(cx);
            w.dispatch_event(
                MouseDownEvent {
                    position,
                    button,
                    modifiers,
                    click_count: 1,
                    first_mouse: false,
                }
                .to_platform_input(),
                cx,
            );
            w.draw(cx).clear(cx);
            let old = client.view();
            client.test_traffic(10_000 + i as u64, 50, 4);
            crate::desktop::refresh_view(&old, &client.view(), w, cx);
            w.draw(cx).clear(cx);
            w.dispatch_event(
                MouseUpEvent {
                    position,
                    button,
                    modifiers,
                    click_count: 1,
                }
                .to_platform_input(),
                cx,
            );
            w.draw(cx).clear(cx);
        }
        assert!(matches!(rx.try_recv(), Ok(Action::Stop(id)) if id == a));
        assert!(rx.is_empty());
        assert_eq!(w.find("all-on").label(), Some("连接所选 (1)"));
    });
}

#[gpui_kit::test]
fn overview_connect_all_requires_confirmation_before_starting_or_prompting(
    cx: &mut TestAppContext,
) {
    let mut cfg = Settings::default();
    let [a, b] = crate::desktop::demo(&mut cfg);
    let mut manual = Profile::demo(false);
    manual.protocol = Protocol::ATrust;
    manual.gateway = "https://vpn.example".into();
    manual.username = "tester".into();
    let id = manual.id;
    cfg.profiles.push(manual);
    mount(cx, 860., 600., cfg, |w, client, rx, cx| {
        client.test_status(ready_status(a, 1, vec![]));
        client.test_resumable(b, true);
        w.render_frame(cx);
        w.click("all-on", cx);
        assert!(rx.is_empty());
        assert_eq!(w.find("confirm-batch").label(), Some("确认连接"));
        w.click("all-off", cx);
        assert!(rx.is_empty(), "buttons behind the dialog are blocked");
        w.click("cancel-batch", cx);
        assert!(w.try_find("confirm-batch").is_none() && rx.is_empty());
        w.click("all-on", cx);
        w.press("escape", cx);
        assert!(w.try_find("confirm-batch").is_none() && rx.is_empty());
        w.click("all-on", cx);
        w.click("confirm-batch", cx);
        assert!(matches!(rx.try_recv(), Ok(Action::Start { profile, .. }) if profile == b));
        supply_methods(w, cx, &rx, id, &["staff"]);
        assert!(w.try_find("confirm-batch").is_none() && rx.is_empty());
    });
}

#[gpui_kit::test]
fn overview_disconnect_all_requires_confirmation_and_keeps_selection(cx: &mut TestAppContext) {
    let mut cfg = Settings::default();
    let [a, b] = crate::desktop::demo(&mut cfg);
    mount(cx, 1080., 800., cfg, |w, client, rx, cx| {
        client.test_status(ready_status(a, 1, vec![]));
        client.test_resumable(b, true);
        w.render_frame(cx);
        w.click(SharedString::from(format!("check{b}")), cx);
        w.click("all-off", cx);
        assert!(rx.is_empty());
        assert_eq!(w.find("confirm-batch").label(), Some("确认断开"));
        w.press("escape", cx);
        assert!(w.try_find("confirm-batch").is_none() && rx.is_empty());
        w.click("all-off", cx);
        w.click("cancel-batch", cx);
        assert_eq!(w.find("all-on").label(), Some("连接所选 (1)"));
        w.click("all-off", cx);
        client.test_status(ready_status(a, 2, vec![]));
        client.test_traffic(1024, 2048, 2);
        w.render_frame(cx);
        assert!(rx.is_empty());
        w.click("confirm-batch", cx);
        assert!(matches!(rx.try_recv(), Ok(Action::StopMatrix)));
        assert!(w.try_find("confirm-batch").is_none() && rx.is_empty());
        w.click("all-on", cx);
        assert!(matches!(rx.try_recv(), Ok(Action::Start { profile, .. }) if profile == b));
        assert!(rx.is_empty());
    });
}

#[gpui_kit::test]
fn overview_batch_confirmation_cannot_affect_changed_targets(cx: &mut TestAppContext) {
    let mut cfg = Settings::default();
    let [a, b] = crate::desktop::demo(&mut cfg);
    mount(cx, 860., 600., cfg, |w, client, rx, cx| {
        client.test_resumable(a, true);
        client.test_resumable(b, true);
        w.click("all-on", cx);
        client.test_status(ready_status(a, 1, vec![]));
        w.click("confirm-batch", cx);
        assert!(rx.is_empty() && w.try_find("confirm-batch").is_none());
        w.click("all-off", cx);
        let mut next = ready_status(a, 2, vec![]);
        next.id.generation += 1;
        client.test_status(next);
        w.click("confirm-batch", cx);
        assert!(rx.is_empty() && w.try_find("confirm-batch").is_none());
        w.click("all-on", cx);
        client.apply_test_save(0, client.view().copy_config());
        w.click("confirm-batch", cx);
        assert!(rx.is_empty() && w.try_find("confirm-batch").is_none());
    });
}

// Exercise actual GPUI hit testing, layout and paint, excluding gateway
// simulation, fixture setup, the system compositor and any frame pacing.
#[gpui_kit::test]
#[ignore = "local frame cost measurement, run with --release --ignored --nocapture"]
fn overview_frame_cost(cx: &mut TestAppContext) {
    use gpui_kit::{InputEvent, MouseMoveEvent};
    use pagalink_contracts::{Channel, Profile, Resource};
    for (count, online) in [(6, 2), (16, 16)] {
        let mut cfg = Settings::default();
        for i in 0..count {
            let mut p = Profile::demo(i % 2 == 1);
            p.alias = format!("测试连接 {i}");
            cfg.profiles.push(p);
        }
        let ids = cfg.profiles.iter().map(|p| p.id).collect::<Vec<_>>();
        mount(cx, 1080., 800., cfg, |w, client, _, cx| {
            for (index, &id) in ids.iter().enumerate().take(online) {
                let routes = (0..if index == 0 { 1960 } else { 1 })
                    .map(|n| Resource {
                        pattern: Pattern::parse(&format!("vpn{index}-{n}.test")).unwrap(),
                        first: 443,
                        last: 443,
                        channel: Channel::Simulated,
                    })
                    .collect();
                client.test_status(ready_status(id, 1, routes));
            }
            client.test_traffic(1 << 20, 300_000, 17);
            w.render_frame(cx);
            let positions = [ids[0], ids[1]].map(|id| {
                w.find(SharedString::from(format!("detail{id}")))
                    .bounds()
                    .center()
            });
            for (hover, traffic) in [(true, false), (false, true), (true, true)] {
                let mut samples = Vec::with_capacity(240);
                for i in 0..260 {
                    let previous = client.view();
                    if traffic {
                        client.test_traffic(
                            (i + 10) * 131_072,
                            (i + 4) * 8192,
                            10 + i as usize % 8,
                        );
                    }
                    let view = client.view();
                    let start = std::time::Instant::now();
                    if !Arc::ptr_eq(&previous, &view) {
                        crate::desktop::refresh_view(&previous, &view, w, cx);
                    }
                    if hover {
                        w.dispatch_event(
                            MouseMoveEvent {
                                position: positions[i as usize % 2],
                                pressed_button: None,
                                modifiers: w.modifiers(),
                            }
                            .to_platform_input(),
                            cx,
                        );
                    }
                    w.draw(cx).clear(cx);
                    if i >= 20 {
                        samples.push(start.elapsed().as_micros());
                    }
                }
                samples.sort_unstable();
                println!(
                    "profiles={count} online={online} hover={hover} traffic={traffic} p50={}us p95={}us",
                    samples[120], samples[227]
                );
            }
        });
    }
}

fn apply(client: &Client, rx: &Receiver<Action>, window: &mut Window, cx: &mut App) {
    let Action::Save(v, cfg) = rx.try_recv().expect("expected save") else {
        panic!("wrong action")
    };
    client.apply_test_save(v, cfg);
    window.render_frame(cx);
}

#[gpui_kit::test]
fn dragging_either_list_updates_both_without_opening_details_or_resetting_forms(
    cx: &mut TestAppContext,
) {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().to_owned();
    let mut store = pagalink_platform::Store::open(&dir).unwrap();
    let mut config = Settings::default();
    let [a, b] = crate::desktop::demo(&mut config);
    config.profiles[1].alias = config.profiles[0].alias.clone();
    store.save(&config).unwrap();
    let mut backend = crate::backend::Backend::start(store, Some(temp), &dir).unwrap();
    let client = backend.client.clone();
    cx.update(gpui_kit::init);
    let window = cx.open_window(size(px(1080.), px(880.)), |w, cx| {
        let content = cx.new(|cx| Dashboard::new(client.clone(), w, cx));
        Root::new(content, w, cx)
    });
    let home = |id| SharedString::from(format!("detail{id}"));
    let pos = |w: &Window, id| {
        let bounds = w.find(home(id)).bounds();
        (bounds.top(), bounds.left())
    };
    let wait_for = |first| {
        let start = std::time::Instant::now();
        while client.view().config.profiles[0].id != first {
            assert!(
                start.elapsed() < std::time::Duration::from_secs(3),
                "drop did not take effect"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    };
    cx.update_window(window.into(), |_, w, cx| {
        w.render_frame(cx);
        w.click(SharedString::from(format!("check{a}")), cx);
        w.drag_to(home(a), home(b), cx);
        wait_for(b);
        w.render_frame(cx);
        assert!(pos(w, b) < pos(w, a));
        assert_eq!(w.find("all-on").label(), Some("连接所选 (1)"));
        w.drag_to(home(a), home(b), cx);
        wait_for(a);
        w.render_frame(cx);
        assert!(pos(w, a) < pos(w, b));
        w.click(home(a), cx);
        assert!(w.find("edit").visible());
    })
    .unwrap();
    backend.join();
}

#[gpui_kit::test]
fn tray_destinations_reuse_the_login_flow_and_ignore_stale_connections(cx: &mut TestAppContext) {
    use super::Page;
    use crate::tray::Destination;
    let mut config = Settings::default();
    let [a, b] = crate::desktop::demo(&mut config);
    mount(cx, 1080., 800., config, |w, client, rx, cx| {
        w.click("all-on", cx);
        assert!(w.find("confirm-batch").visible() && rx.is_empty());
        let main = w
            .root::<Root>()
            .flatten()
            .unwrap()
            .read(cx)
            .view()
            .clone()
            .downcast::<Dashboard>()
            .unwrap();
        let mut open = |request| {
            main.update(cx, |s, cx| s.open_from_tray(request, w, cx));
            w.render_frame(cx);
            assert!(w.try_find("confirm-batch").is_none());
            main.read(cx).page
        };
        assert!(open(Destination::Page(Page::Preferences)) == Page::Preferences);
        assert!(open(Destination::Page(Page::Details(a))) == Page::Details(a));
        assert!(open(Destination::Connect(b, 0)) == Page::Login(b));
        client.test_resumable(a, true);
        assert!(open(Destination::Connect(a, 0)) == Page::Login(b));
        assert!(
            matches!(rx.try_recv(), Ok(Action::Start { profile, password: None, .. }) if profile == a)
        );
        assert!(open(Destination::Page(Page::Diagnose)) == Page::Diagnose);
        assert!(open(Destination::Connect(a, 1)) == Page::Diagnose);
        assert!(open(Destination::Page(Page::Details(Uuid::new_v4()))) == Page::Diagnose);
        assert!(rx.is_empty());
    });
}

#[gpui_kit::test]
fn long_lists_scroll_at_their_own_edges_only(cx: &mut TestAppContext) {
    use super::order::scroll_edge;
    use gpui_kit::point;
    let config = Settings {
        profiles: (0..12).map(|i| Profile::demo(i % 2 == 0)).collect(),
        ..Default::default()
    };
    mount(cx, 860., 600., config, |w, _, rx, cx| {
        let main = w
            .root::<Root>()
            .flatten()
            .unwrap()
            .read(cx)
            .view()
            .clone()
            .downcast::<Dashboard>()
            .unwrap();
        let list = main.read(cx).scroll.clone();
        let bounds = list.bounds();
        let top = point(bounds.center().x, bounds.top() + px(1.));
        let bottom = point(bounds.center().x, bounds.bottom() - px(1.));
        let telemetry_top = w.find("hero-telemetry").bounds().top();
        assert!(!scroll_edge(&list, top));
        assert!(!scroll_edge(&list, bounds.center()));
        assert!(scroll_edge(&list, bottom));
        assert!(list.offset().y < px(0.));
        w.render_frame(cx);
        assert_eq!(w.find("hero-telemetry").bounds().top(), telemetry_top);
        assert!(scroll_edge(&list, top));
        assert_eq!(list.offset().y, px(0.));
        assert!(rx.is_empty());
    });
}

#[gpui_kit::test]
fn vpn_card_grid_uses_fixed_three_columns(cx: &mut TestAppContext) {
    use super::overview::vpn_grid_columns;
    assert_eq!(vpn_grid_columns(452., 6), 3);
    assert_eq!(vpn_grid_columns(812., 6), 3);
    assert_eq!(vpn_grid_columns(1032., 6), 3);
    assert_eq!(vpn_grid_columns(1392., 6), 3);
    assert_eq!(vpn_grid_columns(1572., 6), 3);
    assert_eq!(vpn_grid_columns(1892., 6), 3);
    assert_eq!(vpn_grid_columns(1032., 2), 3);

    let make_config = || {
        let mut cfg = Settings::default();
        for i in 0..6 {
            let mut p = Profile::demo(i % 2 == 0);
            p.alias = format!("环境 {i}");
            cfg.profiles.push(p);
        }
        crate::backend::prepare_entries(&mut cfg);
        cfg
    };

    for width in [860., 1080., 1440., 1720.] {
        let cfg = make_config();
        let ids: Vec<_> = cfg.profiles.iter().map(|p| p.id).collect();
        mount(cx, width, 720., cfg, |w, _, rx, _| {
            assert!(w.find("hero-telemetry").visible());
            assert!(w.find("hero-entry").visible());
            assert!(w.find("hero-egress").visible());
            assert!(w.find("metric-routes").visible());
            assert!(w.find("metric-traffic").visible());
            assert!(w.try_find("metric-conflicts").is_none());
            let row0_top = w
                .find(SharedString::from(format!("detail{}", ids[0])))
                .bounds()
                .top();
            for &id in &ids[1..3] {
                let top = w
                    .find(SharedString::from(format!("detail{id}")))
                    .bounds()
                    .top();
                assert_eq!(top, row0_top, "width={width} expected 3 columns");
            }
            let next_top = w
                .find(SharedString::from(format!("detail{}", ids[3])))
                .bounds()
                .top();
            assert!(
                next_top > row0_top,
                "width={width} expected card 3 on next row"
            );
            assert!(rx.is_empty());
        });
    }

    let mut two_cfg = Settings::default();
    for i in 0..2 {
        let mut p = Profile::demo(i == 0);
        p.alias = format!("双环境 {i}");
        two_cfg.profiles.push(p);
    }
    crate::backend::prepare_entries(&mut two_cfg);
    mount(cx, 1080., 720., two_cfg, |w, _, rx, _| {
        let slot0 = w.find(("overview-slot", 0usize)).bounds();
        let tail2 = w.find(("overview-tail", 2usize)).bounds();
        assert_eq!(slot0.top(), tail2.top());
        assert!((slot0.size.width - tail2.size.width).abs() < px(1.));
        assert!(rx.is_empty());
    });
}

#[gpui_kit::test]
fn preferences_collapse_credentials_and_logs_when_many_vpns(cx: &mut TestAppContext) {
    use gpui_kit::{ScrollDelta, point};

    let mut cfg = Settings::default();
    for i in 0..6 {
        let mut p = Profile::demo(i % 2 == 0);
        p.alias = format!("节点 {i}");
        cfg.profiles.push(p);
    }
    crate::backend::prepare_entries(&mut cfg);
    let first = cfg.profiles[0].id;
    let ids: Vec<_> = cfg.profiles.iter().map(|p| p.id).collect();
    mount(cx, 1080., 1200., cfg, |w, client, rx, cx| {
        for id in ids {
            client.test_resumable(id, true);
        }
        w.click("prefs", cx);
        let forget = SharedString::from(format!("forget{first}"));
        let open_log = SharedString::from(format!("open-log-{first}"));
        assert!(w.find("toggle-creds").visible());
        assert!(w.find("toggle-logs").visible());
        assert!(w.try_find(forget.clone()).is_none());
        assert!(w.try_find(open_log.clone()).is_none());

        w.click("toggle-creds", cx);
        assert!(w.find(forget.clone()).visible());
        w.click("toggle-creds", cx);
        assert!(w.try_find(forget).is_none());

        w.click("toggle-logs", cx);
        // Platform-specific settings can push the first log row below the viewport.
        w.scroll(
            "toggle-logs",
            ScrollDelta::Pixels(point(px(0.), px(-320.))),
            cx,
        );
        w.simulate_next_frame(cx);
        w.render_frame(cx);
        assert!(w.find(open_log.clone()).visible());
        w.click("toggle-logs", cx);
        assert!(w.try_find(open_log).is_none());
        assert!(rx.is_empty());
    });
}

fn expect_problem(w: &mut Window, cx: &mut App, field: &'static str, message: &str) {
    w.simulate_next_frame(cx);
    w.render_frame(cx);
    let alert = w.find("field-error");
    let input = w.find(field);
    assert_eq!(alert.label(), Some(message));
    assert!(alert.visible() && input.visible());
    assert_eq!(input.focused(), Some(true));
    assert!(alert.bounds().bottom() < input.bounds().top());
}

#[gpui_kit::test]
fn report_the_first_problem_next_to_its_editor_without_losing_other_values(
    cx: &mut TestAppContext,
) {
    let (client, rx, window) = open_dashboard(cx, 1080., 725., Settings::default());
    cx.update_window(window, |_, w, cx| {
        w.render_frame(cx);
        w.click("first", cx);
        assert!(w.try_find("登录账号").is_none());
        w.click("网关地址", cx);
    })
    .unwrap();
    for (field, message, answer) in [
        ("VPN 名称", "请输入 VPN 名称", "研发环境"),
        ("网关地址", "请输入网关地址", "https://vpn.example"),
    ] {
        cx.update_window(window, |_, w, cx| {
            w.click("save-edit", cx);
            expect_problem(w, cx, field, message);
            assert!(rx.is_empty());
        })
        .unwrap();
        // Let GPUI deliver the edit event before inspecting the next frame.
        cx.update_window(window, |_, w, cx| {
            w.input(answer, cx);
            assert_eq!(w.find(field).value(), Some(answer));
        })
        .unwrap();
        cx.update_window(window, |_, w, cx| {
            w.render_frame(cx);
            assert!(w.try_find("field-error").is_none(), "{field}");
        })
        .unwrap();
    }
    cx.update_window(window, |_, w, cx| {
        w.click("save-edit", cx);
        apply(&client, &rx, w, cx);
        let v = client.view();
        let p = &v.config.profiles[0];
        assert_eq!(
            (&*p.alias, &*p.gateway, &*p.username),
            ("研发环境", "https://vpn.example", "")
        );
        assert!(p.realm.is_empty());
    })
    .unwrap();
}

#[gpui_kit::test]
fn scrolled_edit_reveals_the_missing_name_and_preserves_gateway_and_account(
    cx: &mut TestAppContext,
) {
    use gpui_kit::{ScrollDelta, point};
    let mut p = Profile::demo(false);
    p.protocol = Protocol::ATrust;
    p.username = "tester".into();
    p.gateway = "https://vpn.example".into();
    let id = p.id;
    let config = Settings {
        profiles: vec![p],
        idle_targets: [(
            id,
            pagalink_contracts::Target::new("portal.example", 443)
                .unwrap()
                .into(),
        )]
        .into(),
        ..Default::default()
    };
    mount(cx, 860., 470., config, |w, _, rx, cx| {
        w.click(SharedString::from(format!("go{id}")), cx);
        w.click("edit", cx);
        select_all(w, cx);
        w.press("backspace", cx);
        assert_eq!(w.find("VPN 名称").value(), Some(""));
        w.click("网关地址", cx);
        w.scroll(
            "网关地址",
            ScrollDelta::Pixels(point(px(0.), px(-640.))),
            cx,
        );
        w.simulate_next_frame(cx);
        w.render_frame(cx);
        // The label above this input has scrolled beyond the viewport.
        assert!(w.find("VPN 名称").bounds().top() < px(24.));
        w.click("save-edit", cx);
        expect_problem(w, cx, "VPN 名称", "请输入 VPN 名称");
        assert!(w.find("field-error").bounds().top() >= px(0.));
        assert!(w.try_find("登录账号").is_none());
        assert_eq!(w.find("网关地址").value(), Some("https://vpn.example"));
        assert!(rx.is_empty());
    });
}

#[gpui_kit::test]
fn invalid_and_duplicate_mapping_ports_focus_the_editor(cx: &mut TestAppContext) {
    let mut cfg = Settings::default();
    let [id, _] = crate::desktop::demo(&mut cfg);
    cfg.entries.push(Entry::forward(
        id,
        15432,
        pagalink_contracts::Target::new("db.test", 5432).unwrap(),
    ));
    mount(cx, 1080., 725., cfg, |w, _, rx, cx| {
        w.click(SharedString::from(format!("go{id}")), cx);
        w.click(SharedString::from(format!("add-rule{id}")), cx);
        w.click("forward", cx);
        for (port, message) in [
            ("0", "请输入 1–65535 之间的整数端口"),
            ("15432", "其他本机入口已使用此端口，请更换端口"),
        ] {
            w.click("本机监听端口", cx);
            select_all(w, cx);
            w.input(port, cx);
            w.click("save-map", cx);
            expect_problem(w, cx, "本机监听端口", message);
            assert!(rx.is_empty());
        }
        w.click("back-map", cx);
        assert!(w.try_find("field-error").is_none());
    });
}

fn plugin_build(version: &str, ipc: u16) -> pagalink_contracts::PluginBuild {
    pagalink_contracts::PluginBuild {
        version: version.into(),
        ipc,
    }
}

#[gpui_kit::test]
fn plugin_inventory_is_local_lazy_and_survives_individual_failures(cx: &mut TestAppContext) {
    use pagalink_contracts::Fault;
    mount(cx, 860., 600., Settings::default(), |w, client, rx, cx| {
        assert!(rx.is_empty());
        w.click("blocks", cx);
        assert!(matches!(rx.try_recv(), Ok(Action::ReadPluginVersions)));
        assert!(rx.is_empty());
        for p in Protocol::SUPPORTED {
            let key = SharedString::from(format!("plugin-{}", p.plugin().id));
            assert!(w.find(key).visible());
        }
        assert!(w.try_find("plugin-demo").is_none());
        let mut inventory = PluginInventory {
            reading: true,
            ..Default::default()
        };
        inventory
            .versions
            .insert("atrust", Ok(plugin_build("2.3.4+local", BASELINE)));
        client.test_plugins(Arc::new(inventory.clone()));
        w.render_frame(cx);
        assert_eq!(
            w.find("plugin-atrust").label(),
            Some("aTrust · 2.3.4+local · IPC 20 · 未配置 · 可用")
        );
        assert!(
            w.find("plugin-easyconnect")
                .label()
                .unwrap()
                .ends_with("读取中")
        );
        assert!(w.try_find("read-plugin-versions").is_none());
        w.click("layout-dashboard", cx);
        w.click("blocks", cx);
        assert!(rx.is_empty());
        inventory.reading = false;
        inventory.read_at = Some(1_800_000_000);
        inventory
            .versions
            .insert("easyconnect", Err(Fault::MissingProcess));
        inventory
            .versions
            .insert("tailscale", Err(Fault::PluginMismatch));
        inventory
            .versions
            .insert("forticlient", Err(Fault::PluginVersion));
        inventory
            .versions
            .insert("anyconnect", Err(Fault::PluginCapability));
        let long = format!("1.0.0+{}", "a".repeat(58));
        inventory
            .versions
            .insert("pagagateway", Ok(plugin_build(&long, VERSION)));
        assert_eq!(inventory.available(), 2);
        client.test_plugins(Arc::new(inventory));
        w.render_frame(cx);
        assert!(
            w.find("plugin-forticlient")
                .label()
                .unwrap()
                .ends_with("版本不符")
        );
        assert!(
            w.find("plugin-anyconnect")
                .label()
                .unwrap()
                .ends_with("缺少能力")
        );
        assert!(
            w.find("plugin-easyconnect")
                .label()
                .unwrap()
                .ends_with("无法启动")
        );
        assert!(
            w.find("plugin-tailscale")
                .label()
                .unwrap()
                .ends_with("握手失败")
        );
        assert!(
            w.find("plugin-pagagateway")
                .label()
                .unwrap()
                .contains(&long)
        );
        assert!(
            w.find("plugin-pagagateway").bounds().size.height
                > w.find("plugin-atrust").bounds().size.height
        );
        w.click("layout-dashboard", cx);
        w.click("blocks", cx);
        assert!(rx.is_empty());
        w.click("read-plugin-versions", cx);
        assert!(matches!(rx.try_recv(), Ok(Action::ReadPluginVersions)));
        assert!(rx.is_empty());
    });
}

#[gpui_kit::test]
fn plugin_inventory_counts_parallel_profiles_and_compares_live_versions(cx: &mut TestAppContext) {
    let profiles = [false, true].map(|second| Profile {
        protocol: Protocol::ATrust,
        gateway: "https://vpn.example.test".into(),
        ..Profile::demo(second)
    });
    let config = Settings {
        profiles: profiles.to_vec(),
        ..Default::default()
    };
    mount(cx, 860., 600., config, |w, client, rx, cx| {
        for (p, version) in profiles.iter().zip([
            plugin_build("2.0.1", VERSION),
            plugin_build("1.9.0", BASELINE),
        ]) {
            let mut s = ready_status(p.id, 1, vec![]);
            s.plugin_version = Some(version);
            client.test_status(s);
        }
        client.test_plugins(Arc::new(PluginInventory {
            versions: [("atrust", Ok(plugin_build("2.0.1", VERSION)))].into(),
            read_at: Some(1_800_000_000),
            reading: false,
        }));
        w.click("blocks", cx);
        assert_eq!(
            w.find("plugin-atrust").label(),
            Some(format!("aTrust · 2.0.1 · IPC {VERSION} · 2 / 2 · 可用 · 在线 VPN 仍在使用 1.9.0 · IPC 20").as_str())
        );
        let mut previous = ready_status(profiles[1].id, 1, vec![]);
        previous.plugin_version = Some(plugin_build("2.0.1", BASELINE));
        client.test_status(previous);
        w.render_frame(cx);
        assert!(
            w.find("plugin-atrust")
                .label()
                .unwrap()
                .ends_with("在线 VPN 仍在使用 2.0.1 · IPC 20")
        );
        assert!(
            client
                .view()
                .report()
                .contains("会话插件 atrust 2.0.1  IPC 20")
        );
        let mut offline = ready_status(profiles[1].id, 1, vec![]);
        offline.phase = Phase::Offline;
        offline.plugin_version = Some(plugin_build("1.9.0", BASELINE));
        client.test_status(offline);
        w.render_frame(cx);
        assert_eq!(
            w.find("plugin-atrust").label(),
            Some(format!("aTrust · 2.0.1 · IPC {VERSION} · 1 / 2 · 可用").as_str())
        );
        assert!(rx.is_empty());
    });
}

#[gpui_kit::test]
fn vpn_type_picker_uses_the_full_editor_width_and_wraps_in_two_rows(cx: &mut TestAppContext) {
    for (width, height, wraps) in [(860., 600., true), (1080., 725., false)] {
        mount(cx, width, height, Settings::default(), |w, _, rx, cx| {
            w.click("first", cx);
            let name = w.find("VPN 名称").bounds();
            let first = w.find("aTrust").bounds();
            let last = w.find(Protocol::PagaGateway.label()).bounds();
            assert!(w.try_find(Protocol::Mihomo.label()).is_none());
            assert!(name.bottom() < first.top());
            assert!((first.left() - name.left()).abs() < px(4.));
            assert!((last.right() - name.right()).abs() < px(4.));
            assert_eq!(first.bottom() < last.top(), wraps);
            assert!(last.bottom() < w.find("网关地址").bounds().top());
            for (i, protocol) in Protocol::MATRIX_SUPPORTED.iter().enumerate() {
                let picker = w.find(protocol.label());
                assert!(picker.visible());
                let bounds = picker.bounds();
                assert_eq!(bounds.top(), if i < 3 { first.top() } else { last.top() });
                assert!(bounds.size.width >= px(112.));
                w.click(protocol.label(), cx);
                if *protocol == Protocol::PagaGateway {
                    assert!(w.find("Client ID").visible());
                }
                let bottom = w.find("save-edit").bounds().bottom();
                assert!(
                    bottom <= px(height),
                    "{protocol:?} save button ends at {bottom:?}"
                );
            }
            assert!(w.try_find("subscription-url").is_none());
            assert!(rx.is_empty());
        });
    }
}

fn editable_policy() -> ClashState {
    let group = |name: &str| ClashGroup {
        name: name.into(),
        selected: Some(0),
        members: vec!["Alpha".into(), "Beta".into()],
    };
    let route = |index, name: &str| ClashRoute {
        target: name.into(),
        hit: ClashHit {
            table: String::new(),
            index,
            text: format!("DOMAIN,app{index}.test,{name}"),
        },
    };
    ClashState {
        mode: ClashMode::Rule,
        nodes: 2,
        rules: 3,
        limited: false,
        warning: None,
        groups: vec![group("Media"), group("Work")],
        catalog: Some(Arc::new(ClashCatalog {
            routes: vec![route(1, "Media"), route(2, "Work"), route(3, "DIRECT")],
            ..Default::default()
        })),
    }
}

fn return_editor_link(rx: &Receiver<Action>, profile: Uuid, url: &str) {
    let Action::ReadClashLink { id, reply, .. } = rx.try_recv().unwrap() else {
        panic!("expected a private link request from the editor")
    };
    assert_eq!(id, profile);
    assert!(
        reply
            .try_send(Ok(pagalink_contracts::Secret::new(url)))
            .is_ok()
    );
}

fn return_clash_policy(rx: &Receiver<Action>, local: bool, state: ClashState) {
    let Action::PreviewClash {
        version,
        draft,
        source,
        saved,
        reply,
    } = rx.try_recv().unwrap()
    else {
        panic!("expected editor snapshot request")
    };
    assert_eq!(saved, local);
    assert!(!local || source.is_none());
    let result =
        crate::backend::clash::ClashDraft::sample(version, &draft, source.as_ref(), saved, state);
    assert!(reply.try_send(Ok(DraftEvent::Loaded(result))).is_ok());
}

#[gpui_kit::test]
fn mihomo_preview_isolated_choices_and_rule_filters_survive_only_the_same_source(
    cx: &mut TestAppContext,
) {
    mount(
        cx,
        1080.,
        1250.,
        Settings::default(),
        |w, client, rx, cx| {
            w.click("exit-add", cx);
            w.click("subscription-url", cx);
            w.input("https://subscription.test/first", cx);
            w.click("clash-preview", cx);
            let Action::PreviewClash { reply: old, .. } = rx.try_recv().unwrap() else {
                panic!()
            };
            w.click("subscription-url", cx);
            select_all(w, cx);
            w.input("https://subscription.test/second", cx);
            w.render_frame(cx);
            assert!(old.is_closed());
            w.click("clash-preview", cx);
            let Action::PreviewClash {
                reply,
                source: Some(link),
                draft,
                version,
                saved: false,
            } = rx.try_recv().unwrap()
            else {
                panic!()
            };
            draft.validate_login().unwrap();
            assert!(link.matches(b"https://subscription.test/second"));
            assert!(client.view().config.profiles.is_empty());
            let state = ClashState {
                mode: ClashMode::Rule,
                rules: 6,
                nodes: 2,
                warning: None,
                limited: false,
                groups: vec![
                    ClashGroup {
                        name: "Media".into(),
                        selected: Some(0),
                        members: vec!["Alpha".into(), "Beta".into()],
                    },
                    ClashGroup {
                        name: "GLOBAL".into(),
                        selected: Some(0),
                        members: vec!["Media".into(), "DIRECT".into()],
                    },
                ],
                catalog: Some(Arc::new(ClashCatalog {
                    automatic: vec![ClashAutomatic {
                        name: "Automatic".into(),
                        kind: "url-test".into(),
                        members: vec!["Beta".into()],
                        total: 1,
                    }],
                    routes: (1..=6)
                        .map(|n| ClashRoute {
                            target: "Media".into(),
                            hit: ClashHit {
                                index: n,
                                table: String::new(),
                                text: format!("DOMAIN,app{n}.test,Media"),
                            },
                        })
                        .collect(),
                    truncated: false,
                })),
            };
            let loaded = crate::backend::clash::ClashDraft::sample(
                version,
                &draft,
                Some(&link),
                false,
                state.clone(),
            );
            assert!(reply.try_send(Ok(DraftEvent::Loaded(loaded))).is_ok());
            w.render_frame(cx);
            assert!(w.find("clash-rule-next").visible());
            w.click("clash-rule-next", cx);
            w.click("clash-rule-target-1", cx);
            assert!(w.find("clash-rule-prev").visible());
            w.click("clash-rule-search", cx);
            w.input("app1", cx);
            assert!(w.try_find("clash-rule-next").is_none());
            w.click("clash-rule-target-0", cx);
            assert_eq!(w.find("clash-rule-search").value(), Some("app1"));
            w.click("clash-group-2", cx);
            assert!(w.try_find("clash-member-0").is_none());
            w.click("clash-show-rules", cx);
            assert!(w.find("clash-rule-next").visible());
            w.click("clash-group-0", cx);
            w.click("clash-member-1", cx);
            w.click("clash-global", cx);
            assert!(rx.is_empty());
            w.click("订阅名称", cx);
            w.input("分流", cx);
            w.click("save-edit", cx);
            let Action::SaveMihomo(version, config, id, edit) = rx.try_recv().unwrap() else {
                panic!()
            };
            crate::backend::clash::validate_edit(
                &client.view(),
                &config,
                Some(&(
                    id,
                    crate::backend::clash::ClashEdit {
                        link: Some(link),
                        draft: edit.draft.clone(),
                    },
                )),
            )
            .unwrap();
            let secret = edit.link.unwrap();
            assert!(secret.matches(b"https://subscription.test/second"));
            let defaults = &config.clash_defaults[&id];
            assert_eq!(defaults.mode, Some(ClashMode::Global));
            assert_eq!(defaults.choices.len(), 1);
            assert!(defaults.valid());
            let persisted = serde_json::to_string(&config).unwrap();
            for value in ["Beta", "Media", "app1.test", "second"] {
                assert!(!persisted.contains(value));
            }
            client.apply_test_save(version, config);
            client.test_saved_link(id);
            w.render_frame(cx);
            w.click(SharedString::from(format!("exit-edit-{id}")), cx);
            return_clash_policy(&rx, true, state);
            return_editor_link(&rx, id, "https://subscription.test/second");
            w.render_frame(cx);
            assert!(w.find("clash-reset").visible());
            assert!(w.try_find("clash-show-rules").is_none());
            w.click("clash-reset", cx);
            assert!(w.find("clash-show-rules").visible());
            w.click("save-edit", cx);
            let Action::SaveMihomo(v, cfg, _, edit) = rx.try_recv().unwrap() else {
                panic!()
            };
            assert!(edit.link.is_none() && edit.draft.saved());
            client.apply_test_save(v, cfg);
            assert!(client.view().config.clash_defaults.is_empty());
        },
    );
}

#[gpui_kit::test]
fn diagnostic_urls_strip_paths_and_ipv6_bindings_keep_network_and_port(cx: &mut TestAppContext) {
    let p = Profile {
        protocol: Protocol::Mihomo,
        gateway: "https://subscription.test".into(),
        options: pagalink_contracts::ConnectionOptions::Mihomo {
            subscription: Uuid::new_v4(),
        },
        ..Profile::demo(false)
    };
    let id = p.id;
    mount(
        cx,
        1080.,
        800.,
        Settings {
            profiles: vec![p],
            ..Default::default()
        },
        |w, client, rx, cx| {
            w.click("activity", cx);
            for (address, expected) in [
                ("http://example.test/foo?fixture=1", "example.test:80"),
                ("https://[2001:db8::1]/path", "[2001:db8::1]:443"),
                ("2001:db8::5", "[2001:db8::5]:443"),
                ("[fd00::1]:8443", "[fd00::1]:8443"),
            ] {
                w.click("目标地址", cx);
                select_all(w, cx);
                w.input(address, cx);
                w.click("diagnose", cx);
                assert_eq!(w.find("目标地址").value(), Some(expected));
                assert!(w.find("configure").visible());
                w.click("diagnose-udp", cx);
                assert_eq!(w.find("目标地址").value(), Some(expected));
                assert!(w.find("configure").visible());
                assert!(w.try_find("check-path-udp").is_none());
                w.click("diagnose-tcp", cx);
                assert!(w.try_find("check-path-tcp").is_none());
                assert_eq!(w.find("目标地址").value(), Some(expected));
            }
            assert!(rx.is_empty());
            w.click("layout-dashboard", cx);
            assert!(w.try_find(SharedString::from(format!("go{id}"))).is_none());
            w.click("exit-manage", cx);
            w.click("exit-tab-出口路由规则", cx);
            w.click("exit-rule-add", cx);
            w.click("域名、IP 地址或网段", cx);
            w.input("2001:db8:1::9/64", cx);
            w.click("目标端口（可选）", cx);
            w.input("8443", cx);
            w.click("exit-transport-udp", cx);
            w.click("exit-action-1", cx);
            w.click("exit-rule-save", cx);
            apply(client, &rx, w, cx);
            let view = client.view();
            let rule = &view.config.egress.rules[0];
            assert_eq!(rule.action, pagalink_contracts::EgressAction::Direct);
            assert_eq!(rule.matcher.to_string(), "2001:db8:1::/64");
            assert_eq!(rule.port, Some(8443));
            assert_eq!(rule.transport, Some(pagalink_contracts::Transport::Udp));
            assert!(view.config.manual_routes(id).is_empty());
        },
    );
}

#[gpui_kit::test]
fn mihomo_editor_separates_secrets_and_scopes_policy_changes_to_the_snapshot(
    cx: &mut TestAppContext,
) {
    mount(
        cx,
        1080.,
        1350.,
        Settings::default(),
        |w, client, rx, cx| {
            w.click("exit-add", cx);
            w.click("订阅名称", cx);
            w.input("测试订阅", cx);
            w.click("subscription-url", cx);
            w.input("http://example.test/plain", cx);
            w.click("clash-preview", cx);
            assert!(w.find("field-error").visible());
            assert!(rx.is_empty());
            assert!(w.try_find("aTrust").is_none());
            w.click("layout-dashboard", cx);
            w.click("first", cx);
            assert_eq!(w.find("网关地址").value(), Some(""));
            w.click("layout-dashboard", cx);
            w.click("exit-add", cx);
            w.click("订阅名称", cx);
            w.input("测试订阅", cx);
            let url = "https://subscription.example.test/private?key=fixture";
            w.click("subscription-url", cx);
            w.input(url, cx);
            assert_eq!(w.find("subscription-url").value(), Some(url));
            w.click("save-edit", cx);
            assert!(rx.is_empty());
            w.click("clash-preview", cx);
            return_clash_policy(&rx, false, editable_policy());
            w.render_frame(cx);
            w.click("save-edit", cx);
            let Action::SaveMihomo(version, config, id, edit) = rx.try_recv().unwrap() else {
                panic!("subscription must be saved separately")
            };
            let secret = edit.link.unwrap();
            let profile = &config.profiles[0];
            assert!(secret.matches(url.as_bytes()));
            assert!(!profile.gateway.contains("private"));
            assert!(profile.username.is_empty());
            profile.validate_login().unwrap();
            let original = profile.clone();
            client.apply_test_save(version, config);
            client.test_saved_link(id);
            w.render_frame(cx);
            w.click(SharedString::from(format!("exit-edit-{id}")), cx);
            return_clash_policy(&rx, true, editable_policy());
            return_editor_link(&rx, id, url);
            w.render_frame(cx);
            assert_eq!(w.find("subscription-url").value(), Some(url));
            assert!(w.find("clash-rule-target-0").visible());
            w.click("save-edit", cx);
            let Action::SaveMihomo(v, cfg, _, edit) = rx.try_recv().unwrap() else {
                panic!()
            };
            assert!(edit.link.is_none() && edit.draft.saved());
            client.apply_test_save(v, cfg);
            w.render_frame(cx);
            assert!(original.same_login(client.view().profile(id).unwrap()));
            let Action::PreviewClash {
                saved: true,
                source: None,
                reply: pending,
                ..
            } = rx.try_recv().unwrap()
            else {
                panic!("expected the saved policy without pulling the subscription")
            };
            w.click("exit-toggle", cx);
            assert!(
                matches!(rx.try_recv(),Ok(Action::Start { profile, password:None, .. }) if profile == id)
            );
            let mut status = ready_status(id, 17, vec![]);
            let session = status.id;
            status.clash = Some(Arc::new(ClashState {
                catalog: None,
                mode: ClashMode::Rule,
                nodes: 7,
                rules: 3,
                warning: None,
                limited: false,
                groups: vec![ClashGroup {
                    name: "测速".into(),
                    selected: Some(0),
                    members: (0..7).map(|i| format!("测试 {i}")).collect(),
                }],
            }));
            client.test_status(status);
            w.render_frame(cx);
            assert!(pending.is_closed());
            assert_eq!(w.find("clash-group-0").label(), Some("测速 · 测试 0"));
            w.click("clash-next", cx);
            w.click("clash-member-6", cx);
            assert!(
                matches!(rx.try_recv(),Ok(Action::Clash(s, 17, ClashChoice::Select {group:0,member:6})) if s == session)
            );
            w.click("clash-search", cx);
            w.input("测试 4", cx);
            assert!(w.try_find("clash-member-6").is_none());
            w.click("clash-member-4", cx);
            assert!(
                matches!(rx.try_recv(),Ok(Action::Clash(s, 17, ClashChoice::Select {group:0,member:4})) if s == session)
            );
            w.click("exit-mode-Global", cx);
            assert!(
                matches!(rx.try_recv(),Ok(Action::Clash(s, 17, ClashChoice::Mode(ClashMode::Global))) if s == session)
            );
            w.click("exit-update", cx);
            assert!(matches!(rx.try_recv(),Ok(Action::Refresh(s)) if s == session));
            assert!(w.try_find("subscription-url").is_none());
            w.click("exit-toggle", cx);
            assert!(matches!(rx.try_recv(),Ok(Action::Stop(p)) if p==id));
        },
    );
}

#[gpui_kit::test]
fn clash_editor_requires_an_https_subscription_even_in_a_small_window(cx: &mut TestAppContext) {
    mount(cx, 860., 600., Settings::default(), |w, _, rx, cx| {
        assert!(w.try_find("welcome-exit").is_none());
        w.click("exit-add", cx);
        w.click("订阅名称", cx);
        w.input("订阅", cx);
        assert!(w.find("subscription-url").visible());
        assert_eq!(w.find("clash-preview").label(), Some("拉取订阅"));
        assert!(w.find("save-edit").bounds().bottom() <= px(600.));
        w.click("subscription-url", cx);
        w.input("socks5://example.test:1080#test", cx);
        w.click("clash-preview", cx);
        assert!(w.find("field-error").visible());
        w.click("save-edit", cx);
        assert!(rx.is_empty());
    });
}

#[gpui_kit::test]
fn egress_only_shows_welcome_and_hiding_egress_uses_two_to_one_hero(cx: &mut TestAppContext) {
    let sub = Profile {
        protocol: Protocol::Mihomo,
        alias: "订阅".into(),
        gateway: "https://subscription.example.test".into(),
        options: pagalink_contracts::ConnectionOptions::Mihomo {
            subscription: Uuid::new_v4(),
        },
        ..Profile::demo(false)
    };
    let mut cfg = Settings {
        profiles: vec![sub],
        ..Default::default()
    };
    cfg.egress.reconcile(&cfg.profiles);
    mount(cx, 1080., 725., cfg, |w, client, rx, cx| {
        w.render_frame(cx);
        assert!(w.find("first").visible());
        assert!(w.find("welcome-proto-atrust").visible());
        assert!(w.try_find("welcome-exit").is_none());
        assert!(w.find("hero-egress").visible());

        w.click("prefs", cx);
        w.render_frame(cx);
        w.click("pref-egress", cx);
        let Action::Save(version, next) = rx.try_recv().unwrap() else {
            panic!("expected settings save for show_egress toggle")
        };
        assert!(!next.show_egress);
        client.apply_test_save(version, next);
        w.render_frame(cx);
        w.click("layout-dashboard", cx);
        w.render_frame(cx);
        assert!(w.try_find("hero-egress").is_none());
        let telemetry_w = w.find("hero-telemetry").bounds().size.width;
        let entry_w = w.find("hero-entry").bounds().size.width;
        assert!(
            (telemetry_w - entry_w * 2.).abs() <= px(3.),
            "expected 2:1 hero ratio, got telemetry={telemetry_w:?} entry={entry_w:?}"
        );
    });
}

#[gpui_kit::test]
fn preferences_validate_and_save_per_vpn_concurrency(cx: &mut TestAppContext) {
    const FIELD: &str = "vpn-flow-limit";
    let (client, rx, window) = open_dashboard(cx, 860., 690., Settings::default());
    cx.update_window(window, |_, w, cx| {
        w.render_frame(cx);
        w.click("prefs", cx);
        assert_eq!(w.find(FIELD).value(), Some("64"));
        for value in ["0", "+2", "1.5", "65536", "abc"] {
            w.click(FIELD, cx);
            select_all(w, cx);
            w.input(value, cx);
            w.click("save-vpn-flow-limit", cx);
            assert!(rx.is_empty());
        }
        w.click(FIELD, cx);
        select_all(w, cx);
        w.input("128", cx);
        w.click("save-vpn-flow-limit", cx);
        apply(&client, &rx, w, cx);
        assert_eq!(client.view().config.vpn_flow_limit.get(), 128);
        w.click("layout-dashboard", cx);
        w.click("prefs", cx);
        assert_eq!(w.find(FIELD).value(), Some("128"));
        w.click(FIELD, cx);
        select_all(w, cx);
        w.input("1", cx);
        w.press("enter", cx);
    })
    .unwrap();
    cx.update_window(window, |_, w, cx| {
        apply(&client, &rx, w, cx);
        assert_eq!(client.view().config.vpn_flow_limit.get(), 1);
    })
    .unwrap();
}

#[gpui_kit::test]
fn matrix_skips_missing_subscription_and_exit_starts_only_after_its_own_save(
    cx: &mut TestAppContext,
) {
    let p = Profile {
        protocol: Protocol::Mihomo,
        alias: "订阅".into(),
        gateway: "https://subscription.example.test".into(),
        options: pagalink_contracts::ConnectionOptions::Mihomo {
            subscription: Uuid::new_v4(),
        },
        ..Profile::demo(false)
    };
    let other = Profile {
        id: Uuid::new_v4(),
        protocol: Protocol::AnyConnect,
        alias: "工作".into(),
        gateway: "https://office.example.test".into(),
        ..Profile::demo(true)
    };
    let config = Settings {
        profiles: vec![p, other],
        ..Default::default()
    };
    mount(cx, 1080., 1350., config, |w, client, rx, cx| {
        w.click("all-on", cx);
        w.click("confirm-batch", cx);
        assert!(w.find("登录账号").visible());
        assert!(w.try_find("subscription-url").is_none());
        w.click("layout-dashboard", cx);
        w.click("exit-toggle", cx);
        w.click("subscription-url", cx);
        w.input("https://new.example.test/policy", cx);
        w.click("save-edit", cx);
        assert!(rx.is_empty());
        w.click("clash-preview", cx);
        return_clash_policy(&rx, false, editable_policy());
        w.render_frame(cx);
        w.click("save-edit", cx);
        let Action::SaveMihomo(version, config, id, _) = rx.try_recv().unwrap() else {
            panic!("missing subscription save")
        };
        assert_eq!(config.profiles[0].gateway, "https://new.example.test");
        assert!(rx.is_empty());
        client.apply_test_save(version, config);
        client.test_saved_link(id);
        w.render_frame(cx);
        assert!(
            matches!(rx.try_recv(),Ok(Action::Start { profile, password:None, .. }) if profile == id)
        );
        assert!(w.try_find("登录账号").is_none());
        assert!(
            rx.is_empty() || matches!(rx.try_recv(), Ok(Action::PreviewClash { saved: true, .. }))
        );
    });
}

#[gpui_kit::test]
fn ssl_vpn_editors_roundtrip_group_and_show_only_tls_probe(cx: &mut TestAppContext) {
    for (protocol, field) in [
        (Protocol::FortiClient, "认证域 Realm（可选）"),
        (Protocol::AnyConnect, "用户组（可选）"),
    ] {
        mount(cx, 1080., 760., Settings::default(), |w, client, rx, cx| {
            w.click("first", cx);
            w.click(protocol.label(), cx);
            for (key, text) in [
                ("VPN 名称", "研发"),
                ("网关地址", "vpn.example.test:8443"),
                (field, "Staff"),
            ] {
                w.click(key, cx);
                w.input(text, cx);
            }
            w.click("save-edit", cx);
            apply(client, &rx, w, cx);
            let view = client.view();
            let p = &view.config.profiles[0];
            p.validate().unwrap();
            assert_eq!((p.protocol, p.realm.as_str()), (protocol, "Staff"));
            assert!(!p.realm_selected && p.username.is_empty());
            assert!(w.find("check-gateway").visible());
            w.click("edit", cx);
            assert_eq!(w.find(field).value(), Some("Staff"));
            assert_eq!(
                w.find("网关地址").value(),
                Some(if protocol == Protocol::FortiClient {
                    "vpn.example.test:8443"
                } else {
                    "https://vpn.example.test:8443"
                })
            );
            w.click("cancel-edit", cx);
            w.click("connect", cx);
            assert!(w.find("登录账号").visible() && rx.is_empty());
        });
    }
}

#[gpui_kit::test]
fn fortigate_endpoint_roundtrips_without_changing_login_or_certificate(cx: &mut TestAppContext) {
    use pagalink_contracts::GatewayCertificate;
    for (saved, displayed) in [
        ("https://VPN.example.test:443/", "vpn.example.test"),
        ("https://192.0.2.10:10443", "192.0.2.10:10443"),
        ("vpn.example.test", "vpn.example.test"),
        (
            "http://vpn.example.test:8080",
            "http://vpn.example.test:8080",
        ),
    ] {
        let mut p = Profile {
            protocol: Protocol::FortiClient,
            gateway: saved.into(),
            username: "fixture".into(),
            auto_connect: true,
            ..Profile::demo(false)
        };
        if let Ok(target) = p.https_endpoint() {
            p.certificate = Some(GatewayCertificate {
                profile: p.id,
                protocol: p.protocol,
                target,
                sha256: [0x51; 32],
                not_after: now() + 3600,
                name_matches: true,
            });
        }
        let cfg = Settings {
            profiles: vec![p.clone()],
            ..Default::default()
        };
        mount(cx, 860., 600., cfg, |w, client, rx, cx| {
            assert_eq!(
                super::connection::connection_info(&p),
                format!("FortiClient  ·  {displayed}")
            );
            w.click(SharedString::from(format!("go{}", p.id)), cx);
            w.click("edit", cx);
            assert_eq!(w.find("网关地址").value(), Some(displayed));
            w.click("save-edit", cx);
            apply(client, &rx, w, cx);
            assert_eq!(client.view().config.profiles[0], p);
            assert!(rx.is_empty());
        });
    }
}

#[gpui_kit::test]
fn keys_are_only_entered_at_login_and_the_device_or_relay_id_is_read_only(cx: &mut TestAppContext) {
    use pagalink_contracts::{ConnectionOptions, TAILSCALE_CONTROL};
    for mode in ["官方", "自建", "中转"] {
        mount(cx, 1080., 800., Settings::default(), |w, client, rx, cx| {
            let relay = mode == "中转";
            let custom = mode == "自建";
            w.click("first", cx);
            w.click("VPN 名称", cx);
            w.input(mode, cx);
            w.click(if relay { "PagaGateway" } else { "Tailscale" }, cx);
            assert!(w.try_find("login-password").is_none());
            let identity = if relay { "Client ID" } else { "设备名称" };
            let server = if relay {
                "中转服务器（主机和端口）"
            } else {
                "Headscale 地址（HTTPS）"
            };
            if relay {
                w.click("save-edit", cx);
                expect_problem(
                    w,
                    cx,
                    "服务端证书指纹（SHA-256）",
                    "请粘贴完整的 SHA-256 指纹，可带冒号分隔符",
                );
                w.input(&"AB".repeat(32), cx);
                w.click("验证目标（主机和端口）", cx);
                w.input("db.corp.test:5432", cx);
            } else {
                assert!(w.try_find(server).is_none());
                assert!(w.find(identity).value().unwrap().starts_with("pagalink-"));
                if custom {
                    w.click("Headscale 自建", cx);
                    w.click("accept-routes", cx);
                }
            }
            if relay || custom {
                w.click(server, cx);
                w.input("vpn.example.test:8443", cx);
            }
            w.click(identity, cx);
            select_all(w, cx);
            w.input("lab-01", cx);
            w.click("save-edit", cx);
            apply(client, &rx, w, cx);
            let view = client.view();
            let p = &view.config.profiles[0];
            p.validate_login().unwrap();
            assert_eq!(p.username, "lab-01");
            if relay {
                assert_eq!(p.protocol, Protocol::PagaGateway);
                assert_eq!(
                    p.options,
                    ConnectionOptions::Relay {
                        fingerprint: [0xab; 32],
                        check: pagalink_contracts::Target::new("db.corp.test", 5432).unwrap()
                    }
                );
            } else {
                assert_eq!(p.protocol, Protocol::Tailscale);
                assert_eq!(
                    p.options,
                    ConnectionOptions::Tailnet {
                        headscale: custom,
                        accept_routes: custom
                    }
                );
                assert_eq!(
                    p.gateway,
                    if custom {
                        "https://vpn.example.test:8443"
                    } else {
                        TAILSCALE_CONTROL
                    }
                );
            }
            assert_eq!(w.try_find("check-gateway").is_some(), custom);
            assert!(w.try_find("login-methods").is_none());
            w.click("edit", cx);
            assert_eq!(w.find(identity).value(), Some("lab-01"));
            if relay || custom {
                assert!(
                    w.find(server)
                        .value()
                        .unwrap()
                        .ends_with("vpn.example.test:8443")
                );
            }
            w.click("save-edit", cx);
            apply(client, &rx, w, cx);
            assert_eq!(&client.view().config.profiles[0], p);
            w.click("connect", cx);
            assert!(w.try_find("登录账号").is_none());
            assert_eq!(w.try_find("remember").is_some(), relay);
            assert_eq!(w.try_find("auto-connect").is_some(), relay);
            if relay {
                w.click("auto-connect", cx);
            }
            w.click("login-password", cx);
            w.input("synthetic", cx);
            w.click("login", cx);
            let Action::Start {
                password: Some(input),
                remember,
                profile,
            } = rx.try_recv().unwrap()
            else {
                panic!("expected credentials")
            };
            assert_eq!(profile, p.id);
            assert!(input.auto_connect && input.password.matches(b"synthetic"));
            assert_eq!(input.username, p.username);
            assert_eq!(remember, relay);
            if !relay {
                client.test_resumable(p.id, true);
                w.render_frame(cx);
                w.click("connect", cx);
                assert!(matches!(rx.try_recv(), Ok(Action::Start {
                    profile, password: None, remember: false
                }) if profile == p.id));
                assert!(w.try_find("login-password").is_none());
                w.click("prefs", cx);
                w.click(SharedString::from(format!("forget{}", p.id)), cx);
                assert!(matches!(rx.try_recv(), Ok(Action::Forget(id)) if id == p.id));
                client.test_resumable(p.id, false);
                w.click("layout-dashboard", cx);
                w.click(SharedString::from(format!("go{}", p.id)), cx);
                w.click("connect", cx);
                assert!(w.try_find("login-password").is_some() && rx.is_empty());
            }
        });
    }
}

#[gpui_kit::test]
fn overlap_is_marked_on_the_affected_route_only(cx: &mut TestAppContext) {
    use pagalink_contracts::{Channel, ConnectionOptions, Resource, TAILSCALE_CONTROL};
    let p = Profile {
        gateway: TAILSCALE_CONTROL.into(),
        protocol: Protocol::Tailscale,
        username: "test-node".into(),
        options: ConnectionOptions::Tailnet {
            headscale: false,
            accept_routes: true,
        },
        ..Profile::demo(false)
    };
    let id = p.id;
    mount(
        cx,
        1080.,
        900.,
        Settings {
            profiles: vec![p],
            ..Default::default()
        },
        |w, client, _, cx| {
            let resources = ["192.168.0.0/16", "100.64.0.7", "10.20.0.0/16"].map(|host| Resource {
                pattern: Pattern::parse(host).unwrap(),
                first: 1,
                last: 65535,
                channel: Channel::Userspace,
            });
            client.test_networks(pagalink_core::LocalNetworks::new(["192.168.1.0/24"
                .parse()
                .unwrap()]));
            client.test_status(ready_status(id, 1, resources.into()));
            w.render_frame(cx);
            w.click(SharedString::from(format!("go{id}")), cx);
            for (i, label) in ["本地优先", "节点地址", "子网路由"].into_iter().enumerate()
            {
                assert!(
                    w.find(SharedString::from(format!("resource-{i}")))
                        .label()
                        .unwrap()
                        .contains(label)
                );
            }
            client.test_networks(Default::default());
            w.render_frame(cx);
            assert!(w.find("resource-0").label().unwrap().contains("子网路由"));
        },
    );
}

#[gpui_kit::test]
fn add_chinese_profile_and_login_requires_explicit_secret(cx: &mut TestAppContext) {
    mount(cx, 1080., 725., Settings::default(), |w, client, rx, cx| {
        assert!(w.find("first").visible());
        assert!(w.try_find("demo").is_none());
        w.click("prefs", cx);
        assert!(w.try_find("show-demo").is_none());
        w.click("layout-dashboard", cx);
        w.click("first", cx);
        let alias = w.find("VPN 名称").bounds();
        let gateway = w.find("网关地址").bounds();
        assert!(w.try_find("登录账号").is_none());
        let realm = w.find("认证域（可选）").bounds();
        assert!(w.try_find("专属 SOCKS5 端口").is_none());
        assert!(alias.size.height >= px(24.) && alias.bottom() < gateway.top());
        assert_eq!(gateway.top(), realm.top());
        assert!(gateway.right() < realm.left());
        assert!(w.try_find("request-terminal-trust").is_none());
        assert!(w.find("skip-node-certificate-check").visible());
        w.click("skip-node-certificate-check", cx);
        w.click("EasyConnect", cx);
        assert!(w.try_find("认证域（可选）").is_none());
        assert!(w.try_find("request-terminal-trust").is_none());
        assert!(w.try_find("skip-node-certificate-check").is_none());
        assert!(w.find("idle-enabled").visible());
        for (field, text) in [
            ("VPN 名称", "研发双线"),
            ("网关地址", "https://VPN.example:8443/"),
        ] {
            w.click(field, cx);
            w.input(text, cx);
            assert_eq!(w.find(field).value(), Some(text));
        }
        assert!(w.find("save-edit").visible());
        w.click("save-edit", cx);
        apply(client, &rx, w, cx);
        let view = client.view();
        let p = &view.config.profiles[0];
        assert_eq!(p.alias, "研发双线");
        assert_eq!(p.protocol, Protocol::EasyConnect);
        assert!(!p.skip_node_certificate_check && p.device_id.is_none());
        assert_eq!(p.gateway, "https://vpn.example:8443");
        assert!(w.try_find("本机入口").is_none());
        assert_eq!(view.config.entries.len(), 0);
        assert!(
            view.config
                .entries
                .iter()
                .all(|e| !e.enabled && e.kind.profile().is_none())
        );
        assert!(p.username.is_empty());
        assert!(view.config.idle_targets.is_empty());
        w.click("connect", cx);
        w.click("login", cx);
        expect_problem(w, cx, "登录账号", "请输入登录账号");
        w.input("tester", cx);
        w.click("login", cx);
        expect_problem(w, cx, "login-password", "请输入 VPN 登录密码");
        assert!(rx.is_empty());
        w.click("login-password", cx);
        w.input("test-only", cx);
        w.click("login", cx);
        let Action::Start {
            profile,
            password,
            remember,
        } = rx.try_recv().unwrap()
        else {
            panic!("expected login")
        };
        assert_eq!(p.id, profile);
        let login = password.unwrap();
        assert!(!login.auto_connect && login.realm.is_none() && login.approval.is_none());
        assert_eq!(login.username, "tester");
        assert_eq!(login.version, view.version);
        assert!(!remember && login.password.matches(b"test-only"));
        assert!(w.try_find("login-password").is_none());
        w.click("connect", cx);
        w.click("login-password", cx);
        w.input("abandoned", cx);
        let mut changed = view.copy_config();
        changed.profiles[0].gateway = "replacement.example".into();
        client.apply_test_save(view.version, changed);
        w.render_frame(cx);
        assert!(w.try_find("login-password").is_none() && rx.is_empty());
    });
}

fn password_methods(domains: &[&str]) -> GatewayInfo {
    GatewayInfo::LoginMethods(LoginMethods {
        passwords: domains
            .iter()
            .map(|d| LoginRealm {
                name: String::new(),
                domain: d.to_string(),
            })
            .collect(),
        other: vec!["单点登录".into()],
    })
}

fn supply_methods(w: &mut Window, cx: &mut App, rx: &Receiver<Action>, id: Uuid, domains: &[&str]) {
    assert!(w.try_find("登录账号").is_none() && w.try_find("login-password").is_none());
    let Action::CheckGateway {
        profile,
        approved: None,
        reply,
        ..
    } = rx.try_recv().unwrap()
    else {
        panic!("expected credential-free discovery");
    };
    assert_eq!(profile, id);
    reply.try_send(Ok(password_methods(domains))).unwrap();
    w.render_frame(cx);
}

#[gpui_kit::test]
fn choose_atrust_realm_before_collecting_any_credentials(cx: &mut TestAppContext) {
    let mut cfg = Settings::default();
    let [id, _] = crate::desktop::demo(&mut cfg);
    let p = &mut cfg.profiles[0];
    p.protocol = Protocol::ATrust;
    p.gateway = "https://vpn.test".into();
    p.username = "existing".into();
    p.realm = "staff".into();
    p.realm_selected = true;
    mount(cx, 860., 600., cfg, |w, client, rx, cx| {
        w.click(SharedString::from(format!("go{id}")), cx);
        w.click("connect", cx);
        supply_methods(w, cx, &rx, id, &[]);
        assert!(w.try_find("login-password").is_none());
        w.click("retry-realms", cx);
        supply_methods(w, cx, &rx, id, &["staff", ""]);
        assert!(w.try_find("登录账号").is_none() && rx.is_empty());
        w.click("pick-realm-0", cx);
        assert_eq!(w.find("登录账号").value(), Some("existing"));
        w.click("login-password", cx);
        w.input("discard", cx);
        w.click("change-realm", cx);
        assert!(w.try_find("login-password").is_none());
        w.click("pick-realm-1", cx);
        assert_eq!(w.find("登录账号").value(), Some(""));
        w.click("登录账号", cx);
        w.input("local", cx);
        w.click("login", cx);
        expect_problem(w, cx, "login-password", "请输入 VPN 登录密码");
        w.input("fresh", cx);
        w.click("login", cx);
        let Action::Start {
            profile,
            password: Some(input),
            ..
        } = rx.try_recv().unwrap()
        else {
            panic!()
        };
        assert_eq!(profile, id);
        assert_eq!(input.username, "local");
        assert_eq!(input.realm.as_deref(), Some(""));
        assert!(input.password.matches(b"fresh") && input.approval.is_none());
        assert!(client.view().sessions.is_empty() && rx.is_empty());
    });
}

#[gpui_kit::test]
fn auto_connect_keeps_explicit_realm_and_opt_in_after_session_expiry(cx: &mut TestAppContext) {
    let mut cfg = Settings::default();
    let [id, _] = crate::desktop::demo(&mut cfg);
    let p = &mut cfg.profiles[0];
    p.protocol = Protocol::ATrust;
    p.gateway = "https://vpn.test".into();
    p.username = "existing".into();
    p.realm = "staff".into();
    p.realm_selected = true;
    p.auto_connect = true;
    mount(cx, 860., 600., cfg, |w, client, rx, cx| {
        client.test_terminal_only(id);
        w.click(SharedString::from(format!("go{id}")), cx);
        w.click("connect", cx);
        assert!(
            matches!(rx.try_recv(), Ok(Action::Start { profile, password: None, .. }) if profile == id)
        );
        assert!(rx.is_empty() && w.try_find("login-password").is_none());
        let mut signed_out = ready_status(id, 1, vec![]);
        signed_out.phase = Phase::Reauthenticate;
        signed_out.authenticated = false;
        signed_out.snapshot = None;
        signed_out.error = Some(super::Fault::PasswordRequired);
        client.test_status(signed_out);
        w.render_frame(cx);
        supply_methods(w, cx, &rx, id, &["other", "staff"]);
        assert_eq!(w.find("登录账号").value(), Some("existing"));
        w.click("login-password", cx);
        w.input("local-fixture", cx);
        w.click("login", cx);
        let Action::Start {
            password: Some(input),
            remember,
            ..
        } = rx.try_recv().unwrap()
        else {
            panic!("expected one explicit password login")
        };
        assert_eq!(input.realm.as_deref(), Some("staff"));
        assert!(input.auto_connect && !remember && rx.is_empty());
    });
}

#[gpui_kit::test]
fn atrust_realm_discovery_approval_is_scoped_to_one_connection(cx: &mut TestAppContext) {
    let mut cfg = Settings::default();
    let [id, _] = crate::desktop::demo(&mut cfg);
    let p = &mut cfg.profiles[0];
    p.protocol = Protocol::ATrust;
    p.gateway = "https://vpn.test".into();
    p.username = "fixture".into();
    let cert = pagalink_contracts::GatewayCertificate {
        profile: id,
        protocol: p.protocol,
        target: p.https_endpoint().unwrap(),
        sha256: [0xab; 32],
        not_after: now() + 3600,
        name_matches: true,
    };
    mount(cx, 860., 600., cfg, |w, client, rx, cx| {
        w.click(SharedString::from(format!("go{id}")), cx);
        for remember in [None, Some(true), Some(false)] {
            w.click("connect", cx);
            let Action::CheckGateway {
                approved: None,
                reply,
                ..
            } = rx.try_recv().unwrap()
            else {
                panic!()
            };
            reply
                .try_send(Ok(GatewayInfo::Untrusted(cert.clone())))
                .unwrap();
            w.render_frame(cx);
            assert!(w.find("continue-certificate").visible() && w.try_find("登录账号").is_none());
            let Some(remember) = remember else {
                w.click("cancel-certificate", cx);
                assert!(rx.is_empty());
                continue;
            };
            if remember {
                w.click("remember-certificate", cx);
            }
            w.click("continue-certificate", cx);
            let Action::CheckGateway {
                profile,
                approved: Some(pin),
                reply,
                ..
            } = rx.try_recv().unwrap()
            else {
                panic!()
            };
            assert_eq!(profile, id);
            assert_eq!(pin, cert);
            reply.try_send(Ok(password_methods(&["staff"]))).unwrap();
            w.render_frame(cx);
            assert!(w.try_find("continue-certificate").is_none());
            w.click("login-password", cx);
            w.input("only-local", cx);
            w.click("login", cx);
            let Action::Start {
                password: Some(input),
                ..
            } = rx.try_recv().unwrap()
            else {
                panic!()
            };
            assert_eq!(input.approval, Some((cert.clone(), remember)));
            assert_eq!(input.realm.as_deref(), Some("staff"));
            assert!(rx.is_empty() && client.view().config.profiles[0].certificate.is_none());
        }
    });
}

#[gpui_kit::test]
fn login_auto_connect_does_not_require_storing_the_atrust_password(cx: &mut TestAppContext) {
    let mut cfg = Settings::default();
    let [a, b] = crate::desktop::demo(&mut cfg);
    for p in &mut cfg.profiles {
        p.protocol = if p.id == a {
            Protocol::ATrust
        } else {
            Protocol::EasyConnect
        };
        p.username = "fixture".into();
        p.gateway = "https://vpn.example".into();
    }
    mount(cx, 860., 600., cfg, |w, _, rx, cx| {
        for id in [a, b] {
            w.click("layout-dashboard", cx);
            w.click(SharedString::from(format!("go{id}")), cx);
            w.click("connect", cx);
            if id == a {
                supply_methods(w, cx, &rx, id, &["staff"]);
            }
            assert!(w.try_find("request-terminal-trust").is_none());
            assert!(w.try_find("skip-node-certificate-check").is_none());
            assert!(w.find("auto-connect").visible());
            w.click("auto-connect", cx);
            w.click("login-password", cx);
            w.input("only-local", cx);
            w.click("login", cx);
            let Action::Start {
                profile,
                password: Some(input),
                remember,
            } = rx.try_recv().unwrap()
            else {
                panic!("missing automatic login choice")
            };
            assert_eq!(profile, id);
            assert!(input.auto_connect);
            assert_eq!(input.username, "fixture");
            assert_eq!(input.realm.as_deref(), (id == a).then_some("staff"));
            assert_eq!(remember, id == b);
        }
    });
}

#[gpui_kit::test]
fn online_conflicts_are_selectable_and_empty_routes_can_be_maintained(cx: &mut TestAppContext) {
    use pagalink_contracts::{Channel, Resource};
    let mut cfg = Settings::default();
    let [a, b] = crate::desktop::demo(&mut cfg);
    for p in &mut cfg.profiles {
        p.protocol = Protocol::EasyConnect;
        p.gateway = "https://vpn.example".into();
        p.username = "fixture".into();
    }
    mount(cx, 1080., 725., cfg, |w, client, rx, cx| {
        let publish = |profile, resources| client.test_status(ready_status(profile, 1, resources));
        for id in [a, b] {
            publish(
                id,
                vec![Resource {
                    pattern: Pattern::parse("*.office.test").unwrap(),
                    first: 443,
                    last: 443,
                    channel: Channel::Userspace,
                }],
            );
        }
        w.render_frame(cx);
        w.click("review-conflicts", cx);
        w.click(SharedString::from(format!("prefer-0-{b}")), cx);
        apply(client, &rx, w, cx);
        assert_eq!(client.view().conflicts.items[0].selected, Some(b));
        publish(a, vec![]);
        w.render_frame(cx);
        assert!(client.view().conflicts.items.is_empty());
        w.click("layout-dashboard", cx);
        w.click(SharedString::from(format!("go{a}")), cx);
        w.click(SharedString::from(format!("add-rule{a}")), cx);
        assert!(w.try_find("手动 IP 路由").is_none());
        w.click("域名、IP 地址或网段", cx);
        w.input("10.1.2.0/24", cx);
        w.click("save-rule", cx);
        apply(client, &rx, w, cx);
        assert_eq!(client.view().config.manual_routes(a).len(), 1);
        w.click(SharedString::from(format!("add-rule{a}")), cx);
        w.click("域名、IP 地址或网段", cx);
        w.input("*.office.test", cx);
        w.click("save-rule", cx);
        apply(client, &rx, w, cx);
        assert!(
            client
                .view()
                .config
                .manual_routes(a)
                .iter()
                .any(|r| r.channel == Channel::ManualDns)
        );
    });
}

#[gpui_kit::test]
fn shared_choices_follow_live_routes_and_can_be_switched_or_forgotten(cx: &mut TestAppContext) {
    use pagalink_contracts::{Channel, Resource};
    let mut cfg = Settings::default();
    let [a, b] = crate::desktop::demo(&mut cfg);
    mount(cx, 860., 600., cfg, |w, client, rx, cx| {
        let route = |pattern, first, last| Resource {
            pattern: Pattern::parse(pattern).unwrap(),
            first,
            last,
            channel: Channel::Simulated,
        };
        let small = vec![route("10.42.0.5", 8080, 8090)];
        client.test_status(ready_status(a, 1, vec![route("10.42.0.0/24", 8090, 9000)]));
        client.test_status(ready_status(b, 1, small.clone()));
        w.render_frame(cx);
        w.click("route", cx);
        w.click("filter-routes", cx);
        w.input("网关 IP", cx);
        w.render_frame(cx);
        assert!(w.find("route-0-0").label().unwrap().contains("部分冲突"));
        w.click("route-0-0", cx);
        let choose = |id| SharedString::from(format!("prefer-0-{id}"));
        w.click(choose(a), cx);
        apply(client, &rx, w, cx);
        let view = client.view();
        let hit = &view.conflicts.items[0];
        assert_eq!((hit.first, hit.last, hit.selected), (8090, 8090, Some(a)));
        w.click(choose(a), cx);
        assert!(rx.is_empty(), "selecting the checked route must be a no-op");
        w.click(choose(b), cx);
        apply(client, &rx, w, cx);
        let view = client.view();
        assert_eq!(view.conflicts.items[0].selected, Some(b));
        let rules: Vec<_> = view
            .config
            .rules
            .iter()
            .filter(|r| hit.same_scope(r))
            .collect();
        assert_eq!(rules.len(), 1);
        let key = rules[0].id;
        w.click("show-online", cx);
        assert!(w.find("route-1-0").label().unwrap().contains("部分首选"));
        let mut down = ready_status(b, 2, small.clone());
        down.phase = Phase::Offline;
        client.test_status(down);
        w.render_frame(cx);
        assert!(w.find("route-0-0").label().unwrap().contains("自动"));
        assert!(w.try_find("route-1-0").is_none());
        w.click("show-preferences", cx);
        let forget = SharedString::from(format!("remove-preference-{key}"));
        assert!(w.find(forget.clone()).visible());
        client.test_status(ready_status(b, 3, small));
        w.render_frame(cx);
        assert_eq!(client.view().conflicts.items[0].selected, Some(b));
        w.click(forget, cx);
        apply(client, &rx, w, cx);
        assert_eq!(client.view().conflicts.items[0].selected, None);
        assert!(!client.view().config.rules.iter().any(|r| r.id == key));
        assert!(rx.is_empty());
    });
}

#[gpui_kit::test]
fn conflict_pages_search_the_exact_overlap_and_preserve_the_selected_scope(
    cx: &mut TestAppContext,
) {
    use pagalink_contracts::{Channel, Resource};
    let mut cfg = Settings::default();
    let [a, b] = crate::desktop::demo(&mut cfg);
    mount(cx, 860., 600., cfg, |w, client, rx, cx| {
        let routes = (1..=24)
            .map(|n| Resource {
                pattern: Pattern::parse(&format!("10.44.5.{n}")).unwrap(),
                first: 443,
                last: 443,
                channel: Channel::Simulated,
            })
            .collect::<Vec<_>>();
        for id in [a, b] {
            client.test_status(ready_status(id, 1, routes.clone()));
        }
        w.render_frame(cx);
        w.click("review-conflicts", cx);
        w.click("routes-last", cx);
        let last = SharedString::from(format!("prefer-23-{a}"));
        assert!(w.find(last.clone()).visible());
        w.click("filter-routes", cx);
        w.input("10.44.5.24:443", cx);
        w.render_frame(cx);
        assert!(w.try_find("routes-prev").is_none());
        w.click(last, cx);
        apply(client, &rx, w, cx);
        w.click("show-preferences", cx);
        let view = client.view();
        let saved = view
            .config
            .rules
            .iter()
            .find(|r| matches!(r.kind, RuleKind::Preferred { .. }))
            .unwrap();
        assert_eq!(saved.pattern.to_string(), "10.44.5.24");
        assert!(
            w.find(SharedString::from(format!(
                "remove-preference-{}",
                saved.id
            )))
            .visible()
        );
        w.click("show-online", cx);
        assert!(w.find("route-0-23").label().unwrap().contains("首选"));
        assert!(w.find("route-1-23").label().unwrap().contains("备用"));
        assert!(w.try_find("route-0-0").is_none());
        assert!(rx.is_empty());
    });
}

#[gpui_kit::test]
fn connection_log_filters_actual_paths_and_keeps_history_stable(cx: &mut TestAppContext) {
    mount(cx, 860., 600., Settings::default(), |w, client, rx, cx| {
        let seed = || super::connections::seed(&client.engine);
        seed();
        w.click("connection-log", cx);
        let udp = w.find("log-5");
        let label = udp.label().unwrap();
        assert!(label.contains("UDP") && label.contains("已关联"));
        assert!(
            w.find("log-5")
                .label()
                .unwrap()
                .contains("自动选择 → 香港 01")
        );
        assert!(w.find("log-3").label().unwrap().contains("未命中 VPN"));
        w.click("log-miss", cx);
        assert!(w.find("log-3").visible() && w.try_find("log-2").is_none());
        w.click("log-direct", cx);
        assert!(w.find("log-3").visible() && w.find("log-2").visible());
        assert!(w.try_find("log-5").is_none());
        w.click("log-failed", cx);
        assert!(w.find("log-1").label().unwrap().contains("REJECT"));
        assert!(w.try_find("log-3").is_none());
        w.click("log-all", cx);
        seed();
        seed();
        w.render_frame(cx);
        w.click("log-next", cx);
        assert!(w.find("log-5").visible());
        seed();
        w.render_frame(cx);
        assert!(w.find("log-5").visible() && w.try_find("log-10").is_none());
        w.click("log-latest", cx);
        assert!(w.find("log-20").visible());
        w.click("log-search", cx);
        w.input("香港 domain-suffix", cx);
        assert!(w.find("log-5").visible() && w.try_find("log-4").is_none());
        w.click("log-20", cx);
        seed();
        w.render_frame(cx);
        assert!(w.try_find("log-25").is_none());
        w.click("log-clear", cx);
        assert!(matches!(rx.try_recv(), Ok(Action::ClearConnections)));
        client.engine.connections().clear();
        w.render_frame(cx);
        assert!(w.try_find("log-20").is_none());
        seed();
        w.render_frame(cx);
        assert!(w.find("log-30").visible());
    });
}

#[gpui_kit::test]
fn live_routes_search_all_pages_and_follow_session_changes(cx: &mut TestAppContext) {
    use pagalink_contracts::{Channel, Resource};
    let mut cfg = Settings::default();
    let [a, b] = crate::desktop::demo(&mut cfg);
    cfg.profiles[0].alias = "North".into();
    cfg.profiles[1].alias = "South".into();
    let route = |s: &str, first, last, channel| Resource {
        pattern: Pattern::parse(s).unwrap(),
        first,
        last,
        channel,
    };
    mount(cx, 860., 600., cfg, |w, client, rx, cx| {
        let mut list: Vec<_> = (1..=60)
            .map(|i| route(&format!("10.1.0.{i}"), 443, 443, Channel::Userspace))
            .collect();
        list.push(route("10.6.0.0/16", 8080, 8090, Channel::Manual));
        client.test_status(ready_status(a, 1, list));
        let dns = route("*.internal.test", 1, 65535, Channel::ManualDns);
        client.test_status(ready_status(b, 1, vec![dns.clone()]));
        w.render_frame(cx);
        w.click("route", cx);
        assert!(w.find("route-0-0").visible() && w.find("route-0-9").visible());
        assert!(w.try_find("route-0-10").is_none());
        assert_eq!(w.find("routes-next").label(), Some("下一页"));
        w.click("routes-next", cx);
        assert!(w.find("route-0-10").visible());
        w.click("routes-last", cx);
        assert!(w.find("route-0-60").visible() && w.find("route-1-0").visible());
        assert!(w.try_find("routes-next").is_none());
        w.click("routes-first", cx);
        w.click("routes-domains", cx);
        assert!(w.find("route-1-0").visible() && w.try_find("route-0-0").is_none());
        w.click("routes-ip", cx);
        w.click("routes-last", cx);
        assert!(w.try_find("route-1-0").is_none());
        w.click("filter-routes", cx);
        w.input("nORth 10.6.9.4:8088", cx);
        w.render_frame(cx);
        assert!(w.find("route-0-60").visible());
        assert!(w.try_find("routes-prev").is_none() && w.try_find("route-0-0").is_none());
        client.test_status(ready_status(
            a,
            2,
            vec![route("10.6.9.4", 80, 80, Channel::Manual)],
        ));
        w.render_frame(cx);
        assert!(w.try_find("route-0-60").is_none() && w.try_find("route-0-0").is_none());
        w.click("layout-dashboard", cx);
        w.click("route", cx);
        w.click("filter-routes", cx);
        w.input("api.internal.test", cx);
        w.render_frame(cx);
        assert!(w.find("route-1-0").visible());
        let mut down = ready_status(b, 1, vec![dns]);
        down.phase = Phase::Offline;
        client.test_status(down);
        w.render_frame(cx);
        assert!(w.try_find("route-1-0").is_none());
        assert!(rx.is_empty(), "search and navigation must be local");
    });
}

#[gpui_kit::test]
fn http_origin_round_trips_without_adding_an_explicit_default_port(cx: &mut TestAppContext) {
    mount(cx, 1080., 725., Settings::default(), |w, client, rx, cx| {
        w.click("first", cx);
        for (field, text) in [("VPN 名称", "研发"), ("网关地址", "HTTP://VPN.example/")] {
            w.click(field, cx);
            w.input(text, cx);
        }
        assert!(w.find("save-edit").visible());
        w.click("save-edit", cx);
        apply(client, &rx, w, cx);
        let view = client.view();
        let p = &view.config.profiles[0];
        assert_eq!(p.gateway, "http://vpn.example");
        assert_eq!(p.endpoint().unwrap().port, 80);
        w.click("edit", cx);
        assert_eq!(w.find("网关地址").value(), Some("http://vpn.example"));
        assert!(rx.is_empty());
    });
}

#[gpui_kit::test]
fn update_prompt_download_and_restart_are_separate_actions(cx: &mut TestAppContext) {
    use crate::update::{Command, Phase as UpdatePhase};
    mount(cx, 860., 600., Settings::default(), |w, client, rx, cx| {
        let mut status = crate::update::preview();
        client.test_update(status.clone());
        w.render_frame(cx);
        w.click("view-update", cx);
        assert!(matches!(
            rx.try_recv(),
            Ok(Action::Update(Command::Dismiss))
        ));
        assert!(rx.is_empty());
        w.click("auto-update", cx);
        assert!(matches!(
            rx.try_recv(),
            Ok(Action::Update(Command::Automatic(false)))
        ));
        w.click("check-update", cx);
        assert!(matches!(rx.try_recv(), Ok(Action::Update(Command::Check))));
        w.click("download-update", cx);
        assert!(
            matches!(rx.try_recv(),Ok(Action::Update(Command::Download(tag))) if tag=="v0.1.1")
        );
        status.desktop.phase = UpdatePhase::Downloading(57);
        client.test_update(status.clone());
        w.render_frame(cx);
        assert!(w.try_find("install-update").is_none());
        w.click("cancel-update", cx);
        assert!(matches!(rx.try_recv(), Ok(Action::Update(Command::Cancel))));
        status.desktop.phase = UpdatePhase::Ready;
        client.test_update(status);
        w.render_frame(cx);
        w.click("install-update", cx);
        assert!(matches!(rx.try_recv(),Ok(Action::Update(Command::Install(tag))) if tag=="v0.1.1"));
        assert!(rx.is_empty());
    });
}

#[gpui_kit::test]
fn update_dialog_supports_version_badge_retry_and_in_place_disconnect(cx: &mut TestAppContext) {
    use crate::update::{Command, Phase as UpdatePhase};
    let mut cfg = Settings::default();
    let [a, _] = crate::desktop::demo(&mut cfg);
    mount(cx, 1120., 800., cfg, |w, client, rx, cx| {
        let mut status = crate::update::preview();
        status.prompt = false;
        client.test_update(status.clone());
        client.test_status(ready_status(a, 1, vec![]));
        w.render_frame(cx);

        // Clicking version badge opens the update dialog without leaving Home.
        w.click("version-badge", cx);
        assert!(w.find("close-update-dialog").visible());
        assert!(w.find("open-unified").visible());
        assert!(w.try_find("update-proxy").is_none());
        assert!(w.try_find("update-retry-proxy").is_none());

        // Network error offers single-click retry recovery without a system proxy toggle.
        status.desktop.error = true;
        status.desktop.message = "无法连接 GitHub，请检查网络后重试。";
        client.test_update(status.clone());
        w.render_frame(cx);
        assert!(w.try_find("update-retry-proxy").is_none());
        w.click("retry-update", cx);
        assert!(matches!(
            rx.try_recv(),
            Ok(Action::Update(Command::Download(tag))) if tag == "v0.1.1"
        ));

        // Ready state with an online VPN requires in-place disconnect before installing.
        status.desktop.error = false;
        status.desktop.message = "下载完成，SHA-256 校验通过。";
        status.desktop.phase = UpdatePhase::Ready;
        client.test_update(status.clone());
        w.render_frame(cx);
        assert!(w.try_find("install-update").is_none());
        w.click("update-ask-disconnect", cx);
        w.click("update-cancel-disconnect", cx);
        assert!(rx.is_empty());
        w.click("update-ask-disconnect", cx);
        w.click("update-confirm-disconnect", cx);
        assert!(matches!(rx.try_recv(), Ok(Action::StopAll)));

        // Once offline, install button appears in place.
        let mut offline = ready_status(a, 1, vec![]);
        offline.phase = Phase::Offline;
        client.test_status(offline);
        w.render_frame(cx);
        w.click("install-update", cx);
        assert!(matches!(
            rx.try_recv(),
            Ok(Action::Update(Command::Install(tag))) if tag == "v0.1.1"
        ));

        // Escape closes the update dialog cleanly.
        w.press("escape", cx);
        assert!(w.try_find("close-update-dialog").is_none());
        assert!(rx.is_empty());
    });
}

#[gpui_kit::test]
fn minimum_window_selection_diagnosis_and_preferences(cx: &mut TestAppContext) {
    let mut cfg = Settings::default();
    let [_, id] = crate::desktop::demo(&mut cfg);
    for p in &mut cfg.profiles {
        p.protocol = Protocol::ATrust;
        p.gateway = "https://vpn.example".into();
        p.username = "tester".into();
    }
    mount(cx, 860., 600., cfg, |w, client, rx, cx| {
        assert!(w.try_find("verify-demo").is_none());
        w.click(SharedString::from(format!("check{id}")), cx);
        w.click("all-on", cx);
        supply_methods(w, cx, &rx, id, &["staff"]);
        assert!(rx.is_empty());
        assert_eq!(w.find("登录账号").value(), Some("tester"));
        w.click("login-password", cx);
        w.input("test-only", cx);
        w.click("login", cx);
        let Action::Start { profile, .. } = rx.try_recv().unwrap() else {
            panic!()
        };
        assert_eq!(profile, id);
        assert!(rx.is_empty());
        w.click("activity", cx);
        w.click("diagnose", cx);
        expect_problem(
            w,
            cx,
            "目标地址",
            "请输入 HTTP(S) 链接、域名或 IP 地址，IPv6 指定端口请用 [地址]:端口",
        );
        w.click("目标地址", cx);
        w.input("db.corp.test:5432", cx);
        w.click("diagnose", cx);
        assert!(w.find("configure").visible());
        assert!(rx.is_empty(), "local diagnosis must not start a probe");
        w.click("prefs", cx);
        assert_eq!(w.find("open-logs").label(), Some("打开 logs"));
        for p in &client.view().config.profiles {
            assert_eq!(
                w.find(SharedString::from(format!("open-log-{}", p.id)))
                    .label(),
                Some("打开目录")
            );
        }
        assert_eq!(
            client.view().config.appearance,
            pagalink_contracts::Appearance::Auto
        );
        assert!(w.find("report").bounds().bottom() < w.find("open-logs").bounds().top());
        for (button, expected) in [
            ("appearance-dark", pagalink_contracts::Appearance::Dark),
            ("appearance-light", pagalink_contracts::Appearance::Light),
            ("appearance-auto", pagalink_contracts::Appearance::Auto),
        ] {
            w.click(button, cx);
            apply(client, &rx, w, cx);
            assert_eq!(client.view().config.appearance, expected);
        }
        w.click("appearance-auto", cx);
        assert!(rx.is_empty());
    });
}

#[test]
fn appearance_resolution_matches_mode_and_system_setting() {
    use gpui_kit::WindowAppearance;
    use pagalink_contracts::Appearance;
    assert!(!Appearance::Auto.is_dark(false));
    assert!(Appearance::Auto.is_dark(true));
    assert!(!Appearance::Light.is_dark(false));
    assert!(!Appearance::Light.is_dark(true));
    assert!(Appearance::Dark.is_dark(false));
    assert!(Appearance::Dark.is_dark(true));
    assert!(!crate::desktop::is_system_dark(WindowAppearance::Light));
    assert!(!crate::desktop::is_system_dark(
        WindowAppearance::VibrantLight
    ));
    assert!(crate::desktop::is_system_dark(WindowAppearance::Dark));
    assert!(crate::desktop::is_system_dark(
        WindowAppearance::VibrantDark
    ));
}

#[cfg(any(target_os = "macos", target_os = "linux", windows))]
#[gpui_kit::test]
fn service_management_is_explicit_and_separate_from_toggling(cx: &mut TestAppContext) {
    use pagalink_tun::{ServiceAction, ServiceState};
    for (state, button, label, action) in [
        (
            ServiceState::Missing,
            "install-service",
            "安装组件",
            ServiceAction::Install,
        ),
        (
            ServiceState::Update,
            "install-service",
            "更新组件",
            ServiceAction::Install,
        ),
        (
            ServiceState::Ready,
            "remove-service",
            "卸载组件",
            ServiceAction::Remove,
        ),
        (
            ServiceState::Unavailable,
            "inspect-service",
            "重新检查",
            ServiceAction::Check,
        ),
        (
            ServiceState::UntrustedPackage,
            "inspect-service",
            "重新检查",
            ServiceAction::Check,
        ),
        (
            ServiceState::UnsupportedDns,
            "remove-service",
            "卸载组件",
            ServiceAction::Remove,
        ),
        (
            ServiceState::UnsupportedDns,
            "inspect-service",
            "重新检查",
            ServiceAction::Check,
        ),
    ] {
        mount(cx, 860., 600., Settings::default(), |w, client, rx, cx| {
            client.test_service(state);
            w.render_frame(cx);
            assert_eq!(
                w.try_find("toggle-tunnel").is_some(),
                state == ServiceState::Ready
            );
            assert_eq!(
                w.try_find("install-service").is_some(),
                matches!(state, ServiceState::Missing | ServiceState::Update)
            );
            assert_eq!(w.find(button).label(), Some(label));
            assert!(rx.try_recv().is_err());
            w.click(button, cx);
            assert!(matches!(rx.try_recv(),Ok(Action::TunnelService(op)) if op==action));
            assert!(!client.view().config.tunnel_enabled);
        });
    }
}

#[gpui_kit::test]
fn overview_keeps_tunnel_controls_and_settings_hides_proxy_controls(cx: &mut TestAppContext) {
    use pagalink_tun::{ServiceState, Status};
    for (width, height) in [(860., 600.), (1080., 725.)] {
        mount(
            cx,
            width,
            height,
            Settings {
                profiles: vec![Profile::demo(false)],
                entries: vec![Entry::socks(None, 28080)],
                ..Default::default()
            },
            |w, client, rx, cx| {
                let legacy = client.view().config.entries.first().map(|e| e.id);
                client.test_capabilities(pagalink_app_core::Capabilities::native());
                client.test_service(ServiceState::Missing);
                w.render_frame(cx);
                assert!(client.view().config.entries.is_empty());
                assert!(w.find("install-service").visible());
                assert!(w.try_find("toggle-tunnel").is_none());
                assert!(w.try_find("本机代理").is_none());
                if let Some(id) = legacy {
                    assert!(
                        w.try_find(SharedString::from(format!("switch-{id}")))
                            .is_none()
                    );
                }
                w.click("prefs", cx);
                assert!(w.try_find("install-service").is_none());
                assert!(w.try_find("本机代理").is_none());
                if let Some(id) = legacy {
                    assert!(
                        w.try_find(SharedString::from(format!("switch-{id}")))
                            .is_none()
                    );
                }
                w.click("layout-dashboard", cx);
                client.test_service(ServiceState::Ready);
                w.render_frame(cx);
                assert!(rx.try_recv().is_err());
                w.click("tun-all", cx);
                apply(client, &rx, w, cx);
                assert!(client.view().config.tunnel_all && !client.view().config.tunnel_enabled);
                w.click("tun-split", cx);
                apply(client, &rx, w, cx);
                assert!(!client.view().config.tunnel_all);
                w.click("toggle-tunnel", cx);
                apply(client, &rx, w, cx);
                assert!(client.view().config.tunnel_enabled);
                assert!(client.view().config.entries.is_empty());
                client.test_tunnel(Status::Running);
                w.render_frame(cx);
                assert_eq!(w.find("toggle-tunnel").label(), Some("停用"));
                w.click("prefs", cx);
                assert!(w.try_find("toggle-tunnel").is_none());
                assert!(w.try_find("本机代理").is_none());
                w.click("layout-dashboard", cx);
                w.click("toggle-tunnel", cx);
                apply(client, &rx, w, cx);
                client.test_tunnel(Status::Off);
                w.render_frame(cx);
                assert_eq!(w.find("toggle-tunnel").label(), Some("启用"));
                assert!(rx.try_recv().is_err());
            },
        );
    }
}

#[gpui_kit::test]
fn desktop_tunnel_controls_do_not_need_or_restore_a_socks_listener(cx: &mut TestAppContext) {
    let p = Profile::demo(false);
    let cfg = Settings {
        entries: vec![Entry::socks(None, 28080), Entry::socks(Some(p.id), 11080)],
        profiles: vec![p],
        ..Default::default()
    };
    mount(cx, 860., 600., cfg, |w, client, rx, cx| {
        w.click("open-unified", cx);
        assert!(w.try_find("toggle-tunnel").is_none());
        assert!(w.try_find("tun-split").is_none());
        w.click("layout-dashboard", cx);
        assert!(client.view().config.entries.is_empty());
        assert!(!client.view().config.tunnel_enabled && !client.view().config.tunnel_all);
        assert!(w.try_find("global").is_none() && w.try_find("本机监听端口").is_none());
        assert_eq!(w.find("toggle-tunnel").label(), Some("启用"));
        for (button, enabled, all) in [
            ("tun-all", false, true),
            ("toggle-tunnel", true, true),
            ("tun-split", true, false),
            ("toggle-tunnel", false, false),
        ] {
            w.click(button, cx);
            apply(client, &rx, w, cx);
            let view = client.view();
            assert_eq!(view.config.tunnel_enabled, enabled);
            assert_eq!(view.config.tunnel_all, all);
            assert!(view.config.entries.is_empty() && view.socks.is_empty());
            assert_eq!(
                w.find("toggle-tunnel").label(),
                Some(if enabled { "停用" } else { "启用" })
            );
        }
    });
}

#[gpui_kit::test]
fn retry_full_capture_without_restarting_the_tunnel(cx: &mut TestAppContext) {
    let cfg = Settings {
        tunnel_enabled: true,
        tunnel_all: true,
        ..Default::default()
    };
    mount(cx, 860., 600., cfg, |w, client, rx, cx| {
        client.test_tunnel(pagalink_tun::Status::Fallback("全流量检查未通过"));
        w.render_frame(cx);
        assert_eq!(w.find("tun-all").label(), Some("重试全部流量"));
        assert_eq!(w.find("toggle-tunnel").label(), Some("停用"));
        w.click("tun-all", cx);
        assert!(matches!(rx.try_recv(), Ok(Action::RetryTunnel)));
        w.click("tun-split", cx);
        apply(client, &rx, w, cx);
        let v = client.view();
        assert!(v.config.tunnel_enabled && !v.config.tunnel_all);
        assert!(v.config.entries.is_empty() && v.socks.is_empty());
    });
}

#[gpui_kit::test]
fn unified_port_is_prefilled_and_rechecked_on_save(cx: &mut TestAppContext) {
    let p = Profile::demo(false);
    let reserved = Entry::forward(
        p.id,
        28080,
        pagalink_contracts::Target::new("db.test", 443).unwrap(),
    );
    let cfg = Settings {
        profiles: vec![p],
        entries: vec![reserved],
        ..Default::default()
    };
    mount(cx, 1080., 725., cfg, |w, client, rx, cx| {
        client.test_capabilities(pagalink_app_core::Capabilities {
            supports_socks: true,
            supports_tunnel: false,
            supports_service_install: false,
            supports_plugin_upgrade: true,
        });
        w.render_frame(cx);
        let id = client.view().config.entries[1].id;
        let button = |name: &str| SharedString::from(format!("{name}-{id}"));
        assert!(w.try_find("global").is_none() && w.try_find(button("del")).is_none());
        assert_eq!(w.find(button("switch")).label(), Some("启用"));
        w.click(button("edit"), cx);
        w.click("back-map", cx);
        w.click(button("edit"), cx);
        let suggested = w
            .find("本机监听端口")
            .value()
            .unwrap()
            .parse::<u16>()
            .unwrap();
        assert!(suggested >= 28081);
        let held = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, suggested)).unwrap();
        w.click("save-map", cx);
        apply(client, &rx, w, cx);
        let view = client.view();
        let entry = &view.config.entries[1];
        assert!(entry.port > suggested);
        assert!(!entry.enabled && entry.kind.profile().is_none());
        assert_eq!(view.config.entries[0].port, 28080);
        drop(held);
        w.click(button("switch"), cx);
        apply(client, &rx, w, cx);
        assert!(client.view().config.entries[1].enabled);
        assert!(w.try_find(button("del")).is_none());
        w.click(button("edit"), cx);
        w.click("save-map", cx);
        apply(client, &rx, w, cx);
        assert!(client.view().config.entries[1].enabled);
        assert_eq!(client.view().config.entries.len(), 2);
    });
}

#[gpui_kit::test]
fn saved_routes_are_editable_and_removable_on_the_offline_vpn_only(cx: &mut TestAppContext) {
    let mut cfg = Settings::default();
    let [id, other] = crate::desktop::demo(&mut cfg);
    cfg.profiles[0].protocol = Protocol::EasyConnect;
    cfg.profiles[0].gateway = "https://vpn.test".into();
    let key = Uuid::new_v4();
    cfg.rules.push(Rule {
        id: key,
        profile: id,
        kind: RuleKind::Explicit,
        port: None,
        pattern: Pattern::parse("*.office.test").unwrap(),
    });
    let edit = SharedString::from(format!("edit-rule-{key}"));
    let delete = SharedString::from(format!("delete{key}"));
    mount(cx, 1080., 725., cfg, |w, client, rx, cx| {
        w.click("route", cx);
        assert!(w.try_find(edit.clone()).is_none() && w.try_find(delete.clone()).is_none());
        w.click("layout-dashboard", cx);
        w.click(SharedString::from(format!("go{other}")), cx);
        assert!(w.try_find(edit.clone()).is_none());
        w.click("layout-dashboard", cx);
        w.click(SharedString::from(format!("go{id}")), cx);
        assert_eq!(
            w.find(SharedString::from(format!("add-rule{id}"))).label(),
            Some("添加路由")
        );
        assert!(w.try_find("forward").is_none());
        w.click(edit.clone(), cx);
        assert_eq!(w.find("域名、IP 地址或网段").value(), Some("*.office.test"));
        w.click("限定端口（可选）", cx);
        w.input("443", cx);
        w.click("save-rule", cx);
        apply(client, &rx, w, cx);
        let view = client.view();
        assert!(view.sessions.is_empty());
        assert_eq!(view.config.rules.len(), 1);
        assert_eq!(view.config.rules[0].port, Some(443));
        assert_eq!(w.find(delete.clone()).label(), Some("移除"));
        w.click(delete, cx);
        apply(client, &rx, w, cx);
        assert!(client.view().config.rules.is_empty() && w.try_find(edit).is_none());
    });
}

#[gpui_kit::test]
fn fixed_mapping_requires_separate_opt_in_and_global_block_is_sticky(cx: &mut TestAppContext) {
    let mut config = Settings::default();
    let [a, _] = crate::desktop::demo(&mut config);
    mount(cx, 1080., 725., config, |w, client, rx, cx| {
        w.click(SharedString::from(format!("go{a}")), cx);
        w.click(SharedString::from(format!("add-rule{a}")), cx);
        w.click("forward", cx);
        w.click("save-map", cx);
        expect_problem(w, cx, "本机监听端口", "请输入 1–65535 之间的整数端口");
        w.click("本机监听端口", cx);
        w.input("15432", cx);
        w.click("save-map", cx);
        expect_problem(
            w,
            cx,
            "目标地址与端口",
            "请输入域名或 IPv4 和端口，例如 db.corp.test:5432",
        );
        w.click("目标地址与端口", cx);
        w.input("db.corp.test:5432", cx);
        w.click("save-map", cx);
        apply(client, &rx, w, cx);
        let cfg = client.view();
        let index = cfg
            .config
            .entries
            .iter()
            .position(|e| e.kind.profile() == Some(a))
            .unwrap();
        let entry = &cfg.config.entries[index];
        assert!(!entry.enabled);
        assert_eq!(entry.kind.profile(), Some(a));
        let switch = SharedString::from(format!("switch-{}", entry.id));
        w.click(switch.clone(), cx);
        apply(client, &rx, w, cx);
        assert!(client.view().config.entries[index].enabled);
        w.click("prefs", cx);
        w.click("pref1", cx);
        apply(client, &rx, w, cx);
        assert!(client.view().config.forbid_forward);
        assert!(!client.view().config.entries[index].enabled);
        w.click("layout-dashboard", cx);
        w.click(SharedString::from(format!("go{a}")), cx);
        w.click(switch, cx);
        assert!(rx.is_empty());
        w.click(SharedString::from(format!("del-{}", entry.id)), cx);
        apply(client, &rx, w, cx);
        assert_eq!(client.view().config.entries.len(), 0);
    });
}

#[test]
fn idle_countdown_rounds_up_and_handles_long_intervals_without_wrapping() {
    use super::profiles::idle_countdown;
    use std::time::Duration;

    assert_eq!(idle_countdown(Duration::ZERO), None);
    for (left, expected) in [
        (Duration::from_nanos(1), "00:01"),
        (Duration::from_millis(59_001), "01:00"),
        (Duration::from_secs(120), "02:00"),
        (Duration::from_secs(3599), "59:59"),
        (Duration::from_millis(3_599_001), "01:00:00"),
        (Duration::from_secs(65_535 * 60), "1092:15:00"),
    ] {
        assert_eq!(idle_countdown(left).as_deref(), Some(expected));
    }
}

#[gpui_kit::test]
fn idle_interval_accepts_only_positive_whole_minutes(cx: &mut TestAppContext) {
    const FIELD: &str = "保活间隔（分钟）";
    let p = Profile {
        protocol: Protocol::EasyConnect,
        gateway: "https://vpn.example".into(),
        username: "tester".into(),
        ..Profile::demo(false)
    };
    let id = p.id;
    let cfg = Settings {
        profiles: vec![p.clone()],
        idle_targets: [(
            id,
            pagalink_contracts::Target::new("app.example", 443)
                .unwrap()
                .into(),
        )]
        .into(),
        ..Default::default()
    };
    let (client, rx, window) = open_dashboard(cx, 860., 690., cfg);
    cx.update_window(window, |_, w, cx| {
        w.render_frame(cx);
        w.click(SharedString::from(format!("go{id}")), cx);
        w.click("edit", cx);
        assert_eq!(w.find(FIELD).value(), Some("2"));
        for value in ["", "0", "-1", "0.5", "1.5", "1e2", "3分钟", "65536"] {
            w.click(FIELD, cx);
            select_all(w, cx);
            if value.is_empty() {
                w.press("backspace", cx);
            } else {
                w.input(value, cx);
            }
            w.click("save-edit", cx);
            expect_problem(w, cx, FIELD, "请输入 1–65535 之间的正整数");
            assert!(rx.is_empty());
        }
        select_all(w, cx);
        w.input("1", cx);
        w.press("enter", cx);
    })
    .unwrap();
    cx.update_window(window, |_, w, cx| {
        apply(&client, &rx, w, cx);
        let saved = &client.view().config;
        assert_eq!(saved.idle_targets[&id].interval_minutes.get(), 1);
        assert_eq!(saved.profiles[0], p);
        w.click("edit", cx);
        assert_eq!(w.find(FIELD).value(), Some("1"));
    })
    .unwrap();
}

#[gpui_kit::test]
fn per_vpn_idle_check_requires_explicit_target_and_can_be_disabled(cx: &mut TestAppContext) {
    const FIELD: &str = "获准的保活目标（IP 或域名，需带端口）";
    const PERIOD: &str = "保活间隔（分钟）";
    mount(cx, 1080., 990., Settings::default(), |w, client, rx, cx| {
        w.click("first", cx);
        for (protocol, value, minutes) in [
            ("aTrust", "App.Example:8443", "5"),
            ("EasyConnect", "192.0.2.22:443", "2"),
        ] {
            if protocol == "EasyConnect" {
                w.click("layout-dashboard", cx);
                w.click("add", cx);
                w.click(protocol, cx);
            }
            w.click("VPN 名称", cx);
            w.input(protocol, cx);
            w.click("网关地址", cx);
            w.input("https://vpn.example", cx);
            assert!(w.try_find(FIELD).is_none());
            assert!(w.try_find(PERIOD).is_none());
            w.click("idle-enabled", cx);
            assert_eq!(w.find(PERIOD).value(), Some("2"));
            w.click("save-edit", cx);
            expect_problem(
                w,
                cx,
                FIELD,
                "请填写单个 IP:端口 或 域名:端口，端口范围为 1–65535",
            );
            assert!(rx.is_empty());
            w.input("127.0.0.1:8888", cx);
            w.click("save-edit", cx);
            expect_problem(
                w,
                cx,
                FIELD,
                "请使用获准的远程服务地址，不能使用本机或登录网关",
            );
            select_all(w, cx);
            w.input(value, cx);
            if minutes != "2" {
                w.click(PERIOD, cx);
                select_all(w, cx);
                w.input(minutes, cx);
            }
            w.click("save-edit", cx);
            apply(client, &rx, w, cx);
            let cfg = &client.view().config;
            let id = cfg.profiles.last().unwrap().id;
            assert_eq!(
                cfg.idle_targets[&id].target.to_string(),
                value.to_ascii_lowercase()
            );
            assert_eq!(cfg.idle_targets[&id].interval_minutes.to_string(), minutes);
            assert_eq!(cfg.idle_targets.len(), cfg.profiles.len());
            assert!(cfg.manual_routes(id).is_empty());
            w.click("edit", cx);
            assert_eq!(w.find(FIELD).value(), Some(value.to_lowercase().as_str()));
            assert_eq!(w.find(PERIOD).value(), Some(minutes));
            w.click("cancel-edit", cx);
        }
        w.click("edit", cx);
        w.click("idle-enabled", cx);
        assert!(w.try_find(FIELD).is_none());
        assert!(w.try_find(PERIOD).is_none());
        w.click("save-edit", cx);
        apply(client, &rx, w, cx);
        let cfg = &client.view().config;
        assert_eq!(cfg.idle_targets.len(), 1);
        assert_eq!(
            cfg.idle_targets[&cfg.profiles[0].id].interval_minutes.get(),
            5
        );

        // Deletion validates the updated settings in the UI before sending
        // them to the backend. No dangling target may reach that validation.
        w.click("edit", cx);
        w.click("idle-enabled", cx);
        w.click(FIELD, cx);
        w.input("192.0.2.22:443", cx);
        w.click("save-edit", cx);
        apply(client, &rx, w, cx);
        assert_eq!(client.view().config.idle_targets.len(), 2);
        w.click("remove-profile", cx);
        w.click("delete", cx);
        apply(client, &rx, w, cx);
        assert_eq!(client.view().config.idle_targets, cfg.idle_targets);
        assert_eq!(client.view().config.profiles.len(), 1);
    });
}

#[gpui_kit::test]
fn atrust_edit_preserves_device_for_renames_and_rotates_it_for_other_gateways(
    cx: &mut TestAppContext,
) {
    mount(cx, 1080., 820., Settings::default(), |w, client, rx, cx| {
        w.click("first", cx);
        w.click("VPN 名称", cx);
        w.input("first project", cx);
        w.click("网关地址", cx);
        w.input("https://vpn.example", cx);
        w.click("skip-node-certificate-check", cx);
        w.click("save-edit", cx);
        apply(client, &rx, w, cx);
        let original = client.view().config.profiles[0].clone();
        let terminal = original.device_id.unwrap();
        assert!(original.skip_node_certificate_check);
        assert_ne!(terminal, original.id);

        for (field, value, same_device) in [
            ("VPN 名称", "renamed", true),
            ("网关地址", "https://VPN.example:443/", true),
            ("网关地址", "https://other.example", false),
        ] {
            w.click("edit", cx);
            w.click(field, cx);
            select_all(w, cx);
            w.input(value, cx);
            w.click("save-edit", cx);
            apply(client, &rx, w, cx);
            let v = client.view();
            let edited = &v.config.profiles[0];
            assert_eq!(edited.id, original.id);
            assert_eq!(edited.alias, "renamed");
            assert_eq!(edited.device_id.unwrap() == terminal, same_device);
            assert_eq!(edited.skip_node_certificate_check, same_device);
        }
        for enabled in [true, false] {
            w.click("edit", cx);
            w.click("skip-node-certificate-check", cx);
            w.click("save-edit", cx);
            apply(client, &rx, w, cx);
            assert_eq!(
                client.view().config.profiles[0].skip_node_certificate_check,
                enabled
            );
        }
    });
}

#[gpui_kit::test]
fn changing_login_identity_retains_rules_only_after_explicit_review(cx: &mut TestAppContext) {
    let mut p = Profile::demo(false);
    p.protocol = Protocol::ATrust;
    p.gateway = "vpn.example".into();
    p.username = "tester".into();
    let id = p.id;
    let rule = Rule {
        id: Uuid::new_v4(),
        profile: id,
        kind: RuleKind::Explicit,
        pattern: Pattern::parse("db.corp.test").unwrap(),
        port: Some(5432),
    };
    let config = Settings {
        profiles: vec![p],
        rules: vec![rule.clone()],
        ..Default::default()
    };
    mount(cx, 1080., 880., config, |w, client, rx, cx| {
        w.click(SharedString::from(format!("go{id}")), cx);
        w.click("edit", cx);
        assert_eq!(w.find("网关地址").value(), Some("https://vpn.example"));
        w.click("EasyConnect", cx);
        w.click("save-edit", cx);
        assert!(rx.is_empty());
        // A further change invalidates the pending confirmation.
        w.click("网关地址", cx);
        select_all(w, cx);
        w.input("https://updated.example", cx);
        w.click("save-edit", cx);
        assert!(rx.is_empty());
        w.click("save-edit", cx);
        apply(client, &rx, w, cx);
        let view = client.view();
        assert_eq!(view.config.profiles[0].protocol, Protocol::EasyConnect);
        assert_eq!(view.config.rules, vec![rule]);
    });
}

#[gpui_kit::test]
fn login_method_preview_is_scoped_to_one_page_and_never_starts_a_login(cx: &mut TestAppContext) {
    let mut config = Settings::default();
    let [a, b] = crate::desktop::demo(&mut config);
    for (index, p) in config.profiles.iter_mut().enumerate() {
        p.protocol = if index == 0 {
            Protocol::ATrust
        } else {
            Protocol::EasyConnect
        };
        p.gateway = format!("https://gateway-{index}.test");
        p.username = "alex.z".into();
    }
    mount(cx, 860., 600., config, |w, client, rx, cx| {
        let open = |id| SharedString::from(format!("go{id}"));
        let lookup = |w: &mut Window, cx: &mut App| {
            w.click("login-methods", cx);
            let Action::CheckGateway {
                profile,
                version,
                approved: None,
                reply,
            } = rx.try_recv().unwrap()
            else {
                panic!("the preview must not start a login")
            };
            assert_eq!((profile, version), (a, client.view().version));
            assert!(w.find("close-methods").visible());
            assert_eq!(w.find("close-methods").label(), Some("取消查询"));
            reply
        };
        w.click(open(a), cx);
        assert!(rx.is_empty() && w.find("login-methods").visible());
        let reply = lookup(w, cx);
        w.click("close-methods", cx);
        assert!(reply.is_closed());
        let reply = lookup(w, cx);
        w.click("layout-dashboard", cx);
        w.click(open(b), cx);
        assert!(reply.is_closed() && w.try_find("login-methods").is_none());
        assert_eq!(w.find("check-gateway").label(), Some("检查网关"));
        w.click("check-gateway", cx);
        let Action::CheckGateway {
            profile,
            version,
            approved: None,
            reply,
        } = rx.try_recv().unwrap()
        else {
            panic!("gateway check must never submit credentials");
        };
        assert_eq!((profile, version), (b, client.view().version));
        assert_eq!(w.find("close-methods").label(), Some("取消查询"));
        reply
            .try_send(Ok(GatewayInfo::PasswordSetup { captcha: true }))
            .unwrap();
        w.render_frame(cx);
        assert_eq!(w.find("close-methods").label(), Some("收起检查结果"));
        assert!(rx.is_empty() && client.view().sessions.is_empty());
        w.click("layout-dashboard", cx);
        assert!(reply.is_closed());
        w.click(open(a), cx);
        let reply = lookup(w, cx);
        reply
            .try_send(Ok(GatewayInfo::LoginMethods(LoginMethods {
                passwords: vec![LoginRealm {
                    name: "员工统一认证".into(),
                    domain: "internal-staff".into(),
                }],
                other: vec!["外部专用入口".into()],
            })))
            .unwrap();
        w.render_frame(cx);
        assert_eq!(w.find("close-methods").label(), Some("收起登录方式"));
        let report = client.view().report();
        assert!(!report.contains("internal-staff") && !report.contains("外部专用入口"));
        w.click("close-methods", cx);
        let reply = lookup(w, cx);
        let mut config = client.view().copy_config();
        config.profiles[0].gateway = "https://changed.example".into();
        client.apply_test_save(0, config);
        w.render_frame(cx);
        assert!(reply.is_closed() && w.find("login-methods").visible());
        assert!(rx.is_empty() && client.view().sessions.is_empty());
    });
}

#[gpui_kit::test]
fn gateway_certificate_requires_review_and_is_revocable_without_a_login(cx: &mut TestAppContext) {
    use pagalink_contracts::GatewayCertificate;
    let mut config = Settings::default();
    let [a, b] = crate::desktop::demo(&mut config);
    for p in &mut config.profiles {
        p.protocol = Protocol::EasyConnect;
        p.gateway = "https://192.0.2.123:4430".into();
        p.username = "test".into();
    }
    let offered = GatewayCertificate {
        profile: a,
        protocol: Protocol::EasyConnect,
        target: config.profiles[0].https_endpoint().unwrap(),
        sha256: [0xab; 32],
        not_after: now() + 3600,
        name_matches: false,
    };
    let entries = config.entries.clone();
    mount(cx, 860., 600., config, |w, client, rx, cx| {
        let open = |id| SharedString::from(format!("go{id}"));
        let check = |cert: GatewayCertificate, w: &mut Window, cx: &mut App| {
            w.click("check-gateway", cx);
            let Action::CheckGateway {
                profile,
                version,
                approved: None,
                reply,
            } = rx.try_recv().unwrap()
            else {
                panic!()
            };
            assert_eq!((profile, version), (a, client.view().version));
            reply.try_send(Ok(GatewayInfo::Untrusted(cert))).unwrap();
            w.render_frame(cx);
            assert!(w.try_find("trust-certificate").is_none());
        };
        w.click(open(a), cx);
        check(
            GatewayCertificate {
                profile: b,
                ..offered.clone()
            },
            w,
            cx,
        );
        assert!(w.try_find("certificate-ack").is_none());
        w.click("close-methods", cx);
        check(
            GatewayCertificate {
                not_after: now() - 1,
                ..offered.clone()
            },
            w,
            cx,
        );
        assert!(w.try_find("certificate-ack").is_none());
        w.click("close-methods", cx);
        check(offered.clone(), w, cx);
        assert!(w.find("certificate-ack").visible());
        w.click("certificate-ack", cx);
        assert!(w.find("trust-certificate").visible());
        assert!(rx.is_empty());
        w.click("close-methods", cx);
        check(offered.clone(), w, cx);
        w.click("certificate-ack", cx);
        client.apply_test_save(0, client.view().copy_config());
        w.render_frame(cx);
        assert!(w.try_find("trust-certificate").is_none());
        check(offered.clone(), w, cx);
        w.click("certificate-ack", cx);
        w.click("trust-certificate", cx);
        apply(client, &rx, w, cx);
        let v = client.view();
        assert_eq!(v.config.profiles[0].certificate.as_ref(), Some(&offered));
        assert!(v.config.profiles[1].certificate.is_none());
        assert_eq!(v.config.entries, entries);
        assert!(rx.is_empty() && v.sessions.is_empty());
        assert!(!v.report().contains("AB:AB") && !v.report().contains("192.0.2.123"));
        assert!(w.find("certificate-details").visible());
        w.click("edit", cx);
        w.click("VPN 名称", cx);
        w.input("2", cx);
        let save_after_scroll = |w: &mut Window, cx: &mut App| {
            w.scroll(
                "网关地址",
                gpui_kit::ScrollDelta::Pixels(gpui_kit::point(px(0.), px(-640.))),
                cx,
            );
            w.simulate_next_frame(cx);
            w.render_frame(cx);
            w.click("save-edit", cx);
        };
        save_after_scroll(w, cx);
        apply(client, &rx, w, cx);
        assert_eq!(
            client.view().config.profiles[0].certificate.as_ref(),
            Some(&offered)
        );
        w.click("certificate-details", cx);
        w.click("forget-certificate", cx);
        apply(client, &rx, w, cx);
        assert!(client.view().config.profiles[0].certificate.is_none());
        assert!(w.try_find("certificate-details").is_none());
        assert!(rx.is_empty() && client.view().sessions.is_empty());
        check(offered.clone(), w, cx);
        w.click("certificate-ack", cx);
        w.click("trust-certificate", cx);
        apply(client, &rx, w, cx);
        w.click("edit", cx);
        w.click("aTrust", cx);
        save_after_scroll(w, cx);
        apply(client, &rx, w, cx);
        assert!(client.view().config.profiles[0].certificate.is_none());
    });
}

#[gpui_kit::test]
fn certificate_dialog_continues_only_the_displayed_login_and_resets_each_time(
    cx: &mut TestAppContext,
) {
    use crate::backend::CertificateDecision;
    use pagalink_contracts::GatewayCertificate;
    let mut cfg = Settings::default();
    let [a, b] = crate::desktop::demo(&mut cfg);
    for p in &mut cfg.profiles {
        p.protocol = if p.id == a {
            Protocol::EasyConnect
        } else {
            Protocol::ATrust
        };
        p.gateway = "https://192.0.2.123:4430".into();
        p.username = "test".into();
    }
    mount(cx, 860., 600., cfg, |w, client, rx, cx| {
        let prompt = |profile, generation| {
            let v = client.view();
            let p = v.config.profiles.iter().find(|p| p.id == profile).unwrap();
            let id = SessionId {
                profile,
                generation,
                boot: a,
            };
            let cert = GatewayCertificate {
                profile,
                protocol: p.protocol,
                target: p.https_endpoint().unwrap(),
                sha256: [generation as u8; 32],
                not_after: now() + 3600,
                name_matches: profile == b,
            };
            let question = Uuid::new_v4();
            client.test_status(ProfileStatus {
                phase: Phase::Waiting,
                challenge: Some(Arc::new(Challenge {
                    id: question,
                    kind: ChallengeKind::Certificate(cert.clone()),
                    expires_at: now() + 120,
                    image: vec![],
                })),
                ..empty_status(id)
            });
            (id, question, cert)
        };
        let finish = |profile| {
            let mut state = client.view().sessions[&profile].clone();
            state.phase = Phase::Offline;
            state.challenge = None;
            client.test_status(state);
        };
        let check = |(id, q, cert): &(SessionId, Uuid, GatewayCertificate), expected| {
            let Action::Certificate {
                session,
                question,
                sha256,
                version,
                decision,
            } = rx.try_recv().unwrap()
            else {
                panic!("expected certificate decision")
            };
            assert_eq!((session, question, sha256), (*id, *q, cert.sha256));
            assert_eq!(version, client.view().version);
            assert_eq!(decision, expected);
            assert!(rx.is_empty());
        };
        w.click("all-on", cx);
        assert!(w.find("confirm-batch").visible() && rx.is_empty());
        let incoming = prompt(b, 1);
        w.render_frame(cx);
        assert!(w.try_find("confirm-batch").is_none());
        w.press("escape", cx);
        check(&incoming, CertificateDecision::Cancel);
        finish(b);
        w.render_frame(cx);
        assert!(w.try_find("confirm-batch").is_none());
        w.click(SharedString::from(format!("go{a}")), cx);
        w.click("connect", cx);
        w.click("login-password", cx);
        w.input("test-only", cx);
        w.click("login", cx);
        assert!(matches!(rx.try_recv(), Ok(Action::Start { profile, .. }) if profile == a));
        let first = prompt(a, 1);
        w.render_frame(cx);
        assert!(w.find("continue-certificate").visible());
        assert!(w.find("cancel-certificate").visible());
        assert!(w.try_find("answer").is_none() && w.try_find("login-password").is_none());
        w.click("edit", cx);
        assert!(w.try_find("save-edit").is_none() && rx.is_empty());
        w.click("continue-certificate", cx);
        w.click("continue-certificate", cx);
        check(&first, CertificateDecision::Once);
        finish(a);
        w.render_frame(cx);
        assert!(w.try_find("continue-certificate").is_none());
        let second = prompt(a, 3);
        w.render_frame(cx);
        w.click("remember-certificate", cx);
        let queued = prompt(b, 2);
        w.render_frame(cx);
        assert!(rx.is_empty());
        w.click("continue-certificate", cx);
        check(&second, CertificateDecision::Remember);
        let mut config = client.view().copy_config();
        config.profiles[0].certificate = Some(second.2);
        client.apply_test_save(0, config);
        finish(a);
        w.render_frame(cx);
        w.click("continue-certificate", cx);
        check(&queued, CertificateDecision::Once);
        let escape = prompt(b, 4);
        w.render_frame(cx);
        w.click("remember-certificate", cx);
        w.press("escape", cx);
        check(&escape, CertificateDecision::Cancel);
        let cancel = prompt(b, 5);
        w.render_frame(cx);
        w.click("cancel-certificate", cx);
        check(&cancel, CertificateDecision::Cancel);
        finish(b);
        w.render_frame(cx);
        assert!(w.try_find("continue-certificate").is_none());
        assert!(w.find("certificate-details").visible());

        // A batch can advance to A's password form while B awaits consent.
        w.click("connect", cx);
        w.click("login-password", cx);
        w.input("first-", cx);
        let other = prompt(b, 6);
        w.render_frame(cx);
        w.click("remember-certificate", cx);
        w.click("continue-certificate", cx);
        check(&other, CertificateDecision::Remember);
        let mut config = client.view().copy_config();
        config.profiles[1].certificate = Some(other.2);
        client.apply_test_save(1, config);
        finish(b);
        w.render_frame(cx);
        w.input("part", cx);
        w.click("login", cx);
        assert!(matches!(rx.try_recv(), Ok(Action::Start {
            profile, password: Some(input), ..
        }) if profile == a && input.version == 2 && input.password.matches(b"first-part")));
    });
}

#[gpui_kit::test]
fn expired_node_dialog_follows_the_live_session_and_is_revocable(cx: &mut TestAppContext) {
    use crate::backend::CertificateDecision;
    use pagalink_contracts::NodeCertificate;
    use pagalink_core::NodeQuestion;

    let mut cfg = Settings::default();
    let [id, _] = crate::desktop::demo(&mut cfg);
    let p = &mut cfg.profiles[0];
    p.protocol = Protocol::ATrust;
    p.gateway = "https://gateway.test".into();
    p.username = "test".into();
    let live = SessionId {
        profile: id,
        generation: 1,
        boot: Uuid::new_v4(),
    };
    let cert = NodeCertificate {
        profile: id,
        gateway: p.https_endpoint().unwrap(),
        endpoint: "data.test:441".into(),
        sha256: [3; 32],
        chain_sha256: [4; 32],
        expired_at: now() - 500,
        name_matches: false,
    };
    mount(cx, 860., 600., cfg, |w, client, rx, cx| {
        let mut state = ProfileStatus {
            phase: Phase::Ready,
            authenticated: true,
            ..empty_status(live)
        };
        client.test_status(state.clone());
        let prompt = |session, expires_at| {
            let id = Uuid::new_v4();
            client.test_node_question(Some(NodeQuestion {
                session,
                id,
                cert: cert.clone(),
                expires_at,
            }));
            id
        };
        let check = |id, expected| {
            let Action::NodeCertificate {
                session,
                question,
                sha256,
                version,
                decision,
            } = rx.try_recv().unwrap()
            else {
                panic!("expected a node certificate decision")
            };
            assert_eq!((session, question, sha256), (live, id, cert.sha256));
            assert_eq!(version, client.view().version);
            assert_eq!(decision, expected);
            assert!(rx.is_empty());
        };
        prompt(
            SessionId {
                generation: 2,
                ..live
            },
            now() + 120,
        );
        w.render_frame(cx);
        assert!(w.try_find("continue-certificate").is_none());
        prompt(live, now() - 1);
        w.render_frame(cx);
        assert!(w.try_find("continue-certificate").is_none());
        let a = prompt(live, now() + 120);
        w.render_frame(cx);
        assert!(w.find("continue-certificate").visible());
        assert!(w.find("copy-node-certificate").visible());
        w.click("remember-certificate", cx);
        w.press("escape", cx);
        check(a, CertificateDecision::Cancel);
        let b = prompt(live, now() + 120);
        w.render_frame(cx);
        w.click("continue-certificate", cx);
        w.click("continue-certificate", cx);
        check(b, CertificateDecision::Once);
        let c = prompt(live, now() + 120);
        w.render_frame(cx);
        w.click("remember-certificate", cx);
        w.click("continue-certificate", cx);
        check(c, CertificateDecision::Remember);
        client.test_node_question(None);
        let mut config = client.view().copy_config();
        cert.remember(&mut config.profiles[0].node_certificates);
        client.apply_test_save(0, config);
        state.phase = Phase::Offline;
        client.test_status(state);
        w.render_frame(cx);
        w.click(SharedString::from(format!("go{id}")), cx);
        w.click("node-details", cx);
        w.click("forget-node-0", cx);
        apply(client, &rx, w, cx);
        assert!(
            client.view().config.profiles[0]
                .node_certificates
                .is_empty()
        );
        assert!(w.try_find("node-details").is_none());
    });
}

#[gpui_kit::test]
fn ordered_clicks_are_manual_scaled_and_bound_to_the_current_image(cx: &mut TestAppContext) {
    let mut config = Settings::default();
    let [a, b] = crate::desktop::demo(&mut config);
    for (i, profile) in config.profiles.iter_mut().enumerate() {
        profile.protocol = if i == 0 {
            Protocol::ATrust
        } else {
            Protocol::EasyConnect
        };
        profile.username = "alex.z".into();
        profile.gateway = format!("https://gateway-{i}.test");
    }
    mount(cx, 860., 600., config, |w, client, rx, cx| {
        let prompt = |profile, kind, image, ttl| {
            let id = SessionId {
                profile,
                generation: 1,
                boot: a,
            };
            let q = Challenge {
                id: Uuid::new_v4(),
                kind,
                expires_at: now() + ttl,
                image,
            };
            let question = q.id;
            client.test_status(ProfileStatus {
                phase: Phase::Waiting,
                challenge: Some(Arc::new(q)),
                ..empty_status(id)
            });
            (id, question)
        };
        let create = || prompt(a, ChallengeKind::Captcha, super::captcha::test_image(), 120);
        create();
        w.click(SharedString::from(format!("go{a}")), cx);
        let click = |w: &mut Window, cx: &mut App, x: f32, y: f32| {
            let size = w.find("captcha-image").bounds().size;
            w.click_at(
                "captcha-image",
                gpui_kit::point(size.width * x, size.height * y),
                cx,
            );
        };
        assert!(w.find("captcha-image").visible() && w.find("answer").visible());
        assert!(w.try_find("captcha-report-link").is_none());
        w.click("answer", cx);
        assert!(rx.is_empty());
        click(w, cx, 0.1, 0.2);
        w.click("captcha-clear", cx);
        w.click("answer", cx);
        assert!(rx.is_empty());
        click(w, cx, 0.3, 0.6);
        let (session, question) = create();
        w.render_frame(cx);
        w.click("answer", cx);
        assert!(rx.is_empty(), "a replacement image must clear points");
        click(w, cx, 0.25, 0.2);
        click(w, cx, 0.4, 0.4);
        w.click("captcha-undo", cx);
        click(w, cx, 0.75, 0.8);
        click(w, cx, 0.5, 0.6);
        assert!(rx.is_empty(), "selection must not submit automatically");
        w.click("answer", cx);
        let Action::Answer(s, q, answer) = rx.try_recv().unwrap() else {
            panic!()
        };
        assert_eq!((s, q), (session, question));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(answer.expose()).unwrap(),
            serde_json::json!({"width":320,"height":250,"coordinates":[[80,50],[240,200],[160,150]]})
        );
        assert!(w.try_find("answer").is_none() && rx.is_empty());
        assert!(!client.view().report().contains("coordinates"));
        create();
        w.render_frame(cx);
        click(w, cx, 0.6, 0.6);
        w.click("captcha-mode", cx);
        assert!(w.try_find("captcha-image").is_none());
        w.click("captcha-mode", cx);
        w.click("answer", cx);
        assert!(rx.is_empty());
        w.click("captcha-mode", cx);
        w.click("图形验证码", cx);
        w.input("XYZ", cx);
        assert!(w.try_find("captcha-report-link").is_none());
        assert_eq!(w.find("图形验证码").value(), Some("XYZ"));
        w.click("answer", cx);
        assert!(matches!(rx.try_recv(),Ok(Action::Answer(_,_,answer)) if answer.matches(b"XYZ")));
        // Build 54 plugins can only attach the address via their typed reply.
        let (session, question) = prompt(
            a,
            ChallengeKind::ATrustCaptcha,
            super::captcha::test_image(),
            120,
        );
        w.render_frame(cx);
        assert!(w.try_find("captcha-report-link").is_none());
        w.click("captcha-mode", cx);
        w.click("图形验证码", cx);
        w.input("ABC", cx);
        assert!(w.try_find("captcha-report-link").is_none());
        assert!(rx.is_empty());
        w.click("answer", cx);
        assert!(
            matches!(rx.try_recv(),Ok(Action::ATrustCaptchaWithLink(s,q,answer))
            if (s,q)==(session,question) && answer.matches(b"ABC"))
        );
        prompt(a, ChallengeKind::Captcha, vec![0; 5], 120);
        w.render_frame(cx);
        assert!(w.try_find("captcha-image").is_none() && w.try_find("answer").is_none());
        prompt(a, ChallengeKind::Captcha, super::captcha::test_image(), 0);
        w.render_frame(cx);
        assert!(w.try_find("captcha-image").is_none() && w.try_find("answer").is_none());
        prompt(b, ChallengeKind::Captcha, super::captcha::test_image(), 120);
        w.click("layout-dashboard", cx);
        w.click(SharedString::from(format!("go{b}")), cx);
        assert!(w.try_find("captcha-mode").is_none());
        assert!(w.try_find("captcha-report-link").is_none());
        w.click("图形验证码", cx);
        w.input("ABCD", cx);
        assert_eq!(w.find("图形验证码").value(), Some("ABCD"));
        w.click("answer", cx);
        assert!(
            matches!(rx.try_recv(),Ok(Action::Answer(s,_,answer)) if s.profile==b && answer.matches(b"ABCD"))
        );
        assert!(rx.is_empty());
    });
}

#[gpui_kit::test]
fn atrust_terminal_details_are_log_only_and_sms_confirmation_is_explicit(cx: &mut TestAppContext) {
    let p = Profile {
        protocol: Protocol::ATrust,
        gateway: "https://vpn.example".into(),
        username: "employee".into(),
        ..Profile::demo(false)
    };
    let id = p.id;
    let config = Settings {
        profiles: vec![p],
        ..Default::default()
    };
    mount(cx, 860., 600., config, |w, client, rx, cx| {
        let mut status = ready_status(id, 1, vec![]);
        status.phase = Phase::Waiting;
        status.authenticated = false;
        status.snapshot = None;
        let dispatch = |ttl| {
            Arc::new(Challenge {
                id: Uuid::new_v4(),
                kind: ChallengeKind::ATrustSmsDispatch,
                expires_at: now() + ttl,
                image: vec![],
            })
        };
        status.challenge = Some(dispatch(120));
        client.test_status(status.clone());
        w.click(SharedString::from(format!("go{id}")), cx);
        assert!(w.find("copy-terminal").visible());
        assert!(w.find("request-sms").visible() && w.try_find("answer").is_none());
        assert!(w.try_find("terminal-details").is_none());
        assert!(rx.is_empty(), "viewing status must not contact a gateway");
        w.click("request-sms", cx);
        let Action::Answer(session, question, answer) = rx.try_recv().unwrap() else {
            panic!()
        };
        assert_eq!(session, status.id);
        assert_eq!(question, status.challenge.as_ref().unwrap().id);
        assert!(answer.matches(SEND_ATRUST_SMS.as_bytes()));
        w.render_frame(cx);
        assert!(w.try_find("request-sms").is_none());
        w.click("layout-dashboard", cx);
        w.click(SharedString::from(format!("go{id}")), cx);
        assert!(w.try_find("request-sms").is_none() && rx.is_empty());
        status.challenge = Some(dispatch(0));
        client.test_status(status.clone());
        w.render_frame(cx);
        assert!(w.try_find("request-sms").is_none() && rx.is_empty());
        status.id.generation += 1;
        status.challenge = Some(dispatch(120));
        client.test_status(status.clone());
        w.render_frame(cx);
        assert!(w.find("request-sms").visible() && rx.is_empty());
        for report_link in [false, true] {
            let kind = ChallengeKind::ATrustBind { report_link };
            let question = Uuid::new_v4();
            status.challenge = Some(Arc::new(Challenge {
                id: question,
                kind: kind.clone(),
                expires_at: now() + 120,
                image: vec![],
            }));
            client.test_status(status.clone());
            w.render_frame(cx);
            assert!(w.find("bind-terminal").visible() && rx.is_empty());
            assert_eq!(client.view().phase_label(id), "等待绑定授信终端");
            assert!(w.try_find("request-sms").is_none() && w.try_find("answer").is_none());
            w.click("bind-terminal", cx);
            let Action::Answer(s, q, answer) = rx.try_recv().unwrap() else {
                panic!()
            };
            assert_eq!((s, q), (status.id, question));
            assert!(answer.matches(kind.confirmation().unwrap().as_bytes()));
            assert!(!answer.matches(SEND_ATRUST_SMS.as_bytes()));
            w.render_frame(cx);
            assert!(w.try_find("bind-terminal").is_none() && rx.is_empty());
        }
        status.challenge = Some(Arc::new(Challenge {
            id: Uuid::new_v4(),
            kind: ChallengeKind::ATrustBind { report_link: true },
            expires_at: now(),
            image: vec![],
        }));
        client.test_status(status);
        w.render_frame(cx);
        assert!(w.try_find("bind-terminal").is_none() && rx.is_empty());
    });
}

#[gpui_kit::test]
fn terminal_replacement_is_explicit_scoped_and_cancelable(cx: &mut TestAppContext) {
    let p = Profile {
        protocol: Protocol::ATrust,
        gateway: "https://vpn.example".into(),
        username: "employee".into(),
        ..Profile::demo(false)
    };
    let id = p.id;
    let config = Settings {
        profiles: vec![p],
        ..Default::default()
    };
    mount(cx, 1080., 800., config, |w, client, rx, cx| {
        let mut status = ready_status(id, 1, vec![]);
        status.phase = Phase::Waiting;
        status.authenticated = false;
        status.snapshot = None;
        let mut selection = TerminalSelection {
            limit: 1,
            required: 1,
            devices: vec![TrustedTerminal {
                name: "办公电脑".into(),
                platform: "Windows".into(),
                bound_at: String::new(),
            }],
        };
        let prompt = |s: &TerminalSelection, ttl| {
            Some(Arc::new(Challenge {
                id: Uuid::new_v4(),
                kind: ChallengeKind::ATrustReplace(s.clone()),
                expires_at: now() + ttl,
                image: vec![],
            }))
        };
        status.challenge = prompt(&selection, 120);
        client.test_status(status.clone());
        w.click(SharedString::from(format!("go{id}")), cx);
        assert_eq!(client.view().phase_label(id), "授信终端已满");
        assert!(w.try_find("answer").is_none() && w.try_find("confirm-replace").is_none());
        w.click("terminal-choice-0", cx);
        assert!(w.find("confirm-replace").visible() && rx.is_empty());
        w.click("terminal-choice-0", cx);
        assert!(w.try_find("confirm-replace").is_none() && rx.is_empty());
        w.click("terminal-choice-0", cx);
        status.id.generation += 1;
        client.test_status(status.clone());
        w.render_frame(cx);
        assert!(w.try_find("confirm-replace").is_none());
        w.click("terminal-choice-0", cx);
        w.click("cancel-replace", cx);
        assert!(
            matches!(rx.try_recv(), Ok(Action::CancelChallenge(session, q))
            if session == status.id && q == status.challenge.as_ref().unwrap().id)
        );
        assert!(rx.is_empty() && w.try_find("confirm-replace").is_none());
        selection.limit = 2;
        selection.devices.push(TrustedTerminal {
            name: "第二台".into(),
            platform: "Linux".into(),
            bound_at: String::new(),
        });
        status.challenge = prompt(&selection, 120);
        client.test_status(status.clone());
        w.render_frame(cx);
        w.click("terminal-choice-0", cx);
        w.click("terminal-choice-1", cx);
        assert!(rx.is_empty());
        w.click("confirm-replace", cx);
        let Action::Answer(session, question, answer) = rx.try_recv().unwrap() else {
            panic!()
        };
        assert_eq!(session, status.id);
        assert_eq!(question, status.challenge.as_ref().unwrap().id);
        assert_eq!(selection.selected(&answer), Some(vec![1]));
        assert!(w.try_find("confirm-replace").is_none() && rx.is_empty());
        selection.required = 2;
        selection.devices.push(TrustedTerminal {
            name: "第三台".into(),
            platform: "macOS".into(),
            bound_at: String::new(),
        });
        status.challenge = prompt(&selection, 120);
        client.test_status(status.clone());
        w.render_frame(cx);
        w.click("terminal-choice-2", cx);
        assert!(w.try_find("confirm-replace").is_none() && rx.is_empty());
        w.click("terminal-choice-0", cx);
        w.click("confirm-replace", cx);
        let Action::Answer(_, _, answer) = rx.try_recv().unwrap() else {
            panic!()
        };
        assert_eq!(selection.selected(&answer), Some(vec![0, 2]));
        status.challenge = prompt(&selection, 0);
        client.test_status(status);
        w.render_frame(cx);
        assert!(w.try_find("terminal-choice-0").is_none() && rx.is_empty());
    });
}

#[gpui_kit::test]
fn challenge_input_does_not_follow_a_new_session_or_another_project(cx: &mut TestAppContext) {
    let mut config = Settings::default();
    let [a, b] = crate::desktop::demo(&mut config);
    mount(cx, 1080., 820., config, |w, client, rx, cx| {
        let prompt = |profile, generation, kind| {
            let id = SessionId {
                profile,
                generation,
                boot: Uuid::new_v4(),
            };
            let q = Challenge {
                id: Uuid::new_v4(),
                kind,
                expires_at: now() + 120,
                image: vec![],
            };
            let question = q.id;
            client.test_status(ProfileStatus {
                phase: Phase::Waiting,
                challenge: Some(Arc::new(q)),
                ..empty_status(id)
            });
            (id, question)
        };
        prompt(a, 1, ChallengeKind::Demo);
        let (session_b, question_b) = prompt(b, 1, ChallengeKind::Demo);
        w.click(SharedString::from(format!("go{a}")), cx);
        let field = ChallengeKind::Demo.label();
        w.click(field, cx);
        w.input("123", cx);
        assert!(
            w.find(field).value().is_none(),
            "masked values stay private"
        );
        prompt(a, 2, ChallengeKind::Demo);
        w.render_frame(cx);
        w.click("answer", cx);
        assert!(rx.is_empty(), "previous generation input was reused");
        w.click(field, cx);
        w.input("456", cx);
        w.click("layout-dashboard", cx);
        w.click(SharedString::from(format!("go{b}")), cx);
        w.click("answer", cx);
        assert!(rx.is_empty(), "previous project input was reused");
        w.click(field, cx);
        w.input("246810", cx);
        w.click("answer", cx);
        let Action::Answer(session, question, value) = rx.try_recv().unwrap() else {
            panic!()
        };
        assert_eq!((session, question), (session_b, question_b));
        assert!(value.matches(b"246810") && rx.is_empty());
        let choice = ChallengeKind::LoginRealm(vec![
            LoginRealm {
                name: "员工".into(),
                domain: "internal-a".into(),
            },
            LoginRealm {
                name: "访客".into(),
                domain: "internal-b".into(),
            },
        ]);
        let (a_session, a_question) = prompt(a, 3, choice);
        w.click("layout-dashboard", cx);
        w.click(SharedString::from(format!("go{a}")), cx);
        assert!(rx.is_empty());
        assert!(!client.view().report().contains("internal-b"));
        w.click("realm-1", cx);
        let Action::Answer(session, question, value) = rx.try_recv().unwrap() else {
            panic!()
        };
        assert_eq!((session, question), (a_session, a_question));
        assert!(value.matches(b"1") && rx.is_empty());

        let (sms_session, sms_id) = prompt(
            a,
            4,
            ChallengeKind::ATrustSms {
                custom: true,
                previous: false,
                status: 200,
            },
        );
        w.render_frame(cx);
        let report = client.view().report();
        assert!(
            report.contains("自定义短信")
                && report.contains("HTTP 200")
                && report.contains("送达未知")
        );
        assert!(!report.contains(&sms_id.to_string()));
        w.click("短信验证码", cx);
        w.input("765432", cx);
        w.click("answer", cx);
        assert!(matches!(rx.try_recv(),Ok(Action::Answer(s,q,answer))
            if s==sms_session && q==sms_id && answer.matches(b"765432")));
        let mut ended = client.view().sessions[&a].clone();
        ended.challenge = None;
        ended.phase = Phase::Reauthenticate;
        ended.error = Some(super::Fault::Expired);
        client.test_status(ended);
        let report = client.view().report();
        assert!(report.contains("自定义短信") && !report.contains("765432"));
        prompt(a, 5, ChallengeKind::Demo);
        assert!(!client.view().report().contains("自定义短信"));
    });
}

#[gpui_kit::test]
fn details_filter_updates_immediately_enter_submits_forms_and_error_dismisses(
    cx: &mut TestAppContext,
) {
    use pagalink_contracts::{Channel, Resource};
    let mut cfg = Settings::default();
    let [a, _] = crate::desktop::demo(&mut cfg);
    cfg.profiles[0].protocol = Protocol::EasyConnect;
    cfg.profiles[0].gateway = "https://vpn.example".into();
    cfg.profiles[0].username = "tester".into();
    cfg.rules.push(Rule {
        id: Uuid::new_v4(),
        profile: a,
        kind: RuleKind::Explicit,
        pattern: Pattern::parse("keep.corp.test").unwrap(),
        port: None,
    });
    let (client, rx, window) = open_dashboard(cx, 1080., 725., cfg);
    cx.update_window(window, |_, w, cx| {
        w.render_frame(cx);
        client.test_status(ready_status(
            a,
            1,
            vec![
                Resource {
                    pattern: Pattern::parse("alpha.corp.test").unwrap(),
                    first: 443,
                    last: 443,
                    channel: Channel::Userspace,
                },
                Resource {
                    pattern: Pattern::parse("10.88.1.2").unwrap(),
                    first: 5432,
                    last: 5432,
                    channel: Channel::GatewayRoute,
                },
            ],
        ));
        w.render_frame(cx);
        w.click(SharedString::from(format!("go{a}")), cx);
        assert!(
            w.find("resource-0")
                .label()
                .unwrap()
                .contains("alpha.corp.test")
        );
        assert!(w.find("resource-1").label().unwrap().contains("10.88.1.2"));
        w.click("filter-resources", cx);
        w.input("alpha", cx);
    })
    .unwrap();
    cx.update_window(window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.find("resource-match-count").visible());
        assert!(
            w.find("resource-0")
                .label()
                .unwrap()
                .contains("alpha.corp.test")
        );
        assert!(w.try_find("resource-1").is_none());

        // Diagnose page Enter triggers validation on the empty input.
        w.click("activity", cx);
        w.press("enter", cx);
    })
    .unwrap();
    cx.update_window(window, |_, w, cx| {
        expect_problem(
            w,
            cx,
            "目标地址",
            "请输入 HTTP(S) 链接、域名或 IP 地址，IPv6 指定端口请用 [地址]:端口",
        );
        w.input("db.corp.test:5432", cx);
        w.press("enter", cx);
    })
    .unwrap();
    cx.update_window(window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.find("configure").visible());
        assert!(rx.is_empty());

        // Error banner triggered by identity change review can be dismissed manually.
        w.click("layout-dashboard", cx);
        w.click(SharedString::from(format!("go{a}")), cx);
        w.click("edit", cx);
        w.click("网关地址", cx);
        select_all(w, cx);
        w.input("https://other.example", cx);
        w.press("enter", cx);
    })
    .unwrap();
    cx.update_window(window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.find("dismiss-error").visible());
        w.click("dismiss-error", cx);
        assert!(w.try_find("dismiss-error").is_none());

        // Offline EasyConnect login supports Enter in the password input.
        let mut offline = ready_status(a, 1, vec![]);
        offline.phase = Phase::Offline;
        client.test_status(offline);
        w.render_frame(cx);
        w.click("layout-dashboard", cx);
        w.click(SharedString::from(format!("go{a}")), cx);
        w.click("connect", cx);
        w.click("login-password", cx);
        w.input("secret-pass", cx);
        w.press("enter", cx);
    })
    .unwrap();
    let sid = SessionId {
        profile: a,
        generation: 2,
        boot: Uuid::new_v4(),
    };
    let qid = Uuid::new_v4();
    cx.update_window(window, |_, w, cx| {
        assert!(matches!(
            rx.try_recv(),
            Ok(Action::Start {
                profile,
                password: Some(_),
                ..
            }) if profile == a
        ));

        // Text challenge supports Enter submission.
        let mut waiting = ready_status(a, 1, vec![]);
        waiting.id = sid;
        waiting.phase = Phase::Waiting;
        waiting.challenge = Some(Arc::new(Challenge {
            id: qid,
            kind: ChallengeKind::Otp,
            expires_at: now() + 120,
            image: vec![],
        }));
        client.test_status(waiting);
        w.render_frame(cx);
        w.click(ChallengeKind::Otp.label(), cx);
        w.input("123456", cx);
        assert!(w.find(ChallengeKind::Otp.label()).value().is_none());
        w.press("enter", cx);
    })
    .unwrap();
    cx.update_window(window, |_, _, _| {
        assert!(matches!(
            rx.try_recv(),
            Ok(Action::Answer(s, q, val)) if s == sid && q == qid && val.matches(b"123456")
        ));
    })
    .unwrap();
}

#[gpui_kit::test]
fn topbar_double_click_covers_empty_titlebar_without_blocking_controls(cx: &mut TestAppContext) {
    use gpui_kit::{InputEvent, MouseButton, MouseDownEvent, MouseUpEvent, point};
    let mut cfg = Settings::default();
    crate::desktop::demo(&mut cfg);
    mount(cx, 1120., 800., cfg, |w, _, _, cx| {
        w.render_frame(cx);
        let topbar = w.find("topbar").bounds();
        let brand = w.find("brand-home").bounds();
        let home_tab = w.find("layout-dashboard").bounds();
        let prefs_tab = w.find("prefs").bounds();
        let palette_btn = w.find("open-palette").bounds();
        let drag_left = w.find("topbar-drag-left").bounds();
        let drag_right = w.find("topbar-drag-right").bounds();
        let left_gap = point((brand.right() + home_tab.left()) / 2., topbar.center().y);
        let right_gap = point(
            (prefs_tab.right() + palette_btn.left()) / 2.,
            topbar.center().y,
        );
        assert!(drag_left.size.width > px(0.) && drag_right.size.width > px(0.));
        assert!(drag_left.contains(&left_gap) && drag_right.contains(&right_gap));
        assert!(brand.right() <= drag_left.left() && drag_left.right() <= home_tab.left());
        assert!(prefs_tab.right() <= drag_right.left() && drag_right.right() <= palette_btn.left());
        assert!(topbar.contains(&left_gap) && topbar.contains(&right_gap));
        let modifiers = w.modifiers();
        let clicks: &[usize] = if cfg!(target_os = "linux") {
            &[1]
        } else {
            &[1, 2]
        };
        for position in [left_gap, right_gap] {
            for &click_count in clicks {
                w.dispatch_event(
                    MouseDownEvent {
                        position,
                        button: MouseButton::Left,
                        modifiers,
                        click_count,
                        first_mouse: false,
                    }
                    .to_platform_input(),
                    cx,
                );
                w.draw(cx).clear(cx);
                w.dispatch_event(
                    MouseUpEvent {
                        position,
                        button: MouseButton::Left,
                        modifiers,
                        click_count,
                    }
                    .to_platform_input(),
                    cx,
                );
                w.draw(cx).clear(cx);
            }
        }
        assert!(w.try_find("open-unified").is_some());
        w.click("route", cx);
        assert!(w.try_find("open-unified").is_none());
        w.click("brand-home", cx);
        assert!(w.try_find("open-unified").is_some());
    });
}

#[gpui_kit::test]
fn socks_card_renders_compact_controls_and_handles_toggling_and_errors(cx: &mut TestAppContext) {
    use super::Colors;
    use gpui_kit::{Context, Entity, IntoElement, ParentElement, Render, Styled, div};
    use pagalink_contracts::Fault;

    struct SocksHost(Entity<Dashboard>);
    impl Render for SocksHost {
        fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
            let card = self.0.update(cx, |d, cx| {
                let view = d.client.view();
                d.socks_card(&view, Colors::new(true), cx)
            });
            div().w(px(308.)).h(px(148.)).child(card)
        }
    }

    // 1. Unconfigured global SOCKS5 entry.
    let (empty_client, _empty_rx) = Client::for_test(Settings::default());
    cx.update(gpui_kit::init);
    let empty_win = cx.open_window(size(px(360.), px(200.)), |w, cx| {
        let dash = cx.new(|cx| Dashboard::new(empty_client.clone(), w, cx));
        gpui_kit::base::Root::new(cx.new(|_| SocksHost(dash)), w, cx)
    });
    cx.update_window(empty_win.into(), |_, w, cx| {
        w.render_frame(cx);
        assert!(w.find("global").visible());
        assert_eq!(w.find("global").label(), Some("配置本机代理"));
    })
    .unwrap();

    // 2. Configured SOCKS5 entry: toggle, copy, edit, no delete, and retry on port error.
    let mut socks = Entry::socks(None, 28080);
    socks.enabled = false;
    let id = socks.id;
    let cfg = Settings {
        entries: vec![socks],
        ..Default::default()
    };
    let (client, rx) = Client::for_test(cfg);
    let win = cx.open_window(size(px(360.), px(200.)), |w, cx| {
        let dash = cx.new(|cx| Dashboard::new(client.clone(), w, cx));
        gpui_kit::base::Root::new(cx.new(|_| SocksHost(dash)), w, cx)
    });
    let switch = SharedString::from(format!("switch-{id}"));
    let copy = SharedString::from(format!("copy-{id}"));
    let edit = SharedString::from(format!("edit-{id}"));
    let del = SharedString::from(format!("del-{id}"));
    let retry = SharedString::from(format!("retry-{id}"));
    cx.update_window(win.into(), |_, w, cx| {
        w.render_frame(cx);
        assert_eq!(w.find(switch.clone()).label(), Some("启用"));
        assert!(w.find(copy.clone()).visible());
        assert!(w.find(edit.clone()).visible());
        assert!(w.try_find(del.clone()).is_none());
        assert!(w.try_find(retry.clone()).is_none());

        w.click(switch.clone(), cx);
        assert!(matches!(
            rx.try_recv(),
            Ok(Action::Save(_, saved))
                if saved.entries.iter().any(|e| e.id == id && e.enabled)
        ));

        let mut running = client.view().copy_config();
        running.entries[0].enabled = true;
        client.apply_test_save(0, running);
        w.render_frame(cx);
        assert_eq!(w.find(switch.clone()).label(), Some("停用"));

        client.test_port_error(id, Fault::PortInUse);
        w.render_frame(cx);
        assert!(w.find(retry.clone()).visible());
        w.click(retry, cx);
        assert!(matches!(rx.try_recv(), Ok(Action::RetryPorts)));
    })
    .unwrap();
}

#[test]
fn linux_csd_button_filtering_respects_layout_and_supported_controls() {
    use super::filter_linux_buttons;
    use gpui_kit::{WindowButton as B, WindowControls};
    let all = WindowControls {
        fullscreen: true,
        maximize: true,
        minimize: true,
        window_menu: true,
    };
    let no_min_max = WindowControls {
        fullscreen: false,
        maximize: false,
        minimize: false,
        window_menu: false,
    };
    let right = [Some(B::Minimize), Some(B::Maximize), Some(B::Close)];
    assert_eq!(
        filter_linux_buttons(right, all),
        vec![B::Minimize, B::Maximize, B::Close]
    );
    assert_eq!(filter_linux_buttons(right, no_min_max), vec![B::Close]);
    let gnome_left = [Some(B::Close), None, None];
    assert_eq!(filter_linux_buttons(gnome_left, no_min_max), vec![B::Close]);
}

#[gpui_kit::test]
fn overview_matrix_scrolls_last_vpn_card_fully_into_view(cx: &mut TestAppContext) {
    use gpui_kit::point;
    use std::{cell::RefCell, rc::Rc};

    let mut cfg = Settings::default();
    for i in 0..13 {
        let mut p = Profile::demo(i % 2 == 1);
        p.alias = format!("节点 {i}");
        cfg.profiles.push(p);
    }
    crate::backend::prepare_entries(&mut cfg);
    let last_id = cfg.profiles[12].id;
    let (client, rx) = Client::for_test(cfg);
    client.test_status(ready_status(last_id, 1, vec![]));

    cx.update(gpui_kit::init);
    let dash_slot = Rc::new(RefCell::new(None));
    let slot = dash_slot.clone();
    let win = cx.open_window(size(px(1080.), px(725.)), |w, cx| {
        let dash = cx.new(|cx| Dashboard::new(client.clone(), w, cx));
        *slot.borrow_mut() = Some(dash.clone());
        gpui_kit::base::Root::new(dash, w, cx)
    });
    let dash = dash_slot.borrow().clone().unwrap();
    let stop_id = SharedString::from(format!("start{last_id}"));
    cx.update_window(win.into(), |_, w, cx| {
        w.render_frame(cx);
        let scroll_bounds = w.find("vpn-matrix-scroll").bounds();
        let add = w.find("add").bounds();
        let disconnect = w.find("all-off").bounds();
        let connect = w.find("all-on").bounds();
        assert!(w.find("hero-telemetry").bounds().top() < px(90.));
        assert_eq!(add.top(), connect.top());
        assert!(add.right() < disconnect.left() && disconnect.right() < connect.left());
        assert!(add.bottom() < scroll_bounds.top());
        assert!(
            scroll_bounds.bottom() <= px(725.),
            "vpn-matrix-scroll bottom {:?} exceeds viewport 725px",
            scroll_bounds.bottom()
        );
        let max_y = dash.read(cx).scroll.max_offset().y;
        assert!(max_y > px(0.), "expected scrollable matrix, got {max_y:?}");
        dash.update(cx, |d, _| d.scroll.set_offset(point(px(0.), -max_y)));
        w.render_frame(cx);

        let btn_bounds = w.find(stop_id.clone()).bounds();
        assert!(
            btn_bounds.bottom() <= px(725.),
            "last card button bottom {:?} clipped below 725px",
            btn_bounds.bottom()
        );
        w.click(stop_id, cx);
        assert!(matches!(rx.try_recv(), Ok(Action::Stop(id)) if id == last_id));
    })
    .unwrap();
}

#[gpui_kit::test]
fn win_controls_use_compact_rounded_buttons_and_close_window(cx: &mut TestAppContext) {
    use super::{Colors, row};
    use gpui_kit::{Context, IntoElement, ParentElement as _, Render, Styled as _, WindowButton};
    use std::{cell::Cell, rc::Rc};

    struct ControlsHost;

    impl Render for ControlsHost {
        fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
            let c = Colors::new(false);
            row()
                .h(px(54.))
                .items_center()
                .child(super::win_controls(false, c))
                .child(super::linux_controls(
                    "linux-right",
                    &[
                        WindowButton::Minimize,
                        WindowButton::Maximize,
                        WindowButton::Close,
                    ],
                    true,
                    c,
                ))
        }
    }

    cx.update(gpui_kit::init);
    let closed = Rc::new(Cell::new(false));
    let closed_flag = closed.clone();
    let win = cx.open_window(size(px(400.), px(80.)), |w, cx| {
        let host = cx.new(|_| ControlsHost);
        gpui_kit::base::Root::new(host, w, cx)
    });
    cx.update(|cx| {
        cx.on_window_closed(move |_, id| {
            if id == win.window_id() {
                closed_flag.set(true);
            }
        })
        .detach();
    });
    cx.update_window(win.into(), |_, w, cx| {
        w.render_frame(cx);
        for id in ["win-min", "win-max", "win-close"] {
            let bounds = w.find(id).bounds();
            assert_eq!(
                bounds.size,
                size(px(32.), px(30.)),
                "unexpected size for {id}: {:?}",
                bounds.size
            );
        }
        w.click("win-close", cx);
    })
    .unwrap();
    cx.run_until_parked();
    assert!(closed.get(), "clicking win-close should close the window");
}

#[gpui_kit::test]
fn topbar_nav_stays_centered_across_asymmetric_platform_chrome(cx: &mut TestAppContext) {
    use super::{assemble_centered_topbar, row};
    use gpui_kit::{
        Context, InteractiveElement as _, IntoElement, Render, Styled as _, div,
        test::TestSupportExt as _,
    };

    for (width, check_centered) in [(1080., true), (1200., true), (860., false)] {
        let mut cfg = Settings::default();
        crate::desktop::demo(&mut cfg);
        mount(cx, width, 725., cfg, |w, _, _, cx| {
            w.render_frame(cx);
            let bar = w.find("topbar").bounds();
            let brand = w.find("brand-home").bounds();
            let nav = w.find("topbar-nav").bounds();
            let palette = w.find("open-palette").bounds();
            assert!(w.try_find("new").is_none());
            assert!(
                brand.right() < nav.left(),
                "width {width}: brand {:?} overlaps nav {:?}",
                brand.right(),
                nav.left()
            );
            assert!(
                nav.right() < palette.left(),
                "width {width}: nav {:?} overlaps palette {:?}",
                nav.right(),
                palette.left()
            );
            if check_centered {
                let delta = (nav.center().x - bar.center().x).abs();
                assert!(
                    delta <= px(1.),
                    "width {width}: nav center {:?} != bar center {:?} (delta {delta:?})",
                    nav.center().x,
                    bar.center().x
                );
            }
        });
    }

    for width in [1080., 1200.] {
        let mut cfg = Settings::default();
        crate::desktop::demo(&mut cfg);
        mount(cx, width, 725., cfg, |w, client, _, cx| {
            let mut inventory = PluginInventory {
                read_at: Some(1_800_000_000),
                ..Default::default()
            };
            inventory
                .versions
                .insert("atrust", Ok(plugin_build("0.2.9", VERSION)));
            client.test_plugins(Arc::new(inventory));
            let mut status = crate::update::preview_plugins(false);
            status.desktop = crate::update::preview().desktop;
            client.test_update(status);
            w.render_frame(cx);
            let bar = w.find("topbar").bounds();
            let brand = w.find("brand-home").bounds();
            let nav = w.find("topbar-nav").bounds();
            let palette = w.find("open-palette").bounds();
            assert!(
                brand.right() < nav.left(),
                "width {width} (updates): brand {:?} overlaps nav {:?}",
                brand.right(),
                nav.left()
            );
            assert!(
                nav.right() < palette.left(),
                "width {width} (updates): nav {:?} overlaps palette {:?}",
                nav.right(),
                palette.left()
            );
            let delta = (nav.center().x - bar.center().x).abs();
            assert!(
                delta <= px(1.),
                "width {width} (updates): nav center {:?} != bar center {:?} (delta {delta:?})",
                nav.center().x,
                bar.center().x
            );
        });
    }

    struct AsymmetricHost {
        left_w: f32,
        center_w: f32,
        right_w: f32,
    }

    impl Render for AsymmetricHost {
        fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
            let bar = row()
                .id("asym-bar")
                .w_full()
                .h(px(54.))
                .gap_0()
                .test_support();
            let left = div()
                .id("asym-left")
                .flex_none()
                .w(px(self.left_w))
                .h_full()
                .test_support();
            let center = div()
                .id("asym-center")
                .flex_none()
                .w(px(self.center_w))
                .h(px(36.))
                .test_support();
            let right = div()
                .id("asym-right")
                .flex_none()
                .w(px(self.right_w))
                .h_full()
                .test_support();
            let drag_left = div().id("asym-drag-left").flex_1().min_w(px(12.)).h_full();
            let drag_right = div().id("asym-drag-right").flex_1().min_w(px(12.)).h_full();
            assemble_centered_topbar(bar, left, drag_left, center, drag_right, right)
        }
    }

    let cases = [
        ("macos-like", 1080., 240., 480., 120., true),
        ("windows-like", 1080., 160., 410., 260., true),
        ("linux-left-csd", 1120., 280., 420., 140., true),
        ("narrow-windows", 860., 150., 410., 260., false),
    ];
    for (name, win_w, left_w, center_w, right_w, expect_centered) in cases {
        let win = cx.open_window(size(px(win_w), px(80.)), |w, cx| {
            let host = cx.new(|_| AsymmetricHost {
                left_w,
                center_w,
                right_w,
            });
            gpui_kit::base::Root::new(host, w, cx)
        });
        cx.update_window(win.into(), |_, w, cx| {
            w.render_frame(cx);
            let bar = w.find("asym-bar").bounds();
            let left = w.find("asym-left").bounds();
            let center = w.find("asym-center").bounds();
            let right = w.find("asym-right").bounds();
            assert!(
                left.right() + px(12.) <= center.left(),
                "{name}: left {:?} encroaches center {:?}",
                left.right(),
                center.left()
            );
            assert!(
                center.right() + px(12.) <= right.left(),
                "{name}: center {:?} encroaches right {:?}",
                center.right(),
                right.left()
            );
            assert!(
                right.right() <= bar.right() + px(0.5),
                "{name}: right {:?} overflows bar {:?}",
                right.right(),
                bar.right()
            );
            if expect_centered {
                let delta = (center.center().x - bar.center().x).abs();
                assert!(
                    delta <= px(1.),
                    "{name}: center {:?} != bar center {:?} (delta {delta:?})",
                    center.center().x,
                    bar.center().x
                );
            }
        })
        .unwrap();
    }
}

#[test]
fn preview_order_matches_move_profile_and_handles_cancel_and_optimistic_drop() {
    use super::order::{DragState, PendingDrop, preview_order};
    let config = Arc::new(Settings::default());
    let id = Uuid::new_v4();
    let drag = |from, target, inside_grid| {
        Some(DragState {
            profile: id,
            version: 1,
            from,
            target,
            inside_grid,
        })
    };
    assert_eq!(
        preview_order(5, drag(0, 2, true), None),
        vec![1, 2, 0, 3, 4]
    );
    assert_eq!(
        preview_order(5, drag(4, 1, true), None),
        vec![0, 4, 1, 2, 3]
    );
    assert_eq!(
        preview_order(5, drag(2, 2, true), None),
        vec![0, 1, 2, 3, 4]
    );
    assert_eq!(
        preview_order(5, drag(0, 2, false), None),
        vec![0, 1, 2, 3, 4]
    );
    let pending = PendingDrop {
        config,
        from: 0,
        target: 3,
        at: std::time::Instant::now(),
    };
    assert_eq!(preview_order(5, None, Some(&pending)), vec![1, 2, 3, 0, 4]);
    assert_eq!(
        preview_order(5, drag(0, 2, false), Some(&pending)),
        vec![0, 1, 2, 3, 4]
    );
}

#[gpui_kit::test]
fn vpn_matrix_drag_supports_live_reflow_cancel_and_button_isolation(cx: &mut TestAppContext) {
    use gpui_kit::{InputEvent, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, point};
    let mut cfg = Settings::default();
    let ids: Vec<Uuid> = (0..5)
        .map(|i| {
            let mut p = Profile::demo(i % 2 == 0);
            p.alias = format!("节点 {i}");
            let id = p.id;
            cfg.profiles.push(p);
            id
        })
        .collect();
    crate::backend::prepare_entries(&mut cfg);
    mount(cx, 1080., 800., cfg, |w, _, rx, cx| {
        let main = w
            .root::<Root>()
            .flatten()
            .unwrap()
            .read(cx)
            .view()
            .clone()
            .downcast::<Dashboard>()
            .unwrap();
        let modifiers = w.modifiers();
        let send_move = |w: &mut Window, cx: &mut App, position, pressed| {
            w.dispatch_event(
                MouseMoveEvent {
                    position,
                    pressed_button: pressed,
                    modifiers,
                }
                .to_platform_input(),
                cx,
            );
        };
        let send_down = |w: &mut Window, cx: &mut App, position| {
            w.dispatch_event(
                MouseDownEvent {
                    position,
                    button: MouseButton::Left,
                    modifiers,
                    click_count: 1,
                    first_mouse: false,
                }
                .to_platform_input(),
                cx,
            );
        };
        let send_up = |w: &mut Window, cx: &mut App, position| {
            w.dispatch_event(
                MouseUpEvent {
                    position,
                    button: MouseButton::Left,
                    modifiers,
                    click_count: 1,
                }
                .to_platform_input(),
                cx,
            );
        };
        let card = |i: usize| SharedString::from(format!("detail{}", ids[i]));
        let slot_center = |w: &Window, idx: usize| w.find(("overview-slot", idx)).bounds().center();

        // 1. Drag card 0 across card 2 -> live reflow + MoveProfile { 0 -> 2 }.
        let start = slot_center(w, 0);
        let slot1 = slot_center(w, 1);
        let slot2 = slot_center(w, 2);
        let slot2_bounds = w.find(("overview-slot", 2usize)).bounds();
        let slot0_bounds = w.find(("overview-slot", 0usize)).bounds();
        send_down(w, cx, start);
        w.draw(cx).clear(cx);
        send_move(
            w,
            cx,
            point(start.x + px(12.), start.y),
            Some(MouseButton::Left),
        );
        w.render_frame(cx);
        assert!(cx.has_active_drag());
        send_move(w, cx, slot2, Some(MouseButton::Left));
        w.render_frame(cx);
        assert_eq!(
            main.read(cx)
                .drag
                .map(|d| (d.from, d.target, d.inside_grid)),
            Some((0, 2, true))
        );
        let drop_bounds = w.find("overview-drop-slot").bounds();
        assert!((drop_bounds.left() - slot2_bounds.left()).abs() < px(1.));
        let card1_pos = w.find(card(1)).bounds();
        assert!(
            card1_pos.left() >= slot0_bounds.left() && card1_pos.right() <= slot0_bounds.right()
        );
        let card2_pos = w.find(card(2)).bounds();
        assert!(card2_pos.left() > slot0_bounds.right() && card2_pos.left() < slot2_bounds.left());
        send_up(w, cx, slot2);
        w.render_frame(cx);
        assert!(!cx.has_active_drag());
        assert!(main.read(cx).drag.is_none());
        assert!(matches!(
            rx.try_recv(),
            Ok(Action::MoveProfile { profile, target, .. }) if profile == ids[0] && target == ids[2]
        ));
        assert!(rx.try_recv().is_err());

        // Clear optimistic drop before next case.
        main.update(cx, |s, _| s.pending_drop = None);
        w.render_frame(cx);

        // 2. Drag card 0 into trailing empty cell in row 2 -> target last slot (4).
        let start = slot_center(w, 0);
        let tail = w.find(("overview-tail", 2usize)).bounds().center();
        send_down(w, cx, start);
        w.draw(cx).clear(cx);
        send_move(
            w,
            cx,
            point(start.x + px(12.), start.y),
            Some(MouseButton::Left),
        );
        w.render_frame(cx);
        send_move(w, cx, tail, Some(MouseButton::Left));
        w.render_frame(cx);
        assert_eq!(
            main.read(cx)
                .drag
                .map(|d| (d.from, d.target, d.inside_grid)),
            Some((0, 4, true))
        );
        send_up(w, cx, tail);
        w.render_frame(cx);
        assert!(matches!(
            rx.try_recv(),
            Ok(Action::MoveProfile { profile, target, .. }) if profile == ids[0] && target == ids[4]
        ));
        assert!(rx.try_recv().is_err());

        main.update(cx, |s, _| s.pending_drop = None);
        w.render_frame(cx);

        // 3. Drag card 0 outside the matrix onto hero-telemetry and release -> cancel.
        let start = slot_center(w, 0);
        let outside = w.find("hero-telemetry").bounds().center();
        send_down(w, cx, start);
        w.draw(cx).clear(cx);
        send_move(
            w,
            cx,
            point(start.x + px(12.), start.y),
            Some(MouseButton::Left),
        );
        w.render_frame(cx);
        send_move(w, cx, outside, Some(MouseButton::Left));
        w.render_frame(cx);
        assert_eq!(main.read(cx).drag.map(|d| d.inside_grid), Some(false));
        send_up(w, cx, outside);
        w.render_frame(cx);
        assert!(!cx.has_active_drag());
        assert!(main.read(cx).drag.is_none());
        assert!(rx.try_recv().is_err());

        // 4. Drag card 0 over slot 1 and press Escape -> cancel.
        let start = slot_center(w, 0);
        send_down(w, cx, start);
        w.draw(cx).clear(cx);
        send_move(
            w,
            cx,
            point(start.x + px(12.), start.y),
            Some(MouseButton::Left),
        );
        w.render_frame(cx);
        send_move(w, cx, slot1, Some(MouseButton::Left));
        w.render_frame(cx);
        assert!(cx.has_active_drag());
        w.press("escape", cx);
        assert!(!cx.has_active_drag());
        assert!(main.read(cx).drag.is_none());
        assert!(rx.try_recv().is_err());

        // 5. Pressing an interactive button on the card and moving 20px does not start a drag.
        let btn_center = w
            .find(SharedString::from(format!("start{}", ids[0])))
            .bounds()
            .center();
        send_down(w, cx, btn_center);
        w.draw(cx).clear(cx);
        send_move(
            w,
            cx,
            point(btn_center.x + px(20.), btn_center.y),
            Some(MouseButton::Left),
        );
        w.render_frame(cx);
        assert!(!cx.has_active_drag());
        assert!(main.read(cx).drag.is_none());
        send_up(w, cx, point(btn_center.x + px(20.), btn_center.y));
        w.render_frame(cx);
        assert!(rx.try_recv().is_err());
    });
}

#[gpui_kit::test]
fn empty_overview_keeps_three_hero_cards_and_quick_adds_protocol(cx: &mut TestAppContext) {
    mount(cx, 1080., 725., Settings::default(), |w, _, _, cx| {
        w.render_frame(cx);
        let telemetry = w.find("hero-telemetry");
        let entry = w.find("hero-entry");
        let egress = w.find("hero-egress");
        assert!(telemetry.visible());
        assert!(entry.visible());
        assert!(egress.visible());
        assert!((telemetry.bounds().top() - entry.bounds().top()).abs() <= px(1.));
        assert!((entry.bounds().top() - egress.bounds().top()).abs() <= px(1.));
        assert!(telemetry.bounds().right() < entry.bounds().left());
        assert!(entry.bounds().right() < egress.bounds().left());
        assert!(w.find("first").visible());

        w.click("welcome-proto-tailscale", cx);
        w.render_frame(cx);
        assert!(w.find("设备名称").visible());
    });
}
