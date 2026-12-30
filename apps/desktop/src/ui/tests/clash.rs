use super::*;
use crate::backend::clash::{choice_key, validate_edit};
use pagalink_contracts::{ConnectionOptions, Fault};

const SAVED_URL: &str = "https://subscription.test/fixture?key=sample";

fn saved() -> Settings {
    let profile = Profile {
        protocol: Protocol::Mihomo,
        alias: "订阅".into(),
        gateway: "https://subscription.test".into(),
        options: ConnectionOptions::Mihomo {
            subscription: Uuid::new_v4(),
        },
        ..Profile::demo(false)
    };
    Settings {
        profiles: vec![profile],
        ..Default::default()
    }
}

#[gpui_kit::test]
fn builtin_rules_page_by_ten_and_scroll_below_the_controls(cx: &mut TestAppContext) {
    use gpui_kit::{ScrollDelta, point};

    let settings = saved();
    let id = settings.profiles[0].id;
    let (client, rx, window) = open_dashboard(cx, 860., 600., settings);
    let first = cx
        .update_window(window, |_, w, cx| {
            w.render_frame(cx);
            client.test_saved_link(id);
            w.click("exit-manage", cx);
            let mut policy = editable_policy();
            policy.rules = 21;
            policy.catalog = Some(Arc::new(ClashCatalog {
                routes: (1..=21)
                    .map(|index| ClashRoute {
                        target: "Work".into(),
                        hit: ClashHit {
                            index,
                            table: String::new(),
                            text: format!("DOMAIN,app{index}.test,Work"),
                        },
                    })
                    .collect(),
                ..Default::default()
            }));
            return_clash_policy(&rx, true, policy);
            w.render_frame(cx);
            w.click("exit-tab-订阅内置规则", cx);
            let list = w.find("clash-builtin-scroll").bounds();
            let search = w.find("clash-rule-search").bounds();
            let first = w.find("clash-rule-group-0").bounds();
            assert!(search.bottom() < list.top());
            assert!(list.bottom() >= px(570.) && list.bottom() < px(600.));
            assert!(first.top() >= list.top());
            w.scroll(
                "clash-builtin-scroll",
                ScrollDelta::Pixels(point(px(0.), px(-640.))),
                cx,
            );
            w.simulate_next_frame(cx);
            w.render_frame(cx);
            let last = w.find("clash-rule-group-9").bounds();
            assert!(last.bottom() <= list.bottom() && last.top() > first.bottom());
            assert!(w.try_find("clash-rule-group-10").is_none());
            assert_eq!(w.find("clash-rule-search").bounds(), search);
            w.click("clash-rule-next", cx);
            assert_eq!(w.find("clash-rule-group-0").bounds().top(), first.top());
            w.click("clash-rule-next", cx);
            assert!(w.find("clash-rule-group-0").visible());
            assert!(w.try_find("clash-rule-group-1").is_none());
            assert!(w.try_find("clash-rule-next").is_none());
            w.click("clash-rule-prev", cx);
            w.scroll(
                "clash-builtin-scroll",
                ScrollDelta::Pixels(point(px(0.), px(-640.))),
                cx,
            );
            w.simulate_next_frame(cx);
            w.render_frame(cx);
            w.click("clash-rule-search", cx);
            w.input("app1", cx);
            assert_eq!(w.find("clash-rule-search").value(), Some("app1"));
            first
        })
        .unwrap();
    // Let the input's change subscriber run before inspecting the filtered list.
    cx.update_window(window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.try_find("clash-rule-prev").is_none());
        assert!(w.find("clash-rule-next").visible());
        assert_eq!(w.find("clash-rule-group-0").bounds().top(), first.top());
    })
    .unwrap();
}

#[gpui_kit::test]
fn global_rule_keeps_its_mapping_on_reorder_and_warns_when_group_disappears(
    cx: &mut TestAppContext,
) {
    let settings = saved();
    let id = settings.profiles[0].id;
    let source = settings.profiles[0].clash_source().unwrap();
    mount(cx, 1080., 1500., settings, |w, client, rx, cx| {
        client.test_saved_link(id);
        w.click("exit-manage", cx);
        return_clash_policy(&rx, true, editable_policy());
        w.render_frame(cx);
        w.click("exit-tab-出口路由规则", cx);
        w.click("exit-group-name", cx);
        w.input("工作", cx);
        w.click("exit-group-add", cx);
        apply(client, &rx, w, cx);
        let group = client.view().config.egress.groups[0].id;
        return_clash_policy(&rx, true, editable_policy());
        w.render_frame(cx);
        w.click("exit-rule-add", cx);
        w.click("域名、IP 地址或网段", cx);
        w.input("*.example.test", cx);
        w.click("exit-action-4", cx);
        w.click("exit-rule-save", cx);
        apply(client, &rx, w, cx);
        let rule = client.view().config.egress.rules[0].clone();
        assert_eq!(rule.action, pagalink_contracts::EgressAction::Group(group));
        assert!(client.view().config.rules.is_empty());
        return_clash_policy(&rx, true, editable_policy());
        w.render_frame(cx);
        let fix = SharedString::from(format!("fix-map-{}", rule.id));
        w.click(fix.clone(), cx);
        w.click("exit-group-option-1", cx);
        apply(client, &rx, w, cx);
        let key = ClashGroupKey::new(source, "Work");
        assert_eq!(
            client.view().config.egress.subscriptions[&id].group_map[&group],
            key
        );
        let mut reordered = editable_policy();
        reordered.groups.reverse();
        return_clash_policy(&rx, true, reordered);
        w.render_frame(cx);
        assert!(w.try_find(fix.clone()).is_none());
        w.click(SharedString::from(format!("remove-exit-{group}")), cx);
        assert!(rx.is_empty());
        w.click(
            SharedString::from(format!("exit-edit-rule-{}", rule.id)),
            cx,
        );
        w.click("exit-transport-tcp", cx);
        w.click("exit-rule-save", cx);
        apply(client, &rx, w, cx);
        let stored = client.view();
        assert_eq!(stored.config.egress.rules[0].id, rule.id);
        assert_eq!(
            stored.config.egress.subscriptions[&id].group_map[&group],
            key
        );
        let mut changed = editable_policy();
        changed.groups.remove(1);
        return_clash_policy(&rx, true, changed);
        w.render_frame(cx);
        w.click(fix, cx);
        w.click("exit-group-option-0", cx);
        apply(client, &rx, w, cx);
        assert_eq!(
            client.view().config.egress.subscriptions[&id].group_map[&group],
            ClashGroupKey::new(source, "Media")
        );
        assert_eq!(client.view().config.egress.rules[0].action, rule.action);
    });
}

#[gpui_kit::test]
fn offline_exit_choices_use_the_selected_cache_and_switching_online_sends_one_start(
    cx: &mut TestAppContext,
) {
    let mut cfg = saved();
    let a = cfg.profiles[0].id;
    let mut other = saved().profiles.remove(0);
    other.alias = "备用".into();
    let b = other.id;
    cfg.profiles.push(other);
    cfg.egress.selected = Some(a);
    cfg.tunnel_enabled = false;
    cfg.tunnel_all = false;
    mount(cx, 860., 600., cfg, |w, client, rx, cx| {
        client.test_saved_link(a);
        client.test_saved_link(b);
        w.render_frame(cx);
        return_clash_policy(&rx, true, editable_policy());
        w.render_frame(cx);
        w.click(SharedString::from(format!("exit-select-{b}")), cx);
        apply(client, &rx, w, cx);
        assert_eq!(client.view().config.egress.selected, Some(b));
        return_clash_policy(&rx, true, editable_policy());
        w.render_frame(cx);
        w.click("exit-mode-Direct", cx);
        let Action::SaveMihomo(version, next, id, edit) = rx.try_recv().unwrap() else {
            panic!("an offline mode change must reuse the saved subscription")
        };
        assert_eq!(id, b);
        assert!(edit.link.is_none() && edit.draft.saved());
        assert_eq!(next.clash_defaults[&b].mode, Some(ClashMode::Direct));
        assert!(!next.clash_defaults.contains_key(&a));
        assert!(!next.tunnel_enabled && !next.tunnel_all);
        validate_edit(&client.view(), &next, Some(&(id, edit))).unwrap();
        client.apply_test_save(version, next);
        let mut live = ready_status(b, 2, vec![]);
        live.clash = Some(Arc::new(editable_policy()));
        client.test_status(live);
        w.render_frame(cx);
        assert!(client.view().egress_locks_tunnel_mode());
        w.click(SharedString::from(format!("exit-select-{a}")), cx);
        assert!(
            matches!(rx.try_recv(), Ok(Action::Start { profile, password: None, .. }) if profile == a)
        );
        assert!(rx.is_empty());
    });
}

#[gpui_kit::test]
fn mihomo_requires_a_successful_pull_for_the_exact_url_even_on_enter(cx: &mut TestAppContext) {
    mount(
        cx,
        1080.,
        1400.,
        Settings::default(),
        |w, client, rx, cx| {
            w.click("exit-add", cx);
            w.click("订阅名称", cx);
            w.input("测试", cx);
            w.click("subscription-url", cx);
            w.input("https://subscription.test/one", cx);
            w.press("enter", cx);
            w.click("save-edit", cx);
            assert!(rx.is_empty());
            w.click("clash-preview", cx);
            let Action::PreviewClash {
                saved: false,
                reply,
                ..
            } = rx.try_recv().unwrap()
            else {
                panic!()
            };
            w.click("save-edit", cx);
            assert!(rx.is_empty());
            assert!(reply.try_send(Err(Fault::SubscriptionDownload)).is_ok());
            w.render_frame(cx);
            w.click("save-edit", cx);
            assert!(rx.is_empty() && client.view().config.profiles.is_empty());
            w.click("clash-preview", cx);
            return_clash_policy(&rx, false, editable_policy());
            w.render_frame(cx);
            w.click("clash-member-1", cx);
            w.click("subscription-url", cx);
            w.input("?change", cx);
            w.render_frame(cx);
            assert!(w.try_find("clash-member-1").is_none());
            w.click("save-edit", cx);
            assert!(rx.is_empty());
            w.click("clash-preview", cx);
            return_clash_policy(&rx, false, editable_policy());
            w.render_frame(cx);
            w.click("save-edit", cx);
            let Action::SaveMihomo(_, config, id, mut edit) = rx.try_recv().unwrap() else {
                panic!()
            };
            assert!(config.clash_defaults.is_empty());
            let view = client.view();
            assert_eq!(
                validate_edit(&view, &config, None),
                Err(Fault::SubscriptionInvalid)
            );
            edit.link = Some(pagalink_contracts::Secret::new(
                "https://subscription.test/same-origin-other-path",
            ));
            assert_eq!(
                validate_edit(&view, &config, Some(&(id, edit))),
                Err(Fault::Stale)
            );
        },
    );
}

#[gpui_kit::test]
fn mihomo_certificate_review_requires_the_same_draft_and_an_explicit_confirmation(
    cx: &mut TestAppContext,
) {
    mount(cx, 1080., 1400., Settings::default(), |w, _, rx, cx| {
        w.click("exit-add", cx);
        w.click("订阅名称", cx);
        w.input("测试", cx);
        w.click("subscription-url", cx);
        w.input("https://subscription.test/one", cx);
        for change in [true, false] {
            w.click("clash-preview", cx);
            let Action::PreviewClash {
                saved: false,
                draft,
                reply,
                ..
            } = rx.try_recv().unwrap()
            else {
                panic!()
            };
            let cert = pagalink_contracts::GatewayCertificate {
                profile: draft.id,
                protocol: draft.protocol,
                target: draft.https_endpoint().unwrap(),
                sha256: [9; 32],
                not_after: now() + 3600,
                name_matches: true,
            };
            let (accept, answer) = async_channel::bounded(1);
            assert!(reply.try_send(Ok(DraftEvent::Review(cert, accept))).is_ok());
            w.render_frame(cx);
            assert!(w.try_find("clash-cert-trust").is_none());
            w.click("save-edit", cx);
            assert!(answer.is_empty() && rx.is_empty());
            w.click("clash-cert-ack", cx);
            assert!(w.find("clash-cert-trust").visible());
            assert!(answer.is_empty());
            if change {
                w.click("subscription-url", cx);
                w.input("?change", cx);
                w.render_frame(cx);
                assert!(w.try_find("clash-cert-trust").is_none());
                assert!(reply.is_closed() && answer.is_empty());
            } else {
                w.click("clash-cert-trust", cx);
                assert!(answer.try_recv().is_ok());
                assert!(w.try_find("clash-cert-ack").is_none());
                w.click("save-edit", cx);
                assert!(rx.is_empty());
                w.click("clash-preview", cx);
                assert!(reply.is_closed());
            }
        }
    });
}

#[gpui_kit::test]
fn mihomo_offline_rules_switch_distinct_groups_without_fetching_or_connecting(
    cx: &mut TestAppContext,
) {
    let settings = saved();
    let id = settings.profiles[0].id;
    mount(cx, 1080., 1400., settings, |w, client, rx, cx| {
        client.test_saved_link(id);
        w.click("exit-manage", cx);
        assert!(w.try_find("check-gateway").is_none());
        return_clash_policy(&rx, true, editable_policy());
        w.render_frame(cx);
        assert_eq!(w.find("clash-group-0").label(), Some("Media · Alpha"));
        assert_eq!(w.find("clash-group-1").label(), Some("Work · Alpha"));
        w.click("exit-tab-订阅内置规则", cx);
        assert_eq!(w.find("clash-rule-group-1").label(), Some("Alpha"));
        assert!(w.try_find("clash-global").is_none());
        assert!(w.try_find("clash-member-0").is_none());
        w.click("clash-rule-group-1", cx);
        assert!(w.try_find("clash-rule-group-1").is_none());
        assert!(w.find("clash-member-0").visible());
        w.click(SharedString::from(format!("exit-edit-{id}")), cx);
        return_editor_link(&rx, id, SAVED_URL);
        w.render_frame(cx);
        assert!(rx.is_empty());
        assert_eq!(w.find("subscription-url").value(), Some(SAVED_URL));
        assert!(w.try_find("clash-rule-target-2").is_none());
        w.click("clash-rule-target-1", cx);
        w.click("clash-member-1", cx);
        w.click("clash-rule-target-0", cx);
        w.click("clash-member-0", cx);
        w.click("save-edit", cx);
        let Action::SaveMihomo(version, cfg, pid, edit) = rx.try_recv().unwrap() else {
            panic!()
        };
        assert_eq!(pid, id);
        assert!(edit.link.is_none() && edit.draft.saved());
        let defaults = &cfg.clash_defaults[&id];
        assert_eq!(defaults.choices[&choice_key("Work")], choice_key("Beta"));
        assert_eq!(defaults.choices[&choice_key("Media")], choice_key("Alpha"));
        let previous = client.view();
        assert_eq!(previous.config.profiles, cfg.profiles);
        validate_edit(&previous, &cfg, Some(&(pid, edit))).unwrap();
        client.apply_test_save(version, cfg);
        w.render_frame(cx);
        return_clash_policy(&rx, true, editable_policy());
        w.render_frame(cx);
        assert_eq!(w.find("clash-group-0").label(), Some("Media · Alpha"));
        assert_eq!(w.find("clash-group-1").label(), Some("Work · Beta"));
        w.click("exit-tab-订阅内置规则", cx);
        assert_eq!(w.find("clash-rule-group-1").label(), Some("Beta"));
        w.click("exit-tab-订阅与策略组", cx);
        assert!(rx.is_empty());
        w.click(SharedString::from(format!("exit-edit-{id}")), cx);
        return_editor_link(&rx, id, SAVED_URL);
        w.render_frame(cx);
        assert!(rx.is_empty());
        assert!(w.find("clash-reset").visible());
        w.click("clash-preview", cx);
        let Action::PreviewClash {
            saved: false,
            source: None,
            reply,
            ..
        } = rx.try_recv().unwrap()
        else {
            panic!()
        };
        assert!(reply.try_send(Err(Fault::SubscriptionDownload)).is_ok());
        w.render_frame(cx);
        w.click("save-edit", cx);
        assert!(rx.is_empty());
        w.click("clash-keep", cx);
        w.click("clash-preview", cx);
        let Action::PreviewClash {
            saved: false,
            reply: cancelled,
            ..
        } = rx.try_recv().unwrap()
        else {
            panic!()
        };
        w.click("clash-preview", cx);
        assert!(cancelled.is_closed());
        w.click("save-edit", cx);
        let Action::SaveMihomo(_, cfg, _, edit) = rx.try_recv().unwrap() else {
            panic!()
        };
        assert_eq!(client.view().config.clash_defaults, cfg.clash_defaults);
        assert!(edit.link.is_none() && edit.draft.saved());
        assert!(rx.is_empty());
    });
}

#[gpui_kit::test]
fn mihomo_group_pages_keep_plugin_indices_and_reveal_referenced_global(cx: &mut TestAppContext) {
    let config = saved();
    let id = config.profiles[0].id;
    mount(cx, 960., 1260., config, |w, client, rx, cx| {
        let mut state = editable_policy();
        let group = |name: &str, selected: &str| ClashGroup {
            name: name.into(),
            selected: Some(0),
            members: vec![selected.into(), "Beta".into()],
        };
        state.groups.insert(1, group("GLOBAL", "Media"));
        state.groups.extend([
            group("AI", "Work"),
            group("Video", "DIRECT"),
            group("Backup", "REJECT"),
            group("Other", "Auto"),
            group("Last", "Alpha"),
        ]);
        Arc::make_mut(state.catalog.as_mut().unwrap())
            .automatic
            .push(ClashAutomatic {
                name: "Auto".into(),
                kind: "fallback".into(),
                members: vec!["Alpha".into()],
                total: 1,
            });
        let publish = |state: &ClashState, revision| {
            let mut status = ready_status(id, revision, vec![]);
            status.clash = Some(Arc::new(state.clone()));
            client.test_status(status);
        };
        publish(&state, 11);
        w.render_frame(cx);
        w.click("exit-manage", cx);
        assert!(w.try_find("clash-group-1").is_none());
        assert_eq!(w.find("clash-group-3").label(), Some("AI · Work → Alpha"));
        assert_eq!(w.find("clash-group-4").label(), Some("Video · 直连 DIRECT"));
        assert_eq!(
            w.find("clash-group-5").label(),
            Some("Backup · 拒绝 REJECT")
        );
        assert_eq!(
            w.find("clash-group-6").label(),
            Some("Other · Auto · fallback")
        );
        w.click("clash-groups-next", cx);
        assert_eq!(w.find("clash-group-7").label(), Some("Last · Alpha"));
        assert_eq!(
            w.find("clash-group-8").label(),
            Some("Auto · 由内核选择 · fallback")
        );
        w.click("clash-member-1", cx);
        assert!(matches!(
            rx.try_recv(),
            Ok(Action::Clash(
                _,
                11,
                ClashChoice::Select {
                    group: 7,
                    member: 1
                }
            ))
        ));
        w.click("clash-groups-prev", cx);
        let route = &mut Arc::make_mut(state.catalog.as_mut().unwrap()).routes[0];
        route.target = "GLOBAL".into();
        route.hit.text = "DOMAIN,app1.test,GLOBAL".into();
        publish(&state, 12);
        w.render_frame(cx);
        assert_eq!(
            w.find("clash-group-1").label(),
            Some("GLOBAL · Media → Alpha")
        );
        w.click("clash-group-1", cx);
        w.click("clash-member-1", cx);
        assert!(matches!(
            rx.try_recv(),
            Ok(Action::Clash(
                _,
                12,
                ClashChoice::Select {
                    group: 1,
                    member: 1
                }
            ))
        ));
        state.mode = ClashMode::Direct;
        publish(&state, 13);
        w.render_frame(cx);
        assert!(w.try_find("clash-member-1").is_none());
        w.click("exit-tab-订阅内置规则", cx);
        assert!(w.find("clash-rule-group-0").visible());
        assert!(rx.is_empty());
    });
}

#[gpui_kit::test]
fn clash_subscription_choices_survive_egress_and_reopen(cx: &mut TestAppContext) {
    mount(
        cx,
        1080.,
        1460.,
        Settings::default(),
        |w, client, rx, cx| {
            w.click("exit-add", cx);
            w.click("订阅名称", cx);
            w.input("订阅", cx);
            w.click("subscription-url", cx);
            w.input("https://subscription.test/fixture", cx);
            w.click("clash-preview", cx);
            return_clash_policy(&rx, false, editable_policy());
            w.render_frame(cx);
            w.click("clash-group-1", cx);
            w.click("clash-member-1", cx);
            w.click("save-edit", cx);
            let Action::SaveMihomo(version, cfg, id, edit) = rx.try_recv().unwrap() else {
                panic!("pulled policy must be saved with its source")
            };
            assert!(edit.link.is_some() && !edit.draft.saved());
            assert_eq!(cfg.profiles[0].gateway, "https://subscription.test");
            validate_edit(&client.view(), &cfg, Some(&(id, edit))).unwrap();
            client.apply_test_save(version, cfg);
            client.test_saved_link(id);
            w.render_frame(cx);
            return_clash_policy(&rx, true, editable_policy());
            w.render_frame(cx);
            assert!(w.try_find("check-gateway").is_none());
            assert_eq!(w.find("clash-group-1").label(), Some("Work · Beta"));
            w.click(SharedString::from(format!("exit-edit-{id}")), cx);
            return_editor_link(&rx, id, "https://subscription.test/fixture");
            w.render_frame(cx);
            assert_eq!(w.find("clash-preview").label(), Some("重新拉取订阅"));
            w.click("clash-group-1", cx);
            w.click("clash-member-0", cx);
            w.click("save-edit", cx);
            let Action::SaveMihomo(_, cfg, _, edit) = rx.try_recv().unwrap() else {
                panic!()
            };
            assert!(edit.link.is_none() && edit.draft.saved());
            assert_eq!(
                cfg.clash_defaults[&id].choices[&choice_key("Work")],
                choice_key("Alpha")
            );
            validate_edit(&client.view(), &cfg, Some(&(id, edit))).unwrap();
            assert!(rx.is_empty());
        },
    );
}

#[gpui_kit::test]
fn mihomo_failed_replacement_can_restore_the_saved_subscription_without_a_request(
    cx: &mut TestAppContext,
) {
    let cfg = saved();
    let id = cfg.profiles[0].id;
    mount(cx, 1080., 1400., cfg, |w, client, rx, cx| {
        client.test_saved_link(id);
        w.click("exit-manage", cx);
        return_clash_policy(&rx, true, editable_policy());
        w.render_frame(cx);
        w.click(SharedString::from(format!("exit-edit-{id}")), cx);
        return_editor_link(&rx, id, SAVED_URL);
        w.render_frame(cx);
        assert!(w.try_find("clash-restore-link").is_none());
        w.click("subscription-url", cx);
        select_all(w, cx);
        w.input("https://subscription.test/replacement", cx);
        w.click("clash-preview", cx);
        let Action::PreviewClash {
            saved: false,
            source: Some(_),
            reply,
            ..
        } = rx.try_recv().unwrap()
        else {
            panic!()
        };
        assert!(
            reply
                .try_send(Err(
                    pagalink_contracts::SubscriptionFailure::Http(429).into()
                ))
                .is_ok()
        );
        w.render_frame(cx);
        w.click("save-edit", cx);
        assert!(rx.is_empty());
        w.click("clash-restore-link", cx);
        w.render_frame(cx);
        assert_eq!(w.find("subscription-url").value(), Some(SAVED_URL));
        return_clash_policy(&rx, true, editable_policy());
        w.render_frame(cx);
        assert!(rx.is_empty() && w.try_find("clash-restore-link").is_none());
        w.click("clash-preview", cx);
        let Action::PreviewClash {
            source: None,
            saved: false,
            draft,
            ..
        } = rx.try_recv().unwrap()
        else {
            panic!()
        };
        assert_eq!(*draft, client.view().config.profiles[0]);
        assert!(rx.is_empty());
    });
}

#[gpui_kit::test]
fn late_editor_read_does_not_replace_typed_query_or_reuse_old_policy(cx: &mut TestAppContext) {
    let cfg = saved();
    let id = cfg.profiles[0].id;
    let before = cfg.profiles[0].clash_source();
    mount(cx, 1080., 1400., cfg, |w, client, rx, cx| {
        client.test_saved_link(id);
        w.click("exit-manage", cx);
        return_clash_policy(&rx, true, editable_policy());
        w.render_frame(cx);
        assert!(rx.is_empty());
        w.click(SharedString::from(format!("exit-edit-{id}")), cx);
        w.click("subscription-url", cx);
        let changed = "https://subscription.test/fixture?key=updated";
        w.input(changed, cx);
        return_editor_link(&rx, id, SAVED_URL);
        w.render_frame(cx);
        assert_eq!(w.find("subscription-url").value(), Some(changed));
        w.click("save-edit", cx);
        assert!(rx.is_empty());
        w.click("clash-preview", cx);
        return_clash_policy(&rx, false, editable_policy());
        w.render_frame(cx);
        w.click("save-edit", cx);
        let Action::SaveMihomo(_, cfg, _, edit) = rx.try_recv().unwrap() else {
            panic!()
        };
        assert_ne!(cfg.profiles[0].clash_source(), before);
        assert!(edit.link.as_ref().unwrap().matches(changed.as_bytes()));
        validate_edit(&client.view(), &cfg, Some(&(id, edit))).unwrap();
    });
}

#[gpui_kit::test]
fn mihomo_legacy_editor_loads_once_and_revalidates_members_after_refresh(cx: &mut TestAppContext) {
    let settings = saved();
    let id = settings.profiles[0].id;
    mount(cx, 1080., 1400., settings, |w, client, rx, cx| {
        client.test_saved_link(id);
        w.click("exit-manage", cx);
        w.click(SharedString::from(format!("exit-edit-{id}")), cx);
        let Action::PreviewClash {
            saved: true,
            source: None,
            reply,
            ..
        } = rx.try_recv().unwrap()
        else {
            panic!()
        };
        assert!(reply.try_send(Ok(DraftEvent::NeedsPull)).is_ok());
        return_editor_link(&rx, id, SAVED_URL);
        w.render_frame(cx);
        w.click("save-edit", cx);
        assert!(rx.is_empty());
        w.click("clash-preview", cx);
        return_clash_policy(&rx, false, editable_policy());
        w.render_frame(cx);
        w.click("clash-member-1", cx);
        w.click("clash-preview", cx);
        let mut next = editable_policy();
        next.groups[0].members[1] = "Gamma".into();
        return_clash_policy(&rx, false, next);
        w.render_frame(cx);
        w.click("save-edit", cx);
        assert!(rx.is_empty());
        w.click("clash-member-1", cx);
        w.click("save-edit", cx);
        let Action::SaveMihomo(_, cfg, pid, edit) = rx.try_recv().unwrap() else {
            panic!()
        };
        assert!(edit.link.is_none() && !edit.draft.saved());
        assert_eq!(
            cfg.clash_defaults[&id].choices[&choice_key("Media")],
            choice_key("Gamma")
        );
        validate_edit(&client.view(), &cfg, Some(&(pid, edit))).unwrap();
        assert!(rx.is_empty());
    });
}
