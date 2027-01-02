use super::*;
use crate::update::{Command, Phase as UpdatePhase};

#[gpui_kit::test]
fn plugin_updates_require_a_newer_local_match_and_explicit_selection(cx: &mut TestAppContext) {
    mount(cx, 860., 600., Settings::default(), |w, client, rx, cx| {
        w.click("blocks", cx);
        assert!(matches!(rx.try_recv(), Ok(Action::ReadPluginVersions)));
        let mut inventory = PluginInventory {
            read_at: Some(1_800_000_000),
            ..Default::default()
        };
        inventory
            .versions
            .insert("atrust", Ok(plugin_build("0.2.9", VERSION)));
        client.test_plugins(Arc::new(inventory.clone()));
        w.render_frame(cx);
        assert!(w.try_find("update-plugin-atrust").is_none());
        w.click("check-plugin-updates", cx);
        assert!(matches!(
            rx.try_recv(),
            Ok(Action::Update(Command::CheckPlugins))
        ));
        assert!(rx.is_empty());
        client.test_update(crate::update::preview_plugins(false));
        w.render_frame(cx);
        assert!(w.try_find("update-plugin-easyconnect").is_none());
        assert!(
            w.find("plugin-atrust")
                .label()
                .unwrap()
                .contains("可更新至 0.3.1")
        );
        assert!(
            w.find("blocks")
                .label()
                .unwrap()
                .contains("有 1 个插件可更新")
        );
        w.click("update-plugin-atrust", cx);
        assert!(
            matches!(rx.try_recv(), Ok(Action::Update(Command::SelectPlugin(p))) if p.id == "atrust" && p.version == "0.3.1")
        );
        assert!(rx.is_empty());
        w.render_frame(cx);
        assert!(w.try_find("close-update-dialog").is_some());
        assert!(w.try_find("download-update").is_none());
        let mut selected = crate::update::preview_plugins(true);
        client.test_update(selected.clone());
        w.render_frame(cx);
        assert!(w.try_find("download-desktop-only").is_none());
        assert!(w.try_find("check-update").is_none());
        assert!(w.try_find("auto-update").is_none());
        w.click("download-update", cx);
        assert!(
            matches!(rx.try_recv(), Ok(Action::Update(Command::Download(tag))) if tag == "plugin-atrust-v0.3.1")
        );
        selected.plugin.as_mut().unwrap().phase = UpdatePhase::Downloading(45);
        client.test_update(selected.clone());
        w.render_frame(cx);
        assert!(w.find("blocks").label().unwrap().contains("下载中 45%"));
        selected.plugin.as_mut().unwrap().phase = UpdatePhase::Ready;
        client.test_update(selected);
        w.render_frame(cx);
        assert!(w.find("blocks").label().unwrap().contains("待安装"));
        w.click("install-update", cx);
        assert!(
            matches!(rx.try_recv(), Ok(Action::Update(Command::Install(tag))) if tag == "plugin-atrust-v0.3.1")
        );
        w.click("close-update-dialog", cx);
        client.test_update(crate::update::preview_plugins(false));
        for local in ["0.3.1", "0.10.0"] {
            inventory
                .versions
                .insert("atrust", Ok(plugin_build(local, VERSION)));
            client.test_plugins(Arc::new(inventory.clone()));
            w.render_frame(cx);
            assert!(w.try_find("update-plugin-atrust").is_none());
            assert_eq!(w.find("blocks").label().unwrap(), "插件管理");
        }
    });
}

#[gpui_kit::test]
fn plugin_install_stays_on_the_plugins_page_while_desktop_checks_are_available(
    cx: &mut TestAppContext,
) {
    mount(cx, 1120., 800., Settings::default(), |w, client, rx, cx| {
        let mut status = crate::update::preview_plugins(true);
        status.plugin.as_mut().unwrap().phase = UpdatePhase::Ready;
        status.desktop = crate::update::preview().desktop;
        client.test_update(status);
        w.render_frame(cx);
        let badge = w.find("version-badge");
        let ver_label = badge.label().unwrap();
        assert!(ver_label.contains(env!("CARGO_PKG_VERSION")));
        assert!(ver_label.contains("v0.1.1"));
        assert!(w.find("blocks").label().unwrap().contains("待安装"));
        w.click("version-badge", cx);
        assert!(w.try_find("install-update").is_none());
        assert!(w.try_find("download-update").is_none());
        assert!(w.try_find("auto-update").is_some());
        w.click("check-update", cx);
        assert!(matches!(rx.try_recv(), Ok(Action::Update(Command::Check))));
        w.click("close-update-dialog", cx);
        w.click("blocks", cx);
        assert!(matches!(rx.try_recv(), Ok(Action::ReadPluginVersions)));
        w.click("plugin-update-progress", cx);
        assert!(w.try_find("check-update").is_none());
        assert!(w.try_find("auto-update").is_none());
        w.click("install-update", cx);
        assert!(
            matches!(rx.try_recv(), Ok(Action::Update(Command::Install(tag))) if tag == "plugin-atrust-v0.3.1")
        );
        assert!(rx.is_empty());
    });
}

#[gpui_kit::test]
fn desktop_update_has_one_download_action_and_retries_it(cx: &mut TestAppContext) {
    mount(cx, 860., 600., Settings::default(), |w, client, rx, cx| {
        let mut status = crate::update::preview();
        client.test_update(status.clone());
        w.render_frame(cx);
        w.click("view-update", cx);
        assert!(matches!(
            rx.try_recv(),
            Ok(Action::Update(Command::Dismiss))
        ));
        assert!(w.try_find("download-desktop-only").is_none());
        assert!(w.try_find("check-plugin-updates").is_none());
        w.click("download-update", cx);
        assert!(
            matches!(rx.try_recv(), Ok(Action::Update(Command::Download(tag))) if tag == "v0.1.1")
        );
        status.desktop.error = true;
        status.desktop.message = "临时测试下载失败。";
        client.test_update(status);
        w.render_frame(cx);
        w.click("retry-update", cx);
        assert!(
            matches!(rx.try_recv(), Ok(Action::Update(Command::Download(tag))) if tag == "v0.1.1")
        );
        assert!(rx.is_empty());
    });
}
