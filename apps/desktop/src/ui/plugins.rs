//! Local probing and explicit release discovery are independent operations.
use super::*;
use crate::{backend::PluginInventory, update::Command};
use pagalink_app_core::update::PluginOffer;
use semver::Version;

fn inventory_status(
    inventory: &PluginInventory,
    protocol: Protocol,
    c: Colors,
) -> (&'static str, u32) {
    match inventory.versions.get(protocol.plugin().id) {
        Some(Ok(_)) => ("可用", c.good),
        Some(Err(Fault::MissingProcess)) => ("无法启动", c.bad),
        Some(Err(Fault::PluginMismatch)) => ("握手失败", c.bad),
        Some(Err(Fault::PluginVersion)) => ("版本不符", c.bad),
        Some(Err(Fault::PluginCapability)) => ("缺少能力", c.bad),
        Some(Err(_)) => ("读取失败", c.bad),
        None if inventory.reading => ("读取中", c.blue),
        None if inventory.read_at.is_none() => ("未读取", c.sub),
        None => ("读取失败", c.bad),
    }
}

fn offer<'a>(v: &'a View, id: &str) -> Option<&'a PluginOffer> {
    let local = v.plugins.versions.get(id)?.as_ref().ok()?;
    let installed = Version::parse(&local.version).ok()?;
    v.update
        .plugins
        .offers
        .iter()
        .find(|o| o.id == id && Version::parse(&o.version).is_ok_and(|version| version > installed))
}

pub(super) fn available_update_count(v: &View) -> usize {
    Protocol::SUPPORTED
        .iter()
        .filter(|protocol| offer(v, protocol.plugin().id).is_some())
        .count()
}

fn selectable(v: &View) -> bool {
    !v.plugins.reading
        && !v.update.plugins.checking
        && !v.update.desktop.busy()
        && v.update.plugin.is_none()
}

fn plugin_row(v: &View, protocol: Protocol, c: Colors, cx: &mut Ui) -> impl IntoElement {
    let id = protocol.plugin().id;
    let (status, color) = inventory_status(&v.plugins, protocol, c);
    let local = v.plugins.versions.get(id).and_then(|r| r.as_ref().ok());
    let version = local.map_or("—", |b| b.version.as_str());
    let ipc = local.map_or_else(|| "—".to_owned(), |b| b.ipc.to_string());
    let mut count = 0;
    let mut online = 0;
    let mut different = std::collections::BTreeSet::new();
    for p in v.config.profiles.iter().filter(|p| p.protocol == protocol) {
        count += 1;
        if let Some(s) = v.sessions.get(&p.id).filter(|s| s.phase == Phase::Ready) {
            online += 1;
            if let Some(running) = s.plugin_version.as_ref()
                && !v.plugins.reading
                && Some(running) != local
            {
                different.insert(running);
            }
        }
    }
    let usage = if count == 0 {
        "未配置".to_owned()
    } else {
        format!("{online} / {count}")
    };
    let mut description = format!(
        "{} · {version} · IPC {ipc} · {usage} · {status}",
        protocol.label()
    );
    let update = if let Some(next) = offer(v, id) {
        description.push_str(&format!(" · 可更新至 {}", next.version));
        let next = next.clone();
        if selectable(v) {
            btn(
                cx,
                c,
                format!("update-plugin-{id}"),
                "download",
                format!("更新 {}", next.version),
                Style::On,
                move |s, w, cx| {
                    if let Err(error) = s
                        .client
                        .send(Action::Update(Command::SelectPlugin(next.clone())))
                    {
                        s.error = Some(error.to_string());
                        cx.notify();
                        return;
                    }
                    s.show_update_dialog(Some(next.key()), w, cx);
                },
            )
        } else {
            text(format!("可更新 {}", next.version), 12., c.cyan).into_any_element()
        }
    } else {
        let label = if v.update.plugins.checking {
            "检查中"
        } else if v.update.plugins.checked && local.is_some() {
            "暂无更新"
        } else {
            "—"
        };
        text(label, 12., c.muted).into_any_element()
    };
    let notes = different
        .into_iter()
        .map(|running| {
            let note = format!(
                "在线 VPN 仍在使用 {} · IPC {}",
                running.version, running.ipc
            );
            description.push_str(" · ");
            description.push_str(&note);
            text(note, 12., c.warn).ml(px(44.))
        })
        .collect::<Vec<_>>();
    let item = col().id(SharedString::from(format!("plugin-{id}")));
    #[cfg(test)]
    let item = gpui_kit::test::TestSupportExt::test_support(item);
    item.aria_label(description)
        .flex_none()
        .gap(px(5.))
        .px(px(16.))
        .py(px(12.))
        .child(
            row()
                .child(
                    row()
                        .flex_1()
                        .min_w_0()
                        .child(protocol_mark(protocol, c).size(px(32.)))
                        .child(title(protocol.label(), 14., c.ink).truncate()),
                )
                .child(
                    text(
                        version.to_owned(),
                        13.,
                        if local.is_some() { c.ink } else { c.sub },
                    )
                    .font_family(mono_font())
                    .flex_1()
                    .min_w_0(),
                )
                .child(
                    text(ipc, 13., c.sub)
                        .font_family(mono_font())
                        .w(px(56.))
                        .flex_none(),
                )
                .child(
                    text(usage, 13., if online > 0 { c.ink } else { c.sub })
                        .w(px(96.))
                        .flex_none(),
                )
                .child(
                    row()
                        .w(px(86.))
                        .flex_none()
                        .child(state_chip(status, color, c)),
                )
                .child(row().w(px(126.)).flex_none().justify_end().child(update)),
        )
        .children(notes)
}

impl Dashboard {
    pub(super) fn plugins(&self, v: &View, c: Colors, cx: &mut Ui) -> Div {
        let inventory = &v.plugins;
        let total = Protocol::SUPPORTED.len();
        let summary = if inventory.reading {
            format!(
                "正在读取本机插件版本  ·  {} / {total}",
                inventory.versions.len()
            )
        } else if inventory.read_at.is_none() {
            format!("共 {total} 个 VPN 插件")
        } else {
            let updates = available_update_count(v);
            if updates > 0 {
                format!(
                    "共 {total} 个 VPN 插件，{} 个可用  ·  {updates} 个可更新",
                    inventory.available()
                )
            } else {
                format!("共 {total} 个 VPN 插件，{} 个可用", inventory.available())
            }
        };
        let heading = row()
            .justify_between()
            .child(header("插件管理", summary, c));
        let heading = if inventory.reading {
            heading.child(subtitle("正在读取…", c))
        } else {
            heading.child(btn(
                cx,
                c,
                "read-plugin-versions",
                "refresh-cw",
                "重新读取",
                Style::Normal,
                |s, _, _| s.send(Action::ReadPluginVersions),
            ))
        };
        let heading =
            if let Some(release) = v.update.plugin.as_ref().and_then(|p| p.release.as_ref()) {
                let key = release.key();
                heading.child(btn(
                    cx,
                    c,
                    "plugin-update-progress",
                    "arrow-up-right",
                    "查看插件更新",
                    Style::Primary,
                    move |s, w, cx| s.show_update_dialog(Some(key.clone()), w, cx),
                ))
            } else if v.update.plugins.checking {
                heading.child(subtitle("正在检查更新…", c))
            } else if !inventory.reading && !v.temporary {
                heading.child(btn(
                    cx,
                    c,
                    "check-plugin-updates",
                    "download",
                    "检查插件更新",
                    Style::Primary,
                    |s, _, _| s.send(Action::Update(Command::CheckPlugins)),
                ))
            } else {
                heading
            };
        let mut table = card(c).p_0().gap_0().overflow_hidden().child(
            row()
                .bg(rgb(c.surface_alt))
                .px(px(16.))
                .py(px(10.))
                .child(title("VPN 插件", 11.5, c.muted).flex_1().min_w_0())
                .child(title("本机版本", 11.5, c.muted).flex_1().min_w_0())
                .child(title("IPC", 11.5, c.muted).w(px(56.)).flex_none())
                .child(title("在线 / 已配置", 11.5, c.muted).w(px(96.)).flex_none())
                .child(title("插件状态", 11.5, c.muted).w(px(86.)).flex_none())
                .child(row().w(px(126.)).flex_none().justify_end().child(title(
                    "可用更新",
                    11.5,
                    c.muted,
                ))),
        );
        for &protocol in Protocol::SUPPORTED {
            table = table.child(line(c)).child(plugin_row(v, protocol, c, cx));
        }
        let footer = row()
            .justify_between()
            .child(text(
                format!("主程序支持 IPC {}–{}", wire::BASELINE, wire::VERSION),
                12.,
                c.sub,
            ))
            .when_some(inventory.read_at, |r, time| {
                r.child(text(
                    format!("最近读取 {}", profiles::local_time(Some(time), "%H:%M:%S")),
                    12.,
                    c.sub,
                ))
            });
        col()
            .child(heading)
            .when(v.update.desktop.busy(), |r| {
                r.child(text(
                    "可检查插件版本。请先完成或取消主程序更新，再下载插件。",
                    12.5,
                    c.sub,
                ))
            })
            .when_some(v.update.plugins.error, |r, error| {
                r.child(text(error, 12.5, c.bad))
            })
            .child(table)
            .child(footer)
    }
}
