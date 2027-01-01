//! Keyboard-first command palette (`Cmd+K` / `Ctrl+K`) for rapid VPN switching,
//! read-only route lookup, and navigation.
use super::*;
use gpui_kit::component::input::{Input, InputEvent, InputState};

pub(super) struct CommandPalette {
    input: Entity<InputState>,
    _subs: Vec<Subscription>,
    selected: usize,
    focus: FocusHandle,
    previous: Option<FocusHandle>,
}

enum PaletteCommand {
    Diagnose(Target),
    Connect(Uuid),
    Disconnect(Uuid),
    Open(Page),
    OpenUpdate,
    OpenConflicts,
    EgressRules,
    AddEgress,
    SwitchEgress(Uuid),
    ToggleTunnel,
    SetAppearance(Appearance),
}

struct PaletteItem {
    id: SharedString,
    icon: Glyph,
    accent: u32,
    title: SharedString,
    detail: SharedString,
    badge: Option<&'static str>,
    command: PaletteCommand,
}

impl CommandPalette {
    fn open(window: &mut Window, cx: &mut Ui) -> Self {
        let previous = w_focus(window, cx);
        let focus = cx.focus_handle();
        let input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("搜索 VPN、跳转页面，或输入域名/IP:端口查归属…")
        });
        input.update(cx, |state, cx| state.focus(window, cx));
        let subs = vec![
            cx.subscribe(&input, |s: &mut Dashboard, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change)
                    && let Some(p) = &mut s.palette
                {
                    p.selected = 0;
                    cx.notify();
                }
            }),
            cx.subscribe_in(
                &input,
                window,
                |s: &mut Dashboard, _, event: &InputEvent, w, cx| {
                    if let InputEvent::PressEnter {
                        secondary: false,
                        shift: false,
                    } = event
                    {
                        s.execute_selected_palette_item(w, cx);
                    }
                },
            ),
        ];
        Self {
            input,
            _subs: subs,
            selected: 0,
            focus,
            previous,
        }
    }
}

fn w_focus(window: &Window, cx: &App) -> Option<FocusHandle> {
    window.focused(cx)
}

fn lookup_target(query: &str) -> Option<Target> {
    let trimmed = query.trim();
    if trimmed.is_empty() || trimmed.contains(' ') {
        return None;
    }
    if trimmed.contains([':', '.']) {
        return Target::diagnostic(trimmed).ok();
    }
    None
}

impl Dashboard {
    pub(super) fn toggle_palette(&mut self, w: &mut Window, cx: &mut Ui) {
        if self.batch.is_some()
            || self.certificate_dialog.is_some()
            || self.update_dialog.is_some()
            || self.transfer.is_some()
        {
            return;
        }
        if self.palette.is_some() {
            self.close_palette(w, cx);
        } else {
            self.palette = Some(CommandPalette::open(w, cx));
            cx.notify();
        }
    }

    pub(super) fn close_palette(&mut self, w: &mut Window, cx: &mut Ui) {
        if let Some(palette) = self.palette.take()
            && let Some(prev) = palette.previous
        {
            w.focus(&prev, cx);
        }
        cx.notify();
    }

    #[cfg(all(feature = "visual-check", debug_assertions))]
    pub(crate) fn preview_palette(&mut self, w: &mut Window, cx: &mut Ui) {
        let mut palette = CommandPalette::open(w, cx);
        palette
            .input
            .update(cx, |s, cx| s.set_value("code.example.com:443", w, cx));
        palette.selected = 0;
        self.palette = Some(palette);
        cx.notify();
    }

    fn palette_items(
        &self,
        v: &View,
        unresolved: usize,
        query: &str,
        c: Colors,
    ) -> Vec<PaletteItem> {
        let needle = query.trim().to_ascii_lowercase();
        let matches = |a: &str, b: &str| {
            needle.is_empty()
                || a.to_ascii_lowercase().contains(&needle)
                || b.to_ascii_lowercase().contains(&needle)
        };
        let mut items = Vec::new();

        // Instant read-only route preview when query looks like a host or endpoint.
        if let Some(target) = lookup_target(query) {
            let d = self.client.engine.diagnose(None, &target);
            let owner_names: Vec<&str> = v
                .config
                .profiles
                .iter()
                .filter(|p| d.decision.owners.contains(&p.id))
                .map(|p| p.alias.as_str())
                .collect();
            let detail = if d.decision.source == Some(Source::LocalNetwork) {
                "本地物理网络直连".to_owned()
            } else if !owner_names.is_empty() {
                match d.authorization {
                    Ok(rev) => format!("归属 {}  ·  资源版本 {rev}", owner_names.join("、")),
                    Err(err) => format!("候选 {}  ·  {err}", owner_names.join("、")),
                }
            } else {
                match d.authorization {
                    Ok(_) => "已匹配当前在线路由".to_owned(),
                    Err(err) => err.to_string(),
                }
            };
            let accent =
                if d.authorization.is_ok() || d.decision.source == Some(Source::LocalNetwork) {
                    c.good
                } else if d.decision.owners.len() > 1 {
                    c.warn
                } else {
                    c.cyan
                };
            items.push(PaletteItem {
                id: SharedString::from("palette-diagnose-target"),
                icon: Glyph::Symbol("activity"),
                accent,
                title: SharedString::from(format!("诊断路由  {target}")),
                detail: SharedString::from(detail),
                badge: Some("实时查询"),
                command: PaletteCommand::Diagnose(target),
            });
        }

        for (id, title, detail, command) in [
            (
                "egress",
                "打开流量出口",
                "Clash(Mihomo) 订阅与策略组",
                PaletteCommand::Open(Page::Egress),
            ),
            (
                "egress-rules",
                "管理出口路由规则",
                "自定义分组、映射与规则顺序",
                PaletteCommand::EgressRules,
            ),
            (
                "egress-add",
                "添加出口订阅",
                "拉取并配置 Clash(Mihomo) 订阅",
                PaletteCommand::AddEgress,
            ),
        ] {
            if matches(title, detail) && !(v.temporary && id == "egress-add") {
                items.push(PaletteItem {
                    id: format!("palette-{id}").into(),
                    icon: Glyph::Vpn(Protocol::Mihomo),
                    accent: c.cyan,
                    title: title.into(),
                    detail: detail.into(),
                    badge: None,
                    command,
                });
            }
        }
        for p in v.egress_profiles() {
            let label = format!("切换出口订阅  ·  {}", p.alias);
            if matches(&label, "Clash Mihomo") && !v.phase(p.id).active() {
                items.push(PaletteItem {
                    id: format!("palette-switch-{}", p.id).into(),
                    icon: Glyph::Symbol("route"),
                    accent: c.cyan,
                    title: label.into(),
                    detail: if v.active_egress().is_some() {
                        "停用当前出口并启用该订阅"
                    } else {
                        "选择订阅，保持出口关闭"
                    }
                    .into(),
                    badge: None,
                    command: PaletteCommand::SwitchEgress(p.id),
                });
            }
        }
        for p in v.matrix_profiles() {
            let phase = v.phase(p.id);
            let proto = p.protocol.label();
            let status = v.phase_label(p.id);
            let searchable = format!("{} {} {}", p.alias, proto, p.gateway);
            if matches(&searchable, status)
                || (lookup_target(query).is_some() && !needle.is_empty())
            {
                if phase == Phase::Waiting {
                    items.push(PaletteItem {
                        id: SharedString::from(format!("palette-verify-{}", p.id)),
                        icon: Glyph::Symbol("shield-check"),
                        accent: c.warn,
                        title: SharedString::from(format!("去验证  ·  {}", p.alias)),
                        detail: SharedString::from(format!("{proto}  ·  {status}")),
                        badge: Some("待处理"),
                        command: PaletteCommand::Open(Page::Details(p.id)),
                    });
                } else if phase.active() {
                    items.push(PaletteItem {
                        id: SharedString::from(format!("palette-stop-{}", p.id)),
                        icon: Glyph::Symbol("unplug"),
                        accent: c.bad,
                        title: SharedString::from(format!("断开  ·  {}", p.alias)),
                        detail: SharedString::from(format!("{proto}  ·  {status}")),
                        badge: None,
                        command: PaletteCommand::Disconnect(p.id),
                    });
                } else {
                    items.push(PaletteItem {
                        id: SharedString::from(format!("palette-start-{}", p.id)),
                        icon: Glyph::Symbol("play"),
                        accent: c.good,
                        title: SharedString::from(format!("连接  ·  {}", p.alias)),
                        detail: SharedString::from(format!("{proto}  ·  {status}")),
                        badge: None,
                        command: PaletteCommand::Connect(p.id),
                    });
                }
                if matches(&searchable, "详情") {
                    items.push(PaletteItem {
                        id: SharedString::from(format!("palette-detail-{}", p.id)),
                        icon: Glyph::Vpn(p.protocol),
                        accent: c.blue,
                        title: SharedString::from(format!("查看详情  ·  {}", p.alias)),
                        detail: SharedString::from(format!("{proto}  ·  {}", p.gateway)),
                        badge: None,
                        command: PaletteCommand::Open(Page::Details(p.id)),
                    });
                }
            }
        }

        if unresolved > 0 && matches("路由冲突 conflict", "待选择") {
            items.push(PaletteItem {
                id: SharedString::from("palette-conflicts"),
                icon: Glyph::Symbol("circle-alert"),
                accent: c.warn,
                title: SharedString::from(format!("处理路由冲突（{unresolved} 项待选择）")),
                detail: SharedString::from("跳转至统一路由的冲突选择视图"),
                badge: Some("推荐"),
                command: PaletteCommand::OpenConflicts,
            });
        }

        if v.capabilities.supports_tunnel
            && v.service == pagalink_tun::ServiceState::Ready
            && matches("虚拟网卡 utun tunnel 开关", "启用 停用")
        {
            let on = v.config.tunnel_enabled;
            items.push(PaletteItem {
                id: SharedString::from("palette-tunnel"),
                icon: Glyph::Symbol("network"),
                accent: if on { c.warn } else { c.cyan },
                title: SharedString::from(if on {
                    "停用虚拟网卡"
                } else {
                    "启用虚拟网卡"
                }),
                detail: SharedString::from(v.unified_status()),
                badge: None,
                command: PaletteCommand::ToggleTunnel,
            });
        }

        if matches(
            "应用更新 主程序更新 检查更新 升级 update release",
            "下载 校验 重启",
        ) {
            let (title, detail, badge, accent) = match v.update.desktop.phase {
                crate::update::Phase::Available => {
                    let tag = v
                        .update
                        .desktop
                        .release
                        .as_ref()
                        .map_or("新版本", |r| r.tag.as_str());
                    (
                        format!("查看可用更新 {tag}"),
                        "查看 Markdown 更新说明并下载安装",
                        Some("新版本"),
                        c.cyan,
                    )
                }
                crate::update::Phase::Downloading(p) => (
                    format!("查看更新下载进度 ({p}%)"),
                    "查看速率、校验进度或取消下载",
                    Some("下载中"),
                    c.cyan,
                ),
                crate::update::Phase::Ready => (
                    "重启并安装更新".to_owned(),
                    "安装包已完成 SHA-256 校验，打开更新窗口继续",
                    Some("待安装"),
                    c.good,
                ),
                _ => (
                    "检查主程序更新".to_owned(),
                    "查看主程序版本和更新说明，插件请在插件管理中更新",
                    None,
                    c.blue,
                ),
            };
            items.push(PaletteItem {
                id: SharedString::from("palette-update"),
                icon: Glyph::Symbol("refresh-cw"),
                accent,
                title: SharedString::from(title),
                detail: SharedString::from(detail),
                badge,
                command: PaletteCommand::OpenUpdate,
            });
        }

        for (id, icon_name, label, detail, page) in [
            (
                "palette-home",
                "layout-dashboard",
                "连接概览",
                "实时吞吐与所有 VPN 状态",
                Page::Home,
            ),
            (
                "palette-rules",
                "route",
                "统一路由",
                "在线路由、冲突与已存首选",
                Page::Rules,
            ),
            (
                "palette-diagnose",
                "activity",
                "路由诊断",
                "检查路径归属与 TCP 连通性",
                Page::Diagnose,
            ),
            (
                "palette-connections",
                "list",
                "连接日志",
                "查看实际路由、未命中和 Clash 分流",
                Page::Connections,
            ),
            (
                "palette-plugins",
                "blocks",
                "插件管理",
                "查看本机插件版本与 IPC 协商",
                Page::Plugins,
            ),
            (
                "palette-add",
                "plus",
                "添加 VPN 连接",
                "新建 aTrust、EasyConnect 等配置",
                Page::Edit(None),
            ),
            (
                "palette-prefs",
                "settings",
                "设置",
                "外观、凭据、更新与诊断报告",
                Page::Preferences,
            ),
        ] {
            if page == Page::Plugins && !v.capabilities.supports_plugin_upgrade {
                continue;
            }
            if matches(label, detail) {
                items.push(PaletteItem {
                    id: SharedString::from(id),
                    icon: Glyph::Symbol(icon_name),
                    accent: c.blue,
                    title: SharedString::from(label),
                    detail: SharedString::from(detail),
                    badge: None,
                    command: PaletteCommand::Open(page),
                });
            }
        }

        for (mode, id, label) in [
            (Appearance::Dark, "palette-dark", "切换为深色模式"),
            (Appearance::Light, "palette-light", "切换为浅色模式"),
            (Appearance::Auto, "palette-auto", "外观跟随系统"),
        ] {
            if v.config.appearance != mode && matches(label, "theme appearance 外观 主题") {
                items.push(PaletteItem {
                    id: SharedString::from(id),
                    icon: Glyph::Symbol("settings"),
                    accent: c.violet,
                    title: SharedString::from(label),
                    detail: SharedString::from("立即应用界面配色"),
                    badge: None,
                    command: PaletteCommand::SetAppearance(mode),
                });
            }
        }

        items.truncate(10);
        items
    }

    fn execute_palette_command(&mut self, command: PaletteCommand, w: &mut Window, cx: &mut Ui) {
        self.close_palette(w, cx);
        match command {
            PaletteCommand::Diagnose(target) => {
                self.go(Page::Diagnose, w, cx);
                let text = target.to_string();
                self.fields[0].update(cx, |input, cx| input.set_value(text, w, cx));
                self.diagnostic = Some(target);
            }
            PaletteCommand::Connect(id) => self.connect(id, w, cx),
            PaletteCommand::EgressRules => self.open_egress_rules(w, cx),
            PaletteCommand::AddEgress => self.add_egress(w, cx),
            PaletteCommand::SwitchEgress(id) => self.switch_egress(id, false, w, cx),
            PaletteCommand::Disconnect(id) => self.send(Action::Stop(id)),
            PaletteCommand::Open(page) => self.go(page, w, cx),
            PaletteCommand::OpenUpdate => {
                if self.client.view().update.desktop.phase == crate::update::Phase::Idle
                    && self.client.view().update.desktop.release.is_none()
                {
                    self.send(Action::Update(crate::update::Command::Check));
                }
                self.open_update_dialog(w, cx);
            }
            PaletteCommand::OpenConflicts => {
                self.go(Page::Rules, w, cx);
                self.catalog.show_conflicts();
            }
            PaletteCommand::ToggleTunnel => {
                let mut cfg = self.client.view().copy_config();
                cfg.tunnel_enabled = !cfg.tunnel_enabled;
                self.save(cfg, self.page);
            }
            PaletteCommand::SetAppearance(mode) => {
                let mut cfg = self.client.view().copy_config();
                if cfg.appearance != mode {
                    cfg.appearance = mode;
                    self.save(cfg, self.page);
                }
            }
        }
        cx.notify();
    }

    fn execute_selected_palette_item(&mut self, w: &mut Window, cx: &mut Ui) {
        let Some(palette) = &self.palette else {
            return;
        };
        let query = palette.input.read(cx).value().to_string();
        let view = self.client.view();
        let unresolved = view
            .conflicts
            .items
            .iter()
            .filter(|i| i.selected.is_none())
            .count();
        let mut items = self.palette_items(
            &view,
            unresolved,
            &query,
            Colors::new(self.is_dark_cx(&view, w)),
        );
        if items.is_empty() {
            return;
        }
        let idx = palette.selected.min(items.len() - 1);
        let chosen = items.swap_remove(idx);
        self.execute_palette_command(chosen.command, w, cx);
    }

    fn is_dark_cx(&self, v: &View, w: &Window) -> bool {
        v.config
            .appearance
            .is_dark(crate::desktop::is_system_dark(w.appearance()))
    }

    pub(super) fn command_palette_overlay(
        &mut self,
        v: &View,
        unresolved: usize,
        c: Colors,
        cx: &mut Ui,
    ) -> Option<AnyElement> {
        let (query, selected, input, focus) = {
            let p = self.palette.as_ref()?;
            (
                p.input.read(cx).value().to_string(),
                p.selected,
                p.input.clone(),
                p.focus.clone(),
            )
        };
        let items = self.palette_items(v, unresolved, &query, c);
        let count = items.len();
        let active_idx = if count == 0 {
            0
        } else {
            selected.min(count - 1)
        };

        let mut list = col()
            .id("palette-list")
            .gap(px(2.))
            .max_h(px(360.))
            .overflow_y_scroll()
            .p(px(8.));
        if items.is_empty() {
            list = list.child(
                row()
                    .justify_center()
                    .py(px(26.))
                    .child(subtitle("没有匹配的命令或 VPN，可输入域名:端口查归属。", c)),
            );
        } else {
            for (idx, item) in items.into_iter().enumerate() {
                let is_active = idx == active_idx;
                let cmd = item.command;
                let cmd_box = std::cell::Cell::new(Some(cmd));
                let entry = row()
                    .id(item.id)
                    .w_full()
                    .h(px(46.))
                    .px(px(10.))
                    .gap(px(10.))
                    .rounded(px(8.))
                    .cursor_pointer()
                    .bg(if is_active {
                        rgb(c.tint)
                    } else {
                        rgba(0x00000000)
                    })
                    .border_1()
                    .border_color(if is_active {
                        rgb(c.edge(c.cyan))
                    } else {
                        rgba(0x00000000)
                    })
                    .hover(move |s| s.bg(rgb(c.surface_alt)))
                    .child(
                        row()
                            .size(px(28.))
                            .flex_none()
                            .justify_center()
                            .rounded(px(7.))
                            .bg(rgb(c.soft(item.accent)))
                            .child(item.icon.render(item.accent, c)),
                    )
                    .child(
                        col()
                            .flex_1()
                            .min_w_0()
                            .gap(px(1.))
                            .child(title(item.title, 13., c.ink).truncate())
                            .child(text(item.detail, 11.5, c.sub).truncate()),
                    )
                    .when_some(item.badge, |r, label| {
                        r.child(badge(label, item.accent, c.soft(item.accent)).py(px(1.)))
                    })
                    .when(is_active, |r| r.child(components::kbd_chip("↵", c)))
                    .on_click(cx.listener(move |s, _, w, cx| {
                        if let Some(command) = cmd_box.take() {
                            s.execute_palette_command(command, w, cx);
                        }
                    }));
                list = list.child(entry);
            }
        }

        let panel = col()
            .id("palette-panel")
            .w(px(560.))
            .max_w(relative(0.92))
            .gap_0()
            .rounded(px(14.))
            .bg(rgb(c.elevated))
            .border_1()
            .border_color(rgb(c.border_glow))
            .shadow(c.card_shadow())
            .on_click(|_, _, cx| cx.stop_propagation())
            .child(
                row()
                    .px(px(12.))
                    .py(px(10.))
                    .border_b_1()
                    .border_color(rgb(c.line))
                    .child(
                        div().flex_1().min_w_0().child(
                            Input::new(&input)
                                .id("palette-input")
                                .prefix(icon("search", 15., c.cyan))
                                .aria_label("命令面板搜索"),
                        ),
                    )
                    .child(components::kbd_chip("ESC", c)),
            )
            .child(list)
            .child(
                row()
                    .px(px(14.))
                    .py(px(7.))
                    .gap(px(12.))
                    .bg(rgb(c.surface_alt))
                    .border_t_1()
                    .border_color(rgb(c.line))
                    .child(text("↑↓ 选择", 11., c.muted))
                    .child(text("↵ 执行", 11., c.muted))
                    .child(text("直接输入域名/IP:端口实时预览归属", 11., c.muted).flex_1())
                    .child(text("仅本机只读查询", 11., c.cyan)),
            );

        Some(
            div()
                .id("command-palette")
                .absolute()
                .inset_0()
                .occlude()
                .bg(rgba(0x050914a8))
                .flex()
                .flex_col()
                .items_center()
                .pt(px(76.))
                .track_focus(&focus)
                .on_click(cx.listener(|s, _, w, cx| s.close_palette(w, cx)))
                .on_key_down(cx.listener(move |s, event: &KeyDownEvent, w, cx| {
                    match event.keystroke.key.as_str() {
                        "escape" => {
                            cx.stop_propagation();
                            s.close_palette(w, cx);
                        }
                        "down" => {
                            cx.stop_propagation();
                            if count > 0
                                && let Some(p) = &mut s.palette
                            {
                                p.selected = (p.selected + 1) % count;
                                cx.notify();
                            }
                        }
                        "up" => {
                            cx.stop_propagation();
                            if count > 0
                                && let Some(p) = &mut s.palette
                            {
                                p.selected = (p.selected + count - 1) % count;
                                cx.notify();
                            }
                        }
                        "enter" => {
                            cx.stop_propagation();
                            s.execute_selected_palette_item(w, cx);
                        }
                        _ => {}
                    }
                }))
                .child(panel)
                .into_any_element(),
        )
    }
}
