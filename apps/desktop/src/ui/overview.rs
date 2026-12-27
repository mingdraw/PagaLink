use super::*;
use crate::backend::logs::Folder;

impl Dashboard {
    fn open_logs(&mut self, profile: Option<Uuid>, cx: &mut Ui) {
        let view = self.client.view();
        let key = match profile {
            Some(id) => {
                let Some(p) = view.config.profiles.iter().find(|p| p.id == id) else {
                    self.error = Some("该 VPN 已删除，请打开日志目录查看之前的记录。".into());
                    return;
                };
                Some(Folder::of(p))
            }
            None => None,
        };
        match crate::backend::logs::folder(&view.log_root, key) {
            Ok(folder) => cx.open_with_system(&folder),
            Err(_) => self.error = Some("无法打开日志目录，请检查本机目录权限。".into()),
        }
    }

    fn log_card(&self, v: &View, c: Colors, cx: &mut Ui) -> Div {
        let mut logs = card(c)
            .gap(px(10.))
            .child(
                row()
                    .child(title("日志目录", 16., c.ink))
                    .child(badge("保留 7 天", c.blue, c.tint))
                    .child(div().flex_1())
                    .child(btn(
                        cx,
                        c,
                        "open-logs",
                        "folder-open",
                        "打开 logs",
                        Style::Normal,
                        |s, _, cx| s.open_logs(None, cx),
                    )),
            )
            .child(subtitle(
                "每个 VPN 按 UTC 日期单独记录。反馈问题时，只需分享对应日期的日志。",
                c,
            ));
        if v.log_error {
            logs = logs.child(text(
                "部分日志未能写入或清理，请检查目录权限和磁盘空间。",
                13.,
                c.bad,
            ));
        }
        if v.config.profiles.is_empty() {
            logs = logs.child(subtitle("添加 VPN 后会在这里列出对应文件夹。", c));
        }
        for profile in &v.config.profiles {
            let id = profile.id;
            let path = format!("logs/{}", Folder::of(profile).name());
            logs = logs.child(line(c)).child(
                row()
                    .child(icon("folder", 16., c.blue))
                    .child(
                        title(profile.alias.clone(), 13., c.ink)
                            .flex_1()
                            .min_w_0()
                            .truncate(),
                    )
                    .child(
                        text(path, 12., c.sub)
                            .font_family(mono_font())
                            .min_w_0()
                            .truncate(),
                    )
                    .child(btn(
                        cx,
                        c,
                        format!("open-log-{id}"),
                        "folder-open",
                        "打开目录",
                        Style::Link,
                        move |s, _, cx| s.open_logs(Some(id), cx),
                    )),
            );
        }
        logs
    }
    pub(super) fn connect(&mut self, id: Uuid, w: &mut Window, cx: &mut Ui) {
        let view = self.client.view();
        if view.phase(id).active() {
            return;
        }
        if view.can_connect(id) {
            self.awaiting_resume = (!view.saved.contains(&id)
                && (view.resumable.contains(&id) || view.terminal_only.contains(&id)))
            .then(|| (id, view.sessions.get(&id).map(|s| s.id), view.version));
            self.send(Action::Start {
                profile: id,
                password: None,
                remember: false,
            });
        } else {
            self.go(Page::Login(id), w, cx);
        }
    }
    pub(super) fn parallel(&mut self, w: &mut Window, cx: &mut Ui) {
        let view = self.client.view();
        self.queue.clear();
        for p in &view.config.profiles {
            if (self.selected.is_empty() || self.selected.contains(&p.id))
                && !view.phase(p.id).active()
            {
                if view.can_connect(p.id) {
                    self.send(Action::Start {
                        profile: p.id,
                        password: None,
                        remember: false,
                    });
                } else {
                    self.queue.push_back(p.id);
                }
            }
        }
        self.selected.clear();
        if let Some(id) = self.queue.pop_front() {
            self.go(Page::Login(id), w, cx);
        }
    }
    pub(super) fn home(&self, v: &View, c: Colors, cx: &mut Ui) -> Div {
        let online = v
            .sessions
            .values()
            .filter(|s| v.phase(s.id.profile) == Phase::Ready)
            .count();
        let count = v.config.profiles.len();
        let mut column = col().child(
            row()
                .justify_between()
                .child(header(
                    "连接概览",
                    if count == 0 {
                        "添加 VPN 后，可在这里管理连接和网络入口。".into()
                    } else {
                        format!("{online} 个 VPN 在线，共 {count} 个连接")
                    },
                    c,
                ))
                .child(btn(
                    cx,
                    c,
                    "add",
                    "plus",
                    "添加 VPN",
                    Style::Primary,
                    |s, w, cx| s.go(Page::Edit(None), w, cx),
                )),
        );
        column = column.child(self.global_entry(v, c, cx));
        if count == 0 {
            return column
                .child(
                    card(c)
                        .items_center()
                        .py(px(30.))
                        .gap(px(12.))
                        .child(
                            row()
                                .gap(px(14.))
                                .child(mark("database", c.blue, c.tint).size(px(44.)))
                                .child(icon("ellipsis", 18., c.sub))
                                .child(brand(60.))
                                .child(icon("ellipsis", 18., c.sub))
                                .child(mark("globe", c.good, c.soft(c.good)).size(px(44.))),
                        )
                        .child(
                            col()
                                .gap(px(8.))
                                .items_center()
                                .mt(px(10.))
                                .child(title("在一个窗口连接多个内网", 19., c.ink))
                                .child(text(
                                    "每个 VPN 独立登录，按域名、IP 和端口分配流量。",
                                    14.,
                                    c.sub,
                                )),
                        )
                        .child(row().mt(px(6.)).child(btn(
                            cx,
                            c,
                            "first",
                            "plus",
                            "添加第一个连接",
                            Style::Primary,
                            |s, w, cx| s.go(Page::Edit(None), w, cx),
                        ))),
                )
                .child(
                    card(c)
                        .gap(px(12.))
                        .child(title("支持的连接类型", 15., c.ink))
                        .children(Protocol::SUPPORTED.chunks(3).map(|group| {
                            row().children(group.iter().map(|&protocol| {
                                row()
                                    .min_w_0()
                                    .flex_1()
                                    .child(icon(protocol_icon(protocol), 17., c.blue))
                                    .child(text(
                                        if protocol == Protocol::Tailscale {
                                            "Tailscale / Headscale"
                                        } else {
                                            protocol.label()
                                        },
                                        14.,
                                        c.ink,
                                    ))
                            }))
                        })),
                )
                .child(
                    row()
                        .child(icon("info", 15., c.sub))
                        .child(subtitle("协议接入处于实验阶段，具体网关兼容性需验证。", c)),
                );
        }
        let received = v.sessions.values().map(|s| s.received).sum::<u64>();
        let sent = v.sessions.values().map(|s| s.sent).sum::<u64>();
        let flows = v.sessions.values().map(|s| s.flows).sum::<usize>();
        let mut metrics = row().gap_0();
        for (label, value, symbol, fg) in [
            (
                "在线路由",
                v.live_route_count().to_string(),
                "route",
                c.blue,
            ),
            ("活动连接", flows.to_string(), "activity", c.blue),
            ("已接收", bytes(received), "arrow-down-left", c.good),
            ("已发送", bytes(sent), "arrow-up-right", c.good),
        ] {
            if label != "在线路由" {
                metrics = metrics.child(div().w(px(1.)).h(px(38.)).bg(rgb(c.line)));
            }
            let cell = col()
                .flex_1()
                .min_w_0()
                .px(px(16.))
                .py(px(6.))
                .gap(px(3.))
                .child(
                    row()
                        .gap(px(5.))
                        .child(icon(symbol, 14., fg))
                        .child(text(label, 12., c.sub)),
                )
                .child(title(value, 19., c.ink).truncate());
            metrics = metrics.child(if label == "在线路由" {
                cell.id("metric-routes")
                    .mx(px(4.))
                    .rounded(px(8.))
                    .cursor_pointer()
                    .hover(move |s| s.bg(rgb(c.base)))
                    .on_click(cx.listener(|s, _, w, cx| {
                        s.go(Page::Rules, w, cx);
                        cx.notify();
                    }))
                    .into_any_element()
            } else {
                cell.into_any_element()
            });
        }
        column = column.child(card(c).px(px(2.)).py(px(7.)).child(metrics));
        let can_connect = v.config.profiles.iter().any(|p| !v.phase(p.id).active());
        let start = if self.selected.is_empty() {
            "连接全部".into()
        } else {
            format!("连接所选 ({})", self.selected.len())
        };
        let mut section = card(c).gap_0().child(
            row()
                .mb(px(12.))
                .child(title("VPN 连接", 16., c.ink))
                .child(btn(
                    cx,
                    c,
                    "open-unified",
                    "route",
                    "查看路由",
                    Style::Link,
                    |s, w, cx| s.go(Page::Rules, w, cx),
                ))
                .child(div().flex_1())
                .child(
                    row()
                        .when(
                            v.config.profiles.iter().any(|p| v.phase(p.id).active()),
                            |r| {
                                r.child(btn(
                                    cx,
                                    c,
                                    "all-off",
                                    "unplug",
                                    "全部断开",
                                    Style::Normal,
                                    |s, _, _| s.send(Action::StopAll),
                                ))
                            },
                        )
                        .when(can_connect, |r| {
                            r.child(btn(
                                cx,
                                c,
                                "all-on",
                                "play",
                                start,
                                Style::Primary,
                                |s, w, cx| s.parallel(w, cx),
                            ))
                        }),
                ),
        );
        for (index, p) in v.config.profiles.iter().enumerate() {
            let id = p.id;
            let phase = v.phase(id);
            let problem = v.connection_error(id);
            let approval = v.approval_notice(id);
            let detail_color = if approval.is_some() {
                c.warn
            } else if problem.is_some() {
                c.bad
            } else {
                c.sub
            };
            let detail = if let Some((_, message)) = approval {
                message.to_owned()
            } else if let Some(message) = &problem {
                message.clone()
            } else if let Some(s) = v.sessions.get(&id).filter(|s| s.phase == Phase::Ready)
                && let Some(snapshot) = s.snapshot.as_ref()
            {
                if s.sent > 0 || s.received > 0 {
                    format!(
                        "{}  ·  {} 项路由  ·  ↓ {}  ↑ {}",
                        p.protocol.label(),
                        snapshot.resources.len(),
                        bytes(s.received),
                        bytes(s.sent)
                    )
                } else {
                    format!(
                        "{}  ·  {} 项路由",
                        p.protocol.label(),
                        snapshot.resources.len()
                    )
                }
            } else {
                p.protocol.label().to_owned()
            };
            let check = if self.selected.contains(&id) {
                "square-check"
            } else {
                "square"
            };
            let identity = row()
                .id(SharedString::from(format!("detail{id}")))
                .cursor_pointer()
                .flex_1()
                .min_w_0()
                .gap(px(9.))
                .when(count > 1, |r| r.child(order::grip(c)))
                .child(profile_icon(p, c))
                .child(
                    col()
                        .flex_1()
                        .min_w_0()
                        .gap_0()
                        .child(title(p.alias.clone(), 15., c.ink).truncate())
                        .child(text(detail, 12., detail_color).truncate()),
                );
            let mut r = row()
                .w_full()
                .gap(px(11.))
                .rounded(px(8.))
                .px(px(6.))
                .py(px(4.))
                .hover(move |s| s.bg(rgb(c.base)))
                .when(can_connect && phase.active(), |r| r.child(div().w(px(30.))))
                .when(!phase.active(), |r| {
                    r.child(btn(
                        cx,
                        c,
                        format!("check{id}"),
                        check,
                        "",
                        Style::Link,
                        move |s, _, _| {
                            if !s.selected.insert(id) {
                                s.selected.remove(&id);
                            }
                        },
                    ))
                })
                .child(order::source(identity, v, index, c, cx))
                .child(status_badge(v, id, c).mr(px(8.)));
            let action = if phase == Phase::Waiting {
                "去验证"
            } else if phase.active() {
                "断开"
            } else {
                "连接"
            };
            r = r
                .child(btn(
                    cx,
                    c,
                    format!("start{id}"),
                    "",
                    action,
                    if phase.active() && phase != Phase::Waiting {
                        Style::Normal
                    } else {
                        Style::Primary
                    },
                    move |s, w, cx| {
                        if phase == Phase::Waiting {
                            s.go(Page::Details(id), w, cx);
                        } else if phase.active() {
                            s.send(Action::Stop(id));
                        } else {
                            s.connect(id, w, cx);
                        }
                    },
                ))
                .child(btn(
                    cx,
                    c,
                    format!("go{id}"),
                    "chevron-right",
                    "",
                    Style::Link,
                    move |s, w, cx| s.go(Page::Details(id), w, cx),
                ));
            // Include the whitespace beside the divider in the drop target.
            let slot = div()
                .w_full()
                .pt(px(12.))
                .when(index + 1 < count, |d| d.pb(px(12.)))
                .child(r);
            section = section
                .child(line(c))
                .child(order::target(slot, id, index, c, cx));
        }
        column.child(section)
    }

    pub(super) fn preferences(&self, v: &View, c: Colors, cx: &mut Ui) -> Div {
        let mut panel = col().child(
            row()
                .justify_between()
                .child(header(
                    "设置与日志",
                    "管理应用更新、本机访问、登录凭据和诊断日志",
                    c,
                ))
                .child(btn(
                    cx,
                    c,
                    "quit",
                    "power",
                    "退出 PagaLink",
                    Style::Danger,
                    |s, _, _| s.client.quit(),
                )),
        );
        let mut modes = row()
            .flex_none()
            .gap(px(3.))
            .p(px(3.))
            .rounded(px(9.))
            .bg(rgb(c.base));
        for (mode, id, label) in [
            (Appearance::Auto, "appearance-auto", "自动"),
            (Appearance::Light, "appearance-light", "浅色"),
            (Appearance::Dark, "appearance-dark", "深色"),
        ] {
            modes = modes.child(btn(
                cx,
                c,
                id,
                "",
                label,
                Style::Segment(v.config.appearance == mode),
                move |s, _, _| {
                    let mut cfg = s.client.view().copy_config();
                    if cfg.appearance != mode {
                        cfg.appearance = mode;
                        s.save(cfg, Page::Preferences);
                    }
                },
            ));
        }
        let enabled = v.config.forbid_forward;
        let prefs = card(c)
            .child(
                row()
                    .justify_between()
                    .child(
                        col()
                            .flex_1()
                            .min_w_0()
                            .gap_0()
                            .child(title("外观", 15., c.ink))
                            .child(subtitle("自动跟随系统，或固定为浅色、深色模式。", c)),
                    )
                    .child(modes),
            )
            .child(line(c))
            .child(
                row()
                    .justify_between()
                    .child(
                        col()
                            .flex_1()
                            .min_w_0()
                            .gap_0()
                            .child(title("禁用无认证的 TCP 转发", 15., c.ink))
                            .child(subtitle(
                                "开启后关闭所有固定映射，重新允许后仍需逐项启用。",
                                c,
                            )),
                    )
                    .child(btn(
                        cx,
                        c,
                        "pref1",
                        if enabled {
                            "toggle-right"
                        } else {
                            "toggle-left"
                        },
                        if enabled { "已开启" } else { "已关闭" },
                        if enabled { Style::On } else { Style::Normal },
                        move |s, _, _| {
                            let mut cfg = s.client.view().copy_config();
                            cfg.forbid_forward = !enabled;
                            if cfg.forbid_forward {
                                for e in &mut cfg.entries {
                                    if matches!(e.kind, EntryKind::Forward { .. }) {
                                        e.enabled = false;
                                    }
                                }
                            }
                            s.save(cfg, Page::Preferences);
                        },
                    )),
            );
        panel = panel.child(self.update_card(v, c, cx)).child(prefs);
        let mut creds = card(c).child(title("登录凭据", 16., c.ink)).child(subtitle(
            if cfg!(target_os = "macos") {
                "各 VPN 的密码、访问令牌和设备身份独立加密，由系统钥匙串解锁。不会保存验证码或预授权密钥。"
            } else {
                "按登录时的选择保存密码、访问令牌或会话。Tailscale 登录后自动保存设备身份。不会保存验证码或预授权密钥。"
            },
            c,
        ));
        if v.saved.is_empty() && v.resumable.is_empty() && v.terminal_only.is_empty() {
            creds = creds.child(text("没有保存的登录凭据", 13., c.sub));
        }
        for p in v.config.profiles.iter().filter(|p| {
            v.saved.contains(&p.id)
                || v.resumable.contains(&p.id)
                || v.terminal_only.contains(&p.id)
        }) {
            let id = p.id;
            creds = creds.child(
                row()
                    .justify_between()
                    .child(
                        title(p.alias.clone(), 14., c.ink)
                            .min_w_0()
                            .flex_1()
                            .truncate(),
                    )
                    .child(btn(
                        cx,
                        c,
                        format!("forget{id}"),
                        "trash",
                        "移除登录凭据",
                        Style::Danger,
                        move |s, _, _| s.send(Action::Forget(id)),
                    )),
            );
        }
        panel = panel.child(creds);
        let report = card(c)
            .child(
                row()
                    .justify_between()
                    .child(title("诊断预览", 16., c.ink))
                    .child(btn(
                        cx,
                        c,
                        "report",
                        "copy",
                        "复制脱敏报告",
                        Style::Normal,
                        |s, _, cx| s.copy(s.client.view().report(), cx),
                    )),
            )
            .child(subtitle("仅本机预览显示 VPN 名称，复制时会替换为编号。", c))
            .child(
                text(v.report_preview(), 13., c.sub)
                    .font_family(mono_font())
                    .rounded(px(8.))
                    .border_1()
                    .border_color(rgb(c.line))
                    .p(px(14.))
                    .bg(rgb(c.base)),
            );
        panel = panel.child(report).child(self.log_card(v, c, cx));
        let mut about = row().justify_between().child(subtitle(
            format!(
                "PagaLink {}  ·  AGPLv3  ·  第三方引擎保留原许可",
                crate::version_label()
            ),
            c,
        ));
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            #[cfg(target_os = "macos")]
            let dir = dir.parent().unwrap_or(dir);
            let path = dir.join("Resources/THIRD_PARTY_NOTICES.md");
            if path.is_file() {
                about = about.child(btn(
                    cx,
                    c,
                    "license",
                    "info",
                    "查看许可文件",
                    Style::Link,
                    move |_, _, cx| cx.reveal_path(&path),
                ));
            }
        }
        panel.child(about)
    }
}
