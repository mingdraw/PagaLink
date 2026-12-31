use super::*;
use crate::backend::logs::Folder;

#[derive(Clone, Copy)]
enum BatchAction {
    Connect,
    Disconnect,
}

impl BatchAction {
    fn targets(self, view: &View) -> impl Iterator<Item = (Uuid, Option<SessionId>)> + '_ {
        view.matrix_profiles().filter_map(move |p| {
            let session = view.sessions.get(&p.id);
            let active = session.is_some_and(|s| s.phase.active());
            (active == matches!(self, Self::Disconnect)).then_some((p.id, session.map(|s| s.id)))
        })
    }
}

pub(super) struct BatchDialog {
    action: BatchAction,
    version: u64,
    targets: Vec<(Uuid, Option<SessionId>)>,
    focus: FocusHandle,
    pub(super) previous: Option<FocusHandle>,
}

const MATRIX_COLS: usize = 3;
const CARD_GAP: f32 = 12.;
const CARD_H: f32 = 114.;

/// Keep the VPN matrix in a fixed three-column grid across desktop window widths.
pub(super) fn vpn_grid_columns(_content_width: f32, _count: usize) -> usize {
    MATRIX_COLS
}

pub(super) fn vpn_card_width(content_width: f32, cols: usize) -> f32 {
    ((content_width - CARD_GAP * cols.saturating_sub(1) as f32) / cols.max(1) as f32).max(180.)
}

fn compact_host(gateway: &str) -> &str {
    let trimmed = gateway.trim();
    trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed)
        .trim_end_matches('/')
}

fn update_changed(
    old: &pagalink_app_core::update::Status,
    new: &pagalink_app_core::update::Status,
) -> bool {
    old.phase != new.phase
        || old.prompt != new.prompt
        || old.error != new.error
        || old.automatic != new.automatic
        || old.release.as_ref().map(|r| r.tag.as_str())
            != new.release.as_ref().map(|r| r.tag.as_str())
}

// Keep the interactive views alive across counter updates, including between
// mouse-down and mouse-up. GPUI can then repaint a hovered card independently.
pub(super) struct Overview {
    frame: Arc<View>,
    colors: Colors,
    unresolved: usize,
    topbar_size: Size<f32>,
    pub(super) card_w: f32,
    chrome: TopbarChrome,
    topbar: Entity<Part>,
    rows: Vec<Entity<Part>>,
    can_connect: bool,
}

struct Part {
    dashboard: WeakEntity<Dashboard>,
    row: Option<usize>,
    #[cfg(test)]
    draws: usize,
}

impl Render for Part {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        #[cfg(test)]
        {
            self.draws += 1;
        }
        self.dashboard
            .update(cx, |dashboard, cx| {
                let Some(parts) = &dashboard.overview else {
                    return div().into_any_element();
                };
                let v = &parts.frame;
                match self.row {
                    Some(i) => dashboard
                        .vpn_row(v, i, parts.can_connect, parts.card_w, parts.colors, cx)
                        .into_any_element(),
                    None => dashboard.topbar(
                        v,
                        parts.unresolved,
                        parts.topbar_size,
                        parts.chrome,
                        parts.colors,
                        cx,
                    ),
                }
            })
            .unwrap_or_else(|_| div().into_any_element())
    }
}

impl Overview {
    #[cfg(test)]
    pub(super) fn paint_counts(&self, cx: &App) -> Vec<usize> {
        std::iter::once(&self.topbar)
            .chain(&self.rows)
            .map(|p| p.read(cx).draws)
            .collect()
    }
    pub(super) fn topbar(&self) -> AnyElement {
        self.topbar
            .clone()
            .cached(
                StyleRefinement::default()
                    .w_full()
                    .h(px(self.topbar_size.height))
                    .flex_none(),
            )
            .into_any_element()
    }
}

impl Dashboard {
    pub(super) fn prepare_overview(
        &mut self,
        v: &Arc<View>,
        c: Colors,
        topbar_size: Size<f32>,
        content_w: f32,
        chrome: TopbarChrome,
        cx: &mut Ui,
    ) -> usize {
        let unresolved = self
            .overview
            .as_ref()
            .filter(|old| Arc::ptr_eq(&old.frame.conflicts, &v.conflicts))
            .map_or_else(
                || {
                    v.conflicts
                        .items
                        .iter()
                        .filter(|item| item.selected.is_none())
                        .count()
                },
                |old| old.unresolved,
            );
        if self.page != Page::Home || v.matrix_profiles().next().is_none() {
            self.overview = None;
            return unresolved;
        }
        let can_connect = v.matrix_profiles().any(|p| !v.phase(p.id).active());
        let count = v.matrix_profiles().count();
        let cols = vpn_grid_columns(content_w, count);
        let card_w = vpn_card_width(content_w, cols);
        if let Some(parts) = &mut self.overview
            && parts.colors.dark == c.dark
            && Arc::ptr_eq(&parts.frame.config, &v.config)
        {
            let size_changed = (parts.topbar_size.width - topbar_size.width).abs() > 0.5
                || (parts.topbar_size.height - topbar_size.height).abs() > 0.5
                || parts.chrome != chrome
                || update_changed(&parts.frame.update, &v.update);
            let card_w_changed = (parts.card_w - card_w).abs() > 0.5;
            parts.frame = v.clone();
            parts.unresolved = unresolved;
            parts.can_connect = can_connect;
            parts.topbar_size = topbar_size;
            parts.card_w = card_w;
            parts.chrome = chrome;
            if size_changed {
                App::notify(cx, parts.topbar.entity_id());
            }
            if card_w_changed {
                for row in &parts.rows {
                    App::notify(cx, row.entity_id());
                }
            }
        } else {
            let dashboard = cx.weak_entity();
            let mut part = |row| {
                cx.new(|_| Part {
                    dashboard: dashboard.clone(),
                    row,
                    #[cfg(test)]
                    draws: 0,
                })
            };
            self.overview = Some(Overview {
                frame: v.clone(),
                colors: c,
                unresolved,
                topbar_size,
                card_w,
                chrome,
                can_connect,
                topbar: part(None),
                rows: (0..count).map(|i| part(Some(i))).collect(),
            });
        }
        unresolved
    }

    /// A publication can arrive while the pointer is moving or the user is
    /// reordering profiles. Full invalidation is still required for structural
    /// changes. Traffic only affects the totals and the corresponding rows.
    pub(crate) fn refresh_view(&self, old: &View, new: &View, w: &mut Window, cx: &mut Ui) {
        if let Ok(mut telemetry) = self.telemetry.lock() {
            telemetry.record(new);
        }
        let Some(parts) = &self.overview else {
            return w.refresh();
        };
        if !Arc::ptr_eq(&old.config, &new.config)
            || !Arc::ptr_eq(&new.config, &parts.frame.config)
            || old.version != new.version
            || !Arc::ptr_eq(&old.conflicts, &new.conflicts)
            || old.start_errors != new.start_errors
            || old.sessions.len() != new.sessions.len()
            || update_changed(&old.update, &new.update)
            || old.update.progress != new.update.progress
            || old.update.message != new.update.message
        {
            return w.refresh();
        }
        for (profile, row) in new.matrix_profiles().zip(&parts.rows) {
            let id = profile.id;
            match (old.sessions.get(&id), new.sessions.get(&id)) {
                (None, None) => {}
                (Some(a), Some(b))
                    if a.id == b.id
                        && a.phase == b.phase
                        && a.error == b.error
                        && a.authenticated == b.authenticated
                        && a.synced_at == b.synced_at
                        && a.last_grants == b.last_grants
                        && a.snapshot.as_ref().map(|s| s.revision)
                            == b.snapshot.as_ref().map(|s| s.revision)
                        && a.challenge.as_ref().map(|q| q.id)
                            == b.challenge.as_ref().map(|q| q.id) =>
                {
                    if a.sent != b.sent || a.received != b.received {
                        App::notify(cx, row.entity_id());
                    }
                }
                _ => return w.refresh(),
            }
        }
        cx.notify();
    }

    fn open_logs(&mut self, profile: Option<Uuid>, cx: &mut Ui) {
        let view = self.client.view();
        let key = match profile {
            Some(id) => {
                let Some(p) = view.profile(id) else {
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
        const AUTO_COLLAPSE_THRESHOLD: usize = 3;
        let count = v.config.profiles.len();
        let expanded = self
            .logs_expanded
            .unwrap_or(count <= AUTO_COLLAPSE_THRESHOLD);
        let mut logs = card(c)
            .gap(px(10.))
            .child(
                row()
                    .child(title("日志目录", 16., c.ink))
                    .child(badge("保留 7 天", c.blue, c.tint))
                    .when(count > 0, |r| {
                        r.child(
                            badge(format!("{count} 个 VPN"), c.sub, c.surface_alt)
                                .font_family(mono_font()),
                        )
                    })
                    .child(div().flex_1())
                    .child(btn(
                        cx,
                        c,
                        "open-logs",
                        "folder-open",
                        "打开 logs",
                        Style::Normal,
                        |s, _, cx| s.open_logs(None, cx),
                    ))
                    .when(count > 0, |r| {
                        let label = if expanded {
                            "收起".to_owned()
                        } else {
                            format!("展开 ({count})")
                        };
                        r.child(btn(
                            cx,
                            c,
                            "toggle-logs",
                            if expanded {
                                "chevron-left"
                            } else {
                                "chevron-right"
                            },
                            label,
                            Style::Normal,
                            move |s, _, _| s.logs_expanded = Some(!expanded),
                        ))
                    }),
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
        if count == 0 {
            return logs.child(subtitle("添加 VPN 后会在这里列出对应文件夹。", c));
        }
        if !expanded {
            return logs;
        }
        let log_row = |profile: &Profile, cx: &mut Ui| {
            let id = profile.id;
            let path = format!("logs/{}", Folder::of(profile).name());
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
                ))
        };
        if count > 6 {
            let mut scroller = col()
                .id("logs-scroll")
                .max_h(px(260.))
                .overflow_y_scroll()
                .px(px(10.))
                .py(px(4.))
                .gap(px(0.))
                .rounded(px(8.))
                .bg(rgb(c.surface_alt))
                .border_1()
                .border_color(rgb(c.line));
            for (idx, profile) in v.config.profiles.iter().enumerate() {
                if idx > 0 {
                    scroller = scroller.child(line(c));
                }
                scroller = scroller.child(log_row(profile, cx).py(px(4.)));
            }
            logs = logs.child(scroller);
        } else {
            for profile in &v.config.profiles {
                logs = logs.child(line(c)).child(log_row(profile, cx));
            }
        }
        logs
    }
    pub(super) fn connect(&mut self, id: Uuid, w: &mut Window, cx: &mut Ui) {
        let view = self.client.view();
        if view.phase(id).active() {
            return;
        }
        if view.can_connect(id) {
            self.awaiting_resume = (!view.saved.contains(&id))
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
    fn ask_batch(&mut self, action: BatchAction, w: &mut Window, cx: &mut Ui) {
        if self.batch.is_some() || self.certificate_dialog.is_some() {
            return;
        }
        let view = self.client.view();
        let targets: Vec<_> = action.targets(&view).collect();
        if targets.is_empty() {
            return;
        }
        let previous = w.focused(cx);
        let focus = cx.focus_handle();
        w.focus(&focus, cx);
        self.batch = Some(BatchDialog {
            action,
            version: view.version,
            targets,
            focus,
            previous,
        });
    }

    pub(super) fn cancel_batch(&mut self, w: &mut Window, cx: &mut Ui) {
        if let Some(dialog) = self.batch.take()
            && let Some(previous) = dialog.previous
        {
            w.focus(&previous, cx);
        }
    }

    fn confirm_batch(&mut self, w: &mut Window, cx: &mut Ui) {
        let Some(dialog) = &self.batch else { return };
        let action = dialog.action;
        let view = self.client.view();
        // Traffic updates are harmless, but a new session must not inherit a
        // pending confirmation, even when the number of VPNs stays the same.
        let current = dialog.version == view.version
            && action.targets(&view).eq(dialog.targets.iter().copied());
        self.cancel_batch(w, cx);
        if !current {
            self.error = Some("VPN 配置或连接状态已变化，请重新确认。".into());
            return;
        }
        match action {
            BatchAction::Connect => self.parallel(&view, w, cx),
            BatchAction::Disconnect => self.send(Action::StopMatrix),
        }
    }

    pub(super) fn batch_dialog(&self, c: Colors, cx: &mut Ui) -> Option<AnyElement> {
        let dialog = self.batch.as_ref()?;
        let count = dialog.targets.len();
        let (heading, message, symbol, color, label, style) = match dialog.action {
            BatchAction::Connect => (
                "连接全部 VPN？",
                format!("将连接 {count} 个尚未连接的 VPN。已建立的连接不受影响。"),
                "play",
                c.blue,
                "确认连接",
                Style::Primary,
            ),
            BatchAction::Disconnect => (
                "断开全部 VPN？",
                format!("将断开 {count} 个 VPN，正在进行的登录和数据传输会中断。"),
                "unplug",
                c.bad,
                "确认断开",
                Style::Danger,
            ),
        };
        let panel = col()
            .w(px(436.))
            .gap_0()
            .bg(rgb(c.elevated))
            .border_1()
            .border_color(rgb(c.edge(color)))
            .rounded(px(14.))
            .shadow(c.card_shadow())
            .child(
                col()
                    .gap(px(16.))
                    .p(px(22.))
                    .child(
                        row()
                            .child(mark(symbol, color, c.soft(color)))
                            .child(title(heading, 18., c.ink)),
                    )
                    .child(text(message, 13.5, c.sub))
                    .child(
                        row()
                            .justify_end()
                            .child(btn(
                                cx,
                                c,
                                "cancel-batch",
                                "",
                                "取消",
                                Style::Normal,
                                Self::cancel_batch,
                            ))
                            .child(btn(
                                cx,
                                c,
                                "confirm-batch",
                                symbol,
                                label,
                                style,
                                Self::confirm_batch,
                            )),
                    ),
            );
        Some(alert_dialog(
            "overview-batch",
            heading,
            &dialog.focus,
            panel,
            cx,
            Self::cancel_batch,
        ))
    }

    fn parallel(&mut self, view: &View, w: &mut Window, cx: &mut Ui) {
        self.queue.clear();
        for p in view.matrix_profiles() {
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
        if let Some(parts) = &self.overview {
            for (p, part) in parts.frame.matrix_profiles().zip(&parts.rows) {
                if self.selected.contains(&p.id) {
                    App::notify(cx, part.entity_id());
                }
            }
        }
        self.selected.clear();
        if let Some(id) = self.queue.pop_front() {
            self.go(Page::Login(id), w, cx);
        }
    }
    pub(super) fn home(
        &self,
        v: &View,
        content_w: f32,
        pad_y: f32,
        pinned: bool,
        c: Colors,
        cx: &mut Ui,
    ) -> Div {
        let online = v
            .matrix_profiles()
            .filter(|p| v.phase(p.id) == Phase::Ready)
            .count();
        let count = v.matrix_profiles().count();
        let mut column = col().gap(px(if pad_y <= 10. { 6. } else { 12. }));
        // Traffic panels include the active exit. Matrix counts and welcome
        // state refer to enterprise profiles only.
        let active_channels = v
            .config
            .profiles
            .iter()
            .filter(|p| v.phase(p.id) == Phase::Ready)
            .count();
        let received = v.sessions.values().map(|s| s.received).sum::<u64>();
        let sent = v.sessions.values().map(|s| s.sent).sum::<u64>();
        let flows = v.sessions.values().map(|s| s.flows).sum::<usize>();
        let live_routes = v.live_route_count();
        let (rx_rate, tx_rate, peak_rx, series) = self
            .telemetry
            .lock()
            .map(|t| {
                let (rx, tx) = t.total_rates();
                let (pr, _) = t.peak_rates();
                (rx, tx, pr, t.series())
            })
            .unwrap_or((0.0, 0.0, 0.0, vec![]));
        let show_egress = v.config.show_egress;
        let narrow_hero = content_w < 960.;
        let narrow_telemetry = show_egress && narrow_hero;
        let telemetry_node = col().id("hero-telemetry");
        #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
        let telemetry_node = gpui_kit::test::TestSupportExt::test_support(telemetry_node);
        let telemetry_card = telemetry_node
            .flex_1()
            .min_w_0()
            .gap_0()
            .rounded(px(12.))
            .bg(rgb(c.card))
            .border_1()
            .border_color(rgb(c.line))
            .shadow(c.card_shadow())
            .child(
                col()
                    .w_full()
                    .flex_1()
                    .px(px(if narrow_telemetry { 12. } else { 14. }))
                    .py(px(12.))
                    .gap(px(6.))
                    .justify_between()
                    .child(
                        row()
                            .w_full()
                            .gap(px(6.))
                            .justify_between()
                            .child(
                                row()
                                    .flex_none()
                                    .gap(px(5.))
                                    .child(icon(
                                        "activity",
                                        if narrow_telemetry { 13. } else { 14. },
                                        c.cyan,
                                    ))
                                    .child(title(
                                        "实时吞吐",
                                        if narrow_telemetry { 12.5 } else { 13.5 },
                                        c.ink,
                                    ))
                                    .when(!narrow_telemetry, |r| {
                                        r.child(
                                            badge(
                                                if active_channels > 0 {
                                                    "LIVE"
                                                } else {
                                                    "空闲"
                                                },
                                                if active_channels > 0 { c.good } else { c.muted },
                                                c.soft(if active_channels > 0 {
                                                    c.good
                                                } else {
                                                    c.muted
                                                }),
                                            )
                                            .font_family(mono_font())
                                            .px(px(6.))
                                            .py(px(1.)),
                                        )
                                    }),
                            )
                            .child(
                                row()
                                    .flex_none()
                                    .gap(px(if narrow_telemetry { 6. } else { 10. }))
                                    .child(
                                        text(
                                            format!("↓ {}", telemetry::format_rate(rx_rate)),
                                            if narrow_telemetry { 10. } else { 11.5 },
                                            c.cyan,
                                        )
                                        .font_family(mono_font()),
                                    )
                                    .child(
                                        text(
                                            format!("↑ {}", telemetry::format_rate(tx_rate)),
                                            if narrow_telemetry { 10. } else { 11.5 },
                                            c.violet,
                                        )
                                        .font_family(mono_font()),
                                    ),
                            ),
                    )
                    .child(components::sparkline(series, 64., c))
                    .child(
                        row()
                            .w_full()
                            .gap(px(6.))
                            .justify_between()
                            .child(
                                text(
                                    if narrow_telemetry {
                                        format!("累计 ↓ {}", bytes(received))
                                    } else {
                                        format!("累计 ↓ {}  ↑ {}", bytes(received), bytes(sent))
                                    },
                                    if narrow_telemetry { 10. } else { 10.5 },
                                    c.sub,
                                )
                                .font_family(mono_font())
                                .truncate(),
                            )
                            .child(
                                text(
                                    format!("峰值 ↓ {}", telemetry::format_rate(peak_rx)),
                                    if narrow_telemetry { 10. } else { 10.5 },
                                    c.sub,
                                )
                                .font_family(mono_font())
                                .truncate(),
                            ),
                    ),
            );
        let entry_node = div().id("hero-entry");
        #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
        let entry_node = gpui_kit::test::TestSupportExt::test_support(entry_node);
        let hero_row = if show_egress {
            let (entry_w, exit_w) = if content_w >= 1440. {
                (396., 408.)
            } else if content_w >= 1200. {
                (368., 380.)
            } else if content_w >= 960. {
                (336., 352.)
            } else {
                (272., 284.)
            };
            let egress_node = div().id("hero-egress");
            #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
            let egress_node = gpui_kit::test::TestSupportExt::test_support(egress_node);
            row()
                .flex_none()
                .w_full()
                .items_stretch()
                .gap(px(12.))
                .child(telemetry_card)
                .child(
                    entry_node
                        .w(px(entry_w))
                        .flex_none()
                        .child(self.global_entry(v, c, cx)),
                )
                .child(
                    egress_node
                        .w(px(exit_w))
                        .flex_none()
                        .child(self.exit_hero_card(v, narrow_hero, c, cx)),
                )
        } else {
            let entry_w = ((content_w - 12.) / 3.).round();
            row()
                .flex_none()
                .w_full()
                .items_stretch()
                .gap(px(12.))
                .child(telemetry_card)
                .child(
                    entry_node
                        .w(px(entry_w))
                        .flex_none()
                        .child(self.global_entry(v, c, cx)),
                )
        };

        column = column.child(hero_row);
        if count == 0 {
            let mut proto_grid = col().w_full().gap(px(8.));
            let chunks: Vec<&[Protocol]> = Protocol::MATRIX_SUPPORTED.chunks(4).collect();
            for (row_idx, group) in chunks.iter().enumerate() {
                let mut r = row().w_full().gap(px(8.));
                for &protocol in *group {
                    let chip_id =
                        SharedString::from(format!("welcome-proto-{}", protocol.plugin().id));
                    let chip = row().id(chip_id);
                    #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
                    let chip = gpui_kit::test::TestSupportExt::test_support(chip);
                    let chip = chip
                        .min_w_0()
                        .flex_1()
                        .h(px(38.))
                        .px(px(10.))
                        .gap(px(7.))
                        .rounded(px(8.))
                        .bg(rgb(c.surface_alt))
                        .border_1()
                        .border_color(rgb(c.line))
                        .role(Role::Button)
                        .cursor_pointer()
                        .hover(move |s| s.bg(rgb(c.elevated)).border_color(rgb(c.border_glow)))
                        .child(protocol_icon(protocol, 17., c))
                        .child(
                            text(
                                if protocol == Protocol::Tailscale {
                                    "Tailscale / Headscale"
                                } else {
                                    protocol.label()
                                },
                                12.5,
                                c.ink,
                            )
                            .truncate(),
                        )
                        .on_click(cx.listener(move |s, _, w, cx| {
                            s.go(Page::Edit(None), w, cx);
                            s.select_protocol(protocol, w, cx);
                        }));
                    r = r.child(chip);
                }
                if row_idx + 1 == chunks.len() && group.len() < 4 {
                    let plugins_chip = row().id("welcome-plugins");
                    #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
                    let plugins_chip = gpui_kit::test::TestSupportExt::test_support(plugins_chip);
                    let plugins_chip = plugins_chip
                        .min_w_0()
                        .flex_1()
                        .h(px(38.))
                        .px(px(10.))
                        .gap(px(7.))
                        .rounded(px(8.))
                        .bg(rgb(c.base))
                        .border_1()
                        .border_color(rgb(c.line))
                        .role(Role::Button)
                        .cursor_pointer()
                        .hover(move |s| s.bg(rgb(c.elevated)).border_color(rgb(c.border_glow)))
                        .child(icon("blocks", 16., c.sub))
                        .child(text("插件管理", 12.5, c.sub).flex_1().truncate())
                        .child(icon("chevron-right", 13., c.muted))
                        .on_click(cx.listener(|s, _, w, cx| s.go(Page::Plugins, w, cx)));
                    r = r.child(plugins_chip);
                }
                proto_grid = proto_grid.child(r);
            }
            return column.child(
                card(c)
                    .border_color(rgb(c.border_glow))
                    .p_0()
                    .gap_0()
                    .child(
                        col()
                            .items_center()
                            .py(px(22.))
                            .px(px(24.))
                            .gap(px(10.))
                            .child(
                                row()
                                    .gap(px(14.))
                                    .child(mark("database", c.cyan, c.soft(c.cyan)).size(px(40.)))
                                    .child(icon("ellipsis", 18., c.muted))
                                    .child(brand(50.))
                                    .child(icon("ellipsis", 18., c.muted))
                                    .child(mark("globe", c.good, c.soft(c.good)).size(px(40.))),
                            )
                            .child(
                                col()
                                    .gap(px(5.))
                                    .items_center()
                                    .mt(px(4.))
                                    .child(title("多内网并发控制中心", 19., c.ink))
                                    .child(text(
                                        "每个 VPN 独立运行隔离会话，同域名同 IP 也能精确选路。",
                                        13.,
                                        c.sub,
                                    )),
                            )
                            .child(row().mt(px(4.)).child(btn(
                                cx,
                                c,
                                "first",
                                "plus",
                                "添加第一个连接",
                                Style::Primary,
                                |s, w, cx| s.go(Page::Edit(None), w, cx),
                            ))),
                    )
                    .child(line(c))
                    .child(
                        col()
                            .w_full()
                            .px(px(20.))
                            .py(px(14.))
                            .gap(px(10.))
                            .child(
                                row()
                                    .w_full()
                                    .justify_between()
                                    .gap(px(8.))
                                    .child(
                                        row()
                                            .flex_none()
                                            .gap(px(8.))
                                            .child(title("选择协议快速添加", 13., c.ink))
                                            .child(
                                                badge(
                                                    format!(
                                                        "{} 种企业 VPN",
                                                        Protocol::MATRIX_SUPPORTED.len()
                                                    ),
                                                    c.muted,
                                                    c.soft(c.muted),
                                                )
                                                .font_family(mono_font()),
                                            ),
                                    )
                                    .child(
                                        row()
                                            .min_w_0()
                                            .gap(px(5.))
                                            .child(icon("info", 12.5, c.muted))
                                            .child(
                                                text(
                                                    "协议接入处于实验阶段，具体网关兼容性需验证",
                                                    11.5,
                                                    c.muted,
                                                )
                                                .truncate(),
                                            ),
                                    ),
                            )
                            .child(proto_grid),
                    ),
            );
        }

        let parts = self.overview.as_ref().expect("nonempty overview");
        let total_bytes = received.saturating_add(sent);
        let (rx_share, tx_share) = if total_bytes > 0 {
            let rx = received as f32 / total_bytes as f32;
            (rx, 1.0 - rx)
        } else {
            (0.0, 0.0)
        };
        let online_tile = components::metric_tile(
            "shield-check",
            "在线企业 VPN",
            format!("{online} / {count}"),
            if online > 0 { c.good } else { c.muted },
            components::GaugeBar::single(online as f32 / count.max(1) as f32, c.good),
            c,
        );
        let routes_tile = components::metric_tile(
            "route",
            "企业路由",
            live_routes.to_string(),
            c.cyan,
            components::GaugeBar::single(if live_routes > 0 { 1.0 } else { 0.0 }, c.cyan),
            c,
        )
        .id("metric-routes");
        #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
        let routes_tile = gpui_kit::test::TestSupportExt::test_support(routes_tile);
        let routes_tile = routes_tile
            .cursor_pointer()
            .hover(move |s| s.border_color(rgb(c.edge(c.cyan))))
            .on_click(cx.listener(|s, _, w, cx| {
                s.go(Page::Rules, w, cx);
                cx.notify();
            }));
        let flows_tile = components::metric_tile(
            "activity",
            "活动连接",
            flows.to_string(),
            c.blue,
            components::GaugeBar::single(if flows > 0 { 1.0 } else { 0.0 }, c.blue),
            c,
        );
        let traffic_tile = components::metric_tile(
            "database",
            "累计流量",
            bytes(total_bytes),
            c.violet,
            components::GaugeBar::split(rx_share, c.cyan, tx_share, c.violet),
            c,
        )
        .id("metric-traffic");
        #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
        let traffic_tile = gpui_kit::test::TestSupportExt::test_support(traffic_tile);

        column = column.child(
            row()
                .flex_none()
                .w_full()
                .gap(px(12.))
                .child(online_tile)
                .child(routes_tile)
                .child(flows_tile)
                .child(traffic_tile),
        );

        let can_connect = parts.can_connect;
        let active_drag = self.drag.filter(|d| {
            cx.has_active_drag()
                && d.version == v.version
                && d.target < count
                && v.matrix_profiles()
                    .nth(d.from)
                    .is_some_and(|p| p.id == d.profile)
        });
        let optimistic = self.pending_drop.as_ref().filter(|p| {
            active_drag.is_none()
                && Arc::ptr_eq(&p.config, &v.config)
                && p.at.elapsed() < Duration::from_millis(600)
        });
        let display_order = order::preview_order(count, active_drag, optimistic);
        let start = if self.selected.is_empty() {
            "连接全部".into()
        } else {
            format!("连接所选 ({})", self.selected.len())
        };
        let matrix_header = row()
            .flex_none()
            .w_full()
            .px(px(2.))
            .gap(px(8.))
            .child(title("VPN 连接矩阵", 15.5, c.ink))
            .child(
                badge(
                    format!("{online}/{count}"),
                    if online > 0 { c.good } else { c.muted },
                    c.soft(if online > 0 { c.good } else { c.muted }),
                )
                .font_family(mono_font()),
            )
            .child(btn(
                cx,
                c,
                "open-unified",
                "route",
                "查看路由",
                Style::Link,
                |s, w, cx| s.go(Page::Rules, w, cx),
            ))
            .when_some(active_drag, |r, d| {
                let (label, fg, bg) = if d.inside_grid && content_w < 930. {
                    ("松开落位 · Esc 取消", c.cyan, c.tint)
                } else if d.inside_grid {
                    ("拖动排序中 · 松开落位 · Esc 取消", c.cyan, c.tint)
                } else {
                    ("拖回矩阵内放置 · Esc 取消", c.warn, c.soft(c.warn))
                };
                r.child(
                    badge(label, fg, bg)
                        .font_family(mono_font())
                        .border_1()
                        .border_color(rgb(c.edge(fg))),
                )
            })
            .child(div().flex_1())
            .child(
                row()
                    .flex_none()
                    .gap(px(8.))
                    .child(btn(
                        cx,
                        c,
                        "add",
                        "plus",
                        "添加 VPN",
                        if can_connect {
                            Style::Normal
                        } else {
                            Style::Primary
                        },
                        |s, w, cx| s.go(Page::Edit(None), w, cx),
                    ))
                    .when(v.matrix_profiles().any(|p| v.phase(p.id).active()), |r| {
                        r.child(btn(
                            cx,
                            c,
                            "all-off",
                            "unplug",
                            "全部断开",
                            Style::Normal,
                            |s, w, cx| s.ask_batch(BatchAction::Disconnect, w, cx),
                        ))
                    })
                    .when(can_connect, |r| {
                        r.child(btn(
                            cx,
                            c,
                            "all-on",
                            "play",
                            start,
                            Style::Primary,
                            |s, w, cx| {
                                if s.selected.is_empty() {
                                    s.ask_batch(BatchAction::Connect, w, cx);
                                } else {
                                    s.parallel(&s.client.view(), w, cx);
                                }
                            },
                        ))
                    }),
            );

        let cols = vpn_grid_columns(content_w, count);
        let slot_indices: Vec<usize> = (0..count).collect();
        let rows = parts.rows.clone();
        let mut grid = col().flex_none().w_full().gap(px(CARD_GAP));
        for chunk in slot_indices.chunks(cols) {
            let mut r = row().flex_none().w_full().gap(px(CARD_GAP));
            for &slot_idx in chunk {
                let display_idx = display_order[slot_idx];
                let slot_content = if let Some(d) = active_drag
                    && ((d.inside_grid && slot_idx == d.target)
                        || (!d.inside_grid && slot_idx == d.from))
                {
                    order::drop_slot(v, d, slot_idx, c).into_any_element()
                } else {
                    rows[display_idx]
                        .clone()
                        .cached(StyleRefinement::default().size_full())
                        .into_any_element()
                };
                let slot_node = div().id(("overview-slot", slot_idx));
                #[cfg(test)]
                let slot_node = gpui_kit::test::TestSupportExt::test_support(slot_node);
                let slot_node = slot_node
                    .flex_1()
                    .min_w_0()
                    .h(px(CARD_H))
                    .child(slot_content);
                r = r.child(order::slot_target(slot_node, slot_idx, cx));
            }
            for tail_col in chunk.len()..cols {
                let tail_node = div().id(("overview-tail", tail_col));
                #[cfg(test)]
                let tail_node = gpui_kit::test::TestSupportExt::test_support(tail_node);
                let tail_node = tail_node.flex_1().min_w_0().h(px(CARD_H));
                r = r.child(order::tail_target(tail_node, count.saturating_sub(1), cx));
            }
            grid = grid.child(r);
        }
        if pinned {
            let matrix_scroll = div().id("vpn-matrix-scroll");
            #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
            let matrix_scroll = gpui_kit::test::TestSupportExt::test_support(matrix_scroll);
            let matrix_scroll = matrix_scroll
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_y_scroll()
                .track_scroll(&self.scroll)
                .child(grid.pb(px(pad_y)));
            let matrix_scroll = order::matrix_surface(matrix_scroll, cx);
            column
                .w_full()
                .flex_1()
                .min_h_0()
                .child(matrix_header)
                .child(matrix_scroll)
        } else {
            let matrix_grid =
                order::matrix_surface(div().id("vpn-matrix-grid").w_full().child(grid), cx);
            column.child(
                col()
                    .w_full()
                    .gap(px(10.))
                    .mt(px(2.))
                    .child(matrix_header)
                    .child(matrix_grid),
            )
        }
    }

    fn vpn_row(
        &self,
        v: &View,
        index: usize,
        _can_connect: bool,
        card_w: f32,
        c: Colors,
        cx: &mut Ui,
    ) -> Stateful<Div> {
        let count = v.matrix_profiles().count();
        let p = v.matrix_profiles().nth(index).expect("matrix row in frame");
        let id = p.id;
        let phase = v.phase(id);
        let problem = v.connection_error(id);
        let approval = v.approval_notice(id);
        let (phase_label, phase_color) = if let Some((label, _)) = approval {
            (SharedString::from(label), c.warn)
        } else {
            (SharedString::from(v.phase_label(id)), c.state(phase))
        };
        let border_color = if phase == Phase::Ready {
            c.edge(c.good)
        } else if phase == Phase::Waiting || approval.is_some() {
            c.edge(c.warn)
        } else if problem.is_some() {
            c.edge(c.bad)
        } else {
            c.line
        };
        let (rx_rate, tx_rate) = self
            .telemetry
            .lock()
            .map(|t| t.profile_rates(id))
            .unwrap_or((0.0, 0.0));
        let (meta_text, meta) = if let Some((label, _)) = approval {
            (
                label.to_owned(),
                text(label, 11., c.warn).font_family(mono_font()).truncate(),
            )
        } else if let Some(message) = &problem {
            (
                message.clone(),
                text(message.clone(), 11., c.bad)
                    .font_family(mono_font())
                    .truncate(),
            )
        } else if let Some(s) = v.sessions.get(&id).filter(|s| s.phase == Phase::Ready)
            && let Some(snapshot) = s.snapshot.as_ref()
        {
            if rx_rate > 1.0 || tx_rate > 1.0 {
                let rx_s = format!("↓ {}", telemetry::format_rate(rx_rate));
                let tx_s = format!("↑ {}", telemetry::format_rate(tx_rate));
                (
                    format!("{rx_s}  {tx_s}"),
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(6.))
                        .min_w_0()
                        .truncate()
                        .child(text(rx_s, 11., c.cyan).font_family(mono_font()))
                        .child(text(tx_s, 11., c.violet).font_family(mono_font())),
                )
            } else if s.sent > 0 || s.received > 0 {
                let label = format!(
                    "{} 路由 · ↓ {} ↑ {}",
                    snapshot.resources.len(),
                    bytes(s.received),
                    bytes(s.sent)
                );
                (
                    label.clone(),
                    text(label, 11., c.sub).font_family(mono_font()).truncate(),
                )
            } else {
                let label = format!("{} 项在线路由", snapshot.resources.len());
                (
                    label.clone(),
                    text(label, 11., c.sub).font_family(mono_font()).truncate(),
                )
            }
        } else if phase.active() {
            let label = v.phase_label(id);
            (
                label.to_owned(),
                text(label, 11., c.state(phase))
                    .font_family(mono_font())
                    .truncate(),
            )
        } else {
            let host = compact_host(&p.gateway);
            let label = if host.is_empty() {
                "点击连接".to_owned()
            } else {
                host.to_owned()
            };
            (
                label.clone(),
                text(label, 11., c.sub).font_family(mono_font()).truncate(),
            )
        };
        let check = if self.selected.contains(&id) {
            "square-check"
        } else {
            "square"
        };
        let card_group = SharedString::from(format!("vpn-card-{id}"));
        let identity = row().id(SharedString::from(format!("detail{id}")));
        #[cfg(test)]
        let identity = gpui_kit::test::TestSupportExt::test_support(identity);
        let compact = card_w < 290.;
        let identity = identity
            .role(Role::Button)
            .aria_label(p.alias.clone())
            .cursor_pointer()
            .flex_1()
            .min_w_0()
            .gap(px(if compact { 6. } else { 8. }))
            .when(count > 1, |r| {
                r.child(order::grip(card_group.clone(), id, c))
            })
            .child(profile_icon(p, c))
            .child(
                col()
                    .flex_1()
                    .min_w_0()
                    .gap_0()
                    .child(
                        title(p.alias.clone(), if compact { 13. } else { 14. }, c.ink).truncate(),
                    )
                    .child(
                        text(p.protocol.label(), 11., c.muted)
                            .font_family(mono_font())
                            .truncate(),
                    ),
            )
            .on_click(cx.listener(move |s, _, w, cx| {
                s.go(Page::Details(id), w, cx);
                cx.notify();
            }));
        let action = if phase == Phase::Waiting {
            "去验证"
        } else if phase.active() {
            "断开"
        } else {
            "连接"
        };
        let top_tier = row()
            .w_full()
            .flex_1()
            .min_w_0()
            .px(px(if compact { 10. } else { 13. }))
            .pt(px(11.))
            .pb(px(8.))
            .gap(px(if compact { 4. } else { 8. }))
            .child(identity)
            .child(
                row()
                    .flex_none()
                    .gap(px(if compact { 2. } else { 4. }))
                    .child(status_badge(v, id, c))
                    .child(order::stop_drag_press(btn(
                        cx,
                        c,
                        format!("go{id}"),
                        "chevron-right",
                        "",
                        Style::Link,
                        move |s, w, cx| s.go(Page::Details(id), w, cx),
                    ))),
            );
        let bottom_tier = row()
            .w_full()
            .h(px(42.))
            .flex_none()
            .px(px(if compact { 10. } else { 12. }))
            .gap(px(if compact { 6. } else { 8. }))
            .justify_between()
            .child(
                row()
                    .flex_1()
                    .min_w_0()
                    .gap(px(6.))
                    .when(!phase.active(), |r| {
                        r.child(order::stop_drag_press(btn(
                            cx,
                            c,
                            format!("check{id}"),
                            check,
                            "",
                            Style::Link,
                            move |s, _, cx| {
                                if !s.selected.insert(id) {
                                    s.selected.remove(&id);
                                }
                                if let Some(part) =
                                    s.overview.as_ref().and_then(|parts| parts.rows.get(index))
                                {
                                    App::notify(cx, part.entity_id());
                                }
                            },
                        )))
                    })
                    .child(div().flex_1().min_w_0().child(meta)),
            )
            .child(order::stop_drag_press(components::toggle_pill(
                cx,
                c,
                format!("start{id}"),
                phase.active() && phase != Phase::Waiting,
                phase == Phase::Waiting,
                action,
                move |s, w, cx| {
                    if phase == Phase::Waiting {
                        s.go(Page::Details(id), w, cx);
                    } else if phase.active() {
                        s.send(Action::Stop(id));
                    } else {
                        s.connect(id, w, cx);
                    }
                },
            )));
        let preview_info = order::CardPreviewInfo {
            alias: SharedString::from(p.alias.clone()),
            protocol: p.protocol,
            phase_label,
            phase_color,
            meta: SharedString::from(meta_text),
            card_w,
            card_h: CARD_H,
        };
        let card_node = col()
            .id(card_group.clone())
            .group(card_group)
            .w_full()
            .h_full()
            .gap_0()
            .rounded(px(12.))
            .bg(rgb(c.card))
            .border_1()
            .border_color(rgb(border_color))
            .shadow(c.card_shadow())
            .hover(move |s| s.bg(rgb(c.elevated)).border_color(rgb(c.border_glow)))
            .child(top_tier)
            .child(
                div()
                    .flex_none()
                    .mx(px(12.))
                    .h(px(1.))
                    .bg(theme::rgba_hex(c.line, if c.dark { 0x70 } else { 0x99 })),
            )
            .child(bottom_tier);
        order::card_source(card_node, v, index, preview_info, c, cx)
    }

    fn edited_vpn_flow_limit(&self, cx: &App) -> Option<std::num::NonZeroU16> {
        let input = self.fields[0].read(cx).value();
        let value = input.trim();
        if !value.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        value.parse().ok()
    }

    pub(super) fn save_vpn_flow_limit(&mut self, _: &mut Window, cx: &mut Ui) {
        if let Some(limit) = self.edited_vpn_flow_limit(cx)
            && limit != self.client.view().config.vpn_flow_limit
        {
            let mut cfg = self.client.view().copy_config();
            cfg.vpn_flow_limit = limit;
            self.save(cfg, Page::Preferences);
        }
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
        let modes = segments(
            c,
            cx,
            v.config.appearance,
            &[
                (Appearance::Auto, "appearance-auto", "自动"),
                (Appearance::Light, "appearance-light", "浅色"),
                (Appearance::Dark, "appearance-dark", "深色"),
            ],
            |s, mode| {
                let mut cfg = s.client.view().copy_config();
                if cfg.appearance != mode {
                    cfg.appearance = mode;
                    s.save(cfg, Page::Preferences);
                }
            },
        )
        .flex_none();
        let enabled = v.config.forbid_forward;
        let option = |name: &'static str, hint: Div| {
            row().justify_between().child(
                col()
                    .flex_1()
                    .min_w_0()
                    .gap_0()
                    .child(title(name, 15., c.ink))
                    .child(hint),
            )
        };
        let show_egress = v.config.show_egress;
        let limit = self.edited_vpn_flow_limit(cx);
        let can_save_limit =
            limit.is_some_and(|n| n != v.config.vpn_flow_limit) && self.pending.is_none();
        let limit_hint = if limit.is_none() {
            let message = "请输入 1–65535 之间的正整数";
            div().child(
                text(message, 13., c.bad)
                    .id("vpn-flow-limit-error")
                    .role(Role::Alert)
                    .aria_label(message),
            )
        } else {
            subtitle(
                "每个 VPN 的 TCP 和 UDP 合计，默认 64 条。流量出口不受此限制。",
                c,
            )
        };
        let prefs = card(c)
            .child(option("外观", subtitle("自动跟随系统，或固定为浅色、深色模式。", c)).child(modes))
            .child(line(c))
            .child(
                option(
                    "显示流量出口",
                    subtitle("开启后在连接概览顶部展示流量出口卡片。关闭仅隐藏概览卡片，不影响已启用的出口。", c),
                )
                .child(btn(
                    cx,
                    c,
                    "pref-egress",
                    if show_egress {
                        "toggle-right"
                    } else {
                        "toggle-left"
                    },
                    if show_egress { "已开启" } else { "已关闭" },
                    if show_egress {
                        Style::On
                    } else {
                        Style::Normal
                    },
                    move |s, _, _| {
                        let mut cfg = s.client.view().copy_config();
                        cfg.show_egress = !show_egress;
                        s.save(cfg, Page::Preferences);
                    },
                )),
            )
            .child(line(c))
            .child(
                option("企业 VPN 并发上限", limit_hint)
                    .child(
                        div().flex_none().w(px(100.)).child(
                            Input::new(&self.fields[0])
                                .id("vpn-flow-limit")
                                .aria_label("企业 VPN 并发上限"),
                        ),
                    )
                    .child(btn(
                        cx,
                        c,
                        "save-vpn-flow-limit",
                        "check",
                        "保存",
                        if can_save_limit { Style::Primary } else { Style::Disabled },
                        Self::save_vpn_flow_limit,
                    )),
            )
            .child(line(c))
            .child(
                option(
                    "禁用无认证的 TCP 转发",
                    subtitle("开启后关闭所有固定映射，重新允许后仍需逐项启用。", c),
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
        if v.capabilities.supports_socks && v.capabilities.supports_tunnel {
            panel = panel.child(
                div()
                    .w_full()
                    .h(px(156.))
                    .flex_none()
                    .child(self.socks_card(v, c, cx)),
            );
        }
        panel = panel.child(self.update_card(v, c, cx)).child(prefs);
        const AUTO_COLLAPSE_THRESHOLD: usize = 3;
        let saved_profiles: Vec<_> = v
            .config
            .profiles
            .iter()
            .filter(|p| v.has_credentials(p.id))
            .collect();
        let cred_count = saved_profiles.len();
        let creds_expanded = self
            .creds_expanded
            .unwrap_or(cred_count <= AUTO_COLLAPSE_THRESHOLD);
        let mut creds = card(c)
            .child(
                row()
                    .child(title("登录凭据", 16., c.ink))
                    .when(cred_count > 0, |r| {
                        r.child(
                            badge(format!("{cred_count} 项"), c.sub, c.surface_alt)
                                .font_family(mono_font()),
                        )
                    })
                    .child(div().flex_1())
                    .when(cred_count > 0, |r| {
                        let label = if creds_expanded {
                            "收起".to_owned()
                        } else {
                            format!("展开 ({cred_count})")
                        };
                        r.child(btn(
                            cx,
                            c,
                            "toggle-creds",
                            if creds_expanded {
                                "chevron-left"
                            } else {
                                "chevron-right"
                            },
                            label,
                            Style::Normal,
                            move |s, _, _| s.creds_expanded = Some(!creds_expanded),
                        ))
                    }),
            )
            .child(subtitle(
                "各 VPN 的密码、订阅链接、访问令牌和设备身份独立加密，由系统凭据库解锁。不会保存验证码或预授权密钥。",
                c,
            ));
        if cred_count == 0 {
            creds = creds.child(text("没有保存的登录凭据", 13., c.sub));
        } else if creds_expanded {
            let cred_row = |p: &Profile, cx: &mut Ui| {
                let id = p.id;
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
                        if p.protocol == Protocol::Mihomo {
                            "断开并移除订阅链接"
                        } else {
                            "移除登录凭据"
                        },
                        Style::Danger,
                        move |s, _, _| s.send(Action::Forget(id)),
                    ))
            };
            if cred_count > 6 {
                let mut scroller = col()
                    .id("creds-scroll")
                    .max_h(px(260.))
                    .overflow_y_scroll()
                    .px(px(10.))
                    .py(px(6.))
                    .gap(px(8.))
                    .rounded(px(8.))
                    .bg(rgb(c.surface_alt))
                    .border_1()
                    .border_color(rgb(c.line));
                for p in saved_profiles {
                    scroller = scroller.child(cred_row(p, cx));
                }
                creds = creds.child(scroller);
            } else {
                for p in saved_profiles {
                    creds = creds.child(cred_row(p, cx));
                }
            }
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
                text(v.report_preview(), 12.5, c.sub)
                    .font_family(mono_font())
                    .rounded(px(8.))
                    .border_1()
                    .border_color(rgb(c.line))
                    .p(px(14.))
                    .bg(rgb(c.surface_alt)),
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
