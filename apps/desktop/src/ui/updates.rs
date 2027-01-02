use super::*;
use crate::update::{Command, Phase as UpdatePhase, RELEASES};
use pagalink_app_core::update::Task;

pub(super) struct UpdateDialog {
    pub(super) focus: FocusHandle,
    previous: Option<FocusHandle>,
    plugin_key: Option<String>,
}

fn step_chip(step: usize, label: &'static str, active: bool, done: bool, c: Colors) -> Div {
    let fg = if done {
        c.good
    } else if active {
        c.cyan
    } else {
        c.muted
    };
    let bg = if done {
        c.soft(c.good)
    } else if active {
        c.tint
    } else {
        c.surface_alt
    };
    let marker = if done {
        icon("check", 11., c.good).into_any_element()
    } else {
        text(step.to_string(), 10.5, fg)
            .font_family(mono_font())
            .font_weight(FontWeight::SEMIBOLD)
            .into_any_element()
    };
    row()
        .flex_none()
        .gap(px(5.))
        .px(px(8.))
        .py(px(3.))
        .rounded_full()
        .bg(rgb(bg))
        .border_1()
        .border_color(rgb(if active || done { c.edge(fg) } else { c.line }))
        .child(marker)
        .child(title(label, 11., fg))
}

fn update_steps(phase: UpdatePhase, c: Colors) -> Div {
    let (s1_done, s2_active, s2_done, s3_active) = match phase {
        UpdatePhase::Available => (true, false, false, false),
        UpdatePhase::Downloading(_) => (true, true, false, false),
        UpdatePhase::Ready => (true, false, true, true),
        UpdatePhase::Installing | UpdatePhase::Restarting => (true, false, true, true),
        _ => (false, false, false, false),
    };
    row()
        .w_full()
        .gap(px(6.))
        .child(step_chip(1, "发现新版", !s1_done, s1_done, c))
        .child(div().flex_1().h(px(1.)).bg(rgb(if s2_active || s2_done {
            c.edge(c.cyan)
        } else {
            c.line
        })))
        .child(step_chip(2, "下载校验", s2_active, s2_done, c))
        .child(
            div()
                .flex_1()
                .h(px(1.))
                .bg(rgb(if s3_active { c.edge(c.good) } else { c.line })),
        )
        .child(step_chip(3, "重启安装", s3_active, false, c))
}

fn update_status_chip(status: &Task, c: Colors) -> Option<Div> {
    match status.phase {
        UpdatePhase::Checking => Some(state_chip("检查中", c.cyan, c)),
        UpdatePhase::Available if status.error => Some(state_chip("更新受阻", c.bad, c)),
        UpdatePhase::Available => Some(state_chip("发现新版本", c.blue, c)),
        UpdatePhase::Downloading(p) => Some(state_chip(format!("下载中 {p}%"), c.cyan, c)),
        UpdatePhase::Ready if status.error => Some(state_chip("安装受阻", c.warn, c)),
        UpdatePhase::Ready => Some(state_chip("待安装", c.good, c)),
        UpdatePhase::Installing => Some(state_chip("验证中", c.blue, c)),
        UpdatePhase::Restarting => Some(state_chip("正在重启", c.blue, c)),
        UpdatePhase::Idle if status.error => Some(state_chip("检查失败", c.bad, c)),
        UpdatePhase::Idle if status.message == "当前已是最新版本。" => {
            Some(state_chip("已是最新", c.good, c))
        }
        UpdatePhase::Idle if !status.message.is_empty() => {
            Some(state_chip("暂无正式版", c.muted, c))
        }
        UpdatePhase::Idle => None,
    }
}

fn update_subtitle(status: &Task) -> String {
    let base = format!("当前版本  {}", crate::version_label());
    if !status.error
        && !status.message.is_empty()
        && matches!(status.phase, UpdatePhase::Idle | UpdatePhase::Available)
    {
        format!("{base}  ·  {}", status.message.trim_end_matches('。'))
    } else {
        base
    }
}

impl Dashboard {
    fn update_header(
        &self,
        v: &View,
        status: &Task,
        c: Colors,
        in_dialog: bool,
        cx: &mut Ui,
    ) -> Div {
        let plugin = status.release.as_ref().and_then(|r| r.plugin.as_ref());
        let (heading, version) = if let Some(plugin) = plugin {
            let label = Protocol::SUPPORTED
                .iter()
                .find(|p| p.plugin().id == plugin.id)
                .map_or(plugin.id, |p| p.label());
            let installed = v
                .plugins
                .versions
                .get(plugin.id)
                .and_then(|p| p.as_ref().ok())
                .map_or("—", |p| p.version.as_str());
            (
                format!("{label} 插件更新"),
                format!("当前插件版本  {installed}"),
            )
        } else {
            ("主程序更新".to_owned(), update_subtitle(status))
        };
        let url = status
            .release
            .as_ref()
            .map(|r| format!("{RELEASES}/tag/{}", r.tag))
            .unwrap_or_else(|| format!("{RELEASES}/latest"));
        let mut header_row = row()
            .w_full()
            .gap(px(10.))
            .child(brand(36.))
            .child(
                col()
                    .flex_1()
                    .min_w_0()
                    .gap(px(2.))
                    .child(
                        row()
                            .w_full()
                            .gap(px(8.))
                            .child(
                                title(heading, if in_dialog { 17. } else { 16. }, c.ink).truncate(),
                            )
                            .when_some(update_status_chip(status, c), |r, chip| r.child(chip)),
                    )
                    .child(subtitle(version, c).truncate()),
            )
            .child(btn(
                cx,
                c,
                "open-releases",
                "arrow-up-right",
                if plugin.is_some() {
                    "GitHub 发布页"
                } else {
                    "下载完整包"
                },
                Style::Link,
                move |_, _, cx| cx.open_url(&url),
            ));
        if plugin.is_none() && matches!(status.phase, UpdatePhase::Idle | UpdatePhase::Available) {
            header_row = header_row.child(btn(
                cx,
                c,
                "check-update",
                "refresh-cw",
                "检查更新",
                Style::Normal,
                |s, _, _| s.send(Action::Update(Command::Check)),
            ));
        }
        if in_dialog && status.phase != UpdatePhase::Restarting {
            header_row = header_row.child(btn(
                cx,
                c,
                "close-update-dialog",
                "x",
                "",
                Style::Link,
                Self::close_update_dialog,
            ));
        }
        header_row
    }
    pub(super) fn open_update_dialog(&mut self, w: &mut Window, cx: &mut Ui) {
        self.show_update_dialog(None, w, cx);
    }

    pub(super) fn show_update_dialog(
        &mut self,
        plugin_key: Option<String>,
        w: &mut Window,
        cx: &mut Ui,
    ) {
        if self.batch.is_some() || self.certificate_dialog.is_some() {
            return;
        }
        if self.palette.is_some() {
            self.close_palette(w, cx);
        }
        if let Some(dialog) = &self.update_dialog {
            w.focus(&dialog.focus, cx);
            return;
        }
        let previous = w.focused(cx);
        let focus = cx.focus_handle();
        w.focus(&focus, cx);
        self.update_confirm_disconnect = false;
        self.update_dialog = Some(UpdateDialog {
            focus,
            previous,
            plugin_key,
        });
        cx.notify();
    }

    pub(super) fn close_update_dialog(&mut self, w: &mut Window, cx: &mut Ui) {
        let view = self.client.view();
        if view.update.desktop.phase == UpdatePhase::Restarting
            || view
                .update
                .plugin
                .as_ref()
                .is_some_and(|p| p.phase == UpdatePhase::Restarting)
        {
            return;
        }
        if let Some(key) = self
            .update_dialog
            .as_ref()
            .and_then(|d| d.plugin_key.as_ref())
            && view
                .update
                .plugin
                .as_ref()
                .is_none_or(|p| p.phase == UpdatePhase::Available)
        {
            self.send(Action::Update(Command::LeavePlugin(key.clone())));
        }
        self.update_confirm_disconnect = false;
        if let Some(dialog) = self.update_dialog.take()
            && let Some(prev) = dialog.previous
        {
            w.focus(&prev, cx);
        }
        cx.notify();
    }

    #[cfg(all(feature = "visual-check", debug_assertions))]
    pub(crate) fn preview_update_dialog(&mut self, w: &mut Window, cx: &mut Ui) {
        let plugin = self
            .client
            .view()
            .update
            .plugin
            .as_ref()
            .and_then(|p| p.release.as_ref())
            .map(|r| r.key());
        self.show_update_dialog(plugin, w, cx);
    }

    #[cfg(all(feature = "visual-check", debug_assertions))]
    pub(crate) fn dismiss_update_dialog(&mut self, w: &mut Window, cx: &mut Ui) {
        self.close_update_dialog(w, cx);
    }

    pub(super) fn update_banner(&self, v: &View, c: Colors, cx: &mut Ui) -> Option<Div> {
        if !matches!(self.page, Page::Home | Page::Details(_)) || !v.update.prompt {
            return None;
        }
        let release = v.update.desktop.release.as_ref()?;
        Some(
            banner(c, c.tint, 6.)
                .child(icon("arrow-up-right", 15., c.blue))
                .child(
                    row()
                        .flex_1()
                        .min_w_0()
                        .gap(px(8.))
                        .child(title("发现主程序新版本", 13., c.ink).flex_none())
                        .child(
                            row()
                                .flex_none()
                                .gap(px(4.))
                                .px(px(7.))
                                .py(px(1.5))
                                .rounded_full()
                                .bg(rgb(c.card))
                                .border_1()
                                .border_color(rgb(c.edge(c.blue)))
                                .child(
                                    text(env!("CARGO_PKG_VERSION"), 11.5, c.sub)
                                        .font_family(mono_font()),
                                )
                                .child(text("→", 11.5, c.muted))
                                .child(
                                    text(release.tag.clone(), 11.5, c.blue)
                                        .font_family(mono_font())
                                        .font_weight(FontWeight::SEMIBOLD),
                                ),
                        ),
                )
                .child(btn(
                    cx,
                    c,
                    "view-update",
                    "",
                    "查看更新",
                    Style::Primary,
                    |s, w, cx| {
                        s.send(Action::Update(Command::Dismiss));
                        s.open_update_dialog(w, cx);
                    },
                ))
                .child(btn(
                    cx,
                    c,
                    "dismiss-update",
                    "",
                    "稍后",
                    Style::Link,
                    |s, _, _| {
                        s.send(Action::Update(Command::Dismiss));
                    },
                )),
        )
    }

    fn update_controls(
        &self,
        v: &View,
        status: &Task,
        c: Colors,
        in_dialog: bool,
        cx: &mut Ui,
    ) -> Div {
        let automatic = v.update.automatic;
        let plugin = status.release.as_ref().is_some_and(|r| r.plugin.is_some());
        let waiting = !plugin && v.update.plugin.is_some();
        let active_count = v.sessions.values().filter(|s| s.phase.active()).count();
        let mut body = col().w_full().gap(px(12.));
        let mut has_middle = false;

        if let Some(release) = &status.release {
            has_middle = true;
            let tag = release.key();
            let current_ver = if let Some(p) = release.plugin.as_ref() {
                v.plugins
                    .versions
                    .get(p.id)
                    .and_then(|r| r.as_ref().ok())
                    .map(|b| b.version.as_str())
            } else {
                Some(env!("CARGO_PKG_VERSION"))
            };
            let target_ver = release
                .plugin
                .as_ref()
                .map_or_else(|| release.tag.clone(), |p| format!("v{}", p.version));
            let mut meta_row = row().flex_1().min_w_0().gap(px(6.));
            if let Some(curr) = current_ver {
                meta_row = meta_row
                    .child(
                        text(curr.to_owned(), 13., c.sub)
                            .font_family(mono_font())
                            .flex_none(),
                    )
                    .child(text("→", 13., c.muted).flex_none());
            }
            meta_row = meta_row.child(
                title(target_ver, 15., c.blue)
                    .font_family(mono_font())
                    .flex_none(),
            );
            // The total desktop archive size is not the user's incremental download size.
            if plugin || status.progress.is_some() {
                let size_label = format!("{:.1} MB", release.size as f64 / 1_000_000.);
                meta_row =
                    meta_row.child(badge(size_label, c.sub, c.card).font_family(mono_font()));
            }
            if let Some(date) = &release.published_at {
                meta_row =
                    meta_row.child(text(date.clone(), 11.5, c.muted).font_family(mono_font()));
            }
            if status.phase == UpdatePhase::Ready {
                meta_row = meta_row.child(badge("SHA-256 已校验", c.good, c.soft(c.good)));
            }

            let mut actions = row().w_full().gap(px(8.)).child(meta_row);
            if matches!(
                status.phase,
                UpdatePhase::Downloading(_) | UpdatePhase::Ready
            ) {
                actions = actions.child(btn(
                    cx,
                    c,
                    "cancel-update",
                    "x",
                    "取消",
                    Style::Normal,
                    |s, _, _| {
                        s.update_confirm_disconnect = false;
                        s.send(Action::Update(Command::Cancel));
                    },
                ));
            }
            actions = match status.phase {
                UpdatePhase::Available if !waiting => actions.child(btn(
                    cx,
                    c,
                    "download-update",
                    "download",
                    if plugin {
                        "下载插件"
                    } else {
                        "下载主程序"
                    },
                    Style::Primary,
                    move |s, _, _| s.send(Action::Update(Command::Download(tag.clone()))),
                )),
                UpdatePhase::Downloading(progress) => actions
                    .child(badge(format!("{progress}%"), c.cyan, c.tint).font_family(mono_font())),
                UpdatePhase::Ready if active_count == 0 => actions.child(btn(
                    cx,
                    c,
                    "install-update",
                    "refresh-cw",
                    "重启并安装",
                    Style::Primary,
                    move |s, _, _| s.send(Action::Update(Command::Install(tag.clone()))),
                )),
                UpdatePhase::Installing | UpdatePhase::Restarting => actions.child(
                    badge(
                        if status.phase == UpdatePhase::Installing {
                            "验证中"
                        } else {
                            "正在重启"
                        },
                        c.blue,
                        c.tint,
                    )
                    .font_family(mono_font()),
                ),
                _ => actions,
            };

            let mut detail = col()
                .w_full()
                .gap(px(10.))
                .rounded(px(10.))
                .p(px(14.))
                .bg(rgb(c.surface_alt))
                .border_1()
                .border_color(rgb(c.line))
                .child(update_steps(status.phase, c))
                .child(actions);
            let scope = if plugin {
                "只更新此插件，保留主程序和其他插件。安装时需要重启应用。"
            } else if waiting {
                "请先在「插件管理」中完成或取消插件更新。"
            } else {
                "只更新主程序和配套资源，保留本机 VPN 插件。插件请在「插件管理」中更新。"
            };
            detail = detail.child(text(scope, 12., c.sub));

            if let UpdatePhase::Downloading(percent) = status.phase {
                let mut progress_meta = row().w_full().justify_between().gap(px(8.));
                if let Some(p) = status.progress {
                    progress_meta = progress_meta
                        .child(
                            text(
                                format!(
                                    "{:.1} / {:.1} MB",
                                    p.downloaded as f64 / 1_000_000.,
                                    p.total.max(1) as f64 / 1_000_000.
                                ),
                                11.5,
                                c.sub,
                            )
                            .font_family(mono_font()),
                        )
                        .child(
                            text(
                                if p.bytes_per_sec > 0 {
                                    format!("{}/s", bytes(p.bytes_per_sec))
                                } else {
                                    "正在准备下载…".to_owned()
                                },
                                11.5,
                                c.cyan,
                            )
                            .font_family(mono_font()),
                        );
                } else {
                    progress_meta = progress_meta
                        .child(text("正在下载安装包…", 11.5, c.sub))
                        .child(text(format!("{percent}%"), 11.5, c.cyan).font_family(mono_font()));
                }
                detail = detail
                    .child(
                        div()
                            .rounded_full()
                            .h(px(6.))
                            .w_full()
                            .overflow_hidden()
                            .bg(rgb(c.line))
                            .child(
                                div()
                                    .h_full()
                                    .rounded_full()
                                    .w(relative(f32::from(percent) / 100.))
                                    .bg(rgb(c.cyan)),
                            ),
                    )
                    .child(progress_meta);
            }

            if status.phase == UpdatePhase::Ready {
                if active_count > 0 {
                    let mut disconnect_bar = row()
                        .w_full()
                        .gap(px(8.))
                        .px(px(12.))
                        .py(px(9.))
                        .rounded(px(8.))
                        .bg(rgb(c.soft(c.warn)))
                        .border_1()
                        .border_color(rgb(c.edge(c.warn)))
                        .child(icon("circle-alert", 15., c.warn))
                        .child(
                            text(
                                if self.update_confirm_disconnect {
                                    format!("确认断开 {active_count} 个在线 VPN？正在进行的传输会中断。")
                                } else {
                                    format!("当前有 {active_count} 个 VPN 在线，需全部断开后才能重启安装。")
                                },
                                12.5,
                                c.warn,
                            )
                            .flex_1()
                            .min_w_0(),
                        );
                    if self.update_confirm_disconnect {
                        disconnect_bar = disconnect_bar
                            .child(btn(
                                cx,
                                c,
                                "update-cancel-disconnect",
                                "",
                                "取消",
                                Style::Normal,
                                |s, _, _| s.update_confirm_disconnect = false,
                            ))
                            .child(btn(
                                cx,
                                c,
                                "update-confirm-disconnect",
                                "unplug",
                                "确认断开",
                                Style::Danger,
                                |s, _, _| {
                                    s.update_confirm_disconnect = false;
                                    s.send(Action::StopAll);
                                },
                            ));
                    } else {
                        disconnect_bar = disconnect_bar.child(btn(
                            cx,
                            c,
                            "update-ask-disconnect",
                            "unplug",
                            "断开全部 VPN",
                            Style::Normal,
                            |s, _, _| s.update_confirm_disconnect = true,
                        ));
                    }
                    detail = detail.child(disconnect_bar);
                } else {
                    detail = detail.child(
                        row()
                            .w_full()
                            .gap(px(8.))
                            .px(px(12.))
                            .py(px(8.))
                            .rounded(px(8.))
                            .bg(rgb(c.soft(c.good)))
                            .border_1()
                            .border_color(rgb(c.edge(c.good)))
                            .child(icon("check", 14., c.good))
                            .child(
                                text(
                                    "校验已通过，安装时将关闭本机入口并自动重启 PagaLink。",
                                    12.5,
                                    c.good,
                                )
                                .flex_1()
                                .min_w_0(),
                            ),
                    );
                }
            }

            let notes_scroll = div().id("update-notes-scroll");
            #[cfg(test)]
            let notes_scroll = gpui_kit::test::TestSupportExt::test_support(notes_scroll);
            let mut notes_box = col()
                .w_full()
                .gap(px(6.))
                .rounded(px(8.))
                .p(px(12.))
                .bg(rgb(c.card))
                .border_1()
                .border_color(rgb(c.line))
                .child(
                    notes_scroll
                        .w_full()
                        .max_h(px(if in_dialog { 260. } else { 220. }))
                        .overflow_y_scroll()
                        .child(markdown::render(&release.notes, c)),
                );
            if release.truncated {
                notes_box = notes_box.child(text(
                    "部分内容已折叠，完整说明请查看 GitHub 发布页。",
                    11.5,
                    c.muted,
                ));
            }
            detail = detail.child(notes_box);
            body = body.child(detail);
        } else if matches!(status.phase, UpdatePhase::Checking) {
            has_middle = true;
            body = body.child(
                row()
                    .w_full()
                    .gap(px(8.))
                    .px(px(12.))
                    .py(px(10.))
                    .rounded(px(8.))
                    .bg(rgb(c.surface_alt))
                    .border_1()
                    .border_color(rgb(c.line))
                    .child(icon("refresh-cw", 14., c.cyan))
                    .child(text(status.message, 12.5, c.sub).flex_1().min_w_0()),
            );
        }

        if status.error && !status.message.is_empty() {
            has_middle = true;
            let retry_download = (status.phase == UpdatePhase::Available)
                .then(|| status.release.as_ref().map(|r| r.key()))
                .flatten();
            let can_retry =
                status.phase == UpdatePhase::Idle || (retry_download.is_some() && !waiting);
            let mut err_box = row()
                .w_full()
                .gap(px(10.))
                .px(px(12.))
                .py(px(9.))
                .rounded(px(8.))
                .bg(rgb(c.soft(c.bad)))
                .border_1()
                .border_color(rgb(c.edge(c.bad)))
                .child(icon("circle-alert", 15., c.bad))
                .child(text(status.message, 12.5, c.bad).flex_1().min_w_0());
            if can_retry {
                err_box = err_box.child(btn(
                    cx,
                    c,
                    "retry-update",
                    "refresh-cw",
                    "重试",
                    Style::Normal,
                    move |s, _, _| {
                        if let Some(tag) = &retry_download {
                            s.send(Action::Update(Command::Download(tag.clone())));
                        } else {
                            s.send(Action::Update(Command::Check));
                        }
                    },
                ));
            }
            body = body.child(err_box);
        }

        if plugin {
            return body;
        }
        let auto_btn = btn(
            cx,
            c,
            "auto-update",
            if automatic {
                "toggle-right"
            } else {
                "toggle-left"
            },
            if automatic { "已开启" } else { "已关闭" },
            if automatic { Style::On } else { Style::Normal },
            move |s, _, _| s.send(Action::Update(Command::Automatic(!automatic))),
        );
        let prefs = if in_dialog {
            row()
                .w_full()
                .gap(px(12.))
                .justify_between()
                .child(
                    row()
                        .flex_1()
                        .min_w_0()
                        .gap(px(8.))
                        .child(title("启动时检查更新", 13., c.ink).flex_none())
                        .child(
                            text("自动检查主程序与插件更新，不自动下载或安装", 12., c.muted)
                                .truncate(),
                        ),
                )
                .child(auto_btn)
        } else {
            row()
                .w_full()
                .gap(px(12.))
                .justify_between()
                .child(
                    col()
                        .flex_1()
                        .min_w_0()
                        .gap_0()
                        .child(title("启动时检查更新", 15., c.ink))
                        .child(subtitle(
                            "每次启动时自动检查主程序与插件正式更新，不自动下载或安装。",
                            c,
                        )),
                )
                .child(auto_btn)
        };
        if has_middle {
            body = body.child(line(c));
        }
        body.child(prefs)
    }

    pub(super) fn update_dialog_overlay(
        &self,
        v: &View,
        c: Colors,
        cx: &mut Ui,
    ) -> Option<AnyElement> {
        let dialog = self.update_dialog.as_ref()?;
        let status = match &dialog.plugin_key {
            None => Some(&v.update.desktop),
            Some(key) => v
                .update
                .plugin
                .as_ref()
                .filter(|p| p.release.as_ref().is_some_and(|r| r.key() == *key)),
        };
        let panel = col()
            .id("update-dialog-panel")
            .w(px(620.))
            .max_w(relative(0.92))
            .gap(px(14.))
            .p(px(20.))
            .rounded(px(14.))
            .bg(rgb(c.card))
            .border_1()
            .border_color(rgb(c.border_glow))
            .shadow(c.card_shadow())
            .on_click(|_, _, cx| cx.stop_propagation());
        let panel = if let Some(status) = status {
            panel
                .child(self.update_header(v, status, c, true, cx))
                .child(line(c))
                .child(self.update_controls(v, status, c, true, cx))
        } else {
            // The selection crosses the backend queue. Keep focus and close controls
            // visible until the matching plugin arrives, without exposing another task.
            panel.child(
                row()
                    .w_full()
                    .justify_between()
                    .child(title("正在读取插件更新信息…", 14., c.ink))
                    .child(btn(
                        cx,
                        c,
                        "close-update-dialog",
                        "x",
                        "关闭",
                        Style::Link,
                        Self::close_update_dialog,
                    )),
            )
        };
        Some(alert_dialog(
            "update-dialog",
            if dialog.plugin_key.is_some() {
                "插件更新"
            } else {
                "主程序更新"
            },
            &dialog.focus,
            panel,
            cx,
            Self::close_update_dialog,
        ))
    }

    pub(super) fn update_card(&self, v: &View, c: Colors, cx: &mut Ui) -> Div {
        if self.update_dialog.is_some() {
            return card(c).child(
                row().child(brand(36.)).child(
                    col()
                        .flex_1()
                        .min_w_0()
                        .gap_0()
                        .child(title("主程序更新", 16., c.ink))
                        .child(subtitle(
                            format!(
                                "当前版本  {} · 更新窗口已打开，请在弹窗中继续操作。",
                                crate::version_label()
                            ),
                            c,
                        )),
                ),
            );
        }
        let heading = self.update_header(v, &v.update.desktop, c, false, cx);
        card(c)
            .child(heading)
            .child(line(c))
            .child(self.update_controls(v, &v.update.desktop, c, false, cx))
    }
}
