use super::*;
use crate::update::{Command, Phase as UpdatePhase, RELEASES};

pub(super) struct UpdateDialog {
    pub(super) focus: FocusHandle,
    previous: Option<FocusHandle>,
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

impl Dashboard {
    pub(super) fn open_update_dialog(&mut self, w: &mut Window, cx: &mut Ui) {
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
        self.update_dialog = Some(UpdateDialog { focus, previous });
        cx.notify();
    }

    pub(super) fn close_update_dialog(&mut self, w: &mut Window, cx: &mut Ui) {
        if self.client.view().update.phase == UpdatePhase::Restarting {
            return;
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
        self.open_update_dialog(w, cx);
    }

    #[cfg(all(feature = "visual-check", debug_assertions))]
    pub(crate) fn dismiss_update_dialog(&mut self, w: &mut Window, cx: &mut Ui) {
        self.close_update_dialog(w, cx);
    }

    pub(super) fn update_banner(&self, v: &View, c: Colors, cx: &mut Ui) -> Option<Div> {
        if !matches!(self.page, Page::Home | Page::Details(_)) || !v.update.prompt {
            return None;
        }
        let release = v.update.release.as_ref()?;
        Some(
            banner(c, c.tint, 6.)
                .child(icon("refresh-cw", 15., c.cyan))
                .child(
                    row()
                        .flex_1()
                        .min_w_0()
                        .gap(px(8.))
                        .child(title(format!("PagaLink {} 可用", release.tag), 13., c.ink))
                        .child(
                            text(
                                format!("{:.1} MB", release.size as f64 / 1_000_000.),
                                12.,
                                c.sub,
                            )
                            .font_family(mono_font()),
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

    fn update_controls(&self, v: &View, c: Colors, in_dialog: bool, cx: &mut Ui) -> Div {
        let status = &v.update;
        let automatic = status.automatic;
        let use_proxy = status.use_system_proxy;
        let active_count = v.sessions.values().filter(|s| s.phase.active()).count();
        let mut body = col().w_full().gap(px(12.));

        if let Some(release) = &status.release {
            let tag = release.tag.clone();
            let size_label = format!("{:.1} MB", release.size as f64 / 1_000_000.);
            let mut meta_row = row()
                .flex_1()
                .min_w_0()
                .gap(px(8.))
                .child(
                    title(tag.clone(), 15., c.cyan)
                        .font_family(mono_font())
                        .flex_none(),
                )
                .child(badge(size_label, c.sub, c.card).font_family(mono_font()));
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
                UpdatePhase::Available => actions.child(btn(
                    cx,
                    c,
                    "download-update",
                    "arrow-down-left",
                    "下载更新",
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
            let retry_download = (status.phase == UpdatePhase::Available)
                .then(|| status.release.as_ref().map(|r| r.tag.clone()))
                .flatten();
            let can_retry = status.phase == UpdatePhase::Idle || retry_download.is_some();
            let mut err_box = col()
                .w_full()
                .gap(px(8.))
                .px(px(12.))
                .py(px(10.))
                .rounded(px(8.))
                .bg(rgb(c.soft(c.bad)))
                .border_1()
                .border_color(rgb(c.edge(c.bad)))
                .child(
                    row()
                        .w_full()
                        .gap(px(8.))
                        .child(icon("circle-alert", 15., c.bad))
                        .child(text(status.message, 12.5, c.bad).flex_1().min_w_0()),
                );
            if can_retry {
                let mut err_actions = row().w_full().justify_end().gap(px(8.));
                let dl_for_retry = retry_download.clone();
                err_actions = err_actions.child(btn(
                    cx,
                    c,
                    "retry-update",
                    "refresh-cw",
                    "重试",
                    Style::Normal,
                    move |s, _, _| {
                        if let Some(tag) = &dl_for_retry {
                            s.send(Action::Update(Command::Download(tag.clone())));
                        } else {
                            s.send(Action::Update(Command::Check));
                        }
                    },
                ));
                if !use_proxy {
                    let dl_for_proxy = retry_download;
                    err_actions = err_actions.child(btn(
                        cx,
                        c,
                        "update-retry-proxy",
                        "globe",
                        "开启系统代理并重试",
                        Style::Primary,
                        move |s, _, _| {
                            s.send(Action::Update(Command::UseSystemProxy(true)));
                            if let Some(tag) = &dl_for_proxy {
                                s.send(Action::Update(Command::Download(tag.clone())));
                            } else {
                                s.send(Action::Update(Command::Check));
                            }
                        },
                    ));
                }
                err_box = err_box.child(err_actions);
            }
            body = body.child(err_box);
        } else if !status.message.is_empty()
            && !matches!(status.phase, UpdatePhase::Checking | UpdatePhase::Ready)
        {
            body = body.child(text(status.message, 12.5, c.sub));
        }

        let prefs = row()
            .w_full()
            .gap(px(16.))
            .justify_between()
            .child(
                row()
                    .flex_1()
                    .min_w_0()
                    .justify_between()
                    .child(text("启动时检查新版本", 13., c.ink))
                    .child(btn(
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
                    )),
            )
            .child(div().w(px(1.)).h(px(20.)).bg(rgb(c.line)))
            .child(
                row()
                    .flex_1()
                    .min_w_0()
                    .justify_between()
                    .child(text("跟随系统代理", 13., c.ink))
                    .child(btn(
                        cx,
                        c,
                        "update-proxy",
                        if use_proxy {
                            "toggle-right"
                        } else {
                            "toggle-left"
                        },
                        if use_proxy { "已开启" } else { "已关闭" },
                        if use_proxy { Style::On } else { Style::Normal },
                        move |s, _, _| s.send(Action::Update(Command::UseSystemProxy(!use_proxy))),
                    )),
            );
        body.child(line(c)).child(prefs)
    }

    pub(super) fn update_dialog_overlay(
        &self,
        v: &View,
        c: Colors,
        cx: &mut Ui,
    ) -> Option<AnyElement> {
        let dialog = self.update_dialog.as_ref()?;
        let status = &v.update;
        let url = status
            .release
            .as_ref()
            .map(|r| format!("{RELEASES}/tag/{}", r.tag))
            .unwrap_or_else(|| RELEASES.to_owned());
        let mut header_row = row()
            .w_full()
            .gap(px(10.))
            .child(brand(36.))
            .child(
                col()
                    .flex_1()
                    .min_w_0()
                    .gap_0()
                    .child(title("应用更新", 17., c.ink))
                    .child(subtitle(format!("当前版本  {}", crate::version_label()), c)),
            )
            .child(btn(
                cx,
                c,
                "open-releases",
                "arrow-up-right",
                "GitHub 发布页",
                Style::Link,
                move |_, _, cx| cx.open_url(&url),
            ));
        if matches!(status.phase, UpdatePhase::Idle | UpdatePhase::Available) {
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
        if status.phase != UpdatePhase::Restarting {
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
            .on_click(|_, _, cx| cx.stop_propagation())
            .child(header_row)
            .child(line(c))
            .child(self.update_controls(v, c, true, cx));
        Some(alert_dialog(
            "update-dialog",
            "应用更新",
            &dialog.focus,
            panel,
            cx,
            Self::close_update_dialog,
        ))
    }

    pub(super) fn update_card(&self, v: &View, c: Colors, cx: &mut Ui) -> Div {
        let status = &v.update;
        let url = status
            .release
            .as_ref()
            .map(|r| format!("{RELEASES}/tag/{}", r.tag))
            .unwrap_or_else(|| RELEASES.to_owned());
        if self.update_dialog.is_some() {
            return card(c).child(
                row().child(brand(36.)).child(
                    col()
                        .flex_1()
                        .min_w_0()
                        .gap_0()
                        .child(title("应用更新", 16., c.ink))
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
        let mut heading = row()
            .child(brand(36.))
            .child(
                col()
                    .flex_1()
                    .min_w_0()
                    .gap_0()
                    .child(title("应用更新", 16., c.ink))
                    .child(subtitle(format!("当前版本  {}", crate::version_label()), c)),
            )
            .child(btn(
                cx,
                c,
                "open-releases",
                "arrow-up-right",
                "GitHub 发布页",
                Style::Link,
                move |_, _, cx| cx.open_url(&url),
            ));
        if matches!(status.phase, UpdatePhase::Idle | UpdatePhase::Available) {
            heading = heading.child(btn(
                cx,
                c,
                "check-update",
                "refresh-cw",
                "检查更新",
                Style::Normal,
                |s, _, _| s.send(Action::Update(Command::Check)),
            ));
        }
        card(c)
            .child(heading)
            .child(line(c))
            .child(self.update_controls(v, c, false, cx))
    }
}
