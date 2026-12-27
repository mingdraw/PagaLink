use super::*;
use crate::update::{Command, Phase as UpdatePhase, RELEASES};

impl Dashboard {
    pub(super) fn update_banner(&self, v: &View, c: Colors, cx: &mut Ui) -> Option<Div> {
        if !matches!(self.page, Page::Home | Page::Details(_)) || !v.update.prompt {
            return None;
        }
        let release = v.update.release.as_ref()?;
        Some(
            row()
                .bg(rgb(c.tint))
                .border_b_1()
                .border_color(rgb(c.line))
                .px(px(24.))
                .py(px(6.))
                .child(icon("refresh-cw", 16., c.blue))
                .child(
                    title(format!("PagaLink {} 可用", release.tag), 13., c.blue)
                        .flex_1()
                        .min_w_0(),
                )
                .child(btn(
                    cx,
                    c,
                    "view-update",
                    "",
                    "查看更新",
                    Style::Link,
                    |s, w, cx| {
                        s.send(Action::Update(Command::Dismiss));
                        s.go(Page::Preferences, w, cx);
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

    pub(super) fn update_card(&self, v: &View, c: Colors, cx: &mut Ui) -> Div {
        let status = &v.update;
        let automatic = status.automatic;
        let url = status
            .release
            .as_ref()
            .map(|r| format!("{RELEASES}/tag/{}", r.tag))
            .unwrap_or_else(|| RELEASES.to_owned());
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
        let mut panel = card(c).child(heading).child(line(c)).child(
            row()
                .justify_between()
                .child(title("启动时检查新版本", 14., c.ink))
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
        );
        if let Some(release) = &status.release {
            let tag = release.tag.clone();
            let mut actions = row().child(
                title(
                    format!("{}  ·  {:.1} MB", tag, release.size as f64 / 1_000_000.),
                    14.,
                    c.blue,
                )
                .flex_1()
                .min_w_0(),
            );
            let active = v.sessions.values().any(|s| s.phase.active());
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
                    |s, _, _| s.send(Action::Update(Command::Cancel)),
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
                UpdatePhase::Downloading(progress) => {
                    actions.child(title(format!("已下载 {progress}%"), 13., c.blue))
                }
                UpdatePhase::Ready if !active => actions.child(btn(
                    cx,
                    c,
                    "install-update",
                    "refresh-cw",
                    "重启并安装",
                    Style::Primary,
                    move |s, _, _| s.send(Action::Update(Command::Install(tag.clone()))),
                )),
                _ => actions,
            };
            let mut detail = col()
                .gap(px(8.))
                .rounded(px(8.))
                .p(px(14.))
                .bg(rgb(c.base))
                .child(actions);
            if let UpdatePhase::Downloading(percent) = status.phase {
                detail = detail.child(
                    div()
                        .rounded_full()
                        .h(px(4.))
                        .w_full()
                        .bg(rgb(c.line))
                        .child(
                            div()
                                .h_full()
                                .rounded_full()
                                .w(relative(f32::from(percent) / 100.))
                                .bg(rgb(c.blue)),
                        ),
                );
            }
            if status.phase == UpdatePhase::Ready {
                detail = detail.child(text(
                    if active {
                        "请先断开所有 VPN，再重启安装。"
                    } else {
                        "安装时将关闭本机入口并重启 PagaLink。"
                    },
                    13.,
                    if active { c.warn } else { c.sub },
                ));
            }
            panel = panel.child(detail.child(text(release.notes.clone(), 13., c.ink)));
        }
        if !status.message.is_empty() {
            panel = panel.child(text(
                status.message,
                13.,
                if status.error { c.bad } else { c.sub },
            ));
        }
        panel
    }
}
