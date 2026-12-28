//! Local terminal identifier and single-use login confirmations.
use super::*;
use pagalink_contracts::wire::{Challenge, TerminalSelection};

#[derive(Default)]
pub(super) struct Choices {
    key: Option<(SessionId, Uuid)>,
    rows: Vec<usize>,
}

impl Choices {
    pub(super) fn retain_current(&mut self, challenge: Option<(SessionId, &Arc<Challenge>)>) {
        let current = challenge
            .filter(|(_, q)| {
                matches!(q.kind, ChallengeKind::ATrustReplace(_)) && q.expires_at > now()
            })
            .map(|(session, q)| (session, q.id));
        if self.key != current {
            self.key = current;
            self.rows.clear();
        }
    }

    fn toggle(&mut self, index: usize, required: usize) {
        if self.rows.contains(&index) {
            self.rows.retain(|&i| i != index);
        } else if required == 1 {
            self.rows = vec![index];
        } else if self.rows.len() < required {
            self.rows.push(index);
            self.rows.sort_unstable();
        }
    }
}

impl Dashboard {
    pub(super) fn terminal_panel(&self, p: &Profile, c: Colors, cx: &mut Ui) -> Div {
        let terminal = p.terminal_id().simple().to_string();
        row()
            .child(icon("shield-check", 16., c.sub))
            .child(
                subtitle(
                    format!("固定终端标识  {}…{}", &terminal[..8], &terminal[28..]),
                    c,
                )
                .font_family(mono_font()),
            )
            .child(btn(
                cx,
                c,
                "copy-terminal",
                "copy",
                "复制标识",
                Style::Link,
                move |s, _, cx| s.copy(terminal.clone(), cx),
            ))
    }

    pub(super) fn login_confirmation(
        &self,
        session: SessionId,
        q: &Arc<Challenge>,
        c: Colors,
        cx: &mut Ui,
    ) -> Div {
        let key = (session, q.id);
        let remaining = q.expires_at.saturating_sub(now());
        if remaining == 0 {
            return col().child(text("确认已过期，请重新连接。", 13., c.warn));
        }
        if let ChallengeKind::ATrustReplace(selection) = &q.kind {
            if self.confirmed_prompt == Some(key) {
                return col().child(subtitle("正在处理终端选择…", c));
            }
            return self.terminal_selection(session, q, selection, c, cx);
        }
        let Some(answer) = q.kind.confirmation() else {
            return col();
        };
        let (heading, hint, id, button, progress) = match q.kind {
            ChallengeKind::ATrustBind { report_link } => (
                "绑定授信终端",
                if report_link {
                    "网关未识别本机。点击后将补充本机终端信息并申请绑定当前账号。若名额已满，移除旧终端需另行确认。"
                } else {
                    "此 VPN 要求将本机与当前账号绑定。若名额已满，移除旧终端需另行确认。"
                },
                "bind-terminal",
                "立即绑定",
                "正在申请绑定…",
            ),
            _ => (
                "短信验证",
                "点击后才向网关申请本轮验证码。",
                "request-sms",
                "发送验证码",
                "正在申请验证码…",
            ),
        };
        if self.confirmed_prompt == Some(key) {
            return col().child(subtitle(progress, c));
        }
        let q = q.clone();
        col().gap(px(10.)).child(line(c)).child(
            row()
                .flex_wrap()
                .child(
                    col()
                        .flex_1()
                        .min_w_0()
                        .gap(px(3.))
                        .child(title(heading, 14., c.ink))
                        .child(subtitle(hint, c)),
                )
                .child(subtitle(format!("剩余 {remaining} 秒"), c))
                .child(btn(
                    cx,
                    c,
                    id,
                    "",
                    button,
                    Style::Primary,
                    move |s, _, _| {
                        s.send_confirmation(
                            session,
                            &q,
                            Action::Answer(session, q.id, Secret::new(answer)),
                        );
                    },
                )),
        )
    }

    fn current_prompt(&self, session: SessionId, q: &Challenge) -> bool {
        self.confirmed_prompt != Some((session, q.id))
            && now() < q.expires_at
            && self
                .client
                .view()
                .sessions
                .get(&session.profile)
                .is_some_and(|state| {
                    state.id == session
                        && state.phase == Phase::Waiting
                        && state.challenge.as_deref() == Some(q)
                })
    }

    fn send_confirmation(&mut self, session: SessionId, q: &Challenge, action: Action) {
        if !self.current_prompt(session, q) {
            return;
        }
        match self.client.send(action) {
            Ok(()) => {
                self.confirmed_prompt = Some((session, q.id));
                self.terminal_choices = Default::default();
            }
            Err(err) => self.error = Some(err.to_string()),
        }
    }

    fn terminal_selection(
        &self,
        session: SessionId,
        q: &Arc<Challenge>,
        selection: &TerminalSelection,
        c: Colors,
        cx: &mut Ui,
    ) -> Div {
        let required = selection.required as usize;
        let rows = &self.terminal_choices.rows;
        let mut panel = col().gap(px(9.)).child(line(c))
            .child(row().flex_wrap()
                .child(icon("circle-alert", 16., c.warn))
                .child(title(format!("授信终端已达上限（{} 台）", selection.limit), 14., c.ink))
                .child(div().flex_1())
                .child(subtitle(format!("剩余 {} 秒", q.expires_at.saturating_sub(now())), c)))
            .child(subtitle(format!("请选择要移除的 {required} 台终端。确认后将申请绑定本机，所选终端会失去当前账号的授信。"), c));
        for (index, device) in selection.devices.iter().enumerate() {
            let selected = rows.contains(&index);
            let name = if device.name.is_empty() {
                format!("终端 {}", index + 1)
            } else {
                device.name.clone()
            };
            let q = q.clone();
            let item = row().id(SharedString::from(format!("terminal-choice-{index}")));
            #[cfg(test)]
            let item = gpui_kit::test::TestSupportExt::test_support(item);
            panel = panel.child(
                item.role(Role::Button)
                    .aria_label(format!(
                        "{}移除终端 {name} {}",
                        if selected { "取消选择" } else { "选择" },
                        device.platform
                    ))
                    .cursor_pointer()
                    .w_full()
                    .rounded(px(7.))
                    .px(px(12.))
                    .py(px(9.))
                    .border_1()
                    .border_color(rgb(if selected { c.blue } else { c.line }))
                    .bg(rgb(if selected { c.tint } else { c.card }))
                    .hover(move |d| d.bg(rgb(c.tint)))
                    .child(icon(
                        if selected { "square-check" } else { "square" },
                        17.,
                        if selected { c.blue } else { c.sub },
                    ))
                    .child(
                        row()
                            .flex_1()
                            .min_w_0()
                            .flex_wrap()
                            .child(title(name, 14., c.ink))
                            .when(!device.platform.is_empty(), |r| {
                                r.child(subtitle(device.platform.clone(), c))
                            })
                            .when(!device.bound_at.is_empty(), |r| {
                                r.child(subtitle(format!("绑定于 {}", device.bound_at), c))
                            }),
                    )
                    .on_click(cx.listener(move |s, _, _, cx| {
                        if s.current_prompt(session, &q)
                            && s.terminal_choices.key == Some((session, q.id))
                        {
                            s.terminal_choices.toggle(index, required);
                            cx.notify();
                        }
                    })),
            );
        }
        let cancel = q.clone();
        let mut actions = row()
            .flex_wrap()
            .child(subtitle(
                format!("已选择 {} / {required} 台", rows.len()),
                c,
            ))
            .child(div().flex_1())
            .child(btn(
                cx,
                c,
                "cancel-replace",
                "",
                "取消",
                Style::Normal,
                move |s, _, _| {
                    s.send_confirmation(
                        session,
                        &cancel,
                        Action::CancelChallenge(session, cancel.id),
                    );
                },
            ));
        if rows.len() == required {
            let q = q.clone();
            let selected = rows.clone();
            actions = actions.child(btn(
                cx,
                c,
                "confirm-replace",
                "",
                "确认移除并绑定",
                Style::Danger,
                move |s, _, _| {
                    if s.terminal_choices.key == Some((session, q.id))
                        && s.terminal_choices.rows == selected
                        && let ChallengeKind::ATrustReplace(choices) = &q.kind
                        && let Some(answer) = choices.answer(&selected)
                    {
                        s.send_confirmation(session, &q, Action::Answer(session, q.id, answer));
                    }
                },
            ));
        } else {
            actions = actions.child(
                row()
                    .h(px(32.))
                    .px(px(12.))
                    .rounded(px(7.))
                    .bg(rgb(c.base))
                    .child(text("确认移除并绑定", 13., c.sub)),
            );
        }
        panel.child(actions)
    }
}
