//! Local terminal identifier and explicit SMS confirmation.
use super::*;
use pagalink_contracts::wire::{Challenge, SEND_ATRUST_SMS};

impl Dashboard {
    pub(super) fn terminal_panel(&self, p: &Profile, c: Colors, cx: &mut Ui) -> Div {
        let terminal = p.terminal_id().simple().to_string();
        row()
            .child(icon("shield-check", 16., c.sub))
            .child(
                subtitle(
                    format!("终端标识  {}…{}", &terminal[..8], &terminal[28..]),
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

    pub(super) fn sms_confirmation(
        &self,
        session: SessionId,
        q: &Challenge,
        c: Colors,
        cx: &mut Ui,
    ) -> Div {
        let key = (session, q.id);
        let expiry = q.expires_at;
        let remaining = expiry.saturating_sub(now());
        if remaining == 0 {
            return col().child(text("发送确认已过期，请重新连接。", 13., c.warn));
        }
        if self.sms_dispatch == Some(key) {
            return col().child(subtitle("正在申请验证码…", c));
        }
        col().gap(px(10.)).child(line(c)).child(
            row()
                .flex_wrap()
                .child(
                    col()
                        .flex_1()
                        .min_w_0()
                        .gap(px(3.))
                        .child(title("短信验证", 14., c.ink))
                        .child(subtitle("点击后才向网关申请本轮验证码。", c)),
                )
                .child(subtitle(format!("剩余 {remaining} 秒"), c))
                .child(btn(
                    cx,
                    c,
                    "request-sms",
                    "",
                    "发送验证码",
                    Style::Primary,
                    move |s, _, _| {
                        if s.sms_dispatch == Some(key) || now() >= expiry {
                            return;
                        }
                        let live = s.client.view();
                        if !live.sessions.get(&session.profile).is_some_and(|state| {
                            state.id == session
                                && state.phase == Phase::Waiting
                                && state.challenge.as_ref().is_some_and(|pending| {
                                    pending.id == key.1
                                        && pending.kind == ChallengeKind::ATrustSmsDispatch
                                })
                        }) {
                            return;
                        }
                        match s.client.send(Action::Answer(
                            session,
                            key.1,
                            Secret::new(SEND_ATRUST_SMS),
                        )) {
                            Ok(()) => s.sms_dispatch = Some(key),
                            Err(err) => s.error = Some(err.to_string()),
                        }
                    },
                )),
        )
    }
}
