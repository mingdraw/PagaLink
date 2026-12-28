//! Keep aTrust receipts in the per-VPN login log only. A previous receipt
//! cannot affect this attempt or prove an exemption from verification.
use super::*;

fn response(s: &ProfileStatus) -> Option<(AuthProblem, u32)> {
    if let Some(Fault::AuthRejected(issue, Some(code))) = s.error
        && AuthProblem::terminal_reply(code) == Some(issue)
    {
        return Some((issue, code));
    }
    None
}

impl View {
    /// A gateway may stop a sign-in pending approval. The user still needs
    /// to know why the VPN is offline and when to try connecting again.
    pub(crate) fn approval_notice(&self, id: Uuid) -> Option<(&'static str, &'static str)> {
        let session = self.sessions.get(&id)?;
        if self.start_errors.contains_key(&id)
            || !matches!(session.phase, Phase::Failed | Phase::Reauthenticate)
        {
            return None;
        }
        match response(session)?.0 {
            AuthProblem::TerminalPending => Some((
                "等待授信审批",
                "VPN 尚未连接。网关显示该终端正在等待管理员审批。",
            )),
            AuthProblem::TerminalApproved => Some((
                "已获批，待登录",
                "VPN 尚未连接。请点击「连接」重新登录，是否免二验由网关判定。",
            )),
            _ => None,
        }
    }

    pub(crate) fn phase_label(&self, id: Uuid) -> &'static str {
        if self
            .sessions
            .get(&id)
            .is_some_and(|s| s.phase == Phase::Preparing && s.snapshot.is_some())
        {
            return "正在复核";
        }
        if let Some(s) = self.sessions.get(&id)
            && s.phase == Phase::Waiting
            && let Some(q) = &s.challenge
            && matches!(
                q.kind,
                ChallengeKind::ATrustBind { .. } | ChallengeKind::ATrustReplace(_)
            )
        {
            return q.kind.label();
        }
        self.approval_notice(id)
            .map_or_else(|| self.phase(id).label(), |(label, _)| label)
    }
}

pub(super) fn login_summary(s: &ProfileStatus) -> Option<String> {
    if matches!(
        s.challenge.as_deref().map(|q| &q.kind),
        Some(ChallengeKind::ATrustReplace(_))
    ) {
        return Some("终端授信  已达上限，等待选择移除的终端".into());
    }
    if matches!(
        s.challenge.as_deref().map(|q| &q.kind),
        Some(ChallengeKind::ATrustBind { .. })
    ) {
        return Some("终端授信  等待用户确认绑定".into());
    }
    if let Some((issue, code)) = response(s) {
        let label = match issue {
            AuthProblem::TerminalPending => "已受理，待审批",
            AuthProblem::TerminalApproved => "审批已通过",
            AuthProblem::TerminalRequired => "需要绑定",
            AuthProblem::TerminalReport => "缺少终端上报",
            AuthProblem::TerminalClient => "网关未识别终端",
            AuthProblem::TerminalLimit => "终端数已达上限",
            AuthProblem::TerminalInUse => "已绑定其他账号",
            _ => return None,
        };
        return Some(format!("终端授信  {label}  回执码={code}"));
    }
    let sms = matches!(
        s.challenge.as_deref().map(|q| &q.kind),
        Some(ChallengeKind::ATrustSmsDispatch | ChallengeKind::ATrustSms { .. })
    ) || matches!(s.error, Some(Fault::SmsRequest { .. }));
    let verification = match s.login_path {
        _ if sms => "本次需短信验证",
        Some(LoginPath::Restored | LoginPath::GatewaySession) => "本次直接上线",
        Some(LoginPath::SmsVerified) => "本次已完成短信验证",
        Some(LoginPath::Password) => "本次未要求二验",
        None => return None,
    };
    Some(format!(
        "终端授信  暂无网关回执  ·  二次验证  {verification}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> (View, ProfileStatus) {
        let p = Profile {
            protocol: Protocol::ATrust,
            gateway: "https://vpn.example".into(),
            username: "not-for-logs".into(),
            device_id: Some(Uuid::new_v4()),
            ..Profile::demo(false)
        };
        let s = ready_status(p.id, 1, vec![]);
        let mut v = View::default();
        v.config_mut().profiles.push(p);
        (v, s)
    }

    fn step(s: &mut ProfileStatus, kind: ChallengeKind) {
        s.authenticated = false;
        s.phase = Phase::Waiting;
        s.error = None;
        s.challenge = Some(Arc::new(Challenge {
            id: Uuid::new_v4(),
            kind,
            expires_at: now() + 120,
            image: vec![],
        }));
    }

    #[test]
    fn closed_sessions_show_the_end_reason_even_with_previous_grants() {
        let (mut view, mut state) = sample();
        let id = state.id.profile;
        for phase in [
            Phase::SessionTimedOut,
            Phase::ForcedOffline,
            Phase::SessionEnded,
        ] {
            state.phase = phase;
            for grants in [0, 3] {
                state.last_grants = grants;
                view.sessions.insert(id, state.clone());
                assert_eq!(view.phase_label(id), phase.label());
                assert!(View::attempt(&state).contains("通道已关闭"));
            }
        }
        state.phase = Phase::Failed;
        state.error = Some(Fault::AuthRejected(AuthProblem::TerminalReport, None));
        assert!(
            view.session_error(&state)
                .unwrap()
                .contains("未提交绑定申请")
        );
        assert!(response(&state).is_none());
    }

    #[test]
    fn only_explicit_current_receipts_are_logged_and_can_stop_login() {
        let (mut v, mut s) = sample();
        let id = s.id.profile;
        s.authenticated = false;
        s.phase = Phase::Failed;
        s.error = Some(Fault::AuthRejected(AuthProblem::Password, Some(75_500_505)));
        assert!(login_summary(&s).is_none());
        v.sessions.insert(id, s.clone());
        assert!(v.approval_notice(id).is_none());
        for (code, phase) in [(75_500_501, "等待授信审批"), (75_500_505, "已获批，待登录")]
        {
            s.id.generation += 1;
            s.error = Some(Fault::AuthRejected(
                AuthProblem::terminal_reply(code).unwrap(),
                Some(code),
            ));
            assert!(login_summary(&s).unwrap().contains(&code.to_string()));
            v.sessions.insert(id, s.clone());
            assert_eq!(v.phase_label(id), phase);
            assert!(!v.phase(id).active());
        }
        s.id.generation += 1;
        step(&mut s, ChallengeKind::ATrustSmsDispatch);
        let summary = login_summary(&s).unwrap();
        assert!(summary.contains("本次需短信验证") && !summary.contains("审批已通过"));
        v.sessions.insert(id, s);
        assert!(v.approval_notice(id).is_none());
    }

    #[test]
    fn captcha_sms_and_http_success_do_not_prove_approval() {
        let (mut v, mut s) = sample();
        step(&mut s, ChallengeKind::Captcha);
        assert_eq!(login_summary(&s), None);
        step(
            &mut s,
            ChallengeKind::ATrustSms {
                custom: false,
                previous: false,
                status: 200,
            },
        );
        assert!(login_summary(&s).unwrap().contains("暂无网关回执"));
        s.challenge = None;
        s.phase = Phase::Ready;
        s.authenticated = true;
        s.login_path = Some(LoginPath::SmsVerified);
        let entry = login_summary(&s).unwrap();
        assert!(entry.contains("本次已完成短信验证"));
        v.sessions.insert(s.id.profile, s);
        let report = v.report();
        assert!(!report.contains("暂无网关回执") && !report.contains("终端授信"));
        let p = &v.config.profiles[0];
        for secret in [
            &p.username,
            &p.gateway,
            &p.terminal_id().simple().to_string(),
        ] {
            assert!(!report.contains(secret) && !entry.contains(secret));
        }
    }

    #[test]
    fn a_restored_session_does_not_imply_an_exemption() {
        let (_, mut s) = sample();
        s.login_path = Some(LoginPath::Password);
        assert!(login_summary(&s).unwrap().contains("本次未要求二验"));
        for path in [LoginPath::Restored, LoginPath::GatewaySession] {
            s.login_path = Some(path);
            let entry = login_summary(&s).unwrap();
            assert!(entry.contains("本次直接上线") && !entry.contains("未要求二验"));
        }
    }

    #[test]
    fn sms_limits_and_expired_challenges_are_not_terminal_rejections() {
        let (_, mut s) = sample();
        s.phase = Phase::Failed;
        s.authenticated = false;
        s.error = Some(Fault::SmsRequest {
            problem: SmsProblem::RateLimited,
            http: 429,
            code: None,
            retry_after: Some(60),
        });
        assert!(login_summary(&s).unwrap().contains("本次需短信验证"));
        assert_eq!(response(&s), None);
        s.error = Some(Fault::Expired);
        assert_eq!(login_summary(&s), None);
    }
}
