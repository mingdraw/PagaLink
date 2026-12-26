//! Discover password methods before constructing any credential fields.
//! The result, certificate approval and selection belong to this login page only.
use super::*;
use async_channel::{Receiver, TryRecvError};
use pagalink_contracts::wire::{GatewayInfo, LoginMethods, LoginRealm};

pub(super) struct RealmFlow {
    pub nonce: Uuid,
    pub deadline: u64,
    pending: Receiver<pagalink_contracts::Result<GatewayInfo>>,
    pub result: Option<pagalink_contracts::Result<GatewayInfo>>,
    pub choice: Option<LoginRealm>,
    pub approved: Option<(GatewayCertificate, bool)>,
}

impl RealmFlow {
    fn methods(&self) -> Option<&LoginMethods> {
        match &self.result {
            Some(Ok(GatewayInfo::LoginMethods(list))) => Some(list),
            _ => None,
        }
    }
    pub fn untrusted(&self) -> Option<&GatewayCertificate> {
        match &self.result {
            Some(Ok(GatewayInfo::Untrusted(cert))) => Some(cert),
            _ => None,
        }
    }
}

impl Dashboard {
    pub(super) fn begin_realms(&mut self, id: Uuid, approved: Option<(GatewayCertificate, bool)>) {
        self.fields.clear();
        self.field_error = None;
        self.scroll = ScrollHandle::new();
        let (reply, pending) = async_channel::bounded(1);
        let result = self
            .client
            .send(Action::CheckGateway {
                profile: id,
                version: self.login_version,
                approved: approved.as_ref().map(|a| a.0.clone()),
                reply,
            })
            .err()
            .map(Err);
        self.realm = Some(RealmFlow {
            nonce: Uuid::new_v4(),
            deadline: 0,
            pending,
            result,
            choice: None,
            approved,
        });
    }

    pub(super) fn poll_realms(&mut self, w: &mut Window, cx: &mut Ui) {
        let Some(flow) = &mut self.realm else { return };
        let Some(p) = self.login_profile.clone() else {
            return;
        };
        if flow.untrusted().is_some() && flow.deadline <= now() {
            flow.result = Some(Err(Fault::GatewayTimeout));
        }
        if flow.result.is_some() {
            return;
        }
        let answer = match flow.pending.try_recv() {
            Ok(answer) => answer,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Closed) => Err(Fault::Cancelled),
        };
        let mut show_fields = false;
        flow.result = Some(match answer {
            Ok(GatewayInfo::LoginMethods(list)) if list.valid() => {
                if list.passwords.is_empty() && !list.other.is_empty() {
                    Err(Fault::NoPasswordMethod)
                } else if list.passwords.is_empty() && p.realm_selected {
                    Err(Fault::RealmChanged)
                } else {
                    // Never silently switch an existing profile to a different method.
                    if self.auto_connect && p.realm_selected {
                        flow.choice = list
                            .passwords
                            .iter()
                            .find(|m| m.domain.eq_ignore_ascii_case(&p.realm))
                            .cloned();
                    } else if let [only] = list.passwords.as_slice()
                        && ((!p.realm_selected && p.realm.is_empty())
                            || only.domain.eq_ignore_ascii_case(&p.realm))
                    {
                        flow.choice = Some(only.clone());
                    }
                    show_fields = list.passwords.is_empty() || flow.choice.is_some();
                    Ok(GatewayInfo::LoginMethods(list))
                }
            }
            Ok(GatewayInfo::Untrusted(cert))
                if flow.approved.is_none()
                    && cert.confirmed_profile(&p).is_ok()
                    && cert.not_after > now() =>
            {
                flow.deadline = (now() + 120).min(cert.not_after);
                Ok(GatewayInfo::Untrusted(cert))
            }
            Ok(_) => Err(Fault::Protocol),
            Err(e) => Err(e),
        });
        if show_fields {
            self.login_fields(&p, w, cx);
        }
    }

    pub(super) fn realm_changed(&self, p: &Profile) -> bool {
        self.realm
            .as_ref()
            .and_then(|f| f.choice.as_ref())
            .is_some_and(|c| p.realm != c.domain || (!p.realm_selected && p.realm.is_empty()))
    }

    pub(super) fn login_fields(&mut self, p: &Profile, w: &mut Window, cx: &mut Ui) {
        self.scroll = ScrollHandle::new();
        self.field_error = None;
        let different = self.realm_changed(p) && (p.realm_selected || !p.realm.is_empty());
        let name = if different { "" } else { &p.username };
        if different {
            self.remember = false;
            self.auto_connect = false;
        }
        self.field_subs.clear();
        let user = field(w, cx, "输入 VPN 登录账号", name, false);
        let pass = field(
            w,
            cx,
            &format!("输入此 VPN 的{}", p.protocol.secret_label()),
            "",
            true,
        );
        let id = p.id;
        let pass_ref = pass.clone();
        self.bind_change(&user, cx);
        self.bind_enter(&user, w, cx, move |s, w, cx| {
            if pass_ref.read(cx).value().is_empty() {
                pass_ref.update(cx, |input, cx| input.focus(w, cx));
            } else {
                s.submit_login(id, w, cx);
            }
        });
        self.bind_enter(&pass, w, cx, move |s, w, cx| {
            s.submit_login(id, w, cx);
        });
        self.fields = vec![user, pass];
        self.fields[usize::from(!name.is_empty())].update(cx, |s, cx| s.focus(w, cx));
    }

    pub(super) fn choose_realm(&mut self, nonce: Uuid, index: usize, w: &mut Window, cx: &mut Ui) {
        let Some(flow) = self.realm.as_mut().filter(|f| f.nonce == nonce) else {
            return;
        };
        let Some(choice) = flow.methods().and_then(|m| m.passwords.get(index)).cloned() else {
            return;
        };
        flow.choice = Some(choice);
        if let Some(p) = self.login_profile.clone() {
            self.login_fields(&p, w, cx);
        }
    }

    pub(super) fn realm_panel(&self, p: &Profile, c: Colors, cx: &mut Ui) -> Div {
        let id = p.id;
        let mut panel = card(c)
            .gap(px(14.))
            .child(
                row().child(profile_icon(p, c)).child(
                    col()
                        .min_w_0()
                        .gap_0()
                        .child(title(p.alias.clone(), 18., c.ink).truncate())
                        .child(subtitle(format!("aTrust  ·  {}", p.gateway), c).truncate()),
                ),
            )
            .child(line(c));
        let mut actions = row().justify_end().child(btn(
            cx,
            c,
            "cancel-login",
            "",
            "取消",
            Style::Normal,
            move |s, w, cx| s.go(Page::Details(id), w, cx),
        ));
        if let Some(flow) = &self.realm {
            match &flow.result {
                Some(Ok(GatewayInfo::LoginMethods(list))) => {
                    for (i, choice) in list.passwords.iter().enumerate() {
                        let nonce = flow.nonce;
                        let previous = (p.realm_selected || !p.realm.is_empty())
                            && p.realm.eq_ignore_ascii_case(&choice.domain);
                        panel = panel.child(
                            row()
                                .child(
                                    text(methods::realm_label(choice), 14., c.ink)
                                        .min_w_0()
                                        .flex_1(),
                                )
                                .when(previous, |r| r.child(badge("当前配置", c.blue, c.tint)))
                                .child(btn(
                                    cx,
                                    c,
                                    format!("pick-realm-{i}"),
                                    "",
                                    "选择",
                                    Style::Normal,
                                    move |s, w, cx| s.choose_realm(nonce, i, w, cx),
                                )),
                        );
                    }
                    if !list.other.is_empty() {
                        panel = panel.child(subtitle("这里只列出支持账号密码登录的认证域。", c));
                    }
                }
                Some(Err(err)) => {
                    panel = panel.child(text(err.to_string(), 14., c.bad));
                    actions = actions.child(btn(
                        cx,
                        c,
                        "retry-realms",
                        "refresh-cw",
                        "重新获取",
                        Style::Primary,
                        move |s, _, _| s.begin_realms(id, None),
                    ));
                }
                Some(Ok(_)) => panel = panel.child(subtitle("请先确认网关证书。", c)),
                None => panel = panel.child(subtitle("正在从网关获取认证域…", c)),
            }
        }
        col()
            .child(header(
                "选择认证域",
                "选择账号所属的认证域后，再输入账号和密码。",
                c,
            ))
            .child(panel.child(line(c)).child(actions))
    }

    pub(super) fn selected_realm(&self, p: &Profile, c: Colors, cx: &mut Ui) -> Div {
        let flow = self.realm.as_ref();
        let label = flow
            .and_then(|f| f.choice.as_ref())
            .map(methods::realm_label)
            .unwrap_or_else(|| {
                if p.realm.is_empty() {
                    "网关默认域".to_owned()
                } else {
                    p.realm.clone()
                }
            });
        let mut band = row()
            .child(title("登录入口", 13., c.ink))
            .child(text(label, 13., c.sub).min_w_0().flex_1());
        if flow
            .and_then(RealmFlow::methods)
            .is_some_and(|m| m.passwords.len() > 1)
        {
            band = band.child(btn(
                cx,
                c,
                "change-realm",
                "",
                "切换认证域",
                Style::Link,
                |s, _, _| {
                    if let Some(f) = &mut s.realm {
                        f.choice = None;
                    }
                    s.fields.clear();
                    s.field_error = None;
                    s.scroll = ScrollHandle::new();
                },
            ));
        }
        band
    }
}
