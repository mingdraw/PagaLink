use super::*;
use gpui_kit::component::checkbox::Checkbox;
use pagalink_core::{IdleSchedule, ProfileStatus};

fn status_message(
    c: Colors,
    color: u32,
    name: &'static str,
    message: impl Into<SharedString>,
) -> Div {
    row()
        .gap(px(8.))
        .p(px(10.))
        .rounded(px(8.))
        .bg(rgb(c.soft(color)))
        .child(icon(name, 16., color))
        .child(text(message, 13., color).min_w_0().flex_1())
}

fn sync_time(seconds: Option<u64>) -> String {
    local_time(seconds, "%H:%M:%S")
}

pub(super) fn idle_countdown(remaining: Duration) -> Option<String> {
    if remaining.is_zero() {
        return None;
    }
    // A fraction of a second is still time remaining. Never display 00:00
    // while the supervisor is waiting for its next tick.
    let seconds = remaining.as_secs() + u64::from(remaining.subsec_nanos() != 0);
    let minutes = seconds / 60;
    let seconds = seconds % 60;
    Some(if minutes >= 60 {
        format!("{:02}:{:02}:{seconds:02}", minutes / 60, minutes % 60)
    } else {
        format!("{minutes:02}:{seconds:02}")
    })
}

fn idle_panel(idle: &IdleTarget, state: Option<&ProfileStatus>, c: Colors) -> Div {
    let ready = state.filter(|s| s.phase == Phase::Ready);
    let timer = match ready {
        None => subtitle("等待连接", c),
        Some(s) if !s.permits(&idle.target) => text("目标未获授权，已暂停", 13., c.warn),
        Some(s) if s.flows > 0 => subtitle("有活动连接，计时已暂停", c),
        Some(s) => match s.idle_schedule {
            None => subtitle("等待计时", c),
            Some(IdleSchedule::Checking) => text("正在保活", 13., c.blue),
            Some(IdleSchedule::Countdown(due)) => {
                let remaining = due.saturating_duration_since(tokio::time::Instant::now());
                match idle_countdown(remaining) {
                    Some(time) => row().gap(px(6.)).child(subtitle("距下次保活", c)).child(
                        badge(time, c.blue, c.tint)
                            .font_family(mono_font())
                            .font_weight(FontWeight::SEMIBOLD),
                    ),
                    None => text("即将保活", 13., c.blue),
                }
            }
        },
    };
    let mut panel = col().gap(px(4.)).child(
        row()
            .child(icon("activity", 16., c.sub))
            .child(subtitle(format!("空闲保活 · 每 {} 分钟", idle.interval_minutes), c).flex_none())
            .child(
                subtitle(idle.target.to_string(), c)
                    .flex_1()
                    .min_w_0()
                    .truncate(),
            )
            .child(timer.flex_none()),
    );
    if let Some((ts, result)) = ready.and_then(|s| s.idle_check) {
        let (outcome, color) = match result {
            Ok(()) => ("TCP 建连成功".to_owned(), c.sub),
            Err(err) => (format!("检查失败 · {err}"), c.warn),
        };
        panel = panel.child(
            text(
                format!("上次保活 {} · {outcome}", sync_time(Some(ts))),
                12.,
                color,
            )
            .ml(px(26.)),
        );
    }
    panel
}

pub(super) fn local_time(seconds: Option<u64>, format: &str) -> String {
    let Some(timestamp) = seconds
        .and_then(|s| i64::try_from(s).ok())
        .and_then(|s| jiff::Timestamp::from_second(s).ok())
    else {
        return "—".into();
    };
    match jiff::tz::TimeZone::try_system() {
        Ok(zone) => zone.to_datetime(timestamp).strftime(format).to_string(),
        Err(_) => format!("{} UTC", timestamp.strftime(format)),
    }
}

/// A saved exception only follows an equivalent spelling of the same gateway.
/// A new form can also be checked before a gateway has been entered.
pub(super) enum NodeCheck {
    Verify,
    SkipDraft,
    SkipFor(GatewayAddress),
}

impl Dashboard {
    fn skip_node_check(&self, cx: &App) -> bool {
        self.protocol == Protocol::ATrust
            && match &self.node_check {
                NodeCheck::Verify => false,
                NodeCheck::SkipDraft => true,
                NodeCheck::SkipFor(origin) => {
                    GatewayAddress::parse(&self.value(1, cx)).as_ref() == Ok(origin)
                }
            }
    }

    fn node_certificate_option(&self, c: Colors, cx: &mut Ui) -> Div {
        let checked = self.skip_node_check(cx);
        col()
            .gap(px(6.))
            .child(
                Checkbox::new("skip-node-certificate-check")
                    .label("跳过接入节点证书校验")
                    .checked(checked)
                    .on_change(cx.listener(|s, checked: &bool, _, cx| {
                        s.node_check = if *checked {
                            GatewayAddress::parse(&s.value(1, cx)).map_or(NodeCheck::SkipDraft, NodeCheck::SkipFor)
                        } else {
                            NodeCheck::Verify
                        };
                        s.review_identity = None;
                        cx.notify();
                    })),
            )
            .child(text(
                if checked {
                    "此 VPN 将自动接受异常节点证书。无法确认节点身份，存在被冒充的风险。登录网关仍会校验。"
                } else {
                    "仅对当前 VPN 生效。开启后自动接受过期、未受信或名称不匹配的节点证书，不再弹窗。"
                },
                13.,
                if checked { c.warn } else { c.sub },
            ))
    }

    fn same_idle_identity(&self, old: Option<&Profile>, cx: &App) -> bool {
        old.is_none_or(|p| {
            p.protocol == self.protocol
                && p.address() == GatewayAddress::parse(&self.edit_gateway(cx))
                && (!p.protocol.uses_group() || p.realm == self.value(2, cx).trim())
                && (!p.protocol.uses_key() || p.username == self.value(5, cx).trim())
                && match &p.options {
                    ConnectionOptions::Standard => true,
                    ConnectionOptions::Relay { fingerprint, .. } => {
                        relay_fingerprint(&self.value(6, cx)) == Ok(*fingerprint)
                    }
                    ConnectionOptions::Tailnet { headscale, .. } => self.headscale == *headscale,
                    ConnectionOptions::Mihomo { .. } => self.uses_saved_link(cx),
                }
        })
    }

    fn idle_option(&self, c: Colors, cx: &mut Ui) -> Div {
        let option = col().gap(px(8.)).child(
            Checkbox::new("idle-enabled")
                .label("空闲保活")
                .checked(self.idle_enabled)
                .on_change(cx.listener(|s, checked: &bool, _, cx| {
                    s.idle_enabled = *checked;
                    s.field_error = None;
                    cx.notify();
                })),
        );
        if !self.idle_enabled {
            return option;
        }
        option
            .child(row().items_start().gap(px(18.))
                .child(self.input("获准的保活目标（IP 或域名，需带端口）", &self.fields[3], c).flex_1())
                .child(self.input("保活间隔（分钟）", &self.fields[4], c).w(px(232.)).flex_none()))
            .child(status_message(c, c.warn, "circle-alert",
                "空闲时按设定间隔模拟活动连接，TCP 建连后立即关闭，不发送业务数据。保活不一定有效，长期使用会占用服务资源，管理员可能在日志中看到这些连接。请仅在获准时启用。"
            ).items_start())
    }

    pub(super) fn edit(
        &self,
        id: Option<Uuid>,
        v: &View,
        c: Colors,
        window: &Window,
        cx: &mut Ui,
    ) -> Div {
        let old = id.and_then(|id| v.profile(id));
        let same_identity = self.same_idle_identity(old, cx);
        // Wrap whole groups so a narrow editor never leaves one long label alone.
        let radios =
            row()
                .w_full()
                .gap(px(8.))
                .flex_wrap()
                .children(Protocol::SUPPORTED.chunks(4).map(|group| {
                    row()
                        .flex_1()
                        .min_w(px(if group.len() == 4 { 485. } else { 392. }))
                        .gap(px(8.))
                        .children(group.iter().map(|&p| {
                            btn(
                                cx,
                                c,
                                p.label(),
                                Glyph::Vpn(p),
                                p.label(),
                                Style::Protocol(p == self.protocol),
                                move |s, w, cx| s.select_protocol(p, w, cx),
                            )
                        }))
                }));
        let capabilities = self.protocol.plugin().capabilities;
        let viewport_h = f32::from(window.viewport_size().height);
        let compact = (520.0..660.0).contains(&viewport_h);
        let mut form = card(c)
            .when(compact, |form| form.gap(px(7.)).py(px(10.)).px(px(14.)))
            .child(self.input("VPN 名称", &self.fields[0], c).w_full())
            .child(
                col()
                    .gap(px(5.))
                    .child(title("VPN 类型", 12.5, c.ink))
                    .child(radios),
            )
            .child(self.protocol_fields(c, cx))
            .when(self.protocol != Protocol::Mihomo, |form| {
                form.child(line(c))
            });
        if capabilities.node_review {
            form = form.child(self.node_certificate_option(c, cx));
        }
        if self.protocol == Protocol::Mihomo {
            form = form.child(self.clash_preview_panel(id, c, cx));
        }
        if same_identity && self.protocol != Protocol::Mihomo {
            form = form.child(self.idle_option(c, cx));
        } else if !same_identity {
            form = form.child(text(
                if self.protocol == Protocol::Mihomo {
                    "更换订阅会清除原登录信息并停用固定映射。请核对订阅来源和路由归属。"
                } else {
                    "更换连接类型、服务或身份会清除原登录信息，停用固定映射和空闲保活。保存后可重新指定保活目标。"
                },
                13.,
                c.warn,
            ));
        }
        if old.is_none_or(|p| p.protocol != self.protocol)
            && matches!(self.protocol, Protocol::ATrust | Protocol::EasyConnect)
        {
            form = form.child(text(if self.protocol == Protocol::ATrust {
                "实验接入，支持密码登录、图形和短信验证，以及网关授权的 TCP 和 UDP。暂不支持要求浏览器单点登录或设备合规检查的网关。"
            }else{
                "首次遇到不受信任的网关证书时，可在登录过程中核对并选择是否记住。"
            },13.,c.sub).p(px(12.)).bg(rgb(c.base)).rounded(px(8.)));
        }
        if old.is_some_and(|p| {
            p.certificate.is_some()
                && (p.protocol != self.protocol
                    || p.address() != GatewayAddress::parse(&self.edit_gateway(cx)))
        }) {
            form = form.child(text(
                "更换协议、网关地址或端口会移除此 VPN 的证书信任。",
                13.,
                c.warn,
            ));
        }
        let back = id.map_or(Page::Home, Page::Details);
        let connecting = self.protocol == Protocol::Mihomo && self.login_profile.is_some();
        let label = match (self.review_identity.is_some(), connecting) {
            (true, true) => "确认归属并连接",
            (true, false) => "确认保留归属并保存",
            (false, true) => "保存并连接",
            (false, false) => "保存连接",
        };
        let can_save = self.protocol != Protocol::Mihomo
            || self
                .clash_preview
                .as_ref()
                .is_some_and(|p| p.ready() && !p.missing() && p.version == v.version);
        let actions = cancel_row(cx, c, "cancel-edit", back).child(btn(
            cx,
            c,
            "save-edit",
            "check",
            label,
            if can_save && self.pending.is_none() {
                Style::Primary
            } else {
                Style::Disabled
            },
            move |s, w, cx| s.submit_profile(id, w, cx),
        ));
        col()
            .when(compact, |d| d.gap(px(6.)))
            .child(
                col()
                    .gap(px(if compact { 1. } else { 2. }))
                    .child(
                        title(
                            if id.is_some() {
                                "编辑连接"
                            } else {
                                "添加 VPN"
                            },
                            if compact { 18. } else { 22. },
                            c.ink,
                        )
                        .font_weight(FontWeight::BOLD)
                        .truncate(),
                    )
                    .child(
                        text(
                            if self.protocol == Protocol::Mihomo {
                                if connecting {
                                    "请先拉取订阅并确认分流与节点，保存后自动连接。"
                                } else if id.is_some_and(|id| v.phase(id).active()) {
                                    "更换节点或重新拉取订阅并保存后，需重新连接。"
                                } else if old.is_some_and(|p| matches!(p.options, ConnectionOptions::Mihomo { .. }) && v.saved.contains(&p.id)) {
                                    "连接时直接使用缓存的节点和规则。可在这里切换节点，或重新拉取订阅。"
                                } else {
                                    "先拉取订阅，再确认分流规则和节点，最后保存连接。请只使用可信订阅。"
                                }
                            } else if id.is_some_and(|id| v.phase(id).active()) {
                                "仅修改空闲保活可保持连接。修改其他资料会先断开当前会话。"
                            } else {
                                "保存后点击「连接」完成认证。每个 VPN 独立运行，同类型的连接也可以同时在线。"
                            },
                            if compact { 12. } else { 12.5 },
                            c.sub,
                        )
                        .when(compact, |d| d.truncate()),
                    ),
            )
            .child(form.child(line(c)).child(actions))
    }
    #[cfg(all(feature = "visual-check", debug_assertions))]
    pub(crate) fn preview_missing_name(&mut self, w: &mut Window, cx: &mut Ui) {
        self.fields[1].update(cx, |input, cx| {
            input.set_value("https://vpn.example.com", w, cx)
        });
        self.save_profile(None, w, cx).unwrap();
    }
    pub(super) fn submit_profile(&mut self, id: Option<Uuid>, w: &mut Window, cx: &mut Ui) {
        if let Err(e) = self.save_profile(id, w, cx) {
            self.error = Some(e.to_string());
        }
    }
    pub(super) fn save_profile(
        &mut self,
        existing: Option<Uuid>,
        w: &mut Window,
        cx: &mut Ui,
    ) -> pagalink_contracts::Result<()> {
        let view = self.client.view();
        let mut config = view.copy_config();
        self.discard_changed_preview(cx);
        let draft = self
            .clash_preview
            .as_ref()
            .filter(|p| p.ready())
            .and_then(|p| p.draft.as_ref())
            .cloned();
        let id = existing
            .or_else(|| draft.as_ref().map(|d| d.profile().id))
            .unwrap_or_else(Uuid::new_v4);
        let options = match self.edit_options(cx) {
            Ok(options) => options,
            Err((i, message)) => {
                self.invalid(i, message, w, cx);
                return Ok(());
            }
        };
        let mut profile = Profile {
            id,
            alias: self.value(0, cx).trim().to_string(),
            protocol: self.protocol,
            gateway: self.edit_gateway(cx),
            username: if self.protocol.uses_key() {
                self.value(5, cx).trim().to_owned()
            } else {
                String::new()
            },
            options,
            realm_selected: false,
            realm: if self.protocol.uses_group() {
                self.value(2, cx).trim().to_string()
            } else {
                String::new()
            },
            demo_mfa: false,
            auto_connect: false,
            certificate: None,
            node_certificates: vec![],
            device_id: None,
            skip_node_certificate_check: self.skip_node_check(cx),
        };
        let mut mihomo_config = None;
        if self.protocol == Protocol::Mihomo {
            if self
                .clash_preview
                .as_ref()
                .is_some_and(clash::Preview::is_pending)
            {
                self.error = Some("正在加载分流配置，请稍候。".into());
                return Ok(());
            }
            let (Some(draft), Some(preview)) = (&draft, &self.clash_preview) else {
                self.error = Some("请先成功拉取订阅并确认分流和节点，再保存连接。".into());
                return Ok(());
            };
            if preview.version != view.version {
                return Err(Fault::Stale);
            }
            if preview.missing() {
                return Err(Fault::ClashChoiceMissing);
            }
            profile.gateway.clone_from(&draft.profile().gateway);
            profile.options.clone_from(&draft.profile().options);
            let url = self.value(8, cx);
            mihomo_config = (!self.uses_saved_link(cx)).then(|| Secret::new(url.trim()));
            if preview.defaults.is_empty() {
                config.clash_defaults.remove(&id);
            } else {
                config.clash_defaults.insert(id, preview.defaults.clone());
            }
        } else {
            config.clash_defaults.remove(&id);
        }
        if let Some((field, message)) = profile.field_error() {
            let index = match field {
                ProfileField::Alias => 0,
                ProfileField::Gateway if profile.protocol == Protocol::Mihomo => 8,
                ProfileField::Gateway => 1,
                ProfileField::Username => 5,
                ProfileField::Realm => 2,
                ProfileField::RelayCheck => 7,
            };
            self.invalid(index, message, w, cx);
            return Ok(());
        }
        profile.gateway = profile.address()?.to_string();
        let old = config.profiles.iter_mut().find(|p| p.id == id);
        if self.idle_enabled && self.same_idle_identity(old.as_deref(), cx) {
            let Ok(target) = Target::parse(self.value(3, cx).trim(), None) else {
                self.invalid(
                    3,
                    "请填写单个 IP:端口 或 域名:端口，端口范围为 1–65535",
                    w,
                    cx,
                );
                return Ok(());
            };
            if !target.valid_idle_target(&profile) {
                self.invalid(3, "请使用获准的远程服务地址，不能使用本机或登录网关", w, cx);
                return Ok(());
            }
            let minutes = self.value(4, cx);
            let minutes = minutes.trim();
            let interval_minutes = match minutes.parse::<std::num::NonZeroU16>() {
                Ok(n) if minutes.bytes().all(|b| b.is_ascii_digit()) => n,
                _ => {
                    self.invalid(4, "请输入 1–65535 之间的正整数", w, cx);
                    return Ok(());
                }
            };
            config.idle_targets.insert(
                id,
                IdleTarget {
                    target,
                    interval_minutes,
                },
            );
        } else {
            config.idle_targets.remove(&id);
        }
        if profile.protocol == Protocol::ATrust {
            // Keep the same draft ID across the second click on the confirmation.
            profile.device_id = Some(
                old.as_deref()
                    .into_iter()
                    .chain(self.review_identity.iter())
                    .find(|p| {
                        p.id == id
                            && p.protocol == profile.protocol
                            && p.address() == profile.address()
                    })
                    .map(Profile::terminal_id)
                    .unwrap_or_else(Uuid::new_v4),
            );
        }
        if let Some(p) = old {
            if !profile.protocol.uses_key() && profile.protocol == p.protocol {
                profile.username.clone_from(&p.username);
            }
            profile.realm_selected = p.realm_selected
                && p.realm == profile.realm
                && p.protocol == profile.protocol
                && p.address() == profile.address();
            let same_identity = p.same_identity(&profile);
            if same_identity {
                // A local-only setting must not rewrite an equivalent portal
                // or device identity and inadvertently tear down the session.
                profile.gateway.clone_from(&p.gateway);
                profile.device_id = p.device_id;
                profile.auto_connect = p.auto_connect;
                profile.node_certificates.clone_from(&p.node_certificates);
            } else if !profile.protocol.uses_key() {
                profile.username.clear();
            }
            profile.certificate = p
                .certificate
                .as_ref()
                .filter(|cert| cert.applies_to(&profile))
                .cloned();
            if !same_identity && self.review_identity.as_ref() != Some(&profile) {
                let count = config.rules.iter().filter(|r| r.profile == id).count();
                if count > 0 {
                    let group_note = if config
                        .rules
                        .iter()
                        .any(|r| r.profile == id && matches!(r.kind, RuleKind::ClashGroup(_)))
                    {
                        if profile.protocol == Protocol::Mihomo {
                            "更换配置来源后，请为手动绑定重新选择策略组。未重新选择时，规则模式会拒绝匹配的连接。"
                        } else {
                            "切换 VPN 类型后，Clash 策略组绑定将移除。"
                        }
                    } else {
                        ""
                    };
                    self.review_identity = Some(profile);
                    self.error = Some(format!(
                        "此 VPN 有 {count} 条路由规则。保存后，普通域名或 IP 绑定和已确认归属将指向新身份，原有首选和旧版补充路由会移除。{group_note}请核对后再保存。"
                    ));
                    return Ok(());
                }
            }
            if p.protocol == Protocol::Mihomo && profile.protocol != Protocol::Mihomo {
                config
                    .rules
                    .retain(|r| r.profile != id || !matches!(r.kind, RuleKind::ClashGroup(_)));
            }
            *p = profile;
        } else {
            config.profiles.push(profile);
        }
        if let Some(draft) = draft {
            Router::validate(&config)?;
            if self.pending.is_none() {
                if self.login_profile.is_some() {
                    self.login_profile = config.profiles.iter().find(|p| p.id == id).cloned();
                }
                self.client.send(Action::SaveMihomo(
                    view.version,
                    config,
                    id,
                    crate::backend::clash::ClashEdit {
                        link: mihomo_config,
                        draft,
                    },
                ))?;
                self.pending = Some((view.version, Page::Details(id)));
            }
        } else {
            self.save_at(view.version, config, Page::Details(id));
        }
        Ok(())
    }
    pub(super) fn submit_login(&mut self, id: Uuid, w: &mut Window, cx: &mut Ui) {
        if self.fields.len() < 2 {
            return;
        }
        let Some(p) = self.login_profile.as_ref().filter(|p| p.id == id) else {
            return;
        };
        let protocol = p.protocol;
        let username = if protocol.uses_key() {
            p.username.clone()
        } else {
            self.value(0, cx).trim().to_string()
        };
        if let Some(error) = Profile::username_error(&username) {
            self.invalid(0, error, w, cx);
            return;
        }
        let realm = self
            .realm
            .as_ref()
            .and_then(realm::RealmFlow::choice)
            .map(|r| r.domain.clone());
        let pass = self.value(1, cx);
        if pass.is_empty() {
            self.invalid(
                1,
                match protocol {
                    Protocol::PagaGateway => "请输入此 Client ID 的访问令牌",
                    Protocol::Tailscale => "请输入预授权密钥",
                    _ => "请输入 VPN 登录密码",
                },
                w,
                cx,
            );
            return;
        }
        if pass.len() > 4096 {
            self.invalid(1, "登录凭据最多 4096 字节", w, cx);
            return;
        }
        if let Err(err) = self.client.send(Action::Start {
            profile: id,
            password: Some(Box::new(crate::backend::LoginInput {
                version: self.login_version,
                username,
                password: Secret::new(pass),
                auto_connect: self.auto_connect,
                realm,
                approval: self.realm.as_ref().and_then(|r| r.approved.clone()),
            })),
            remember: self.remember && protocol != Protocol::Tailscale,
        }) {
            self.error = Some(err.to_string());
            return;
        }
        let next = self
            .queue
            .pop_front()
            .map_or(Page::Details(id), Page::Login);
        self.go(next, w, cx);
    }

    pub(super) fn login(&self, id: Uuid, v: &View, c: Colors, cx: &mut Ui) -> Div {
        let Some(p) = v.profile(id) else {
            return col();
        };
        if self.fields.is_empty() {
            return self.realm_panel(p, c, cx);
        }
        let info = connection::connection_info(p);
        let account = self.value(0, cx);
        let account = account.trim();
        let switched = !p.username.is_empty() && (account != p.username || self.realm_changed(p));
        let suffix = self
            .realm
            .as_ref()
            .and_then(realm::RealmFlow::choice)
            .map_or(p.realm.as_str(), |r| r.domain.as_str());
        let email_with_domain = p.protocol == Protocol::ATrust
            && !suffix.is_empty()
            && account
                .rsplit_once('@')
                .is_some_and(|(_, part)| !part.eq_ignore_ascii_case(suffix));
        let once = self
            .realm
            .as_ref()
            .and_then(|r| r.approved.as_ref())
            .is_some_and(|(_, save)| !save);
        let capabilities = p.protocol.plugin().capabilities;
        let node = p.protocol == Protocol::Tailscale;
        let relay = p.protocol == Protocol::PagaGateway;
        let (heading, description) = match &p.options {
            ConnectionOptions::Tailnet {
                headscale: true, ..
            } => (
                "注册 Headscale 设备",
                "使用此 Headscale 服务器签发的预授权密钥。密钥只用于本次注册。",
            ),
            ConnectionOptions::Tailnet { .. } => (
                "注册 Tailscale 设备",
                "使用 Tailscale 管理后台签发的 Auth key。密钥只用于本次注册。",
            ),
            ConnectionOptions::Relay { .. } => (
                "连接 PagaGateway",
                "请使用所选 Client ID 的 access_token。client_token 仅供远端客户端注册。",
            ),
            _ => (
                "账号密码登录",
                "默认保存此 VPN 的登录账号，下次连接时自动填入。",
            ),
        };
        components::sheet_frame(
            heading,
            description,
            c.cyan,
            c,
            col()
                .gap(px(13.))
                .child(
                    row().child(profile_icon(p, c)).child(
                        col()
                            .gap_0()
                            .child(title(p.alias.clone(), 17., c.ink))
                            .child(subtitle(info, c).font_family(mono_font())),
                    ),
                )
                .child(line(c))
                .when(capabilities.probe == GatewayProbe::LoginMethods, |form| form.child(self.selected_realm(p, c, cx)))
                .when(!p.protocol.uses_key(),|f|f.child(self.input("登录账号",&self.fields[0],c)))
                .when(p.protocol.uses_key(), |f|f.child(row()
                    .child(subtitle(connection::identity_label(p.protocol),c))
                    .child(title(p.username.clone(),14.,c.ink).font_family(mono_font()).min_w_0().truncate())))
                .when(matches!(p.protocol,Protocol::FortiClient|Protocol::AnyConnect) && !p.realm.is_empty(), |f| f.child(row()
                    .child(subtitle(if p.protocol == Protocol::AnyConnect {"用户组"} else {"认证域"},c))
                    .child(title(p.realm.clone(),14.,c.ink).min_w_0().truncate())))
                .when(email_with_domain, |form| form.child(text(
                    format!("账号中已有 @，登录时仍会追加所选认证域的后缀 @{suffix}。"),13.,c.warn)))
                .child(
                    self.labeled_input(
                        if p.protocol.uses_key() {p.protocol.secret_label()} else {"VPN 登录密码"},
                        &self.fields[1],
                        Input::new(&self.fields[1])
                            .id("login-password")
                            .mask_toggle(),
                        c,
                    ),
                )
                .when(switched, |form| {
                    form.child(text(
                        "更换账号或认证域后会清除旧凭据、手动路由与路由偏好，并停用该 VPN 的固定映射。",
                        13.,
                        c.warn,
                    ))
                })
                .when(node && !v.temporary, |form| {
                    form.child(subtitle("登录成功后自动加密保存设备身份，下次连接时直接复用。可在「设置与日志」移除。", c))
                })
                .when(!v.temporary && !node, |form| {
                    form.child(row().child(btn(
                        cx,
                        c,
                        "remember",
                        if self.remember {
                            "square-check"
                        } else {
                            "square"
                        },
                        if relay {"记住访问令牌"} else {"记住密码"},
                        Style::Link,
                        move |s, _, _| {
                            s.remember = !s.remember;
                            if !capabilities.resume && !s.remember { s.auto_connect = false; }
                        },
                    )).child(btn(
                        cx, c, "auto-connect",
                        if self.auto_connect { "square-check" } else { "square" },
                        "自动连接", Style::Link, move |s, _, _| {
                            s.auto_connect = !s.auto_connect;
                            if !capabilities.resume && s.auto_connect { s.remember = true; }
                        },
                    ))).child(subtitle(if relay {
                        "开启自动连接后会保存访问令牌。每次连接都核对证书指纹，并尝试访问指定的验证目标。"
                    } else if !capabilities.resume {
                        "自动连接会记住密码。下次点击连接时自动登录，仍需完成网关要求的验证。"
                    } else if once {
                        "此证书仅本次信任，无法保存会话。下次连接仍需确认证书。"
                    } else {
                        "加密保存会话和网关的终端识别信息。下次先恢复会话，网关要求验证时再提示。"
                    }, c))
                })
                .child(form_actions(
                    cx, c, Page::Details(id), "cancel-login", ("login", "power", "登录并连接"),
                    move |s, w, cx| s.submit_login(id, w, cx),
                )),
        )
    }
    pub(super) fn delete(&self, id: Uuid, v: &View, c: Colors, cx: &mut Ui) -> Div {
        let name = v.profile(id).map_or("", |p| &p.alias);
        components::sheet_frame(
            "删除连接",
            format!("确认删除「{name}」？"),
            c.bad,
            c,
            col()
                .child(text(
                    "将断开此 VPN，移除相关路由、TCP 映射和保存的登录凭据。其他 VPN 保持运行。",
                    14.,
                    c.ink,
                ))
                .child(
                    cancel_row(cx, c, "cancel-delete", Page::Details(id)).child(btn(
                        cx,
                        c,
                        "delete",
                        "trash",
                        "确认删除",
                        Style::Danger,
                        move |s, _, _| {
                            let mut config = s.client.view().copy_config();
                            config.profiles.retain(|p| p.id != id);
                            config.idle_targets.remove(&id);
                            config.clash_defaults.remove(&id);
                            config.entries.retain(|e| e.kind.profile() != Some(id));
                            config.rules.retain(|r| r.profile != id);
                            s.selected.remove(&id);
                            s.save(config, Page::Home);
                        },
                    )),
                ),
        )
    }
    pub(super) fn details(
        &mut self,
        id: Uuid,
        v: &View,
        c: Colors,
        w: &mut Window,
        cx: &mut Ui,
    ) -> Div {
        let Some(p) = v.profile(id) else {
            return col();
        };
        let state = v.sessions.get(&id);
        let phase = v.phase(id);
        let info = connection::connection_info(p);
        let back_node = row().id("back-overview");
        #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
        let back_node = gpui_kit::test::TestSupportExt::test_support(back_node);
        let back_chip = back_node
            .flex_none()
            .h(px(22.))
            .px(px(7.))
            .gap(px(4.))
            .rounded(px(6.))
            .cursor_pointer()
            .hover(move |s| s.bg(rgb(c.tint)))
            .role(Role::Button)
            .aria_label("连接概览")
            .child(icon("chevron-left", 12., c.cyan))
            .child(text("连接概览", 11.5, c.cyan).font_weight(FontWeight::MEDIUM))
            .on_click(cx.listener(|s, _, w, cx| {
                s.go(Page::Home, w, cx);
                cx.notify();
            }));
        let mut panel = col().child(
            col()
                .gap(px(6.))
                .child(row().flex_wrap().gap(px(6.)).child(back_chip).when(
                    v.config.profiles.len() > 1,
                    |r| {
                        r.child(div().w(px(1.)).h(px(12.)).bg(rgb(c.line)))
                            .children(v.config.profiles.iter().map(|item| {
                                let pid = item.id;
                                let active = pid == id;
                                let p_phase = v.phase(pid);
                                let p_color = if v.approval_notice(pid).is_some() {
                                    c.warn
                                } else {
                                    c.state(p_phase)
                                };
                                row()
                                    .id(SharedString::from(format!("switch-vpn-{pid}")))
                                    .flex_none()
                                    .h(px(22.))
                                    .px(px(8.))
                                    .gap(px(5.))
                                    .rounded_full()
                                    .cursor_pointer()
                                    .border_1()
                                    .border_color(rgb(if active { c.edge(c.blue) } else { c.line }))
                                    .bg(rgb(if active { c.tint } else { c.surface_alt }))
                                    .hover(move |s| {
                                        s.bg(rgb(if active { c.tint } else { c.elevated }))
                                    })
                                    .role(Role::Button)
                                    .aria_label(item.alias.clone())
                                    .child(components::glow_dot(p_color, p_phase == Phase::Ready))
                                    .child(
                                        text(
                                            item.alias.clone(),
                                            11.5,
                                            if active { c.ink } else { c.sub },
                                        )
                                        .font_weight(
                                            if active {
                                                FontWeight::SEMIBOLD
                                            } else {
                                                FontWeight::MEDIUM
                                            },
                                        ),
                                    )
                                    .on_click(cx.listener(move |s, _, w, cx| {
                                        if pid != id {
                                            s.go(Page::Details(pid), w, cx);
                                            cx.notify();
                                        }
                                    }))
                            }))
                    },
                ))
                .child(
                    row()
                        .child(profile_icon(p, c))
                        .child(header(p.alias.clone(), info, c))
                        .child(btn(
                            cx,
                            c,
                            "edit",
                            "pencil",
                            "编辑",
                            Style::Normal,
                            move |s, w, cx| s.go(Page::Edit(Some(id)), w, cx),
                        ))
                        .child(btn(
                            cx,
                            c,
                            "connect",
                            "power",
                            if matches!(phase, Phase::Ready | Phase::Degraded) {
                                "断开连接"
                            } else if phase.active() {
                                "取消连接"
                            } else {
                                "连接"
                            },
                            if phase.active() {
                                Style::Normal
                            } else {
                                Style::Primary
                            },
                            move |s, w, cx| {
                                if phase.active() {
                                    s.send(Action::Stop(id));
                                } else {
                                    s.login_check = None;
                                    s.connect(id, w, cx);
                                }
                            },
                        )),
                ),
        );
        let mut status = col().gap(px(10.));
        let mut state_line = row().flex_wrap().child(status_badge(v, id, c));
        if let Some(s) = state {
            if let Some(start) = s.since {
                let seconds = start.elapsed().as_secs();
                state_line = state_line.child(
                    row()
                        .gap(px(4.))
                        .px(px(8.))
                        .py(px(2.))
                        .rounded(px(6.))
                        .bg(rgb(c.surface_alt))
                        .child(icon("clock", 12., c.cyan))
                        .child(
                            subtitle(
                                format!(
                                    "{:02}:{:02}:{:02}",
                                    seconds / 3600,
                                    seconds / 60 % 60,
                                    seconds % 60
                                ),
                                c,
                            )
                            .font_family(mono_font()),
                        ),
                );
            }
            if s.attempts > 0 {
                state_line = state_line.child(subtitle(format!("重连 {} 次", s.attempts), c));
            }
            let (rx_rate, tx_rate) = self
                .telemetry
                .lock()
                .map(|t| t.profile_rates(id))
                .unwrap_or((0.0, 0.0));
            state_line = state_line
                .child(div().flex_1())
                .child(
                    badge(format!("{} 活动连接", s.flows), c.sub, c.surface_alt)
                        .font_family(mono_font()),
                )
                .child(icon("arrow-up-right", 13.5, c.violet))
                .child(
                    title(
                        if tx_rate > 1.0 {
                            format!("{} ({})", bytes(s.sent), telemetry::format_rate(tx_rate))
                        } else {
                            bytes(s.sent)
                        },
                        12.5,
                        c.ink,
                    )
                    .font_family(mono_font()),
                )
                .child(icon("arrow-down-left", 13.5, c.cyan))
                .child(
                    title(
                        if rx_rate > 1.0 {
                            format!(
                                "{} ({})",
                                bytes(s.received),
                                telemetry::format_rate(rx_rate)
                            )
                        } else {
                            bytes(s.received)
                        },
                        12.5,
                        c.ink,
                    )
                    .font_family(mono_font()),
                );
        }
        status = status.child(state_line).child(line(c));
        let can_inspect = p.protocol != Protocol::Mihomo
            && p.gateway_probe() != GatewayProbe::None
            && !phase.active();
        if !can_inspect {
            self.login_check = None;
        }
        if p.protocol == Protocol::Mihomo {
            let saved = if v.saved.contains(&id) {
                "订阅链接已加密保存"
            } else {
                "请编辑连接并填写订阅链接"
            };
            let info = match state {
                Some(s) if s.phase == Phase::Ready => format!("{saved}  ·  {}", View::attempt(s)),
                _ => saved.to_owned(),
            };
            status = status.child(
                row()
                    .child(subtitle(info, c).flex_1().min_w_0().truncate())
                    .when_some(
                        state.filter(|s| s.phase == Phase::Ready).map(|s| s.id),
                        |r, session| {
                            r.child(btn(
                                cx,
                                c,
                                "refresh",
                                "refresh-cw",
                                "更新订阅",
                                Style::Normal,
                                move |s, _, _| s.send(Action::Refresh(session)),
                            ))
                        },
                    )
                    .when(!phase.active() && v.saved.contains(&id), |r| {
                        r.child(btn(
                            cx,
                            c,
                            "edit-clash-policy",
                            "pencil",
                            "编辑分流",
                            Style::Normal,
                            move |s, w, cx| s.go(Page::Edit(Some(id)), w, cx),
                        ))
                    }),
            );
        } else if !p.protocol.is_demo() {
            let mut identity = row()
                .child(subtitle(connection::identity_label(p.protocol), c).flex_none())
                .child(
                    title(
                        if p.username.is_empty() {
                            "连接时输入".to_string()
                        } else {
                            p.username.clone()
                        },
                        14.,
                        c.ink,
                    )
                    .min_w_0()
                    .truncate(),
                );
            if p.realm_selected || !p.realm.is_empty() {
                let domain = if p.realm.is_empty() {
                    "无域后缀".to_owned()
                } else {
                    p.realm.clone()
                };
                identity = identity
                    .child(
                        subtitle(
                            if p.protocol == Protocol::AnyConnect {
                                "用户组"
                            } else {
                                "认证域"
                            },
                            c,
                        )
                        .ml(px(10.))
                        .flex_none(),
                    )
                    .child(title(domain, 14., c.ink).min_w_0().truncate());
            }
            match &p.options {
                ConnectionOptions::Tailnet {
                    headscale,
                    accept_routes,
                } => {
                    identity = identity
                        .child(badge(
                            if *headscale {
                                "Headscale 自建"
                            } else {
                                "Tailscale 官方"
                            },
                            c.blue,
                            c.tint,
                        ))
                        .child(subtitle(
                            if *accept_routes {
                                "接收子网路由"
                            } else {
                                "仅节点"
                            },
                            c,
                        ));
                }
                ConnectionOptions::Relay { check, .. } => {
                    identity = identity
                        .child(subtitle("验证目标", c).ml(px(10.)).flex_none())
                        .child(title(check.to_string(), 14., c.ink).min_w_0().truncate());
                }
                _ => {}
            }
            if can_inspect {
                identity = identity
                    .child(div().flex_1())
                    .child(self.method_button(id, p.protocol, v.version, c, cx));
            }
            status = status.child(identity);
            if p.protocol == Protocol::ATrust {
                status = status.child(self.terminal_panel(p, c, cx));
            }
            if let Some(idle) = v.config.idle_targets.get(&id) {
                status = status.child(idle_panel(idle, state, c));
            }
        }
        let approval = v.approval_notice(id);
        if let Some(s) = state
            && s.challenge.is_none()
            && approval.is_none()
        {
            if p.protocol != Protocol::Mihomo {
                status = status.child(subtitle(View::attempt(s), c));
            }
            if s.phase == Phase::Ready
                && let Some(retry) = s.derp_retry
            {
                status = status.child(status_message(c, c.warn, "info", retry.to_string()));
            }
            if s.phase == Phase::Ready
                && let Some(attempt) = s.last_tcp
                && let Err(reason) = attempt.result
            {
                let unified = attempt.unified;
                let source = if unified {
                    "统一路由"
                } else {
                    "指定 VPN"
                };
                status = status.child(
                    col()
                        .gap(px(4.))
                        .child(
                            row()
                                .justify_between()
                                .child(title(
                                    format!(
                                        "{source}  ·  最近一次业务 TCP 连接失败  ·  {} ms",
                                        attempt.elapsed.as_millis()
                                    ),
                                    13.,
                                    c.warn,
                                ))
                                .child(btn(
                                    cx,
                                    c,
                                    "inspect-tcp",
                                    "activity",
                                    "路由诊断",
                                    Style::Link,
                                    move |s, w, cx| {
                                        s.go(Page::Diagnose, w, cx);
                                        s.bound = (!unified).then_some(id);
                                    },
                                )),
                        )
                        .child(text(reason.to_string(), 13., c.warn))
                        .when_some(certificate::node_note(reason), |block, note| {
                            block.child(subtitle(note, c))
                        }),
                );
            }
        }
        if let Some((_, message)) = approval {
            status = status.child(status_message(c, c.warn, "info", message));
        } else if let Some(message) = v.connection_error(id) {
            status = status.child(status_message(c, c.bad, "circle-alert", message));
        }
        if let Some(cert) = &p.certificate {
            status = status.child(self.saved_certificate(cert, v, c, cx));
        }
        if p.skip_node_certificate_check {
            status = status.child(row().child(icon("circle-alert", 16., c.warn)).child(text(
                "已跳过接入节点证书校验，可在「编辑」中恢复。",
                13.,
                c.warn,
            )));
        } else if !p.node_certificates.is_empty() {
            status = status.child(self.saved_nodes(p, v, c, cx));
        }
        if p.protocol != Protocol::Mihomo && v.can_connect(id) && !phase.active() {
            status = status.child(
                row()
                    .child(icon("key-round", 16., c.sub))
                    .child(subtitle(
                        if p.protocol == Protocol::Tailscale {
                            "将使用已保存的设备身份"
                        } else if p.protocol == Protocol::PagaGateway {
                            "将使用已保存的访问令牌"
                        } else if v.resumable.contains(&id) {
                            "自动连接 · 优先恢复会话"
                        } else if v.terminal_only.contains(&id) {
                            "自动连接 · 先向网关确认登录状态"
                        } else {
                            "将使用已保存的密码"
                        },
                        c,
                    ))
                    .child(btn(
                        cx,
                        c,
                        "change-password",
                        "",
                        match p.protocol {
                            Protocol::ATrust => "更换认证域或账号密码",
                            Protocol::PagaGateway => "更换访问令牌",
                            Protocol::Tailscale => "重新注册设备",
                            _ => "更换账号或密码",
                        },
                        Style::Link,
                        move |s, w, cx| s.go(Page::Login(id), w, cx),
                    )),
            );
        }
        let challenge = state.and_then(|s| s.challenge.as_ref().map(|q| (s.id, q)));
        self.terminal_choices.retain_current(challenge);
        if let Some((session, q)) = challenge
            && let ChallengeKind::LoginRealm(choices) = &q.kind
        {
            self.challenge = None;
            let question = q.id;
            status = status
                .child(line(c))
                .child(
                    row()
                        .justify_between()
                        .child(title("选择认证域", 15., c.ink))
                        .child(subtitle(
                            format!("剩余 {} 秒", q.expires_at.saturating_sub(now())),
                            c,
                        )),
                )
                .child(subtitle(
                    "网关提供了多个密码登录入口。选定后才会提交密码，本次选择不会改写配置。",
                    c,
                ));
            for (index, choice) in choices.iter().enumerate() {
                let label = methods::realm_label(choice);
                status = status.child(
                    row()
                        .child(text(label, 14., c.ink).flex_1().min_w_0())
                        .child(btn(
                            cx,
                            c,
                            format!("realm-{index}"),
                            "chevron-right",
                            "选择并登录",
                            Style::Normal,
                            move |s, _, _| {
                                s.send(Action::Answer(
                                    session,
                                    question,
                                    Secret::new(index.to_string()),
                                ));
                            },
                        )),
                );
            }
        } else if let Some((_, q)) = challenge
            && matches!(q.kind, ChallengeKind::Certificate(_))
        {
            self.challenge = None;
            status = status.child(subtitle("等待确认证书，尚未向服务器提交登录凭据。", c));
        } else if let Some((session, q)) = challenge
            && (q.kind.confirmation().is_some()
                || matches!(q.kind, ChallengeKind::ATrustReplace(_)))
        {
            self.challenge = None;
            status = status.child(self.login_confirmation(session, q, c, cx));
        } else if let Some((session, q)) = challenge {
            status = status.child(self.challenge_form(session, q, p.protocol, c, w, cx));
        } else {
            self.challenge = None;
        }
        let border = match phase {
            Phase::Ready => c.edge(c.good),
            Phase::Failed | Phase::ForcedOffline | Phase::Unsupported => c.edge(c.bad),
            _ => c.line,
        };
        let status_py = if w.viewport_size().height <= px(620.) {
            12.
        } else {
            18.
        };
        panel = panel.child(
            card(c)
                .border_color(rgb(border))
                .p_0()
                .gap_0()
                .child(status.px(px(18.)).py(px(status_py))),
        );
        if self.login_check.is_some() {
            panel = panel.child(self.methods_panel(p, v, c, cx));
        }
        if !phase.active() && p.protocol == Protocol::Mihomo && v.saved.contains(&id) {
            panel = panel.child(self.saved_clash_panel(v, p, c, cx));
        } else {
            self.clash_preview = None;
        }
        if let Some(s) = state.filter(|s| s.phase == Phase::Ready)
            && let (Some(policy), Some(snapshot)) = (&s.clash, &s.snapshot)
        {
            panel = panel.child(self.clash_panel(Some((s.id, snapshot.revision)), policy, c, cx));
        }
        let mut grants = card(c);
        let mut top = row()
            .flex_wrap()
            .child(title("资源与路由", 16., c.ink))
            .child(div().flex_1());
        let published = state
            .filter(|s| s.phase == Phase::Ready)
            .and_then(|s| s.snapshot.as_ref().map(|r| (s.id, r)));
        let mut published_total = 0;
        let mut overlaps = 0;
        let mut local_ranges = std::collections::BTreeSet::new();
        let mut dns = 0;
        let mut has_manual_ip = false;
        let mut has_manual_dns = false;
        let mut matched_total = 0;
        let mut shown = Vec::new();
        let mut query = String::new();
        if let Some((key, snapshot)) = published {
            query = self.value(0, cx).trim().to_ascii_lowercase();
            let search_ports = query.bytes().any(|b| b.is_ascii_digit() || b == b'-');
            for r in snapshot.resources.iter() {
                if r.manual() {
                    has_manual_ip |= matches!(r.channel, Channel::Manual | Channel::ManualTcp);
                    has_manual_dns |= r.channel == Channel::ManualDns;
                    continue;
                }
                published_total += 1;
                if v.local.overlaps(p.protocol, &r.pattern) {
                    overlaps += 1;
                    for range in v.local.intersections(p.protocol, &r.pattern) {
                        if local_ranges.len() >= 3 {
                            break;
                        }
                        local_ranges.insert(range);
                    }
                }
                if !r.pattern.is_ip() {
                    dns += 1;
                }
                if query.is_empty()
                    || pattern_contains(&r.pattern, &query)
                    || match (r.first, r.last) {
                        (1, u16::MAX) => "*".contains(&query) || "全部".contains(&query),
                        _ => search_ports && r.ports().contains(&query),
                    }
                {
                    matched_total += 1;
                    if shown.len() < 100 {
                        shown.push(r);
                    }
                }
            }
            let (source, last) = match p.protocol {
                Protocol::Mihomo => ("分流入口", "最近检查"),
                Protocol::Tailscale => ("网络路由", "最近同步"),
                Protocol::PagaGateway => ("验证目标", "最近检查"),
                _ => ("网关", "最近同步"),
            };
            top = top
                .child(badge(
                    format!(
                        "{source} {published_total} 项 · {last} {}",
                        sync_time(state.and_then(|s| s.synced_at))
                    ),
                    c.blue,
                    c.tint,
                ))
                .when(p.protocol != Protocol::Mihomo, |row| {
                    row.child(btn(
                        cx,
                        c,
                        "refresh",
                        "refresh-cw",
                        "刷新",
                        Style::Normal,
                        move |s, _, _| s.send(Action::Refresh(key)),
                    ))
                });
        }
        grants = grants.child(top.child(btn(
            cx,
            c,
            format!("add-rule{id}"),
            "plus",
            "添加路由",
            Style::Normal,
            move |s, w, cx| s.go(Page::Rule(id), w, cx),
        )));
        // Manual entries come from saved settings. They stay visible when
        // disconnected, including inactive entries and unmapped DNS rules.
        let saved = v
            .config
            .rules
            .iter()
            .filter(|r| r.profile == id && !matches!(r.kind, RuleKind::Preferred { .. }));
        let mappings = v
            .config
            .entries
            .iter()
            .filter(|e| matches!(e.kind, EntryKind::Forward { profile, .. } if profile == id));
        let manual_count = saved.clone().count() + mappings.clone().count();
        if manual_count > 0 {
            grants = grants.child(line(c)).child(title(
                format!("手动添加  ·  {manual_count} 项"),
                13.,
                c.sub,
            ));
            grants = grants
                .children(saved.map(|r| self.pinned_rule(r, v, c, cx)))
                .children(mappings.map(|e| self.entry_row(e, v, c, cx)));
        }
        grants = grants.child(line(c));
        if published.is_some() {
            let has_published = published_total > 0;
            let manual_dns = has_manual_dns
                || v.config
                    .rules
                    .iter()
                    .any(|r| r.profile == id && r.kind.is_explicit() && !r.pattern.is_ip());
            let hint: SharedString = match p.protocol {
                Protocol::Mihomo => "规则模式优先匹配手动绑定，再按配置顺序分流。可在「路由诊断」查看实际出口。".into(),
                Protocol::Tailscale if !has_published => "暂未获取到可用节点。请在控制服务中确认设备授权和访问策略。".into(),
                Protocol::Tailscale => "节点地址和可用名称来自当前网络。实际访问受对端状态和访问策略限制。".into(),
                Protocol::PagaGateway => "连接时已验证目标。刷新仅检查中转服务，实际访问由远端 Client 逐次授权。可通过域名或 IP 绑定、TCP 映射添加其他目标。".into(),
                _ if !has_published && !p.protocol.plugin().capabilities.manual_ip => "网关暂无可用资源。请尝试刷新，或联系管理员确认应用与接入节点授权。".into(),
                _ if !has_published && has_manual_ip => "网关未下发资源，当前使用 IP 绑定补充的路由。可在「添加路由」中指定内网域名。".into(),
                _ if !has_published => "网关未下发资源。可在「添加路由」中配置获准的 IP 网段和内网域名。".into(),
                _ if dns > 0 => format!("已从网关同步 {dns} 项域名规则，使用此 VPN 解析。").into(),
                _ if manual_dns => "网关未下发域名规则。已保留手动配置，解析和访问仍需网关支持。".into(),
                _ => "网关未下发域名规则。如需内网 DNS，可在「添加路由」中填写域名。".into(),
            };
            grants = grants.child(subtitle(hint, c));
            if overlaps > 0 {
                let mut ranges = local_ranges
                    .iter()
                    .take(2)
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("、");
                if local_ranges.len() > 2 {
                    ranges.push('等');
                }
                grants = grants.child(row().gap(px(8.)).child(icon("info", 16., c.blue))
                    .child(text(format!("{overlaps} 条子网路由与当前局域网重叠，{ranges} 默认本地直连。访问远端同址服务可添加固定 TCP 映射。"), 13., c.ink).flex_1().min_w_0()));
            }
            if has_published {
                grants = grants.child(
                    Input::new(&self.fields[0])
                        .id("filter-resources")
                        .prefix(icon("search", 15., c.sub))
                        .cleanable(true),
                );
            }
            if !shown.is_empty() {
                if !query.is_empty() {
                    let count = subtitle(format!("匹配 {matched_total} / {published_total} 项"), c);
                    #[cfg(test)]
                    let count = gpui_kit::test::TestSupportExt::test_support(
                        count.id("resource-match-count"),
                    );
                    grants = grants.child(count);
                }
                let mut table = col().gap_0().child(catalog::route_header(c, 84.));
                for (index, r) in shown.into_iter().enumerate() {
                    let is_ip = r.pattern.is_ip();
                    let pattern = r.pattern.to_string();
                    let ports = if r.first == 1 && r.last == u16::MAX {
                        "全部".into()
                    } else {
                        r.ports()
                    };
                    let (channel, tint) = match r.channel {
                        Channel::GatewayRoute if p.protocol == Protocol::Mihomo => {
                            ("Clash 分流", c.blue)
                        }
                        Channel::NativeTcp if p.protocol == Protocol::PagaGateway => {
                            ("验证目标", c.blue)
                        }
                        Channel::Userspace if v.local.overlaps(p.protocol, &r.pattern) => {
                            ("本地优先", c.good)
                        }
                        Channel::Userspace if p.protocol == Protocol::Tailscale => {
                            let label = match r.pattern {
                                Pattern::Network(_) => "子网路由",
                                _ if is_ip => "节点地址",
                                _ => "MagicDNS",
                            };
                            (label, c.blue)
                        }
                        Channel::NativeBoth | Channel::Userspace if !is_ip => ("网关域名", c.blue),
                        Channel::NativeTcp => ("原生 TCP", c.blue),
                        Channel::NativeUdp => ("原生 UDP", c.blue),
                        Channel::NativeBoth => ("原生 TCP/UDP", c.blue),
                        Channel::UserspaceTcp => ("应用 TCP", c.blue),
                        Channel::UserspaceUdp => ("应用 UDP", c.blue),
                        Channel::GatewayTcp => ("网关 TCP", c.blue),
                        Channel::GatewayUdp => ("网关 UDP", c.blue),
                        Channel::Userspace => ("用户态栈", c.blue),
                        Channel::Simulated => ("本机模拟", c.sub),
                        Channel::GatewayRoute => ("网关路由", c.blue),
                        Channel::Manual => ("手动路由", c.good),
                        Channel::ManualTcp => ("手动 TCP", c.good),
                        Channel::GatewayDns => ("网关 DNS", c.blue),
                        Channel::ManualDns => ("指定 DNS", c.good),
                    };
                    let description = format!("{pattern} · {ports} · {channel}");
                    let item = catalog::route_row(
                        c,
                        format!("resource-{index}"),
                        pattern,
                        ports,
                        is_ip,
                        (channel, tint),
                        84.,
                    );
                    #[cfg(test)]
                    let item = gpui_kit::test::TestSupportExt::test_support(item);
                    table = table.child(item.h(px(34.)).aria_label(description));
                }
                grants = grants.child(table);
            }
            if has_published && matched_total == 0 {
                grants = grants.child(subtitle("没有匹配的资源", c));
            }
            if matched_total > 100 {
                grants = grants.child(subtitle(
                    format!("已显示前 100 / 共 {matched_total} 项，请使用筛选框缩小范围。"),
                    c,
                ));
            }
        } else {
            let hint = match &p.options {
                ConnectionOptions::Mihomo { .. } => "连接后显示实际接管的域名和网段。",
                ConnectionOptions::Tailnet { .. } => {
                    "连接后将显示控制服务提供的节点地址、可用名称和已接收的子网路由。"
                }
                ConnectionOptions::Relay { .. } => {
                    "连接时会通过中转验证指定的 TCP 目标。可提前添加其他获准目标的路由或映射。"
                }
                ConnectionOptions::Standard => "连接后自动获取网关下发的地址、端口和域名规则。",
            };
            grants = grants.child(subtitle(hint, c));
        }
        panel.child(grants).child(row().justify_end().child(btn(
            cx,
            c,
            "remove-profile",
            "trash",
            "删除连接",
            Style::Danger,
            move |s, w, cx| s.go(Page::Delete(id), w, cx),
        )))
    }
}
