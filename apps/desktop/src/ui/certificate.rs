//! The active connection and the optional, read-only check have separate lifetimes.
use super::*;
use crate::backend::CertificateDecision;
use gpui_kit::base::FocusTrapElement as _;
use gpui_kit::component::checkbox::Checkbox;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Request {
    // Domain discovery precedes creating a session. Its page nonce is the question.
    session: Option<SessionId>,
    node: bool,
    question: Uuid,
    sha256: [u8; 32],
    version: u64,
}

pub(super) struct ConnectionDialog {
    request: Request,
    remember: bool,
    sent: bool,
    focus: FocusHandle,
    previous: Option<FocusHandle>,
}

fn fingerprint(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// A data-node error is independent of the login certificate prompt. Display
/// only the time reported by the verifier and aggregate connection counts.
pub(super) fn node_note(fault: Fault) -> Option<String> {
    let Fault::NodeValidity {
        expired,
        boundary,
        published,
        attempted,
        ..
    } = fault
    else {
        return None;
    };
    let time = boundary
        .and_then(|value| i64::try_from(value).ok())
        .and_then(|value| time::OffsetDateTime::from_unix_timestamp(value).ok())
        .map(|date| {
            let label = if expired { "到期" } else { "生效" };
            format!(
                "{label}时间 {} {:02}:{:02}:{:02} UTC  ·  ",
                date.date(),
                date.hour(),
                date.minute(),
                date.second()
            )
        })
        .unwrap_or_default();
    let check = if expired {
        "请核对本机时间。若时间正确，请联系管理员更新接入节点证书链。"
    } else {
        "请核对本机时间。若时间正确，请联系管理员核对接入节点证书的生效时间。"
    };
    Some(format!(
        "{time}同组下发 {published} 个入口，已尝试 {attempted} 个地址。\n{check}"
    ))
}

fn details(cert: &GatewayCertificate, c: Colors, cx: &mut Ui) -> Div {
    let expires = i64::try_from(cert.not_after)
        .ok()
        .and_then(|value| time::OffsetDateTime::from_unix_timestamp(value).ok())
        .map(|d| {
            format!(
                "有效期至 {} {:02}:{:02} UTC",
                d.date(),
                d.hour(),
                d.minute()
            )
        })
        .unwrap_or_else(|| "无效的证书日期".into());
    certificate_info(
        format!("HTTPS  ·  {}", cert.target),
        expires,
        cert.sha256,
        "copy-certificate".into(),
        c,
        cx,
    )
}

fn node_info(cert: &NodeCertificate, copy_id: String, c: Colors, cx: &mut Ui) -> Div {
    let date = i64::try_from(cert.expired_at)
        .ok()
        .and_then(|t| time::OffsetDateTime::from_unix_timestamp(t).ok())
        .map(|d| {
            format!(
                "证书到期时间  {} {:02}:{:02}:{:02} UTC",
                d.date(),
                d.hour(),
                d.minute(),
                d.second()
            )
        })
        .unwrap_or_else(|| "证书已过期".into());
    let endpoint = cert
        .endpoint
        .as_bytes()
        .chunks(42)
        .map(String::from_utf8_lossy)
        .collect::<Vec<_>>()
        .join("\n");
    certificate_info(
        format!("接入节点  ·  {endpoint}"),
        date,
        cert.sha256,
        copy_id,
        c,
        cx,
    )
}

fn certificate_info(
    address: String,
    expires: String,
    sha256: [u8; 32],
    copy_id: String,
    c: Colors,
    cx: &mut Ui,
) -> Div {
    let mut block = col()
        .gap(px(3.))
        .px(px(12.))
        .py(px(9.))
        .bg(rgb(c.base))
        .rounded(px(8.))
        .child(text(address, 13., c.ink))
        .child(subtitle(expires, c))
        .child(
            row()
                .justify_between()
                .child(title("SHA-256 证书指纹", 13., c.ink))
                .child(btn(
                    cx,
                    c,
                    copy_id,
                    "copy",
                    "复制指纹",
                    Style::Normal,
                    move |s, _, cx| s.copy(fingerprint(&sha256), cx),
                )),
        );
    for half in sha256.chunks(16) {
        block = block.child(text(fingerprint(half), 13., c.ink).font_family(mono_font()));
    }
    block
}

impl Dashboard {
    fn decide_connection(&mut self, request: Request, accept: bool, w: &mut Window, cx: &mut Ui) {
        let Some(dialog) = self
            .certificate_dialog
            .as_mut()
            .filter(|dialog| dialog.request == request && !dialog.sent)
        else {
            return;
        };
        let Some(session) = request.session else {
            let remember = dialog.remember;
            let Some(flow) = self.realm.as_ref().filter(|r| {
                r.nonce == request.question
                    && r.deadline > now()
                    && self.login_version == request.version
            }) else {
                return;
            };
            let Some(cert) = flow
                .untrusted()
                .filter(|cert| {
                    cert.sha256 == request.sha256 && self.page == Page::Login(cert.profile)
                })
                .cloned()
            else {
                return;
            };
            if accept {
                self.begin_realms(cert.profile, Some((cert, remember)));
            } else {
                self.go(Page::Details(cert.profile), w, cx);
            }
            return;
        };
        let decision = if !accept {
            CertificateDecision::Cancel
        } else if dialog.remember {
            CertificateDecision::Remember
        } else {
            CertificateDecision::Once
        };
        let action = if request.node {
            Action::NodeCertificate {
                session,
                question: request.question,
                sha256: request.sha256,
                version: request.version,
                decision,
            }
        } else {
            Action::Certificate {
                session,
                question: request.question,
                sha256: request.sha256,
                version: request.version,
                decision,
            }
        };
        match self.client.send(action) {
            Ok(()) => dialog.sent = true,
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    /// Keep the same request in front even when another connection in a batch
    /// finishes its TLS handshake. A new request always starts unchecked.
    pub(super) fn connection_dialog(
        &mut self,
        v: &View,
        c: Colors,
        w: &mut Window,
        cx: &mut Ui,
    ) -> Option<AnyElement> {
        let current = self.certificate_dialog.as_ref().map(|d| d.request);
        let time = now();
        enum Presented<'a> {
            Login(&'a GatewayCertificate),
            Node(&'a NodeCertificate),
        }
        let node = v.node_question.as_ref().and_then(|q| {
            let profile = v.config.profiles.iter().find(|p| q.cert.applies_to(p))?;
            let status = v.sessions.get(&profile.id)?;
            if status.id != q.session
                || status.phase != Phase::Ready
                || q.cert.expired_at >= time
                || q.expires_at <= time
                || q.id.is_nil()
            {
                return None;
            }
            Some((
                Request {
                    session: Some(q.session),
                    node: true,
                    question: q.id,
                    sha256: q.cert.sha256,
                    version: v.version,
                },
                profile,
                Presented::Node(&q.cert),
                q.expires_at,
            ))
        });
        let discovery = self.realm.as_ref().and_then(|flow| {
            let cert = flow.untrusted()?;
            let profile = self.login_profile.as_ref()?;
            if self.page != Page::Login(profile.id)
                || self.login_version != v.version
                || flow.deadline <= time
                || cert.confirmed_profile(profile).is_err()
            {
                return None;
            }
            Some((
                Request {
                    session: None,
                    node: false,
                    question: flow.nonce,
                    sha256: cert.sha256,
                    version: v.version,
                },
                profile,
                Presented::Login(cert),
                flow.deadline,
            ))
        });
        let pending = v
            .config
            .profiles
            .iter()
            .filter_map(|profile| {
                let s = v.sessions.get(&profile.id)?;
                let q = s.challenge.as_ref()?;
                let ChallengeKind::Certificate(cert) = &q.kind else {
                    return None;
                };
                if s.phase != Phase::Waiting
                    || s.id.profile != profile.id
                    || q.expires_at <= time
                    || cert.not_after <= time
                    || cert.confirmed_profile(profile).is_err()
                {
                    return None;
                }
                let request = Request {
                    session: Some(s.id),
                    node: false,
                    question: q.id,
                    sha256: cert.sha256,
                    version: v.version,
                };
                Some((
                    request,
                    profile,
                    Presented::Login(cert),
                    q.expires_at.min(cert.not_after),
                ))
            })
            .chain(discovery)
            .chain(node)
            .min_by_key(|(req, ..)| {
                (
                    current != Some(*req),
                    req.session.map_or(0, |s| s.generation),
                )
            });
        let Some((request, profile, cert, expiry)) = pending else {
            if let Some(d) = self.certificate_dialog.take()
                && let Some(previous) = d.previous
            {
                w.focus(&previous, cx);
            }
            return None;
        };
        if current != Some(request) {
            let previous = match self.certificate_dialog.take() {
                Some(d) => d.previous,
                None => w.focused(cx),
            };
            let focus = cx.focus_handle();
            w.focus(&focus, cx);
            self.certificate_dialog = Some(ConnectionDialog {
                request,
                remember: false,
                sent: false,
                focus,
                previous,
            });
        }
        let dialog = self.certificate_dialog.as_ref()?;
        let remember = dialog.remember;
        let (heading, warning, info, remember_label) = match cert {
            Presented::Node(node) => (
                "aTrust 接入节点证书已过期",
                if node.name_matches {
                    "此节点的证书链已过期。继续连接可能泄露 VPN 会话和业务数据。请先向管理员核对节点地址和完整指纹。"
                } else {
                    "证书链已过期，证书名称也与预期不符。继续连接可能泄露 VPN 会话和业务数据。请先向管理员核对节点地址和完整指纹。"
                },
                node_info(node, "copy-node-certificate".into(), c, cx),
                "记住此 VPN 的节点证书，下次不再提示",
            ),
            Presented::Login(cert) => (
                if cert.name_matches {
                    "网关证书不受信任"
                } else {
                    "证书与网关地址不匹配"
                },
                "尚未向网关提交账号和密码。请通过其他渠道向管理员核对地址、端口和完整指纹。不一致时请取消连接。",
                details(cert, c, cx),
                "记住此 VPN 的证书，下次连接不再提示",
            ),
        };
        let mut content = col()
            .gap(px(14.))
            .child(
                row()
                    .child(mark("circle-alert", c.warn, c.base))
                    .child(
                        col()
                            .flex_1()
                            .min_w_0()
                            .gap_0()
                            .child(title(heading, 19., c.ink))
                            .child(
                                subtitle(
                                    format!("{}  ·  {}", profile.protocol.label(), profile.alias),
                                    c,
                                )
                                .truncate(),
                            ),
                    )
                    .child(badge(format!("剩余 {} 秒", expiry - time), c.sub, c.base)),
            )
            .child(text(warning, 14., c.ink))
            .child(info)
            .child(
                Checkbox::new("remember-certificate")
                    .label(remember_label)
                    .checked(remember)
                    .on_change(cx.listener(move |s, checked: &bool, _, cx| {
                        if let Some(d) = s.certificate_dialog.as_mut()
                            && d.request == request
                            && !d.sent
                        {
                            d.remember = *checked;
                            cx.notify();
                        }
                    })),
            );
        let note = if request.node && remember {
            "仅信任此 VPN 上该地址、端口和证书链。可在 VPN 详情页撤销。"
        } else if request.node {
            "仅本次 VPN 连接信任，断开后失效。取消不会断开 VPN。"
        } else if !remember && profile.protocol == Protocol::Tailscale {
            "仅本次信任该证书，不会保存设备身份。下次连接需要重新注册。"
        } else if !remember {
            "仅本次连接信任，断开后失效。"
        } else if profile.https_endpoint().is_err() {
            "将保存上方 HTTPS 地址和证书。证书更换后会停止连接。"
        } else {
            "仅对此 VPN 的当前地址和端口生效。证书更换后会停止连接。"
        };
        content = content.child(subtitle(note, c));
        if request.session.is_none() && remember && v.saved.contains(&profile.id) {
            content = content.child(text(
                "本次将继续登录，保存证书会清除原先记住的 VPN 密码。",
                13.,
                c.warn,
            ));
        }
        let actions = row()
            .justify_end()
            .child(btn(
                cx,
                c,
                "cancel-certificate",
                "",
                if request.node {
                    "取消访问"
                } else {
                    "取消连接"
                },
                Style::Normal,
                move |s, w, cx| s.decide_connection(request, false, w, cx),
            ))
            .child(btn(
                cx,
                c,
                "continue-certificate",
                "shield-check",
                if dialog.sent {
                    "处理中…"
                } else {
                    "信任并继续连接"
                },
                Style::Primary,
                move |s, w, cx| s.decide_connection(request, true, w, cx),
            ));
        let panel = col()
            .w(px(518.))
            .max_h(relative(0.94))
            .p(px(22.))
            .bg(rgb(c.card))
            .border_1()
            .border_color(rgb(c.line))
            .rounded(px(16.))
            .shadow_xl()
            .child(
                div()
                    .id("certificate-scroll")
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(content),
            )
            .child(line(c))
            .child(actions);
        Some(
            div()
                .id("connection-certificate")
                .absolute()
                .inset_0()
                .occlude()
                .bg(rgba(0x0b172e80))
                .flex()
                .items_center()
                .justify_center()
                .role(Role::AlertDialog)
                .aria_label(heading)
                .track_focus(&dialog.focus)
                .focus_trap("certificate-modal", &dialog.focus)
                .on_key_down(cx.listener(move |s, event: &KeyDownEvent, w, cx| {
                    if event.keystroke.key == "escape" {
                        cx.stop_propagation();
                        s.decide_connection(request, false, w, cx);
                        cx.notify();
                    }
                }))
                .child(panel)
                .into_any_element(),
        )
    }

    pub(super) fn review_certificate(
        &self,
        cert: &GatewayCertificate,
        v: &View,
        c: Colors,
        cx: &mut Ui,
    ) -> Div {
        let version = v.version;
        let mut panel = col().gap(px(9.));
        if cert.not_after <= now() {
            return panel.child(text(Fault::CertificateTime.to_string(), 14., c.bad));
        }
        let Some(checked) = self.certificate_acknowledged(cert, version) else {
            return panel.child(text(Fault::Stale.to_string(), 14., c.bad));
        };
        let warning = if cert.name_matches {
            "证书链不受信任，无法确认网关身份。"
        } else {
            "证书与网关地址不匹配，无法确认网关身份。"
        };
        panel = panel
            .child(text(warning, 14., c.bad))
            .child(subtitle(
                "请通过其他渠道向管理员核对地址、端口和完整指纹。不一致时请勿继续。",
                c,
            ))
            .child(details(cert, c, cx))
            .child(subtitle(
                "信任仅对本项目的这个网关生效。证书更换后将停止连接。",
                c,
            ));
        if v.saved.contains(&cert.profile) {
            panel = panel.child(text("确认后会清除此项目已保存的 VPN 密码。", 13., c.warn));
        }
        let offered = cert.clone();
        let mut actions = row().child(btn(
            cx,
            c,
            "certificate-ack",
            if checked { "square-check" } else { "square" },
            "我已核对完整指纹",
            if checked { Style::On } else { Style::Normal },
            move |s, _, _| s.acknowledge_certificate(&offered, version),
        ));
        if checked {
            let cert = cert.clone();
            actions = actions.child(div().flex_1()).child(btn(
                cx,
                c,
                "trust-certificate",
                "shield-check",
                "信任此证书",
                Style::Primary,
                move |s, _, _| s.set_certificate(&cert, version, true),
            ));
        }
        panel.child(actions)
    }

    pub(super) fn saved_nodes(&self, profile: &Profile, v: &View, c: Colors, cx: &mut Ui) -> Div {
        let id = profile.id;
        let version = v.version;
        let expanded = self.node_details == Some((id, version));
        let mut block = col().gap(px(9.)).child(
            row()
                .child(icon("shield-check", 16., c.warn))
                .child(text(
                    format!(
                        "已记住 {} 个接入节点的过期证书",
                        profile.node_certificates.len()
                    ),
                    13.,
                    c.warn,
                ))
                .child(div().flex_1())
                .child(btn(
                    cx,
                    c,
                    "node-details",
                    "",
                    if expanded {
                        "收起证书"
                    } else {
                        "查看节点证书"
                    },
                    Style::Link,
                    move |s, _, _| s.node_details = (!expanded).then_some((id, version)),
                )),
        );
        if expanded {
            if v.phase(id).active() {
                block = block.child(subtitle("断开 VPN 后可撤销接入节点的信任。", c));
            }
            for (index, cert) in profile.node_certificates.iter().enumerate() {
                block = block.child(node_info(cert, format!("copy-node-{index}"), c, cx));
                if !v.phase(id).active() {
                    let cert = cert.clone();
                    block = block.child(row().justify_end().child(btn(
                        cx,
                        c,
                        format!("forget-node-{index}"),
                        "",
                        "撤销节点信任",
                        Style::Danger,
                        move |s, _, _| {
                            let view = s.client.view();
                            if view.version != version
                                || view.phase(id).active()
                                || s.pending.is_some()
                                || s.page != Page::Details(id)
                                || s.node_details != Some((id, version))
                            {
                                return;
                            }
                            let mut config = view.config.clone();
                            if let Some(p) = config.profiles.iter_mut().find(|p| p.id == id)
                                && p.node_certificates.get(index) == Some(&cert)
                            {
                                p.node_certificates.remove(index);
                                s.save_at(version, config, Page::Details(id));
                            }
                        },
                    )));
                }
            }
        }
        block
    }

    pub(super) fn saved_certificate(
        &self,
        cert: &GatewayCertificate,
        v: &View,
        c: Colors,
        cx: &mut Ui,
    ) -> Div {
        let id = cert.profile;
        let version = v.version;
        let expanded = self.certificate_details == Some((id, version));
        let mut block = col().gap(px(9.)).child(
            row()
                .child(icon("shield-check", 16., c.sub))
                .child(if cert.not_after <= now() {
                    text("已信任的证书已过期", 13., c.bad)
                } else {
                    subtitle("仅信任已确认的网关证书", c)
                })
                .child(div().flex_1())
                .child(btn(
                    cx,
                    c,
                    "certificate-details",
                    "",
                    if expanded {
                        "收起证书"
                    } else {
                        "查看证书"
                    },
                    Style::Link,
                    move |s, _, _| s.certificate_details = (!expanded).then_some((id, version)),
                )),
        );
        if expanded {
            block = block.child(details(cert, c, cx));
            if v.phase(id).active() {
                block = block.child(subtitle("断开连接后可撤销此项目的证书信任。", c));
            } else {
                let cert = cert.clone();
                let note = if v.saved.contains(&id) {
                    "撤销会恢复默认证书校验，并清除此项目已保存的 VPN 密码。"
                } else {
                    "撤销后恢复默认证书校验，可重新检查网关。"
                };
                block = block.child(row().child(subtitle(note, c).flex_1().min_w_0()).child(btn(
                    cx,
                    c,
                    "forget-certificate",
                    "",
                    "撤销信任",
                    Style::Danger,
                    move |s, _, _| s.set_certificate(&cert, version, false),
                )));
            }
        }
        block
    }

    fn set_certificate(&mut self, cert: &GatewayCertificate, version: u64, trust: bool) {
        let v = self.client.view();
        let id = cert.profile;
        let mut config = v.config.clone();
        let Some(p) = config.profiles.iter_mut().find(|p| p.id == id) else {
            return;
        };
        if self.page != Page::Details(id)
            || v.version != version
            || v.phase(id).active()
            || self.pending.is_some()
        {
            return;
        }
        if trust {
            if p.certificate.is_some() || self.certificate_acknowledged(cert, version) != Some(true)
            {
                return;
            }
            if cert.not_after <= now() {
                self.error = Some(Fault::CertificateTime.to_string());
                return;
            }
            let Ok(confirmed) = cert.confirmed_profile(p) else {
                return;
            };
            *p = confirmed;
        } else {
            if !cert.applies_to(p)
                || self.certificate_details != Some((id, version))
                || p.certificate.as_ref() != Some(cert)
            {
                return;
            }
            p.certificate = None;
        }
        // A standalone inspection has no suspended login to resume.
        self.save_at(version, config, Page::Details(id));
    }
}
