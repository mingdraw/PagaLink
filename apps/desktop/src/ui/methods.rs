//! Only the requesting details page owns the result. Changing pages drops
//! the receiver and cancels any in-flight read. Nothing goes to the log.
use super::*;
use async_channel::{Receiver, TryRecvError};
use pagalink_contracts::wire::{GatewayInfo, LoginRealm};

type Response = pagalink_contracts::Result<GatewayInfo>;

pub(super) struct LoginCheck {
    profile: Uuid,
    version: u64,
    pending: Receiver<Response>,
    result: Option<Response>,
    verified: bool,
}

impl LoginCheck {
    pub(super) fn is_pending(&self) -> bool {
        self.result.is_none()
    }
}

pub(super) fn realm_label(choice: &LoginRealm) -> String {
    let domain = if choice.domain.is_empty() {
        "无域后缀".into()
    } else {
        format!("认证域 {}", choice.domain)
    };
    if choice.name.is_empty() || choice.name == choice.domain {
        domain
    } else {
        format!("{}  ·  {domain}", choice.name)
    }
}

impl Dashboard {
    pub(super) fn method_button(
        &mut self,
        id: Uuid,
        protocol: Protocol,
        version: u64,
        c: Colors,
        cx: &mut Ui,
    ) -> AnyElement {
        let setup = protocol.plugin().capabilities.probe != GatewayProbe::LoginMethods;
        if self
            .login_check
            .as_ref()
            .is_some_and(|q| q.profile != id || q.version != version)
        {
            self.login_check = None;
        }
        if let Some(check) = &mut self.login_check {
            if check.result.is_none() {
                check.result = match check.pending.try_recv() {
                    Ok(answer) => Some(answer),
                    Err(TryRecvError::Empty) => None,
                    Err(TryRecvError::Closed) => Some(Err(Fault::Cancelled)),
                };
            }
            let label = if check.result.is_none() {
                "取消查询"
            } else if setup {
                "收起检查结果"
            } else {
                "收起登录方式"
            };
            return btn(cx, c, "close-methods", "", label, Style::Link, |s, _, _| {
                s.login_check = None
            });
        }
        btn(
            cx,
            c,
            if setup {
                "check-gateway"
            } else {
                "login-methods"
            },
            "info",
            if setup {
                "检查网关"
            } else {
                "查看登录方式"
            },
            Style::Link,
            move |s, _, _| {
                let (reply, pending) = async_channel::bounded(1);
                let result = s
                    .client
                    .send(Action::CheckGateway {
                        profile: id,
                        version,
                        approved: None,
                        reply,
                    })
                    .err()
                    .map(Err);
                s.login_check = Some(LoginCheck {
                    profile: id,
                    version,
                    pending,
                    result,
                    verified: false,
                });
            },
        )
    }

    pub(super) fn methods_panel(&self, p: &Profile, v: &View, c: Colors, cx: &mut Ui) -> Div {
        let probe = p.gateway_probe();
        let setup = probe != GatewayProbe::LoginMethods;
        let heading = if p.protocol == Protocol::Tailscale {
            "Headscale 控制服务检查".into()
        } else if setup {
            format!("{} 网关检查", p.protocol.label())
        } else {
            "网关登录方式".into()
        };
        let panel =
            card(c)
                .gap(px(10.))
                .child(row().child(title(heading, 16., c.ink)).child(badge(
                    "未提交登录凭据",
                    c.blue,
                    c.tint,
                )));
        let Some(result) = self
            .login_check
            .as_ref()
            .and_then(|check| check.result.as_ref())
        else {
            return panel.child(subtitle(
                if probe == GatewayProbe::Tls {
                    "正在连接网关并校验 TLS 证书…"
                } else if setup {
                    "正在校验证书并读取密码登录配置…"
                } else {
                    "正在读取登录配置…"
                },
                c,
            ));
        };
        let methods = match result {
            Ok(GatewayInfo::LoginMethods(methods)) if !setup => methods,
            Ok(GatewayInfo::Untrusted(cert)) if cert.confirmed_profile(p).is_ok() => {
                return panel.child(self.review_certificate(cert, v, c, cx));
            }
            Ok(GatewayInfo::Tls) if probe == GatewayProbe::Tls => {
                return panel
                    .child(text("TLS 连接与网关证书校验通过。", 14., c.ink))
                    .child(subtitle(
                        "尚未验证登录方式、账号或业务通道。点击「连接」继续。",
                        c,
                    ));
            }
            Ok(GatewayInfo::PasswordSetup { captcha }) if probe == GatewayProbe::PasswordSetup => {
                let note = if *captcha {
                    "网关要求图形验证码。点击「连接」后再验证账号和隧道。"
                } else {
                    "尚未验证账号或建立隧道。点击「连接」继续。"
                };
                return panel
                    .child(text("网关证书校验通过，已读取密码登录配置。", 14., c.ink))
                    .child(subtitle(note, c));
            }
            Ok(_) => return panel.child(text(Fault::Protocol.to_string(), 14., c.bad)),
            Err(err) => {
                let mut error = panel.child(text(err.to_string(), 14., c.bad));
                if matches!(err, Fault::CertificateIssuer | Fault::CertificateName)
                    && p.https_endpoint().is_err()
                {
                    error = error.child(subtitle(
                        "要单独信任此证书，请改填最终 HTTPS 地址和端口后重新检查。",
                        c,
                    ));
                }
                return error;
            }
        };
        if methods.passwords.is_empty() && methods.other.is_empty() {
            return panel.child(subtitle(
                "网关没有列出登录方式。请向管理员确认账号密码入口和认证域。",
                c,
            ));
        }
        let mut panel = panel.child(line(c));
        for choice in &methods.passwords {
            panel = panel.child(
                row()
                    .items_start()
                    .child(badge("账号密码", c.blue, c.tint))
                    .child(text(realm_label(choice), 14., c.ink).flex_1().min_w_0()),
            );
        }
        for name in &methods.other {
            let name = if name.is_empty() {
                "未命名入口"
            } else {
                name.as_str()
            };
            panel = panel.child(
                row()
                    .items_start()
                    .child(badge("其他方式", c.sub, c.base))
                    .child(
                        text(format!("{name}  ·  暂不支持"), 14., c.sub)
                            .flex_1()
                            .min_w_0(),
                    ),
            );
        }
        let note = if methods.passwords.is_empty() {
            "未识别到可用的密码入口。若需跳转到企业登录页，请使用官方客户端。"
        } else if methods.passwords.len() == 1 {
            "登录时自动选中这个密码入口，提交前会重新核对。"
        } else {
            "手动登录时先选择认证域，再填写对应的账号和密码。"
        };
        panel.child(subtitle(note, c))
    }

    pub(super) fn certificate_acknowledged(
        &self,
        cert: &GatewayCertificate,
        version: u64,
    ) -> Option<bool> {
        let check = self.login_check.as_ref()?;
        if check.version == version
            && check.profile == cert.profile
            && matches!(&check.result, Some(Ok(GatewayInfo::Untrusted(current))) if current == cert)
        {
            Some(check.verified)
        } else {
            None
        }
    }

    pub(super) fn acknowledge_certificate(&mut self, cert: &GatewayCertificate, version: u64) {
        if self.certificate_acknowledged(cert, version).is_some()
            && let Some(check) = self.login_check.as_mut()
        {
            check.verified = !check.verified;
        }
    }

    #[cfg(all(feature = "visual-check", debug_assertions))]
    pub(crate) fn preview_easy_check(&mut self, id: Uuid, scene: &str) {
        // Show both the unchecked name mismatch and the issuer-only warning
        // after the user has checked the fingerprint. Synthetic views only.
        let confirmed = scene == "easy-trust";
        self.login_check = Some(LoginCheck {
            profile: id,
            version: self.client.view().version,
            pending: async_channel::bounded(1).1,
            verified: confirmed,
            result: Some(if scene == "easy-check" {
                Ok(GatewayInfo::PasswordSetup { captcha: false })
            } else {
                let p = &self.client.view().config.profiles[0];
                Ok(GatewayInfo::Untrusted(GatewayCertificate {
                    profile: id,
                    protocol: p.protocol,
                    target: p.https_endpoint().unwrap(),
                    sha256: std::array::from_fn(|i| (i * 17 + 57) as u8),
                    not_after: 1_925_078_400,
                    name_matches: confirmed,
                }))
            }),
        });
    }

    #[cfg(all(feature = "visual-check", debug_assertions))]
    pub(crate) fn preview_methods(&mut self, id: Uuid, scene: &str, w: &mut Window, cx: &mut Ui) {
        let result = Some(Ok(GatewayInfo::LoginMethods(
            pagalink_contracts::wire::LoginMethods {
                passwords: vec![
                    LoginRealm {
                        name: "员工统一认证".into(),
                        domain: "Staff".into(),
                    },
                    LoginRealm {
                        name: "本地密码认证".into(),
                        domain: String::new(),
                    },
                    LoginRealm {
                        name: "合作伙伴".into(),
                        domain: "Partner".into(),
                    },
                ],
                other: vec!["企业扫码登录".into()],
            },
        )));
        if let Some(flow) = &mut self.realm {
            flow.result = result;
            let nonce = flow.nonce;
            if scene != "realms" {
                self.choose_realm(nonce, 0, w, cx);
            }
            return;
        }
        self.login_check = Some(LoginCheck {
            profile: id,
            version: self.client.view().version,
            pending: async_channel::bounded(1).1,
            verified: false,
            result,
        });
    }
}
