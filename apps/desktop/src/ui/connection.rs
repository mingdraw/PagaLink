//! Protocol-specific settings. Keep subscription URLs out
//! of the portal, account and ordinary profile settings.
use super::*;
use gpui_kit::component::checkbox::Checkbox;
use profiles::NodeCheck;

pub(super) fn identity_label(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::PagaGateway => "Client ID",
        Protocol::Tailscale => "设备名称",
        _ => "VPN 登录账号",
    }
}

// A bare FortiGate endpoint always means TLS. Preserve explicit legacy HTTP
// origins so opening and saving an old profile cannot change its meaning.
fn forti_endpoint(address: &GatewayAddress) -> String {
    match (address.scheme, address.target.port) {
        (Scheme::Https, 443) => address.target.host.clone(),
        (Scheme::Https, _) => address.target.to_string(),
        (Scheme::Http, _) => address.to_string(),
    }
}

pub(super) fn gateway_input(p: &Profile) -> String {
    let Ok(address) = p.address() else {
        return String::new();
    };
    match p.protocol {
        Protocol::FortiClient => forti_endpoint(&address),
        Protocol::PagaGateway => address.target.to_string(),
        _ => address.to_string(),
    }
}

pub(super) fn connection_info(p: &Profile) -> String {
    let label = p.protocol.label();
    if p.protocol.is_demo() {
        format!("{label}  ·  仅本机测试")
    } else if p.protocol == Protocol::FortiClient {
        format!("{label}  ·  {}", gateway_input(p))
    } else {
        format!("{label}  ·  {}", p.gateway)
    }
}

impl Dashboard {
    pub(crate) fn select_protocol(&mut self, protocol: Protocol, w: &mut Window, cx: &mut Ui) {
        if self.protocol == protocol {
            return;
        }
        self.field_error = None;
        self.review_identity = None;
        self.login_profile = None;
        self.error = None;
        self.node_check = NodeCheck::Verify;
        self.idle_enabled = false;
        self.accept_routes = false;
        self.headscale = false;
        if self.protocol.uses_key()
            || protocol.uses_key()
            || self.protocol == Protocol::Mihomo
            || protocol == Protocol::Mihomo
        {
            self.fields[1].update(cx, |input, cx| input.set_value("", w, cx));
        } else if protocol == Protocol::FortiClient
            && let Ok(address) = GatewayAddress::parse(&self.value(1, cx))
        {
            self.fields[1].update(cx, |input, cx| {
                input.set_value(forti_endpoint(&address), w, cx)
            });
        }
        self.clear_mihomo_fields(w, cx);
        for i in [2, 3, 5, 6, 7] {
            self.fields[i].update(cx, |input, cx| input.set_value("", w, cx));
        }
        self.fields[4].update(cx, |input, cx| {
            input.set_value(IdleTarget::default_minutes().to_string(), w, cx)
        });
        if protocol == Protocol::Tailscale {
            let name = format!("pagalink-{}", &Uuid::new_v4().simple().to_string()[..8]);
            self.fields[5].update(cx, |input, cx| input.set_value(name, w, cx));
        }
        self.protocol = protocol;
        cx.notify();
    }

    fn clear_mihomo_fields(&mut self, w: &mut Window, cx: &mut Ui) {
        self.clash_preview = None;
        self.clash = Default::default();
        self.clash_link = Default::default();
        self.fields[8].update(cx, |input, cx| input.set_value("", w, cx));
    }

    pub(super) fn edit_gateway(&self, cx: &App) -> String {
        if self.protocol == Protocol::Tailscale && !self.headscale {
            TAILSCALE_CONTROL.to_string()
        } else if self.protocol == Protocol::Mihomo && !self.value(8, cx).trim().is_empty() {
            subscription_origin(self.value(8, cx).trim())
                .map(|site| site.to_string())
                .unwrap_or_default()
        } else {
            self.value(1, cx).trim().to_string()
        }
    }

    pub(super) fn edit_options(
        &self,
        cx: &App,
    ) -> std::result::Result<ConnectionOptions, (usize, &'static str)> {
        Ok(match self.protocol {
            Protocol::Tailscale => ConnectionOptions::Tailnet {
                headscale: self.headscale,
                accept_routes: self.accept_routes,
            },
            Protocol::PagaGateway => ConnectionOptions::Relay {
                fingerprint: relay_fingerprint(&self.value(6, cx))
                    .map_err(|_| (6, "请粘贴完整的 SHA-256 指纹，可带冒号分隔符"))?,
                check: Target::parse(self.value(7, cx).trim(), None)
                    .map_err(|_| (7, "请填写单个 IP:端口 或 域名:端口"))?,
            },
            _ => ConnectionOptions::Standard,
        })
    }

    fn mihomo_fields(&self, c: Colors, cx: &mut Ui) -> Div {
        let block = col().gap(px(10.));
        let view = self.client.view();
        let saved = matches!(self.page, Page::Edit(Some(id))
                if view.saved.contains(&id) && view.profile(id).is_some_and(|p|
                    p.protocol == Protocol::Mihomo));
        let replacing = saved && !self.uses_saved_link(cx);
        let hint = if self.clash_link.failed {
            "未能读取原订阅链接。请重新打开编辑页，或粘贴新链接并拉取。"
        } else if self.clash_link.pending.is_some() {
            "正在读取已保存的订阅链接…"
        } else if replacing {
            "链接已修改。请重新拉取订阅，保存后替换原配置。"
        } else if saved {
            "可直接修改链接并重新拉取。仅切换节点时无需拉取。"
        } else {
            "支持 Clash YAML 和节点订阅。链接、节点和分流规则会加密保存。"
        };
        block
            .child(self.labeled_input(
                "订阅链接",
                &self.fields[8],
                Input::new(&self.fields[8]).id("subscription-url"),
                c,
            ))
            .child(row().flex_wrap().child(subtitle(hint, c)).when(
                replacing && self.clash_link.original.is_some(),
                |d| {
                    d.child(btn(
                        cx,
                        c,
                        "clash-restore-link",
                        "",
                        "用回已保存的链接",
                        Style::Link,
                        |s, w, cx| {
                            s.restore_clash_link(w, cx);
                            s.field_error = None;
                            s.review_identity = None;
                            s.error = None;
                            cx.notify();
                        },
                    ))
                },
            ))
    }

    #[cfg(all(feature = "visual-check", debug_assertions))]
    pub(crate) fn preview_mihomo_editor(&mut self, w: &mut Window, cx: &mut Ui) {
        self.select_protocol(Protocol::Mihomo, w, cx);
        self.fields[8].update(cx, |s, cx| {
            s.set_value("https://subscription.example.test/clash.yaml", w, cx)
        });
    }

    pub(super) fn protocol_fields(&self, c: Colors, cx: &mut Ui) -> Div {
        let field = |index: usize, label: &str| self.input(label, &self.fields[index], c);
        let block = col().gap(px(10.));
        let pair = || row().items_start().gap(px(18.));
        match self.protocol {
            Protocol::Mihomo => self.mihomo_fields(c, cx),
            Protocol::Tailscale => {
                let mut services = row().gap(px(6.)).child(title("控制服务",13.,c.ink).mr(px(6.)));
                for (custom,label) in [(false,"Tailscale 官方"),(true,"Headscale 自建")] {
                    services = services.child(btn(cx,c,label,"",label,
                        if custom == self.headscale {Style::On} else {Style::Normal},
                        move |s,_,cx| {
                            if custom != s.headscale {
                                s.headscale = custom;
                                s.field_error = None;
                                s.error = None;
                                s.review_identity = None;
                                cx.notify();
                            }
                        }));
                }
                let origin = if self.headscale {
                    field(1,"Headscale 地址（HTTPS）")
                } else {
                    col().gap(px(9.)).child(title("官方控制服务",13.,c.ink))
                        .child(subtitle(TAILSCALE_CONTROL, c).truncate())
                };
                block.child(services)
                    .child(pair().child(origin.flex_1().min_w_0())
                        .child(field(5,"设备名称").w(px(232.)).flex_none()))
                    .child(Checkbox::new("accept-routes")
                        .label("接收获准的 IPv4 子网路由")
                        .checked(self.accept_routes)
                        .on_change(cx.listener(|s,on:&bool,_,cx| {s.accept_routes = *on; cx.notify();})))
                    .child(text("本机不发布子网，不提供或使用出口节点。接收的子网与当前局域网重叠时，重叠部分默认直连。",13.,c.sub))
                    .when(self.headscale, |f| f.child(text("Headscale 控制连接始终走原物理网络。",13.,c.sub)))
            }
            Protocol::PagaGateway => block
                .child(pair().child(field(1,"中转服务器（主机和端口）").flex_1())
                       .child(field(5,"Client ID").w(px(232.)).flex_none()))
                .child(field(6,"服务端证书指纹（SHA-256）"))
                .child(pair().child(field(7,"验证目标（主机和端口）").flex_1())
                    .child(text("连接时经中转建立一次 TCP 连接并立即关闭。其他获准目标可在「资源与路由」添加。",13.,c.sub)
                        .mt(px(8.)).flex_1().min_w_0())),
            protocol => block.gap(px(5.))
                .child(pair().child(field(1,"网关地址").flex_1())
                    .when(protocol.uses_group(), |r| r.child(field(2, match protocol {
                        Protocol::AnyConnect => "用户组（可选）",
                        Protocol::FortiClient => "认证域 Realm（可选）",
                        _ => "认证域（可选）",
                    }).w(px(232.)).flex_none())))
                .child(subtitle(match protocol {
                    Protocol::FortiClient => "直接填写域名或 IP，无需协议前缀。SSL VPN 默认端口为 443，其他端口如 vpn.example.com:10443。",
                    Protocol::AnyConnect => "支持 AnyConnect 的账号密码与动态验证码。用户组按网关设置填写，暂不支持浏览器单点登录。",
                    _ => "HTTP 默认端口为 80，HTTPS 为 443。HTTP 入口需跳转到同一主机的 HTTPS 地址。",
                }, c)),
        }
    }
}
