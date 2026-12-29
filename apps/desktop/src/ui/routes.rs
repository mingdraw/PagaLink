use super::*;

pub(super) struct PathCheck {
    session: SessionId,
    revision: u64,
    pending: Receiver<Reply<Duration>>,
    result: Option<Reply<Duration>>,
}

impl PathCheck {
    pub(super) fn is_pending(&self) -> bool {
        self.result.is_none()
    }
}

impl Dashboard {
    #[cfg(all(feature = "visual-check", debug_assertions))]
    pub(crate) fn preview_tcp(&mut self, id: Uuid, w: &mut Window, cx: &mut Ui) {
        let target = Target::new("10.0.0.8", 5432).unwrap();
        self.bound = Some(id);
        self.fields[0].update(cx, |t, cx| t.set_value(target.to_string(), w, cx));
        let status = self.client.engine.status(id).unwrap();
        self.path_check = Some(PathCheck {
            session: status.id,
            revision: status.snapshot.unwrap().revision,
            pending: async_channel::bounded(1).1,
            result: Some(Err(Fault::NodeValidity {
                expired: true,
                boundary: Some(1_735_689_600),
                port: 441,
                published: 2,
                attempted: 3,
            })),
        });
        self.diagnostic = Some(target);
    }

    pub(super) fn entry_row(&self, e: &Entry, v: &View, c: Colors, cx: &mut Ui) -> Div {
        let id = e.id;
        let address = format!("127.0.0.1:{}", e.port);
        let binding = e.kind.profile();
        let page = binding.map_or(Page::Home, Page::Details);
        let socks = matches!(e.kind, EntryKind::Socks { .. });
        let label = match &e.kind {
            EntryKind::Socks { .. } => format!("SOCKS5   ·   {address}"),
            EntryKind::Forward { target, .. } => format!("{address}  →  {target}"),
        };
        let mut r = row()
            .child(icon(if socks { "globe" } else { "cable" }, 17., c.sub))
            .child(title(label, 14., c.ink).flex_1().truncate())
            .child(btn(
                cx,
                c,
                format!("copy-{id}"),
                "copy",
                "地址",
                Style::Link,
                move |s, _, cx| s.copy(address.clone(), cx),
            ));
        if let Some(auth) = v.socks.get(&id) {
            let auth = auth.clone();
            r = r.child(btn(
                cx,
                c,
                format!("pass-{id}"),
                "key-round",
                "复制代理密码",
                Style::Link,
                move |s, _, cx| s.copy(auth.password().into(), cx),
            ));
        }
        let enabled = e.enabled;
        r = r.child(btn(
            cx,
            c,
            format!("switch-{id}"),
            if enabled {
                "toggle-right"
            } else {
                "toggle-left"
            },
            if enabled { "停用" } else { "启用" },
            Style::Normal,
            move |s, _, _| {
                let mut cfg = s.client.view().copy_config();
                if let Some(e) = cfg.entries.iter_mut().find(|x| x.id == id) {
                    if !enabled && cfg.forbid_forward && !socks {
                        s.error = Some("请先在设置中允许 TCP 转发".into());
                        return;
                    }
                    e.enabled = !enabled;
                    s.save(cfg, page);
                }
            },
        ));
        r = r.child(btn(
            cx,
            c,
            format!("edit-{id}"),
            "pencil",
            "",
            Style::Normal,
            move |s, w, cx| s.go(Page::Mapping(binding, Some(id)), w, cx),
        ));
        if !socks {
            r = r.child(btn(
                cx,
                c,
                format!("del-{id}"),
                "trash",
                "移除",
                Style::Danger,
                move |s, _, _| {
                    let mut cfg = s.client.view().copy_config();
                    cfg.entries.retain(|e| e.id != id);
                    s.save(cfg, page);
                },
            ));
        }
        let mut node = col().gap(px(5.)).child(r);
        if let Some(err) = v.ports.get(&e.id) {
            node = node.child(row().child(text(err.to_string(), 13., c.bad)).child(btn(
                cx,
                c,
                format!("retry-{id}"),
                "refresh-cw",
                "重试绑定",
                Style::Normal,
                |s, _, _| s.send(Action::RetryPorts),
            )));
        } else if !enabled {
            node = node.child(text(
                if socks {
                    "当前未启用"
                } else {
                    "当前未启用。启用后，本机其他进程也可通过此端口访问资源。"
                },
                12.,
                c.warn,
            ));
        } else if let Some(auth) = v.socks.get(&id) {
            node = node.child(text(
                format!(
                    "本机代理用户名  {}   ·   按域名分流时，请在应用中选择远程解析（SOCKS5h）。",
                    auth.username()
                ),
                12.,
                c.sub,
            ));
        } else if !socks {
            node = node.child(text(
                "无认证的本机 TCP 映射，同机其他进程也可访问。",
                12.,
                c.warn,
            ));
        }
        if let EntryKind::Forward { profile, target } = &e.kind
            && let Some(state) = v.sessions.get(profile).filter(|s| s.phase == Phase::Ready)
            && let Some(snapshot) = state.snapshot.as_ref()
        {
            let session = state.id;
            let revision = snapshot.revision;
            if !snapshot.allows(target) {
                node = node.child(text("当前授权未覆盖这个目标和端口。", 12., c.bad));
            } else {
                let check = v.checks.get(&id);
                let (description, color) = match check {
                    None => ("仅建立 TCP 连接，不发送业务数据。".into(), c.sub),
                    Some(info) => match info.outcome {
                        None => ("正在通过此 VPN 连接目标…".into(), c.blue),
                        Some(Ok(elapsed)) => (
                            format!(
                                "{} 秒前可达 · {:.1} ms",
                                info.when.elapsed().as_secs(),
                                elapsed.as_secs_f64() * 1000.
                            ),
                            c.good,
                        ),
                        Some(Err(err)) => (
                            format!("{} 秒前失败 · {err}", info.when.elapsed().as_secs()),
                            c.bad,
                        ),
                    },
                };
                let mut check_row = row().child(text(description, 12., color).flex_1());
                if check.is_none_or(|info| info.outcome.is_some()) {
                    check_row = check_row.child(btn(
                        cx,
                        c,
                        format!("check-map-{id}"),
                        "activity",
                        "验证目标 TCP",
                        Style::Link,
                        move |s, _, _| {
                            s.send(Action::CheckMapping {
                                entry: id,
                                session,
                                revision,
                            })
                        },
                    ));
                }
                node = node.child(check_row);
                if let Some(note) = check
                    .and_then(|info| info.outcome?.err())
                    .and_then(certificate::node_note)
                {
                    node = node.child(subtitle(note, c));
                }
            }
        }
        node
    }
    pub(super) fn submit_mapping(
        &mut self,
        profile: Option<Uuid>,
        edit: Option<Uuid>,
        w: &mut Window,
        cx: &mut Ui,
    ) {
        let back = profile.map_or(Page::Home, Page::Details);
        let Some(port) = self.listen_port(0, edit, w, cx) else {
            return;
        };
        let mut cfg = self.client.view().copy_config();
        let mut entry = if let Some(profile) = profile {
            match Target::parse(self.value(1, cx).trim(), None) {
                Ok(target) => Entry::forward(profile, port, target),
                Err(_) => {
                    self.invalid(1, "请输入域名或 IPv4 和端口，例如 db.corp.test:5432", w, cx);
                    return;
                }
            }
        } else {
            let mut entry = Entry::socks(None, port);
            entry.enabled = cfg.entries.iter().any(|e| Some(e.id) == edit && e.enabled);
            entry
        };
        if let Some(id) = edit {
            cfg.entries.retain(|e| e.id != id);
            entry.id = id;
        }
        cfg.entries.push(entry);
        self.save(cfg, back);
    }

    pub(super) fn submit_rule(&mut self, id: Uuid, w: &mut Window, cx: &mut Ui) {
        let pattern = match Pattern::parse(self.value(0, cx).trim()) {
            Ok(v) => v,
            Err(_) => {
                self.invalid(0, "请输入有效的域名、子域名或 IPv4 网段", w, cx);
                return;
            }
        };
        let input = self.value(1, cx);
        let port = if input.trim().is_empty() {
            None
        } else {
            match parse_port(input.trim()) {
                Ok(p) => Some(p),
                Err(_) => {
                    self.invalid(1, "请输入 1–65535 之间的整数端口，或留空", w, cx);
                    return;
                }
            }
        };
        let rule = Rule {
            id: self.editing_rule.unwrap_or_else(Uuid::new_v4),
            profile: id,
            kind: self.rule_kind,
            port,
            pattern,
        };
        if rule.kind == RuleKind::Manual && !rule.manual_resource().is_some_and(|r| r.manual()) {
            self.invalid(
                0,
                "请输入具体的内网 IPv4 或网段，例如 10.0.0.0/24。域名请使用「域名或 IP 绑定」。",
                w,
                cx,
            );
            return;
        }
        let view = self.client.view();
        let mut cfg = view.copy_config();
        if let Some(key) = self.editing_rule {
            if !cfg.rules.iter().any(|r| r.id == key && r.profile == id) {
                self.error = Some("路由已移除，请返回 VPN 详情。".into());
                return;
            }
            cfg.rules.retain(|r| r.id != key);
        }
        if cfg.rules.iter().any(|r| {
            r.profile == id && r.pattern == rule.pattern && r.port == port && r.kind == rule.kind
        }) {
            self.invalid(0, "已存在相同规则，请修改目标或端口", w, cx);
            return;
        }
        cfg.rules.push(rule);
        match self.queue_save(view.version, cfg, Page::Details(id)) {
            Ok(()) => {}
            Err(Fault::RouteAmbiguous) => {
                self.invalid(0, "其他 VPN 已绑定该目标，请修改目标或端口", w, cx)
            }
            Err(err) => self.error = Some(err.to_string()),
        }
    }

    pub(super) fn submit_diagnose(&mut self, w: &mut Window, cx: &mut Ui) {
        self.path_check = None;
        match Target::parse(self.value(0, cx).trim(), None) {
            Ok(t) => self.diagnostic = Some(t),
            Err(_) => {
                self.invalid(0, "请输入域名或 IPv4 和端口，例如 db.corp.test:5432", w, cx);
                self.diagnostic = None;
            }
        }
    }

    pub(super) fn mapping(
        &self,
        profile: Option<Uuid>,
        edit: Option<Uuid>,
        v: &View,
        c: Colors,
        cx: &mut Ui,
    ) -> Div {
        let back = profile.map_or(Page::Home, Page::Details);
        let mut content = col().child(self.input("本机监听端口", &self.fields[0], c));
        if profile.is_some() {
            content = content
                .child(self.input("目标地址与端口", &self.fields[1], c))
                .child(text(
                    if v.config.forbid_forward {
                        "已在设置中禁用 TCP 转发，保存后仍将保持关闭。"
                    } else {
                        "保存后默认关闭，需要单独启用。固定映射没有本机认证，同机其他进程也能访问。"
                    },
                    13.,
                    c.warn,
                ));
        } else {
            content = content.child(subtitle(
                format!(
                    "默认从 {} 开始，端口被占用时自动加 1。修改端口会保留当前的启停状态。",
                    pagalink_core::DEFAULT_UNIFIED_PORT
                ),
                c,
            ));
        }
        components::sheet_frame(
            if profile.is_some() {
                "配置 TCP 映射"
            } else {
                "配置本机代理"
            },
            "仅监听 127.0.0.1，不会替换系统代理。",
            c.cyan,
            c,
            col()
                .when_some(profile.filter(|_| edit.is_none()), |panel, id| {
                    panel.child(row().child(btn(
                        cx,
                        c,
                        "back-rule",
                        "route",
                        "改为添加域名或 IP 路由",
                        Style::Link,
                        move |s, w, cx| s.go(Page::Rule(id), w, cx),
                    )))
                })
                .child(content.child(form_actions(
                    cx,
                    c,
                    back,
                    "back-map",
                    ("save-map", "check", "保存"),
                    move |s, w, cx| s.submit_mapping(profile, edit, w, cx),
                ))),
        )
    }

    fn tunnel_card(&self, v: &View, c: Colors, cx: &mut Ui) -> Div {
        use pagalink_tun::{ServiceAction, ServiceState, Status};
        let enabled = v.config.tunnel_enabled;
        let ready = v.service == ServiceState::Ready;
        let fallback = matches!(v.tun, Status::Fallback(_));
        let full = v.config.tunnel_all && !fallback;
        let (message, color) = match v.tun {
            Status::Off if enabled && !ready => ("等待组件就绪", c.warn),
            Status::Off if enabled => ("启动中", c.warn),
            Status::Off => ("未启用", c.muted),
            Status::Authorizing => ("启动中", c.warn),
            Status::Recovering => ("恢复中", c.warn),
            Status::Running | Status::Full => ("已启用", c.good),
            Status::Fallback(_) => ("已回退", c.warn),
            Status::Failed(_) => ("启动失败", c.bad),
        };
        let border_color = match v.tun {
            Status::Running | Status::Full => c.edge(c.good),
            Status::Fallback(_) | Status::Authorizing | Status::Recovering => c.edge(c.warn),
            Status::Failed(_) => c.edge(c.bad),
            Status::Off => c.line,
        };
        let failed = matches!(v.tun, Status::Failed(_));
        let install_in_header = !(ready || enabled)
            && !v.temporary
            && !v.service.busy()
            && !failed
            && matches!(v.service, ServiceState::Missing | ServiceState::Update);
        let mut head = row().w_full().gap(px(8.)).justify_between().child(
            row()
                .flex_1()
                .min_w_0()
                .gap(px(6.))
                .child(icon("network", 14., color))
                .child(title("虚拟网卡", 13.5, c.ink).flex_none())
                .child(state_chip(message, color, c)),
        );
        if ready || enabled {
            head = head.child(btn(
                cx,
                c,
                "toggle-tunnel",
                "power",
                if enabled { "停用" } else { "启用" },
                if enabled {
                    Style::Normal
                } else {
                    Style::Primary
                },
                |s, _, _| {
                    let mut cfg = s.client.view().copy_config();
                    cfg.tunnel_enabled = !cfg.tunnel_enabled;
                    s.save(cfg, Page::Home);
                },
            ));
        } else if install_in_header {
            let label = match v.service {
                ServiceState::Missing => "安装组件",
                _ => "更新组件",
            };
            head = head.child(btn(
                cx,
                c,
                "install-service",
                "plus",
                label,
                Style::Primary,
                |s, _, _| s.send(Action::TunnelService(ServiceAction::Install)),
            ));
        }
        let mut body = col()
            .flex_1()
            .px(px(14.))
            .py(px(12.))
            .gap(px(8.))
            .justify_between()
            .child(head)
            .child(
                row()
                    .w_full()
                    .child(self.capture_modes(full, fallback, c, cx)),
            );
        let (description, color) = match v.service {
            ServiceState::Checking => ("正在检查网卡组件…", c.sub),
            ServiceState::Missing => ("首次使用需手动安装组件，安装后启停无需再次授权。", c.sub),
            ServiceState::Update => ("网卡组件与当前版本或用户不匹配，请手动更新。", c.warn),
            ServiceState::Installing => ("正在安装网卡组件，请确认系统授权。", c.warn),
            ServiceState::Removing => ("正在卸载网卡组件，请确认系统授权。", c.warn),
            ServiceState::Ready if full => {
                ("接管全部 TCP/UDP 流量，非 VPN 连接沿用原出口。", c.sub)
            }
            ServiceState::Ready => ("仅接管 VPN 路由和域名，普通外网沿用原网络。", c.sub),
            ServiceState::Unavailable => (
                "请从完整的 PagaLink.app 启动，检查网卡组件与应用签名。",
                c.warn,
            ),
        };
        let mut footer = row()
            .w_full()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap(px(6.))
            .child(text(description, 11.5, color).flex_1().min_w_0());
        if failed {
            footer = footer.child(btn(
                cx,
                c,
                "retry-tunnel",
                "refresh-cw",
                "重试",
                Style::Link,
                |s, _, _| s.send(Action::RetryTunnel),
            ));
        }
        if !v.temporary && !v.service.busy() {
            if !install_in_header
                && (matches!(v.service, ServiceState::Missing | ServiceState::Update) || failed)
            {
                let label = match (v.service, enabled) {
                    (ServiceState::Missing, true) => "安装并启用",
                    (ServiceState::Missing, false) => "安装组件",
                    (_, true) => "更新并启用",
                    _ => "更新组件",
                };
                footer = footer.child(btn(
                    cx,
                    c,
                    "install-service",
                    "plus",
                    label,
                    if failed { Style::Link } else { Style::Primary },
                    |s, _, _| s.send(Action::TunnelService(ServiceAction::Install)),
                ));
            }
            if !enabled && matches!(v.service, ServiceState::Ready | ServiceState::Update) {
                footer = footer.child(btn(
                    cx,
                    c,
                    "remove-service",
                    "trash",
                    "卸载组件",
                    Style::Link,
                    |s, _, _| s.send(Action::TunnelService(ServiceAction::Remove)),
                ));
            }
            if v.service == ServiceState::Unavailable {
                footer = footer.child(btn(
                    cx,
                    c,
                    "inspect-service",
                    "refresh-cw",
                    "重新检查",
                    Style::Link,
                    |s, _, _| s.send(Action::TunnelService(ServiceAction::Check)),
                ));
            }
        }
        body = body.child(footer);
        match v.tun {
            Status::Failed(err) => body = body.child(text(err, 11.5, c.bad)),
            Status::Fallback(err) => body = body.child(text(err, 11.5, c.warn)),
            _ => {}
        }
        col()
            .w_full()
            .h_full()
            .gap_0()
            .rounded(px(12.))
            .bg(rgb(c.card))
            .border_1()
            .border_color(rgb(border_color))
            .shadow(c.card_shadow())
            .child(body)
    }

    fn capture_modes(&self, full: bool, fallback: bool, c: Colors, cx: &mut Ui) -> Div {
        segments_fill(
            c,
            cx,
            full,
            &[
                (false, "tun-split", "仅 VPN 流量"),
                (
                    true,
                    "tun-all",
                    if fallback {
                        "重试全部流量"
                    } else {
                        "全部流量"
                    },
                ),
            ],
            move |s, all| {
                let mut cfg = s.client.view().copy_config();
                if cfg.tunnel_all != all {
                    cfg.tunnel_all = all;
                    s.save(cfg, Page::Home);
                } else if all && fallback {
                    s.send(Action::RetryTunnel);
                }
            },
        )
    }

    pub(super) fn socks_card(&self, v: &View, c: Colors, cx: &mut Ui) -> Div {
        let Some(e) = v.config.entries.iter().find(|e| e.kind.profile().is_none()) else {
            let head = row()
                .w_full()
                .gap(px(8.))
                .justify_between()
                .child(
                    row()
                        .flex_1()
                        .min_w_0()
                        .gap(px(6.))
                        .child(icon("globe", 14., c.warn))
                        .child(title("本机代理", 13.5, c.ink).flex_none())
                        .child(state_chip("未配置", c.warn, c)),
                )
                .child(btn(
                    cx,
                    c,
                    "global",
                    "plus",
                    "配置本机代理",
                    Style::Primary,
                    |s, w, cx| s.go(Page::Mapping(None, None), w, cx),
                ));
            return col()
                .w_full()
                .h_full()
                .gap_0()
                .rounded(px(12.))
                .bg(rgb(c.card))
                .border_1()
                .border_color(rgb(c.edge(c.warn)))
                .shadow(c.card_shadow())
                .child(
                    col()
                        .flex_1()
                        .px(px(14.))
                        .py(px(12.))
                        .gap(px(8.))
                        .justify_between()
                        .child(head)
                        .child(text(
                            "默认端口范围不可用，请手动指定回环监听端口。",
                            11.5,
                            c.sub,
                        )),
                );
        };
        let id = e.id;
        let enabled = e.enabled;
        let address = format!("127.0.0.1:{}", e.port);
        let port_err = v.ports.get(&id);
        let (status_label, color, border_color) = if port_err.is_some() {
            ("绑定失败", c.bad, c.edge(c.bad))
        } else if enabled {
            ("已启用", c.good, c.edge(c.good))
        } else {
            ("未启用", c.muted, c.line)
        };
        let head = row()
            .w_full()
            .gap(px(8.))
            .justify_between()
            .child(
                row()
                    .flex_1()
                    .min_w_0()
                    .gap(px(6.))
                    .child(icon("globe", 14., color))
                    .child(title("本机代理", 13.5, c.ink).flex_none())
                    .child(state_chip(status_label, color, c)),
            )
            .child(btn(
                cx,
                c,
                format!("switch-{id}"),
                "power",
                if enabled { "停用" } else { "启用" },
                if enabled {
                    Style::Normal
                } else {
                    Style::Primary
                },
                move |s, _, _| {
                    let mut cfg = s.client.view().copy_config();
                    if let Some(entry) = cfg.entries.iter_mut().find(|x| x.id == id) {
                        entry.enabled = !enabled;
                        s.save(cfg, Page::Home);
                    }
                },
            ));
        let copy_addr = address.clone();
        let mut endpoint = row()
            .w_full()
            .max_w(px(360.))
            .h(px(34.))
            .px(px(10.))
            .gap(px(6.))
            .rounded(px(9.))
            .bg(rgb(c.base))
            .border_1()
            .border_color(rgb(c.line))
            .child(
                text(address, 12.5, c.ink)
                    .font_family(mono_font())
                    .flex_1()
                    .min_w_0()
                    .truncate(),
            )
            .child(btn(
                cx,
                c,
                format!("copy-{id}"),
                "copy",
                "",
                Style::Link,
                move |s, _, cx| s.copy(copy_addr.clone(), cx),
            ));
        if let Some(auth) = v.socks.get(&id) {
            let auth = auth.clone();
            endpoint = endpoint.child(btn(
                cx,
                c,
                format!("pass-{id}"),
                "key-round",
                "密码",
                Style::Link,
                move |s, _, cx| s.copy(auth.password().into(), cx),
            ));
        }
        endpoint = endpoint.child(btn(
            cx,
            c,
            format!("edit-{id}"),
            "pencil",
            "",
            Style::Link,
            move |s, w, cx| s.go(Page::Mapping(None, Some(id)), w, cx),
        ));
        let mut footer = row()
            .w_full()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap(px(6.));
        if let Some(err) = port_err {
            footer = footer
                .child(text(err.to_string(), 11.5, c.bad).flex_1().min_w_0())
                .child(btn(
                    cx,
                    c,
                    format!("retry-{id}"),
                    "refresh-cw",
                    "重试绑定",
                    Style::Link,
                    |s, _, _| s.send(Action::RetryPorts),
                ));
        } else if !enabled {
            footer = footer.child(
                text("按需启用回环 SOCKS5h 入口，仅监听 127.0.0.1。", 11.5, c.sub)
                    .flex_1()
                    .min_w_0(),
            );
        } else if let Some(auth) = v.socks.get(&id) {
            footer = footer.child(
                text(
                    format!("用户 {} · 域名分流请选 SOCKS5h。", auth.username()),
                    11.5,
                    c.sub,
                )
                .flex_1()
                .min_w_0(),
            );
        } else {
            footer = footer.child(
                text("正在启动本机 SOCKS5 入口…", 11.5, c.sub)
                    .flex_1()
                    .min_w_0(),
            );
        }
        col()
            .w_full()
            .h_full()
            .gap_0()
            .rounded(px(12.))
            .bg(rgb(c.card))
            .border_1()
            .border_color(rgb(border_color))
            .shadow(c.card_shadow())
            .child(
                col()
                    .flex_1()
                    .px(px(14.))
                    .py(px(12.))
                    .gap(px(8.))
                    .justify_between()
                    .child(head)
                    .child(endpoint)
                    .child(footer),
            )
    }

    pub(super) fn global_entry(&self, v: &View, c: Colors, cx: &mut Ui) -> Div {
        if cfg!(target_os = "macos") {
            self.tunnel_card(v, c, cx)
        } else {
            self.socks_card(v, c, cx)
        }
    }

    pub(super) fn pinned_rule(&self, rule: &Rule, c: Colors, cx: &mut Ui) -> Div {
        let id = rule.profile;
        let key = rule.id;
        let kind = rule.kind;
        let label = match kind {
            RuleKind::Explicit if rule.pattern.interval().is_none() => "手动 DNS",
            RuleKind::Explicit => "显式绑定",
            RuleKind::Confirmed => "已确认归属",
            RuleKind::Manual => "手动 IP",
            RuleKind::Preferred { .. } => "首选 VPN",
        };
        let ports = match (rule.port, kind) {
            (Some(first), RuleKind::Preferred { last }) if first != last => {
                format!("{first}–{last}")
            }
            (Some(port), _) => port.to_string(),
            (None, _) => "*".into(),
        };
        let mut item = row().child(badge(label, c.blue, c.tint)).child(
            text(format!("{}   ·   TCP {ports}", rule.pattern), 14., c.ink)
                .min_w_0()
                .flex_1()
                .truncate(),
        );
        if !matches!(kind, RuleKind::Preferred { .. }) {
            let pattern = rule.pattern.to_string();
            let port = rule.port.map(|p| p.to_string()).unwrap_or_default();
            item = item.child(btn(
                cx,
                c,
                format!("edit-rule-{key}"),
                "pencil",
                "编辑",
                Style::Normal,
                move |s, w, cx| {
                    s.go(Page::Rule(id), w, cx);
                    s.rule_kind = kind;
                    s.editing_rule = Some(key);
                    s.fields[0].update(cx, |t, cx| t.set_value(pattern.clone(), w, cx));
                    s.fields[1].update(cx, |t, cx| t.set_value(port.clone(), w, cx));
                },
            ));
        }
        item.child(btn(
            cx,
            c,
            format!("delete{key}"),
            "trash",
            "移除",
            Style::Danger,
            move |s, _, _| {
                let mut cfg = s.client.view().copy_config();
                cfg.rules.retain(|r| r.id != key || r.profile != id);
                s.save(cfg, Page::Details(id));
            },
        ))
    }

    pub(super) fn rule(&self, id: Uuid, v: &View, c: Colors, cx: &mut Ui) -> Div {
        let profile = v.profile(id);
        let alias = profile.map_or("", |p| &p.alias);
        let protocol = profile.map(|p| p.protocol);
        let manual_ip = protocol.is_some_and(|p| p.plugin().capabilities.manual_ip);
        let mut kinds = row().flex_wrap();
        for (flag, name) in [
            (RuleKind::Explicit, "域名或 IP 绑定"),
            (RuleKind::Confirmed, "已确认归属"),
            (RuleKind::Manual, "手动 IP 路由"),
        ] {
            if !manual_ip && flag == RuleKind::Manual {
                continue;
            }
            kinds = kinds.child(btn(
                cx,
                c,
                name,
                "",
                name,
                if self.rule_kind == flag {
                    Style::On
                } else {
                    Style::Normal
                },
                move |s, _, _| {
                    s.rule_kind = flag;
                    s.field_error = None;
                },
            ));
        }
        if self.editing_rule.is_none() {
            kinds = kinds.child(btn(
                cx,
                c,
                "forward",
                "cable",
                "TCP 映射",
                Style::Normal,
                move |s, w, cx| s.go(Page::Mapping(Some(id), None), w, cx),
            ));
        }
        components::sheet_frame(
            if self.editing_rule.is_some() {
                "编辑路由"
            } else {
                "添加路由"
            },
            format!("目标 VPN   ·   {alias}"),
            c.cyan,
            c,
            col()
                .gap(px(14.))
                .child(kinds)
                .child(subtitle(
                    match self.rule_kind {
                        RuleKind::Confirmed => "其他 VPN 也确认拥有该目标时，会提示冲突。",
                        RuleKind::Manual if protocol == Some(Protocol::PagaGateway) => "填写远端客户端允许的 IPv4 或网段。建议同时指定允许访问的端口。",
                        RuleKind::Manual => "仅在网关未下发 TCP 资源或可用网段时生效。请填写已获准的 IPv4 或网段。",
                        _ if protocol == Some(Protocol::Tailscale) => "只绑定已发布的节点名、节点 IP 或获准子网。此规则不会为设备新增访问权限。",
                        _ if protocol == Some(Protocol::PagaGateway) => "域名交给远端客户端解析并核对允许列表。添加新 IP 时请选择「手动 IP 路由」。",
                        _ if manual_ip => "域名和 *.corp.test 由此 VPN 解析。绑定 IP 时需已有可用路由，网关未下发网段时请选择「手动 IP 路由」。",
                        _ => "aTrust 已发布的域名由授权节点处理。其他域名需网关提供可用的内网 DNS，并授权解析后的 IP 和端口。",
                    },
                    c,
                ))
                .child(self.input(if self.rule_kind == RuleKind::Manual {"IPv4 地址或网段"} else {"域名、子域名或 IPv4 网段"}, &self.fields[0], c))
                .child(self.input("限定 TCP 端口（可选）", &self.fields[1], c))
                .child(subtitle(
                    "规则只决定归属。实际访问仍需通过所选 VPN 的资源授权。",
                    c,
                ))
                .child(form_actions(
                    cx, c, Page::Details(id), "cancel-rule", ("save-rule", "check", "保存规则"),
                    move |s, w, cx| s.submit_rule(id, w, cx),
                )),
        )
    }

    pub(super) fn diagnose(&mut self, v: &View, c: Colors, cx: &mut Ui) -> Div {
        let profiles = v
            .config
            .profiles
            .iter()
            .map(|p| (Some(p.id), format!("pick{}", p.id), p.alias.clone()));
        let scopes = std::iter::once((None, "auto".into(), "统一路由".into())).chain(profiles);
        let options = row().flex_wrap().children(scopes.map(|(bound, id, label)| {
            let style = if self.bound == bound {
                Style::On
            } else {
                Style::Normal
            };
            btn(cx, c, id, "", label, style, move |s, _, _| {
                s.bound = bound;
                s.path_check = None;
            })
        }));
        let mut panel = col()
            .child(header(
                "路由诊断",
                "「检查路径」只查本机规则。点击「验证目标 TCP」才会通过选中的 VPN 尝试连接。",
                c,
            ))
            .child(
                card(c)
                    .gap(px(15.))
                    .child(title("诊断范围", 14., c.ink))
                    .child(options)
                    .child(
                        row()
                            .items_end()
                            .child(self.input("目标地址", &self.fields[0], c))
                            .child(btn(
                                cx,
                                c,
                                "diagnose",
                                "activity",
                                "检查路径",
                                Style::Primary,
                                |s, w, cx| s.submit_diagnose(w, cx),
                            )),
                    ),
            );
        if let Some(target) = self.diagnostic.clone() {
            if Target::parse(self.value(0, cx).trim(), None).as_ref() != Ok(&target) {
                self.path_check = None;
                return panel;
            }
            let d = self.client.engine.diagnose(self.bound, &target);
            let owners = |ids: &[Uuid]| {
                let names = v
                    .config
                    .profiles
                    .iter()
                    .filter(|p| ids.contains(&p.id))
                    .map(|p| p.alias.as_str())
                    .collect::<Vec<_>>();
                if names.is_empty() {
                    "无".to_string()
                } else {
                    names.join("、")
                }
            };
            let kind = match d.decision.source {
                Some(Source::Dedicated) => "指定 VPN",
                Some(Source::Explicit) => "显式绑定",
                Some(Source::Confirmed) => "已确认归属",
                Some(Source::Automatic) => "在线 VPN 路由",
                Some(Source::Preferred) => "首选 VPN",
                Some(Source::LocalNetwork) => "局域网直连",
                None => "无匹配规则",
            };
            let route = d.decision.owner().ok();
            let ip = target.host.parse::<std::net::Ipv4Addr>().is_ok();
            let local = d.decision.source == Some(Source::LocalNetwork);
            let owner = if local {
                "本地物理网络".to_string()
            } else {
                owners(&d.decision.owners)
            };
            let policy = match d.authorization {
                Ok(rev) if !ip => {
                    format!("{owner}  ·  资源版本 {rev} 匹配域名，连接时校验解析结果和端口。")
                }
                Ok(rev) => format!("{owner}  ·  资源版本 {rev} 已授权，实际连接仍需网关复核。"),
                Err(_) if local => "当前局域网与 Tailscale 子网重叠，普通访问保留本地直连。可指定 VPN 检查远端同址服务。".into(),
                Err(e) => e.to_string(),
            };
            let ok_path = local || d.authorization.is_ok();
            let mut result_body = col()
                .p(px(18.))
                .gap(px(12.))
                .child(
                    row()
                        .child(title("路由路径追踪", 15., c.ink))
                        .child(
                            badge(target.to_string(), c.cyan, c.soft(c.cyan))
                                .font_family(mono_font()),
                        )
                        .child(div().flex_1())
                        .child(state_chip(
                            if ok_path {
                                "路径有效"
                            } else {
                                "不可达 / 需处理"
                            },
                            if ok_path { c.good } else { c.bad },
                            c,
                        )),
                )
                .child(
                    row()
                        .p(px(10.))
                        .rounded(px(8.))
                        .bg(rgb(c.soft(if ok_path { c.good } else { c.bad })))
                        .border_1()
                        .border_color(rgb(c.edge(if ok_path { c.good } else { c.bad })))
                        .child(icon(
                            if ok_path {
                                "shield-check"
                            } else {
                                "circle-alert"
                            },
                            15.,
                            if ok_path { c.good } else { c.bad },
                        ))
                        .child(text(policy, 13., if ok_path { c.good } else { c.bad }).flex_1()),
                );
            if let (Some(session), Ok(revision)) = (
                route.and_then(|id| v.sessions.get(&id)).map(|s| s.id),
                d.authorization,
            ) {
                result_body = result_body
                    .child(self.tcp_diagnosis(target, session, revision, d.recent_tcp, c, cx))
                    .child(line(c));
            } else {
                self.path_check = None;
            }
            let mut trace_grid = row().gap(px(8.)).flex_wrap();
            for (name, value, accent) in [
                ("01 选路依据", kind.to_string(), c.cyan),
                ("02 目标归属", owner, c.blue),
                ("03 在线资源匹配", owners(&d.advertised_by), c.violet),
                (
                    "04 域名解析",
                    if ip {
                        "使用传入的 IP".to_string()
                    } else if let Some(id) = route {
                        format!("仅由 {} 的通道处理", owners(&[id]))
                    } else {
                        "不发起解析".to_string()
                    },
                    if ok_path { c.good } else { c.muted },
                ),
            ] {
                trace_grid = trace_grid.child(
                    col()
                        .flex_1()
                        .min_w(px(150.))
                        .gap(px(4.))
                        .p(px(10.))
                        .rounded(px(8.))
                        .bg(rgb(c.surface_alt))
                        .border_1()
                        .border_color(rgb(c.line))
                        .child(text(name, 11., accent).font_family(mono_font()))
                        .child(title(value, 13., c.ink).truncate()),
                );
            }
            result_body = result_body.child(trace_grid);
            for r in v
                .config
                .rules
                .iter()
                .filter(|r| d.decision.rules.contains(&r.id))
            {
                result_body = result_body.child(
                    subtitle(
                        format!(
                            "命中规则 {}  ·  TCP {}",
                            r.pattern,
                            r.port.map_or_else(|| "*".into(), |p| p.to_string())
                        ),
                        c,
                    )
                    .font_family(mono_font()),
                );
            }
            let result = card(c)
                .border_color(rgb(c.edge(if ok_path { c.good } else { c.bad })))
                .p_0()
                .gap_0()
                .child(result_body.child(row().child(btn(
                    cx,
                    c,
                    "configure",
                    "route",
                    "管理归属规则",
                    Style::Link,
                    |s, w, cx| s.go(Page::Rules, w, cx),
                ))));
            panel = panel.child(result);
        }
        panel
    }

    fn tcp_diagnosis(
        &mut self,
        target: Target,
        session: SessionId,
        revision: u64,
        recent_tcp: Option<pagalink_core::TcpAttempt>,
        c: Colors,
        cx: &mut Ui,
    ) -> Div {
        let mut tcp = col().gap(px(8.));
        let recent_failure = recent_tcp.and_then(|attempt| attempt.result.err());
        let source = if self.bound.is_none() {
            "统一路由"
        } else {
            "指定 VPN"
        };
        if let Some(attempt) = recent_tcp {
            let (message, color) = match attempt.result {
                Ok(()) => ("已建立 TCP 连接".to_string(), c.good),
                Err(error) => (error.to_string(), c.bad),
            };
            tcp = tcp.child(text(
                format!(
                    "{source}  ·  {} 秒前  ·  {} ms  ·  {message}",
                    attempt.when.elapsed().as_secs(),
                    attempt.elapsed.as_millis()
                ),
                13.,
                color,
            ));
            if let Some(note) = recent_failure.and_then(certificate::node_note) {
                tcp = tcp.child(subtitle(note, c));
            }
        } else {
            tcp = tcp.child(subtitle(
                format!("本次会话暂无{source}访问此目标的记录。"),
                c,
            ));
        }
        if let Some(q) = self.path_check.as_mut() {
            // A routine publication can arrive while the user is reviewing a
            // node. Keep the pending receiver alive only for the same session.
            // The controller rechecks the current owner and grants on approval.
            if q.session != session
                || (q.revision != revision
                    && (q.result.is_some() || !q.pending.is_empty() || q.pending.is_closed()))
            {
                self.path_check = None;
            } else {
                q.revision = revision;
            }
        }
        if let Some(q) = self.path_check.as_mut() {
            if q.result.is_none() {
                q.result = poll_reply(&q.pending);
            }
            let (message, color) = match q.result {
                None => ("正在通过 VPN 验证目标 TCP…".to_string(), c.blue),
                Some(Ok(elapsed)) => (
                    format!(
                        "手动验证成功  ·  已建立 TCP 连接  ·  {} ms",
                        elapsed.as_millis()
                    ),
                    c.good,
                ),
                Some(Err(error)) => (format!("手动验证失败  ·  {error}"), c.bad),
            };
            tcp = tcp.child(text(message, 13., color));
            if let Some(Err(error)) = q.result
                && Some(error) != recent_failure
                && let Some(note) = certificate::node_note(error)
            {
                tcp = tcp.child(subtitle(note, c));
            }
        }
        let checking = self.path_check.as_ref().is_some_and(|q| q.result.is_none());
        let bound = self.bound;
        let verify = btn(
            cx,
            c,
            "check-path-tcp",
            "activity",
            if checking {
                "取消验证"
            } else {
                "验证目标 TCP"
            },
            Style::Normal,
            move |s, w, cx| {
                if checking {
                    s.path_check = None;
                    return;
                }
                if s.bound != bound
                    || Target::parse(s.value(0, cx).trim(), None).as_ref() != Ok(&target)
                {
                    s.invalid(0, "目标已更改，请重新检查路径", w, cx);
                    return;
                }
                let (pending, result) = s.request(|reply| Action::CheckPath {
                    bound,
                    session,
                    revision,
                    target: target.clone(),
                    reply,
                });
                s.path_check = Some(PathCheck {
                    session,
                    revision,
                    pending,
                    result,
                });
            },
        );
        tcp.child(
            row()
                .child(subtitle("仅连接目标端口，不发送网页请求。", c).flex_1())
                .child(verify),
        )
    }
}
