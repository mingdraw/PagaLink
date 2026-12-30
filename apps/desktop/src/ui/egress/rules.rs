use super::*;
use std::collections::HashMap;

const ROWS: usize = 8;

#[derive(Default)]
pub(super) struct Draft {
    version: u64,
    from_catalog: bool,
    keyword: bool,
    transport: Option<Transport>,
    action: Option<EgressAction>,
    enabled: bool,
}

#[derive(Clone, Copy)]
enum Edit {
    Up,
    Down,
    Toggle,
    Delete,
}

impl Dashboard {
    pub(super) fn start_egress_rule(
        &mut self,
        id: Option<Uuid>,
        previous: Page,
        v: &View,
        w: &mut Window,
        cx: &mut Ui,
    ) {
        let old = v.config.egress.rules.iter().find(|r| Some(r.id) == id);
        self.egress.draft = Draft {
            version: v.version,
            from_catalog: previous == Page::Rules,
            keyword: old.is_some_and(|r| matches!(r.matcher, EgressMatcher::Keyword(_))),
            transport: old.and_then(|r| r.transport),
            action: old.map(|r| r.action),
            enabled: old.is_none_or(|r| r.enabled),
        };
        let value = old.map(|r| r.matcher.to_string()).unwrap_or_default();
        let port = old
            .and_then(|r| r.port)
            .map(|p| p.to_string())
            .unwrap_or_default();
        self.fields.push(field(
            w,
            cx,
            "域名、*.example.com、IPv4 或 IPv6 网段",
            &value,
            false,
        ));
        self.fields
            .push(field(w, cx, "留空匹配所有端口", &port, false));
        self.bind_form(w, cx, move |s, w, cx| s.submit_egress_rule(id, w, cx));
    }
    fn exit_rule_parent(&self) -> Page {
        if self.egress.draft.from_catalog {
            Page::Rules
        } else {
            Page::Egress
        }
    }

    fn submit_egress_rule(&mut self, id: Option<Uuid>, w: &mut Window, cx: &mut Ui) {
        let v = self.client.view();
        let draft = &self.egress.draft;
        if v.version != draft.version {
            self.error = Some(Fault::Stale.to_string());
            return;
        }
        let Ok(matcher) = EgressMatcher::parse(&self.value(0, cx), draft.keyword) else {
            self.invalid(
                0,
                if draft.keyword {
                    "请填写有效的域名关键词"
                } else {
                    "请填写域名、*.子域名、IPv4 或 IPv6 地址或网段"
                },
                w,
                cx,
            );
            return;
        };
        let port = self.value(1, cx);
        let port = if port.trim().is_empty() {
            None
        } else if let Ok(p @ 1..) = port.trim().parse::<u16>() {
            Some(p)
        } else {
            self.invalid(1, "端口应为 1 到 65535 之间的整数", w, cx);
            return;
        };
        let mut config = v.copy_config();
        let rules = &mut config.egress.rules;
        let new = EgressRule {
            id: id.unwrap_or_else(Uuid::new_v4),
            enabled: draft.enabled,
            matcher,
            port,
            transport: draft.transport,
            action: draft.action.unwrap_or(EgressAction::DefaultProxy),
        };
        if let Some(id) = id {
            let Some(old) = rules.iter_mut().find(|r| r.id == id) else {
                self.error = Some(Fault::Stale.to_string());
                return;
            };
            *old = new;
        } else {
            if rules.len() >= MAX_EGRESS_RULES {
                self.error = Some(format!("最多保存 {MAX_EGRESS_RULES} 条出口规则"));
                return;
            }
            self.egress.query.clear();
            self.egress.page = rules.len() / ROWS;
            rules.push(new);
        }
        self.save_at(v.version, config, self.exit_rule_parent());
    }

    pub(in crate::ui) fn egress_form(
        &self,
        id: Option<Uuid>,
        v: &View,
        c: Colors,
        cx: &mut Ui,
    ) -> Div {
        let draft = &self.egress.draft;
        let action = draft.action.unwrap_or(EgressAction::DefaultProxy);
        let mut choices = row().flex_wrap().gap(px(6.));
        for (i, (choice, name)) in [
            (EgressAction::DefaultProxy, "默认代理组"),
            (EgressAction::Direct, "直连"),
            (EgressAction::Reject, "拒绝"),
            (EgressAction::RejectDrop, "丢弃"),
        ]
        .into_iter()
        .chain(
            v.config
                .egress
                .groups
                .iter()
                .map(|g| (EgressAction::Group(g.id), g.name.as_str())),
        )
        .enumerate()
        {
            choices = choices.child(btn(
                cx,
                c,
                format!("exit-action-{i}"),
                "",
                name.to_owned(),
                if action == choice {
                    Style::On
                } else {
                    Style::Normal
                },
                move |s, _, _| s.egress.draft.action = Some(choice),
            ));
        }
        let mut form = card(c)
            .child(
                row()
                    .child(title("匹配方式", 13., c.ink))
                    .child(segments(
                        c,
                        cx,
                        draft.keyword,
                        &[
                            (false, "exit-match-address", "域名或 IP"),
                            (true, "exit-match-keyword", "域名关键词"),
                        ],
                        |s, b| s.egress.draft.keyword = b,
                    ))
                    .child(div().flex_1())
                    .child(btn(
                        cx,
                        c,
                        "exit-rule-enabled",
                        if draft.enabled {
                            "square-check"
                        } else {
                            "square"
                        },
                        "启用规则",
                        Style::Normal,
                        |s, _, _| s.egress.draft.enabled = !s.egress.draft.enabled,
                    )),
            )
            .child(self.input(
                if draft.keyword {
                    "域名关键词"
                } else {
                    "域名、IP 地址或网段"
                },
                &self.fields[0],
                c,
            ))
            .child(subtitle(
                if draft.keyword {
                    "仅匹配包含该关键词的域名。"
                } else {
                    "*.example.com 只匹配子域名。支持 192.0.2.0/24 和 2001:db8::/32。"
                },
                c,
            ))
            .child(row().child(title("传输协议", 13., c.ink)).child(segments(
                c,
                cx,
                draft.transport,
                &[
                    (None, "exit-transport-all", "全部"),
                    (Some(Transport::Tcp), "exit-transport-tcp", "TCP"),
                    (Some(Transport::Udp), "exit-transport-udp", "UDP"),
                ],
                |s, t| s.egress.draft.transport = t,
            )))
            .child(self.input("目标端口（可选）", &self.fields[1], c))
            .child(line(c))
            .child(title("命中后执行", 13., c.ink))
            .child(choices);
        let hint = match action {
            EgressAction::DefaultProxy => {
                "使用当前订阅的默认代理组。未指定时使用首个可选策略组或 GLOBAL。"
            }
            EgressAction::Group(_) => "每个订阅可映射到不同策略组。缺少映射时拒绝连接。",
            EgressAction::Direct => "直接使用物理网络出口。",
            EgressAction::Reject => "按 REJECT 策略拒绝连接。",
            EgressAction::RejectDrop => "按 REJECT-DROP 策略丢弃请求。",
        };
        form = form.child(subtitle(hint, c)).child(
            cancel_row(cx, c, "exit-rule-cancel", self.exit_rule_parent()).child(btn(
                cx,
                c,
                "exit-rule-save",
                "check",
                "保存规则",
                if self.pending.is_none() {
                    Style::Primary
                } else {
                    Style::Disabled
                },
                move |s, w, cx| s.submit_egress_rule(id, w, cx),
            )),
        );
        col()
            .child(header(
                if id.is_some() {
                    "编辑出口规则"
                } else {
                    "添加出口规则"
                },
                "仅处理未归属企业 VPN 的流量。所有订阅共用本表，规则模式按顺序匹配。",
                c,
            ))
            .child(form)
    }

    pub(super) fn add_egress_group(&mut self, cx: &App) {
        let Some(input) = &self.egress.group_name else {
            return;
        };
        let name = input.read(cx).value().trim().to_owned();
        let mut next = self.client.view().copy_config();
        let groups = &mut next.egress.groups;
        if name.is_empty()
            || name.len() > 96
            || name.contains("://")
            || name.chars().any(char::is_control)
        {
            self.error = Some("请输入有效的分组名，长度不超过 96 字节。".into());
            return;
        }
        if groups
            .iter()
            .any(|g| g.name == name && self.egress.rename != Some(g.id))
        {
            self.error = Some("该分组名已存在。".into());
            return;
        }
        if let Some(id) = self.egress.rename {
            let Some(group) = groups.iter_mut().find(|g| g.id == id) else {
                self.error = Some(Fault::Stale.to_string());
                return;
            };
            group.name = name;
        } else {
            if groups.len() >= MAX_EGRESS_GROUPS {
                self.error = Some(format!("最多保存 {MAX_EGRESS_GROUPS} 个出口分组"));
                return;
            }
            groups.push(EgressGroup {
                id: Uuid::new_v4(),
                name,
            });
        }
        self.save(next, self.page);
    }

    fn edit_exit_rule(&mut self, id: Uuid, op: Edit, version: u64) {
        let view = self.client.view();
        if version != view.version {
            self.error = Some(Fault::Stale.to_string());
            return;
        }
        let mut next = view.copy_config();
        let rules = &mut next.egress.rules;
        let Some(i) = rules.iter().position(|r| r.id == id) else {
            return;
        };
        match op {
            Edit::Toggle => rules[i].enabled = !rules[i].enabled,
            Edit::Delete => {
                rules.remove(i);
            }
            Edit::Up if i != 0 => {
                rules.swap(i, i - 1);
                self.egress.page = (i - 1) / ROWS;
            }
            Edit::Down if i + 1 < rules.len() => {
                rules.swap(i, i + 1);
                self.egress.page = (i + 1) / ROWS;
            }
            _ => return,
        }
        self.save_at(version, next, self.page);
    }
    pub(in crate::ui) fn start_exit_mapping(&mut self, profile: Uuid, group: Option<Uuid>) {
        let v = self.client.view();
        let entry = Mapping {
            profile,
            group,
            version: v.version,
        };
        self.egress.mapping = (self.egress.mapping != Some(entry)).then_some(entry);
        self.clash.binding_page = None;
    }
    pub(in crate::ui) fn apply_egress_mapping(&mut self, key: Option<ClashGroupKey>) {
        let Some(m) = self.egress.mapping else { return };
        let v = self.client.view();
        if v.version != m.version || !v.selected_egress().is_some_and(|p| p.id == m.profile) {
            self.error = Some(Fault::Stale.to_string());
            return;
        }
        let mut next = v.copy_config();
        let policy = next.egress.subscriptions.entry(m.profile).or_default();
        match (m.group, key) {
            (None, key) => policy.default_proxy_group = key,
            (Some(id), Some(key)) => {
                policy.group_map.insert(id, key);
            }
            (Some(id), None) => {
                policy.group_map.remove(&id);
            }
        }
        self.save_at(v.version, next, self.page);
    }
    fn mapping_row(
        &self,
        v: &View,
        p: &Profile,
        group: Option<Uuid>,
        name: &str,
        c: Colors,
        cx: &mut Ui,
    ) -> Div {
        let profile = p.id;
        let mapping = v.config.egress.subscriptions.get(&profile);
        let policy = self.binding_policy(v, profile);
        let resolved = policy.and_then(|state| {
            mapping
                .unwrap_or(&EgressSubscriptionPolicy::default())
                .resolve(group, p.clash_source()?, state)
                .ok()
        });
        let automatic = group.is_none() && mapping.is_none_or(|m| m.default_proxy_group.is_none());
        let value = match (resolved, policy.is_some()) {
            (Some(name), _) if automatic => format!("自动 · {name}"),
            (Some(name), _) => name.to_string(),
            (_, false) => "等待订阅配置".into(),
            _ => "未映射 · 命中将拒绝".into(),
        };
        let open = self
            .egress
            .mapping
            .is_some_and(|m| m.profile == profile && m.group == group);
        let mut item = row()
            .child(
                title(name.to_owned(), 13., c.ink)
                    .truncate()
                    .flex_1()
                    .min_w_0(),
            )
            .child(
                text(value, 13., if resolved.is_some() { c.cyan } else { c.warn })
                    .truncate()
                    .flex_1()
                    .min_w_0(),
            )
            .child(btn(
                cx,
                c,
                format!("exit-map-{group:?}"),
                "",
                if open { "收起" } else { "选择策略组" },
                Style::Normal,
                move |s, _, _| s.start_exit_mapping(profile, group),
            ));
        if open {
            item = item.child(btn(
                cx,
                c,
                "exit-map-clear",
                "",
                if group.is_none() {
                    "恢复自动"
                } else {
                    "清除映射"
                },
                Style::Link,
                |s, _, _| s.apply_egress_mapping(None),
            ));
        }
        col()
            .gap(px(6.))
            .child(item)
            .when(open, |d| d.child(self.binding_picker(v, p, c, cx)))
    }

    pub(super) fn exit_mappings(&self, v: &View, p: &Profile, c: Colors, cx: &mut Ui) -> Div {
        let mut panel = card(c)
            .p(px(14.))
            .gap(px(8.))
            .child(title(format!("策略组映射  ·  {}", p.alias), 15., c.ink))
            .child(subtitle(
                "映射只对当前订阅生效。可在「出口路由规则」中创建跨订阅分组。",
                c,
            ))
            .child(self.mapping_row(v, p, None, "默认代理组", c, cx));
        for group in &v.config.egress.groups {
            panel = panel.child(self.mapping_row(v, p, Some(group.id), &group.name, c, cx));
        }
        panel
    }

    fn group_manager(&self, v: &View, c: Colors, cx: &mut Ui) -> Div {
        let mut top = row()
            .child(title("自定义出口分组", 15., c.ink))
            .child(div().flex_1());
        if let Some(name) = &self.egress.group_name {
            top = top
                .child(
                    div().min_w_0().w(px(240.)).child(
                        Input::new(name)
                            .id("exit-group-name")
                            .aria_label("自定义分组名"),
                    ),
                )
                .child(btn(
                    cx,
                    c,
                    "exit-group-add",
                    if self.egress.rename.is_some() {
                        "check"
                    } else {
                        "plus"
                    },
                    if self.egress.rename.is_some() {
                        "保存名称"
                    } else {
                        "新建分组"
                    },
                    Style::Normal,
                    |s, _, cx| s.add_egress_group(cx),
                ));
            if self.egress.rename.is_some() {
                top = top.child(btn(
                    cx,
                    c,
                    "exit-group-cancel",
                    "",
                    "取消",
                    Style::Link,
                    |s, w, cx| {
                        s.egress.rename = None;
                        if let Some(field) = &s.egress.group_name {
                            field.update(cx, |input, cx| input.set_value("", w, cx));
                        }
                    },
                ));
            }
        }
        let mut groups = card(c).gap(px(6.)).p(px(14.)).child(top);
        let selected = v.selected_egress();
        if let Some(p) = selected {
            groups = groups.child(self.mapping_row(v, p, None, "默认代理组", c, cx));
        }
        for group in &v.config.egress.groups {
            let id = group.id;
            let name = group.name.clone();
            let label = if let Some(p) = selected {
                self.mapping_row(v, p, Some(id), &name, c, cx)
            } else {
                title(name.clone(), 13., c.ink)
            };
            let confirming = self.egress.pending_delete == Some(id);
            groups = groups.child(
                row()
                    .child(label.flex_1().min_w_0())
                    .child(btn(
                        cx,
                        c,
                        format!("rename-exit-{id}"),
                        "pencil",
                        "",
                        Style::Link,
                        move |s, w, cx| {
                            s.egress.rename = Some(id);
                            if let Some(field) = &s.egress.group_name {
                                field.update(cx, |input, cx| {
                                    input.set_value(name.clone(), w, cx);
                                    input.focus(w, cx);
                                });
                            }
                        },
                    ))
                    .child(btn(
                        cx,
                        c,
                        format!("remove-exit-{id}"),
                        "trash",
                        if confirming { "确认删除" } else { "" },
                        if confirming {
                            Style::Danger
                        } else {
                            Style::Link
                        },
                        move |s, _, _| {
                            let mut next = s.client.view().copy_config();
                            if next.egress.remove_group(id).is_err() {
                                s.error =
                                    Some("此分组仍被出口规则引用，请先调整或删除对应规则。".into());
                            } else if !confirming {
                                s.egress.pending_delete = Some(id);
                            } else {
                                s.save(next, s.page);
                            }
                        },
                    )),
            );
        }
        groups
    }

    pub(in crate::ui) fn egress_rules(&self, v: &View, c: Colors, cx: &mut Ui) -> Div {
        let exit = v.selected_egress();
        let cfg = &v.config.egress;
        let state = exit.and_then(|p| self.binding_policy(v, p.id));
        let source = exit.and_then(Profile::clash_source);
        let defaults = EgressSubscriptionPolicy::default();
        let mapping = exit
            .and_then(|p| cfg.subscriptions.get(&p.id))
            .unwrap_or(&defaults);
        let resolve = |group| state.and_then(|state| mapping.resolve(group, source?, state).ok());
        let default = resolve(None);
        let groups: HashMap<_, _> = cfg
            .groups
            .iter()
            .map(|g| (g.id, (g.name.as_str(), resolve(Some(g.id)))))
            .collect();
        let query = self.egress.query.trim().to_lowercase();
        let describe = |rule: &EgressRule| {
            let (label, missing) = match rule.action {
                EgressAction::Direct => ("直连".into(), None),
                EgressAction::Reject => ("拒绝".into(), None),
                EgressAction::RejectDrop => ("丢弃".into(), None),
                EgressAction::DefaultProxy => (
                    format!("默认代理组 → {}", default.unwrap_or("未映射")),
                    default.is_none().then_some(None),
                ),
                EgressAction::Group(id) => {
                    let (name, target) = groups.get(&id).copied().unwrap_or(("未知分组", None));
                    (
                        format!("{name} → {}", target.unwrap_or("未映射")),
                        target.is_none().then_some(Some(id)),
                    )
                }
            };
            let matcher = if matches!(rule.matcher, EgressMatcher::Keyword(_)) {
                format!("关键词 · {}", rule.matcher)
            } else {
                rule.matcher.to_string()
            };
            let proto = rule.transport.map_or("TCP / UDP", Transport::label);
            let port = rule
                .port
                .map_or_else(|| "所有端口".into(), |p| p.to_string());
            let details = format!("{proto} · {port}");
            (matcher, details, label, missing)
        };
        let rules = cfg.rules.iter().enumerate().filter(|(_, rule)| {
            if query.is_empty() {
                return true;
            }
            let (matcher, details, label, _) = describe(rule);
            format!("{matcher} {details} {label}")
                .to_lowercase()
                .contains(&query)
        });
        let total = if query.is_empty() {
            cfg.rules.len()
        } else {
            rules.clone().count()
        };
        let pages = total.div_ceil(ROWS).max(1);
        let page = self.egress.page.min(pages - 1);
        let mut bar = row()
            .gap(px(6.))
            .child(title(format!("出口路由规则  ·  {total}"), 15., c.ink))
            .child(div().flex_1());
        if let Some(search) = &self.egress.search {
            bar = bar.child(
                div().min_w_0().w(px(260.)).child(
                    Input::new(search)
                        .id("exit-search")
                        .aria_label("搜索出口规则")
                        .prefix(icon("search", 15., c.sub))
                        .cleanable(true),
                ),
            );
        }
        if pages > 1 {
            bar = bar
                .child(btn(
                    cx,
                    c,
                    "exit-prev",
                    "chevron-left",
                    "",
                    if page > 0 {
                        Style::Normal
                    } else {
                        Style::Disabled
                    },
                    move |s, _, _| s.egress.page = page.saturating_sub(1),
                ))
                .child(subtitle(format!("{} / {pages}", page + 1), c))
                .child(btn(
                    cx,
                    c,
                    "exit-next",
                    "chevron-right",
                    "",
                    if page + 1 < pages {
                        Style::Normal
                    } else {
                        Style::Disabled
                    },
                    move |s, _, _| s.egress.page = page + 1,
                ));
        }
        let version = v.version;
        let mut table = card(c)
            .p(px(14.))
            .gap(px(9.))
            .child(bar.child(btn(
                cx,
                c,
                "exit-rule-add",
                "plus",
                "添加规则",
                Style::Primary,
                |s, w, cx| s.go(Page::EgressRule(None), w, cx),
            )))
            .child(subtitle(
                "按列表顺序匹配，首条命中即生效。仅在规则模式下执行，优先于订阅内置规则。",
                c,
            ));
        if total == 0 {
            table = table.child(subtitle(
                if query.is_empty() {
                    "尚无出口规则，直接使用订阅内置规则。"
                } else {
                    "未找到匹配的出口规则。"
                },
                c,
            ));
        }
        for (index, rule) in rules.skip(page * ROWS).take(ROWS) {
            let (matcher, details, label, missing) = describe(rule);
            let id = rule.id;
            let enabled = rule.enabled;
            let mut item = row()
                .gap(px(5.))
                .child(subtitle(format!("#{}", index + 1), c).w(px(42.)))
                .child(
                    col()
                        .gap_0()
                        .min_w_0()
                        .flex_1()
                        .child(title(matcher, 13., c.ink).truncate())
                        .child(subtitle(details, c)),
                )
                .child(
                    text(label, 12.5, if missing.is_some() { c.warn } else { c.cyan })
                        .min_w_0()
                        .flex_1()
                        .truncate(),
                );
            if let Some(group) = missing
                && let Some(profile) = exit.map(|p| p.id)
            {
                item = item.child(btn(
                    cx,
                    c,
                    format!("fix-map-{id}"),
                    "",
                    "补映射",
                    Style::Link,
                    move |s, _, _| {
                        s.start_exit_mapping(profile, group);
                        s.scroll.set_offset(point(px(0.), px(0.)));
                    },
                ));
            }
            item = item.child(btn(
                cx,
                c,
                format!("exit-toggle-{id}"),
                "",
                if enabled { "已启用" } else { "已停用" },
                if enabled { Style::On } else { Style::Normal },
                move |s, _, _| s.edit_exit_rule(id, Edit::Toggle, version),
            ));
            for (name, op, ok) in [
                ("上移", Edit::Up, index > 0),
                ("下移", Edit::Down, index + 1 < cfg.rules.len()),
            ] {
                item = item.child(btn(
                    cx,
                    c,
                    format!("exit-{id}-{name}"),
                    "",
                    name,
                    if ok { Style::Link } else { Style::Disabled },
                    move |s, _, _| s.edit_exit_rule(id, op, version),
                ));
            }
            let confirm = self.egress.pending_delete == Some(id);
            item = item
                .child(btn(
                    cx,
                    c,
                    format!("exit-edit-rule-{id}"),
                    "pencil",
                    "",
                    Style::Normal,
                    move |s, w, cx| s.go(Page::EgressRule(Some(id)), w, cx),
                ))
                .child(btn(
                    cx,
                    c,
                    format!("exit-delete-rule-{id}"),
                    "trash",
                    if confirm { "确认删除" } else { "" },
                    Style::Danger,
                    move |s, _, _| {
                        if confirm {
                            s.edit_exit_rule(id, Edit::Delete, version)
                        } else {
                            s.egress.pending_delete = Some(id)
                        }
                    },
                ));
            table = table.child(line(c)).child(item);
        }
        let mut page = col().gap(px(12.));
        if self.page == Page::Rules {
            page = page.child(
                row()
                    .child(subtitle(
                        format!("当前订阅  ·  {}", exit.map_or("未配置", |p| &p.alias)),
                        c,
                    ))
                    .child(btn(
                        cx,
                        c,
                        "exit-manage-routes",
                        "chevron-right",
                        "管理订阅",
                        Style::Link,
                        |s, w, cx| s.go(Page::Egress, w, cx),
                    )),
            );
        }
        if state.is_some_and(|s| s.mode != ClashMode::Rule) {
            page = page.child(text(
                "当前为全局或直连模式。切回规则模式后，出口路由规则才会生效。",
                13.,
                c.warn,
            ));
        }
        page.child(self.group_manager(v, c, cx)).child(table)
    }
}
