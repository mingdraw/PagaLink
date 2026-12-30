//! Only indices from the displayed snapshot go back to the plugin. Provider
//! addresses and credentials never enter the dashboard.
use super::*;
mod bindings;
mod groups;
mod preview;
use pagalink_contracts::wire::{
    ClashChoice, ClashExit, ClashGroupKey, ClashHit, ClashMode, ClashState, ClashTrace,
    ClashWarning,
};
pub(super) use preview::{EditorLink, Preview};

/// A rule can lead to this group through other selectors. Never predict the
/// result of a health check or a load balancer when explaining the draft.
fn selected_parents<'a>(
    policy: &'a ClashState,
    name: &'a str,
) -> std::collections::HashSet<&'a str> {
    let mut parents = std::collections::HashMap::<&str, Vec<&str>>::new();
    for group in &policy.groups {
        if let Some(member) = group
            .selected
            .and_then(|i| group.members.get(usize::from(i)))
        {
            parents.entry(member).or_default().push(&group.name);
        }
    }
    let mut names = std::collections::HashSet::from([name]);
    let mut pending = vec![name];
    while let Some(child) = pending.pop() {
        if let Some(groups) = parents.remove(child) {
            pending.extend(groups.into_iter().filter(|&group| names.insert(group)));
        }
    }
    names
}

pub(super) fn rule_text(hit: &ClashHit) -> String {
    if let Some(text) = hit.text.strip_prefix("EGRESS,") {
        return format!("出口规则 #{}  {}", hit.index, text);
    }
    if hit.index == 0
        && let Some(pattern) = hit.text.strip_prefix("BIND,")
    {
        format!(
            "手动绑定  ·  {}",
            pattern.replacen(',', "  ·  ", 1).replace(',', " ")
        )
    } else if hit.index == 0 {
        format!("默认规则  ·  {}", hit.text)
    } else if hit.table.is_empty() {
        format!("#{}  {}", hit.index, hit.text)
    } else {
        format!("{}  #{}  {}", hit.table, hit.index, hit.text)
    }
}

pub(super) fn trace_panel(
    c: Colors,
    source: &'static str,
    trace: &ClashTrace,
    failed: bool,
) -> Div {
    let mode = match trace.mode {
        ClashMode::Rule => "规则模式",
        ClashMode::Global => "全局模式",
        ClashMode::Direct => "直连模式",
    };
    let rule = trace
        .rule
        .as_ref()
        .map(rule_text)
        .unwrap_or_else(|| match trace.mode {
            ClashMode::Rule => "未命中规则".to_owned(),
            _ => "此模式跳过规则匹配".to_owned(),
        });
    let groups = if trace.groups.is_empty() {
        "未经过策略组".to_owned()
    } else {
        trace.groups.join("  →  ")
    };
    let (exit, color) = match &trace.exit {
        ClashExit::Direct => ("直连  DIRECT".to_owned(), c.good),
        ClashExit::Node(name) => (format!("节点  {name}"), c.cyan),
        ClashExit::Reject => ("拒绝  REJECT".to_owned(), c.bad),
        ClashExit::RejectDrop => ("丢弃  REJECT-DROP".to_owned(), c.bad),
    };
    let attempted = failed && matches!(trace.exit, ClashExit::Node(_) | ClashExit::Direct);
    let detail = |label, value: String, tint| {
        row()
            .items_start()
            .gap(px(8.))
            .child(text(label, 12.5, c.sub).w(px(62.)).flex_none())
            .child(text(value, 13., tint).min_w_0().flex_1())
    };
    col()
        .gap(px(5.))
        .p(px(12.))
        .rounded(px(8.))
        .bg(rgb(c.surface_alt))
        .border_1()
        .border_color(rgb(c.line))
        .child(
            row()
                .mb(px(2.))
                .child(title(format!("Clash 分流  ·  {source}"), 13.5, c.ink))
                .child(badge(mode, c.blue, c.soft(c.blue))),
        )
        .child(detail("命中规则", rule, c.ink))
        .when_some(trace.sub_rule.as_ref(), |panel, hit| {
            panel.child(detail("子规则", rule_text(hit), c.ink))
        })
        .child(detail("策略组", groups, c.ink))
        .child(detail(
            if attempted {
                "尝试出口"
            } else {
                "分流结果"
            },
            exit,
            if attempted { c.warn } else { color },
        ))
}

#[derive(Default)]
pub(super) struct Picker {
    group: Option<usize>,
    pub(super) binding_page: Option<usize>,
    pub(super) member_page: Option<usize>,
    rule_page: usize,
    rule_scroll: ScrollHandle,
    pub(super) all_rules: bool,
}

impl Picker {
    fn set_rule_page(&mut self, page: usize) {
        self.rule_page = page;
        self.rule_scroll.set_offset(point(px(0.), px(0.)));
    }
}

const GROUPS: usize = 6;
const MEMBERS: usize = 6;

impl Dashboard {
    pub(super) fn init_clash_filters(&mut self, w: &mut Window, cx: &mut Ui) {
        let inputs = ["搜索组内节点", "搜索规则或策略"].map(|hint| field(w, cx, hint, "", false));
        for (index, input) in inputs.iter().enumerate() {
            self.field_subs
                .push(cx.subscribe(input, move |s, _, event: &InputEvent, cx| {
                    if matches!(event, InputEvent::Change) {
                        if index == 0 {
                            s.clash.member_page = None;
                        } else {
                            s.clash.set_rule_page(0);
                        }
                        cx.notify();
                    }
                }));
        }
        self.clash_filters = Some(inputs);
    }

    pub(super) fn choose_clash(&mut self, session: Option<(SessionId, u64)>, choice: ClashChoice) {
        if let Some((id, revision)) = session {
            self.send(Action::Clash(id, revision, choice));
        } else if matches!(self.page, Page::Home | Page::Egress) {
            self.persist_exit_choice(choice);
        } else if matches!(self.page, Page::Edit(_))
            && let Some(preview) = &mut self.clash_preview
        {
            preview.choose(choice);
        }
    }

    pub(super) fn show_group(&mut self, group: Option<usize>, window: &mut Window, cx: &mut Ui) {
        self.clash = Picker {
            group,
            ..Default::default()
        };
        for input in self.clash_filters.iter().flatten() {
            input.update(cx, |value, cx| value.set_value("", window, cx));
        }
    }

    // Switching from the rules table should keep the user's place in that
    // table. A node filter from the previous group does not apply here.
    fn select_rule_group(&mut self, group: usize, w: &mut Window, cx: &mut Ui) {
        if self.page == Page::Egress {
            self.egress.tab = egress::Tab::Subscriptions;
            self.scroll.set_offset(point(px(0.), px(0.)));
        }
        self.clash.group = Some(group);
        self.clash.member_page = None;
        if let Some(filters) = &self.clash_filters {
            filters[0].update(cx, |value, cx| value.set_value("", w, cx));
        }
    }

    pub(super) fn clash_panel(
        &self,
        session: Option<(SessionId, u64)>,
        policy: &ClashState,
        c: Colors,
        cx: &mut Ui,
    ) -> Div {
        let counts = format!("{} 个节点 · {} 条配置规则", policy.nodes, policy.rules);
        let mut heading = row()
            .flex_wrap()
            .child(title(
                if session.is_some() {
                    "当前分流"
                } else {
                    "订阅分流"
                },
                16.,
                c.ink,
            ))
            .child(badge(counts, c.blue, c.tint))
            .child(div().flex_1());
        for (mode, id, label) in [
            (ClashMode::Rule, "clash-rule", "规则"),
            (ClashMode::Global, "clash-global", "全局"),
            (ClashMode::Direct, "clash-direct", "直连"),
        ] {
            let on = policy.mode == mode;
            if self.page == Page::Egress {
                continue;
            }
            heading = heading.child(btn(
                cx,
                c,
                id,
                "",
                label,
                Style::Segment(on),
                move |s, w, cx| {
                    if !on || session.is_none() {
                        if !on {
                            s.show_group(None, w, cx);
                        }
                        s.choose_clash(session, ClashChoice::Mode(mode));
                    }
                },
            ));
        }
        let description = match policy.mode {
            ClashMode::Rule if self.page == Page::Egress && session.is_none() => {
                "使用缓存的节点和规则。离线切换节点会保存为下次启用时的选择。"
            }
            ClashMode::Rule if self.page == Page::Egress => {
                "当前会话先匹配出口路由规则，再按订阅分流。切换节点只影响新连接。"
            }
            ClashMode::Rule if session.is_none() => {
                "从下方规则定位策略组，再选择节点。指向同一策略组的规则共用该组的选择。"
            }
            ClashMode::Rule => "按配置顺序匹配首条生效的规则。切换策略只影响新连接。",
            ClashMode::Global => "全局模式跳过分流规则，剩余流量统一使用 GLOBAL 策略组。",
            ClashMode::Direct => "直连模式跳过分流规则和策略组，剩余流量走原网络出口。",
        };
        let mut panel = card(c)
            .gap(px(10.))
            .child(heading)
            .child(subtitle(description, c));
        if let Some(rule) = policy
            .catalog
            .as_ref()
            .and_then(|catalog| catalog.routes.first())
            && rule.hit.index == 0
            && rule.hit.table.is_empty()
        {
            let hint = if policy.groups.len() == 1 && rule.target == "GLOBAL" && session.is_none() {
                "本次配置未提供分流规则，仅有默认的 MATCH,GLOBAL。可重新拉取订阅，或使用含策略组和规则的 Clash 配置链接。".to_owned()
            } else {
                format!("配置未提供分流规则，规则模式下默认使用 {}。", rule.hit.text)
            };
            panel = panel.child(text(hint, 12.5, c.warn));
        }
        if let Some(warning) = policy.warning {
            panel = panel.child(text(
                match warning {
                    ClashWarning::PolicyChanged => {
                        "配置已更新，请在当前策略组中重新选择。".to_owned()
                    }
                    ClashWarning::UpdateFailed => {
                        "订阅更新失败，仍在使用上次加载的规则。请检查订阅来源或稍后重试。"
                            .to_owned()
                    }
                    ClashWarning::Download(error) => format!("{error}。仍在使用上次加载的规则。"),
                },
                13.,
                c.warn,
            ));
        }
        if policy.limited && policy.mode == ClashMode::Rule {
            panel = panel.child(text(
                "配置含进程、来源或入站条件。当前入口只提供目标和协议（TCP 或 UDP），这些条件可能无法匹配。",
                13.,
                c.warn,
            ));
        }
        let groups = &policy.groups;
        let automatic = policy
            .catalog
            .as_ref()
            .map_or(&[][..], |v| v.automatic.as_slice());
        let names = policy.group_names().collect::<Vec<_>>();
        if policy.mode == ClashMode::Direct {
            return panel;
        }
        if names.is_empty() {
            return self.group_rules(panel, policy, "", c, cx);
        }
        let missing = groups.iter().position(|g| g.selected.is_none());
        if let Some(i) = missing {
            panel = panel.child(text(
                format!(
                    "「{}」原选项已移除。通过该组的新连接将被拒绝，请重新选择。",
                    groups[i].name
                ),
                13.,
                c.warn,
            ));
        }
        let default = match policy.mode {
            ClashMode::Global => match names.iter().position(|&name| name == "GLOBAL") {
                Some(i) => i,
                None => return panel.child(subtitle("GLOBAL 为自动策略组，由内核选择出口。", c)),
            },
            _ => missing
                .or_else(|| {
                    policy.catalog.as_ref().and_then(|catalog| {
                        catalog
                            .routes
                            .iter()
                            .find_map(|r| names.iter().position(|&name| name == r.target))
                    })
                })
                .unwrap_or(0),
        };
        let mut visible = groups::visible_groups(policy, &names);
        if self.page == Page::Egress
            && let Some(i) = names.iter().position(|&name| name == "GLOBAL")
            && !visible.contains(&i)
        {
            visible.push(i);
        }
        let focus = visible
            .iter()
            .position(|&i| Some(i) == self.clash.group)
            .or_else(|| visible.iter().position(|&i| i == default))
            .unwrap_or(0);
        let index = visible[focus];
        let group = groups.get(index);
        let start = focus / GROUPS * GROUPS;
        let tabs = groups::tiles(
            policy,
            &visible[start..(start + GROUPS).min(visible.len())],
            Some(index),
            None,
            c,
            cx,
        );
        let mut bar = row()
            .child(title("策略组", 13., c.ink))
            .child(subtitle(format!("{} 个", visible.len()), c))
            .child(div().flex_1());
        if visible.len() > GROUPS {
            bar = bar.child(subtitle(
                format!(
                    "{} / {}",
                    start / GROUPS + 1,
                    visible.len().div_ceil(GROUPS)
                ),
                c,
            ));
            for (i, id, label) in [
                (start.checked_sub(GROUPS), "clash-groups-prev", "上一页"),
                (
                    Some(start + GROUPS).filter(|&x| x < visible.len()),
                    "clash-groups-next",
                    "下一页",
                ),
            ] {
                if let Some(i) = i {
                    let i = visible[i];
                    bar = bar.child(btn(cx, c, id, "", label, Style::Link, move |s, w, cx| {
                        s.show_group(Some(i), w, cx)
                    }));
                }
            }
        }
        let search = self.clash_filters.as_ref().map(|v| &v[0]);
        let query = search
            .map(|v| v.read(cx).value().trim().to_lowercase())
            .unwrap_or_default();
        if group.is_some_and(|g| g.members.len() > MEMBERS || !query.is_empty())
            && let Some(field) = search
        {
            bar = bar.child(
                div().w(px(200.)).min_w_0().child(
                    Input::new(field)
                        .id("clash-search")
                        .prefix(icon("search", 15., c.sub))
                        .aria_label("搜索组内节点")
                        .cleanable(true),
                ),
            );
        }
        panel = panel.child(line(c)).child(bar).child(tabs);
        let scope = names[index];
        let Some(group) = group else {
            let auto = &automatic[index - groups.len()];
            panel = panel.child(text(
                format!(
                    "{}  ·  {} 个成员  ·  由内核自动选择，实际出口见日志",
                    auto.kind, auto.total
                ),
                13.,
                c.sub,
            ));
            if !auto.members.is_empty() {
                let suffix = if auto.members.len() < auto.total as usize {
                    "  …"
                } else {
                    ""
                };
                panel = panel.child(text(
                    format!("{}{suffix}", auto.members.join("  ·  ")),
                    13.,
                    c.ink,
                ));
            }
            return self.group_rules(panel, policy, scope, c, cx);
        };
        let selected = group.selected.map(usize::from);
        let current = selected
            .and_then(|i| group.members.get(i))
            .map(String::as_str)
            .unwrap_or("待重新选择");
        let matches: Vec<_> = group
            .members
            .iter()
            .enumerate()
            .filter(|(_, name)| query.is_empty() || name.to_lowercase().contains(&query))
            .collect();
        let pages = matches.len().div_ceil(MEMBERS);
        let page = self
            .clash
            .member_page
            .filter(|&p| p < pages)
            .unwrap_or_else(|| {
                if query.is_empty() {
                    selected.unwrap_or(0) / MEMBERS
                } else {
                    0
                }
            });
        let mut bar = row().child(subtitle("当前选择", c).flex_none()).child(
            title(current.to_owned(), 13., c.ink)
                .min_w_0()
                .flex_1()
                .truncate(),
        );
        if pages > 1 {
            if page > 0 {
                bar = bar.child(btn(
                    cx,
                    c,
                    "clash-prev",
                    "chevron-left",
                    "上一页",
                    Style::Link,
                    move |s, _, _| s.clash.member_page = Some(page - 1),
                ));
            }
            bar = bar.child(subtitle(format!("{} / {}", page + 1, pages), c));
            if page + 1 < pages {
                bar = bar.child(btn(
                    cx,
                    c,
                    "clash-next",
                    "chevron-right",
                    "下一页",
                    Style::Link,
                    move |s, _, _| s.clash.member_page = Some(page + 1),
                ));
            }
        }
        panel = panel.child(bar);
        if matches.is_empty() {
            return self.group_rules(
                panel.child(subtitle("此组内没有匹配的节点", c)),
                policy,
                scope,
                c,
                cx,
            );
        }
        let first = page * MEMBERS;
        for chunk in matches[first..(first + MEMBERS).min(matches.len())].chunks(3) {
            panel = panel.child(row().gap(px(6.)).children(chunk.iter().map(|&(i, name)| {
                btn(
                    cx,
                    c,
                    format!("clash-member-{i}"),
                    if selected == Some(i) { "check" } else { "" },
                    name.clone(),
                    Style::Protocol(selected == Some(i)),
                    move |s, _, _| {
                        if session.is_none() || selected != Some(i) {
                            let choice = ClashChoice::Select {
                                group: index as u16,
                                member: i as u16,
                            };
                            s.choose_clash(session, choice);
                        }
                    },
                )
            })));
        }
        self.group_rules(panel, policy, scope, c, cx)
    }

    pub(super) fn subscription_rules(&self, policy: &ClashState, c: Colors, cx: &mut Ui) -> Div {
        let panel = card(c).flex_1().min_h_0().p(px(14.)).gap(px(8.)).child(
            row()
                .flex_none()
                .flex_wrap()
                .gap(px(12.))
                .child(title("订阅内置规则", 16., c.ink))
                .child(subtitle(
                    "只读预览。规则模式下先检查出口路由规则，未命中再按下列顺序匹配。",
                    c,
                )),
        );
        self.group_rules(panel, policy, "", c, cx)
    }

    fn group_rules(
        &self,
        mut panel: Div,
        policy: &ClashState,
        name: &str,
        c: Colors,
        cx: &mut Ui,
    ) -> Div {
        if (self.page == Page::Egress && self.egress.tab != egress::Tab::Builtin)
            || (policy.mode != ClashMode::Rule && self.page != Page::Egress)
        {
            return panel;
        }
        let Some(catalog) = &policy.catalog else {
            return panel.child(subtitle(
                "更新 Clash(Mihomo) 插件后可查看本组分流规则和 IPv6 路由。",
                c,
            ));
        };
        let builtin = self.page == Page::Egress;
        let page_size = if builtin { 10 } else { 4 };
        let all = self.clash.all_rules || name.is_empty();
        let sources = (!all).then(|| selected_parents(policy, name));
        let search = self.clash_filters.as_ref().map(|v| &v[1]);
        let query = search
            .map(|f| f.read(cx).value().trim().to_lowercase())
            .unwrap_or_default();
        let mut total = 0;
        let hits = catalog
            .routes
            .iter()
            .filter(|r| {
                if sources
                    .as_ref()
                    .is_some_and(|names| !names.contains(r.target.as_str()))
                {
                    return false;
                }
                total += 1;
                query.is_empty()
                    || r.hit.text.to_lowercase().contains(&query)
                    || r.hit.table.to_lowercase().contains(&query)
                    || r.target.to_lowercase().contains(&query)
            })
            .collect::<Vec<_>>();
        let pages = hits.len().div_ceil(page_size);
        let page = self.clash.rule_page.min(pages.saturating_sub(1));
        let mut bar = row()
            .flex_wrap()
            .gap(px(8.))
            .child(title(
                if all && catalog.truncated {
                    "分流规则预览"
                } else if all {
                    "全部分流规则"
                } else {
                    "本组分流规则"
                },
                13.,
                c.ink,
            ))
            .child(badge(
                if catalog.truncated {
                    format!("预览中 {} 条", hits.len())
                } else {
                    format!("{} 条", hits.len())
                },
                c.cyan,
                c.soft(c.cyan),
            ))
            .when(!name.is_empty(), |bar| {
                bar.child(btn(
                    cx,
                    c,
                    "clash-show-rules",
                    "",
                    if all { "只看本组" } else { "全部规则" },
                    Style::Link,
                    move |s, _, _| {
                        s.clash.all_rules = !all;
                        s.clash.set_rule_page(0);
                    },
                ))
            })
            .child(div().flex_1());
        if (builtin || total > page_size || !query.is_empty())
            && let Some(f) = search
        {
            bar = bar.child(
                div().w(px(184.)).min_w_0().child(
                    Input::new(f)
                        .id("clash-rule-search")
                        .aria_label("搜索规则或策略")
                        .prefix(icon("search", 15., c.sub))
                        .cleanable(true),
                ),
            );
        }
        if page > 0 {
            bar = bar.child(btn(
                cx,
                c,
                "clash-rule-prev",
                "chevron-left",
                "上一页",
                Style::Link,
                move |s, _, _| s.clash.set_rule_page(page - 1),
            ));
        }
        if pages > 1 {
            bar = bar.child(subtitle(format!("{} / {pages}", page + 1), c));
        }
        if page + 1 < pages {
            bar = bar.child(btn(
                cx,
                c,
                "clash-rule-next",
                "chevron-right",
                "下一页",
                Style::Link,
                move |s, _, _| s.clash.set_rule_page(page + 1),
            ));
        }
        panel = panel.child(line(c)).child(bar.flex_none());
        if hits.is_empty() {
            panel = panel.child(subtitle(
                if all || !query.is_empty() {
                    "没有匹配的规则"
                } else {
                    "当前展示的规则没有指向此组。其他策略组也可以选择此组，自动选择的实际结果见日志。"
                },
                c,
            ));
        }
        let editing = matches!(self.page, Page::Edit(_));
        let rows = hits
            .into_iter()
            .skip(page * page_size)
            .take(page_size)
            .enumerate()
            .map(|(slot, r)| {
                let mut label = rule_text(&r.hit);
                if !all && r.target != name {
                    label.push_str("  ·  经上级策略组");
                }
                let line = text(label, 12.5, c.ink).font_family(mono_font()).min_w_0();
                let rule = row()
                    .when(builtin, |r| r.flex_none().min_h(px(32.)))
                    .child(line.flex_1());
                let switch = policy
                    .groups
                    .iter()
                    .enumerate()
                    .find(|(_, g)| g.name == r.target)
                    .map(|(i, g)| {
                        let selected = g
                            .selected
                            .and_then(|idx| g.members.get(usize::from(idx)))
                            .map_or("待选择", String::as_str);
                        let label = if editing {
                            format!("切换节点  ·  {selected}")
                        } else {
                            groups::selection(policy, i)
                        };
                        (i, label)
                    })
                    .or_else(|| {
                        catalog
                            .automatic
                            .iter()
                            .position(|g| g.name == r.target)
                            .map(|i| {
                                (
                                    i + policy.groups.len(),
                                    format!("自动选择  ·  {}", r.target),
                                )
                            })
                    });
                if let Some((index, action)) = switch {
                    let button = btn(
                        cx,
                        c,
                        if editing {
                            format!("clash-rule-target-{slot}")
                        } else {
                            format!("clash-rule-group-{slot}")
                        },
                        "chevron-right",
                        action,
                        Style::Protocol(r.target == name),
                        move |s, w, cx| s.select_rule_group(index, w, cx),
                    );
                    rule.child(row().w(px(202.)).flex_none().child(button))
                } else {
                    let note = match r.target.as_str() {
                        "DIRECT" => "直连",
                        "REJECT" | "REJECT-DROP" => "拒绝",
                        "PASS" | "PASS-RULE" => "继续匹配",
                        _ if r.hit.text.starts_with("SUB-RULE,") => "子规则",
                        _ => "固定出口",
                    };
                    rule.child(subtitle(note, c).flex_none())
                }
            });
        let panel = if builtin {
            let scroll = div().id("clash-builtin-scroll");
            #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
            let scroll = gpui_kit::test::TestSupportExt::test_support(scroll);
            panel.child(
                scroll
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_y_scroll()
                    .track_scroll(&self.clash.rule_scroll)
                    .child(col().flex_none().w_full().gap(px(6.)).children(rows)),
            )
        } else {
            panel.children(rows)
        };
        panel.when(catalog.truncated, |p| {
            p.child(subtitle(
                "规则较多，仅展示部分条目。内核仍按完整配置分流。",
                c,
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{ClashMode, ClashState, selected_parents};

    #[test]
    fn subgroup_rules_follow_selected_parents_and_stop_at_unselected_members() {
        use pagalink_contracts::wire::ClashGroup;
        let group = |name: &str, selected: &str| ClashGroup {
            name: name.into(),
            selected: Some(0),
            members: vec![selected.into(), "Automatic".into()],
        };
        let mut state = ClashState {
            mode: ClashMode::Rule,
            rules: 1,
            nodes: 2,
            warning: None,
            limited: false,
            catalog: None,
            groups: vec![
                group("Top", "Media"),
                group("Media", "Automatic"),
                group("Other", "DIRECT"),
            ],
        };
        let names = selected_parents(&state, "Automatic");
        assert_eq!(names, ["Top", "Media", "Automatic"].into());
        state.groups[1].selected = None;
        assert_eq!(selected_parents(&state, "Automatic"), ["Automatic"].into());
    }
}
