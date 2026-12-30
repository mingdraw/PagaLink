//! Only indices from the displayed snapshot go back to the plugin. Provider
//! addresses and credentials never enter the dashboard.
use super::*;
mod bindings;
mod groups;
mod preview;
use pagalink_contracts::wire::{
    ClashChoice, ClashExit, ClashGroupKey, ClashHit, ClashMode, ClashRoute, ClashState, ClashTrace,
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
    binding_page: Option<usize>,
    pub(super) member_page: Option<usize>,
    rule_page: usize,
    pub(super) all_rules: bool,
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
                            s.clash.rule_page = 0;
                        }
                        cx.notify();
                    }
                }));
        }
        self.clash_filters = Some(inputs);
    }

    fn choose_clash(&mut self, session: Option<(SessionId, u64)>, choice: ClashChoice) {
        if let Some((id, revision)) = session {
            self.send(Action::Clash(id, revision, choice));
        } else if matches!(self.page, Page::Edit(_))
            && let Some(preview) = &mut self.clash_preview
        {
            preview.choose(choice);
        }
    }

    fn show_group(&mut self, group: Option<usize>, window: &mut Window, cx: &mut Ui) {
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
        let details = matches!(self.page, Page::Details(_));
        let saved = details && session.is_none();
        let read_only = saved || policy.mode == ClashMode::Direct;
        let bindings = self.bound_routes(policy);
        let mut counts = format!("{} 个节点 · {} 条配置规则", policy.nodes, policy.rules);
        if !bindings.is_empty() {
            counts.push_str(&format!(" · {} 条手动绑定", bindings.len()));
        }
        let mut heading = row()
            .flex_wrap()
            .child(title(
                if saved {
                    "已保存分流"
                } else if session.is_some() {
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
            if saved {
                if on {
                    heading = heading.child(badge(format!("{label}模式"), c.cyan, c.soft(c.cyan)));
                }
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
            ClashMode::Rule if !bindings.is_empty() => {
                "优先匹配手动绑定，再按配置顺序分流。点击策略组可查看关联规则和所选节点。"
            }
            ClashMode::Rule if saved => {
                "连接时使用本地缓存。点击策略组查看关联规则，在「编辑分流」中切换节点或更新订阅。"
            }
            ClashMode::Rule if session.is_none() => {
                "从下方规则定位策略组，再选择节点。指向同一策略组的规则共用该组的选择。"
            }
            ClashMode::Rule => "按配置顺序匹配首条生效的规则。切换策略只影响新连接。",
            ClashMode::Global => {
                "全局模式跳过分流规则，交给此 VPN 的新连接统一使用 GLOBAL 策略组。"
            }
            ClashMode::Direct => {
                "直连模式跳过分流规则和策略组，交给此 VPN 的新连接都走原网络出口。"
            }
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
        if self.client.view().capabilities.supports_tunnel && session.is_some() {
            panel = panel.child(subtitle(
                "「仅 VPN 流量」接管可识别的域名和网段。要匹配其他目标，请选择「全部流量」。",
                c,
            ));
        }
        let groups = &policy.groups;
        let automatic = policy
            .catalog
            .as_ref()
            .map_or(&[][..], |v| v.automatic.as_slice());
        let names = policy.group_names().collect::<Vec<_>>();
        if policy.mode == ClashMode::Direct && !details {
            return panel;
        }
        if names.is_empty() {
            return self.group_rules(panel, policy, &bindings, "", c, cx);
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
        if let Some(i) = names.iter().position(|&name| name == "GLOBAL")
            && !visible.contains(&i)
            && bindings.iter().any(|r| r.target == "GLOBAL")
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
        if !read_only
            && group.is_some_and(|g| g.members.len() > MEMBERS || !query.is_empty())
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
        if read_only {
            return self.group_rules(panel, policy, &bindings, scope, c, cx);
        }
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
            return self.group_rules(panel, policy, &bindings, scope, c, cx);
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
                &bindings,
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
        self.group_rules(panel, policy, &bindings, scope, c, cx)
    }

    fn group_rules(
        &self,
        mut panel: Div,
        policy: &ClashState,
        bindings: &[ClashRoute],
        name: &str,
        c: Colors,
        cx: &mut Ui,
    ) -> Div {
        if policy.mode != ClashMode::Rule && !matches!(self.page, Page::Details(_)) {
            return panel;
        }
        let Some(catalog) = &policy.catalog else {
            return panel.child(subtitle(
                "更新 Clash(Mihomo) 插件后可查看本组分流规则和 IPv6 路由。",
                c,
            ));
        };
        const ROWS: usize = 4;
        let all = self.clash.all_rules || name.is_empty();
        let sources = (!all).then(|| selected_parents(policy, name));
        let search = self.clash_filters.as_ref().map(|v| &v[1]);
        let query = search
            .map(|f| f.read(cx).value().trim().to_lowercase())
            .unwrap_or_default();
        let mut total = 0;
        let hits = bindings
            .iter()
            .chain(&catalog.routes)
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
        let pages = hits.len().div_ceil(ROWS);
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
                        s.clash.rule_page = 0;
                    },
                ))
            })
            .child(div().flex_1());
        if let Page::Details(id) = self.page
            && let Some(source) = self
                .client
                .view()
                .profile(id)
                .and_then(Profile::clash_source)
            && !name.is_empty()
        {
            let key = ClashGroupKey::new(source, name);
            bar = bar.child(btn(
                cx,
                c,
                "bind-to-group",
                "plus",
                "添加到本组",
                Style::Normal,
                move |s, w, cx| {
                    s.go(Page::Rule(id), w, cx);
                    s.rule_kind = RuleKind::ClashGroup(key);
                },
            ));
        }
        if (total > ROWS || !query.is_empty())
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
                move |s, _, _| s.clash.rule_page = page - 1,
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
                move |s, _, _| s.clash.rule_page = page + 1,
            ));
        }
        panel = panel.child(line(c)).child(bar);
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
            .skip(page * ROWS)
            .take(ROWS)
            .enumerate()
            .map(|(slot, r)| {
                let mut label = rule_text(&r.hit);
                if r.hit.index == 0 && r.hit.text.starts_with("BIND,") {
                    label.push_str("  →  ");
                    label.push_str(&r.target);
                }
                if !all && r.target != name {
                    label.push_str("  ·  经上级策略组");
                }
                let line = text(label, 12.5, c.ink).font_family(mono_font()).min_w_0();
                let rule = row().child(line.flex_1());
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
        panel.children(rows).when(catalog.truncated, |p| {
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
