//! Choices are scoped to the intersection of the published addresses and
//! ports. Recheck the live owners on click, even after a background refresh.
use super::*;

pub(super) fn status(
    v: &View,
    id: Uuid,
    grant: Span<'_>,
    c: Colors,
) -> (&'static str, u32, Option<Listing>) {
    let mut overlap = None;
    for item in &v.conflicts.items {
        let range = Span::conflict(item);
        if item.owners.contains(&id) && range.overlaps(grant) {
            if item.selected.is_none() {
                return (
                    if range.covers(grant) {
                        "待选择"
                    } else {
                        "部分冲突"
                    },
                    c.warn,
                    Some(Listing::Conflicts),
                );
            }
            let label = if item.selected == Some(id) {
                "按规则"
            } else if range.covers(grant) {
                "备用"
            } else {
                "部分备用"
            };
            overlap.get_or_insert(label);
        }
    }
    let mut partial = false;
    for rule in v.config.rules.iter().filter(|r| r.profile == id) {
        if let Some(span) = Span::preferred(rule) {
            if span.covers(grant) {
                return ("首选", c.good, Some(Listing::Preferred));
            }
            partial |= span.overlaps(grant);
        }
    }
    if partial {
        ("部分首选", c.good, Some(Listing::Preferred))
    } else if let Some(label) = overlap {
        (label, c.blue, Some(Listing::Conflicts))
    } else {
        ("自动", c.sub, None)
    }
}

fn destination(span: Span<'_>, c: Colors) -> Div {
    let is_ip = span.pattern.interval().is_some();
    row()
        .min_w_0()
        .flex_1()
        .gap(px(8.))
        .child(
            row()
                .flex_none()
                .size(px(26.))
                .justify_center()
                .rounded(px(7.))
                .bg(rgb(c.soft(if is_ip { c.violet } else { c.cyan })))
                .child(icon(
                    if is_ip { "server" } else { "globe" },
                    13.5,
                    if is_ip { c.violet } else { c.cyan },
                )),
        )
        .child(
            title(span.pattern.to_string(), 13.5, c.ink)
                .font_family(mono_font())
                .min_w_0()
                .truncate(),
        )
        .child(
            badge(format!("TCP {}", span.ports()), c.sub, c.card)
                .font_family(mono_font())
                .border_1()
                .border_color(rgb(c.line)),
        )
}

pub(super) fn conflict_row(index: usize, v: &View, c: Colors, cx: &mut Ui) -> Div {
    let item = &v.conflicts.items[index];
    let unresolved = item.selected.is_none();
    let mut options = row().gap(px(8.)).flex_wrap();
    for p in v
        .config
        .profiles
        .iter()
        .filter(|p| item.owners.contains(&p.id))
    {
        let rule = item.preference(p.id);
        let selected = item.selected == Some(p.id);
        let border = if selected {
            c.edge(c.cyan)
        } else {
            c.border_glow
        };
        let bg = if selected { c.tint } else { c.card };
        let node = row().id(SharedString::from(format!("prefer-{index}-{}", p.id)));
        #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
        let node = gpui_kit::test::TestSupportExt::test_support(node);
        let choice = node
            .role(Role::Button)
            .aria_label(p.alias.clone())
            .cursor_pointer()
            .flex_none()
            .h(px(28.))
            .px(px(10.))
            .gap(px(6.))
            .rounded(px(7.))
            .border_1()
            .border_color(rgb(border))
            .bg(rgb(bg))
            .hover(move |s| s.bg(rgb(c.elevated)))
            .child(protocol_icon(p.protocol, 15., c))
            .child(title(
                p.alias.clone(),
                12.5,
                if selected { c.ink } else { c.sub },
            ))
            .when(selected, |r| {
                r.child(
                    badge("生效", c.good, c.soft(c.good))
                        .flex()
                        .items_center()
                        .gap(px(3.))
                        .px(px(5.))
                        .py(px(0.5))
                        .child(icon("check", 11., c.good)),
                )
            })
            .on_click(cx.listener(move |s, _, _, cx| {
                s.error = None;
                let view = s.client.view();
                let Some(current) = view
                    .conflicts
                    .items
                    .iter()
                    .find(|r| r.same_scope(&rule) && r.owners.contains(&rule.profile))
                else {
                    s.error = Some("路由已更新，请重新选择".into());
                    cx.notify();
                    return;
                };
                if current.selected == Some(rule.profile) {
                    cx.notify();
                    return;
                }
                let mut cfg = view.copy_config();
                cfg.rules.retain(|r| !current.same_scope(r));
                cfg.rules.push(rule.clone());
                s.save_at(view.version, cfg, Page::Rules);
                cx.notify();
            }));
        options = options.child(choice);
    }
    let state = if item.selected.is_some() {
        state_chip("已选择", c.good, c)
    } else {
        state_chip("待选择", c.warn, c)
    };
    col()
        .gap(px(7.))
        .px(px(11.))
        .py(px(8.))
        .rounded(px(9.))
        .bg(rgb(c.surface_alt))
        .border_1()
        .border_color(rgb(if unresolved { c.edge(c.warn) } else { c.line }))
        .child(
            row()
                .child(destination(Span::conflict(item), c))
                .child(state),
        )
        .child(
            row()
                .gap(px(8.))
                .child(subtitle("首选 VPN", c).flex_none())
                .child(options.flex_1()),
        )
}

pub(super) fn saved_row(rule: &Rule, v: &View, c: Colors, cx: &mut Ui) -> Div {
    let span = Span::preferred(rule).expect("catalog indexes only validated preferences");
    let alias = v.profile(rule.profile).map_or("", |p| &p.alias);
    let (label, color) = match v.live_grants(rule.profile) {
        None => ("等待上线", c.muted),
        Some(s) if s.iter().any(|r| Span::grant(r).covers(span)) => ("生效中", c.good),
        Some(s) if s.iter().any(|r| Span::grant(r).overlaps(span)) => ("部分匹配", c.warn),
        Some(_) => ("无匹配路由", c.sub),
    };
    let key = rule.id;
    col()
        .gap(px(8.))
        .p(px(12.))
        .rounded(px(10.))
        .bg(rgb(c.surface_alt))
        .border_1()
        .border_color(rgb(c.line))
        .child(
            row()
                .child(destination(span, c))
                .child(state_chip(label, color, c)),
        )
        .child(
            row()
                .child(
                    text(format!("首选 VPN  ·  {alias}"), 12.5, c.sub)
                        .min_w_0()
                        .flex_1()
                        .truncate(),
                )
                .child(btn(
                    cx,
                    c,
                    format!("remove-preference-{key}"),
                    "",
                    "取消首选",
                    Style::Link,
                    move |s, _, _| {
                        let view = s.client.view();
                        let mut cfg = view.copy_config();
                        cfg.rules.retain(|r| {
                            r.id != key || !matches!(r.kind, RuleKind::Preferred { .. })
                        });
                        if cfg.rules.len() != view.config.rules.len() {
                            s.save_at(view.version, cfg, Page::Rules);
                        }
                    },
                )),
        )
}
