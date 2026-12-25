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
        if item.first <= grant.last
            && grant.first <= item.last
            && item.owners.contains(&id)
            && range.overlaps(grant)
        {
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
        .gap(px(7.))
        .child(icon(if is_ip { "server" } else { "globe" }, 14., c.sub))
        .child(text(span.pattern.to_string(), 14., c.ink).min_w_0())
        .child(subtitle(format!("·  {}", span.ports()), c).flex_none())
}

pub(super) fn conflict_row(index: usize, v: &View, c: Colors, cx: &mut Ui) -> Div {
    let item = &v.conflicts.items[index];
    let mut options = row().gap(px(7.)).flex_wrap();
    for p in v
        .config
        .profiles
        .iter()
        .filter(|p| item.owners.contains(&p.id))
    {
        let rule = item.preference(p.id);
        let selected = item.selected == Some(p.id);
        options = options.child(btn(
            cx,
            c,
            format!("prefer-{index}-{}", p.id),
            if selected { "check" } else { "" },
            p.alias.clone(),
            if selected { Style::On } else { Style::Normal },
            move |s, _, _| {
                let view = s.client.view();
                let Some(current) = view
                    .conflicts
                    .items
                    .iter()
                    .find(|r| r.same_scope(&rule) && r.owners.contains(&rule.profile))
                else {
                    s.error = Some("路由已更新，请重新选择".into());
                    return;
                };
                // A broader saved preference may already choose this VPN.
                // Clicking its check mark must not silently add a narrower rule.
                if current.selected == Some(rule.profile) {
                    return;
                }
                let mut cfg = view.config.clone();
                cfg.rules.retain(|r| !current.same_scope(r));
                cfg.rules.push(rule.clone());
                s.save_at(view.version, cfg, Page::Rules);
            },
        ));
    }
    let state = if item.selected.is_some() {
        state_chip("已选择", c.good, c)
    } else {
        state_chip("待选择", c.warn, c)
    };
    col()
        .gap(px(8.))
        .child(
            row()
                .child(destination(Span::conflict(item), c))
                .child(state),
        )
        .child(options)
}

pub(super) fn saved_row(rule: &Rule, v: &View, c: Colors, cx: &mut Ui) -> Div {
    let span = Span::preferred(rule).expect("catalog indexes only validated preferences");
    let alias = v
        .config
        .profiles
        .iter()
        .find(|p| p.id == rule.profile)
        .map_or("", |p| &p.alias);
    let routes = v
        .sessions
        .get(&rule.profile)
        .filter(|s| s.phase == Phase::Ready)
        .and_then(|s| s.snapshot.as_ref());
    let (label, color) = match routes {
        None => ("等待上线", c.sub),
        Some(s) if s.resources.iter().any(|r| Span::grant(r).covers(span)) => ("生效中", c.good),
        Some(s) if s.resources.iter().any(|r| Span::grant(r).overlaps(span)) => {
            ("部分匹配", c.warn)
        }
        Some(_) => ("无匹配路由", c.sub),
    };
    let key = rule.id;
    col()
        .gap(px(6.))
        .child(
            row()
                .child(destination(span, c))
                .child(state_chip(label, color, c)),
        )
        .child(
            row()
                .child(
                    text(format!("首选 VPN  ·  {alias}"), 13., c.ink)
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
                        let mut cfg = view.config.clone();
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
