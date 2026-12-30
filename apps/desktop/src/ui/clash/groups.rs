use super::*;

/// The plugin appends its global selector to a normal Clash profile. Hide it
/// in rule mode only if the complete catalog shows no dependency on it. UI
/// positions must never become IPC group indices.
pub(super) fn visible_groups(policy: &ClashState, names: &[&str]) -> Vec<usize> {
    let mut indices: Vec<_> = (0..names.len()).collect();
    if policy.mode == ClashMode::Global {
        indices.sort_by_key(|&i| names[i] != "GLOBAL");
    } else if policy.mode == ClashMode::Rule
        && names.len() > 1
        && let Some(global) = policy
            .groups
            .iter()
            .position(|g| g.name == "GLOBAL" && g.selected.is_some())
        && let Some(catalog) = &policy.catalog
        && !catalog.truncated
        && !catalog.routes.iter().any(|r| r.target == "GLOBAL")
        && !policy
            .groups
            .iter()
            .any(|g| g.members.iter().any(|m| m == "GLOBAL"))
        && !catalog
            .automatic
            .iter()
            .any(|a| a.members.len() < a.total as usize || a.members.iter().any(|m| m == "GLOBAL"))
    {
        indices.retain(|&i| i != global);
    }
    indices
}

/// Describe only explicit selections. Health checks and load balancing can
/// produce a different result on every dial, so stop at an automatic group.
pub(super) fn selection(policy: &ClashState, index: usize) -> String {
    let mut parts = Vec::new();
    let mut current = index;
    let mut seen = std::collections::HashSet::new();
    while let Some(group) = policy.groups.get(current) {
        if !seen.insert(current) {
            parts.push("循环引用");
            break;
        }
        let Some(member) = group
            .selected
            .and_then(|i| group.members.get(usize::from(i)))
        else {
            parts.push("待重新选择");
            break;
        };
        parts.push(match member.as_str() {
            "DIRECT" => "直连 DIRECT",
            "REJECT" => "拒绝 REJECT",
            "REJECT-DROP" => "丢弃 REJECT-DROP",
            other => other,
        });
        let Some(next) = policy.groups.iter().position(|g| g.name == *member) else {
            if let Some(auto) = policy
                .catalog
                .as_ref()
                .and_then(|c| c.automatic.iter().find(|a| a.name == *member))
            {
                return format!("{} · {}", parts.join(" → "), auto.kind);
            }
            break;
        };
        current = next;
    }
    parts.join(" → ")
}

pub(super) fn tiles(
    policy: &ClashState,
    page: &[usize],
    active: Option<usize>,
    binding_source: Option<Uuid>,
    c: Colors,
    cx: &mut Ui,
) -> Div {
    let columns = page.len().min(3);
    col().gap(px(6.)).children(page.chunks(3).map(|indices| {
        let tiles = indices.iter().map(|&i| {
            let (name, choice, count, missing) = if let Some(group) = policy.groups.get(i) {
                (
                    &group.name,
                    selection(policy, i),
                    group.members.len(),
                    group.selected.is_none(),
                )
            } else {
                let auto = &policy.catalog.as_ref().unwrap().automatic[i - policy.groups.len()];
                (
                    &auto.name,
                    format!("由内核选择 · {}", auto.kind),
                    auto.total as usize,
                    false,
                )
            };
            let selected = active == Some(i);
            let binding = binding_source.map(|source| ClashGroupKey::new(source, name));
            let tint = if missing {
                c.warn
            } else if selected {
                c.cyan
            } else {
                c.ink
            };
            let prefix = if binding.is_some() {
                "exit-group-option"
            } else {
                "clash-group"
            };
            let tile = col().id(SharedString::from(format!("{prefix}-{i}")));
            #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
            let tile = gpui_kit::test::TestSupportExt::test_support(tile);
            tile.role(Role::Button)
                .aria_label(format!("{name} · {choice}"))
                .cursor_pointer()
                .flex_1()
                .min_w_0()
                .gap(px(1.))
                .px(px(11.))
                .py(px(6.))
                .rounded(px(8.))
                .border_1()
                .border_color(rgb(if selected || missing {
                    c.edge(tint)
                } else {
                    c.line
                }))
                .bg(rgb(if selected { c.tint } else { c.surface_alt }))
                .hover(move |s| s.border_color(rgb(c.edge(c.cyan))).bg(rgb(c.tint)))
                .child(
                    row()
                        .gap(px(5.))
                        .child(title(name.clone(), 13., tint).truncate().flex_1().min_w_0())
                        .child(text(count.to_string(), 11.5, c.sub).flex_none()),
                )
                .child(
                    text(choice, 12.5, if selected || missing { tint } else { c.sub }).truncate(),
                )
                .on_click(cx.listener(move |s, _, w, cx| {
                    if let Some(key) = binding {
                        s.apply_egress_mapping(Some(key));
                    } else {
                        s.show_group(Some(i), w, cx);
                    }
                    cx.notify();
                }))
        });
        row()
            .gap(px(8.))
            .children(tiles)
            .children((indices.len()..columns).map(|_| div().flex_1().min_w_0()))
    }))
}
