//! Choose a group for this subscription. Rules only hold the stable local group id.
use super::*;

impl Dashboard {
    pub(crate) fn binding_picker(&self, view: &View, p: &Profile, c: Colors, cx: &mut Ui) -> Div {
        let mut panel = col().gap(px(8.));
        let mut bar = row().child(title("目标策略组", 13., c.ink));
        let (Some(policy), Some(source)) = (self.binding_policy(view, p.id), p.clash_source())
        else {
            let message = if view.phase(p.id).active() {
                "正在等待当前会话的策略组…"
            } else if self.clash_preview.as_ref().is_some_and(Preview::is_pending) {
                "正在读取已保存的策略组…"
            } else if let Some(error) = self.clash_preview.as_ref().and_then(Preview::load_error) {
                return panel.child(bar).child(text(error.to_string(), 13., c.bad));
            } else {
                "请先在「编辑订阅」中拉取订阅并保存，再选择策略组。"
            };
            return panel.child(bar).child(subtitle(message, c));
        };
        let names = policy.group_names().collect::<Vec<_>>();
        let Some(mapping) = self.egress.mapping.filter(|m| m.profile == p.id) else {
            return panel;
        };
        let key = view
            .config
            .egress
            .subscriptions
            .get(&p.id)
            .and_then(|m| match mapping.group {
                Some(group) => m.group_map.get(&group).copied(),
                None => m.default_proxy_group,
            });
        let selected = names
            .iter()
            .position(|name| Some(ClashGroupKey::new(source, name)) == key);
        let indices: Vec<_> = (0..names.len()).collect();
        let pages = indices.len().div_ceil(GROUPS);
        let initial = indices
            .iter()
            .position(|&i| Some(i) == selected)
            .unwrap_or(0)
            / GROUPS;
        let page = self
            .clash
            .binding_page
            .unwrap_or(initial)
            .min(pages.saturating_sub(1));
        bar = bar.child(if let Some(i) = selected {
            text(names[i].to_string(), 13., c.cyan)
                .truncate()
                .flex_1()
                .min_w_0()
        } else if key.is_some() {
            text("原组已失效，请重新选择", 13., c.bad).flex_1()
        } else {
            text("请选择", 13., c.sub).flex_1()
        });
        if pages > 1 {
            bar = bar.child(subtitle(format!("{} / {pages}", page + 1), c));
            for (n, id, label) in [
                (page.checked_sub(1), "binding-prev", "上一页"),
                (
                    (page + 1 < pages).then_some(page + 1),
                    "binding-next",
                    "下一页",
                ),
            ] {
                if let Some(n) = n {
                    bar = bar.child(btn(cx, c, id, "", label, Style::Link, move |s, _, _| {
                        s.clash.binding_page = Some(n);
                    }));
                }
            }
        }
        panel = panel.child(bar);
        let start = page * GROUPS;
        if indices.is_empty() {
            return panel.child(subtitle("当前配置没有可用的策略组。", c));
        }
        panel = panel.child(groups::tiles(
            policy,
            &indices[start..(start + GROUPS).min(indices.len())],
            selected,
            Some(source),
            c,
            cx,
        ));
        if policy.mode != ClashMode::Rule {
            panel = panel.child(text("切回规则模式后使用此映射。", 13., c.warn));
        }
        panel
    }
}
