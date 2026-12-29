//! Local routing rules are displayed alongside, but never written into, a
//! provider's downloaded catalog. An editor may have a different source.
use super::*;
use pagalink_contracts::wire::ClashBinding;

impl Dashboard {
    pub(super) fn bound_routes(&self, policy: &ClashState) -> Vec<ClashRoute> {
        let view = self.client.view();
        let profile = match self.page {
            Page::Details(id) => view.profile(id),
            Page::Edit(Some(_)) => self
                .clash_preview
                .as_ref()
                .and_then(|p| p.draft.as_ref())
                .map(|d| d.profile()),
            _ => None,
        };
        let Some(p) = profile.filter(|p| view.config.has_clash_bindings(p.id)) else {
            return vec![];
        };
        let Some(source) = p.clash_source() else {
            return vec![];
        };
        let names: std::collections::HashMap<_, _> = policy
            .group_names()
            .map(|name| (ClashGroupKey::new(source, name), name))
            .collect();
        view.config
            .rules
            .iter()
            .filter(|r| r.profile == p.id)
            .filter_map(|r| {
                let RuleKind::ClashGroup(group) = r.kind else {
                    return None;
                };
                let target = names.get(&group)?.to_string();
                let hit = ClashBinding {
                    group,
                    pattern: r.pattern.clone(),
                    port: r.port,
                }
                .hit(None);
                Some(ClashRoute { target, hit })
            })
            .collect()
    }

    pub(crate) fn binding_label<'a>(
        &'a self,
        view: &'a View,
        id: Uuid,
        kind: RuleKind,
    ) -> Option<&'a str> {
        let RuleKind::ClashGroup(key) = kind else {
            return None;
        };
        let source = view.profile(id)?.clash_source()?;
        self.binding_policy(view, id)?
            .group_names()
            .find(|name| ClashGroupKey::new(source, name) == key)
    }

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
                "请先在「编辑分流」中拉取订阅并保存，再选择策略组。"
            };
            return panel.child(bar).child(subtitle(message, c));
        };
        let names = policy.group_names().collect::<Vec<_>>();
        let selected = names.iter().position(|name| {
            self.rule_kind == RuleKind::ClashGroup(ClashGroupKey::new(source, name))
        });
        let mut indices = groups::visible_groups(policy, &names);
        if let Some(i) = selected
            && !indices.contains(&i)
        {
            indices.push(i);
        }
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
        } else if matches!(self.rule_kind, RuleKind::ClashGroup(_)) {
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
            panel = panel.child(text(
                "当前为全局或直连模式，切回规则模式后启用此绑定的策略组。",
                13.,
                c.warn,
            ));
        }
        panel
    }
}
