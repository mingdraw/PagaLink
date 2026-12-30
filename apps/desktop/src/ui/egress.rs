//! Desktop controls for the one remaining-traffic exit. Enterprise profiles
//! never enter this selector, and merely looking at a saved policy is offline.
use super::*;
use pagalink_contracts::wire::{ClashChoice, ClashGroupKey, ClashMode};
use pagalink_tun::{ServiceState, Status};

mod rules;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Tab {
    #[default]
    Subscriptions,
    Rules,
    Builtin,
}

#[derive(Default)]
pub(super) struct Editor {
    pub(super) tab: Tab,
    dropdown: bool,
    pub(super) preview_id: Option<Uuid>,
    pub(super) mapping: Option<Mapping>,
    pub(super) page: usize,
    pub(super) query: String,
    pub(super) group_name: Option<Entity<InputState>>,
    pub(super) search: Option<Entity<InputState>>,
    draft: rules::Draft,
    rename: Option<Uuid>,
    pub(super) pending_delete: Option<Uuid>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Mapping {
    pub(super) profile: Uuid,
    pub(super) group: Option<Uuid>,
    version: u64,
}

fn active_policy(view: &View, id: Uuid) -> Option<(SessionId, u64)> {
    let status = view.sessions.get(&id).filter(|s| s.phase == Phase::Ready)?;
    Some((status.id, status.snapshot.as_ref()?.revision))
}

pub(crate) fn mode_label(mode: ClashMode) -> &'static str {
    match mode {
        ClashMode::Rule => "规则",
        ClashMode::Global => "全局",
        ClashMode::Direct => "直连",
    }
}

fn exit_status(v: &View, p: &Profile, c: Colors) -> (String, u32) {
    let phase = v.phase(p.id);
    if phase != Phase::Ready {
        return if let Some(error) = v.connection_error(p.id) {
            (error, c.bad)
        } else if phase.active() {
            (v.phase_label(p.id).to_owned(), c.warn)
        } else {
            ("未启用".into(), c.sub)
        };
    }
    match v.tun {
        Status::Full => ("已启用 · 已接管".into(), c.good),
        Status::Fallback(_) => ("已回退到仅 VPN，系统剩余流量未接管".into(), c.warn),
        Status::Failed(_) => ("网卡异常，系统剩余流量未接管".into(), c.warn),
        _ if matches!(v.service, ServiceState::Missing | ServiceState::Update) => {
            ("已启用 · 请手动安装或更新网卡组件".into(), c.warn)
        }
        _ if !v.config.tunnel_enabled => {
            ("已启用 · 启用虚拟网卡后即可接管系统剩余流量".into(), c.sub)
        }
        _ => ("已启用 · 等待网卡接管".into(), c.warn),
    }
}

fn exit_short_status(v: &View, p: &Profile, c: Colors) -> (&'static str, u32, Option<String>) {
    let phase = v.phase(p.id);
    if phase != Phase::Ready {
        return if let Some(error) = v.connection_error(p.id) {
            ("异常", c.bad, Some(error))
        } else if phase.active() {
            (v.phase_label(p.id), c.warn, None)
        } else {
            ("未启用", c.muted, None)
        };
    }
    match v.tun {
        Status::Full => ("已接管", c.good, None),
        Status::Fallback(_) => ("已回退", c.warn, Some("系统剩余流量未接管".into())),
        Status::Failed(_) => ("网卡异常", c.warn, Some("系统剩余流量未接管".into())),
        _ if matches!(v.service, ServiceState::Missing | ServiceState::Update) => {
            ("待装组件", c.warn, Some("请手动安装或更新网卡组件".into()))
        }
        _ if !v.config.tunnel_enabled => {
            ("待开网卡", c.sub, Some("启用虚拟网卡后接管系统流量".into()))
        }
        _ => ("等待接管", c.warn, None),
    }
}

impl Dashboard {
    pub(super) fn prepare_egress(
        &mut self,
        previous: Page,
        view: &View,
        w: &mut Window,
        cx: &mut Ui,
    ) {
        self.egress.dropdown = false;
        self.egress.pending_delete = None;
        self.egress.rename = None;
        self.egress.mapping = None;
        let cached = self
            .clash_preview
            .is_some()
            .then_some(self.egress.preview_id)
            .flatten();
        self.egress.preview_id = cached;
        self.egress.group_name = None;
        self.egress.search = None;
        if let Page::EgressRule(id) = self.page {
            self.start_egress_rule(id, previous, view, w, cx);
            return;
        }
        if !matches!(self.page, Page::Egress | Page::Rules) {
            self.egress = Default::default();
            self.egress.preview_id = cached;
            return;
        }
        if matches!(previous, Page::EgressRule(_)) {
            self.egress.tab = Tab::Rules;
            self.catalog.show_egress = self.page == Page::Rules;
        }
        let search = field(
            w,
            cx,
            "搜索域名、IP、分组、协议或动作",
            &self.egress.query,
            false,
        );
        self.field_subs
            .push(cx.subscribe(&search, |s, field, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    s.egress.page = 0;
                    s.egress.query = field.read(cx).value().to_string();
                    cx.notify();
                }
            }));
        self.egress.search = Some(search);
        let name = field(w, cx, "自定义分组名，例如 工作", "", false);
        self.field_subs
            .push(on_enter(&name, w, cx, |s, _, cx| s.add_egress_group(cx)));
        self.egress.group_name = Some(name);
        if self.page == Page::Egress {
            self.init_clash_filters(w, cx);
        }
    }

    pub(super) fn poll_egress(&mut self, view: &View, cx: &App) {
        let id = view.selected_egress().map(|p| p.id);
        if self.egress.preview_id != id {
            self.clash = Default::default();
            self.clash_preview = None;
            self.egress.preview_id = id;
            self.egress.mapping = None;
        }
        if let Some(p) = view.selected_egress() {
            if view.phase(p.id).active() {
                self.clash_preview = None;
            } else if view.saved.contains(&p.id) {
                self.poll_saved_policy(view, p, cx);
            }
        }
    }

    pub(super) fn add_egress(&mut self, w: &mut Window, cx: &mut Ui) {
        self.go(Page::Edit(None), w, cx);
        self.select_protocol(Protocol::Mihomo, w, cx);
    }

    pub(super) fn open_egress_rules(&mut self, w: &mut Window, cx: &mut Ui) {
        self.go(Page::Egress, w, cx);
        self.egress.tab = Tab::Rules;
    }

    pub(super) fn switch_egress(&mut self, id: Uuid, enable: bool, w: &mut Window, cx: &mut Ui) {
        self.egress.dropdown = false;
        self.egress.mapping = None;
        let v = self.client.view();
        if !v.profile(id).is_some_and(|p| p.protocol.is_egress()) || self.pending.is_some() {
            return;
        }
        if v.active_egress().is_some_and(|p| p.id == id) {
            return;
        }
        if enable || v.active_egress().is_some() {
            self.connect(id, w, cx);
        } else if Some(id) != v.config.egress.selected {
            let mut next = v.copy_config();
            next.egress.selected = Some(id);
            self.save_at(v.version, next, self.page);
        }
    }

    pub(super) fn persist_exit_choice(&mut self, choice: ClashChoice) {
        let view = self.client.view();
        let Some(p) = view.selected_egress() else {
            return;
        };
        if self.pending.is_some() || view.phase(p.id).active() {
            return;
        }
        let Some(preview) = self
            .clash_preview
            .as_mut()
            .filter(|d| d.reusable(view.version) && d.ready())
        else {
            return;
        };
        let Some(draft) = preview.draft.clone().filter(|d| d.profile().id == p.id) else {
            return;
        };
        preview.choose(choice);
        if preview.missing() {
            self.error = Some("订阅中的节点已变更，请编辑订阅并确认所有策略组。".into());
            return;
        }
        let mut config = view.copy_config();
        config.clash_defaults.insert(p.id, preview.defaults.clone());
        let edit = crate::backend::clash::ClashEdit { link: None, draft };
        match self
            .client
            .send(Action::SaveMihomo(view.version, config, p.id, edit))
        {
            Ok(()) => self.pending = Some((view.version, self.page)),
            Err(e) => {
                self.clash_preview = None;
                self.error = Some(e.to_string());
            }
        }
    }

    fn exit_switcher(
        &self,
        v: &View,
        selected: Uuid,
        compact: bool,
        c: Colors,
        cx: &mut Ui,
    ) -> Div {
        let profiles = v.egress_profiles();
        let count = profiles.clone().count();
        let option = |p: &Profile, cx: &mut Ui| {
            let id = p.id;
            btn(
                cx,
                c,
                format!("exit-select-{id}"),
                if selected == id { "check" } else { "" },
                p.alias.clone(),
                Style::Protocol(selected == id),
                move |s, w, cx| s.switch_egress(id, false, w, cx),
            )
        };
        let switcher = row().flex_1().min_w_0().gap(px(6.));
        if (compact && count <= 2) || (!compact && count <= 3) {
            return switcher
                .when(!compact, |r| r.max_w(px(count as f32 * 170.)))
                .children(profiles.map(|p| option(p, cx)));
        }
        let name = v.profile(selected).map_or("", |p| &p.alias);
        let label = if compact {
            format!("{name} ({count})")
        } else {
            format!("{name}  ·  {count} 个订阅")
        };
        let trigger = btn(
            cx,
            c,
            "exit-select-menu",
            "chevron-down",
            label,
            Style::Protocol(true),
            |s, _, _| s.egress.dropdown = !s.egress.dropdown,
        );
        let mut switcher = switcher
            .relative()
            .when(!compact, |r| r.max_w(px(320.)))
            .child(trigger);
        if self.egress.dropdown {
            let list = col()
                .id("exit-options")
                .max_h(px(172.))
                .overflow_y_scroll()
                .gap(px(4.))
                .children(profiles.map(|p| row().w_full().child(option(p, cx))));
            let menu = card(c)
                .id("exit-menu")
                .occlude()
                .absolute()
                .left_0()
                .top(px(36.))
                .w_full()
                .p(px(6.))
                .child(list)
                .on_mouse_down_out(cx.listener(|s, _, _, cx| {
                    s.egress.dropdown = false;
                    cx.notify();
                }));
            switcher = switcher.child(deferred(menu));
        }
        switcher
    }

    pub(super) fn exit_hero_card(&self, v: &View, narrow: bool, c: Colors, cx: &mut Ui) -> Div {
        let selected = v.selected_egress();
        let Some(p) = selected else {
            let head = row()
                .w_full()
                .gap(px(6.))
                .justify_between()
                .child(
                    row()
                        .flex_1()
                        .min_w_0()
                        .gap(px(6.))
                        .child(protocol_icon(Protocol::Mihomo, 15., c))
                        .child(
                            title("流量出口", if narrow { 12.5 } else { 13.5 }, c.ink).flex_none(),
                        )
                        .child(state_chip("未配置", c.muted, c)),
                )
                .when(!v.temporary, |r| {
                    r.child(btn(
                        cx,
                        c,
                        "exit-add",
                        "plus",
                        if narrow { "添加" } else { "添加订阅" },
                        Style::Primary,
                        |s, w, cx| s.add_egress(w, cx),
                    ))
                });
            let body = col()
                .flex_1()
                .px(px(if narrow { 11. } else { 14. }))
                .py(px(12.))
                .gap(px(8.))
                .justify_between()
                .child(head)
                .child(text(
                    "添加 Clash 订阅后，未命中企业 VPN 的剩余流量可经由出口规则与策略组分流。",
                    11.5,
                    c.sub,
                ))
                .child(
                    row()
                        .w_full()
                        .gap(px(6.))
                        .justify_between()
                        .child(
                            text("当前剩余流量直连原网络。", 11.5, c.muted)
                                .flex_1()
                                .min_w_0(),
                        )
                        .child(btn(
                            cx,
                            c,
                            "exit-manage",
                            "chevron-right",
                            "出口规则",
                            Style::Link,
                            |s, w, cx| s.go(Page::Egress, w, cx),
                        )),
                );
            return col()
                .w_full()
                .h_full()
                .gap_0()
                .rounded(px(12.))
                .bg(rgb(c.card))
                .border_1()
                .border_color(rgb(c.line))
                .shadow(c.card_shadow())
                .child(body);
        };
        let id = p.id;
        let active = v.phase(id).active();
        let (short_label, tint, detail) = exit_short_status(v, p, c);
        let border_color = if tint == c.good || tint == c.bad || tint == c.warn {
            c.edge(tint)
        } else {
            c.line
        };
        let head = row()
            .w_full()
            .gap(px(6.))
            .justify_between()
            .child(
                row()
                    .flex_1()
                    .min_w_0()
                    .gap(px(6.))
                    .child(protocol_icon(Protocol::Mihomo, 15., c))
                    .child(title("流量出口", if narrow { 12.5 } else { 13.5 }, c.ink).flex_none())
                    .child(state_chip(short_label, tint, c)),
            )
            .child(btn(
                cx,
                c,
                "exit-toggle",
                "power",
                if active { "停用" } else { "启用" },
                if active {
                    Style::Normal
                } else {
                    Style::Primary
                },
                move |s, w, cx| {
                    if active {
                        s.send(Action::Stop(id))
                    } else {
                        s.switch_egress(id, true, w, cx)
                    }
                },
            ));
        let sub_row = row()
            .w_full()
            .gap(px(6.))
            .child(self.exit_switcher(v, id, true, c, cx))
            .when(!v.temporary, |r| {
                r.child(btn(
                    cx,
                    c,
                    "exit-add",
                    "plus",
                    "",
                    Style::Normal,
                    |s, w, cx| s.add_egress(w, cx),
                ))
            });
        let mode_row = {
            let mut r = row().w_full().gap(px(6.)).items_center();
            if let Some(policy) = self.binding_policy(v, id) {
                let session = active_policy(v, id);
                let mut modes = row()
                    .flex_none()
                    .gap(px(2.))
                    .rounded(px(8.))
                    .bg(rgb(c.base))
                    .p(px(2.));
                for mode in [ClashMode::Rule, ClashMode::Global, ClashMode::Direct] {
                    let on = mode == policy.mode;
                    modes = modes.child(btn(
                        cx,
                        c,
                        format!("exit-mode-{mode:?}"),
                        "",
                        mode_label(mode),
                        Style::Segment(on),
                        move |s, w, cx| {
                            if !on {
                                s.show_group(None, w, cx);
                                s.choose_clash(session, ClashChoice::Mode(mode));
                            }
                        },
                    ));
                }
                r = r.child(modes);
            } else {
                r = r.child(text("未读取分流配置", 11.5, c.muted).truncate().min_w_0());
            }
            r.child(div().flex_1()).child(btn(
                cx,
                c,
                "exit-manage",
                "chevron-right",
                if narrow { "管理" } else { "管理与规则" },
                Style::Link,
                |s, w, cx| s.go(Page::Egress, w, cx),
            ))
        };
        let mut body = col()
            .flex_1()
            .px(px(if narrow { 11. } else { 14. }))
            .py(px(12.))
            .gap(px(8.))
            .justify_between()
            .child(head)
            .child(sub_row)
            .child(mode_row);
        if let Some(msg) = detail {
            let retry = matches!(v.tun, Status::Fallback(_)) && v.egress_locks_tunnel_mode();
            body = body.child(
                row()
                    .w_full()
                    .gap(px(6.))
                    .justify_between()
                    .child(text(msg, 11.5, tint).flex_1().min_w_0())
                    .when(retry, |r| {
                        r.child(btn(
                            cx,
                            c,
                            "exit-retry",
                            "refresh-cw",
                            "重试全部流量",
                            Style::Link,
                            |s, _, _| s.send(Action::RetryTunnel),
                        ))
                    }),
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
            .child(body)
    }

    pub(super) fn exit_strip(&self, v: &View, c: Colors, cx: &mut Ui) -> Div {
        let home = self.page == Page::Home;
        let mut panel = card(c).py(px(9.)).px(px(14.)).gap(px(5.));
        let selected = v.selected_egress();
        let mut head = row()
            .gap(px(8.))
            .child(protocol_icon(Protocol::Mihomo, 18., c))
            .child(title("流量出口", 14., c.ink));
        if let Some(p) = selected {
            let (status, tint) = exit_status(v, p, c);
            head = head.child(text(status, 12., tint).truncate().min_w_0().flex_1());
            if matches!(v.tun, Status::Fallback(_)) && v.egress_locks_tunnel_mode() {
                head = head.child(btn(
                    cx,
                    c,
                    "exit-retry",
                    "refresh-cw",
                    "重试全部流量",
                    Style::Link,
                    |s, _, _| s.send(Action::RetryTunnel),
                ));
            }
        } else {
            head = head.child(
                subtitle("未配置，剩余流量直连原网络", c)
                    .truncate()
                    .flex_1()
                    .min_w_0(),
            );
        }
        if !v.temporary {
            head = head.child(btn(
                cx,
                c,
                "exit-add",
                "plus",
                "添加订阅",
                Style::Link,
                |s, w, cx| s.add_egress(w, cx),
            ));
        }
        if home {
            head = head.child(btn(
                cx,
                c,
                "exit-manage",
                "chevron-right",
                "管理与规则",
                Style::Link,
                |s, w, cx| s.go(Page::Egress, w, cx),
            ));
        } else if let Some(id) = selected.map(|p| p.id) {
            let session = active_policy(v, id);
            let busy = v.phase(id).active() && session.is_none();
            head = head.child(btn(
                cx,
                c,
                "exit-update",
                "refresh-cw",
                "更新订阅",
                if busy { Style::Disabled } else { Style::Link },
                move |s, w, cx| {
                    if let Some((session, _)) = session {
                        s.send(Action::Refresh(session));
                    } else {
                        s.go(Page::Edit(Some(id)), w, cx);
                        s.fetch_clash(Some(id), w, cx);
                    }
                },
            ));
        }
        panel = panel.child(head);
        let Some(p) = selected else { return panel };
        let id = p.id;
        let active = v.phase(id).active();
        let mut controls = row().gap(px(10.)).child(
            row()
                .flex_1()
                .min_w_0()
                .child(self.exit_switcher(v, id, false, c, cx)),
        );
        if let Some(policy) = self.binding_policy(v, id) {
            let session = active_policy(v, id);
            let mut modes = row().gap(px(2.)).rounded(px(8.)).bg(rgb(c.base)).p(px(2.));
            for mode in [ClashMode::Rule, ClashMode::Global, ClashMode::Direct] {
                let on = mode == policy.mode;
                modes = modes.child(btn(
                    cx,
                    c,
                    format!("exit-mode-{mode:?}"),
                    "",
                    mode_label(mode),
                    Style::Segment(on),
                    move |s, w, cx| {
                        if !on {
                            s.show_group(None, w, cx);
                            s.choose_clash(session, ClashChoice::Mode(mode));
                        }
                    },
                ));
            }
            controls = controls.child(modes);
        }
        controls = controls.child(btn(
            cx,
            c,
            "exit-toggle",
            "power",
            if active {
                "停用出口"
            } else {
                "启用出口"
            },
            if active {
                Style::Normal
            } else {
                Style::Primary
            },
            move |s, w, cx| {
                if active {
                    s.send(Action::Stop(id))
                } else {
                    s.switch_egress(id, true, w, cx)
                }
            },
        ));
        panel.child(controls)
    }

    pub(super) fn egress_page(&self, v: &View, c: Colors, cx: &mut Ui) -> Div {
        let mut page = col().gap(px(12.));
        let tab = self.egress.tab;
        let Some(p) = v.selected_egress() else {
            return if tab == Tab::Rules {
                page.child(self.egress_rules(v, c, cx))
            } else {
                page.child(
                    card(c)
                        .child(title("还没有订阅", 16., c.ink))
                        .child(subtitle(
                            "添加并拉取订阅后，可在这里切换节点和设置分组映射。",
                            c,
                        )),
                )
            };
        };
        let policy = self.binding_policy(v, p.id);
        if tab == Tab::Rules {
            return page.child(self.egress_rules(v, c, cx));
        }
        if tab == Tab::Subscriptions {
            let mut list = card(c).p(px(14.)).gap(px(8.)).child(title(
                format!("已保存的订阅  ·  {}", v.egress_profiles().count()),
                15.,
                c.ink,
            ));
            for profile in v.egress_profiles() {
                let id = profile.id;
                let selected = id == p.id;
                let mut item = row()
                    .child(
                        title(
                            profile.alias.clone(),
                            13.,
                            if selected { c.cyan } else { c.ink },
                        )
                        .min_w_0()
                        .truncate()
                        .flex_1(),
                    )
                    .child(status_badge(v, id, c));
                if !v.phase(id).active() {
                    item = item.child(btn(
                        cx,
                        c,
                        format!("exit-start-{id}"),
                        "",
                        if v.active_egress().is_some() {
                            "切换启用"
                        } else {
                            "启用"
                        },
                        Style::Link,
                        move |s, w, cx| s.switch_egress(id, true, w, cx),
                    ));
                }
                list = list.child(
                    item.child(btn(
                        cx,
                        c,
                        format!("exit-edit-{id}"),
                        "pencil",
                        "编辑订阅",
                        Style::Normal,
                        move |s, w, cx| s.go(Page::Edit(Some(id)), w, cx),
                    ))
                    .child(btn(
                        cx,
                        c,
                        format!("exit-delete-{id}"),
                        "trash",
                        "删除",
                        Style::Danger,
                        move |s, w, cx| s.go(Page::Delete(id), w, cx),
                    )),
                );
            }
            page = page.child(list);
        }
        if let Some(policy) = policy {
            if tab == Tab::Builtin {
                self.subscription_rules(policy, c, cx)
            } else {
                page.child(self.clash_panel(active_policy(v, p.id), policy, c, cx))
                    .child(self.exit_mappings(v, p, c, cx))
            }
        } else {
            let msg = if let Some(err) = self
                .clash_preview
                .as_ref()
                .and_then(clash::Preview::load_error)
            {
                err.to_string()
            } else if v.phase(p.id).active()
                || self
                    .clash_preview
                    .as_ref()
                    .is_some_and(clash::Preview::is_pending)
            {
                "正在读取策略组和分流规则…".into()
            } else {
                "没有可用的节点缓存，请更新订阅并保存。".into()
            };
            page.child(card(c).child(subtitle(msg, c)))
        }
    }

    pub(super) fn egress_header(&self, v: &View, c: Colors, cx: &mut Ui) -> Div {
        let mut bar = row()
            .gap(px(8.))
            .flex_wrap()
            .child(btn(
                cx,
                c,
                "exit-back",
                "chevron-left",
                "返回连接概览",
                Style::Link,
                |s, w, cx| s.go(Page::Home, w, cx),
            ))
            .child(div().flex_1());
        for (tab, name) in [
            (Tab::Subscriptions, "订阅与策略组"),
            (Tab::Rules, "出口路由规则"),
            (Tab::Builtin, "订阅内置规则"),
        ] {
            bar = bar.child(btn(
                cx,
                c,
                format!("exit-tab-{name}"),
                "",
                name,
                if tab == self.egress.tab {
                    Style::On
                } else {
                    Style::Normal
                },
                move |s, _, _| {
                    s.egress.tab = tab;
                    s.egress.mapping = None;
                    s.egress.pending_delete = None;
                    s.scroll.set_offset(point(px(0.), px(0.)));
                },
            ));
        }
        col()
            .gap(px(8.))
            .flex_none()
            .child(bar)
            .child(self.exit_strip(v, c, cx))
    }
}
