//! GPU-rendered menubar / tray popover control center for one-click VPN and tunnel control.
use super::Destination;
use crate::{
    backend::{Action, Client, View},
    ui::{
        Page, Telemetry, badge, brand, bytes, col, components, icon, line, mono_font,
        protocol_icon, row, subtitle, telemetry, text, theme, title,
    },
};
use gpui_kit::{
    component::input::{Input, InputEvent, InputState},
    prelude::FluentBuilder as _,
    *,
};
use pagalink_contracts::{Phase, Profile, Uuid};
use std::{
    collections::HashMap,
    rc::Rc,
    sync::{Arc, Mutex},
};

pub(crate) const POPOVER_WIDTH: f32 = 360.;

const HEADER_COMPACT_H: f32 = 46.;
const HEADER_LIVE_H: f32 = 78.;
const STRIP_H: f32 = 40.;
const SECTION_H: f32 = 32.;
const SEARCH_H: f32 = 38.;
const ALERT_ROW_H: f32 = 30.;
const FOOTER_H: f32 = 42.;
const ROW_COMPACT_H: f32 = 38.;
const ROW_ACTIVE_H: f32 = 48.;
const MAX_VISIBLE_VPNS: usize = 4;

const FILTER_THRESHOLD: usize = 5;
const SEARCH_BUTTON_THRESHOLD: usize = 5;
const SEARCH_AUTO_THRESHOLD: usize = 8;

/// Estimate popover height from visible rows, state, search bar, and alert banners
/// so the window aligns cleanly to whole rows without blank space or mid-row clipping.
fn desired_height(view: &View, visible_profiles: &[&Profile], search_open: bool) -> f32 {
    let total = view.matrix_profiles().count();
    let online = view
        .matrix_profiles()
        .filter(|p| view.phase(p.id) == Phase::Ready)
        .count();
    let header_h = if online > 0 {
        HEADER_LIVE_H
    } else {
        HEADER_COMPACT_H
    };
    let unresolved = view
        .conflicts
        .items
        .iter()
        .filter(|i| i.selected.is_none())
        .count();
    let waiting = view
        .matrix_profiles()
        .any(|p| view.phase(p.id) == Phase::Waiting)
        || view.node_question.is_some();
    let alert_count = usize::from(waiting) + usize::from(unresolved > 0);
    let alert_h = match alert_count {
        0 => 0.,
        1 => ALERT_ROW_H + 8.,
        _ => ALERT_ROW_H * 2. + 6. + 8.,
    };
    let section_h = if total > 0 { SECTION_H } else { 0. };
    let search_h = if search_open && total >= SEARCH_BUTTON_THRESHOLD {
        SEARCH_H
    } else {
        0.
    };
    let list_h = if total == 0 || visible_profiles.is_empty() {
        56.
    } else {
        let shown = visible_profiles.len().min(MAX_VISIBLE_VPNS);
        let expanded_count = visible_profiles
            .iter()
            .filter(|p| view.phase(p.id) != Phase::Offline || view.approval_notice(p.id).is_some())
            .count()
            .min(shown);
        let rows_h =
            expanded_count as f32 * ROW_ACTIVE_H + (shown - expanded_count) as f32 * ROW_COMPACT_H;
        rows_h + shown.saturating_sub(1) as f32 + 10.
    };
    // Reserve a strip for the local entrance, plus the egress strip when shown.
    let egress_h = if view.config.show_egress { STRIP_H } else { 0. };
    (2. + header_h
        + 1.
        + STRIP_H
        + egress_h
        + alert_h
        + section_h
        + search_h
        + list_h
        + 10.
        + FOOTER_H)
        .min(540.)
}

pub(crate) fn popover_height(view: &View) -> f32 {
    let all: Vec<&Profile> = view.matrix_profiles().collect();
    let search_open = view.matrix_profiles().count() >= SEARCH_AUTO_THRESHOLD;
    desired_height(view, &all, search_open)
}

#[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
macro_rules! with_test_id {
    ($node:expr) => {
        gpui_kit::test::TestSupportExt::test_support($node)
    };
}
#[cfg(not(any(test, all(feature = "visual-check", debug_assertions))))]
macro_rules! with_test_id {
    ($node:expr) => {
        $node
    };
}

enum SubLine {
    Approval,
    LiveRates(f64, f64),
    ConnectedBytes(u64, u64),
    Phase(&'static str),
}

fn render_header(
    online: usize,
    total: usize,
    rx_rate: f64,
    tx_rate: f64,
    series: Vec<(f64, f64)>,
    c: theme::Colors,
) -> Div {
    let live = online > 0;
    let right = if live {
        with_test_id!(row().id("tray-header-rates"))
            .gap(px(8.))
            .child(
                text(
                    format!("↓ {}", telemetry::format_rate(rx_rate)),
                    11.,
                    c.cyan,
                )
                .font_family(mono_font()),
            )
            .child(
                text(
                    format!("↑ {}", telemetry::format_rate(tx_rate)),
                    11.,
                    c.violet,
                )
                .font_family(mono_font()),
            )
            .into_any_element()
    } else {
        row()
            .child(text(
                if total == 0 {
                    "未添加"
                } else {
                    "全部离线"
                },
                11.,
                c.muted,
            ))
            .into_any_element()
    };

    col()
        .flex_none()
        .w_full()
        .h(px(if live {
            HEADER_LIVE_H
        } else {
            HEADER_COMPACT_H
        }))
        .px(px(14.))
        .gap(px(6.))
        .justify_center()
        .child(
            row()
                .w_full()
                .justify_between()
                .child(
                    row()
                        .gap(px(7.))
                        .child(brand(20.))
                        .child(title("PagaLink", 14., c.ink).font_weight(FontWeight::BOLD))
                        .child(
                            badge(
                                format!("{online}/{total}"),
                                if live { c.good } else { c.muted },
                                c.soft(if live { c.good } else { c.muted }),
                            )
                            .font_family(mono_font()),
                        ),
                )
                .child(right),
        )
        .when(live, |d| {
            d.child(
                with_test_id!(div().id("tray-sparkline"))
                    .w_full()
                    .h(px(28.))
                    .child(components::sparkline(series, 28., c)),
            )
        })
}

fn render_alert_banner(
    id: &'static str,
    icon_name: &'static str,
    label: impl Into<SharedString>,
    c: theme::Colors,
) -> Stateful<Div> {
    row()
        .id(id)
        .h(px(ALERT_ROW_H))
        .px(px(10.))
        .gap(px(6.))
        .rounded(px(8.))
        .bg(rgb(c.soft(c.warn)))
        .border_1()
        .border_color(rgb(c.edge(c.warn)))
        .child(icon(icon_name, 13., c.warn))
        .child(text(label, 11.5, c.warn).flex_1().truncate())
        .child(icon("chevron-right", 13., c.warn))
}

fn render_row_separator(c: theme::Colors, transparent: bool) -> Div {
    div().flex_none().h(px(1.)).when(!transparent, |d| {
        d.mx(px(8.))
            .bg(theme::rgba_hex(c.line, if c.dark { 0x70 } else { 0x99 }))
    })
}

fn render_row_info(
    profile: &Profile,
    color: u32,
    expanded: bool,
    sub_line: SubLine,
    c: theme::Colors,
) -> Stateful<Div> {
    let id = profile.id;
    let alias = profile.alias.clone();
    let protocol_label = profile.protocol.label();
    let icon_well = row()
        .flex_none()
        .size(px(24.))
        .justify_center()
        .rounded(px(6.))
        .bg(rgb(c.soft(if expanded { color } else { c.muted })))
        .when(expanded, |well| {
            well.border_1().border_color(rgb(c.edge(color)))
        })
        .child(protocol_icon(profile.protocol, 16., c));

    let body = if expanded {
        let detail = match sub_line {
            SubLine::Approval => text("等待确认证书", 10.5, c.warn).truncate(),
            SubLine::LiveRates(rx, tx) => div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(8.))
                .truncate()
                .child(
                    text(format!("↓ {}", telemetry::format_rate(rx)), 10.5, c.cyan)
                        .font_family(mono_font()),
                )
                .child(
                    text(format!("↑ {}", telemetry::format_rate(tx)), 10.5, c.violet)
                        .font_family(mono_font()),
                ),
            SubLine::ConnectedBytes(rx, tx) => div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(4.))
                .truncate()
                .child(text("已连接", 10.5, c.good))
                .child(text("·", 10.5, c.muted))
                .child(
                    text(format!("↓ {} ↑ {}", bytes(rx), bytes(tx)), 10.5, c.sub)
                        .font_family(mono_font()),
                ),
            SubLine::Phase(label) => text(label, 10.5, color).truncate(),
        };
        col()
            .flex_1()
            .min_w_0()
            .gap_0()
            .child(
                row()
                    .gap(px(6.))
                    .min_w_0()
                    .child(title(alias, 13., c.ink).truncate())
                    .child(
                        text(protocol_label, 10.5, c.sub)
                            .flex_none()
                            .font_family(mono_font()),
                    ),
            )
            .child(detail)
    } else {
        row()
            .flex_1()
            .min_w_0()
            .gap(px(6.))
            .child(title(alias, 13., c.ink).truncate())
            .child(
                text(protocol_label, 10.5, c.muted)
                    .flex_none()
                    .font_family(mono_font())
                    .px(px(5.))
                    .py(px(1.))
                    .rounded(px(4.))
                    .bg(rgb(c.card)),
            )
    };

    row()
        .id(SharedString::from(format!("tray-vpn-{id}")))
        .flex_1()
        .min_w_0()
        .h_full()
        .gap(px(8.))
        .cursor_pointer()
        .child(icon_well)
        .child(body)
}

fn render_install_pill(c: theme::Colors) -> Stateful<Div> {
    row()
        .id("tray-install-service")
        .h(px(24.))
        .px(px(9.))
        .rounded_full()
        .cursor_pointer()
        .bg(rgb(c.soft(c.warn)))
        .border_1()
        .border_color(rgb(c.edge(c.warn)))
        .role(Role::Button)
        .aria_label("安装网卡组件")
        .child(text("去安装", 11., c.warn).font_weight(FontWeight::SEMIBOLD))
}

fn render_footer_item(
    id: &'static str,
    name: &'static str,
    label: &'static str,
    c: theme::Colors,
) -> Stateful<Div> {
    row()
        .id(id)
        .h(px(28.))
        .px(px(8.))
        .gap(px(5.))
        .rounded(px(7.))
        .cursor_pointer()
        .hover(move |s| s.bg(rgb(c.elevated)))
        .role(Role::Button)
        .aria_label(label)
        .child(icon(name, 13., c.sub))
        .child(text(label, 11.5, c.ink))
}

pub(crate) type OpenCallback = Rc<dyn Fn(Destination, &mut App)>;
pub(crate) type CloseCallback = Rc<dyn Fn(&mut Window, &mut App)>;

#[derive(Clone, Copy)]
enum PartKind {
    Header,
    Row(Uuid),
}

struct PopoverPart {
    popover: WeakEntity<TrayPopover>,
    kind: PartKind,
    #[cfg(test)]
    draws: usize,
}

impl Render for PopoverPart {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        #[cfg(test)]
        {
            self.draws += 1;
        }
        let kind = self.kind;
        self.popover
            .update(cx, |popover, cx| {
                let c = theme::Colors::new(popover.dark);
                let v = popover.frame.clone();
                match kind {
                    PartKind::Header => popover.render_header_part(&v, c).into_any_element(),
                    PartKind::Row(id) => v
                        .matrix_profiles()
                        .find(|p| p.id == id)
                        .map(|p| popover.render_vpn_row(&v, p, c, cx).into_any_element())
                        .unwrap_or_else(|| div().into_any_element()),
                }
            })
            .unwrap_or_else(|_| div().into_any_element())
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum PanelFrame {
    /// macOS draws its own rounded border over a blurred translucent window.
    Rounded { outer: f32, footer_bottom: f32 },
    /// Windows 11 DWM owns the native rounded corners, shadow, and 1 px border.
    NativeDwm,
    /// Windows 10 (or headless Windows) falls back to square corners with a 1 px border.
    SquareBordered,
}

impl PanelFrame {
    fn outer_radius(self) -> Option<f32> {
        match self {
            Self::Rounded { outer, .. } => Some(outer),
            Self::NativeDwm | Self::SquareBordered => None,
        }
    }

    fn footer_bottom_radius(self) -> Option<f32> {
        match self {
            Self::Rounded { footer_bottom, .. } => Some(footer_bottom),
            Self::NativeDwm | Self::SquareBordered => None,
        }
    }

    fn draw_border(self) -> bool {
        !matches!(self, Self::NativeDwm)
    }
}

fn panel_frame(is_windows: bool, win_native_chrome: bool) -> PanelFrame {
    if !is_windows {
        PanelFrame::Rounded {
            outer: 13.,
            footer_bottom: 12.,
        }
    } else if win_native_chrome {
        PanelFrame::NativeDwm
    } else {
        PanelFrame::SquareBordered
    }
}

pub(crate) struct TrayPopover {
    client: Client,
    telemetry: Arc<Mutex<Telemetry>>,
    on_open: OpenCallback,
    on_close: CloseCallback,
    focus: FocusHandle,
    scroll: ScrollHandle,
    online_only: bool,
    search_open: bool,
    search: Option<Entity<InputState>>,
    last_height: f32,
    last_shown: usize,
    frame: Arc<View>,
    dark: bool,
    win_native_chrome: bool,
    header_part: Entity<PopoverPart>,
    row_parts: HashMap<Uuid, Entity<PopoverPart>>,
    _search_sub: Option<Subscription>,
    _activation: Subscription,
    _appearance: Subscription,
}

impl TrayPopover {
    pub(crate) fn new(
        client: Client,
        telemetry: Arc<Mutex<Telemetry>>,
        on_open: OpenCallback,
        on_close: CloseCallback,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus = cx.focus_handle();
        window.focus(&focus, cx);
        let dismiss = on_close.clone();
        let _activation = cx.observe_window_activation(window, move |_, window, cx| {
            if !window.is_window_active() {
                dismiss(window, cx);
            }
        });
        let _appearance = cx.observe_window_appearance(window, |this, window, cx| {
            if this.client.view().config.appearance == pagalink_contracts::Appearance::Auto {
                let dark = crate::desktop::is_system_dark(window.appearance());
                if gpui_kit::component::Theme::global(cx).is_dark() != dark {
                    crate::desktop::set_theme(dark, cx);
                }
                cx.notify();
            }
        });
        let view = client.view();
        let total = view.matrix_profiles().count();
        let search_open = total >= SEARCH_AUTO_THRESHOLD;
        let last_height = f32::from(window.viewport_size().height);
        let dark = view
            .config
            .appearance
            .is_dark(crate::desktop::is_system_dark(window.appearance()));
        #[cfg(target_os = "windows")]
        let win_native_chrome =
            super::windows::apply_popover_chrome(theme::Colors::new(dark).border_glow, dark);
        #[cfg(not(target_os = "windows"))]
        let win_native_chrome = false;
        let weak = cx.weak_entity();
        let header_part = cx.new(|_| PopoverPart {
            popover: weak.clone(),
            kind: PartKind::Header,
            #[cfg(test)]
            draws: 0,
        });
        let row_parts = view
            .matrix_profiles()
            .map(|p| {
                let id = p.id;
                let part = cx.new(|_| PopoverPart {
                    popover: weak.clone(),
                    kind: PartKind::Row(id),
                    #[cfg(test)]
                    draws: 0,
                });
                (id, part)
            })
            .collect();
        let mut this = Self {
            client,
            telemetry,
            on_open,
            on_close,
            focus,
            scroll: ScrollHandle::new(),
            online_only: false,
            search_open,
            search: None,
            last_height,
            last_shown: total,
            frame: view,
            dark,
            win_native_chrome,
            header_part,
            row_parts,
            _search_sub: None,
            _activation,
            _appearance,
        };
        if search_open {
            // Initialize search without stealing initial focus so Escape still dismisses immediately.
            this.ensure_search(window, cx);
        }
        this
    }

    fn render_header_part(&self, v: &View, c: theme::Colors) -> Div {
        let total = v.matrix_profiles().count();
        let online = v
            .matrix_profiles()
            .filter(|p| v.phase(p.id) == Phase::Ready)
            .count();
        let (rx_rate, tx_rate, series) = self
            .telemetry
            .lock()
            .map(|t| {
                let (rx, tx) = t.total_rates();
                (rx, tx, t.series())
            })
            .unwrap_or((0.0, 0.0, vec![]));
        render_header(online, total, rx_rate, tx_rate, series, c)
    }

    fn sync_row_parts(&mut self, view: &View, cx: &mut Context<Self>) {
        let weak = cx.weak_entity();
        self.row_parts
            .retain(|id, _| view.matrix_profiles().any(|p| p.id == *id));
        for p in view.matrix_profiles() {
            self.row_parts.entry(p.id).or_insert_with(|| {
                let id = p.id;
                cx.new(|_| PopoverPart {
                    popover: weak.clone(),
                    kind: PartKind::Row(id),
                    #[cfg(test)]
                    draws: 0,
                })
            });
        }
    }

    fn notify_all_parts(&self, cx: &mut Context<Self>) {
        App::notify(cx, self.header_part.entity_id());
        for part in self.row_parts.values() {
            App::notify(cx, part.entity_id());
        }
    }

    fn notify_changed_parts(&self, old: &View, new: &View, cx: &mut Context<Self>) -> bool {
        let mut structural = !Arc::ptr_eq(&old.config, &new.config)
            || old.version != new.version
            || !Arc::ptr_eq(&old.conflicts, &new.conflicts)
            || old.start_errors != new.start_errors
            || old.tun != new.tun
            || old.service != new.service
            || old.socks.len() != new.socks.len()
            || old.socks.keys().any(|k| !new.socks.contains_key(k))
            || old.node_question != new.node_question
            || old.sessions.len() != new.sessions.len();
        let mut traffic = false;
        for profile in &new.config.profiles {
            let id = profile.id;
            let approval_changed =
                old.approval_notice(id).is_some() != new.approval_notice(id).is_some();
            let (row_structural, row_traffic) = match (old.sessions.get(&id), new.sessions.get(&id))
            {
                (None, None) => (approval_changed, false),
                (Some(a), Some(b))
                    if a.id == b.id
                        && a.phase == b.phase
                        && a.error == b.error
                        && a.authenticated == b.authenticated
                        && a.synced_at == b.synced_at
                        && a.last_grants == b.last_grants
                        && a.snapshot.as_ref().map(|s| s.revision)
                            == b.snapshot.as_ref().map(|s| s.revision)
                        && a.challenge.as_ref().map(|q| q.id)
                            == b.challenge.as_ref().map(|q| q.id) =>
                {
                    (
                        approval_changed,
                        a.sent != b.sent || a.received != b.received,
                    )
                }
                _ => (true, false),
            };
            structural |= row_structural;
            traffic |= row_traffic;
            if (row_structural || row_traffic)
                && let Some(part) = self.row_parts.get(&id)
            {
                App::notify(cx, part.entity_id());
            }
        }
        if structural || traffic {
            App::notify(cx, self.header_part.entity_id());
        }
        structural
    }

    pub(crate) fn refresh_view(&mut self, old: &View, new: &Arc<View>, cx: &mut Context<Self>) {
        self.frame = new.clone();
        self.sync_row_parts(new, cx);
        if self.notify_changed_parts(old, new, cx) {
            cx.notify();
        }
    }

    pub(crate) fn refresh_telemetry(&mut self, cx: &mut Context<Self>) {
        App::notify(cx, self.header_part.entity_id());
        for p in self.frame.matrix_profiles() {
            if self.frame.phase(p.id) == Phase::Ready
                && let Some(part) = self.row_parts.get(&p.id)
            {
                App::notify(cx, part.entity_id());
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn paint_counts(&self, ids: &[Uuid], cx: &App) -> Vec<usize> {
        let mut counts = vec![self.header_part.read(cx).draws];
        for id in ids {
            counts.push(self.row_parts.get(id).map_or(0, |p| p.read(cx).draws));
        }
        counts
    }

    fn ensure_search(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Entity<InputState> {
        if let Some(search) = &self.search {
            return search.clone();
        }
        let search = cx.new(|cx| InputState::new(window, cx).placeholder("筛选 VPN 名称或协议…"));
        let sub = cx.subscribe(&search, |_, _, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                cx.notify();
            }
        });
        self.search = Some(search.clone());
        self._search_sub = Some(sub);
        search
    }

    fn trigger_open(&self, dest: Destination, w: &mut Window, cx: &mut App) {
        (self.on_close)(w, cx);
        (self.on_open)(dest, cx);
    }

    fn profile_sub_line(&self, v: &View, id: Uuid, approval: bool, phase: Phase) -> SubLine {
        if approval {
            return SubLine::Approval;
        }
        let (rx_rate, tx_rate) = self
            .telemetry
            .lock()
            .map(|t| t.profile_rates(id))
            .unwrap_or((0.0, 0.0));
        if phase == Phase::Ready && (rx_rate > 1.0 || tx_rate > 1.0) {
            SubLine::LiveRates(rx_rate, tx_rate)
        } else if let Some(s) = v.sessions.get(&id).filter(|s| s.phase == Phase::Ready)
            && (s.received > 0 || s.sent > 0)
        {
            SubLine::ConnectedBytes(s.received, s.sent)
        } else {
            SubLine::Phase(v.phase_label(id))
        }
    }

    fn render_vpn_row(
        &self,
        v: &View,
        profile: &Profile,
        c: theme::Colors,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let id = profile.id;
        let phase = v.phase(id);
        let has_approval = v.approval_notice(id).is_some();
        let expanded = phase != Phase::Offline || has_approval;
        let color = if has_approval { c.warn } else { c.state(phase) };
        let sub_line = self.profile_sub_line(v, id, has_approval, phase);
        let version = v.version;
        let can_connect = v.can_connect(id);
        let waiting = phase == Phase::Waiting || has_approval;
        let stopping = phase == Phase::Stopping;
        let switch_active = phase.active() && !waiting && !stopping;
        let switch_accent = if phase == Phase::Ready {
            c.good
        } else {
            c.cyan
        };
        let aria_label = if waiting {
            "去验证"
        } else if stopping {
            "停止中"
        } else if phase.active() {
            "断开"
        } else {
            "连接"
        };

        let info = with_test_id!(render_row_info(profile, color, expanded, sub_line, c)).on_click(
            cx.listener(move |this, _, w, cx| {
                this.trigger_open(Destination::Page(Page::Details(id)), w, cx);
            }),
        );

        row()
            .id(SharedString::from(format!("tray-vpn-row-{id}")))
            .flex_none()
            .w_full()
            .h(px(if expanded {
                ROW_ACTIVE_H
            } else {
                ROW_COMPACT_H
            }))
            .px(px(8.))
            .gap(px(8.))
            .rounded(px(7.))
            .bg(if expanded {
                rgb(c.soft(color))
            } else {
                rgba(0x00000000)
            })
            .hover(move |s| s.bg(rgb(c.elevated)))
            .child(info)
            .child(components::compact_switch(
                cx,
                c,
                format!("tray-toggle-{id}"),
                switch_active,
                switch_accent,
                waiting,
                stopping,
                aria_label,
                move |this, w, cx| {
                    if stopping {
                        return;
                    }
                    if waiting {
                        this.trigger_open(Destination::Page(Page::Details(id)), w, cx);
                    } else if phase.active() {
                        let _ = this.client.send(Action::Stop(id));
                    } else if can_connect {
                        let _ = this.client.send(Action::Start {
                            profile: id,
                            password: None,
                            remember: false,
                        });
                    } else {
                        this.trigger_open(Destination::Connect(id, version), w, cx);
                    }
                },
            ))
    }

    fn filtered_profiles<'a>(
        &self,
        v: &'a View,
        online: usize,
        cx: &Context<Self>,
    ) -> (bool, bool, Vec<&'a Profile>) {
        let total = v.matrix_profiles().count();
        let online_only = self.online_only && online > 0;
        let query = if self.search_open && total >= SEARCH_BUTTON_THRESHOLD {
            self.search
                .as_ref()
                .map(|s| s.read(cx).value().trim().to_ascii_lowercase())
                .unwrap_or_default()
        } else {
            String::new()
        };
        let filtered = v
            .matrix_profiles()
            .filter(|p| {
                if online_only {
                    let active = v.phase(p.id).active() || v.approval_notice(p.id).is_some();
                    if !active {
                        return false;
                    }
                }
                if !query.is_empty() {
                    let matches = p.alias.to_ascii_lowercase().contains(&query)
                        || p.protocol.label().to_ascii_lowercase().contains(&query)
                        || p.gateway.to_ascii_lowercase().contains(&query);
                    if !matches {
                        return false;
                    }
                }
                true
            })
            .collect();
        (online_only, online_only || !query.is_empty(), filtered)
    }

    pub(crate) fn render_panel(
        &self,
        v: &View,
        online: usize,
        (online_only, is_filtered, filtered_profiles): (bool, bool, Vec<&Profile>),
        c: theme::Colors,
        cx: &mut Context<Self>,
    ) -> Div {
        let total = v.matrix_profiles().count();
        let unresolved = v
            .conflicts
            .items
            .iter()
            .filter(|i| i.selected.is_none())
            .count();
        let waiting = v
            .matrix_profiles()
            .find(|p| v.phase(p.id) == Phase::Waiting)
            .map(|p| p.id)
            .or_else(|| v.node_question.as_ref().map(|q| q.session.profile));
        let header_h = if online > 0 {
            HEADER_LIVE_H
        } else {
            HEADER_COMPACT_H
        };
        let header = self.header_part.clone().cached(
            StyleRefinement::default()
                .flex_none()
                .w_full()
                .h(px(header_h)),
        );
        let global_strip = render_global_strip(v, c, cx);

        let mut alerts = col().flex_none().gap(px(6.)).px(px(12.));
        let mut has_alert = false;
        if let Some(id) = waiting {
            has_alert = true;
            alerts = alerts.child(
                with_test_id!(render_alert_banner(
                    "tray-alert-verify",
                    "circle-alert",
                    "有 VPN 等待验证或证书确认",
                    c,
                ))
                .cursor_pointer()
                .hover(move |s| s.bg(rgb(c.elevated)))
                .on_click(cx.listener(move |this, _, w, cx| {
                    this.trigger_open(Destination::Page(Page::Details(id)), w, cx);
                })),
            );
        }
        if unresolved > 0 {
            has_alert = true;
            alerts = alerts.child(
                with_test_id!(render_alert_banner(
                    "tray-alert-conflicts",
                    "route",
                    format!("有 {unresolved} 项路由冲突待处理"),
                    c,
                ))
                .cursor_pointer()
                .hover(move |s| s.bg(rgb(c.elevated)))
                .on_click(cx.listener(|this, _, w, cx| {
                    this.trigger_open(Destination::Conflicts, w, cx);
                })),
            );
        }

        let shown = filtered_profiles.len();

        let section_bar = (total > 0).then(|| {
            let section_label = if is_filtered {
                format!("VPN 连接 · {shown}/{total}")
            } else {
                format!("VPN 连接 · {total}")
            };
            let filter_btn = |id: &'static str,
                              label: SharedString,
                              active: bool,
                              target_online: bool,
                              cx: &mut Context<Self>| {
                with_test_id!(
                    row()
                        .id(id)
                        .h(px(20.))
                        .px(px(7.))
                        .rounded(px(5.))
                        .cursor_pointer()
                        .bg(if active {
                            rgb(c.elevated)
                        } else {
                            rgba(0x00000000)
                        })
                        .border_1()
                        .border_color(if active {
                            rgb(c.border_glow)
                        } else {
                            rgba(0x00000000)
                        })
                        .role(Role::Button)
                        .aria_label(label.clone())
                        .child(text(label, 10.5, if active { c.ink } else { c.muted }))
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.online_only = target_online;
                    cx.notify();
                }))
            };
            row()
                .flex_none()
                .h(px(SECTION_H))
                .px(px(14.))
                .justify_between()
                .child(text(section_label, 11., c.muted).font_weight(FontWeight::SEMIBOLD))
                .child(
                    row()
                        .gap(px(6.))
                        .when(total >= FILTER_THRESHOLD && online > 0, |r| {
                            r.child(
                                row()
                                    .gap(px(2.))
                                    .p(px(2.))
                                    .rounded(px(6.))
                                    .bg(rgb(c.base))
                                    .border_1()
                                    .border_color(rgb(c.line))
                                    .child(filter_btn(
                                        "tray-filter-all",
                                        "全部".into(),
                                        !online_only,
                                        false,
                                        cx,
                                    ))
                                    .child(filter_btn(
                                        "tray-filter-online",
                                        format!("在线 {online}").into(),
                                        online_only,
                                        true,
                                        cx,
                                    )),
                            )
                        })
                        .when(total >= SEARCH_BUTTON_THRESHOLD, |r| {
                            let open = self.search_open;
                            r.child(
                                with_test_id!(
                                    row()
                                        .id("tray-toggle-search")
                                        .size(px(22.))
                                        .justify_center()
                                        .rounded(px(6.))
                                        .cursor_pointer()
                                        .bg(if open {
                                            rgb(c.elevated)
                                        } else {
                                            rgba(0x00000000)
                                        })
                                        .border_1()
                                        .border_color(if open {
                                            rgb(c.border_glow)
                                        } else {
                                            rgba(0x00000000)
                                        })
                                        .hover(move |s| s.bg(rgb(c.elevated)))
                                        .role(Role::Button)
                                        .aria_label("筛选 VPN")
                                        .child(icon(
                                            if open { "x" } else { "search" },
                                            12.,
                                            if open { c.ink } else { c.sub },
                                        ))
                                )
                                .on_click(cx.listener(
                                    |this, _, w, cx| {
                                        if this.search_open {
                                            this.search_open = false;
                                            if let Some(search) = &this.search {
                                                search.update(cx, |s, cx| s.set_value("", w, cx));
                                            }
                                            w.focus(&this.focus, cx);
                                        } else {
                                            this.search_open = true;
                                            let search = this.ensure_search(w, cx);
                                            search.update(cx, |s, cx| s.focus(w, cx));
                                        }
                                        cx.notify();
                                    },
                                )),
                            )
                        }),
                )
        });

        let search_bar = (self.search_open && total >= SEARCH_BUTTON_THRESHOLD)
            .then(|| self.search.clone())
            .flatten()
            .map(|search| {
                div()
                    .flex_none()
                    .px(px(12.))
                    .pb(px(6.))
                    .h(px(SEARCH_H))
                    .child(
                        Input::new(&search)
                            .id("tray-search")
                            .prefix(icon("search", 13., c.sub))
                            .cleanable(true)
                            .aria_label("筛选 VPN"),
                    )
            });

        let mut list = col()
            .id("tray-vpn-list")
            .track_scroll(&self.scroll)
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .p(px(4.))
            .gap(px(0.));
        if total == 0 {
            list = list.child(
                with_test_id!(
                    row()
                        .id("tray-add-first")
                        .h(px(46.))
                        .justify_center()
                        .gap(px(6.))
                        .rounded(px(7.))
                        .cursor_pointer()
                        .hover(move |s| s.bg(rgb(c.elevated)))
                        .child(icon("plus", 14., c.cyan))
                        .child(title("添加第一个 VPN", 13., c.ink))
                )
                .on_click(cx.listener(|this, _, w, cx| {
                    this.trigger_open(Destination::Page(Page::Edit(None)), w, cx);
                })),
            );
        } else if filtered_profiles.is_empty() {
            list = list.child(row().h(px(46.)).justify_center().child(text(
                "没有匹配的 VPN",
                12.,
                c.muted,
            )));
        } else {
            let mut prev_expanded = false;
            for (idx, p) in filtered_profiles.into_iter().enumerate() {
                let expanded = v.phase(p.id) != Phase::Offline || v.approval_notice(p.id).is_some();
                if idx > 0 {
                    list = list.child(render_row_separator(c, prev_expanded || expanded));
                }
                if let Some(row_part) = self.row_parts.get(&p.id) {
                    let row_h = if expanded {
                        ROW_ACTIVE_H
                    } else {
                        ROW_COMPACT_H
                    };
                    list = list.child(
                        row_part
                            .clone()
                            .cached(StyleRefinement::default().flex_none().w_full().h(px(row_h))),
                    );
                }
                prev_expanded = expanded;
            }
        }

        let grouped_list = col()
            .flex_1()
            .min_h_0()
            .mx(px(12.))
            .mb(px(10.))
            .rounded(px(10.))
            .bg(rgb(c.surface_alt))
            .border_1()
            .border_color(rgb(c.line))
            .child(list);

        let frame = panel_frame(cfg!(target_os = "windows"), self.win_native_chrome);

        let footer = row()
            .flex_none()
            .h(px(FOOTER_H))
            .px(px(10.))
            .gap(px(4.))
            .when_some(frame.footer_bottom_radius(), |d, r| d.rounded_b(px(r)))
            .bg(rgb(c.rail))
            .border_t_1()
            .border_color(rgb(c.line))
            .child(
                with_test_id!(render_footer_item(
                    "tray-open-main",
                    "layout-dashboard",
                    "主窗口",
                    c
                ))
                .on_click(cx.listener(|this, _, w, cx| {
                    this.trigger_open(Destination::Main, w, cx);
                })),
            )
            .child(
                with_test_id!(render_footer_item(
                    "tray-open-diagnose",
                    "activity",
                    "诊断",
                    c
                ))
                .on_click(cx.listener(|this, _, w, cx| {
                    this.trigger_open(Destination::Page(Page::Diagnose), w, cx);
                })),
            )
            .child(
                with_test_id!(render_footer_item("tray-open-prefs", "settings", "设置", c))
                    .on_click(cx.listener(|this, _, w, cx| {
                        this.trigger_open(Destination::Page(Page::Preferences), w, cx);
                    })),
            )
            .child(div().flex_1())
            .child(
                with_test_id!(
                    row()
                        .id("tray-quit")
                        .size(px(28.))
                        .justify_center()
                        .rounded(px(7.))
                        .cursor_pointer()
                        .hover(move |s| s.bg(rgb(c.soft(c.bad))))
                        .role(Role::Button)
                        .aria_label("退出 PagaLink")
                        .child(icon("power", 13., c.bad))
                )
                .on_click(cx.listener(|this, _, w, cx| {
                    (this.on_close)(w, cx);
                    this.client.quit();
                })),
            );

        col()
            .w_full()
            .h_full()
            .gap(px(0.))
            .when_some(frame.outer_radius(), |d, r| d.rounded(px(r)))
            .bg(c.popover_bg())
            .when(frame.draw_border(), |d| {
                d.border_1().border_color(rgb(c.border_glow))
            })
            .shadow(vec![BoxShadow {
                inset: true,
                color: rgba(if c.dark { 0xffffff0d } else { 0xffffff80 }).into(),
                offset: point(px(0.), px(1.)),
                blur_radius: px(0.),
                spread_radius: px(0.),
            }])
            .child(header)
            .child(line(c))
            .child(global_strip)
            .when(v.config.show_egress, |d| {
                d.child(egress_strip(v, c, Some(cx)))
            })
            .when(has_alert, |d| d.child(alerts.mb(px(8.))))
            .when_some(section_bar, |d, bar| d.child(bar))
            .when_some(search_bar, |d, bar| d.child(bar))
            .child(grouped_list)
            .child(footer)
    }
}

fn egress_strip(v: &View, c: theme::Colors, mut cx: Option<&mut Context<TrayPopover>>) -> Div {
    let selected = v.selected_egress();
    let phase = selected.map_or(Phase::Offline, |p| v.phase(p.id));
    let active = phase.active();
    let mode = selected.and_then(|p| {
        v.sessions
            .get(&p.id)
            .and_then(|s| s.clash.as_ref().map(|s| s.mode))
            .or_else(|| v.config.clash_defaults.get(&p.id).and_then(|d| d.mode))
    });
    let detail = selected.map_or_else(
        || "添加订阅".into(),
        |p| {
            let mode = mode.map_or("订阅默认", crate::ui::egress::mode_label);
            format!("{} · {mode}", p.alias)
        },
    );
    let color = match phase {
        Phase::Ready if matches!(v.tun, pagalink_tun::Status::Fallback(_)) => c.warn,
        Phase::Ready => c.good,
        _ if active => c.warn,
        _ => c.muted,
    };
    let mut link = with_test_id!(
        row()
            .id("tray-egress-manage")
            .flex_1()
            .min_w_0()
            .h(px(30.))
            .gap(px(6.))
            .role(Role::Button)
            .aria_label("管理流量出口")
            .cursor_pointer()
            .child(components::glow_dot(color, phase == Phase::Ready))
            .child(title("流量出口", 12., c.ink).flex_none())
            .child(text(detail, 11.5, c.sub).flex_1().min_w_0().truncate())
            .child(icon("chevron-right", 13., c.muted))
    );
    if let Some(ctx) = cx.as_deref_mut() {
        link =
            link.on_click(ctx.listener(|this, _, w, cx| {
                this.trigger_open(Destination::Page(Page::Egress), w, cx)
            }));
    }
    let strip = row()
        .flex_none()
        .h(px(STRIP_H))
        .px(px(12.))
        .gap(px(8.))
        .child(link);
    let Some(profile) = selected else {
        return strip;
    };
    let stopping = phase == Phase::Stopping;
    if let Some(ctx) = cx {
        let id = profile.id;
        return strip.child(components::compact_switch(
            ctx,
            c,
            "tray-toggle-egress",
            active,
            c.good,
            false,
            stopping,
            if active {
                "停用出口"
            } else {
                "启用出口"
            },
            move |this, w, cx| {
                let view = this.client.view();
                if view.selected_egress().map(|p| p.id) != Some(id)
                    || view.phase(id) != phase
                    || stopping
                {
                    return;
                }
                let action = if active {
                    Action::Stop(id)
                } else if view.can_connect(id) {
                    Action::Start {
                        profile: id,
                        password: None,
                        remember: false,
                    }
                } else {
                    return this.trigger_open(Destination::Page(Page::Egress), w, cx);
                };
                if this.client.send(action).is_err() {
                    this.trigger_open(Destination::Page(Page::Egress), w, cx);
                }
            },
        ));
    }
    strip.child(components::compact_switch_visual(
        c, active, c.good, false, stopping,
    ))
}

fn render_global_strip(v: &View, c: theme::Colors, cx: &mut Context<TrayPopover>) -> Div {
    let strip = row()
        .flex_none()
        .h(px(STRIP_H))
        .px(px(12.))
        .gap(px(8.))
        .justify_between();
    if v.tunnel_primary() {
        use pagalink_tun::{ServiceState, Status};
        let ready = v.service == ServiceState::Ready;
        let enabled = v.config.tunnel_enabled;
        let fallback = matches!(v.tun, Status::Fallback(_));
        let locked = v.egress_locks_tunnel_mode();
        let full = (v.config.tunnel_all || locked) && !fallback;
        let color = match v.tun {
            Status::Running | Status::Full => c.good,
            Status::Fallback(_) | Status::Authorizing | Status::Recovering => c.warn,
            Status::Failed(_) => c.bad,
            Status::Off if enabled => c.warn,
            Status::Off => c.muted,
        };
        let mode_btn = |id: &'static str,
                        label: &'static str,
                        target_all: bool,
                        cx: &mut Context<TrayPopover>| {
            let active = full == target_all;
            with_test_id!(
                row()
                    .id(id)
                    .h(px(20.))
                    .px(px(7.))
                    .rounded(px(5.))
                    .cursor_pointer()
                    .bg(if active {
                        rgb(c.elevated)
                    } else {
                        rgba(0x00000000)
                    })
                    .border_1()
                    .border_color(if active {
                        rgb(c.border_glow)
                    } else {
                        rgba(0x00000000)
                    })
                    .role(Role::Button)
                    .aria_label(label)
                    .child(text(label, 10.5, if active { c.ink } else { c.muted }))
            )
            .on_click(cx.listener(move |this, _, _, _| {
                let view = this.client.view();
                if view.egress_locks_tunnel_mode() {
                    if target_all && fallback {
                        let _ = this.client.send(Action::RetryTunnel);
                    }
                    return;
                }
                let mut cfg = view.copy_config();
                if cfg.tunnel_all != target_all {
                    cfg.tunnel_all = target_all;
                    let _ = this.client.send(Action::Save(view.version, cfg));
                } else if target_all && fallback {
                    let _ = this.client.send(Action::RetryTunnel);
                }
            }))
        };
        let left = row()
            .gap(px(6.))
            .min_w_0()
            .child(components::glow_dot(
                color,
                matches!(v.tun, Status::Running | Status::Full),
            ))
            .child(title("虚拟网卡", 12., c.ink))
            .child(
                row()
                    .gap(px(2.))
                    .p(px(2.))
                    .rounded(px(6.))
                    .bg(rgb(c.base))
                    .border_1()
                    .border_color(rgb(c.line))
                    .child(mode_btn(
                        "tray-tun-split",
                        if locked { "仅VPN · 锁定" } else { "仅VPN" },
                        false,
                        cx,
                    ))
                    .child(mode_btn("tray-tun-all", "全部", true, cx)),
            );
        if ready || enabled {
            return strip.child(left).child(components::compact_switch(
                cx,
                c,
                "tray-toggle-tunnel",
                enabled,
                c.good,
                false,
                false,
                if enabled { "停用" } else { "启用" },
                move |this, _, _| {
                    let view = this.client.view();
                    let mut cfg = view.copy_config();
                    cfg.tunnel_enabled = !cfg.tunnel_enabled;
                    let _ = this.client.send(Action::Save(view.version, cfg));
                },
            ));
        }
        return strip
            .child(left)
            .child(with_test_id!(render_install_pill(c)).on_click(cx.listener(
                |this, _, w, cx| {
                    this.trigger_open(Destination::Main, w, cx);
                },
            )));
    }

    let entry = v
        .config
        .entries
        .iter()
        .find(|e| e.kind.profile().is_none())
        .cloned();
    let Some(entry) = entry else {
        return strip.child(subtitle("本机代理未配置", c));
    };
    let active = v.socks.contains_key(&entry.id);
    let addr = format!("127.0.0.1:{}", entry.port);
    let entry_id = entry.id;
    let enabled = entry.enabled;
    strip
        .child(
            row()
                .gap(px(6.))
                .min_w_0()
                .child(components::glow_dot(
                    if active { c.good } else { c.muted },
                    active,
                ))
                .child(text(addr, 11.5, c.ink).font_family(mono_font())),
        )
        .child(components::compact_switch(
            cx,
            c,
            "tray-toggle-socks",
            enabled,
            c.good,
            false,
            false,
            if enabled { "停用" } else { "启用" },
            move |this, _, _| {
                let view = this.client.view();
                let mut cfg = view.copy_config();
                if let Some(e) = cfg.entries.iter_mut().find(|e| e.id == entry_id) {
                    e.enabled = !enabled;
                    let _ = this.client.send(Action::Save(view.version, cfg));
                }
            },
        ))
}

impl Render for TrayPopover {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let view = self.client.view();
        let online = view
            .matrix_profiles()
            .filter(|p| view.phase(p.id) == Phase::Ready)
            .count();
        if online == 0 {
            self.online_only = false;
        }
        let (online_only, is_filtered, filtered) = self.filtered_profiles(&view, online, cx);
        let shown = filtered.len();
        if shown != self.last_shown {
            self.last_shown = shown;
            self.scroll.set_offset(point(px(0.), px(0.)));
        }
        let raw_h = desired_height(&view, &filtered, self.search_open);
        let max_h = window.display(cx).map_or(540., |d| {
            (f32::from(d.visible_bounds().size.height) - 16.).clamp(200., 540.)
        });
        let target_h = raw_h.min(max_h);
        if (target_h - self.last_height).abs() > 0.5 {
            self.last_height = target_h;
            let handle = window.window_handle();
            cx.spawn(async move |this, cx| {
                let latest = this.read_with(cx, |p, _| p.last_height).ok();
                if latest != Some(target_h) {
                    return;
                }
                #[cfg(target_os = "macos")]
                let resized = super::macos::resize_popover_top_pinned(POPOVER_WIDTH, target_h);
                #[cfg(not(target_os = "macos"))]
                let resized = false;
                if resized {
                    let _ = handle.update(cx, |_, window, cx| {
                        if (f32::from(window.viewport_size().height) - target_h).abs() > 0.5 {
                            window.bounds_changed(cx);
                        }
                    });
                } else {
                    let _ = handle.update(cx, |_, window, _| {
                        window.resize(size(px(POPOVER_WIDTH), px(target_h)));
                    });
                }
            })
            .detach();
        }
        let dark = view
            .config
            .appearance
            .is_dark(crate::desktop::is_system_dark(window.appearance()));
        if dark != self.dark {
            self.dark = dark;
            #[cfg(target_os = "windows")]
            {
                self.win_native_chrome = super::windows::apply_popover_chrome(
                    theme::Colors::new(dark).border_glow,
                    dark,
                );
            }
            self.notify_all_parts(cx);
        }
        let old = std::mem::replace(&mut self.frame, view.clone());
        self.sync_row_parts(&view, cx);
        if !Arc::ptr_eq(&old, &view) {
            self.notify_changed_parts(&old, &view, cx);
        }
        let c = theme::Colors::new(dark);
        let close = self.on_close.clone();
        div()
            .id("tray-popover-root")
            .size_full()
            .track_focus(&self.focus)
            .on_key_down(cx.listener(move |this, event: &KeyDownEvent, w, cx| {
                if event.keystroke.key == "escape" {
                    cx.stop_propagation();
                    if let Some(search) = &this.search
                        && !search.read(cx).value().is_empty()
                    {
                        search.update(cx, |s, cx| s.set_value("", w, cx));
                        w.focus(&this.focus, cx);
                        cx.notify();
                    } else {
                        close(w, cx);
                    }
                }
            }))
            .child(self.render_panel(&view, online, (online_only, is_filtered, filtered), c, cx))
    }
}

/// Pure helper used by `--render-check` to snapshot the popover panel inside
/// the existing preview window with deterministic telemetry.
#[cfg(all(feature = "visual-check", debug_assertions))]
pub(crate) fn preview_card(view: &View, telemetry: &Telemetry, dark: bool, cx: &mut App) -> Div {
    let _ = cx;
    let c = theme::Colors::new(dark);
    let online = view
        .matrix_profiles()
        .filter(|p| view.phase(p.id) == Phase::Ready)
        .count();
    let total = view.matrix_profiles().count();
    let unresolved = view
        .conflicts
        .items
        .iter()
        .filter(|i| i.selected.is_none())
        .count();
    let waiting = view
        .matrix_profiles()
        .any(|p| view.phase(p.id) == Phase::Waiting)
        || view.node_question.is_some();
    let (rx_rate, tx_rate) = telemetry.total_rates();
    let series = telemetry.series();

    let header = render_header(online, total, rx_rate, tx_rate, series, c);

    let global_strip = {
        let strip = row()
            .flex_none()
            .h(px(STRIP_H))
            .px(px(12.))
            .gap(px(8.))
            .justify_between();
        if view.tunnel_primary() {
            use pagalink_tun::{ServiceState, Status};
            let ready = view.service == ServiceState::Ready;
            let enabled = view.config.tunnel_enabled;
            let fallback = matches!(view.tun, Status::Fallback(_));
            let locked = view.egress_locks_tunnel_mode();
            let full = (view.config.tunnel_all || locked) && !fallback;
            let color = match view.tun {
                Status::Running | Status::Full => c.good,
                Status::Fallback(_) | Status::Authorizing | Status::Recovering => c.warn,
                Status::Failed(_) => c.bad,
                Status::Off if enabled => c.warn,
                Status::Off => c.muted,
            };
            let mode_chip = |label: &'static str, active: bool| {
                row()
                    .h(px(20.))
                    .px(px(7.))
                    .rounded(px(5.))
                    .bg(if active {
                        rgb(c.elevated)
                    } else {
                        rgba(0x00000000)
                    })
                    .border_1()
                    .border_color(if active {
                        rgb(c.border_glow)
                    } else {
                        rgba(0x00000000)
                    })
                    .child(text(label, 10.5, if active { c.ink } else { c.muted }))
            };
            let left = row()
                .gap(px(6.))
                .min_w_0()
                .child(components::glow_dot(
                    color,
                    matches!(view.tun, Status::Running | Status::Full),
                ))
                .child(title("虚拟网卡", 12., c.ink))
                .child(
                    row()
                        .gap(px(2.))
                        .p(px(2.))
                        .rounded(px(6.))
                        .bg(rgb(c.base))
                        .border_1()
                        .border_color(rgb(c.line))
                        .child(mode_chip(
                            if locked { "仅VPN · 锁定" } else { "仅VPN" },
                            !full,
                        ))
                        .child(mode_chip("全部", full)),
                );
            if ready || enabled {
                strip.child(left).child(components::compact_switch_visual(
                    c, enabled, c.good, false, false,
                ))
            } else {
                strip.child(left).child(render_install_pill(c))
            }
        } else {
            let entry = view
                .config
                .entries
                .iter()
                .find(|e| e.kind.profile().is_none());
            if let Some(entry) = entry {
                let active = view.socks.contains_key(&entry.id);
                strip
                    .child(
                        row()
                            .gap(px(6.))
                            .min_w_0()
                            .child(components::glow_dot(
                                if active { c.good } else { c.muted },
                                active,
                            ))
                            .child(
                                text(format!("127.0.0.1:{}", entry.port), 11.5, c.ink)
                                    .font_family(mono_font()),
                            ),
                    )
                    .child(components::compact_switch_visual(
                        c,
                        entry.enabled,
                        c.good,
                        false,
                        false,
                    ))
            } else {
                strip.child(subtitle("本机代理未配置", c))
            }
        }
    };

    let mut alerts = col().flex_none().gap(px(6.)).px(px(12.));
    let mut has_alert = false;
    if waiting {
        has_alert = true;
        alerts = alerts.child(render_alert_banner(
            "tray-alert-verify",
            "circle-alert",
            "有 VPN 等待验证或证书确认",
            c,
        ));
    }
    if unresolved > 0 {
        has_alert = true;
        alerts = alerts.child(render_alert_banner(
            "tray-alert-conflicts",
            "route",
            format!("有 {unresolved} 项路由冲突待处理"),
            c,
        ));
    }

    let section_bar = (total > 0).then(|| {
        let filter_chip = |label: SharedString, active: bool| {
            row()
                .h(px(20.))
                .px(px(7.))
                .rounded(px(5.))
                .bg(if active {
                    rgb(c.elevated)
                } else {
                    rgba(0x00000000)
                })
                .border_1()
                .border_color(if active {
                    rgb(c.border_glow)
                } else {
                    rgba(0x00000000)
                })
                .child(text(label, 10.5, if active { c.ink } else { c.muted }))
        };
        row()
            .flex_none()
            .h(px(SECTION_H))
            .px(px(14.))
            .justify_between()
            .child(
                text(format!("VPN 连接 · {total}"), 11., c.muted).font_weight(FontWeight::SEMIBOLD),
            )
            .child(
                row()
                    .gap(px(6.))
                    .when(total >= FILTER_THRESHOLD && online > 0, |r| {
                        r.child(
                            row()
                                .gap(px(2.))
                                .p(px(2.))
                                .rounded(px(6.))
                                .bg(rgb(c.base))
                                .border_1()
                                .border_color(rgb(c.line))
                                .child(filter_chip("全部".into(), true))
                                .child(filter_chip(format!("在线 {online}").into(), false)),
                        )
                    })
                    .when(total >= SEARCH_BUTTON_THRESHOLD, |r| {
                        r.child(
                            row()
                                .size(px(22.))
                                .justify_center()
                                .rounded(px(6.))
                                .child(icon("search", 12., c.sub)),
                        )
                    }),
            )
    });

    let mut list = col()
        .flex_1()
        .min_h_0()
        .overflow_hidden()
        .p(px(4.))
        .gap(px(0.));
    let mut prev_expanded = false;
    for (idx, p) in view.matrix_profiles().enumerate() {
        let phase = view.phase(p.id);
        let has_approval = view.approval_notice(p.id).is_some();
        let expanded = phase != Phase::Offline || has_approval;
        let color = if has_approval { c.warn } else { c.state(phase) };
        let (prx, ptx) = telemetry.profile_rates(p.id);
        let sub_line = if has_approval {
            SubLine::Approval
        } else if phase == Phase::Ready && (prx > 1.0 || ptx > 1.0) {
            SubLine::LiveRates(prx, ptx)
        } else if let Some(s) = view.sessions.get(&p.id).filter(|s| s.phase == Phase::Ready)
            && (s.received > 0 || s.sent > 0)
        {
            SubLine::ConnectedBytes(s.received, s.sent)
        } else {
            SubLine::Phase(view.phase_label(p.id))
        };
        let waiting = phase == Phase::Waiting || has_approval;
        let stopping = phase == Phase::Stopping;
        let switch_active = phase.active() && !waiting && !stopping;
        let switch_accent = if phase == Phase::Ready {
            c.good
        } else {
            c.cyan
        };
        if idx > 0 {
            list = list.child(render_row_separator(c, prev_expanded || expanded));
        }
        list = list.child(
            row()
                .flex_none()
                .w_full()
                .h(px(if expanded {
                    ROW_ACTIVE_H
                } else {
                    ROW_COMPACT_H
                }))
                .px(px(8.))
                .gap(px(8.))
                .rounded(px(7.))
                .bg(if expanded {
                    rgb(c.soft(color))
                } else {
                    rgba(0x00000000)
                })
                .child(render_row_info(p, color, expanded, sub_line, c))
                .child(components::compact_switch_visual(
                    c,
                    switch_active,
                    switch_accent,
                    waiting,
                    stopping,
                )),
        );
        prev_expanded = expanded;
    }

    let grouped_list = col()
        .flex_1()
        .min_h_0()
        .mx(px(12.))
        .mb(px(10.))
        .rounded(px(10.))
        .bg(rgb(c.surface_alt))
        .border_1()
        .border_color(rgb(c.line))
        .child(list);

    let footer = row()
        .flex_none()
        .h(px(FOOTER_H))
        .px(px(10.))
        .gap(px(4.))
        .rounded_b(px(12.))
        .bg(rgb(c.rail))
        .border_t_1()
        .border_color(rgb(c.line))
        .child(render_footer_item(
            "tray-open-main",
            "layout-dashboard",
            "主窗口",
            c,
        ))
        .child(render_footer_item(
            "tray-open-diagnose",
            "activity",
            "诊断",
            c,
        ))
        .child(render_footer_item("tray-open-prefs", "settings", "设置", c))
        .child(div().flex_1())
        .child(
            row()
                .size(px(28.))
                .justify_center()
                .rounded(px(7.))
                .child(icon("power", 13., c.bad)),
        );

    col()
        .w(px(POPOVER_WIDTH))
        .h_full()
        .gap(px(0.))
        .rounded(px(13.))
        .bg(rgb(c.card))
        .border_1()
        .border_color(rgb(c.border_glow))
        .shadow(c.card_shadow())
        .child(header)
        .child(line(c))
        .child(global_strip)
        .when(view.config.show_egress, |d| {
            d.child(egress_strip(view, c, None))
        })
        .when(has_alert, |d| d.child(alerts.mb(px(8.))))
        .when_some(section_bar, |d, bar| d.child(bar))
        .child(grouped_list)
        .child(footer)
}

#[cfg(test)]
mod tests {
    use super::{POPOVER_WIDTH, TrayPopover, popover_height};
    use crate::{
        backend::{Action, Client, ready_status},
        ui::Telemetry,
    };
    use gpui_kit::{
        AppContext, SharedString, TestAppContext, base::Root, px, size, test::TestWindowExt,
    };
    use pagalink_contracts::{Profile, Settings};
    use std::{
        cell::{Cell, RefCell},
        rc::Rc,
    };

    #[gpui_kit::test]
    fn popover_toggles_vpns_jumps_to_conflicts_and_closes_on_escape(cx: &mut TestAppContext) {
        let mut cfg = Settings::default();
        let [a, b] = crate::desktop::demo(&mut cfg);
        cfg.tunnel_enabled = true;
        let (client, rx) = Client::for_test(cfg);
        client.test_status(ready_status(a, 1, vec![]));
        client.test_resumable(b, true);

        let opened = Rc::new(RefCell::new(None));
        let closed = Rc::new(Cell::new(0usize));
        let opened_ref = opened.clone();
        let closed_ref = closed.clone();

        cx.update(gpui_kit::init);
        let handle = cx.open_window(size(px(POPOVER_WIDTH), px(380.)), |w, cx| {
            let view = cx.new(|cx| {
                TrayPopover::new(
                    client.clone(),
                    Telemetry::shared(),
                    Rc::new(move |dest, _| {
                        *opened_ref.borrow_mut() = Some(dest);
                    }),
                    Rc::new(move |_, _| {
                        closed_ref.set(closed_ref.get() + 1);
                    }),
                    w,
                    cx,
                )
            });
            Root::new(view, w, cx)
        });

        cx.update_window(handle.into(), |_, w, cx| {
            w.render_frame(cx);
            w.click(SharedString::from(format!("tray-toggle-{a}")), cx);
            assert!(matches!(rx.try_recv(), Ok(Action::Stop(id)) if id == a));

            w.click(SharedString::from(format!("tray-toggle-{b}")), cx);
            assert!(matches!(
                rx.try_recv(),
                Ok(Action::Start { profile, password: None, .. }) if profile == b
            ));

            w.press("escape", cx);
            assert_eq!(closed.get(), 1);
        })
        .unwrap();
        assert!(opened.borrow().is_none());
    }

    #[gpui_kit::test]
    fn popover_handles_many_vpns_filtering_and_exact_height(cx: &mut TestAppContext) {
        use super::SEARCH_H;
        use crate::backend::empty_status;

        let mut four_cfg = Settings::default();
        for i in 0..4 {
            let mut p = Profile::demo(i % 2 == 1);
            p.alias = format!("节点 {i}");
            four_cfg.profiles.push(p);
        }
        crate::backend::prepare_entries(&mut four_cfg);
        let (four_client, _four_rx) = Client::for_test(four_cfg);
        let four_offline_h = popover_height(&four_client.view());

        let mut cfg = Settings::default();
        for i in 0..6 {
            let mut p = Profile::demo(i % 2 == 1);
            p.alias = format!("节点 {i}");
            cfg.profiles.push(p);
        }
        crate::backend::prepare_entries(&mut cfg);
        let online_ids = [cfg.profiles[0].id, cfg.profiles[1].id];
        let offline_id = cfg.profiles[2].id;
        let (client, _rx) = Client::for_test(cfg);
        let offline_h = popover_height(&client.view());
        assert_eq!(
            offline_h, four_offline_h,
            "6 offline VPNs must cap at 4 visible rows"
        );
        let s0 = ready_status(online_ids[0], 1, vec![]);
        let s1 = ready_status(online_ids[1], 1, vec![]);
        client.test_status(s0.clone());
        client.test_status(s1.clone());
        let online_h = popover_height(&client.view());
        assert!(
            online_h > offline_h,
            "online={online_h} offline={offline_h}"
        );
        assert!(online_h <= 540., "online_h={online_h}");

        let closed = Rc::new(Cell::new(0usize));
        let closed_ref = closed.clone();
        cx.update(gpui_kit::init);
        let handle = cx.open_window(size(px(POPOVER_WIDTH), px(online_h)), |w, cx| {
            let view = cx.new(|cx| {
                TrayPopover::new(
                    client.clone(),
                    Telemetry::shared(),
                    Rc::new(|_, _| {}),
                    Rc::new(move |_, _| {
                        closed_ref.set(closed_ref.get() + 1);
                    }),
                    w,
                    cx,
                )
            });
            Root::new(view, w, cx)
        });

        // 1. Disconnecting all online VPNs shrinks the window dynamically (no blank space).
        client.test_status(empty_status(s0.id));
        client.test_status(empty_status(s1.id));
        cx.update_window(handle.into(), |_, w, cx| {
            w.refresh();
            w.render_frame(cx);
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(handle.into(), |_, w, _| {
            assert_eq!(w.bounds().size.height, px(offline_h));
        })
        .unwrap();

        // 2. Opening and closing search expands and shrinks the window.
        cx.update_window(handle.into(), |_, w, cx| {
            w.render_frame(cx);
            w.click("tray-toggle-search", cx);
            w.render_frame(cx);
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(handle.into(), |_, w, _| {
            assert_eq!(w.bounds().size.height, px(offline_h + SEARCH_H));
        })
        .unwrap();

        cx.update_window(handle.into(), |_, w, cx| {
            w.render_frame(cx);
            w.click("tray-toggle-search", cx);
            w.render_frame(cx);
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(handle.into(), |_, w, _| {
            assert_eq!(w.bounds().size.height, px(offline_h));
        })
        .unwrap();

        // 3. Bring 2 VPNs online, filter to online only, verify dynamic shrink from 4 rows to 2.
        client.test_status(ready_status(online_ids[0], 2, vec![]));
        client.test_status(ready_status(online_ids[1], 2, vec![]));
        cx.update_window(handle.into(), |_, w, cx| {
            w.refresh();
            w.render_frame(cx);
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(handle.into(), |_, w, cx| {
            assert_eq!(w.bounds().size.height, px(online_h));
            assert!(
                w.try_find(SharedString::from(format!("tray-toggle-{}", online_ids[0])))
                    .is_some()
            );
            assert!(
                w.try_find(SharedString::from(format!("tray-toggle-{offline_id}")))
                    .is_some()
            );

            w.click("tray-filter-online", cx);
            w.render_frame(cx);
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(handle.into(), |_, w, cx| {
            assert!(
                w.bounds().size.height < px(online_h),
                "filtered={:?} online={online_h}",
                w.bounds().size.height
            );
            assert!(
                w.try_find(SharedString::from(format!("tray-toggle-{}", online_ids[0])))
                    .is_some()
            );
            assert!(
                w.try_find(SharedString::from(format!("tray-toggle-{offline_id}")))
                    .is_none()
            );

            w.click("tray-filter-all", cx);
            w.render_frame(cx);
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(handle.into(), |_, w, cx| {
            assert_eq!(w.bounds().size.height, px(online_h));
            assert!(
                w.try_find(SharedString::from(format!("tray-toggle-{offline_id}")))
                    .is_some()
            );

            w.press("escape", cx);
            assert_eq!(closed.get(), 1);
        })
        .unwrap();
    }

    #[gpui_kit::test]
    fn popover_keeps_footer_visible_and_resizes_when_toggling_bottom_vpn(cx: &mut TestAppContext) {
        use crate::backend::empty_status;

        let mut cfg = Settings::default();
        for i in 0..7 {
            let mut p = Profile::demo(i % 2 == 1);
            p.alias = format!("节点 {i}");
            cfg.profiles.push(p);
        }
        crate::backend::prepare_entries(&mut cfg);
        let first_id = cfg.profiles[0].id;
        let last_id = cfg.profiles[6].id;

        let (client, _rx) = Client::for_test(cfg.clone());
        let offline_h = popover_height(&client.view());

        let (first_client, _first_rx) = Client::for_test(cfg);
        first_client.test_status(ready_status(first_id, 1, vec![]));
        let first_online_h = popover_height(&first_client.view());

        let s_last = ready_status(last_id, 1, vec![]);
        client.test_status(s_last.clone());
        let online_h = popover_height(&client.view());
        assert_eq!(
            online_h, first_online_h,
            "activating bottom VPN must allocate active row height like top VPN"
        );
        assert!(
            online_h > offline_h,
            "online_h={online_h} offline_h={offline_h}"
        );

        cx.update(gpui_kit::init);
        let handle = cx.open_window(size(px(POPOVER_WIDTH), px(online_h)), |w, cx| {
            let view = cx.new(|cx| {
                TrayPopover::new(
                    client.clone(),
                    Telemetry::shared(),
                    Rc::new(|_, _| {}),
                    Rc::new(|_, _| {}),
                    w,
                    cx,
                )
            });
            Root::new(view, w, cx)
        });

        let assert_footer_pinned = |w: &mut gpui_kit::Window, expected_h: f32| {
            for id in ["tray-open-main", "tray-quit"] {
                let item = w.find(id);
                assert!(
                    item.visible(),
                    "{id} should stay visible at height {expected_h}"
                );
                let bottom = item.bounds().bottom();
                assert!(
                    bottom <= px(expected_h),
                    "{id} bottom {bottom:?} clipped past {expected_h}"
                );
                assert!(
                    px(expected_h) - bottom < px(16.),
                    "{id} bottom {bottom:?} leaves excess gap above {expected_h}"
                );
            }
        };

        cx.update_window(handle.into(), |_, w, cx| {
            w.render_frame(cx);
            assert_footer_pinned(w, online_h);
            w.click("tray-filter-online", cx);
            w.render_frame(cx);
        })
        .unwrap();
        cx.run_until_parked();

        // 1/7 -> 0/7: shrinks cleanly, footer remains visible and pinned to bottom.
        client.test_status(empty_status(s_last.id));
        cx.update_window(handle.into(), |_, w, cx| {
            w.refresh();
            w.render_frame(cx);
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(handle.into(), |_, w, cx| {
            // TestWindow::resize updates bounds.size without firing resize_callback.
            w.bounds_changed(cx);
            assert_eq!(w.bounds().size.height, px(offline_h));
            assert_eq!(w.viewport_size().height, px(offline_h));
            w.render_frame(cx);
            assert_footer_pinned(w, offline_h);
        })
        .unwrap();

        // 0/7 -> 1/7: grows cleanly, footer stays pinned and stale online filter is cleared.
        client.test_status(ready_status(last_id, 2, vec![]));
        cx.update_window(handle.into(), |_, w, cx| {
            w.refresh();
            w.render_frame(cx);
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(handle.into(), |_, w, cx| {
            w.bounds_changed(cx);
            assert_eq!(w.bounds().size.height, px(online_h));
            assert_eq!(w.viewport_size().height, px(online_h));
            w.render_frame(cx);
            assert_footer_pinned(w, online_h);
            assert!(
                w.try_find(SharedString::from(format!("tray-toggle-{first_id}")))
                    .is_some(),
                "stale online_only filter should have cleared when last VPN disconnected"
            );
        })
        .unwrap();
    }

    #[gpui_kit::test]
    fn popover_hover_and_traffic_repaint_only_affected_parts(cx: &mut TestAppContext) {
        use gpui_kit::{InputEvent, MouseMoveEvent};

        let mut cfg = Settings::default();
        let [a, b] = crate::desktop::demo(&mut cfg);
        let (client, _rx) = Client::for_test(cfg);
        client.test_status(ready_status(a, 1, vec![]));

        cx.update(gpui_kit::init);
        let height = popover_height(&client.view());
        let handle = cx.open_window(size(px(POPOVER_WIDTH), px(height)), |w, cx| {
            let view = cx.new(|cx| {
                TrayPopover::new(
                    client.clone(),
                    Telemetry::shared(),
                    Rc::new(|_, _| {}),
                    Rc::new(|_, _| {}),
                    w,
                    cx,
                )
            });
            Root::new(view, w, cx)
        });
        cx.update_window(handle.into(), |_, w, cx| {
            w.render_frame(cx);
            let popover = w
                .root::<Root>()
                .flatten()
                .unwrap()
                .read(cx)
                .view()
                .clone()
                .downcast::<TrayPopover>()
                .unwrap();
            let counts = |cx: &gpui_kit::App| popover.read(cx).paint_counts(&[a, b], cx);
            let pos_a = w
                .find(SharedString::from(format!("tray-vpn-{a}")))
                .bounds()
                .center();
            let pos_b = w
                .find(SharedString::from(format!("tray-vpn-{b}")))
                .bounds()
                .center();
            let first = counts(cx);

            // Hovering row A immediately repaints only row A (not header or row B).
            w.dispatch_event(
                MouseMoveEvent {
                    position: pos_a,
                    pressed_button: None,
                    modifiers: w.modifiers(),
                }
                .to_platform_input(),
                cx,
            );
            w.draw(cx).clear(cx);
            assert_eq!(counts(cx), vec![first[0], first[1] + 1, first[2]]);

            // Moving hover to row B unhovers A and hovers B without repainting header.
            w.dispatch_event(
                MouseMoveEvent {
                    position: pos_b,
                    pressed_button: None,
                    modifiers: w.modifiers(),
                }
                .to_platform_input(),
                cx,
            );
            w.draw(cx).clear(cx);
            assert_eq!(counts(cx), vec![first[0], first[1] + 2, first[2] + 1]);

            // Pure traffic updates repaint header and active row A only.
            let hovered = counts(cx);
            let old = client.view();
            client.test_traffic(240_000, 32_000, 2);
            crate::desktop::refresh_popover(&old, &client.view(), w, cx);
            w.draw(cx).clear(cx);
            assert_eq!(counts(cx), vec![hovered[0] + 1, hovered[1] + 1, hovered[2]]);

            // Telemetry heartbeat repaints header and active row A only.
            let after_traffic = counts(cx);
            crate::desktop::refresh_popover_telemetry(w, cx);
            w.draw(cx).clear(cx);
            assert_eq!(
                counts(cx),
                vec![after_traffic[0] + 1, after_traffic[1] + 1, after_traffic[2]]
            );
        })
        .unwrap();
    }

    #[gpui_kit::test]
    fn popover_live_header_fills_width_and_renders_sparkline(cx: &mut TestAppContext) {
        let mut cfg = Settings::default();
        let [a, _b] = crate::desktop::demo(&mut cfg);
        let (client, _rx) = Client::for_test(cfg);
        client.test_status(ready_status(a, 1, vec![]));
        let telemetry = Telemetry::shared();
        telemetry.lock().unwrap().record(&client.view());

        cx.update(gpui_kit::init);
        let height = popover_height(&client.view());
        let handle = cx.open_window(size(px(POPOVER_WIDTH), px(height)), |w, cx| {
            let view = cx.new(|cx| {
                TrayPopover::new(
                    client.clone(),
                    telemetry.clone(),
                    Rc::new(|_, _| {}),
                    Rc::new(|_, _| {}),
                    w,
                    cx,
                )
            });
            Root::new(view, w, cx)
        });

        let assert_header_layout = |w: &mut gpui_kit::Window| {
            let sparkline = w.find("tray-sparkline");
            assert!(sparkline.visible(), "tray sparkline must be visible");
            assert!(
                sparkline.bounds().size.width >= px(320.),
                "tray sparkline collapsed to {:?}",
                sparkline.bounds().size
            );
            assert_eq!(sparkline.bounds().size.height, px(28.));

            let rates = w.find("tray-header-rates");
            assert!(
                rates.bounds().right() >= px(POPOVER_WIDTH - 20.),
                "tray header rates pulled inward: {:?}",
                rates.bounds()
            );
        };

        cx.update_window(handle.into(), |_, w, cx| {
            w.render_frame(cx);
            assert_header_layout(w);

            crate::desktop::refresh_popover_telemetry(w, cx);
            w.draw(cx).clear(cx);
            assert_header_layout(w);
        })
        .unwrap();
    }

    #[test]
    fn panel_frame_matches_platform_and_windows_dwm_capability() {
        use super::{PanelFrame, panel_frame};

        let mac = panel_frame(false, false);
        assert_eq!(
            mac,
            PanelFrame::Rounded {
                outer: 13.,
                footer_bottom: 12.,
            }
        );
        assert_eq!(mac.outer_radius(), Some(13.));
        assert_eq!(mac.footer_bottom_radius(), Some(12.));
        assert!(mac.draw_border());

        let win11 = panel_frame(true, true);
        assert_eq!(win11, PanelFrame::NativeDwm);
        assert_eq!(win11.outer_radius(), None);
        assert_eq!(win11.footer_bottom_radius(), None);
        assert!(!win11.draw_border());

        let win10 = panel_frame(true, false);
        assert_eq!(win10, PanelFrame::SquareBordered);
        assert_eq!(win10.outer_radius(), None);
        assert_eq!(win10.footer_bottom_radius(), None);
        assert!(win10.draw_border());
    }

    #[gpui_kit::test]
    fn popover_hides_egress_strip_and_shrinks_when_show_egress_disabled(cx: &mut TestAppContext) {
        let mut cfg = Settings::default();
        let _ = crate::desktop::demo(&mut cfg);
        cfg.tunnel_enabled = true;
        let (client, _rx) = Client::for_test(cfg);
        let shown_h = popover_height(&client.view());

        cx.update(gpui_kit::init);
        let handle = cx.open_window(size(px(POPOVER_WIDTH), px(shown_h)), |w, cx| {
            let view = cx.new(|cx| {
                TrayPopover::new(
                    client.clone(),
                    Telemetry::shared(),
                    Rc::new(|_, _| {}),
                    Rc::new(|_, _| {}),
                    w,
                    cx,
                )
            });
            Root::new(view, w, cx)
        });

        cx.update_window(handle.into(), |_, w, cx| {
            w.render_frame(cx);
            assert!(w.find("tray-egress-manage").visible());
            assert_eq!(w.bounds().size.height, px(shown_h));
        })
        .unwrap();

        let view = client.view();
        let mut hidden_cfg = view.copy_config();
        hidden_cfg.show_egress = false;
        client.apply_test_save(view.version, hidden_cfg);
        let hidden_h = popover_height(&client.view());
        assert_eq!(hidden_h, shown_h - super::STRIP_H);

        cx.update_window(handle.into(), |_, w, cx| {
            w.refresh();
            w.render_frame(cx);
            assert!(w.try_find("tray-egress-manage").is_none());
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(handle.into(), |_, w, _| {
            assert_eq!(w.bounds().size.height, px(hidden_h));
        })
        .unwrap();

        let view = client.view();
        let mut restored_cfg = view.copy_config();
        restored_cfg.show_egress = true;
        client.apply_test_save(view.version, restored_cfg);
        cx.update_window(handle.into(), |_, w, cx| {
            w.refresh();
            w.render_frame(cx);
            assert!(w.find("tray-egress-manage").visible());
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(handle.into(), |_, w, _| {
            assert_eq!(w.bounds().size.height, px(shown_h));
        })
        .unwrap();
    }
}
