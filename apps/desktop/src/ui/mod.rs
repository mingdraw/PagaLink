use crate::backend::{Action, Client, View};
use async_channel::{Receiver, Sender, TryRecvError};
use gpui_kit::{
    base::FocusTrapElement as _,
    component::input::{Input, InputEvent, InputState},
    prelude::FluentBuilder as _,
    *,
};
use pagalink_contracts::Result as Reply;
use pagalink_contracts::{
    wire::{ChallengeKind, SessionId, now},
    *,
};
use pagalink_core::{Router, Source};
use std::{
    collections::{HashSet, VecDeque},
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};

mod captcha;
mod catalog;
mod certificate;
mod clash;
pub(crate) mod components;
mod connection;
mod connections;
pub(crate) mod egress;
#[cfg(all(feature = "visual-check", debug_assertions))]
pub(crate) use captcha::test_image;
mod markdown;
mod methods;
mod order;
mod overview;
mod palette;
mod plugins;
mod profiles;
mod realm;
mod routes;
pub(crate) use pagalink_app_core::telemetry;
mod terminal;
#[cfg(test)]
mod tests;
pub(crate) mod theme;
mod transfer;
mod updates;
mod validation;
mod vpn_icons;

pub(crate) use telemetry::Telemetry;
pub(crate) use theme::{BLUE, Colors, WHITE, mono_font, style_controls};
pub(crate) use vpn_icons::protocol_icon;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Page {
    Home,
    Egress,
    EgressRule(Option<Uuid>),
    Details(Uuid),
    Edit(Option<Uuid>),
    Login(Uuid),
    Delete(Uuid),
    Mapping(Option<Uuid>, Option<Uuid>),
    Rules,
    Rule(Uuid),
    Diagnose,
    Connections,
    Plugins,
    Preferences,
}

pub(crate) fn row() -> Div {
    div().flex().flex_row().items_center().gap(px(10.))
}
pub(crate) fn col() -> Div {
    div().flex().flex_col().gap(px(12.))
}
pub(crate) fn text(s: impl Into<SharedString>, size: f32, color: u32) -> Div {
    div()
        .text_size(px(size))
        .line_height(px(size + 7.))
        .text_color(rgb(color))
        .child(s.into())
}
pub(crate) fn title(s: impl Into<SharedString>, size: f32, color: u32) -> Div {
    text(s, size, color).font_weight(FontWeight::SEMIBOLD)
}
pub(crate) fn icon(name: &'static str, size: f32, color: u32) -> Svg {
    svg()
        .path(format!("icons/{name}.svg"))
        .size(px(size))
        .flex_none()
        .text_color(rgb(color))
}

#[derive(Clone, Copy)]
enum Glyph {
    Symbol(&'static str),
    Vpn(Protocol),
}

impl From<&'static str> for Glyph {
    fn from(name: &'static str) -> Self {
        Self::Symbol(name)
    }
}

impl Glyph {
    fn render(self, color: u32, c: Colors) -> AnyElement {
        match self {
            Self::Symbol(name) => icon(name, 14., color).into_any_element(),
            Self::Vpn(protocol) => protocol_icon(protocol, 17., c),
        }
    }
}

const BRAND_PNG: &[u8] = include_bytes!("../../../../packaging/PagaLink.png");
pub(crate) fn brand(size: f32) -> Img {
    static LOGO: LazyLock<Arc<Image>> =
        LazyLock::new(|| Arc::new(Image::from_bytes(ImageFormat::Png, BRAND_PNG.to_vec())));
    img(LOGO.clone()).size(px(size)).flex_none()
}
pub(crate) fn dot(color: u32) -> Div {
    div().flex_none().rounded_full().size(px(7.)).bg(rgb(color))
}
pub(crate) fn state_chip(label: impl Into<SharedString>, color: u32, c: Colors) -> Div {
    row()
        .flex_none()
        .gap(px(5.))
        .rounded_full()
        .py(px(2.5))
        .px(px(9.))
        .border_1()
        .border_color(rgb(c.edge(color)))
        .bg(rgb(c.soft(color)))
        .child(dot(color))
        .child(title(label, 11.5, color))
}
fn status_badge(v: &View, id: Uuid, c: Colors) -> Div {
    if let Some((label, _)) = v.approval_notice(id) {
        return state_chip(label, c.warn, c);
    }
    state_chip(v.phase_label(id), c.state(v.phase(id)), c)
}
pub(crate) fn card(c: Colors) -> Div {
    col()
        .w_full()
        .flex_none()
        .p(px(18.))
        .rounded(px(12.))
        .bg(rgb(c.card))
        .border_1()
        .border_color(rgb(c.line))
        .shadow(c.card_shadow())
}
pub(crate) fn line(c: Colors) -> Div {
    div().w_full().h(px(1.)).flex_none().bg(rgb(c.line))
}
fn banner(c: Colors, bg: u32, padding: f32) -> Div {
    row()
        .bg(rgb(bg))
        .border_b_1()
        .border_color(rgb(c.line))
        .px(px(22.))
        .py(px(padding))
}
fn mark_frame(bg: u32) -> Div {
    row()
        .flex_none()
        .size(px(36.))
        .justify_center()
        .rounded(px(10.))
        .bg(rgb(bg))
}
pub(crate) fn mark(name: &'static str, color: u32, bg: u32) -> Div {
    mark_frame(bg).child(icon(name, 19., color))
}
pub(crate) fn subtitle(s: impl Into<SharedString>, c: Colors) -> Div {
    text(s, 12.5, c.sub)
}
fn pattern_contains(pattern: &Pattern, s: &str) -> bool {
    match pattern {
        Pattern::Exact(host) => host.contains(s),
        Pattern::Subdomains(suffix) if !s.contains('*') => suffix.contains(s),
        _ => pattern.to_string().contains(s),
    }
}
fn header(name: impl Into<SharedString>, sub: impl Into<SharedString>, c: Colors) -> Div {
    col()
        .flex_1()
        .min_w_0()
        .gap(px(2.))
        .child(
            title(name, 22., c.ink)
                .font_weight(FontWeight::BOLD)
                .truncate(),
        )
        .child(subtitle(sub, c))
}
pub(crate) fn badge(label: impl Into<SharedString>, fg: u32, bg: u32) -> Div {
    text(label, 11.5, fg)
        .flex_none()
        .rounded(px(6.))
        .px(px(8.))
        .py(px(2.))
        .bg(rgb(bg))
}
pub(crate) fn bytes(n: u64) -> String {
    if n >= 1024 * 1024 * 1024 {
        format!("{:.1} GB", n as f64 / 1073741824.)
    } else if n >= 1024 * 1024 {
        format!("{:.1} MB", n as f64 / 1048576.)
    } else if n >= 1024 {
        format!("{:.1} KB", n as f64 / 1024.)
    } else {
        format!("{n} B")
    }
}
fn protocol_mark(protocol: Protocol, c: Colors) -> Div {
    let color = match protocol.plugin().capabilities.data_plane {
        DataPlane::Userspace => c.good,
        DataPlane::Fixture if protocol == Protocol::DemoB => c.violet,
        _ => c.cyan,
    };
    mark_frame(c.soft(color)).child(protocol_icon(protocol, 21., c))
}
fn profile_icon(p: &Profile, c: Colors) -> Div {
    protocol_mark(p.protocol, c)
}
fn field(
    window: &mut Window,
    cx: &mut App,
    placeholder: &str,
    value: &str,
    masked: bool,
) -> Entity<InputState> {
    cx.new(|cx| {
        InputState::new(window, cx)
            .placeholder(placeholder.to_owned())
            .default_value(value.to_owned())
            .masked(masked)
    })
}

type Ui<'a> = Context<'a, Dashboard>;
#[derive(Clone, Copy)]
enum Style {
    Primary,
    Disabled,
    Normal,
    Link,
    Danger,
    On,
    Protocol(bool),
    Segment(bool),
    SegmentFill(bool),
    Nav(bool),
}
fn btn(
    cx: &mut Ui,
    c: Colors,
    id: impl Into<SharedString>,
    glyph: impl Into<Glyph>,
    label: impl Into<SharedString>,
    style: Style,
    f: impl Fn(&mut Dashboard, &mut Window, &mut Ui) + 'static,
) -> AnyElement {
    let glyph = glyph.into();
    let name = match glyph {
        Glyph::Symbol(name) => name,
        Glyph::Vpn(protocol) => protocol.label(),
    };
    let link = matches!(style, Style::Link);
    let (fg, bg, hover, border) = match style {
        Style::Primary => (WHITE, BLUE, theme::BLUE_HOVER, BLUE),
        Style::Disabled => (c.sub, c.surface_alt, c.surface_alt, c.line),
        Style::Normal => (c.ink, c.surface_alt, c.elevated, c.border_glow),
        Style::Protocol(false) => (c.ink, c.surface_alt, c.elevated, c.line),
        Style::Link => (c.cyan, c.card, c.tint, c.card),
        Style::Danger => (c.bad, c.soft(c.bad), c.elevated, c.edge(c.bad)),
        Style::On | Style::Protocol(true) => (c.cyan, c.tint, c.tint, c.edge(c.cyan)),
        Style::Segment(true) | Style::SegmentFill(true) => {
            (c.ink, c.elevated, c.elevated, c.border_glow)
        }
        Style::Segment(false) | Style::SegmentFill(false) => (c.sub, c.base, c.surface_alt, c.base),
        Style::Nav(true) => (c.ink, c.elevated, c.elevated, c.border_glow),
        Style::Nav(false) => (c.sub, c.base, c.surface_alt, c.base),
    };
    let nav = matches!(style, Style::Nav(_));
    let nav_active = matches!(style, Style::Nav(true));
    let label: SharedString = label.into();
    let id: SharedString = id.into();
    let node = row().id(id.clone());
    #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
    let node = gpui_kit::test::TestSupportExt::test_support(node);
    let accessible_label = if label.is_empty() {
        SharedString::from(match name {
            "trash" => "移除入口",
            "pencil" => "编辑入口",
            "copy" => "复制地址",
            "chevron-first" => "首页",
            "chevron-last" => "末页",
            "chevron-left" => "上一页",
            "chevron-right" if id.ends_with("-next") => "下一页",
            "chevron-right" => "查看连接详情",
            "square" => "选择此连接",
            "square-check" => "取消选择此连接",
            "x" => "关闭提示",
            _ => name,
        })
    } else {
        label.clone()
    };
    let node = node
        .role(Role::Button)
        .aria_label(accessible_label)
        .cursor_pointer()
        .relative()
        .flex_none()
        .h(px(match style {
            Style::Nav(_) => 28.,
            Style::Segment(_) | Style::SegmentFill(_) => 26.,
            _ => 32.,
        }))
        .rounded(px(if nav { 7. } else { 8. }))
        .gap(px(6.))
        .px(px(if label.is_empty() || link {
            7.
        } else if nav {
            10.
        } else {
            11.
        }))
        .border_1()
        .border_color(
            if link
                || matches!(
                    style,
                    Style::Nav(false) | Style::Segment(false) | Style::SegmentFill(false)
                )
            {
                rgba(0x00000000)
            } else {
                rgb(border)
            },
        )
        .bg(
            if link
                || matches!(
                    style,
                    Style::Nav(false) | Style::Segment(false) | Style::SegmentFill(false)
                )
            {
                rgba(0x00000000)
            } else {
                rgb(bg)
            },
        )
        .hover(move |s| s.bg(rgb(hover)))
        .when(matches!(style, Style::Protocol(_)), |d| {
            d.flex_1().min_w_0().px(px(7.))
        })
        .when(matches!(glyph, Glyph::Vpn(_)), |d| d.px(px(4.)).gap(px(5.)))
        .when(matches!(style, Style::SegmentFill(_)), |d| {
            d.flex_1().min_w_0()
        })
        .justify_center()
        .when(!name.is_empty(), |d| {
            d.child(glyph.render(if nav_active { c.cyan } else { fg }, c))
        })
        .when(!label.is_empty(), |d| {
            d.child(
                text(label, if nav { 12.5 } else { 13. }, fg)
                    .font_weight(match style {
                        Style::Nav(false)
                        | Style::Normal
                        | Style::Protocol(false)
                        | Style::Link
                        | Style::Danger
                        | Style::Segment(false)
                        | Style::SegmentFill(false) => FontWeight::MEDIUM,
                        _ => FontWeight::SEMIBOLD,
                    })
                    .truncate(),
            )
        });
    if matches!(style, Style::Disabled) {
        return node.cursor_not_allowed().opacity(0.65).into_any_element();
    }
    node.on_click(cx.listener(move |this, _, w, cx| {
        this.error = None;
        f(this, w, cx);
        cx.notify();
    }))
    .into_any_element()
}

fn alert_dialog(
    id: &'static str,
    heading: &'static str,
    focus: &FocusHandle,
    panel: impl IntoElement,
    cx: &mut Ui,
    cancel: impl Fn(&mut Dashboard, &mut Window, &mut Ui) + 'static,
) -> AnyElement {
    div()
        .id(id)
        .absolute()
        .inset_0()
        .occlude()
        .bg(rgba(0x050914b8))
        .flex()
        .items_center()
        .justify_center()
        .role(Role::AlertDialog)
        .aria_label(heading)
        .track_focus(focus)
        .focus_trap(id, focus)
        .on_key_down(cx.listener(move |s, event: &KeyDownEvent, w, cx| {
            if event.keystroke.key == "escape" {
                cx.stop_propagation();
                cancel(s, w, cx);
                cx.notify();
            }
        }))
        .child(panel)
        .into_any_element()
}

fn cancel_row(cx: &mut Ui, c: Colors, id: &'static str, back: Page) -> Div {
    row().justify_end().child(btn(
        cx,
        c,
        id,
        "",
        "取消",
        Style::Normal,
        move |s, w, cx| s.go(back, w, cx),
    ))
}

fn form_actions(
    cx: &mut Ui,
    c: Colors,
    back: Page,
    cancel: &'static str,
    (id, icon, label): (&'static str, &'static str, &'static str),
    submit: impl Fn(&mut Dashboard, &mut Window, &mut Ui) + 'static,
) -> Div {
    cancel_row(cx, c, cancel, back).child(btn(cx, c, id, icon, label, Style::Primary, submit))
}

fn segments<T: Copy + Eq + 'static>(
    c: Colors,
    cx: &mut Ui,
    selected: T,
    options: &[(T, &'static str, &'static str)],
    select: impl Fn(&mut Dashboard, T) + Copy + 'static,
) -> Div {
    let mut group = row()
        .gap(px(3.))
        .p(px(3.))
        .rounded(px(9.))
        .bg(rgb(c.base))
        .border_1()
        .border_color(rgb(c.line));
    for &(value, id, label) in options {
        let style = Style::Segment(value == selected);
        group = group.child(btn(cx, c, id, "", label, style, move |s, _, _| {
            select(s, value)
        }));
    }
    group
}

fn segments_fill<T: Copy + Eq + 'static>(
    c: Colors,
    cx: &mut Ui,
    selected: T,
    options: &[(T, &'static str, &'static str)],
    select: impl Fn(&mut Dashboard, T) + Copy + 'static,
) -> Div {
    let mut group = row()
        .w_full()
        .max_w(px(360.))
        .gap(px(3.))
        .p(px(3.))
        .rounded(px(9.))
        .bg(rgb(c.base))
        .border_1()
        .border_color(rgb(c.line));
    for &(value, id, label) in options {
        let style = Style::SegmentFill(value == selected);
        group = group.child(btn(cx, c, id, "", label, style, move |s, _, _| {
            select(s, value)
        }));
    }
    group
}

fn stop_titlebar_press(_: &MouseDownEvent, window: &mut Window, cx: &mut App) {
    window.prevent_default();
    cx.stop_propagation();
}

fn poll_reply<T>(pending: &Receiver<Reply<T>>) -> Option<Reply<T>> {
    match pending.try_recv() {
        Ok(value) => Some(value),
        Err(TryRecvError::Empty) => None,
        Err(TryRecvError::Closed) => Some(Err(Fault::Cancelled)),
    }
}

fn on_enter(
    input: &Entity<InputState>,
    window: &mut Window,
    cx: &mut Ui,
    submit: impl Fn(&mut Dashboard, &mut Window, &mut Ui) + 'static,
) -> Subscription {
    cx.subscribe_in(input, window, move |s, _, event: &InputEvent, w, cx| {
        if let InputEvent::PressEnter {
            secondary: false,
            shift: false,
        } = event
        {
            submit(s, w, cx);
            cx.notify();
        }
    })
}

pub struct Dashboard {
    client: Client,
    telemetry: Arc<Mutex<Telemetry>>,
    palette: Option<palette::CommandPalette>,
    page: Page,
    overview: Option<overview::Overview>,
    batch: Option<overview::BatchDialog>,
    update_dialog: Option<updates::UpdateDialog>,
    transfer: Option<transfer::Dialog>,
    update_confirm_disconnect: bool,
    selected: HashSet<Uuid>,
    protocol: Protocol,
    fields: Vec<Entity<InputState>>,
    field_subs: Vec<Subscription>,
    catalog: catalog::Catalog,
    connections: connections::Listing,
    field_error: Option<validation::FieldError>,
    scroll: ScrollHandle,
    drag: Option<order::DragState>,
    pending_drop: Option<order::PendingDrop>,
    topbar_dragging: bool,
    creds_expanded: Option<bool>,
    logs_expanded: Option<bool>,
    remember: bool,
    auto_connect: bool,
    node_check: profiles::NodeCheck,
    idle_enabled: bool,
    headscale: bool,
    accept_routes: bool,
    login_version: u64,
    login_profile: Option<Profile>,
    realm: Option<realm::RealmFlow>,
    rule_kind: RuleKind,
    editing_rule: Option<Uuid>,
    review_identity: Option<Profile>,
    clash: clash::Picker,
    clash_preview: Option<clash::Preview>,
    clash_link: clash::EditorLink,
    clash_filters: Option<[Entity<InputState>; 2]>,
    egress: egress::Editor,
    bound: Option<Uuid>,
    diagnostic: Option<Target>,
    diagnostic_transport: Transport,
    path_check: Option<routes::PathCheck>,
    error: Option<String>,
    toast: Option<(Instant, String)>,
    last_notice: u64,
    pending: Option<(u64, Page)>,
    // Only a foreground click can open the password form on a signed-out
    // response. Never steal focus for a background retry or an old session.
    awaiting_resume: Option<(Uuid, Option<SessionId>, u64)>,
    queue: VecDeque<Uuid>,
    challenge: Option<captcha::ChallengeInput>,
    confirmed_prompt: Option<(SessionId, Uuid)>,
    terminal_choices: terminal::Choices,
    login_check: Option<methods::LoginCheck>,
    certificate_details: Option<(Uuid, u64)>,
    node_details: Option<(Uuid, u64)>,
    certificate_dialog: Option<certificate::ConnectionDialog>,
    _appearance: Subscription,
    _drag_escape: Subscription,
    #[cfg(target_os = "linux")]
    _button_layout: Subscription,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct TopbarChrome {
    pub(super) maximized: bool,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) client_decorated: bool,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) controls: WindowControls,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) layout: WindowButtonLayout,
}

fn default_window_button_layout() -> WindowButtonLayout {
    WindowButtonLayout {
        left: [None; MAX_BUTTONS_PER_SIDE],
        right: [
            Some(WindowButton::Minimize),
            Some(WindowButton::Maximize),
            Some(WindowButton::Close),
        ],
    }
}

impl TopbarChrome {
    fn read(window: &Window, cx: &App) -> Self {
        Self {
            maximized: window.is_maximized(),
            client_decorated: matches!(window.window_decorations(), Decorations::Client { .. }),
            controls: window.window_controls(),
            layout: cx
                .button_layout()
                .unwrap_or_else(default_window_button_layout),
        }
    }
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn filter_linux_buttons(
    side: [Option<WindowButton>; MAX_BUTTONS_PER_SIDE],
    controls: WindowControls,
) -> Vec<WindowButton> {
    side.into_iter()
        .flatten()
        .filter(|button| match button {
            WindowButton::Minimize => controls.minimize,
            WindowButton::Maximize => controls.maximize,
            WindowButton::Close => true,
        })
        .collect()
}

#[cfg(any(target_os = "windows", target_os = "linux", test))]
fn maximize_glyph(maximized: bool, bg: u32, c: Colors) -> Div {
    if maximized {
        div()
            .relative()
            .size(px(10.))
            .child(
                div()
                    .absolute()
                    .right_0()
                    .top_0()
                    .size(px(7.5))
                    .rounded(px(1.))
                    .border_1()
                    .border_color(rgb(c.sub)),
            )
            .child(
                div()
                    .absolute()
                    .left_0()
                    .bottom_0()
                    .size(px(7.5))
                    .rounded(px(1.))
                    .bg(rgb(bg))
                    .border_1()
                    .border_color(rgb(c.sub)),
            )
    } else {
        div()
            .size(px(9.))
            .rounded(px(1.))
            .border_1()
            .border_color(rgb(c.sub))
    }
}

#[cfg(any(target_os = "windows", test))]
fn win_controls(maximized: bool, c: Colors) -> Div {
    let min_btn = div().id("win-min");
    let max_btn = div().id("win-max");
    let close_btn = div().id("win-close");
    #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
    let (min_btn, max_btn, close_btn) = (
        gpui_kit::test::TestSupportExt::test_support(min_btn),
        gpui_kit::test::TestSupportExt::test_support(max_btn),
        gpui_kit::test::TestSupportExt::test_support(close_btn),
    );
    row()
        .flex_none()
        .items_center()
        .gap(px(2.))
        .child(
            div()
                .w(px(1.))
                .h(px(18.))
                .ml(px(8.))
                .mr(px(6.))
                .bg(rgb(c.line)),
        )
        .child(
            min_btn
                .w(px(32.))
                .h(px(30.))
                .rounded(px(7.))
                .flex()
                .items_center()
                .justify_center()
                .cursor_pointer()
                .role(Role::Button)
                .aria_label("最小化")
                .hover(move |s| s.bg(rgb(c.elevated)))
                .on_click(|_, window, cx| {
                    cx.stop_propagation();
                    window.minimize_window();
                })
                .child(div().w(px(10.)).h(px(1.25)).rounded_full().bg(rgb(c.sub))),
        )
        .child(
            max_btn
                .w(px(32.))
                .h(px(30.))
                .rounded(px(7.))
                .flex()
                .items_center()
                .justify_center()
                .cursor_pointer()
                .role(Role::Button)
                .aria_label(if maximized { "还原" } else { "最大化" })
                .window_control_area(WindowControlArea::Max)
                .hover(move |s| s.bg(rgb(c.elevated)))
                .child(maximize_glyph(maximized, c.rail, c)),
        )
        .child(
            close_btn
                .group("win-close")
                .w(px(32.))
                .h(px(30.))
                .rounded(px(7.))
                .flex()
                .items_center()
                .justify_center()
                .cursor_pointer()
                .role(Role::Button)
                .aria_label("关闭")
                .hover(|s| s.bg(rgb(0xe81123)))
                .on_click(|_, window, cx| {
                    cx.stop_propagation();
                    window.remove_window();
                })
                .child(
                    svg()
                        .path("icons/x.svg")
                        .size(px(11.5))
                        .flex_none()
                        .text_color(rgb(c.sub))
                        .group_hover("win-close", |s| s.text_color(rgb(WHITE))),
                ),
        )
}

#[cfg(any(target_os = "linux", test))]
fn linux_controls(
    id_prefix: &'static str,
    buttons: &[WindowButton],
    maximized: bool,
    c: Colors,
) -> Div {
    let mut group = row().flex_none().h_full().gap_0();
    for &button in buttons {
        let (id_suffix, label, is_close) = match button {
            WindowButton::Minimize => ("min", "最小化", false),
            WindowButton::Maximize => ("max", if maximized { "还原" } else { "最大化" }, false),
            WindowButton::Close => ("close", "关闭", true),
        };
        let btn_id = SharedString::from(format!("{id_prefix}-{id_suffix}"));
        let node = div()
            .id(btn_id.clone())
            .w(px(36.))
            .h_full()
            .flex()
            .items_center()
            .justify_center()
            .cursor_pointer()
            .role(Role::Button)
            .aria_label(label)
            .on_mouse_down(MouseButton::Left, stop_titlebar_press)
            .on_click(move |_, window, cx| {
                cx.stop_propagation();
                match button {
                    WindowButton::Minimize => window.minimize_window(),
                    WindowButton::Maximize => window.zoom_window(),
                    WindowButton::Close => window.remove_window(),
                }
            })
            .when(is_close, |d| {
                d.group(btn_id.clone())
                    .hover(|s| s.bg(rgb(0xe81123)))
                    .child(
                        svg()
                            .path("icons/x.svg")
                            .size(px(11.5))
                            .flex_none()
                            .text_color(rgb(c.sub))
                            .group_hover(btn_id, |s| s.text_color(rgb(WHITE))),
                    )
            })
            .when(!is_close, |d| {
                d.hover(move |s| s.bg(rgb(c.elevated))).child(match button {
                    WindowButton::Minimize => div().w(px(10.)).h(px(1.25)).bg(rgb(c.sub)),
                    _ => maximize_glyph(maximized, c.rail, c),
                })
            });
        group = group.child(node);
    }
    group
}

impl Dashboard {
    #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
    pub fn new(client: Client, window: &mut Window, cx: &mut Ui) -> Self {
        Self::with_telemetry(client, Telemetry::shared(), window, cx)
    }

    pub fn with_telemetry(
        client: Client,
        telemetry: Arc<Mutex<Telemetry>>,
        window: &mut Window,
        cx: &mut Ui,
    ) -> Self {
        let _appearance = cx.observe_window_appearance(window, |this, window, cx| {
            if this.client.view().config.appearance == Appearance::Auto {
                let dark = crate::desktop::is_system_dark(window.appearance());
                if gpui_kit::component::Theme::global(cx).is_dark() != dark {
                    crate::desktop::set_theme(dark, cx);
                }
                cx.notify();
            }
        });
        let main_window = window.window_handle();
        let dashboard = cx.weak_entity();
        let _drag_escape = cx.intercept_keystrokes(move |event, window, cx| {
            if window.window_handle() != main_window
                || event.keystroke.key != "escape"
                || event.keystroke.modifiers.modified()
            {
                return;
            }
            let _ = dashboard.update(cx, |s, cx| {
                if s.drag.is_some() || cx.has_active_drag() {
                    s.drag = None;
                    cx.stop_active_drag(window);
                    cx.stop_propagation();
                    cx.notify();
                }
            });
        });
        #[cfg(target_os = "linux")]
        let _button_layout = cx.observe_button_layout_changed(window, |_, _, cx| cx.notify());
        Self {
            client,
            telemetry,
            palette: None,
            page: Page::Home,
            overview: None,
            batch: None,
            update_dialog: None,
            transfer: None,
            update_confirm_disconnect: false,
            selected: HashSet::new(),
            protocol: Protocol::ATrust,
            fields: vec![],
            field_subs: vec![],
            catalog: catalog::Catalog::default(),
            connections: Default::default(),
            field_error: None,
            scroll: ScrollHandle::new(),
            drag: None,
            pending_drop: None,
            topbar_dragging: false,
            creds_expanded: None,
            logs_expanded: None,
            remember: false,
            auto_connect: false,
            node_check: profiles::NodeCheck::Verify,
            idle_enabled: false,
            headscale: false,
            accept_routes: false,
            login_version: 0,
            login_profile: None,
            realm: None,
            rule_kind: RuleKind::Explicit,
            editing_rule: None,
            review_identity: None,
            clash: Default::default(),
            clash_preview: None,
            clash_link: Default::default(),
            clash_filters: None,
            egress: Default::default(),
            bound: None,
            diagnostic: None,
            diagnostic_transport: Transport::Tcp,
            path_check: None,
            error: None,
            toast: None,
            last_notice: 0,
            pending: None,
            awaiting_resume: None,
            queue: VecDeque::new(),
            challenge: None,
            confirmed_prompt: None,
            terminal_choices: Default::default(),
            login_check: None,
            certificate_details: None,
            node_details: None,
            certificate_dialog: None,
            _appearance,
            _drag_escape,
            #[cfg(target_os = "linux")]
            _button_layout,
        }
    }
    #[cfg(all(feature = "visual-check", debug_assertions))]
    pub(crate) fn is_dark(&self, window: &Window) -> bool {
        self.client
            .view()
            .config
            .appearance
            .is_dark(crate::desktop::is_system_dark(window.appearance()))
    }
    #[cfg(all(feature = "visual-check", debug_assertions))]
    pub(crate) fn seed_preview_telemetry(&self) {
        let ids: Vec<_> = self
            .client
            .view()
            .config
            .profiles
            .iter()
            .map(|p| p.id)
            .collect();
        if let Ok(mut t) = self.telemetry.lock() {
            t.seed_preview(&ids);
        }
    }
    #[cfg(all(feature = "visual-check", debug_assertions))]
    pub(crate) fn preview_scroll_bottom(&mut self) {
        let max = self.scroll.max_offset().y;
        self.scroll.set_offset(point(px(0.), -max));
    }
    fn value(&self, i: usize, cx: &App) -> String {
        self.fields[i].read(cx).value().to_string()
    }
    fn send(&mut self, cmd: Action) {
        if let Err(e) = self.client.send(cmd) {
            self.error = Some(e.to_string());
        }
    }
    fn request<T>(
        &self,
        action: impl FnOnce(Sender<Reply<T>>) -> Action,
    ) -> (Receiver<Reply<T>>, Option<Reply<T>>) {
        let (reply, pending) = async_channel::bounded(1);
        (pending, self.client.send(action(reply)).err().map(Err))
    }
    fn copy(&mut self, value: String, cx: &mut App) {
        cx.write_to_clipboard(ClipboardItem::new_string(value));
        self.toast = Some((Instant::now(), "已复制到剪贴板".into()));
    }
    fn save(&mut self, config: Settings, next: Page) {
        self.save_at(self.client.view().version, config, next)
    }
    fn save_at(&mut self, version: u64, config: Settings, next: Page) {
        if let Err(e) = self.queue_save(version, config, next) {
            self.error = Some(e.to_string());
        }
    }
    fn queue_save(&mut self, version: u64, mut config: Settings, next: Page) -> Reply<()> {
        config.egress.reconcile(&config.profiles);
        Router::validate(&config)?;
        if self.pending.is_none() {
            self.client.send(Action::Save(version, config))?;
            self.pending = Some((version, next));
        }
        Ok(())
    }
    fn bind_enter(
        &mut self,
        index: usize,
        window: &mut Window,
        cx: &mut Ui,
        submit: impl Fn(&mut Dashboard, &mut Window, &mut Ui) + 'static,
    ) {
        let input = &self.fields[index];
        self.field_subs
            .push(on_enter(input, window, cx, move |s, w, cx| {
                s.error = None;
                submit(s, w, cx);
            }));
    }
    fn bind_change(&mut self, index: usize, cx: &mut Ui) {
        self.field_subs.push(
            cx.subscribe(&self.fields[index], |_, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    cx.notify();
                }
            }),
        );
    }
    fn bind_form(
        &mut self,
        w: &mut Window,
        cx: &mut Ui,
        submit: impl Fn(&mut Dashboard, &mut Window, &mut Ui) + Copy + 'static,
    ) {
        for i in 0..self.fields.len() {
            self.bind_enter(i, w, cx, submit);
        }
        self.fields[0].update(cx, |s, cx| s.focus(w, cx));
    }
    pub(super) fn open_from_tray(
        &mut self,
        destination: crate::tray::Destination,
        w: &mut Window,
        cx: &mut Ui,
    ) {
        use crate::tray::Destination;
        self.close_update_dialog(w, cx);
        if self.update_dialog.is_some() {
            return;
        }
        let view = self.client.view();
        match destination {
            Destination::Main => return,
            Destination::Page(Page::Details(id)) if view.profile(id).is_none() => return,
            Destination::Page(page) => {
                if self.page != page {
                    self.go(page, w, cx);
                }
            }
            Destination::Conflicts => {
                self.go(Page::Rules, w, cx);
                self.catalog.show_conflicts();
            }
            Destination::Connect(id, version) => {
                if view.version != version
                    || view.profile(id).is_none()
                    || self.page == Page::Login(id)
                    || view.phase(id).active()
                {
                    return;
                }
                // A saved login can start without replacing an in-progress form.
                if !view.can_connect(id) {
                    self.queue.clear();
                } else if matches!(self.page, Page::Home | Page::Details(_)) {
                    self.go(Page::Details(id), w, cx);
                }
                self.connect(id, w, cx);
            }
        }
        cx.notify();
    }

    #[cfg(all(test, not(target_os = "linux")))]
    pub(crate) fn current_page(&self) -> Page {
        self.page
    }

    pub(super) fn go(&mut self, page: Page, window: &mut Window, cx: &mut Ui) {
        self.transfer = None;
        // A missing subscription link can only be restored in the editor.
        let login = matches!(page, Page::Login(_));
        let page = match page {
            Page::Details(id)
                if self
                    .client
                    .view()
                    .profile(id)
                    .is_some_and(|p| p.protocol.is_egress()) =>
            {
                Page::Egress
            }
            Page::Login(id)
                if self
                    .client
                    .view()
                    .profile(id)
                    .is_some_and(|p| p.protocol == Protocol::Mihomo) =>
            {
                Page::Edit(Some(id))
            }
            page => page,
        };
        self.palette = None;
        self.cancel_batch(window, cx);
        self.awaiting_resume = None;
        self.error = None;
        self.field_error = None;
        self.scroll = ScrollHandle::new();
        self.review_identity = None;
        self.clash = Default::default();
        self.clash_link = Default::default();
        // Reuse only a local cache read for the very same subscription. An
        // editor draft, including a half-finished refresh, never crosses pages.
        let shared_cache = matches!(
            self.page,
            Page::Home | Page::Egress | Page::Rules | Page::Diagnose
        ) && (matches!(
            page,
            Page::Home | Page::Egress | Page::Rules | Page::Diagnose
        ) || matches!(page,Page::Edit(Some(id)) if self.egress.preview_id==Some(id)));
        if !shared_cache
            || self
                .clash_preview
                .as_ref()
                .is_some_and(|p| !p.reusable(self.client.view().version))
        {
            self.clash_preview = None;
        }
        self.clash.all_rules = self.clash_preview.is_some();
        self.clash_filters = None;
        self.connections = Default::default();
        self.editing_rule = None;
        if !login {
            self.queue.clear();
        }
        if self.page != page {
            self.catalog = catalog::Catalog::default();
            self.creds_expanded = None;
            self.logs_expanded = None;
        }
        let previous_page = self.page;
        self.page = page;
        self.challenge = None;
        self.terminal_choices = Default::default();
        self.login_check = None;
        self.login_profile = None;
        self.realm = None;
        self.certificate_details = None;
        self.node_details = None;
        self.fields.clear();
        self.field_subs.clear();
        self.diagnostic = None;
        self.diagnostic_transport = Transport::Tcp;
        self.path_check = None;
        self.bound = None;
        let view = self.client.view();
        let config = &view.config;
        self.prepare_egress(previous_page, &view, window, cx);
        match page {
            Page::Plugins
                if view.capabilities.supports_plugin_upgrade
                    && !view.plugins.reading
                    && view.plugins.read_at.is_none() =>
            {
                self.send(Action::ReadPluginVersions);
            }
            Page::Edit(id) => {
                let old = id.and_then(|id| view.profile(id));
                if login {
                    self.login_profile = old.cloned();
                }
                self.protocol = old.map_or(Protocol::ATrust, |p| p.protocol);
                let options = old.map(|p| &p.options);
                (self.headscale, self.accept_routes) = match options {
                    Some(ConnectionOptions::Tailnet {
                        headscale,
                        accept_routes,
                    }) => (*headscale, *accept_routes),
                    _ => (false, false),
                };
                let (pin, check) = match options {
                    Some(ConnectionOptions::Relay { fingerprint, check }) => {
                        use std::fmt::Write;
                        let mut pin = String::with_capacity(64);
                        for byte in fingerprint {
                            let _ = write!(pin, "{byte:02x}");
                        }
                        (pin, check.to_string())
                    }
                    _ => Default::default(),
                };
                let idle = id.and_then(|id| config.idle_targets.get(&id));
                self.idle_enabled = idle.is_some();
                let idle_value = idle.map(|i| i.target.to_string()).unwrap_or_default();
                let idle_minutes = idle
                    .map_or_else(IdleTarget::default_minutes, |i| i.interval_minutes)
                    .to_string();
                self.node_check = old
                    .filter(|p| p.protocol == Protocol::ATrust && p.skip_node_certificate_check)
                    .and_then(|p| p.address().ok())
                    .map_or(profiles::NodeCheck::Verify, profiles::NodeCheck::SkipFor);
                let gateway = old
                    .filter(|p| p.protocol != Protocol::Tailscale || self.headscale)
                    .map(connection::gateway_input)
                    .unwrap_or_default();
                for (hint, value) in [
                    ("例如 研发环境", old.map_or("", |p| p.alias.as_str())),
                    ("例如 vpn.example.com:443", &gateway),
                    ("留空使用网关默认设置", old.map_or("", |p| p.realm.as_str())),
                    ("例如 portal.example.com:443 或 10.0.0.8:443", &idle_value),
                    ("请输入正整数", &idle_minutes),
                    (
                        "例如 pagalink-dev",
                        old.filter(|p| p.protocol.uses_key())
                            .map_or("", |p| p.username.as_str()),
                    ),
                    ("粘贴服务端证书的 64 位十六进制 SHA-256 指纹", pin.as_str()),
                    ("例如 db.corp.test:5432", check.as_str()),
                ] {
                    self.fields.push(field(window, cx, hint, value, false));
                }
                self.fields
                    .push(field(window, cx, "粘贴完整的 HTTPS 订阅链接", "", false));
                self.field_subs.push(cx.subscribe(
                    &self.fields[8],
                    |this, _, event: &InputEvent, cx| {
                        if matches!(event, InputEvent::Change) {
                            this.clash_link.edited = true;
                            this.review_identity = None;
                            this.discard_changed_preview(cx);
                            cx.notify();
                        }
                    },
                ));
                self.init_clash_filters(window, cx);
                // Reflect an origin change in the checkbox before saving.
                for i in [1, 2, 5, 6] {
                    self.bind_change(i, cx);
                }
                self.bind_form(window, cx, move |s, w, cx| s.submit_profile(id, w, cx));
                if login {
                    self.fields[8].update(cx, |input, cx| input.focus(window, cx));
                }
            }
            Page::Login(id) => {
                self.login_version = view.version;
                let current = view.profile(id);
                self.login_profile = current.cloned();
                self.remember = view.saved.contains(&id)
                    && current.is_none_or(|p| p.protocol != Protocol::Tailscale);
                self.auto_connect = !view.temporary
                    && current.is_some_and(|p| {
                        p.protocol == Protocol::Tailscale
                            || (p.auto_connect
                                && (p.protocol.plugin().capabilities.resume || self.remember))
                    });
                if let Some(p) = current {
                    if p.protocol.plugin().capabilities.probe == GatewayProbe::LoginMethods {
                        self.begin_realms(id, None);
                    } else {
                        self.login_fields(window, cx);
                    }
                }
            }
            Page::Mapping(binding, edit) => {
                let entry = config.entries.iter().find(|e| Some(e.id) == edit);
                let local = match (entry, binding) {
                    (Some(e), _) => e.port.to_string(),
                    (None, None) => pagalink_core::suggest_unified_port(
                        config,
                        pagalink_core::DEFAULT_UNIFIED_PORT,
                        None,
                    )
                    .unwrap_or(pagalink_core::DEFAULT_UNIFIED_PORT)
                    .to_string(),
                    _ => String::new(),
                };
                let destination = match entry.map(|e| &e.kind) {
                    Some(EntryKind::Forward { target, .. }) => target.to_string(),
                    _ => String::new(),
                };
                self.fields
                    .push(field(window, cx, "例如 15432", &local, false));
                self.fields
                    .push(field(window, cx, "db.corp.test:5432", &destination, false));
                self.bind_form(window, cx, move |s, w, cx| {
                    s.submit_mapping(binding, edit, w, cx)
                });
            }
            Page::Rule(id) => {
                self.rule_kind = RuleKind::Explicit;
                self.fields.push(field(
                    window,
                    cx,
                    if view
                        .profile(id)
                        .is_some_and(|p| p.protocol.plugin().ipv6_tcp)
                    {
                        "*.corp.test、10.0.0.0/24、2001:db8:1::/64"
                    } else {
                        "db.corp.test、*.corp.test、10.0.0.0/24"
                    },
                    "",
                    false,
                ));
                self.fields
                    .push(field(window, cx, "留空匹配所有已授权端口", "", false));
                self.bind_form(window, cx, move |s, w, cx| s.submit_rule(id, w, cx));
            }
            Page::Preferences => {
                self.fields.push(field(
                    window,
                    cx,
                    "1–65535",
                    &config.vpn_flow_limit.to_string(),
                    false,
                ));
                self.bind_change(0, cx);
                self.bind_enter(0, window, cx, Self::save_vpn_flow_limit);
            }
            Page::Rules | Page::Diagnose | Page::Connections | Page::Details(_) => {
                let (hint, value) = match page {
                    Page::Rules => ("搜索 VPN、域名、IP 或端口", self.catalog.query.as_str()),
                    Page::Connections => ("搜索目标、VPN、规则、策略组或节点", ""),
                    Page::Diagnose => ("https://example.com、域名、IPv4 或 IPv6 地址", ""),
                    _ => ("筛选域名、地址或端口", ""),
                };
                self.fields.push(field(window, cx, hint, value, false));
                self.bind_change(0, cx);
                if page == Page::Diagnose {
                    self.bind_form(window, cx, Self::submit_diagnose);
                }
            }
            _ => {}
        }
    }
    pub(super) fn topbar(
        &self,
        v: &View,
        unresolved: usize,
        topbar_size: Size<f32>,
        chrome: TopbarChrome,
        c: Colors,
        cx: &mut Ui,
    ) -> AnyElement {
        let viewport_w = topbar_size.width;
        let topbar_h = topbar_size.height;
        #[cfg(target_os = "linux")]
        let linux_csd = chrome.client_decorated;
        #[cfg(not(target_os = "linux"))]
        let linux_csd = false;
        #[cfg(target_os = "linux")]
        let (linux_left, linux_right) = if linux_csd {
            (
                filter_linux_buttons(chrome.layout.left, chrome.controls),
                filter_linux_buttons(chrome.layout.right, chrome.controls),
            )
        } else {
            (Vec::new(), Vec::new())
        };
        #[cfg(target_os = "linux")]
        let (has_linux_left, has_linux_right) = (!linux_left.is_empty(), !linux_right.is_empty());
        #[cfg(not(target_os = "linux"))]
        let (has_linux_left, has_linux_right) = (false, false);

        let compact = viewport_w
            < if cfg!(target_os = "windows") || linux_csd {
                1180.
            } else {
                1040.
            };
        let show_version = viewport_w
            >= if cfg!(target_os = "windows") || linux_csd {
                1080.
            } else {
                1040.
            };
        let show_version_diff = viewport_w
            >= if cfg!(target_os = "windows") || linux_csd {
                1180.
            } else {
                1200.
            };
        let kbd = if cfg!(target_os = "macos") {
            "⌘K"
        } else {
            "Ctrl+K"
        };
        let brand_node = row().id("brand-home");
        #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
        let brand_node = gpui_kit::test::TestSupportExt::test_support(brand_node);
        let ver_aria = match v.update.desktop.phase {
            crate::update::Phase::Available => {
                let tag = v
                    .update
                    .desktop
                    .release
                    .as_ref()
                    .map_or("新版", |r| r.tag.as_str());
                format!(
                    "当前版本 {}，发现新版本 {tag}，点击查看更新",
                    env!("CARGO_PKG_VERSION")
                )
            }
            crate::update::Phase::Downloading(p) => {
                format!("正在下载新版本更新 {p}%，点击查看详情")
            }
            crate::update::Phase::Ready => "更新已就绪，点击重启并安装".to_owned(),
            crate::update::Phase::Checking => "正在检查应用更新".to_owned(),
            crate::update::Phase::Installing | crate::update::Phase::Restarting => {
                "正在安装应用更新".to_owned()
            }
            crate::update::Phase::Idle => {
                format!("当前版本 {}，点击检查更新", env!("CARGO_PKG_VERSION"))
            }
        };
        let ver_dot_color = match v.update.desktop.phase {
            crate::update::Phase::Ready => c.good,
            _ => c.blue,
        };
        let has_update_badge = matches!(
            v.update.desktop.phase,
            crate::update::Phase::Available
                | crate::update::Phase::Downloading(_)
                | crate::update::Phase::Ready
        );
        let brand_home = brand_node
            .flex_none()
            .gap(px(7.))
            .cursor_pointer()
            .role(Role::Button)
            .aria_label("回到连接概览")
            .child(brand(22.))
            .child(title("PagaLink", 15., c.ink).font_weight(FontWeight::BOLD))
            .when(show_version, |r| {
                let version_node = row().id("version-badge");
                #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
                let version_node = gpui_kit::test::TestSupportExt::test_support(version_node);
                let version_node = version_node
                    .flex_none()
                    .cursor_pointer()
                    .role(Role::Button)
                    .aria_label(ver_aria)
                    .border_1()
                    .on_mouse_down(MouseButton::Left, stop_titlebar_press)
                    .on_click(cx.listener(|s, _, w, cx| {
                        cx.stop_propagation();
                        s.open_update_dialog(w, cx);
                    }));
                let version_badge = match v.update.desktop.phase {
                    crate::update::Phase::Available => {
                        let tag = v
                            .update
                            .desktop
                            .release
                            .as_ref()
                            .map_or("新版", |r| r.tag.as_str());
                        if show_version_diff {
                            version_node
                                .gap(px(4.))
                                .pl(px(7.))
                                .pr(px(2.))
                                .py(px(1.5))
                                .rounded_full()
                                .bg(rgb(c.tint))
                                .border_color(rgb(c.edge(c.blue)))
                                .hover(move |s| s.border_color(rgb(c.blue)))
                                .child(
                                    text(env!("CARGO_PKG_VERSION"), 10., c.sub)
                                        .font_family(mono_font()),
                                )
                                .child(text("→", 10., c.muted))
                                .child(
                                    row()
                                        .flex_none()
                                        .gap(px(2.5))
                                        .px(px(6.))
                                        .py(px(1.))
                                        .rounded_full()
                                        .bg(rgb(c.blue))
                                        .shadow(c.glow_shadow(c.blue))
                                        .child(icon("arrow-up-right", 10., theme::WHITE))
                                        .child(
                                            text(tag.to_owned(), 10., theme::WHITE)
                                                .font_family(mono_font())
                                                .font_weight(FontWeight::SEMIBOLD),
                                        ),
                                )
                        } else {
                            version_node
                                .gap(px(3.))
                                .px(px(7.))
                                .py(px(2.))
                                .rounded_full()
                                .bg(rgb(c.blue))
                                .border_color(rgb(c.blue))
                                .shadow(c.glow_shadow(c.blue))
                                .hover(|s| {
                                    s.bg(rgb(theme::BLUE_HOVER))
                                        .border_color(rgb(theme::BLUE_HOVER))
                                })
                                .child(icon("arrow-up-right", 10.5, theme::WHITE))
                                .child(
                                    text(tag.to_owned(), 10.5, theme::WHITE)
                                        .font_family(mono_font())
                                        .font_weight(FontWeight::SEMIBOLD),
                                )
                        }
                    }
                    crate::update::Phase::Downloading(p) => version_node
                        .gap(px(3.5))
                        .px(px(7.))
                        .py(px(2.))
                        .rounded_full()
                        .bg(rgb(c.tint))
                        .border_color(rgb(c.edge(c.blue)))
                        .hover(move |s| s.border_color(rgb(c.blue)))
                        .child(icon("download", 10.5, c.blue))
                        .child(
                            text(format!("{p}%"), 10.5, c.blue)
                                .font_family(mono_font())
                                .font_weight(FontWeight::SEMIBOLD),
                        ),
                    crate::update::Phase::Ready => version_node
                        .gap(px(3.))
                        .px(px(7.))
                        .py(px(2.))
                        .rounded_full()
                        .bg(rgb(c.good))
                        .border_color(rgb(c.good))
                        .shadow(c.glow_shadow(c.good))
                        .hover(move |s| s.border_color(rgb(c.good)))
                        .child(icon("refresh-cw", 10.5, theme::WHITE))
                        .child(
                            text("待安装", 10.5, theme::WHITE).font_weight(FontWeight::SEMIBOLD),
                        ),
                    crate::update::Phase::Checking => version_node
                        .gap(px(3.5))
                        .px(px(6.5))
                        .py(px(2.))
                        .rounded_full()
                        .bg(rgb(c.tint))
                        .border_color(rgb(c.edge(c.blue)))
                        .hover(move |s| s.border_color(rgb(c.blue)))
                        .child(icon("refresh-cw", 10.5, c.blue))
                        .child(text("检查中", 10., c.blue).font_weight(FontWeight::MEDIUM)),
                    crate::update::Phase::Installing | crate::update::Phase::Restarting => {
                        version_node
                            .gap(px(3.5))
                            .px(px(6.5))
                            .py(px(2.))
                            .rounded_full()
                            .bg(rgb(c.tint))
                            .border_color(rgb(c.edge(c.blue)))
                            .hover(move |s| s.border_color(rgb(c.blue)))
                            .child(icon("refresh-cw", 10.5, c.blue))
                            .child(text("安装中", 10., c.blue).font_weight(FontWeight::MEDIUM))
                    }
                    crate::update::Phase::Idle => version_node
                        .px(px(5.5))
                        .py(px(1.5))
                        .rounded(px(5.))
                        .bg(rgb(c.surface_alt))
                        .border_color(rgb(c.line))
                        .hover(move |s| s.border_color(rgb(c.border_glow)).bg(rgb(c.elevated)))
                        .child(
                            text(env!("CARGO_PKG_VERSION"), 10., c.sub).font_family(mono_font()),
                        ),
                };
                r.child(version_badge)
            })
            .on_click(cx.listener(|s, _, w, cx| {
                s.go(Page::Home, w, cx);
                cx.notify();
            }));
        let brand_group = row()
            .flex_none()
            .on_mouse_down(MouseButton::Left, stop_titlebar_press)
            .child(brand_home);

        let home_active = matches!(
            self.page,
            Page::Home | Page::Details(_) | Page::Egress | Page::EgressRule(_)
        ) || matches!(self.page, Page::Edit(_)) && self.protocol.is_egress();
        let route_active = self.page == Page::Rules;
        let route_node = row().id("route");
        #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
        let route_node = gpui_kit::test::TestSupportExt::test_support(route_node);
        let route_tab = route_node
            .role(Role::Button)
            .aria_label("统一路由")
            .cursor_pointer()
            .flex_none()
            .h(px(28.))
            .px(px(10.))
            .gap(px(6.))
            .rounded(px(7.))
            .border_1()
            .border_color(if route_active {
                rgb(c.border_glow)
            } else {
                rgba(0x00000000)
            })
            .bg(if route_active {
                rgb(c.elevated)
            } else {
                rgba(0x00000000)
            })
            .hover(move |s| {
                s.bg(rgb(if route_active {
                    c.elevated
                } else {
                    c.surface_alt
                }))
            })
            .child(icon(
                "route",
                14.,
                if route_active { c.cyan } else { c.sub },
            ))
            .child(
                text("统一路由", 12.5, if route_active { c.ink } else { c.sub }).font_weight(
                    if route_active {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::MEDIUM
                    },
                ),
            )
            .when(unresolved > 0, |r| {
                r.child(
                    text(unresolved.to_string(), 10.5, c.warn)
                        .font_family(mono_font())
                        .px(px(5.))
                        .py(px(1.))
                        .rounded_full()
                        .border_1()
                        .border_color(rgb(c.edge(c.warn)))
                        .bg(rgb(c.soft(c.warn))),
                )
            })
            .on_click(cx.listener(|s, _, w, cx| {
                s.error = None;
                s.go(Page::Rules, w, cx);
                cx.notify();
            }));

        let plugins_active = self.page == Page::Plugins;
        let plugin_updates = plugins::available_update_count(v);
        let plugin_phase = v.update.plugin.as_ref().map(|p| p.phase);
        let (plugins_aria, plugins_icon_color, plugins_badge): (String, u32, Option<AnyElement>) =
            match plugin_phase {
                Some(crate::update::Phase::Ready) => (
                    "插件管理，插件更新待安装".to_owned(),
                    if plugins_active { c.cyan } else { c.sub },
                    Some(
                        row()
                            .flex_none()
                            .px(px(5.))
                            .py(px(1.))
                            .rounded_full()
                            .border_1()
                            .border_color(rgb(c.edge(c.good)))
                            .bg(rgb(c.soft(c.good)))
                            .child(if compact {
                                icon("check", 10.5, c.good).into_any_element()
                            } else {
                                text("待装", 10.5, c.good).into_any_element()
                            })
                            .into_any_element(),
                    ),
                ),
                Some(crate::update::Phase::Downloading(p)) => (
                    format!("插件管理，插件更新下载中 {p}%"),
                    if plugins_active { c.cyan } else { c.sub },
                    Some(
                        text(format!("{p}%"), 10.5, c.blue)
                            .font_family(mono_font())
                            .px(px(5.))
                            .py(px(1.))
                            .rounded_full()
                            .border_1()
                            .border_color(rgb(c.edge(c.blue)))
                            .bg(rgb(c.soft(c.blue)))
                            .into_any_element(),
                    ),
                ),
                Some(crate::update::Phase::Installing | crate::update::Phase::Restarting) => (
                    "插件管理，正在安装插件更新".to_owned(),
                    if plugins_active { c.cyan } else { c.sub },
                    Some(
                        div()
                            .flex_none()
                            .size(px(6.))
                            .rounded_full()
                            .bg(rgb(c.blue))
                            .into_any_element(),
                    ),
                ),
                _ if plugin_updates > 0 => (
                    format!("插件管理，有 {plugin_updates} 个插件可更新"),
                    if plugins_active { c.cyan } else { c.sub },
                    Some(
                        text(plugin_updates.to_string(), 10.5, c.blue)
                            .font_family(mono_font())
                            .px(px(5.))
                            .py(px(1.))
                            .rounded_full()
                            .border_1()
                            .border_color(rgb(c.edge(c.blue)))
                            .bg(rgb(c.soft(c.blue)))
                            .into_any_element(),
                    ),
                ),
                _ => (
                    "插件管理".to_owned(),
                    if plugins_active { c.cyan } else { c.sub },
                    None,
                ),
            };
        let plugins_node = row().id("blocks");
        #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
        let plugins_node = gpui_kit::test::TestSupportExt::test_support(plugins_node);
        let plugins_tab = plugins_node
            .role(Role::Button)
            .aria_label(plugins_aria)
            .cursor_pointer()
            .flex_none()
            .h(px(28.))
            .px(px(10.))
            .gap(px(6.))
            .rounded(px(7.))
            .border_1()
            .border_color(if plugins_active {
                rgb(c.border_glow)
            } else {
                rgba(0x00000000)
            })
            .bg(if plugins_active {
                rgb(c.elevated)
            } else {
                rgba(0x00000000)
            })
            .hover(move |s| {
                s.bg(rgb(if plugins_active {
                    c.elevated
                } else {
                    c.surface_alt
                }))
            })
            .child(icon("blocks", 14., plugins_icon_color))
            .child(
                text(
                    if compact { "插件" } else { "插件管理" },
                    12.5,
                    if plugins_active { c.ink } else { c.sub },
                )
                .font_weight(if plugins_active {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::MEDIUM
                }),
            )
            .when_some(plugins_badge, |r, badge| r.child(badge))
            .on_click(cx.listener(|s, _, w, cx| {
                s.go(Page::Plugins, w, cx);
                cx.notify();
            }));

        let nav_tab = |cx: &mut Ui, id: &'static str, name, label: &'static str, page, active| {
            btn(
                cx,
                c,
                id,
                name,
                label,
                Style::Nav(active),
                move |s, w, cx| s.go(page, w, cx),
            )
        };
        let capsule_node = row().id("topbar-nav");
        #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
        let capsule_node = gpui_kit::test::TestSupportExt::test_support(capsule_node);
        let capsule = capsule_node
            .flex_none()
            .gap(px(2.))
            .p(px(3.))
            .rounded(px(10.))
            .bg(rgb(c.base))
            .border_1()
            .border_color(rgb(c.line))
            .on_mouse_down(MouseButton::Left, stop_titlebar_press)
            .child(nav_tab(
                cx,
                "layout-dashboard",
                "layout-dashboard",
                if compact { "概览" } else { "连接概览" },
                Page::Home,
                home_active,
            ))
            .child(route_tab)
            .child(nav_tab(
                cx,
                "activity",
                "activity",
                if compact { "诊断" } else { "路由诊断" },
                Page::Diagnose,
                self.page == Page::Diagnose,
            ))
            .child(nav_tab(
                cx,
                "connection-log",
                "list",
                "日志",
                Page::Connections,
                self.page == Page::Connections,
            ))
            .when(
                self.client.view().capabilities.supports_plugin_upgrade,
                |tabs| tabs.child(plugins_tab),
            )
            .child(
                div()
                    .relative()
                    .flex_none()
                    .child(nav_tab(
                        cx,
                        "prefs",
                        "settings",
                        "设置",
                        Page::Preferences,
                        self.page == Page::Preferences,
                    ))
                    .when(!show_version && has_update_badge, |d| {
                        d.child(
                            div()
                                .absolute()
                                .top(px(3.))
                                .right(px(3.))
                                .size(px(7.))
                                .rounded_full()
                                .border_1()
                                .border_color(rgb(c.base))
                                .bg(rgb(ver_dot_color)),
                        )
                    }),
            );

        let show_search_label = viewport_w
            >= if cfg!(target_os = "windows") || linux_csd {
                1260.
            } else {
                1160.
            };
        let palette_node = row().id("open-palette");
        #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
        let palette_node = gpui_kit::test::TestSupportExt::test_support(palette_node);
        let utilities = row()
            .flex_none()
            .gap(px(6.))
            .on_mouse_down(MouseButton::Left, stop_titlebar_press)
            .child(
                palette_node
                    .flex_none()
                    .h(px(30.))
                    .px(px(9.))
                    .gap(px(6.))
                    .rounded(px(8.))
                    .cursor_pointer()
                    .bg(rgb(c.surface_alt))
                    .border_1()
                    .border_color(rgb(c.line))
                    .hover(move |s| s.bg(rgb(c.elevated)).border_color(rgb(c.border_glow)))
                    .role(Role::Button)
                    .aria_label("打开命令面板")
                    .child(icon("search", 13., c.muted))
                    .when(show_search_label, |r| {
                        r.child(text("搜索 / 诊断…", 11.5, c.muted))
                    })
                    .child(components::kbd_chip(kbd, c))
                    .on_click(cx.listener(|s, _, w, cx| s.toggle_palette(w, cx))),
            );

        let right = row().flex_none().h_full().gap_0().child(utilities);
        #[cfg(target_os = "windows")]
        let right = right.child(win_controls(chrome.maximized, c));
        #[cfg(target_os = "linux")]
        let right = right.when(has_linux_right, |r| {
            r.child(div().w(px(1.)).h(px(18.)).mx(px(4.)).bg(rgb(c.line)))
                .child(linux_controls(
                    "linux-right",
                    &linux_right,
                    chrome.maximized,
                    c,
                ))
        });

        let drag_spacer = |id: &'static str| {
            let spacer = div().id(id).flex_1().min_w(px(12.)).h_full();
            #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
            let spacer = gpui_kit::test::TestSupportExt::test_support(spacer);
            spacer.when(cfg!(target_os = "windows"), |d| {
                d.window_control_area(WindowControlArea::Drag)
            })
        };

        let left_pad = if cfg!(target_os = "macos") {
            96.
        } else if has_linux_left {
            0.
        } else {
            16.
        };
        let right_pad = if has_linux_right {
            0.
        } else if cfg!(target_os = "windows") {
            12.
        } else {
            16.
        };
        let custom_move = cfg!(target_os = "macos") || linux_csd;
        let show_linux_menu = linux_csd && chrome.controls.window_menu;

        let bar = row()
            .id("topbar")
            .w_full()
            .h(px(topbar_h))
            .flex_none()
            .gap_0()
            .bg(c.rail_bg())
            .border_b_1()
            .border_color(rgb(c.line))
            .when(cfg!(target_os = "macos"), |bar| {
                bar.on_click(|event, window, _| {
                    if event.click_count() == 2 && !window.default_prevented() {
                        window.titlebar_double_click();
                    }
                })
            })
            .when(linux_csd, |bar| {
                bar.on_click(|event, window, _| {
                    if event.click_count() == 2 && !window.default_prevented() {
                        window.zoom_window();
                    }
                })
            });
        #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
        let bar = gpui_kit::test::TestSupportExt::test_support(bar);
        let bar = bar
            .when(custom_move, |bar| {
                bar.on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|s, event: &MouseDownEvent, window, _| {
                        s.topbar_dragging = event.click_count == 1 && !window.default_prevented();
                    }),
                )
                .on_mouse_down_out(cx.listener(|s, _, _, _| {
                    s.topbar_dragging = false;
                }))
                .on_mouse_up(
                    MouseButton::Left,
                    cx.listener(|s, _, _, _| {
                        s.topbar_dragging = false;
                    }),
                )
                .on_mouse_move(cx.listener(
                    |s, event: &MouseMoveEvent, window, cx| {
                        if event.pressed_button != Some(MouseButton::Left) {
                            s.topbar_dragging = false;
                            return;
                        }
                        if s.topbar_dragging {
                            s.topbar_dragging = false;
                            cx.stop_active_drag(window);
                            window.start_window_move();
                        }
                    },
                ))
            })
            .when(show_linux_menu, |bar| {
                bar.on_mouse_down(MouseButton::Right, |ev, window, _| {
                    window.show_window_menu(ev.position);
                })
            });
        let left_content = row().flex_none().h_full().gap_0().pl(px(left_pad));
        #[cfg(target_os = "linux")]
        let left_content = left_content.when(has_linux_left, |b| {
            b.child(linux_controls(
                "linux-left",
                &linux_left,
                chrome.maximized,
                c,
            ))
            .child(
                div()
                    .w(px(1.))
                    .h(px(18.))
                    .ml(px(4.))
                    .mr(px(8.))
                    .bg(rgb(c.line)),
            )
        });
        let left_content = left_content.child(brand_group);
        let right_content = right.pr(px(right_pad));
        assemble_centered_topbar(
            bar,
            left_content,
            drag_spacer("topbar-drag-left"),
            capsule,
            drag_spacer("topbar-drag-right"),
            right_content,
        )
        .into_any_element()
    }
}

fn assemble_centered_topbar<B: ParentElement>(
    bar: B,
    left_content: impl IntoElement,
    drag_left: impl IntoElement,
    center: impl IntoElement,
    drag_right: impl IntoElement,
    right_content: impl IntoElement,
) -> B {
    let left_slot = row()
        .flex_1()
        .h_full()
        .gap_0()
        .child(left_content)
        .child(drag_left);
    let right_slot = row()
        .flex_1()
        .h_full()
        .gap_0()
        .child(drag_right)
        .child(right_content);
    bar.child(left_slot).child(center).child(right_slot)
}

impl Render for Dashboard {
    fn render(&mut self, window: &mut Window, cx: &mut Ui) -> impl IntoElement {
        let view = self.client.view();
        let c = Colors::new(
            view.config
                .appearance
                .is_dark(crate::desktop::is_system_dark(window.appearance())),
        );
        self.selected.retain(|id| {
            !view.phase(*id).active() && view.profile(*id).is_some_and(|p| !p.protocol.is_egress())
        });
        if let Some((version, next)) = self.pending
            && view.version > version
        {
            self.pending = None;
            if let Page::Edit(Some(id)) = self.page
                && matches!(next, Page::Egress | Page::Details(_))
                && self.login_profile.as_ref().is_some_and(|submitted| {
                    submitted.protocol == Protocol::Mihomo && view.profile(id) == Some(submitted)
                })
            {
                // Only start the exact credential identity acknowledged by
                // the backend. Another profile may have saved concurrently.
                self.send(Action::Start {
                    profile: id,
                    password: None,
                    remember: false,
                });
                let next = self.queue.pop_front().map_or(next, Page::Login);
                self.go(next, window, cx);
            } else {
                self.go(next, window, cx);
            }
        }
        if let Some((id, msg)) = &view.notice
            && self.last_notice != *id
        {
            self.last_notice = *id;
            self.pending = None;
            self.toast = Some((Instant::now(), msg.clone()));
        }
        if let Some((id, previous, version)) = self.awaiting_resume {
            if version != view.version || view.start_errors.contains_key(&id) {
                self.awaiting_resume = None;
            } else if let Some(s) = view.sessions.get(&id)
                && Some(s.id) != previous
                && (s.phase == Phase::Ready || !s.phase.active())
            {
                self.awaiting_resume = None;
                if s.phase == Phase::Reauthenticate && s.error == Some(Fault::PasswordRequired) {
                    self.go(Page::Login(id), window, cx);
                }
            }
        }
        if let Page::Login(id) = self.page
            && self.login_version != view.version
        {
            // A different member of a batch may have just remembered its
            // certificate. Never move typed credentials to a changed profile.
            if self
                .login_profile
                .as_ref()
                .is_some_and(|p| p.id == id && view.config.profiles.contains(p))
            {
                self.login_version = view.version;
                if let Some(flow) = &self.realm
                    && matches!(
                        flow.result,
                        None | Some(Err(Fault::Stale | Fault::Cancelled))
                    )
                {
                    self.begin_realms(id, flow.approved.clone());
                }
            } else {
                self.go(Page::Home, window, cx);
                self.error = Some("配置已更新，请重新确认要登录的 VPN。".into());
            }
        }
        let viewport = window.viewport_size();
        let viewport_w = f32::from(viewport.width);
        let viewport_h = f32::from(viewport.height);
        let compact_edit = matches!(self.page, Page::Edit(_)) && viewport_h < 640.;
        let chrome = TopbarChrome::read(window, cx);
        let linux_ssd = cfg!(target_os = "linux") && !chrome.client_decorated;
        let topbar_h = if viewport_h < 520. {
            40.
        } else if compact_edit {
            42.
        } else if linux_ssd || viewport_h <= 620. {
            46.
        } else {
            54.
        };
        let (pad_x, pad_y, page_gap) = if compact_edit {
            (18., 12., 10.)
        } else if viewport_h <= 620. {
            (20., 10., 8.)
        } else {
            (24., 14., 12.)
        };
        let pinned_home = self.page == Page::Home
            && view.matrix_profiles().next().is_some()
            && viewport_h >= 540.;
        if self.drag.is_some() && !cx.has_active_drag() {
            self.drag = None;
        }
        if self.pending_drop.as_ref().is_some_and(|p| {
            !Arc::ptr_eq(&p.config, &view.config) || p.at.elapsed() >= Duration::from_millis(600)
        }) {
            self.pending_drop = None;
        }
        let content_w = (viewport_w - pad_x * 2.).max(320.);
        let topbar_size = size(viewport_w, topbar_h);
        let unresolved = self.prepare_overview(&view, c, topbar_size, content_w, chrome, cx);
        if matches!(self.page, Page::Home | Page::Egress | Page::Diagnose)
            || self.page == Page::Rules && self.catalog.show_egress
        {
            self.poll_egress(&view, cx);
        }
        let body = match self.page {
            Page::Home => self.home(&view, content_w, pad_y, pinned_home, c, cx),
            Page::Egress => self.egress_page(&view, c, cx),
            Page::EgressRule(id) => self.egress_form(id, &view, c, cx),
            Page::Details(id) => self.details(id, &view, c, window, cx),
            Page::Edit(id) => {
                self.poll_clash_preview(&view, cx);
                self.poll_clash_link(&view, window, cx);
                self.edit(id, &view, c, window, cx)
            }
            Page::Login(id) => {
                self.poll_realms(window, cx);
                self.login(id, &view, c, cx)
            }
            Page::Delete(id) => self.delete(id, &view, c, cx),
            Page::Mapping(p, edit) => self.mapping(p, edit, &view, c, cx),
            Page::Rules => self.rules(&view, unresolved, c, cx),
            Page::Rule(id) => self.rule(id, &view, c, cx),
            Page::Diagnose => self.diagnose(&view, c, cx),
            Page::Connections => self.connection_log(c, cx),
            Page::Plugins => self.plugins(&view, c, cx),
            Page::Preferences => self.preferences(&view, c, cx),
        };
        if self
            .toast
            .as_ref()
            .is_some_and(|(when, _)| when.elapsed() >= Duration::from_secs(4))
        {
            self.toast = None;
        }
        let mut main = col().min_w_0().min_h_0().flex_1().gap_0();
        if let Some(banner) = self.update_banner(&view, c, cx) {
            main = main.child(banner);
        }
        if matches!(self.page, Page::Home | Page::Details(_)) && unresolved > 0 {
            main = main.child(
                banner(c, c.soft(c.warn), 6.)
                    .child(icon("circle-alert", 16., c.warn))
                    .child(
                        text(
                            format!("有 {unresolved} 项在线路由重叠，请选择首选 VPN。"),
                            13.,
                            c.warn,
                        )
                        .flex_1()
                        .min_w_0(),
                    )
                    .child(btn(
                        cx,
                        c,
                        "review-conflicts",
                        "route",
                        "处理冲突",
                        Style::Link,
                        |s, w, cx| {
                            s.go(Page::Rules, w, cx);
                            s.catalog.show_conflicts();
                        },
                    )),
            );
        }
        if view.temporary {
            main = main.child(
                banner(c, c.tint, 6.)
                    .child(icon("flask-conical", 14., c.blue))
                    .child(text("本机自动验证 · 使用临时配置，不保存密码", 12., c.blue)),
            );
        }
        if let Some(message) = self
            .error
            .as_ref()
            .or_else(|| self.toast.as_ref().map(|(_, msg)| msg))
        {
            let error = self.error.is_some();
            let (id, name, fg, bg, padding) = if error {
                ("dismiss-error", "circle-alert", c.bad, c.soft(c.bad), 8.)
            } else {
                ("dismiss-toast", "info", c.blue, c.tint, 7.)
            };
            main = main.child(
                banner(c, bg, padding)
                    .child(icon(name, 15., fg))
                    .child(text(message.clone(), 13., fg).flex_1().min_w_0())
                    .child(btn(cx, c, id, "x", "", Style::Link, move |s, _, _| {
                        if !error {
                            s.toast = None;
                        }
                    })),
            );
        }
        if self.update_confirm_disconnect
            && (view.update.desktop.phase != crate::update::Phase::Ready
                && !view
                    .update
                    .plugin
                    .as_ref()
                    .is_some_and(|p| p.phase == crate::update::Phase::Ready)
                || !view.sessions.values().any(|s| s.phase.active()))
        {
            self.update_confirm_disconnect = false;
        }
        let palette = self.command_palette_overlay(&view, unresolved, c, cx);
        let dialog = self
            .connection_dialog(&view, c, window, cx)
            .or_else(|| self.batch_dialog(c, cx))
            .or_else(|| self.transfer_overlay(c, cx))
            .or_else(|| self.update_dialog_overlay(&view, c, cx));
        let now_ts = now();
        let needs_tick = self.toast.is_some()
            || self.certificate_dialog.is_some()
            || view.node_question.is_some()
            || view
                .sessions
                .values()
                .any(|s| s.challenge.as_ref().is_some_and(|q| q.expires_at > now_ts))
            || self.realm.as_ref().is_some_and(|f| {
                f.result.is_none() || (f.untrusted().is_some() && f.deadline > now_ts)
            })
            || self
                .login_check
                .as_ref()
                .is_some_and(methods::LoginCheck::is_pending)
            || self
                .path_check
                .as_ref()
                .is_some_and(routes::PathCheck::is_pending)
            || self
                .clash_preview
                .as_ref()
                .is_some_and(clash::Preview::is_pending)
            || self.clash_link.pending.is_some()
            || match self.page {
                Page::Connections => true,
                Page::Details(id) => {
                    view.sessions.get(&id).is_some_and(|s| s.since.is_some())
                        || view.config.entries.iter().any(|e| {
                            e.kind.profile() == Some(id) && view.checks.contains_key(&e.id)
                        })
                }
                // A UDP association or its first write may finish independently
                // of the session's last TCP dial.
                Page::Diagnose => self.diagnostic.is_some(),
                _ => false,
            };
        self.client.set_tick_needed(needs_tick);
        if self.page == Page::Egress {
            main = main.child(self.egress_header(&view, c, cx).px(px(pad_x)).pt(px(pad_y)));
        }
        let builtin_rules = self.page == Page::Egress && self.egress.tab == egress::Tab::Builtin;
        let content = if pinned_home || builtin_rules {
            div()
                .id(if pinned_home {
                    "page-home-pinned"
                } else {
                    "page-egress-builtin"
                })
                .min_h_0()
                .flex_1()
                .w_full()
                .flex()
                .flex_col()
                .px(px(pad_x))
                .pt(px(pad_y))
                .when(builtin_rules, |d| d.pb(px(pad_y)))
                .child(body)
                .into_any_element()
        } else {
            let full_width = matches!(
                self.page,
                Page::Home | Page::Rules | Page::Connections | Page::Egress
            );
            div()
                .id(SharedString::from(format!(
                    "page-{}",
                    match self.page {
                        Page::Details(i) => i.to_string(),
                        _ => format!("{:?}", std::mem::discriminant(&self.page)),
                    }
                )))
                .min_h_0()
                .flex_1()
                .overflow_y_scroll()
                .track_scroll(&self.scroll)
                .child(
                    div()
                        .w_full()
                        .when(!full_width, |d| d.max_w(px(1480.)).mx_auto())
                        .px(px(pad_x))
                        .py(px(pad_y))
                        .child(body.gap(px(page_gap))),
                )
                .into_any_element()
        };
        col()
            .relative()
            .size_full()
            .gap_0()
            .bg(rgb(c.base))
            .text_color(rgb(c.ink))
            .text_size(px(14.))
            .on_action(cx.listener(|s, _: &crate::desktop::OpenPalette, w, cx| {
                s.toggle_palette(w, cx);
            }))
            .child(match &self.overview {
                Some(parts) => parts.topbar(),
                None => self.topbar(&view, unresolved, topbar_size, chrome, c, cx),
            })
            .child(main.child(content))
            .children(palette)
            .children(dialog)
    }
}
