use crate::backend::{Action, Client, View};
use gpui_kit::{
    component::input::{Input, InputState},
    prelude::FluentBuilder as _,
    *,
};
use pagalink_contracts::{
    wire::{ChallengeKind, SessionId, now},
    *,
};
use pagalink_core::{Router, Source};
use std::{
    collections::{HashSet, VecDeque},
    sync::{Arc, LazyLock},
    time::{Duration, Instant},
};

mod captcha;
mod catalog;
mod certificate;
mod connection;
#[cfg(all(feature = "visual-check", debug_assertions))]
pub(crate) use captcha::test_image;
mod methods;
mod order;
mod overview;
mod plugins;
mod profiles;
mod realm;
mod routes;
mod terminal;
#[cfg(test)]
mod tests;
mod updates;
mod validation;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Page {
    Home,
    Details(Uuid),
    Edit(Option<Uuid>),
    Login(Uuid),
    Delete(Uuid),
    Mapping(Option<Uuid>, Option<Uuid>),
    Rules,
    Rule(Uuid),
    Diagnose,
    Plugins,
    Preferences,
}

#[derive(Clone, Copy)]
struct Colors {
    dark: bool,
    rail: u32,
    rail_text: u32,
    base: u32,
    card: u32,
    ink: u32,
    sub: u32,
    line: u32,
    blue: u32,
    tint: u32,
    good: u32,
    warn: u32,
    bad: u32,
}
impl Colors {
    fn new(dark: bool) -> Self {
        if dark {
            Self {
                dark,
                rail: 0x161b26,
                rail_text: 0xbec8db,
                base: 0x10141e,
                card: 0x1b2130,
                ink: 0xf3f6fc,
                sub: 0xa0aec5,
                line: 0x2e3749,
                blue: 0x91afff,
                tint: 0x253559,
                good: 0x52dbb4,
                warn: 0xffbf73,
                bad: 0xff8a94,
            }
        } else {
            Self {
                dark,
                rail: 0xffffff,
                rail_text: 0x495a73,
                base: 0xf5f7fa,
                card: 0xffffff,
                ink: 0x1a2539,
                sub: 0x65738a,
                line: 0xe2e7ef,
                blue: 0x285bce,
                tint: 0xeaf0ff,
                good: 0x08795e,
                warn: 0xa05a08,
                bad: 0xc13a50,
            }
        }
    }
    fn soft(self, color: u32) -> u32 {
        let mix = |shift: u32| {
            let a = (self.card >> shift) & 255;
            let b = (color >> shift) & 255;
            let opacity = if self.card == WHITE { 8 } else { 14 };
            (a * (100 - opacity) + b * opacity) / 100
        };
        mix(16) << 16 | mix(8) << 8 | mix(0)
    }
    fn state(self, phase: Phase) -> u32 {
        match phase {
            Phase::Ready => self.good,
            Phase::Offline => self.sub,
            Phase::Unsupported | Phase::Failed => self.bad,
            Phase::Waiting | Phase::Reauthenticate | Phase::Degraded => self.warn,
            _ => self.blue,
        }
    }
}
const BLUE: u32 = 0x305fe2;
const WHITE: u32 = 0xffffff;
fn mono_font() -> &'static str {
    match std::env::consts::OS {
        "windows" => "Consolas",
        "macos" => "Menlo",
        _ => "monospace",
    }
}
fn row() -> Div {
    div().flex().flex_row().items_center().gap(px(10.))
}

pub(super) fn style_controls(dark: bool, cx: &mut App) {
    let c = Colors::new(dark);
    gpui_kit::component::Theme::update(cx, |theme| {
        theme.colors.ring = rgb(c.blue).into();
        theme.colors.input = rgb(if dark { 0x44516a } else { 0xcdd7e4 }).into();
        theme.colors.foreground = rgb(c.ink).into();
        theme.colors.background = rgb(c.card).into();
        theme.colors.muted_foreground = rgb(c.sub).into();
        theme.radius = px(7.);
    });
}
fn col() -> Div {
    div().flex().flex_col().gap(px(12.))
}
fn text(s: impl Into<SharedString>, size: f32, color: u32) -> Div {
    div()
        .text_size(px(size))
        .line_height(px(size + 8.))
        .text_color(rgb(color))
        .child(s.into())
}
fn title(s: impl Into<SharedString>, size: f32, color: u32) -> Div {
    text(s, size, color).font_weight(FontWeight::SEMIBOLD)
}
fn icon(name: &'static str, size: f32, color: u32) -> Svg {
    svg()
        .path(format!("icons/{name}.svg"))
        .size(px(size))
        .flex_none()
        .text_color(rgb(color))
}
const BRAND_PNG: &[u8] = include_bytes!("../../../../packaging/PagaLink.png");
fn brand(size: f32) -> Img {
    static LOGO: LazyLock<Arc<Image>> =
        LazyLock::new(|| Arc::new(Image::from_bytes(ImageFormat::Png, BRAND_PNG.to_vec())));
    img(LOGO.clone()).size(px(size)).flex_none()
}
fn dot(color: u32) -> Div {
    div().flex_none().rounded_full().size(px(7.)).bg(rgb(color))
}
fn state_chip(label: impl Into<SharedString>, color: u32, c: Colors) -> Div {
    row()
        .flex_none()
        .gap(px(6.))
        .rounded_full()
        .py(px(3.))
        .px(px(9.))
        .bg(rgb(c.soft(color)))
        .child(dot(color))
        .child(title(label, 12., color))
}
fn status_badge(v: &View, id: Uuid, c: Colors) -> Div {
    if let Some((label, _)) = v.approval_notice(id) {
        return state_chip(label, c.warn, c);
    }
    let phase = v.phase(id);
    state_chip(phase.label(), c.state(phase), c)
}
fn card(c: Colors) -> Div {
    col()
        .w_full()
        .flex_none()
        .p(px(18.))
        .rounded(px(12.))
        .bg(rgb(c.card))
        .border_1()
        .border_color(rgb(c.line))
        .shadow(vec![BoxShadow {
            inset: false,
            color: rgba(if c.dark { 0x00000026 } else { 0x1828440a }).into(),
            offset: point(px(0.), px(2.)),
            blur_radius: px(4.),
            spread_radius: px(0.),
        }])
}
fn line(c: Colors) -> Div {
    div().w_full().h(px(1.)).flex_none().bg(rgb(c.line))
}
fn mark(name: &'static str, color: u32, bg: u32) -> Div {
    row()
        .flex_none()
        .size(px(38.))
        .justify_center()
        .rounded(px(10.))
        .bg(rgb(bg))
        .child(icon(name, 20., color))
}
fn subtitle(s: impl Into<SharedString>, c: Colors) -> Div {
    text(s, 13., c.sub)
}
fn header(name: impl Into<SharedString>, sub: impl Into<SharedString>, c: Colors) -> Div {
    col()
        .flex_1()
        .min_w_0()
        .gap(px(3.))
        .child(title(name, 22., c.ink).truncate())
        .child(subtitle(sub, c))
}
fn badge(label: impl Into<SharedString>, fg: u32, bg: u32) -> Div {
    text(label, 12., fg)
        .flex_none()
        .rounded(px(6.))
        .px(px(9.))
        .py(px(3.))
        .bg(rgb(bg))
}
fn bytes(n: u64) -> String {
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
fn protocol_icon(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::ATrust => "shield-check",
        Protocol::EasyConnect => "globe",
        Protocol::FortiClient => "server",
        Protocol::AnyConnect => "cable",
        Protocol::Tailscale => "network",
        Protocol::PagaGateway => "route",
        Protocol::DemoB => "server",
        Protocol::DemoA => "database",
    }
}
fn profile_icon(p: &Profile, c: Colors) -> Div {
    let icon = protocol_icon(p.protocol);
    match p.protocol.plugin().capabilities.data_plane {
        DataPlane::Userspace => mark(icon, c.good, c.soft(c.good)),
        DataPlane::Fixture if p.protocol == Protocol::DemoB => {
            let color = if c.dark { 0xa882ff } else { 0x8452cc };
            mark(icon, color, c.soft(color))
        }
        _ => mark(icon, c.blue, c.tint),
    }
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
    Normal,
    Link,
    Danger,
    On,
    Protocol(bool),
    Segment(bool),
    Nav(bool),
}
fn btn(
    cx: &mut Ui,
    c: Colors,
    id: impl Into<SharedString>,
    name: &'static str,
    label: impl Into<SharedString>,
    style: Style,
    f: impl Fn(&mut Dashboard, &mut Window, &mut Ui) + 'static,
) -> AnyElement {
    let link = matches!(style, Style::Link);
    let (fg, bg, hover, border) = match style {
        Style::Primary => (WHITE, BLUE, 0x244ec7, BLUE),
        Style::Normal => (c.ink, c.card, c.tint, c.line),
        Style::Protocol(false) => (c.ink, c.card, c.soft(c.sub), c.line),
        Style::Link => (c.blue, c.card, c.tint, c.card),
        Style::Danger => (c.bad, c.card, c.soft(c.bad), c.line),
        Style::On | Style::Protocol(true) => (c.blue, c.tint, c.tint, c.blue),
        Style::Segment(true) => (c.blue, c.card, c.card, c.line),
        Style::Segment(false) => (c.sub, c.base, c.tint, c.base),
        Style::Nav(selected) => {
            if selected {
                (c.blue, c.tint, c.tint, c.tint)
            } else {
                (c.rail_text, c.rail, c.base, c.rail)
            }
        }
    };
    let nav = matches!(style, Style::Nav(_));
    let label: SharedString = label.into();
    let id: SharedString = id.into();
    let node = row().id(id.clone());
    #[cfg(test)]
    let node = gpui_kit::test::TestSupportExt::test_support(node);
    let accessible_label = if label.is_empty() {
        SharedString::from(match name {
            "trash" => "移除入口",
            "pencil" => "编辑入口",
            "chevron-first" => "首页",
            "chevron-last" => "末页",
            "chevron-left" => "上一页",
            "chevron-right" if id.as_ref() == "routes-next" => "下一页",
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
        .flex_none()
        .h(px(if nav {
            37.
        } else if matches!(style, Style::Segment(_)) {
            28.
        } else {
            32.
        }))
        .rounded(px(if nav { 9. } else { 7. }))
        .gap(px(if nav { 10. } else { 6. }))
        .px(px(if label.is_empty() || link { 7. } else { 11. }))
        .border_1()
        .border_color(if link { rgba(0x00000000) } else { rgb(border) })
        .bg(if link { rgba(0x00000000) } else { rgb(bg) })
        .hover(move |s| s.bg(rgb(hover)))
        .when(nav, |d| d.w_full())
        .when(matches!(style, Style::Protocol(_)), |d| {
            d.flex_1().min_w_0().px(px(7.))
        })
        .when(!nav, |d| d.justify_center())
        .when(!name.is_empty(), |d| {
            d.child(icon(name, if nav { 17. } else { 14. }, fg))
        })
        .when(!label.is_empty(), |d| {
            d.child(
                text(label, if nav { 13.5 } else { 13. }, fg)
                    .font_weight(
                        if matches!(
                            style,
                            Style::Nav(false)
                                | Style::Normal
                                | Style::Protocol(false)
                                | Style::Link
                                | Style::Danger
                                | Style::Segment(false)
                        ) {
                            FontWeight::MEDIUM
                        } else {
                            FontWeight::SEMIBOLD
                        },
                    )
                    .truncate(),
            )
        });
    node.on_click(cx.listener(move |this, _, w, cx| {
        this.error = None;
        f(this, w, cx);
        cx.notify();
    }))
    .into_any_element()
}

pub struct Dashboard {
    client: Client,
    page: Page,
    selected: HashSet<Uuid>,
    protocol: Protocol,
    fields: Vec<Entity<InputState>>,
    field_subs: Vec<Subscription>,
    catalog: catalog::Catalog,
    field_error: Option<validation::FieldError>,
    scroll: ScrollHandle,
    nav_scroll: ScrollHandle,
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
    bound: Option<Uuid>,
    diagnostic: Option<Target>,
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
    sms_dispatch: Option<(SessionId, Uuid)>,
    login_check: Option<methods::LoginCheck>,
    certificate_details: Option<(Uuid, u64)>,
    node_details: Option<(Uuid, u64)>,
    certificate_dialog: Option<certificate::ConnectionDialog>,
    _appearance: Subscription,
}

impl Dashboard {
    pub fn new(client: Client, window: &mut Window, cx: &mut Ui) -> Self {
        let _appearance = cx.observe_window_appearance(window, |this, window, cx| {
            if this.client.view().config.appearance == Appearance::Auto {
                let dark = crate::desktop::is_system_dark(window.appearance());
                if gpui_kit::component::Theme::global(cx).is_dark() != dark {
                    crate::desktop::set_theme(dark, cx);
                }
                cx.notify();
            }
        });
        Self {
            client,
            page: Page::Home,
            selected: HashSet::new(),
            protocol: Protocol::ATrust,
            fields: vec![],
            field_subs: vec![],
            catalog: catalog::Catalog::default(),
            field_error: None,
            scroll: ScrollHandle::new(),
            nav_scroll: ScrollHandle::new(),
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
            bound: None,
            diagnostic: None,
            path_check: None,
            error: None,
            toast: None,
            last_notice: 0,
            pending: None,
            awaiting_resume: None,
            queue: VecDeque::new(),
            challenge: None,
            sms_dispatch: None,
            login_check: None,
            certificate_details: None,
            node_details: None,
            certificate_dialog: None,
            _appearance,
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
    fn copy(&mut self, value: String, cx: &mut App) {
        cx.write_to_clipboard(ClipboardItem::new_string(value));
        self.toast = Some((Instant::now(), "已复制到剪贴板".into()));
    }
    fn save(&mut self, config: Settings, next: Page) {
        self.save_at(self.client.view().version, config, next)
    }
    fn save_at(&mut self, version: u64, config: Settings, next: Page) {
        if let Err(e) = Router::compile(&config) {
            self.error = Some(e.to_string());
            return;
        }
        if self.pending.is_some() {
            return;
        }
        match self.client.send(Action::Save(version, config)) {
            Ok(()) => self.pending = Some((version, next)),
            Err(err) => self.error = Some(err.to_string()),
        }
    }
    fn bind_enter(
        &mut self,
        input: &Entity<InputState>,
        window: &mut Window,
        cx: &mut Ui,
        on_enter: impl Fn(&mut Dashboard, &mut Window, &mut Ui) + 'static,
    ) {
        let sub = cx.subscribe_in(
            input,
            window,
            move |this, _, event: &gpui_kit::component::input::InputEvent, w, cx| {
                if matches!(
                    event,
                    gpui_kit::component::input::InputEvent::PressEnter {
                        secondary: false,
                        shift: false
                    }
                ) {
                    this.error = None;
                    on_enter(this, w, cx);
                    cx.notify();
                }
            },
        );
        self.field_subs.push(sub);
    }
    fn bind_change(&mut self, input: &Entity<InputState>, cx: &mut Ui) {
        let sub = cx.subscribe(
            input,
            |_, _, event: &gpui_kit::component::input::InputEvent, cx| {
                if matches!(event, gpui_kit::component::input::InputEvent::Change) {
                    cx.notify();
                }
            },
        );
        self.field_subs.push(sub);
    }
    pub(super) fn open_from_tray(
        &mut self,
        destination: crate::tray::Destination,
        w: &mut Window,
        cx: &mut Ui,
    ) {
        use crate::tray::Destination;
        let view = self.client.view();
        let exists = |id| view.config.profiles.iter().any(|p| p.id == id);
        match destination {
            Destination::Main => return,
            Destination::Page(Page::Details(id)) if !exists(id) => return,
            Destination::Page(page) => {
                if self.page != page {
                    self.go(page, w, cx);
                }
            }
            Destination::Connect(id, version) => {
                if view.version != version
                    || !exists(id)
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

    pub(super) fn go(&mut self, page: Page, window: &mut Window, cx: &mut Ui) {
        self.awaiting_resume = None;
        self.error = None;
        self.field_error = None;
        self.scroll = ScrollHandle::new();
        self.review_identity = None;
        self.editing_rule = None;
        if !matches!(page, Page::Login(_)) {
            self.queue.clear();
        }
        if self.page != page {
            self.catalog = catalog::Catalog::default();
        }
        self.page = page;
        self.challenge = None;
        self.login_check = None;
        self.login_profile = None;
        self.realm = None;
        self.certificate_details = None;
        self.node_details = None;
        self.fields.clear();
        self.field_subs.clear();
        self.diagnostic = None;
        self.path_check = None;
        self.bound = None;
        let view = self.client.view();
        let config = &view.config;
        let profile = |id: Uuid| config.profiles.iter().find(|p| p.id == id);
        match page {
            Page::Plugins if !view.plugins.reading && view.plugins.read_at.is_none() => {
                self.send(Action::ReadPluginVersions);
            }
            Page::Edit(id) => {
                let old = id.and_then(profile);
                self.protocol = old.map_or(Protocol::ATrust, |p| p.protocol);
                let options = old.map(|p| &p.options);
                self.headscale = matches!(
                    options,
                    Some(ConnectionOptions::Tailnet {
                        headscale: true,
                        ..
                    })
                );
                self.accept_routes = matches!(
                    options,
                    Some(ConnectionOptions::Tailnet {
                        accept_routes: true,
                        ..
                    })
                );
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
                // Reflect an origin change in the checkbox before saving.
                for i in [1, 2, 5, 6] {
                    self.bind_change(&self.fields[i].clone(), cx);
                }
                for input in self.fields.clone() {
                    self.bind_enter(&input, window, cx, move |s, w, cx| {
                        if let Err(e) = s.save_profile(id, w, cx) {
                            s.error = Some(e.to_string());
                        }
                    });
                }
            }
            Page::Login(id) => {
                self.login_version = view.version;
                self.login_profile = profile(id).cloned();
                self.remember = view.saved.contains(&id)
                    && profile(id).is_none_or(|p| p.protocol != Protocol::Tailscale);
                self.auto_connect = !view.temporary
                    && profile(id).is_some_and(|p| {
                        p.protocol == Protocol::Tailscale
                            || (p.auto_connect
                                && (p.protocol.plugin().capabilities.resume || self.remember))
                    });
                if profile(id).is_some_and(|p| {
                    p.protocol.plugin().capabilities.probe == GatewayProbe::LoginMethods
                }) {
                    self.begin_realms(id, None);
                } else if let Some(p) = profile(id) {
                    self.login_fields(p, window, cx);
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
                for input in self.fields.clone() {
                    self.bind_enter(&input, window, cx, move |s, w, cx| {
                        s.submit_mapping(binding, edit, w, cx);
                    });
                }
            }
            Page::Rules => {
                let input = field(
                    window,
                    cx,
                    "搜索 VPN、域名、IP 或端口",
                    &self.catalog.query,
                    false,
                );
                self.catalog.listen(&input, cx);
                self.fields.push(input);
            }
            Page::Rule(id) => {
                self.rule_kind = RuleKind::Explicit;
                self.fields.push(field(
                    window,
                    cx,
                    "db.corp.test、*.corp.test、10.0.0.0/24",
                    "",
                    false,
                ));
                self.fields
                    .push(field(window, cx, "留空匹配所有已授权 TCP 端口", "", false));
                for input in self.fields.clone() {
                    self.bind_enter(&input, window, cx, move |s, w, cx| {
                        s.submit_rule(id, w, cx);
                    });
                }
            }
            Page::Diagnose => {
                let input = field(
                    window,
                    cx,
                    "域名或 IPv4 地址与端口，例如 db.corp.test:5432",
                    "",
                    false,
                );
                self.bind_change(&input, cx);
                self.bind_enter(&input, window, cx, |s, w, cx| {
                    s.submit_diagnose(w, cx);
                });
                self.fields.push(input);
            }
            Page::Details(_) => {
                let input = field(window, cx, "筛选域名、地址或端口", "", false);
                self.bind_change(&input, cx);
                self.fields.push(input);
            }
            _ => {}
        }
        if matches!(
            page,
            Page::Edit(_) | Page::Mapping(..) | Page::Diagnose | Page::Rule(_)
        ) {
            self.fields[0].update(cx, |s, cx| s.focus(window, cx));
        }
    }
    fn nav(&self, view: &View, unresolved: usize, c: Colors, cx: &mut Ui) -> Div {
        let active = view
            .config
            .profiles
            .iter()
            .filter(|p| view.phase(p.id) == Phase::Ready)
            .count();
        let mut list = col()
            .gap(px(4.))
            .id("profiles")
            .track_scroll(&self.nav_scroll)
            .min_h_0()
            .flex_1()
            .overflow_y_scroll();
        for (index, p) in view.config.profiles.iter().enumerate() {
            let id = p.id;
            let selected = matches!(self.page,Page::Details(k)|Page::Login(k)|Page::Edit(Some(k))|Page::Rule(k)|Page::Mapping(Some(k),_)|Page::Delete(k) if k==id);
            let phase = view.phase(id);
            let approval = view.approval_notice(id).is_some();
            let color = if approval { c.warn } else { c.state(phase) };
            let status_color = match phase {
                _ if approval => c.warn,
                Phase::Ready => c.good,
                Phase::Waiting | Phase::Reauthenticate | Phase::Degraded => c.warn,
                Phase::Failed | Phase::Unsupported => c.bad,
                _ => c.sub,
            };
            let item = row()
                .id(SharedString::from(format!("vpn-{id}")))
                .h(px(51.))
                .flex_none()
                .pl(px(12.))
                .pr(px(6.))
                .gap(px(7.))
                .w_full()
                .rounded(px(8.))
                .cursor_pointer()
                .bg(rgb(if selected { c.tint } else { c.rail }))
                .hover(move |d| d.bg(rgb(if selected { c.tint } else { c.base })))
                .child(dot(color))
                .child(
                    col()
                        .gap_0()
                        .flex_1()
                        .min_w_0()
                        .child(
                            title(p.alias.clone(), 13., if selected { c.blue } else { c.ink })
                                .truncate(),
                        )
                        .child(
                            row()
                                .gap(px(4.))
                                .min_w_0()
                                .child(
                                    text(format!("{} ·", p.protocol.label()), 11., c.sub)
                                        .flex_none(),
                                )
                                .child(text(view.phase_label(id), 11., status_color).truncate()),
                        ),
                )
                .when(view.config.profiles.len() > 1, |r| r.child(order::grip(c)));
            let item = order::source(item, view, index, c, cx);
            list = list.child(order::target(item, id, index, c, cx));
        }
        let mut nav = col()
            .flex_none()
            .w(px(202.))
            .h_full()
            .bg(rgb(c.rail))
            .border_r_1()
            .border_color(rgb(c.line))
            .px(px(12.))
            .pt(px(20.))
            .pb(px(12.))
            .gap(px(4.))
            .child(
                row()
                    .px(px(9.))
                    .mb(px(18.))
                    .child(brand(32.))
                    .child(title("PagaLink", 20., c.ink).font_weight(FontWeight::BOLD)),
            );
        for (name, label, page) in [
            ("layout-dashboard", "连接概览", Page::Home),
            ("route", "统一路由", Page::Rules),
            ("activity", "路由诊断", Page::Diagnose),
            ("blocks", "插件管理", Page::Plugins),
        ] {
            let item = btn(
                cx,
                c,
                name,
                name,
                label,
                Style::Nav(self.page == page),
                move |s, w, cx| s.go(page, w, cx),
            );
            if page == Page::Rules && unresolved > 0 {
                nav = nav.child(
                    div().relative().w_full().child(item).child(
                        row()
                            .absolute()
                            .right(px(10.))
                            .top_0()
                            .bottom_0()
                            .items_center()
                            .child(
                                title(unresolved.to_string(), 11., c.warn)
                                    .px(px(6.))
                                    .py(px(1.))
                                    .rounded_full()
                                    .bg(rgb(c.soft(c.warn))),
                            ),
                    ),
                );
            } else {
                nav = nav.child(item);
            }
        }
        nav.child(line(c).my(px(12.)))
            .child(
                row()
                    .justify_between()
                    .px(px(12.))
                    .mb(px(4.))
                    .child(title("我的 VPN", 12., c.sub))
                    .child(text(
                        format!("{active} / {} 在线", view.config.profiles.len()),
                        11.,
                        c.sub,
                    )),
            )
            .child(list)
            .child(btn(
                cx,
                c,
                "new",
                "plus",
                "添加连接",
                Style::Nav(self.page == Page::Edit(None)),
                |s, w, cx| s.go(Page::Edit(None), w, cx),
            ))
            .child(line(c).my(px(7.)))
            .child(btn(
                cx,
                c,
                "prefs",
                "settings",
                "设置与日志",
                Style::Nav(self.page == Page::Preferences),
                |s, w, cx| s.go(Page::Preferences, w, cx),
            ))
    }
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
            !view.phase(*id).active() && view.config.profiles.iter().any(|p| p.id == *id)
        });
        if let Some((version, next)) = self.pending
            && view.version > version
        {
            self.pending = None;
            self.go(next, window, cx);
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
        let body = match self.page {
            Page::Home => self.home(&view, c, cx),
            Page::Details(id) => self.details(id, &view, c, window, cx),
            Page::Edit(id) => self.edit(id, &view, c, window, cx),
            Page::Login(id) => {
                self.poll_realms(window, cx);
                self.login(id, &view, c, cx)
            }
            Page::Delete(id) => self.delete(id, &view, c, cx),
            Page::Mapping(p, edit) => self.mapping(p, edit, &view, c, cx),
            Page::Rules => self.rules(&view, c, cx),
            Page::Rule(id) => self.rule(id, &view, c, cx),
            Page::Diagnose => self.diagnose(&view, c, cx),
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
        let unresolved = view
            .conflicts
            .items
            .iter()
            .filter(|item| item.selected.is_none())
            .count();
        let mut main = col().min_w_0().flex_1().h_full().gap_0();
        if let Some(banner) = self.update_banner(&view, c, cx) {
            main = main.child(banner);
        }
        if matches!(self.page, Page::Home | Page::Details(_)) && unresolved > 0 {
            main = main.child(
                row()
                    .bg(rgb(c.soft(c.warn)))
                    .border_b_1()
                    .border_color(rgb(c.line))
                    .px(px(24.))
                    .py(px(6.))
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
                row()
                    .px(px(24.))
                    .py(px(6.))
                    .bg(rgb(c.tint))
                    .border_b_1()
                    .border_color(rgb(c.line))
                    .child(icon("flask-conical", 14., c.blue))
                    .child(text("本机自动验证 · 使用临时配置，不保存密码", 12., c.blue)),
            );
        }
        if let Some(message) = &self.error {
            main = main.child(
                row()
                    .bg(rgb(c.soft(c.bad)))
                    .border_b_1()
                    .border_color(rgb(c.line))
                    .px(px(24.))
                    .py(px(8.))
                    .child(icon("circle-alert", 15., c.bad))
                    .child(text(message.clone(), 13., c.bad).flex_1().min_w_0())
                    .child(btn(
                        cx,
                        c,
                        "dismiss-error",
                        "x",
                        "",
                        Style::Link,
                        |s, _, _| s.error = None,
                    )),
            );
        } else if let Some((_, msg)) = &self.toast {
            main = main.child(
                row()
                    .bg(rgb(c.tint))
                    .border_b_1()
                    .border_color(rgb(c.line))
                    .px(px(24.))
                    .py(px(7.))
                    .child(icon("info", 15., c.blue))
                    .child(text(msg.clone(), 13., c.blue).flex_1().min_w_0())
                    .child(btn(
                        cx,
                        c,
                        "dismiss-toast",
                        "x",
                        "",
                        Style::Link,
                        |s, _, _| s.toast = None,
                    )),
            );
        }
        let dialog = self.connection_dialog(&view, c, window, cx);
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
            || match self.page {
                Page::Details(id) => {
                    view.sessions.get(&id).is_some_and(|s| s.since.is_some())
                        || view.config.entries.iter().any(|e| {
                            e.kind.profile() == Some(id) && view.checks.contains_key(&e.id)
                        })
                }
                Page::Diagnose => {
                    self.diagnostic.is_some()
                        && view.sessions.values().any(|s| s.last_tcp.is_some())
                }
                _ => false,
            };
        self.client.set_tick_needed(needs_tick);
        row()
            .relative()
            .size_full()
            .gap_0()
            .bg(rgb(c.base))
            .text_color(rgb(c.ink))
            .text_size(px(14.))
            .child(self.nav(&view, unresolved, c, cx))
            .child(
                main.child(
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
                        .child(body.p(px(24.)).gap(px(16.))),
                ),
            )
            .children(dialog)
    }
}
