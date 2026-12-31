use crate::{
    backend::{Action, Client, View},
    ui::Page,
};
#[cfg(not(target_os = "linux"))]
use gpui_kit::{Bounds, Pixels, Size};
use gpui_kit::{SvgRenderer, SvgSize, size};
use image_codec::RgbaImage;
use pagalink_contracts::{Phase, Uuid, wire::SessionId};
#[cfg(not(target_os = "linux"))]
use std::collections::HashMap;
use std::sync::{Arc, atomic::AtomicBool};
#[cfg(not(target_os = "linux"))]
use tray_icon::{
    Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
    menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem},
};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::Tray;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(
    not(target_os = "linux"),
    test,
    all(feature = "visual-check", debug_assertions)
))]
pub(crate) mod popover;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(not(target_os = "linux"))]
struct TrayClick {
    event: TrayIconEvent,
    #[cfg(target_os = "macos")]
    mouse: Option<(f64, f64)>,
}

#[cfg(not(target_os = "linux"))]
pub struct Tray {
    icon: TrayIcon,
    #[cfg(target_os = "macos")]
    dot: Option<macos::Dot>,
    #[cfg(target_os = "windows")]
    symbol: RgbaImage,
    events: async_channel::Receiver<MenuEvent>,
    clicks: async_channel::Receiver<TrayClick>,
    state: MenuState,
    commands: HashMap<MenuId, Command>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Badge {
    #[default]
    Off,
    Vpn,
    Tunnel,
}

impl Badge {
    fn read(view: &View) -> Self {
        use pagalink_tun::Status;
        if matches!(
            view.tun,
            Status::Running | Status::Full | Status::Fallback(_)
        ) {
            Self::Tunnel
        } else if view
            .config
            .profiles
            .iter()
            .any(|p| view.phase(p.id) == Phase::Ready)
        {
            Self::Vpn
        } else {
            Self::Off
        }
    }

    fn colors(self) -> Option<([u8; 3], [u8; 3])> {
        match self {
            Self::Off => None,
            Self::Vpn => Some(([255, 202, 40], [160, 90, 8])),
            Self::Tunnel => Some(([52, 211, 110], [17, 113, 58])),
        }
    }

    #[cfg(any(
        not(target_os = "macos"),
        test,
        all(feature = "visual-check", debug_assertions)
    ))]
    pub(crate) fn paint(self, mut icon: RgbaImage) -> RgbaImage {
        use image_codec::{Pixel, Rgba};
        if let Some((fill, border)) = self.colors() {
            // The 36 px symbol is drawn at 2x. Match the 5.5 pt AppKit dot.
            for (x, y, pixel) in icon.enumerate_pixels_mut() {
                let distance = (x as f32 - 29.).hypot(y as f32 - 29.);
                for (radius, [r, g, b]) in [(5.5, border), (4.3, fill)] {
                    let alpha = ((radius + 0.5 - distance).clamp(0., 1.) * 255.) as u8;
                    if alpha != 0 {
                        pixel.blend(&Rgba([r, g, b, alpha]));
                    }
                }
            }
        }
        icon
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Destination {
    Main,
    Page(Page),
    Conflicts,
    Connect(Uuid, u64),
}

#[cfg(not(target_os = "linux"))]
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum DisplayTarget {
    /// macOS: match `cx.displays()` by NSScreen index plus display-local size & visible bounds.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    LocalScreen {
        index: usize,
        size: Size<Pixels>,
        visible: Bounds<Pixels>,
    },
    /// Windows: physical tray icon rect resolved against `cx.displays()` via safe taskbar-strip DPI matching.
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    PhysicalRect,
}

#[cfg(not(target_os = "linux"))]
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct PopoverAnchor {
    pub target: DisplayTarget,
    pub rect: Bounds<Pixels>,
}

#[derive(Clone, Copy)]
pub(crate) enum TraySignal {
    Open(Destination),
    #[cfg(not(target_os = "linux"))]
    TogglePopover(Option<PopoverAnchor>),
}

#[derive(Clone, Copy)]
enum Command {
    Show(Destination),
    #[cfg(any(target_os = "linux", test))]
    Stop(SessionId),
    #[cfg(any(target_os = "linux", test))]
    ToggleSocks(Uuid, u64),
    #[cfg(target_os = "linux")]
    ToggleTunnel(u64),
    StopMatrix,
    Exit,
}

#[derive(Clone, PartialEq, Eq)]
struct Vpn {
    id: Uuid,
    name: String,
    protocol: &'static str,
    phase: Phase,
    label: &'static str,
    session: Option<SessionId>,
}

impl Vpn {
    #[cfg(any(target_os = "linux", test))]
    fn action(&self, version: u64) -> Option<(&'static str, Command)> {
        match self.phase {
            Phase::Stopping => None,
            Phase::Ready | Phase::Degraded => Some(("断开连接", Command::Stop(self.session?))),
            phase if phase.active() => Some(("取消连接", Command::Stop(self.session?))),
            _ => Some((
                "连接",
                Command::Show(Destination::Connect(self.id, version)),
            )),
        }
    }
}

// A statistics-only update must not rebuild an open native menu.
#[derive(Clone, PartialEq, Eq)]
struct MenuState {
    version: u64,
    entrance: String,
    badge: Badge,
    #[cfg(any(target_os = "linux", test))]
    conflicts: usize,
    #[cfg(any(target_os = "linux", test))]
    socks: Option<(Uuid, u16, bool)>,
    #[cfg(target_os = "linux")]
    tunnel: Option<bool>,
    vpns: Vec<Vpn>,
    show_egress: bool,
    egress: Option<Vpn>,
}

impl MenuState {
    fn read(view: &View) -> Self {
        let entry = |p: &pagalink_contracts::Profile| Vpn {
            id: p.id,
            name: p.alias.clone(),
            protocol: p.protocol.label(),
            phase: view.phase(p.id),
            label: view.phase_label(p.id),
            session: view.sessions.get(&p.id).map(|s| s.id),
        };
        Self {
            version: view.version,
            entrance: view.unified_status(),
            badge: Badge::read(view),
            #[cfg(any(target_os = "linux", test))]
            conflicts: view
                .conflicts
                .items
                .iter()
                .filter(|item| item.selected.is_none())
                .count(),
            #[cfg(any(target_os = "linux", test))]
            socks: if !view.capabilities.supports_socks {
                None
            } else {
                view.config
                    .entries
                    .iter()
                    .find(|e| e.kind.profile().is_none())
                    .map(|e| (e.id, e.port, e.enabled))
            },
            #[cfg(target_os = "linux")]
            tunnel: (view.capabilities.supports_tunnel
                && (view.service == pagalink_tun::ServiceState::Ready
                    || view.config.tunnel_enabled))
                .then_some(view.config.tunnel_enabled),
            vpns: view.matrix_profiles().map(entry).collect(),
            show_egress: view.config.show_egress,
            egress: view.selected_egress().map(entry),
        }
    }

    fn summary(&self) -> String {
        let online = self.vpns.iter().filter(|p| p.phase == Phase::Ready).count();
        format!("VPN 在线  {online} / {}", self.vpns.len())
    }

    fn egress_title(&self) -> String {
        self.egress.as_ref().map_or_else(
            || "流量出口 · 未配置".into(),
            |p| format!("流量出口 · {} · {}", p.name, p.label),
        )
    }

    #[cfg(not(target_os = "linux"))]
    fn menu(&self) -> Option<(Menu, HashMap<MenuId, Command>)> {
        let menu = Menu::new();
        let mut commands = HashMap::new();
        let mut item = |label: &str, command, enabled| {
            let entry = MenuItem::new(label, enabled, None);
            if enabled {
                commands.insert(entry.id().clone(), command);
            }
            entry
        };
        let page = |p| Command::Show(Destination::Page(p));
        let can_stop = self
            .vpns
            .iter()
            .any(|vpn| vpn.phase.active() && vpn.phase != Phase::Stopping);
        menu.append_items(&[
            &item("显示 PagaLink", Command::Show(Destination::Main), true),
            &MenuItem::new(&self.entrance, false, None),
            &MenuItem::new(self.summary(), false, None),
            &PredefinedMenuItem::separator(),
            &item("断开全部企业 VPN", Command::StopMatrix, can_stop),
        ])
        .ok()?;
        if self.show_egress {
            menu.append_items(&[&item(&self.egress_title(), page(Page::Egress), true)])
                .ok()?;
        }
        menu.append_items(&[
            &item("统一路由", page(Page::Rules), true),
            &item("路由诊断", page(Page::Diagnose), true),
            &item("设置", page(Page::Preferences), true),
            &PredefinedMenuItem::separator(),
            &item("退出 PagaLink", Command::Exit, true),
        ])
        .ok()?;
        Some((menu, commands))
    }
}

pub(crate) fn render_symbol(renderer: &SvgRenderer) -> Option<RgbaImage> {
    // tray-icon displays 18 points on macOS. Render the vector at 2x once at startup.
    const SIDE: u32 = 36;
    let svg = renderer
        .parse_svg(include_bytes!("../../../packaging/PagaLink-tray.svg"))
        .ok()?;
    let frame = renderer
        .render_parsed(&svg, SvgSize::ExactSize(size(SIDE.into(), SIDE.into())))
        .ok()?;
    let mut pixels = RgbaImage::from_raw(SIDE, SIDE, frame.as_bytes(0)?.to_vec())?;
    // Keep the alpha mask and supply the tray's RGB directly, since GPUI returns BGRA.
    let ink = if cfg!(target_os = "macos") {
        [0; 3]
    } else {
        [46, 127, 249]
    };
    for pixel in pixels.pixels_mut() {
        pixel.0[..3].copy_from_slice(&ink);
    }
    Some(pixels)
}

#[cfg(any(target_os = "linux", test))]
fn partition_linux_vpns(vpns: &[Vpn]) -> (Vec<&Vpn>, Vec<&Vpn>) {
    if vpns.len() <= 6 {
        return (vpns.iter().collect(), Vec::new());
    }
    let mut top = Vec::new();
    let mut offline = Vec::new();
    for vpn in vpns {
        if vpn.phase.active() || vpn.phase == Phase::Waiting {
            top.push(vpn);
        } else {
            offline.push(vpn);
        }
    }
    (top, offline)
}

fn dispatch(
    command: Command,
    client: &Client,
    #[cfg_attr(not(any(target_os = "linux", test)), allow(unused_variables))] view: &View,
    show: &mut Option<Destination>,
) -> bool {
    match command {
        Command::Show(destination) => *show = Some(destination),
        #[cfg(any(target_os = "linux", test))]
        Command::Stop(session) => {
            if view
                .sessions
                .get(&session.profile)
                .is_some_and(|s| s.id == session && s.phase.active())
                && client.send(Action::Stop(session.profile)).is_err()
            {
                *show = Some(Destination::Main);
            }
        }
        #[cfg(any(target_os = "linux", test))]
        Command::ToggleSocks(id, version) => {
            if view.version == version {
                let mut cfg = view.copy_config();
                if let Some(entry) = cfg
                    .entries
                    .iter_mut()
                    .find(|e| e.id == id && e.kind.profile().is_none())
                {
                    entry.enabled = !entry.enabled;
                    if client.send(Action::Save(version, cfg)).is_err() {
                        *show = Some(Destination::Main);
                    }
                }
            }
        }
        #[cfg(target_os = "linux")]
        Command::ToggleTunnel(version) => {
            if view.version == version
                && view.capabilities.supports_tunnel
                && (view.config.tunnel_enabled || view.service == pagalink_tun::ServiceState::Ready)
            {
                let mut cfg = view.copy_config();
                cfg.tunnel_enabled = !cfg.tunnel_enabled;
                if client.send(Action::Save(version, cfg)).is_err() {
                    *show = Some(Destination::Main);
                }
            }
        }
        Command::StopMatrix => {
            if client.send(Action::StopMatrix).is_err() {
                *show = Some(Destination::Main);
            }
        }
        Command::Exit => {
            client.quit();
            return false;
        }
    }
    true
}

#[cfg(not(target_os = "linux"))]
impl Tray {
    #[cfg(target_os = "macos")]
    pub fn vpn_badge_visible(&self) -> bool {
        self.state.badge == Badge::Vpn && self.dot.as_ref().is_some_and(macos::Dot::visible)
    }

    pub fn availability(&self) -> Arc<AtomicBool> {
        Arc::new(AtomicBool::new(true))
    }

    pub fn new(client: &Client, renderer: &SvgRenderer) -> Option<Self> {
        let state = MenuState::read(&client.view());
        let (menu, commands) = state.menu()?;
        let wake = client.wake_sender();
        let click_wake = wake.clone();
        let (tx, events) = async_channel::bounded(16);
        let (click_tx, clicks) = async_channel::bounded(8);
        let pixels = render_symbol(renderer)?;
        #[cfg(target_os = "windows")]
        let symbol = pixels.clone();
        #[cfg(target_os = "windows")]
        let pixels = state.badge.paint(pixels);
        let (width, height) = pixels.dimensions();
        let icon = TrayIconBuilder::new()
            .with_icon(Icon::from_rgba(pixels.into_raw(), width, height).ok()?)
            .with_icon_as_template(true)
            .with_menu_on_left_click(false)
            .with_tooltip("PagaLink")
            .with_menu(Box::new(menu))
            .build()
            .ok()?;
        MenuEvent::set_event_handler(Some(move |event| {
            let _ = tx.try_send(event);
            let _ = wake.try_send(());
        }));
        TrayIconEvent::set_event_handler(Some(move |event| {
            if matches!(
                event,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
            ) {
                let click = TrayClick {
                    event,
                    #[cfg(target_os = "macos")]
                    mouse: macos::mouse_location(),
                };
                let _ = click_tx.try_send(click);
                let _ = click_wake.try_send(());
            }
        }));
        Some(Self {
            #[cfg(target_os = "macos")]
            dot: macos::Dot::attach(&icon, state.badge),
            #[cfg(target_os = "windows")]
            symbol,
            icon,
            events,
            clicks,
            state,
            commands,
        })
    }
    pub fn poll(&mut self, client: &Client, view: &View) -> Option<TraySignal> {
        let mut signal = None;
        let mut show = None;
        while let Ok(event) = self.events.try_recv() {
            let Some(&command) = self.commands.get(&event.id) else {
                continue;
            };
            if !dispatch(command, client, view, &mut show) {
                return None;
            }
        }
        if let Some(dest) = show {
            signal = Some(TraySignal::Open(dest));
        }
        while let Ok(click) = self.clicks.try_recv() {
            if signal.is_none() {
                let anchor = self.anchor_from_click(&click);
                signal = Some(TraySignal::TogglePopover(anchor));
            }
        }
        let state = MenuState::read(view);
        if state != self.state
            && let Some((menu, commands)) = state.menu()
        {
            if state.badge != self.state.badge {
                #[cfg(target_os = "macos")]
                if let Some(dot) = &self.dot {
                    dot.set(state.badge);
                }
                #[cfg(target_os = "windows")]
                {
                    let pixels = state.badge.paint(self.symbol.clone());
                    let (width, height) = pixels.dimensions();
                    if let Ok(icon) = Icon::from_rgba(pixels.into_raw(), width, height) {
                        let _ = self.icon.set_icon(Some(icon));
                    }
                }
            }
            self.icon.set_menu(Some(Box::new(menu)));
            self.commands = commands;
            self.state = state;
        }
        signal
    }

    fn anchor_from_click(&self, click: &TrayClick) -> Option<PopoverAnchor> {
        #[cfg(target_os = "macos")]
        {
            macos::anchor_rect(&self.icon, &click.event, click.mouse)
        }
        #[cfg(target_os = "windows")]
        {
            if let TrayIconEvent::Click { rect, .. } = click.event {
                return Some(windows::anchor_rect(rect));
            }
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::ready_status;
    use pagalink_contracts::Settings;

    #[test]
    fn tray_symbol_has_ink_and_a_transparent_margin() {
        let renderer = SvgRenderer::new(std::sync::Arc::new(()));
        let image = render_symbol(&renderer).expect("embedded tray SVG");
        assert_eq!(image.dimensions(), (36, 36));
        assert!(image.pixels().any(|p| p[3] == 255));
        assert!(image.pixels().any(|p| (1..255).contains(&p[3])));
        for (x, y, pixel) in image.enumerate_pixels() {
            if x == 0 || y == 0 || x == image.width() - 1 || y == image.height() - 1 {
                assert_eq!(pixel[3], 0, "clipped tray symbol at {x},{y}");
            }
        }
    }

    #[test]
    fn badge_follows_live_tunnel_and_ready_sessions() {
        use pagalink_tun::Status;
        let mut config = Settings::default();
        let [id, _] = crate::desktop::demo(&mut config);
        let (client, _rx) = Client::for_test(config);
        assert_eq!(Badge::read(&client.view()), Badge::Off);
        client.test_tunnel(Status::Authorizing);
        assert_eq!(Badge::read(&client.view()), Badge::Off);
        let mut session = ready_status(id, 1, vec![]);
        client.test_status(session.clone());
        assert_eq!(Badge::read(&client.view()), Badge::Vpn);
        for state in [Status::Running, Status::Full, Status::Fallback("test")] {
            client.test_tunnel(state);
            assert_eq!(Badge::read(&client.view()), Badge::Tunnel);
        }
        client.test_tunnel(Status::Failed("test"));
        assert_eq!(Badge::read(&client.view()), Badge::Vpn);
        session.phase = Phase::Preparing;
        client.test_status(session);
        assert_eq!(Badge::read(&client.view()), Badge::Off);
        client.test_tunnel(Status::Running);
        assert_eq!(Badge::read(&client.view()), Badge::Tunnel);

        let base = RgbaImage::new(36, 36);
        assert_eq!(Badge::Off.paint(base.clone()), base);
        for badge in [Badge::Vpn, Badge::Tunnel] {
            let icon = badge.paint(base.clone());
            assert_eq!(icon.get_pixel(29, 29).0[..3], badge.colors().unwrap().0);
            assert_eq!(icon.get_pixel(35, 35)[3], 0);
            assert_eq!(icon.get_pixel(20, 20)[3], 0);
        }
    }

    #[test]
    fn menu_tracks_order_and_vpn_state_but_ignores_traffic_counters() {
        let mut config = Settings::default();
        let [a, b] = crate::desktop::demo(&mut config);
        let (client, _rx) = Client::for_test(config);
        let mut status = ready_status(a, 1, vec![]);
        client.test_status(status.clone());
        let menu = MenuState::read(&client.view());
        assert_eq!(menu.summary(), "VPN 在线  1 / 2");
        assert!(
            matches!(menu.vpns[0].action(0), Some(("断开连接", Command::Stop(s))) if s == status.id)
        );
        assert!(
            matches!(menu.vpns[1].action(0), Some(("连接", Command::Show(Destination::Connect(id, 0)))) if id == b)
        );
        status.sent += 100;
        client.test_status(status.clone());
        assert!(menu == MenuState::read(&client.view()));
        let mut config = client.view().copy_config();
        config.profiles.reverse();
        config.profiles[0].alias = "研发 & 测试".into();
        client.apply_test_save(0, config);
        let menu = MenuState::read(&client.view());
        assert_eq!(menu.vpns[0].name, "研发 & 测试");
        assert_eq!(menu.vpns[1].id, a);
        status.phase = Phase::Waiting;
        client.test_status(status.clone());
        let waiting = MenuState::read(&client.view());
        assert_eq!(waiting.summary(), "VPN 在线  0 / 2");
        assert_eq!(waiting.vpns[1].label, "等待验证");
        assert!(
            matches!(waiting.vpns[1].action(1), Some(("取消连接", Command::Stop(s))) if s == status.id)
        );
        status.phase = Phase::Stopping;
        client.test_status(status);
        assert!(MenuState::read(&client.view()).vpns[1].action(1).is_none());
    }

    #[test]
    fn linux_menu_folds_many_offline_vpns_tracks_conflicts_and_toggles_socks() {
        use pagalink_contracts::{Channel, Entry, Pattern, Profile, Resource};
        let mut config = Settings::default();
        // desktop::demo also provisions a SOCKS entry on Linux and Windows.
        for i in 0..6 {
            let mut p = Profile::demo(i % 2 == 1);
            p.alias = format!("node_{i}");
            config.profiles.push(p);
        }
        let (a, b) = (config.profiles[0].id, config.profiles[1].id);
        let mut socks_entry = Entry::socks(None, 28080);
        socks_entry.enabled = false;
        let socks_id = socks_entry.id;
        config.entries.push(socks_entry);
        let (client, rx) = Client::for_test(config);
        let res = Resource {
            pattern: Pattern::parse("code.example.com").unwrap(),
            first: 443,
            last: 443,
            channel: Channel::NativeTcp,
        };
        client.test_status(ready_status(a, 1, vec![res.clone()]));
        client.test_status(ready_status(b, 1, vec![res]));

        let six = MenuState::read(&client.view());
        assert_eq!(six.conflicts, 1);
        assert!(six.socks.is_none());
        assert!(six.show_egress);
        let (top, offline) = partition_linux_vpns(&six.vpns);
        assert_eq!(top.len(), 6);
        assert!(offline.is_empty());

        let mut cfg = client.view().copy_config();
        cfg.show_egress = false;
        for i in 6..8 {
            let mut p = Profile::demo(i % 2 == 1);
            p.alias = format!("extra_{i}");
            cfg.profiles.push(p);
        }
        client.apply_test_save(0, cfg);
        let eight = MenuState::read(&client.view());
        assert!(!eight.show_egress);
        let (top, offline) = partition_linux_vpns(&eight.vpns);
        assert_eq!(top.len(), 2);
        assert_eq!(offline.len(), 6);

        let mut show = None;
        let view = client.view();
        // Stale version is ignored.
        assert!(dispatch(
            Command::ToggleSocks(socks_id, view.version + 1),
            &client,
            &view,
            &mut show
        ));
        assert!(rx.try_recv().is_err());
        // Current version saves flipped SOCKS5 enabled state.
        assert!(dispatch(
            Command::ToggleSocks(socks_id, view.version),
            &client,
            &view,
            &mut show
        ));
        assert!(matches!(
            rx.try_recv(),
            Ok(Action::Save(v, saved))
                if v == view.version
                    && saved.entries.len() == 1
                    && saved.entries[0].id == socks_id
                    && saved.entries[0].enabled
        ));
        assert!(show.is_none());
    }
}
