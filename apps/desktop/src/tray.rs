use crate::{
    backend::{Action, Client, View},
    ui::Page,
};
use pagalink_contracts::{Phase, Uuid, wire::SessionId};
use std::collections::HashMap;
use tray_icon::{
    Icon, TrayIcon, TrayIconBuilder,
    menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem, Submenu},
};

pub struct Tray {
    icon: TrayIcon,
    events: async_channel::Receiver<MenuEvent>,
    state: MenuState,
    commands: HashMap<MenuId, Command>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Destination {
    Main,
    Page(Page),
    Connect(Uuid, u64),
}

#[derive(Clone, Copy)]
enum Command {
    Show(Destination),
    Stop(SessionId),
    StopAll,
    Exit,
}

#[derive(PartialEq, Eq)]
struct Vpn {
    id: Uuid,
    name: String,
    protocol: &'static str,
    phase: Phase,
    label: &'static str,
    session: Option<SessionId>,
}

impl Vpn {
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
#[derive(PartialEq, Eq)]
struct MenuState {
    version: u64,
    entrance: String,
    vpns: Vec<Vpn>,
}

impl MenuState {
    fn read(view: &View) -> Self {
        Self {
            version: view.version,
            entrance: view.unified_status(),
            vpns: view
                .config
                .profiles
                .iter()
                .map(|p| Vpn {
                    id: p.id,
                    name: p.alias.clone(),
                    protocol: p.protocol.label(),
                    phase: view.phase(p.id),
                    label: view.phase_label(p.id),
                    session: view.sessions.get(&p.id).map(|s| s.id),
                })
                .collect(),
        }
    }

    fn summary(&self) -> String {
        let online = self.vpns.iter().filter(|p| p.phase == Phase::Ready).count();
        format!("VPN 在线  {online} / {}", self.vpns.len())
    }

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
        menu.append_items(&[
            &item("显示 PagaLink", Command::Show(Destination::Main), true),
            &MenuItem::new(&self.entrance, false, None),
            &PredefinedMenuItem::separator(),
            &MenuItem::new(self.summary(), false, None),
        ])
        .ok()?;
        for vpn in &self.vpns {
            // Native menu titles interpret '&' as the mnemonic prefix.
            let title = format!("{}  ·  {}", vpn.name.replace('&', "&&"), vpn.label);
            let submenu = Submenu::new(title, true);
            let detail = if vpn.phase == Phase::Waiting {
                "去验证"
            } else {
                "查看详情"
            };
            submenu
                .append(&item(
                    &format!("{}  ·  {detail}", vpn.protocol),
                    page(Page::Details(vpn.id)),
                    true,
                ))
                .ok()?;
            if let Some((label, command)) = vpn.action(self.version) {
                submenu.append(&item(label, command, true)).ok()?;
            }
            menu.append(&submenu).ok()?;
        }
        if self.vpns.is_empty() {
            menu.append(&item("添加 VPN…", page(Page::Edit(None)), true))
                .ok()?;
        } else {
            let can_stop = self
                .vpns
                .iter()
                .any(|vpn| vpn.phase.active() && vpn.phase != Phase::Stopping);
            menu.append(&item("断开全部连接", Command::StopAll, can_stop))
                .ok()?;
        }
        menu.append_items(&[
            &PredefinedMenuItem::separator(),
            &item("统一路由", page(Page::Rules), true),
            &item("路由诊断", page(Page::Diagnose), true),
            &item("设置与日志", page(Page::Preferences), true),
            &PredefinedMenuItem::separator(),
            &item("退出 PagaLink", Command::Exit, true),
        ])
        .ok()?;
        Some((menu, commands))
    }
}

fn symbol() -> Option<Icon> {
    // Two interlocking paths, drawn at double resolution for a macOS template icon.
    let mut pixels = vec![0u8; 36 * 36 * 4];
    for y in 0..36 {
        for x in 0..36 {
            let u = (x as f32 + y as f32 - 35.) * std::f32::consts::FRAC_1_SQRT_2;
            let v = (x as f32 - y as f32) * std::f32::consts::FRAC_1_SQRT_2;
            let outline = (u * u + ((v.abs() - 9.).abs() - 4.).max(0.).powi(2)).sqrt();
            if ((4.0..7.5).contains(&outline) && (v.abs() > 4.0 || u.abs() > 3.5))
                || (u.abs() <= 1.7 && v.abs() < 9.)
            {
                let i = (y * 36 + x) * 4;
                pixels[i..i + 4].copy_from_slice(if cfg!(target_os = "macos") {
                    &[0, 0, 0, 255]
                } else {
                    &[46, 127, 249, 255]
                });
            }
        }
    }
    Icon::from_rgba(pixels, 36, 36).ok()
}

impl Tray {
    pub fn new(client: &Client) -> Option<Self> {
        let state = MenuState::read(&client.view());
        let (menu, commands) = state.menu()?;
        let wake = client.wake_sender();
        let (tx, events) = async_channel::bounded(16);
        let icon = TrayIconBuilder::new()
            .with_icon(symbol()?)
            .with_icon_as_template(true)
            .with_tooltip("PagaLink")
            .with_menu(Box::new(menu))
            .build()
            .ok()?;
        MenuEvent::set_event_handler(Some(move |event| {
            let _ = tx.try_send(event);
            let _ = wake.try_send(());
        }));
        Some(Self {
            icon,
            events,
            state,
            commands,
        })
    }
    pub fn poll(&mut self, client: &Client, view: &View) -> Option<Destination> {
        let mut show = None;
        while let Ok(event) = self.events.try_recv() {
            let Some(&command) = self.commands.get(&event.id) else {
                continue;
            };
            match command {
                Command::Show(destination) => show = Some(destination),
                Command::Stop(session) => {
                    if view
                        .sessions
                        .get(&session.profile)
                        .is_some_and(|s| s.id == session && s.phase.active())
                        && client.send(Action::Stop(session.profile)).is_err()
                    {
                        show = Some(Destination::Main);
                    }
                }
                Command::StopAll => {
                    if client.send(Action::StopAll).is_err() {
                        show = Some(Destination::Main);
                    }
                }
                Command::Exit => {
                    client.quit();
                    return None;
                }
            }
        }
        let state = MenuState::read(view);
        if state != self.state
            && let Some((menu, commands)) = state.menu()
        {
            self.icon.set_menu(Some(Box::new(menu)));
            self.commands = commands;
            self.state = state;
        }
        show
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::ready_status;
    use pagalink_contracts::Settings;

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
}
