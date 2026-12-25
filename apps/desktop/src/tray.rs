use crate::backend::{Action, Client};
use tray_icon::{
    Icon, TrayIcon, TrayIconBuilder,
    menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem},
};

pub struct Tray {
    _icon: TrayIcon,
    events: async_channel::Receiver<MenuEvent>,
    show: MenuItem,
    disconnect: MenuItem,
    exit: MenuItem,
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
    pub fn new(wake: async_channel::Sender<()>) -> Option<Self> {
        let menu = Menu::new();
        let show = MenuItem::new("显示 PagaLink", true, None);
        let disconnect = MenuItem::new("断开全部连接", true, None);
        let exit = MenuItem::new("退出 PagaLink", true, None);
        menu.append_items(&[&show, &disconnect, &PredefinedMenuItem::separator(), &exit])
            .ok()?;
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
            _icon: icon,
            events,
            show,
            disconnect,
            exit,
        })
    }
    pub fn poll(&self, client: &Client) -> bool {
        let mut show = false;
        while let Ok(event) = self.events.try_recv() {
            if event.id == *self.show.id() {
                show = true;
            }
            if event.id == *self.disconnect.id() {
                let _ = client.send(Action::StopAll);
            }
            if event.id == *self.exit.id() {
                client.quit();
            }
        }
        show
    }
}
