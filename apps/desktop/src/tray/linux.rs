//! StatusNotifierItem runs on a private D-Bus loop. GPUI never waits for a
//! shell extension, and may only hide its last window while a host is present.
use super::*;
use ksni::{
    MenuItem, TrayMethods,
    menu::{StandardItem, SubMenu},
};
use std::sync::atomic::Ordering;
use tokio::sync::watch;

pub struct Tray {
    events: async_channel::Receiver<Command>,
    state: watch::Sender<MenuState>,
    online: Arc<AtomicBool>,
}

struct Indicator {
    events: async_channel::Sender<Command>,
    wake: async_channel::Sender<()>,
    online: Arc<AtomicBool>,
    state: MenuState,
    icon: RgbaImage,
}

impl Indicator {
    fn send(&self, command: Command) {
        let _ = self.events.try_send(command);
        let _ = self.wake.try_send(());
    }

    fn offline(&self) {
        if self.online.swap(false, Ordering::AcqRel) {
            self.send(Command::Show(Destination::Main));
        }
    }

    fn item(label: &str, command: Option<Command>) -> MenuItem<Self> {
        StandardItem {
            label: label.replace('_', "__"),
            enabled: command.is_some(),
            activate: Box::new(move |tray: &mut Self| {
                if let Some(cmd) = command {
                    tray.send(cmd);
                }
            }),
            ..Default::default()
        }
        .into()
    }
}

impl Drop for Indicator {
    fn drop(&mut self) {
        self.offline();
    }
}

impl ksni::Tray for Indicator {
    fn id(&self) -> String {
        "pagalink".into()
    }

    fn title(&self) -> String {
        "PagaLink".into()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        let pixels = self.state.badge.paint(self.icon.clone());
        let (width, height) = pixels.dimensions();
        let mut data = pixels.into_raw();
        for pixel in data.as_chunks_mut::<4>().0 {
            pixel.rotate_right(1); // RGBA to network-order ARGB
        }
        vec![ksni::Icon {
            width: width as i32,
            height: height as i32,
            data,
        }]
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        self.send(Command::Show(Destination::Main));
    }

    fn watcher_offline(&self, _: ksni::OfflineReason) -> bool {
        self.offline();
        true
    }

    fn watcher_online(&self) {
        self.online.store(true, Ordering::Release);
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let page = |p| Some(Command::Show(Destination::Page(p)));
        let vpn_item = |vpn: &Vpn| {
            let marker = match vpn.phase {
                Phase::Ready => "●",
                Phase::Waiting => "◐",
                _ => "○",
            };
            if vpn.phase == Phase::Waiting {
                Self::item(
                    &format!("{marker} {}  ·  {}（去验证）", vpn.name, vpn.label),
                    page(Page::Details(vpn.id)),
                )
            } else if let Some((action_label, command)) = vpn.action(self.state.version) {
                Self::item(
                    &format!("{marker} {}  ·  {}（{action_label}）", vpn.name, vpn.label),
                    Some(command),
                )
            } else {
                Self::item(
                    &format!("{marker} {}  ·  {}", vpn.name, vpn.label),
                    page(Page::Details(vpn.id)),
                )
            }
        };
        let mut items = vec![
            Self::item("显示 PagaLink", Some(Command::Show(Destination::Main))),
            Self::item(&self.state.entrance, None),
            Self::item(&self.state.summary(), None),
        ];
        if let Some(enabled) = self.state.tunnel {
            items.push(Self::item(
                if enabled {
                    "停用虚拟网卡"
                } else {
                    "启用虚拟网卡"
                },
                Some(Command::ToggleTunnel(self.state.version)),
            ));
        }
        if let Some((id, port, enabled)) = self.state.socks {
            let label = if enabled {
                format!("停用本机代理 (127.0.0.1:{port})")
            } else {
                format!("启用本机代理 (127.0.0.1:{port})")
            };
            items.push(Self::item(
                &label,
                Some(Command::ToggleSocks(id, self.state.version)),
            ));
        }
        if self.state.show_egress {
            items.push(Self::item(&self.state.egress_title(), page(Page::Egress)));
            if let Some(exit) = &self.state.egress
                && let Some((_, action)) = exit.action(self.state.version)
            {
                items.push(Self::item(
                    if exit.phase.active() {
                        "停用出口"
                    } else {
                        "启用出口"
                    },
                    Some(action),
                ));
            }
        }
        if self.state.conflicts > 0 {
            items.push(Self::item(
                &format!("处理 {} 项路由冲突", self.state.conflicts),
                Some(Command::Show(Destination::Conflicts)),
            ));
        }
        items.push(MenuItem::Separator);
        let (top_vpns, offline_vpns) = partition_linux_vpns(&self.state.vpns);
        for vpn in top_vpns {
            items.push(vpn_item(vpn));
        }
        if !offline_vpns.is_empty() {
            items.push(
                SubMenu {
                    label: format!("未连接 VPN ({})", offline_vpns.len()),
                    submenu: offline_vpns.into_iter().map(vpn_item).collect(),
                    ..Default::default()
                }
                .into(),
            );
        }
        if !self.state.vpns.is_empty() {
            let details: Vec<_> = self
                .state
                .vpns
                .iter()
                .map(|vpn| {
                    Self::item(
                        &format!("{}  ·  {}", vpn.name, vpn.protocol),
                        page(Page::Details(vpn.id)),
                    )
                })
                .collect();
            items.push(
                SubMenu {
                    label: "查看 VPN 详情".into(),
                    submenu: details,
                    ..Default::default()
                }
                .into(),
            );
        }
        if self.state.vpns.is_empty() {
            items.push(Self::item("添加 VPN…", page(Page::Edit(None))));
        } else {
            let can_stop = self
                .state
                .vpns
                .iter()
                .any(|vpn| vpn.phase.active() && vpn.phase != Phase::Stopping);
            items.push(Self::item(
                "断开全部企业 VPN",
                can_stop.then_some(Command::StopMatrix),
            ));
        }
        items.extend([
            MenuItem::Separator,
            Self::item("统一路由", page(Page::Rules)),
            Self::item("路由诊断", page(Page::Diagnose)),
            Self::item("设置", page(Page::Preferences)),
            MenuItem::Separator,
            Self::item("退出 PagaLink", Some(Command::Exit)),
        ]);
        items
    }
}

impl Tray {
    pub fn new(client: &Client, renderer: &SvgRenderer) -> Option<Self> {
        let pixels = render_symbol(renderer)?;
        let (tx, events) = async_channel::bounded(16);
        let online = Arc::new(AtomicBool::new(false));
        let (state, mut updates) = watch::channel(MenuState::read(&client.view()));
        let service = Indicator {
            events: tx,
            wake: client.wake_sender(),
            online: online.clone(),
            state: updates.borrow().clone(),
            icon: pixels,
        };
        let ready = online.clone();
        std::thread::Builder::new()
            .name("pagalink-tray".into())
            .spawn(move || {
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                runtime.block_on(async move {
                    let Ok(handle) = service.spawn().await else {
                        return;
                    };
                    ready.store(true, Ordering::Release);
                    while updates.changed().await.is_ok() {
                        let state = updates.borrow_and_update().clone();
                        if handle.update(|tray| tray.state = state).await.is_none() {
                            break;
                        }
                    }
                    handle.shutdown().await;
                });
            })
            .ok()?;
        Some(Self {
            events,
            state,
            online,
        })
    }

    pub fn availability(&self) -> Arc<AtomicBool> {
        self.online.clone()
    }

    pub fn poll(&mut self, client: &Client, view: &View) -> Option<TraySignal> {
        let mut show = None;
        while let Ok(command) = self.events.try_recv() {
            if !dispatch(command, client, view, &mut show) {
                return None;
            }
        }
        let next = MenuState::read(view);
        self.state.send_if_modified(|state| {
            if *state == next {
                return false;
            }
            *state = next;
            true
        });
        show.map(TraySignal::Open)
    }
}
