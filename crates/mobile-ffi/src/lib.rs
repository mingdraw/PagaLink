//! Native service/extension interface. Never serialize Settings or Session IPC.
#![deny(unsafe_code)]
uniffi::setup_scaffolding!();

mod auth;
mod host;
mod routing;
mod state;
pub use auth::*;
pub use host::*;
pub use routing::*;
pub use state::*;

use pagalink_app_core::{
    Action, Backend, Client, NetworkEvent, PlatformHost, View, telemetry::Telemetry,
};
use pagalink_contracts::{Fault, Uuid};
use pagalink_core::InProcessLauncher;
use pagalink_transport::egress::mobile;
use pagalink_tun::mobile::Bridge;
use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::{Arc, Mutex, RwLock},
};

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum CoreError {
    #[error("配置、会话或问题已变化，请刷新")]
    Stale,
    #[error("内核已关闭")]
    Closed,
    #[error("内核忙，请稍后重试")]
    Busy,
    #[error("参数无效")]
    Invalid,
    #[error("移动宿主不可用")]
    Host,
    #[error("{reason}")]
    Rejected { reason: String },
}
impl From<Fault> for CoreError {
    fn from(error: Fault) -> Self {
        match error {
            Fault::Busy => Self::Busy,
            Fault::Stale | Fault::Expired => Self::Stale,
            Fault::InvalidTarget | Fault::InvalidProfile => Self::Invalid,
            Fault::Cancelled => Self::Closed,
            _ => Self::Rejected {
                reason: error.to_string(),
            },
        }
    }
}
type Result<T> = std::result::Result<T, CoreError>;
fn id(value: &str) -> Result<Uuid> {
    Uuid::parse_str(value)
        .ok()
        .filter(|v| !v.is_nil())
        .ok_or(CoreError::Invalid)
}

// Drop the worker (including the SQLite writer) before unregistering the
// protector. A second extension cannot overwrite another runtime's callbacks.
struct Runtime {
    _backend: Backend,
    _registration: mobile::Registration,
}
#[derive(uniffi::Object)]
pub struct MobileCore {
    runtime: Mutex<Option<Runtime>>,
    client: Client,
    host: Arc<Host>,
    bridge: Bridge,
    telemetry: Mutex<Telemetry>,
    probes: Mutex<HashMap<Uuid, auth::Probe>>,
    inspecting: Mutex<HashSet<Uuid>>,
}
impl MobileCore {
    fn view(&self) -> Result<Arc<View>> {
        let view = self.client.view();
        if view.stopped {
            return Err(CoreError::Closed);
        }
        Ok(view)
    }
    fn edit(&self, version: u64) -> Result<Arc<View>> {
        let view = self.view()?;
        if view.version != version {
            return Err(CoreError::Stale);
        }
        Ok(view)
    }
    async fn dispatch(&self, cmd: Action) -> Result<()> {
        self.client.dispatch(cmd).await.map_err(Into::into)
    }
}

#[uniffi::export]
impl MobileCore {
    /// Call on a background thread with a private writable directory. The
    /// active Android service or iOS extension is the sole configuration writer.
    #[uniffi::constructor]
    pub fn open(
        data_dir: String,
        vault: Arc<dyn SecureVault>,
        sockets: Arc<dyn SocketProtector>,
        tunnel: Arc<dyn TunnelHost>,
        initial: PhysicalNetwork,
    ) -> Result<Arc<Self>> {
        let data_dir = PathBuf::from(data_dir);
        if !data_dir.is_absolute() {
            return Err(CoreError::Invalid);
        }
        let path = initial.validate()?;
        let host = Arc::new(Host {
            sockets,
            tunnel,
            path: RwLock::new(path.clone()),
        });
        let registration = mobile::register(host.clone()).map_err(|_| CoreError::Host)?;
        let bridge = Bridge::new(host.clone());
        let backend = Backend::hosted(
            PlatformHost {
                data_dir,
                vault: Arc::new(VaultAdapter(vault)),
                network: path.event(),
            },
            InProcessLauncher(pagalink_session::embedded),
            bridge.clone(),
        )?;
        let client = backend.client.clone();
        Ok(Arc::new(Self {
            runtime: Mutex::new(Some(Runtime {
                _backend: backend,
                _registration: registration,
            })),
            host,
            bridge,
            client,
            telemetry: Mutex::default(),
            probes: Mutex::default(),
            inspecting: Mutex::default(),
        }))
    }
    pub fn shutdown(&self) {
        let runtime = self.runtime.lock().unwrap().take();
        drop(runtime);
        self.probes.lock().unwrap().clear();
    }
    pub fn network_changed(&self, network: PhysicalNetwork) -> Result<()> {
        self.view()?;
        let path = network.validate()?;
        self.client.system_sleep(true);
        *self.host.path.write().unwrap() = path.clone();
        self.client.network_event(path.event());
        Ok(())
    }
    /// A caller should publish fresh physical network parameters when waking.
    pub fn sleep(&self) -> Result<()> {
        self.view()?;
        self.client.system_sleep(true);
        let mut path = self.host.path.write().unwrap();
        path.sleeping = true;
        Ok(())
    }
    pub fn input_packets(&self, generation: u64, packets: Vec<Vec<u8>>) -> bool {
        self.bridge.input(generation, packets)
    }
    pub async fn set_tunnel(&self, version: u64, mode: TunnelMode) -> Result<()> {
        let mut settings = self.edit(version)?.copy_config();
        settings.tunnel_enabled = mode != TunnelMode::Off;
        settings.tunnel_all = mode == TunnelMode::All;
        self.dispatch(Action::Save(version, settings)).await
    }
    pub async fn retry_tunnel(&self) -> Result<()> {
        self.dispatch(Action::RetryTunnel).await
    }
}
