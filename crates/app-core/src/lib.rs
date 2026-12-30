//! Threaded headless control plane shared by desktop and native VPN hosts.
#![forbid(unsafe_code)]

pub mod backend;
pub mod telemetry;
pub mod update;
pub use backend::{Action, Backend, Client, View};
pub use pagalink_platform::{Network, NetworkEvent, PlatformHost};

pub fn version_label() -> String {
    let version = env!("CARGO_PKG_VERSION");
    match option_env!("PAGALINK_BUILD_NUMBER").and_then(|value| value.parse::<u32>().ok()) {
        Some(build) => format!("{version}（构建 {build}）"),
        None => version.to_owned(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capabilities {
    pub supports_tunnel: bool,
    pub supports_service_install: bool,
    pub supports_socks: bool,
    pub supports_plugin_upgrade: bool,
}

impl Capabilities {
    pub const MOBILE: Self = Self {
        supports_tunnel: true,
        supports_service_install: false,
        supports_socks: false,
        supports_plugin_upgrade: false,
    };

    pub const fn native() -> Self {
        let desktop = cfg!(any(
            target_os = "macos",
            target_os = "windows",
            target_os = "linux"
        ));
        Self {
            supports_tunnel: desktop || cfg!(any(target_os = "android", target_os = "ios")),
            supports_service_install: desktop,
            supports_socks: cfg!(any(target_os = "windows", target_os = "linux")),
            supports_plugin_upgrade: desktop,
        }
    }
}

impl Default for Capabilities {
    fn default() -> Self {
        Self::native()
    }
}

#[cfg(any(test, feature = "test-support"))]
pub fn demo(cfg: &mut pagalink_contracts::Settings) -> [pagalink_contracts::Uuid; 2] {
    use pagalink_contracts::Profile;
    let profiles = [Profile::demo(false), Profile::demo(true)];
    let ids = [profiles[0].id, profiles[1].id];
    cfg.profiles.extend(profiles);
    backend::prepare_entries(cfg);
    ids
}
