#![forbid(unsafe_code)]
pub mod backup;
mod envelope;
mod network;
mod sealed;
mod store;
mod vault;
pub use network::{Network, NetworkEvent};
pub use store::{Store, data_directory};
pub use vault::{Passwords, SystemVault, Vault};

/// A native host owns the app container, wrapping-key provider and initial path.
/// Subsequent snapshots are delivered through the control client's watch channel.
pub struct PlatformHost {
    pub data_dir: std::path::PathBuf,
    pub vault: std::sync::Arc<dyn Vault>,
    pub network: NetworkEvent,
}

impl PlatformHost {
    pub fn open(&self) -> pagalink_contracts::Result<Store> {
        Store::with_wrapping_key(&self.data_dir, self.vault.clone())
    }
}
