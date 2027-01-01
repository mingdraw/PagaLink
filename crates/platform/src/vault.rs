use pagalink_contracts::{Fault, Result, Secret, Uuid};
use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

pub trait Vault: Send + Sync {
    fn read(&self, id: Uuid, key: Uuid) -> Result<Secret>;
    fn write(&self, id: Uuid, key: Uuid, value: &Secret) -> Result<()>;
    fn delete(&self, id: Uuid, key: Uuid) -> Result<()>;
}
pub struct SystemVault;

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
fn entry(id: Uuid, key: Uuid) -> Result<keyring::Entry> {
    keyring::Entry::new("app.pagalink.vpn", &format!("{id}/{key}")).map_err(|_| Fault::Vault)
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
impl Vault for SystemVault {
    fn read(&self, id: Uuid, key: Uuid) -> Result<Secret> {
        entry(id, key)?
            .get_password()
            .map(Secret::new)
            .map_err(|err| match err {
                keyring::Error::NoEntry => Fault::Reauthenticate,
                _ => Fault::Vault,
            })
    }
    fn write(&self, id: Uuid, key: Uuid, value: &Secret) -> Result<()> {
        entry(id, key)?
            .set_password(value.expose())
            .map_err(|_| Fault::Vault)
    }
    fn delete(&self, id: Uuid, key: Uuid) -> Result<()> {
        match entry(id, key)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            _ => Err(Fault::Vault),
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
impl Vault for SystemVault {
    fn read(&self, _: Uuid, _: Uuid) -> Result<Secret> {
        Err(Fault::Vault)
    }
    fn write(&self, _: Uuid, _: Uuid, _: &Secret) -> Result<()> {
        Err(Fault::Vault)
    }
    fn delete(&self, _: Uuid, _: Uuid) -> Result<()> {
        Err(Fault::Vault)
    }
}

#[derive(Clone)]
pub struct Passwords {
    pub(crate) refs: Arc<RwLock<HashMap<Uuid, Uuid>>>,
    pub(crate) vault: Arc<dyn Vault>,
}
impl Passwords {
    /// Bind a background export to the credential slots of its settings snapshot.
    pub fn export_reader(&self) -> impl Fn(Uuid) -> Result<Option<Secret>> + Send + 'static {
        let slots = self.refs.read().unwrap().clone();
        let passwords = self.clone();
        move |id| {
            let Some(&key) = slots.get(&id) else {
                return Ok(None);
            };
            let current = || passwords.refs.read().unwrap().get(&id) == Some(&key);
            if !current() {
                return Err(Fault::Stale);
            }
            let secret = passwords.vault.read(id, key)?;
            if !current() {
                return Err(Fault::Stale);
            }
            Ok(Some(secret))
        }
    }

    pub fn has(&self, id: Uuid) -> bool {
        self.refs.read().unwrap().contains_key(&id)
    }
    pub fn get(&self, id: Uuid) -> Result<Secret> {
        let key = *self
            .refs
            .read()
            .unwrap()
            .get(&id)
            .ok_or(Fault::Reauthenticate)?;
        let result = self.vault.read(id, key)?;
        if self.refs.read().unwrap().get(&id) != Some(&key) {
            return Err(Fault::Stale);
        }
        Ok(result)
    }
}

#[cfg(all(
    test,
    any(target_os = "macos", target_os = "windows", target_os = "linux")
))]
mod tests {
    use super::*;

    #[test]
    #[ignore = "creates and immediately removes a unique synthetic system credential"]
    fn system_vault_round_trip_and_cleanup() {
        // Never enumerate existing entries. Both components are unique to this test.
        let profile = Uuid::new_v4();
        let key = Uuid::new_v4();
        let value = Secret::new(Uuid::new_v4().to_string());
        SystemVault
            .write(profile, key, &value)
            .expect("create temporary credential");
        let read = SystemVault.read(profile, key);
        SystemVault
            .delete(profile, key)
            .expect("remove temporary credential");
        assert!(read.is_ok_and(|v| v.matches(value.expose().as_bytes())));
        assert!(matches!(
            entry(profile, key).unwrap().get_password(),
            Err(keyring::Error::NoEntry)
        ));
        SystemVault.delete(profile, key).unwrap();
    }
}
