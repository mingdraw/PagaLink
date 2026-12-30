//! One Keychain unlock for this local database. Only the random wrapping key
//! lives past an operation, never a map of decrypted passwords or cookies.
use crate::{Vault, envelope, store::store_error};
use base64::{Engine, engine::general_purpose::STANDARD};
use pagalink_contracts::{Fault, Result, Secret, Uuid};
use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

type Key = Zeroizing<[u8; 32]>;

pub(crate) struct SharedVault {
    keychain: Arc<dyn Vault>,
    state: Mutex<State>,
}

struct State {
    db: Connection,
    key: Option<Key>,
    denied: Option<Instant>,
}

impl SharedVault {
    pub fn open(path: &Path, keychain: Arc<dyn Vault>) -> Result<Self> {
        let mut db = Connection::open(path).map_err(store_error)?;
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA secure_delete=ON;")
            .map_err(store_error)?;
        if !db
            .table_exists(None, "vault_metadata")
            .map_err(store_error)?
        {
            let tx = db.transaction().map_err(store_error)?;
            // Import references, never values, at startup. Old macOS ACLs are
            // consulted only when their owner actually needs the credential.
            tx.execute_batch("CREATE TABLE vault_metadata(singleton INTEGER PRIMARY KEY CHECK(singleton=1), key_id TEXT NOT NULL);
                CREATE TABLE sealed_credentials(profile TEXT NOT NULL, credential TEXT NOT NULL,
                    payload BLOB, legacy INTEGER NOT NULL CHECK(legacy IN (0,1)),
                    CHECK(legacy=1 OR payload IS NOT NULL), PRIMARY KEY(profile,credential));
                INSERT INTO sealed_credentials SELECT id,credential,NULL,1 FROM profiles WHERE credential IS NOT NULL;
                INSERT INTO sealed_credentials SELECT id,credential,NULL,1 FROM saved_sessions;
                INSERT INTO sealed_credentials SELECT id,credential,NULL,1 FROM clash_policies;").map_err(store_error)?;
            if tx
                .table_exists(None, "retired_credentials")
                .map_err(store_error)?
            {
                tx.execute_batch("INSERT OR IGNORE INTO sealed_credentials SELECT id,credential,NULL,1 FROM retired_credentials;").map_err(store_error)?;
            }
            // Earlier builds interpret every reference as an independent
            // Keychain item and cannot safely edit an envelope-backed store.
            let version = tx
                .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .map_err(store_error)?;
            tx.pragma_update(
                None,
                "user_version",
                version.max(if cfg!(target_os = "macos") {
                    crate::store::TERMINAL_VERSION
                } else {
                    crate::store::WRAPPED_VERSION
                }),
            )
            .map_err(store_error)?;
            tx.commit().map_err(store_error)?;
        }
        // Drop unreachable envelopes left by a crash between sealing a new
        // credential and committing its reference. Never drop a legacy item.
        db.execute_batch("DELETE FROM sealed_credentials WHERE legacy=0 AND
            NOT EXISTS (SELECT 1 FROM profiles WHERE id=profile AND profiles.credential=sealed_credentials.credential) AND
            NOT EXISTS (SELECT 1 FROM saved_sessions WHERE id=profile AND saved_sessions.credential=sealed_credentials.credential) AND
            NOT EXISTS (SELECT 1 FROM clash_policies WHERE id=profile AND clash_policies.credential=sealed_credentials.credential);").map_err(store_error)?;
        Ok(Self {
            keychain,
            state: Mutex::new(State {
                db,
                key: None,
                denied: None,
            }),
        })
    }

    fn unlock(&self, state: &mut State, create: bool) -> Result<Key> {
        let key_id: Option<String> = state
            .db
            .query_row(
                "SELECT key_id FROM vault_metadata WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(store_error)?;
        let mut key = Zeroizing::new([0_u8; 32]);
        if let Some(id) = key_id {
            let id = Uuid::parse_str(&id).map_err(|_| Fault::Vault)?;
            let stored = self
                .keychain
                .read(Uuid::nil(), id)
                .map_err(|_| Fault::Vault)?;
            let decoded =
                Zeroizing::new(STANDARD.decode(stored.expose()).map_err(|_| Fault::Vault)?);
            if decoded.len() != key.len() {
                return Err(Fault::Vault);
            }
            key.copy_from_slice(&decoded);
        } else {
            if !create
                || state
                    .db
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM sealed_credentials WHERE payload IS NOT NULL)",
                        [],
                        |r| r.get::<_, bool>(0),
                    )
                    .map_err(store_error)?
            {
                return Err(Fault::Vault);
            }
            SystemRandom::new()
                .fill(key.as_mut())
                .map_err(|_| Fault::Vault)?;
            let id = Uuid::new_v4();
            self.keychain
                .write(Uuid::nil(), id, &Secret::new(STANDARD.encode(key.as_ref())))?;
            if state
                .db
                .execute("INSERT INTO vault_metadata VALUES(1,?1)", [id.to_string()])
                .is_err()
            {
                let _ = self.keychain.delete(Uuid::nil(), id);
                return Err(Fault::Storage);
            }
        }
        Ok(key)
    }

    fn cipher(&self, state: &mut State, create: bool) -> Result<aead::LessSafeKey> {
        if state.key.is_none() {
            // Concurrent auto-connects must not present another authorization
            // dialog as soon as the user cancels the first one.
            if state
                .denied
                .is_some_and(|at| at.elapsed() < Duration::from_secs(5))
            {
                return Err(Fault::Vault);
            }
            state.key = Some(
                self.unlock(state, create)
                    .inspect_err(|_| state.denied = Some(Instant::now()))?,
            );
            state.denied = None;
        }
        let key = state.key.as_deref().ok_or(Fault::Vault)?;
        envelope::cipher(key)
    }

    fn seal(
        &self,
        state: &mut State,
        profile: Uuid,
        credential: Uuid,
        value: &Secret,
    ) -> Result<Vec<u8>> {
        envelope::seal(
            &self.cipher(state, true)?,
            aad(profile, credential),
            value.expose().as_bytes(),
        )
    }
}

fn aad(profile: Uuid, credential: Uuid) -> aead::Aad<String> {
    aead::Aad::from(format!("PagaLink/v1/{profile}/{credential}"))
}

impl Vault for SharedVault {
    fn read(&self, profile: Uuid, credential: Uuid) -> Result<Secret> {
        if profile.is_nil() || credential.is_nil() {
            return Err(Fault::Vault);
        }
        let mut state = self.state.lock().map_err(|_| Fault::Vault)?;
        let args = [profile.to_string(), credential.to_string()];
        let (payload, legacy): (Option<Vec<u8>>, bool) = state
            .db
            .query_row(
                "SELECT payload,legacy FROM sealed_credentials WHERE profile=?1 AND credential=?2",
                params![args[0], args[1]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(store_error)?
            .ok_or(Fault::Reauthenticate)?;
        let value = if let Some(data) = payload {
            let plain = envelope::open(
                &self.cipher(&mut state, false)?,
                aad(profile, credential),
                &data,
            )?;
            Secret::new(std::str::from_utf8(&plain).map_err(|_| Fault::Vault)?)
        } else if legacy {
            let value = self.keychain.read(profile, credential)?;
            let data = self.seal(&mut state, profile, credential, &value)?;
            state
                .db
                .execute(
                    "UPDATE sealed_credentials SET payload=?3 WHERE profile=?1 AND credential=?2",
                    params![args[0], args[1], data],
                )
                .map_err(store_error)?;
            value
        } else {
            return Err(Fault::Vault);
        };
        if legacy && self.keychain.delete(profile, credential).is_ok() {
            state
                .db
                .execute(
                    "UPDATE sealed_credentials SET legacy=0 WHERE profile=?1 AND credential=?2",
                    params![args[0], args[1]],
                )
                .map_err(store_error)?;
        }
        Ok(value)
    }

    fn write(&self, profile: Uuid, credential: Uuid, value: &Secret) -> Result<()> {
        if profile.is_nil() || credential.is_nil() {
            return Err(Fault::Vault);
        }
        let mut state = self.state.lock().map_err(|_| Fault::Vault)?;
        let data = self.seal(&mut state, profile, credential, value)?;
        state
            .db
            .execute(
                "INSERT INTO sealed_credentials VALUES(?1,?2,?3,0)
            ON CONFLICT(profile,credential) DO UPDATE SET payload=excluded.payload",
                params![profile.to_string(), credential.to_string(), data],
            )
            .map_err(store_error)?;
        Ok(())
    }

    fn delete(&self, profile: Uuid, credential: Uuid) -> Result<()> {
        if profile.is_nil() || credential.is_nil() {
            return Err(Fault::Vault);
        }
        let state = self.state.lock().map_err(|_| Fault::Vault)?;
        let args = [profile.to_string(), credential.to_string()];
        let legacy: Option<bool> = state
            .db
            .query_row(
                "SELECT legacy FROM sealed_credentials WHERE profile=?1 AND credential=?2",
                params![args[0], args[1]],
                |r| r.get(0),
            )
            .optional()
            .map_err(store_error)?;
        if legacy == Some(true) {
            self.keychain.delete(profile, credential)?;
        }
        state
            .db
            .execute(
                "DELETE FROM sealed_credentials WHERE profile=?1 AND credential=?2",
                params![args[0], args[1]],
            )
            .map_err(store_error)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::HashMap,
        sync::atomic::{AtomicUsize, Ordering::SeqCst},
    };

    #[derive(Default)]
    struct Fake {
        items: Mutex<HashMap<(Uuid, Uuid), String>>,
        reads: AtomicUsize,
    }

    impl Vault for Fake {
        fn read(&self, id: Uuid, key: Uuid) -> Result<Secret> {
            self.reads.fetch_add(1, SeqCst);
            self.items
                .lock()
                .unwrap()
                .get(&(id, key))
                .cloned()
                .map(Secret::new)
                .ok_or(Fault::Reauthenticate)
        }
        fn write(&self, id: Uuid, key: Uuid, value: &Secret) -> Result<()> {
            self.items
                .lock()
                .unwrap()
                .insert((id, key), value.expose().into());
            Ok(())
        }
        fn delete(&self, id: Uuid, key: Uuid) -> Result<()> {
            self.items.lock().unwrap().remove(&(id, key));
            Ok(())
        }
    }

    fn fixture(path: &Path) -> Connection {
        let db = Connection::open(path).unwrap();
        db.execute_batch(
            "CREATE TABLE profiles(id TEXT PRIMARY KEY,credential TEXT);
            CREATE TABLE saved_sessions(id TEXT PRIMARY KEY,credential TEXT);
            CREATE TABLE clash_policies(id TEXT PRIMARY KEY,credential TEXT);",
        )
        .unwrap();
        db
    }

    #[test]
    fn restart_multiple_profiles_and_session_unlock_once() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let db = fixture(file.path());
        let os = Arc::new(Fake::default());
        let vault = SharedVault::open(file.path(), os.clone()).unwrap();
        let (a, b, first, second, cookie) = (
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        );
        for (id, key, value) in [
            (a, first, "first-secret"),
            (b, second, "second-secret"),
            (a, cookie, "initial-ticket"),
            (a, cookie, "latest-ticket"),
        ] {
            vault.write(id, key, &Secret::new(value)).unwrap();
        }
        for (id, key) in [(a, first), (b, second)] {
            db.execute(
                "INSERT INTO profiles VALUES(?1,?2)",
                [id.to_string(), key.to_string()],
            )
            .unwrap();
        }
        db.execute(
            "INSERT INTO saved_sessions VALUES(?1,?2)",
            [a.to_string(), cookie.to_string()],
        )
        .unwrap();
        drop(vault);
        let vault = SharedVault::open(file.path(), os.clone()).unwrap();
        assert_eq!(os.reads.load(SeqCst), 0);
        assert_eq!(os.items.lock().unwrap().len(), 1);
        std::thread::scope(|s| {
            for (id, key, value) in [
                (a, first, "first-secret"),
                (b, second, "second-secret"),
                (a, cookie, "latest-ticket"),
            ] {
                let v = &vault;
                s.spawn(move || assert_eq!(v.read(id, key).unwrap().expose(), value));
            }
        });
        assert_eq!(os.reads.load(SeqCst), 1);
        for value in ["first-secret", "second-secret", "latest-ticket"] {
            assert!(
                !std::fs::read(file.path())
                    .unwrap()
                    .windows(value.len())
                    .any(|part| part == value.as_bytes())
            );
        }
        db.execute("UPDATE sealed_credentials SET payload=(SELECT payload FROM sealed_credentials WHERE credential=?1) WHERE credential=?2", [cookie.to_string(),second.to_string()]).unwrap();
        assert!(matches!(vault.read(b, second), Err(Fault::Vault)));
        vault.delete(b, second).unwrap();
        assert_eq!(vault.read(a, first).unwrap().expose(), "first-secret");
        drop(vault);
        os.items.lock().unwrap().clear();
        let vault = SharedVault::open(file.path(), os.clone()).unwrap();
        assert!(matches!(vault.read(a, first), Err(Fault::Vault)));
        assert!(matches!(
            vault.write(a, cookie, &Secret::new("other")),
            Err(Fault::Vault)
        ));
        assert_eq!(os.reads.load(SeqCst), 2);
        assert!(os.items.lock().unwrap().is_empty());
    }

    #[test]
    fn injected_host_uses_wal_and_exclusive_ownership_and_only_exports_the_wrapping_key() {
        use pagalink_contracts::{Profile, Settings};
        let temp = tempfile::tempdir().unwrap();
        let os = Arc::new(Fake::default());
        let host = crate::PlatformHost {
            data_dir: temp.path().to_owned(),
            vault: os.clone(),
            network: Default::default(),
        };
        let mut store = host.open().unwrap();
        assert!(matches!(host.open(), Err(Fault::AlreadyRunning)));
        let mut p = Profile::demo(false);
        p.protocol = pagalink_contracts::Protocol::ATrust;
        p.gateway = "https://vpn.example.test".into();
        p.username = "local-test".into();
        let id = p.id;
        store
            .save(&Settings {
                profiles: vec![p],
                ..Default::default()
            })
            .unwrap();
        store.remember(id, &Secret::new("fixture-only")).unwrap();
        assert_eq!(os.items.lock().unwrap().len(), 1);
        assert!(
            os.items
                .lock()
                .unwrap()
                .keys()
                .all(|(profile, _)| profile.is_nil())
        );
        let db = Connection::open(temp.path().join("config.sqlite")).unwrap();
        let mode: String = db
            .query_one("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
        let version: i64 = db
            .query_one("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        // Only desktop v16 vaults migrate to the egress schema with no subscriptions.
        let expected = if cfg!(target_os = "macos") {
            crate::store::TERMINAL_VERSION
        } else if cfg!(any(target_os = "android", target_os = "ios")) {
            crate::store::WRAPPED_VERSION
        } else {
            crate::store::EGRESS_VERSION
        };
        assert_eq!(version, expected);
        drop(store);
        let mut reopened = host.open().unwrap();
        let passwords = reopened.passwords();
        assert_eq!(passwords.get(id).unwrap().expose(), "fixture-only");
        reopened.forget(id).unwrap();
        assert!(matches!(passwords.get(id), Err(Fault::Reauthenticate)));
    }

    #[test]
    fn legacy_value_moves_on_first_use() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let db = fixture(file.path());
        let os = Arc::new(Fake::default());
        let (id, key) = (Uuid::new_v4(), Uuid::new_v4());
        db.execute(
            "INSERT INTO profiles VALUES(?1,?2)",
            [id.to_string(), key.to_string()],
        )
        .unwrap();
        os.write(id, key, &Secret::new("before-upgrade")).unwrap();
        let vault = SharedVault::open(file.path(), os.clone()).unwrap();
        assert_eq!(os.reads.load(SeqCst), 0);
        assert_eq!(vault.read(id, key).unwrap().expose(), "before-upgrade");
        assert!(!os.items.lock().unwrap().contains_key(&(id, key)));
        drop(vault);
        let vault = SharedVault::open(file.path(), os.clone()).unwrap();
        assert_eq!(vault.read(id, key).unwrap().expose(), "before-upgrade");
        assert_eq!(os.reads.load(SeqCst), 2);
    }
}
