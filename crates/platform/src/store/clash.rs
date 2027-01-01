//! The editor and the dialable archive are independently sealed under a fresh
//! vault key. Viewing a profile never loads the larger, sensitive archive.
//! SQLite publishes both ciphertexts and their key reference in one commit.
use super::*;
use crate::envelope;
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use wire::{ClashCache, ClashCatalog, ClashState};
use zeroize::Zeroizing;

const MAX_PAYLOAD: usize = 4 * 1024 * 1024;

pub(super) struct StagedCredential {
    pub id: Uuid,
    pub credential: Option<Uuid>,
    pub policy: Option<StagedPolicy>,
}

pub(super) struct StagedPolicy {
    key: Uuid,
    editor: Vec<u8>,
    runtime: Option<Vec<u8>>,
}

fn source_id(profile: &Profile) -> Result<String> {
    profile
        .clash_source()
        .map(|id| id.to_string())
        .ok_or(Fault::InvalidProfile)
}

fn aad(id: Uuid, source: &str, key: Uuid) -> aead::Aad<String> {
    aead::Aad::from(format!("PagaLink/clash-editor/v1/{id}/{source}/{key}"))
}

fn runtime_aad(id: Uuid, source: &str, key: Uuid) -> aead::Aad<String> {
    aead::Aad::from(format!("PagaLink/clash-runtime/v1/{id}/{source}/{key}"))
}

fn valid(state: &ClashState) -> bool {
    state.valid()
        && state.catalog.is_some()
        && state.warning.is_none()
        && state.groups.iter().all(|g| g.selected.is_some())
}

fn encode(
    id: Uuid,
    source: &str,
    key_id: Uuid,
    state: &ClashState,
    cache: Option<&ClashCache>,
) -> Result<(Secret, StagedPolicy)> {
    if !valid(state) {
        return Err(Fault::SubscriptionInvalid);
    }
    // The IPC 25 state deliberately skips the IPC 27 catalog. Preserve both.
    let json =
        Zeroizing::new(serde_json::to_vec(&(state, &state.catalog)).map_err(|_| Fault::Storage)?);
    let mut key = Zeroizing::new([0u8; 32]);
    SystemRandom::new()
        .fill(key.as_mut())
        .map_err(|_| Fault::Vault)?;
    let cipher = envelope::cipher(key.as_ref())?;
    let bytes = envelope::seal(&cipher, aad(id, source, key_id), &json)?;
    if bytes.len() > MAX_PAYLOAD {
        return Err(Fault::SubscriptionInvalid);
    }
    let runtime = cache
        .map(|data| envelope::seal(&cipher, runtime_aad(id, source, key_id), data.encoded()))
        .transpose()?;
    Ok((
        Secret::new(STANDARD.encode(key.as_ref())),
        StagedPolicy {
            key: key_id,
            editor: bytes,
            runtime,
        },
    ))
}

impl Store {
    /// Reopen read-only on a blocking thread for every connection, including
    /// retries. No plaintext cache or SQLite handle is retained by the engine.
    pub fn clash_cache_reader(
        &self,
    ) -> Result<impl Fn(&Profile) -> Result<ClashCache> + Send + Sync + 'static> {
        let path = self.db.path().ok_or(Fault::Storage)?.to_owned();
        let passwords = self.passwords();
        Ok(move |profile: &Profile| {
            let id = profile.id;
            let source = profile.clash_source().ok_or(Fault::InvalidProfile)?;
            let link = *passwords
                .refs
                .read()
                .unwrap()
                .get(&id)
                .ok_or(Fault::Reauthenticate)?;
            let db = Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(store_error)?;
            db.pragma_update(None, "trusted_schema", false)
                .map_err(store_error)?;
            let (credential, payload) = db.query_row(
                "SELECT p.credential,c.payload FROM clash_policies p JOIN clash_runtime c ON c.id=p.id WHERE p.id=?1 AND length(c.payload)<=?2",
                params![id.to_string(), (ClashCache::MAX + aead::NONCE_LEN + aead::AES_256_GCM.tag_len()) as i64],
                |row| Ok((row.get::<_,String>(0)?, row.get::<_,Vec<u8>>(1)?))
            ).optional().map_err(store_error)?.ok_or(Fault::ClashCacheMissing)?;
            drop(db);
            let key_id = Uuid::parse_str(&credential).map_err(|_| Fault::Storage)?;
            let secret = passwords.vault.read(id, key_id)?;
            let key = Zeroizing::new(STANDARD.decode(secret.expose()).map_err(|_| Fault::Vault)?);
            let plain = envelope::open(
                &envelope::cipher(&key)?,
                runtime_aad(id, &source.to_string(), key_id),
                &payload,
            )
            .map_err(|_| Fault::ClashCacheMissing)?;
            let cache = ClashCache::decode(plain)?;
            if cache.source() != source || passwords.refs.read().unwrap().get(&id) != Some(&link) {
                return Err(Fault::Stale);
            }
            Ok(cache)
        })
    }

    /// A refresh rotates the policy key even when the subscription URL is
    /// unchanged. A saved editor must still refer to this same generation.
    pub fn clash_cache_revision(&self, id: Uuid) -> Result<Option<Uuid>> {
        self.db
            .query_row(
                "SELECT p.credential FROM clash_runtime c JOIN clash_policies p ON p.id=c.id WHERE c.id=?1",
                [id.to_string()],
                |row| row.get::<_,String>(0),
            )
            .optional().map_err(store_error)?
            .map(|key| Uuid::parse_str(&key).map_err(|_|Fault::Storage)).transpose()
    }

    pub fn invalidate_clash_cache(&mut self, id: Uuid) -> Result<()> {
        self.db
            .execute("DELETE FROM clash_runtime WHERE id=?1", [id.to_string()])
            .map_err(store_error)?;
        Ok(())
    }

    /// Fetch the bounded ciphertext on the store owner. Do the vault read and
    /// decryption on a blocking worker when viewing or editing this VPN.
    pub fn read_clash_policy(
        &self,
        profile: &Profile,
    ) -> Result<impl FnOnce() -> Result<Option<ClashState>> + Send + 'static> {
        let source = source_id(profile)?;
        let id = profile.id;
        let link = self.password_key(id).ok_or(Fault::Reauthenticate)?;
        let stored = self
            .db
            .query_row(
                "SELECT credential,payload FROM clash_policies WHERE id=?1",
                [id.to_string()],
                |row| {
                    if row.get_ref(1)?.as_blob()?.len() > MAX_PAYLOAD {
                        return Err(rusqlite::Error::InvalidQuery);
                    }
                    Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
                },
            )
            .optional()
            .map_err(store_error)?;
        let passwords = self.passwords();
        Ok(move || {
            let Some((credential, payload)) = stored else {
                return Ok(None);
            };
            let key_id = Uuid::parse_str(&credential).map_err(|_| Fault::Storage)?;
            let secret = passwords.vault.read(id, key_id)?;
            let key = Zeroizing::new(STANDARD.decode(secret.expose()).map_err(|_| Fault::Vault)?);
            let plain =
                envelope::open(&envelope::cipher(&key)?, aad(id, &source, key_id), &payload)?;
            let (mut state, catalog): (ClashState, ClashCatalog) =
                serde_json::from_slice(&plain).map_err(|_| Fault::Storage)?;
            state.catalog = Some(Arc::new(catalog));
            if !valid(&state) {
                return Err(Fault::Storage);
            }
            if passwords.refs.read().unwrap().get(&id) != Some(&link) {
                return Err(Fault::Stale);
            }
            Ok(Some(state))
        })
    }

    /// An explicit refresh of the saved URL keeps the original link identity.
    pub fn save_clash_policy(
        &mut self,
        next: &Arc<Settings>,
        id: Uuid,
        link: Option<&Secret>,
        state: &ClashState,
    ) -> Result<()> {
        self.write_mihomo(next, id, link, Some(state), None)
    }

    pub fn save_clash_cache(
        &mut self,
        next: &Arc<Settings>,
        id: Uuid,
        link: Option<&Secret>,
        state: &ClashState,
        cache: &ClashCache,
    ) -> Result<()> {
        self.write_mihomo(next, id, link, Some(state), Some(cache))
    }

    pub(super) fn write_mihomo(
        &mut self,
        next: &Arc<Settings>,
        id: Uuid,
        link: Option<&Secret>,
        state: Option<&ClashState>,
        cache: Option<&ClashCache>,
    ) -> Result<()> {
        let profile = next
            .profiles
            .iter()
            .find(|p| p.id == id)
            .ok_or(Fault::InvalidProfile)?;
        profile.validate()?;
        if profile.protocol != Protocol::Mihomo {
            return Err(Fault::InvalidProfile);
        }
        if let Some(link) = link {
            if profile.address()? != subscription_origin(link.expose())? {
                return Err(Fault::InvalidProfile);
            }
        } else if state.is_none() || !self.passwords.has(id) {
            return Err(Fault::Reauthenticate);
        }
        let policy = if let Some(state) = state {
            if let Some(cache) = cache
                && (profile.clash_source() != Some(cache.source())
                    || cache.editor_state(state)? != *state)
            {
                return Err(Fault::Stale);
            }
            let slot = Uuid::new_v4();
            let (key, payload) = encode(id, &source_id(profile)?, slot, state, cache)?;
            Some((slot, key, payload))
        } else {
            None
        };
        let mut writes = Vec::new();
        let link_key = link.map(|value| {
            let key = Uuid::new_v4();
            writes.push((id, key, value));
            key
        });
        if let Some((slot, key, _)) = &policy {
            writes.push((id, *slot, key));
        }
        self.stage_secrets(&writes)?;
        self.publish_credentials(
            next,
            vec![StagedCredential {
                id,
                credential: link_key,
                policy: policy.map(|(_, _, data)| data),
            }],
        )
    }

    /// Only new profiles may receive credentials. Never accept a vault slot,
    /// session, pre-auth key, relay token or executable cache from a file.
    pub fn save_import(
        &mut self,
        next: &Arc<Settings>,
        credentials: &HashMap<Uuid, Secret>,
    ) -> Result<()> {
        if credentials.is_empty() {
            return self.save_shared(next);
        }
        let old = self.load()?;
        let mut writes = Vec::with_capacity(credentials.len());
        let mut staged = Vec::with_capacity(credentials.len());
        for (&id, value) in credentials {
            let profile = next
                .profiles
                .iter()
                .find(|p| p.id == id)
                .ok_or(Fault::InvalidProfile)?;
            if old.profiles.iter().any(|p| p.id == id) {
                return Err(Fault::InvalidProfile);
            }
            crate::backup::validate_credential(profile, value)?;
            let key = Uuid::new_v4();
            writes.push((id, key, value));
            staged.push(StagedCredential {
                id,
                credential: Some(key),
                policy: None,
            });
        }
        self.stage_secrets(&writes)?;
        self.publish_credentials(next, staged)
    }

    fn stage_secrets(&mut self, writes: &[(Uuid, Uuid, &Secret)]) -> Result<()> {
        let tx = self.db.transaction().map_err(store_error)?;
        for &(id, key, _) in writes {
            Self::retire(&tx, id, key)?;
        }
        tx.commit().map_err(store_error)?;
        for &(id, key, value) in writes {
            if let Err(err) = self.passwords.vault.write(id, key, value) {
                self.retry_cleanup();
                return Err(err);
            }
        }
        Ok(())
    }

    fn publish_credentials(
        &mut self,
        next: &Arc<Settings>,
        staged: Vec<StagedCredential>,
    ) -> Result<()> {
        let saved = self.save_settings(next, None, Arc::downgrade(next), staged);
        if saved.is_err() {
            self.retry_cleanup();
        }
        saved
    }

    pub(super) fn policy_key(db: &Connection, id: Uuid) -> Result<Option<Uuid>> {
        db.query_row(
            "SELECT credential FROM clash_policies WHERE id=?1",
            [id.to_string()],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(store_error)?
        .map(|s| Uuid::parse_str(&s).map_err(|_| Fault::Storage))
        .transpose()
    }

    pub(super) fn retire_policy(tx: &rusqlite::Transaction<'_>, id: Uuid) -> Result<()> {
        if let Some(key) = Self::policy_key(tx, id)? {
            Self::retire(tx, id, key)?;
            tx.execute("DELETE FROM clash_policies WHERE id=?1", [id.to_string()])
                .map_err(store_error)?;
        }
        Ok(())
    }

    pub(super) fn publish_policy(
        tx: &rusqlite::Transaction<'_>,
        id: Uuid,
        policy: StagedPolicy,
    ) -> Result<()> {
        Self::retire_policy(tx, id)?;
        tx.execute(
            "INSERT INTO clash_policies(id,credential,payload) VALUES(?1,?2,?3)",
            params![id.to_string(), policy.key.to_string(), policy.editor],
        )
        .map_err(store_error)?;
        if let Some(cache) = policy.runtime {
            tx.execute(
                "INSERT INTO clash_runtime(id,payload) VALUES(?1,?2)",
                params![id.to_string(), cache],
            )
            .map_err(store_error)?;
        }
        Self::unretire(tx, id, policy.key)
    }

    pub(super) fn unretire(tx: &rusqlite::Transaction<'_>, id: Uuid, key: Uuid) -> Result<()> {
        if tx
            .execute(
                "DELETE FROM retired_credentials WHERE id=?1 AND credential=?2",
                params![id.to_string(), key.to_string()],
            )
            .map_err(store_error)?
            != 1
        {
            return Err(Fault::Storage);
        }
        Ok(())
    }
}
