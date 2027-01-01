use crate::{Passwords, SystemVault, Vault};
mod clash;
mod egress;
use clash::StagedCredential;
use pagalink_contracts::*;
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
    sync::{Arc, RwLock, Weak},
};

const BASE_VERSION: i64 = 1;
const CERTIFICATE_VERSION: i64 = 2;
const SESSION_VERSION: i64 = 3;
const REALM_VERSION: i64 = 4;
const TUNNEL_VERSION: i64 = 5;
pub(crate) const TERMINAL_VERSION: i64 = 6;
const NODE_POLICY_VERSION: i64 = 7;
const IDLE_TARGET_VERSION: i64 = 8;
const PLUGIN_OPTIONS_VERSION: i64 = 9;
const MIHOMO_VERSION: i64 = 10;
const BINDINGS_VERSION: i64 = 12;
pub(crate) const WRAPPED_VERSION: i64 = 16;
pub(crate) const EGRESS_VERSION: i64 = 17;

// Keep the target in the profile's existing row, outside of the login
// profile sent to the session process. Older rows have no opt-in.
#[derive(serde::Serialize, serde::Deserialize)]
struct StoredProfile {
    #[serde(flatten)]
    profile: Profile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    idle_target: Option<IdleTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    clash_defaults: Option<wire::ClashDefaults>,
}

pub fn data_directory() -> Result<PathBuf> {
    directories::ProjectDirs::from("app", "PagaLink", "PagaLink")
        .map(|d| d.data_local_dir().to_path_buf())
        .ok_or(Fault::Storage)
}

fn private_file(path: &Path) -> Result<File> {
    if path.is_symlink() {
        return Err(Fault::Storage);
    }
    let mut options = OpenOptions::new();
    options.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path).map_err(|_| Fault::Storage)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| Fault::Storage)?;
    }
    Ok(file)
}
fn json<T: serde::Serialize>(v: &T) -> Result<String> {
    serde_json::to_string(v).map_err(|_| Fault::Storage)
}
fn rows<T: serde::de::DeserializeOwned>(db: &Connection, sql: &str) -> Result<Vec<T>> {
    let mut query = db.prepare(sql).map_err(store_error)?;
    query
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(store_error)?
        .map(|v| serde_json::from_str(&v.map_err(store_error)?).map_err(|_| Fault::Storage))
        .collect()
}
pub(crate) fn store_error(_: rusqlite::Error) -> Fault {
    Fault::Storage
}

fn credential_rows(db: &Connection, sql: &str) -> Result<Vec<(String, String)>> {
    db.prepare(sql)
        .map_err(store_error)?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .map_err(store_error)?
        .collect::<rusqlite::Result<_>>()
        .map_err(store_error)
}

// No second copy of the rules. A new desktop draft cannot mutate the
// committed snapshot through this reference (Arc::make_mut detaches it).
#[derive(Default)]
struct SavedSettings {
    config: Weak<Settings>,
    changes: u64,
    data_version: i64,
}

pub struct Store {
    db: Connection,
    saved: SavedSettings,
    passwords: Passwords,
    sessions: Passwords,
    cleanup_pending: bool,
    _instance: File,
}
impl Store {
    pub fn open(dir: &Path) -> Result<Self> {
        Self::with_wrapping_key(dir, Arc::new(SystemVault))
    }
    /// The OS vault only sees the per-database wrapping key (and legacy keys
    /// during migration). Passwords and session envelopes remain independent.
    pub fn with_wrapping_key(dir: &Path, vault: Arc<dyn Vault>) -> Result<Self> {
        Self::open_using(dir, |path| {
            Ok(Arc::new(crate::sealed::SharedVault::open(path, vault)?))
        })
    }
    pub fn with_vault(dir: &Path, vault: Arc<dyn Vault>) -> Result<Self> {
        Self::open_using(dir, |_| Ok(vault))
    }
    fn open_using(
        dir: &Path,
        create: impl FnOnce(&Path) -> Result<Arc<dyn Vault>>,
    ) -> Result<Self> {
        if dir.is_symlink() {
            return Err(Fault::Storage);
        }
        if !dir.exists() {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(dir).map_err(|_| Fault::Storage)?;
        }
        let lock = private_file(&dir.join("instance.lock"))?;
        lock.try_lock().map_err(|err| match err {
            fs::TryLockError::WouldBlock => Fault::AlreadyRunning,
            _ => Fault::Storage,
        })?;
        let path = dir.join("config.sqlite");
        drop(private_file(&path)?);
        let mut db = Connection::open(&path).map_err(store_error)?;
        migrate(&mut db)?;
        let journal: String = db
            .query_one("PRAGMA journal_mode=WAL", [], |row| row.get(0))
            .map_err(store_error)?;
        if !journal.eq_ignore_ascii_case("wal") {
            return Err(Fault::Storage);
        }
        let vault = create(&path)?;
        let references = |sql: &str| -> Result<Passwords> {
            let mut refs = HashMap::new();
            for (id, key) in credential_rows(&db, sql)? {
                refs.insert(
                    Uuid::parse_str(&id).map_err(|_| Fault::Storage)?,
                    Uuid::parse_str(&key).map_err(|_| Fault::Storage)?,
                );
            }
            Ok(Passwords {
                refs: Arc::new(RwLock::new(refs)),
                vault: vault.clone(),
            })
        };
        let mut store = Self {
            passwords: references(
                "SELECT id,credential FROM profiles WHERE credential IS NOT NULL",
            )?,
            sessions: references("SELECT id,credential FROM saved_sessions")?,
            db,
            saved: SavedSettings::default(),
            cleanup_pending: false,
            _instance: lock,
        };
        store.migrate_egress()?;
        store.retry_cleanup();
        Ok(store)
    }
    pub fn passwords(&self) -> Passwords {
        self.passwords.clone()
    }
    pub fn sessions(&self) -> Passwords {
        self.sessions.clone()
    }
    pub fn cleanup_pending(&self) -> bool {
        self.cleanup_pending
    }

    // A vault cannot participate in a SQLite rollback. Atomically detach
    // old references and journal only their random IDs, then delete the
    // corresponding secrets after commit. Deletion is idempotent on restart.
    fn retire(tx: &rusqlite::Transaction<'_>, id: Uuid, key: Uuid) -> Result<()> {
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS retired_credentials(
            id TEXT NOT NULL, credential TEXT PRIMARY KEY NOT NULL);",
        )
        .map_err(store_error)?;
        tx.execute(
            "INSERT INTO retired_credentials(id,credential) VALUES(?1,?2)",
            params![id.to_string(), key.to_string()],
        )
        .map_err(store_error)?;
        Ok(())
    }

    fn retry_cleanup(&mut self) {
        self.cleanup_pending = self.clean_retired().is_err();
    }

    fn clean_retired(&self) -> Result<()> {
        if !self
            .db
            .table_exists(None, "retired_credentials")
            .map_err(store_error)?
        {
            return Ok(());
        }
        let pending = credential_rows(&self.db, "SELECT id,credential FROM retired_credentials")?;
        let mut blocked = false;
        for (id, key) in pending {
            let profile = Uuid::parse_str(&id).map_err(|_| Fault::Storage)?;
            let credential = Uuid::parse_str(&key).map_err(|_| Fault::Storage)?;
            if self.password_key(profile) == Some(credential)
                || Self::session_key(&self.db, profile)? == Some(credential)
                || Self::policy_key(&self.db, profile)? == Some(credential)
            {
                return Err(Fault::Storage);
            }
            if self.passwords.vault.delete(profile, credential).is_err() {
                blocked = true;
                continue;
            }
            self.db
                .execute(
                    "DELETE FROM retired_credentials WHERE id=?1 AND credential=?2",
                    params![id, key],
                )
                .map_err(store_error)?;
        }
        if blocked { Err(Fault::Vault) } else { Ok(()) }
    }
    // This desktop preference is independent of connection revisions. Changing
    // it must not invalidate a login, rebind a port or rewrite VPN settings.
    pub fn check_updates_on_startup(&self) -> Result<bool> {
        self.db
            .query_row(
                "SELECT check_updates FROM preferences WHERE id=1",
                [],
                |r| r.get(0),
            )
            .map_err(store_error)
    }
    pub fn set_check_updates_on_startup(&self, enabled: bool) -> Result<()> {
        match self
            .db
            .execute(
                "UPDATE preferences SET check_updates=?1 WHERE id=1",
                [enabled],
            )
            .map_err(store_error)?
        {
            1 => Ok(()),
            _ => Err(Fault::Storage),
        }
    }
    pub fn load(&self) -> Result<Settings> {
        Self::read_settings(&self.db)
    }
    pub fn load_shared(&mut self) -> Result<Arc<Settings>> {
        let tx = self.db.transaction().map_err(store_error)?;
        let config = Arc::new(Self::read_settings(&tx)?);
        let data_version = tx
            .pragma_query_value(None, "data_version", |r| r.get(0))
            .map_err(store_error)?;
        tx.commit().map_err(store_error)?;
        self.saved = SavedSettings {
            config: Arc::downgrade(&config),
            changes: self.db.total_changes(),
            data_version,
        };
        Ok(config)
    }
    fn read_settings(db: &Connection) -> Result<Settings> {
        let mut profiles = Vec::new();
        let mut idle_targets = HashMap::new();
        let mut clash_defaults = HashMap::new();
        for row in rows::<StoredProfile>(db, "SELECT value FROM profiles ORDER BY position")? {
            if let Some(defaults) = row.clash_defaults {
                if row.profile.protocol != Protocol::Mihomo
                    || !defaults.valid()
                    || defaults.is_empty()
                {
                    return Err(Fault::Storage);
                }
                clash_defaults.insert(row.profile.id, defaults);
            }
            if let Some(idle) = row.idle_target {
                if !idle.target.valid_idle_target(&row.profile) {
                    return Err(Fault::Storage);
                }
                idle_targets.insert(row.profile.id, idle);
            }
            profiles.push(row.profile);
        }
        let entries = rows(db, "SELECT value FROM entries ORDER BY rowid")?;
        let rules = rows(db, "SELECT value FROM rules ORDER BY rowid")?;
        let (appearance, forbid_forward, tunnel_enabled, tunnel_all, show_egress, limit): (
            String,
            bool,
            bool,
            bool,
            bool,
            u16,
        ) = db
            .query_row(
                "SELECT appearance,forbid_forward,tunnel_enabled,tunnel_all,show_egress,vpn_flow_limit FROM preferences WHERE id=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .map_err(store_error)?;
        let appearance = Appearance::parse(&appearance).ok_or(Fault::Storage)?;
        let egress = Self::read_egress(db)?;
        egress.validate(&profiles).map_err(|_| Fault::Storage)?;
        Ok(Settings {
            egress,
            profiles,
            idle_targets,
            clash_defaults,
            entries,
            rules,
            appearance,
            forbid_forward,
            tunnel_enabled,
            tunnel_all,
            show_egress,
            vpn_flow_limit: std::num::NonZeroU16::new(limit).ok_or(Fault::Storage)?,
        })
    }
    /// End a desktop tunnel lease without touching routing mode, saved
    /// credentials or entries filtered out of the current view.
    pub fn disable_tunnel(&self) -> Result<()> {
        self.db
            .execute(
                "UPDATE preferences SET tunnel_enabled=0 WHERE id=1 AND tunnel_enabled<>0",
                [],
            )
            .map_err(store_error)?;
        Ok(())
    }
    /// Launch-time collisions must not rewrite the rest of the database,
    /// including entries filtered out of the production view.
    pub fn save_unified_port(&self, entry: &Entry, old: u16) -> Result<()> {
        if entry.kind.profile().is_some() || entry.port == 0 {
            return Err(Fault::InvalidProfile);
        }
        let changed = self.db.execute(
            "UPDATE entries SET port=?1,value=?2 WHERE id=?3 AND profile_id IS NULL AND port=?4",
            params![entry.port, json(entry)?, entry.id.to_string(), old],
        ).map_err(store_error)?;
        if changed == 1 {
            Ok(())
        } else {
            Err(Fault::Stale)
        }
    }
    /// Move to the target's slot, shifting intervening rows without rewriting
    /// profile data, references to credentials or the rest of the settings.
    pub fn move_profile(&mut self, profile: Uuid, target: Uuid) -> Result<()> {
        let tx = self.db.transaction().map_err(store_error)?;
        let position = |id: Uuid| {
            tx.query_row(
                "SELECT position FROM profiles WHERE id=?1",
                [id.to_string()],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .map_err(store_error)?
            .ok_or(Fault::Stale)
        };
        let from = position(profile)?;
        let to = position(target)?;
        if from != to {
            let shift = if from < to { -1 } else { 1 };
            tx.execute(
                "UPDATE profiles SET position=CASE WHEN id=?1 THEN ?2 ELSE position+?3 END
                 WHERE position BETWEEN ?4 AND ?5",
                params![profile.to_string(), to, shift, from.min(to), from.max(to)],
            )
            .map_err(store_error)?;
        }
        tx.commit().map_err(store_error)
    }
    /// Trust changes also require the user to provide the password again.
    pub fn save(&mut self, next: &Settings) -> Result<()> {
        self.save_settings(next, None, Weak::new(), vec![])
    }
    /// Share a successfully committed snapshot while the desktop holds it.
    pub fn save_shared(&mut self, next: &Arc<Settings>) -> Result<()> {
        self.save_settings(next, None, Arc::downgrade(next), vec![])
    }
    /// Journal a fresh vault slot before writing a subscription. The
    /// settings transaction publishes it and retires the previous slot together.
    /// On error or process exit cleanup can only delete the unpublished slot.
    pub fn save_subscription(
        &mut self,
        next: &Arc<Settings>,
        id: Uuid,
        link: &Secret,
    ) -> Result<()> {
        self.write_mihomo(next, id, Some(link), None, None)
    }
    /// Only the certificate approved in the current login may retain its
    /// password. Ordinary profile edits and pin changes still revoke it.
    pub fn save_confirmed_certificate(&mut self, next: &Settings, id: Uuid) -> Result<()> {
        self.save_settings(next, Some(id), Weak::new(), vec![])
    }
    fn insert_rule(tx: &rusqlite::Transaction<'_>, rule: &Rule) -> Result<()> {
        tx.execute(
            "INSERT INTO rules(id,profile_id,value) VALUES(?1,?2,?3)",
            params![rule.id.to_string(), rule.profile.to_string(), json(rule)?],
        )
        .map_err(store_error)?;
        Ok(())
    }

    // Compare against the persisted rows, not a possibly filtered desktop view.
    // Keep the rowid order: the editor appends a replacement even for a tie.
    fn try_edit_rows(
        tx: &rusqlite::Transaction<'_>,
        old: &Settings,
        next: &Settings,
    ) -> Result<bool> {
        if old.profiles != next.profiles
            || old.idle_targets != next.idle_targets
            || old.clash_defaults != next.clash_defaults
            || old.entries != next.entries
        {
            return Ok(false);
        }
        if old.rules == next.rules {
            return Ok(true);
        }
        let Some(edit) = PreferenceEdit::between(&old.rules, &next.rules) else {
            return Ok(false);
        };
        if let Some(rule) = edit.removed {
            let deleted = tx
                .execute(
                    "DELETE FROM rules WHERE id=?1 AND profile_id=?2",
                    params![rule.id.to_string(), rule.profile.to_string()],
                )
                .map_err(store_error)?;
            if deleted != 1 {
                return Err(Fault::Stale);
            }
        }
        if let Some(rule) = edit.appended {
            Self::insert_rule(tx, rule)?;
        }
        Ok(true)
    }

    fn save_settings(
        &mut self,
        next: &Settings,
        confirmed: Option<Uuid>,
        shared: Weak<Settings>,
        staged: Vec<StagedCredential>,
    ) -> Result<()> {
        next.validate_idle_targets()?;
        next.validate_clash_defaults()?;
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(store_error)?;
        let data_version: i64 = tx
            .pragma_query_value(None, "data_version", |r| r.get(0))
            .map_err(store_error)?;
        let current_version = tx
            .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .map_err(store_error)?;
        if current_version > EGRESS_VERSION {
            return Err(Fault::NewerDatabase);
        }
        // total_changes covers writes through this connection; data_version
        // covers other connections, including the platform vault.
        let previous = if self.saved.changes == tx.total_changes()
            && let Some(config) = self.saved.config.upgrade()
        {
            if data_version != self.saved.data_version && Self::read_settings(&tx)? != *config {
                return Err(Fault::Stale);
            }
            config
        } else {
            Arc::new(Self::read_settings(&tx)?)
        };
        next.egress.validate_growth(&previous.egress)?;
        let credentials: Vec<_> = staged
            .iter()
            .filter_map(|s| s.credential.map(|key| (s.id, key)))
            .collect();
        for &(id, _) in &credentials {
            if previous
                .profiles
                .iter()
                .any(|old| old.id == id && next.profiles.iter().any(|p| p.same_identity(old)))
            {
                return Err(Fault::Stale);
            }
        }
        if let Some(id) = confirmed {
            let old = previous
                .profiles
                .iter()
                .find(|p| p.id == id)
                .ok_or(Fault::Stale)?;
            let current = next
                .profiles
                .iter()
                .find(|p| p.id == id)
                .ok_or(Fault::Stale)?;
            let approved = current
                .certificate
                .as_ref()
                .ok_or(Fault::Stale)?
                .confirmed_profile(old)?;
            if approved != *current {
                return Err(Fault::Stale);
            }
        }
        // A login change also revokes the session. Disabling automatic login
        // alone leaves the password intact.
        let passwords = self.passwords.refs.read().unwrap();
        let mut retired = HashSet::new();
        let mut expired = Vec::new();
        for old in &previous.profiles {
            let mut matching = next
                .profiles
                .iter()
                .filter(|p| p.same_login(old))
                .peekable();
            let keep_password = confirmed == Some(old.id) || matching.peek().is_some();
            if !matching.any(|p| p.auto_connect) {
                Self::retire_session(&tx, old.id)?;
                let retire_password = !keep_password && retired.insert(old.id);
                expired.push((old.id, retire_password));
            }
        }
        for &id in &retired {
            Self::retire_policy(&tx, id)?;
        }
        for StagedCredential {
            id,
            credential,
            policy,
        } in staged
        {
            let Some(policy) = policy else { continue };
            if credential.is_none()
                && (retired.contains(&id)
                    || !passwords.contains_key(&id)
                    || !previous
                        .profiles
                        .iter()
                        .any(|old| old.id == id && next.profiles.iter().any(|p| p.same_login(old))))
            {
                return Err(Fault::Stale);
            }
            Self::publish_policy(&tx, id, policy)?;
        }
        // Prevent older versions from silently dropping security-sensitive options.
        let version = if current_version == EGRESS_VERSION
            || next.egress != EgressConfig::default()
            || next.profiles.iter().any(|p| p.protocol.is_egress())
        {
            if current_version != EGRESS_VERSION || previous.egress != next.egress {
                Self::write_egress(&tx, &next.egress)?;
            }
            EGRESS_VERSION
        } else if current_version == WRAPPED_VERSION {
            WRAPPED_VERSION
        } else if !next.clash_defaults.is_empty()
            || next
                .entries
                .iter()
                .any(|e| matches!(&e.kind, EntryKind::Forward {target, ..} if target.is_ipv6()))
            || next.rules.iter().any(|r| {
                r.kind == RuleKind::SupplementalBinding
                    || matches!(r.pattern, Pattern::Network6(_))
                    || (r.kind == RuleKind::Explicit && r.pattern.is_ip())
            })
        {
            BINDINGS_VERSION
        } else if next.profiles.iter().any(|p| {
            !p.protocol.is_demo() && !matches!(p.protocol, Protocol::ATrust | Protocol::EasyConnect)
        }) {
            PLUGIN_OPTIONS_VERSION
        } else if !next.idle_targets.is_empty() {
            IDLE_TARGET_VERSION
        } else if next.profiles.iter().any(|p| p.skip_node_certificate_check) {
            NODE_POLICY_VERSION
        } else if tx
            .table_exists(None, "vault_metadata")
            .map_err(store_error)?
            || next.profiles.iter().any(|p| p.device_id.is_some())
        {
            TERMINAL_VERSION
        } else if next.tunnel_enabled || next.tunnel_all {
            TUNNEL_VERSION
        } else if next.profiles.iter().any(|p| p.realm_selected) {
            REALM_VERSION
        } else if next.profiles.iter().any(|p| p.auto_connect)
            || next
                .rules
                .iter()
                .any(|r| !matches!(r.kind, RuleKind::Explicit | RuleKind::Confirmed))
        {
            SESSION_VERSION
        } else if next.profiles.iter().any(|p| p.certificate.is_some()) {
            CERTIFICATE_VERSION
        } else {
            BASE_VERSION
        };
        tx.pragma_update(None, "user_version", version)
            .map_err(store_error)?;
        for p in &next.profiles {
            p.validate()?;
        }
        if confirmed.is_some() || !retired.is_empty() || !Self::try_edit_rows(&tx, &previous, next)?
        {
            tx.execute_batch("DELETE FROM rules; DELETE FROM entries; DELETE FROM profiles;")
                .map_err(store_error)?;
            for (i, p) in next.profiles.iter().enumerate() {
                tx.execute(
                    "INSERT INTO profiles(id,position,value,credential) VALUES(?1,?2,?3,?4)",
                    params![
                        p.id.to_string(),
                        i as i64,
                        json(&StoredProfile {
                            profile: p.clone(),
                            idle_target: next.idle_targets.get(&p.id).cloned(),
                            clash_defaults: next.clash_defaults.get(&p.id).cloned(),
                        })?,
                        passwords
                            .get(&p.id)
                            .filter(|_| !retired.contains(&p.id))
                            .map(Uuid::to_string)
                    ],
                )
                .map_err(store_error)?;
            }
            for e in &next.entries {
                tx.execute(
                    "INSERT INTO entries(id,profile_id,port,value) VALUES(?1,?2,?3,?4)",
                    params![
                        e.id.to_string(),
                        e.kind.profile().map(|v| v.to_string()),
                        e.port,
                        json(e)?
                    ],
                )
                .map_err(|_| Fault::PortInUse)?;
            }
            for r in &next.rules {
                Self::insert_rule(&tx, r)?;
            }
        }
        tx.execute(
            "UPDATE preferences SET dark=?1,forbid_forward=?2,tunnel_enabled=?3,tunnel_all=?4,appearance=?5,show_egress=?6,vpn_flow_limit=?7 WHERE id=1",
            params![
                next.appearance == Appearance::Dark,
                next.forbid_forward,
                next.tunnel_enabled,
                next.tunnel_all,
                next.appearance.as_str(),
                next.show_egress,
                next.vpn_flow_limit.get()
            ],
        )
        .map_err(store_error)?;
        for &(id, retire_password) in &expired {
            if retire_password && let Some(&key) = passwords.get(&id) {
                Self::retire(&tx, id, key)?;
            }
        }
        for &(id, key) in &credentials {
            let params = params![id.to_string(), key.to_string()];
            if tx
                .execute(
                    "UPDATE profiles SET credential=?2 WHERE id=?1 AND credential IS NULL",
                    params,
                )
                .map_err(store_error)?
                != 1
            {
                return Err(Fault::Storage);
            }
            Self::unretire(&tx, id, key)?;
        }
        drop(passwords);
        {
            let mut refs = self.passwords.refs.write().unwrap();
            let mut session_refs = self.sessions.refs.write().unwrap();
            tx.commit().map_err(store_error)?;
            for (id, _) in expired {
                session_refs.remove(&id);
            }
            for id in retired {
                refs.remove(&id);
            }
            refs.extend(credentials);
        }
        self.retry_cleanup();
        self.saved = SavedSettings {
            config: shared,
            changes: self.db.total_changes(),
            data_version,
        };
        Ok(())
    }
    pub fn remember(&mut self, id: Uuid, password: &Secret) -> Result<()> {
        if password.expose().is_empty()
            || !self.load()?.profiles.iter().any(|p| {
                p.id == id
                    && !p.protocol.is_demo()
                    && !matches!(p.protocol, Protocol::Tailscale | Protocol::Mihomo)
            })
        {
            return Err(Fault::InvalidProfile);
        }
        let old = self.password_key(id);
        let key = old.unwrap_or_else(Uuid::new_v4);
        self.passwords.vault.write(id, key, password)?;
        if old.is_none() {
            if !matches!(
                self.db.execute(
                    "UPDATE profiles SET credential=?1 WHERE id=?2",
                    params![key.to_string(), id.to_string()]
                ),
                Ok(1)
            ) {
                self.passwords.vault.delete(id, key)?;
                return Err(Fault::Storage);
            }
            self.passwords.refs.write().unwrap().insert(id, key);
        }
        Ok(())
    }
    fn password_key(&self, id: Uuid) -> Option<Uuid> {
        self.passwords.refs.read().unwrap().get(&id).copied()
    }
    fn session_key(db: &Connection, id: Uuid) -> Result<Option<Uuid>> {
        db.query_row(
            "SELECT credential FROM saved_sessions WHERE id=?1",
            [id.to_string()],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(store_error)?
        .map(|s| Uuid::parse_str(&s).map_err(|_| Fault::Storage))
        .transpose()
    }
    pub fn has_session(&self, id: Uuid) -> bool {
        self.sessions.has(id) && matches!(self.is_terminal_only(id), Ok(false))
    }
    fn is_terminal_only(&self, id: Uuid) -> Result<bool> {
        self.db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM terminal_only WHERE id=?1)",
                [id.to_string()],
                |r| r.get(0),
            )
            .map_err(store_error)
    }
    pub fn has_terminal_login(&self, id: Uuid) -> bool {
        self.sessions.has(id) && matches!(self.is_terminal_only(id), Ok(true))
    }
    /// Manual password entry must never accidentally resume an active
    /// session and thereby save a password that was not authenticated.
    pub fn terminal_login(&self, id: Uuid) -> Result<Option<Secret>> {
        self.is_terminal_only(id)?
            .then(|| self.sessions.get(id))
            .transpose()
    }
    pub fn session(&self, id: Uuid) -> Result<Option<Secret>> {
        self.has_session(id)
            .then(|| self.sessions.get(id))
            .transpose()
    }
    pub fn remember_session(&mut self, id: Uuid, material: &Secret) -> Result<()> {
        self.save_login(id, material, false)
    }
    /// Never leave a rejected session usable when its replacement cannot
    /// be stored. Only opaque vault references and their kind are in SQLite.
    pub fn expire_session(&mut self, id: Uuid, terminal: Option<&Secret>) -> Result<()> {
        let Some(material) = terminal else {
            return self.forget_session(id);
        };
        let result = self.save_login(id, material, true);
        if result.is_err() {
            self.forget_session(id)?;
        }
        result
    }
    fn save_login(&mut self, id: Uuid, material: &Secret, terminal_only: bool) -> Result<()> {
        if !(1..=65536).contains(&material.expose().len())
            || !self.load()?.profiles.iter().any(|p| {
                p.id == id
                    && p.auto_connect
                    && p.protocol.plugin().capabilities.resume
                    && (!terminal_only || p.protocol == Protocol::ATrust)
                    && p.validate_login().is_ok()
            })
        {
            return Err(Fault::InvalidProfile);
        }
        let old = Self::session_key(&self.db, id)?;
        if let Some(key) = old
            && self.is_terminal_only(id)? == terminal_only
        {
            return self.sessions.vault.write(id, key, material);
        }
        // Changing kind swaps the reference atomically. An interrupted write
        // must not make a terminal-only record appear to be a live session.
        let key = Uuid::new_v4();
        self.passwords.vault.write(id, key, material)?;
        let result = (|| -> Result<()> {
            let tx = self.db.transaction().map_err(store_error)?;
            if old.is_some() {
                Self::retire_session(&tx, id)?;
            }
            tx.execute(
                "INSERT INTO saved_sessions(id,credential) VALUES(?1,?2)",
                params![id.to_string(), key.to_string()],
            )
            .map_err(store_error)?;
            if terminal_only {
                tx.execute("INSERT INTO terminal_only(id) VALUES(?1)", [id.to_string()])
                    .map_err(store_error)?;
            }
            let mut refs = self.sessions.refs.write().unwrap();
            tx.commit().map_err(store_error)?;
            refs.insert(id, key);
            Ok(())
        })();
        if let Err(e) = result {
            self.passwords.vault.delete(id, key)?;
            return Err(e);
        }
        if old.is_some() {
            self.retry_cleanup();
        }
        Ok(())
    }
    fn retire_session(tx: &rusqlite::Transaction<'_>, id: Uuid) -> Result<()> {
        if let Some(key) = Self::session_key(tx, id)? {
            Self::retire(tx, id, key)?;
            tx.execute("DELETE FROM saved_sessions WHERE id=?1", [id.to_string()])
                .map_err(store_error)?;
        }
        Ok(())
    }
    pub fn forget_session(&mut self, id: Uuid) -> Result<()> {
        self.remove_login(id, None, false)
    }
    pub fn forget(&mut self, id: Uuid) -> Result<()> {
        self.remove_login(id, self.password_key(id), false)
    }
    pub fn forget_password(&mut self, id: Uuid) -> Result<()> {
        let keep_terminal = self.is_terminal_only(id)?;
        self.remove_login(id, self.password_key(id), keep_terminal)
    }
    fn remove_login(&mut self, id: Uuid, key: Option<Uuid>, keep_terminal: bool) -> Result<()> {
        let tx = self.db.transaction().map_err(store_error)?;
        if !keep_terminal {
            Self::retire_session(&tx, id)?;
        }
        if let Some(key) = key {
            Self::retire(&tx, id, key)?;
            Self::retire_policy(&tx, id)?;
            if tx
                .execute(
                    "UPDATE profiles SET credential=NULL WHERE id=?1 AND credential=?2",
                    params![id.to_string(), key.to_string()],
                )
                .map_err(store_error)?
                != 1
            {
                return Err(Fault::Storage);
            }
        }
        {
            let mut refs = self.passwords.refs.write().unwrap();
            let mut session_refs = self.sessions.refs.write().unwrap();
            tx.commit().map_err(store_error)?;
            if key.is_some() {
                refs.remove(&id);
            }
            if !keep_terminal {
                session_refs.remove(&id);
            }
        }
        self.retry_cleanup();
        Ok(())
    }
}

fn migrate(db: &mut Connection) -> Result<()> {
    let version = db
        .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
        .map_err(store_error)?;
    if version > EGRESS_VERSION {
        return Err(Fault::NewerDatabase);
    }
    db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF; PRAGMA secure_delete=ON;")
        .map_err(store_error)?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS saved_sessions(id TEXT PRIMARY KEY,credential TEXT NOT NULL UNIQUE);
        CREATE TABLE IF NOT EXISTS clash_policies(id TEXT PRIMARY KEY,credential TEXT NOT NULL UNIQUE,payload BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS clash_runtime(id TEXT PRIMARY KEY REFERENCES clash_policies(id) ON DELETE CASCADE,payload BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS terminal_only(
            id TEXT PRIMARY KEY REFERENCES saved_sessions(id) ON DELETE CASCADE);")
        .map_err(store_error)?;
    if version >= BASE_VERSION {
        let columns: Vec<_> = db
            .prepare("SELECT * FROM preferences LIMIT 0")
            .map_err(store_error)?
            .column_names()
            .map(str::to_owned)
            .collect();
        let missing = |column| !columns.iter().any(|name| name == column);
        for (column, migration) in [
            ("tunnel_enabled", "ALTER TABLE preferences ADD COLUMN tunnel_enabled INTEGER NOT NULL DEFAULT 0;
                ALTER TABLE preferences ADD COLUMN tunnel_all INTEGER NOT NULL DEFAULT 0;"),
            ("appearance", "ALTER TABLE preferences ADD COLUMN appearance TEXT NOT NULL DEFAULT 'auto' CHECK(appearance IN ('auto','light','dark'));
                UPDATE preferences SET appearance = CASE WHEN dark != 0 THEN 'dark' ELSE 'light' END WHERE id=1;"),
        ] {
            if missing(column) {
                let tx = db.transaction().map_err(store_error)?;
                tx.execute_batch(migration).map_err(store_error)?;
                tx.commit().map_err(store_error)?;
            }
        }
        if missing("check_updates") {
            db.execute_batch(
                "ALTER TABLE preferences ADD COLUMN check_updates INTEGER NOT NULL DEFAULT 1 CHECK(check_updates IN (0,1));"
            ).map_err(store_error)?;
        }
        if missing("show_egress") {
            db.execute_batch(
                "ALTER TABLE preferences ADD COLUMN show_egress INTEGER NOT NULL DEFAULT 1 CHECK(show_egress IN (0,1));"
            ).map_err(store_error)?;
        }
        if missing("vpn_flow_limit") {
            db.execute_batch(
                "ALTER TABLE preferences ADD COLUMN vpn_flow_limit INTEGER NOT NULL DEFAULT 64
                 CHECK(typeof(vpn_flow_limit)='integer' AND vpn_flow_limit BETWEEN 1 AND 65535);",
            )
            .map_err(store_error)?;
        }
        if version < BINDINGS_VERSION {
            // Keep IDs, port limits and row order. Imported bindings continue
            // to supply missing routes without winning cross-VPN conflicts.
            let tx = db.transaction().map_err(store_error)?;
            let changed = tx
                .execute(
                    "UPDATE rules SET value=json_set(value, '$.kind', 'SupplementalBinding')
                 WHERE json_extract(value, '$.kind') = 'Manual'",
                    [],
                )
                .map_err(store_error)?;
            if changed != 0 {
                tx.pragma_update(None, "user_version", BINDINGS_VERSION)
                    .map_err(store_error)?;
            }
            tx.commit().map_err(store_error)?;
        }
        return Ok(());
    }
    let tx = db.transaction().map_err(store_error)?;
    tx.execute_batch("CREATE TABLE profiles(id TEXT PRIMARY KEY,position INTEGER NOT NULL,value TEXT NOT NULL,credential TEXT UNIQUE);
        CREATE TABLE entries(id TEXT PRIMARY KEY,profile_id TEXT REFERENCES profiles ON DELETE CASCADE,
            address TEXT NOT NULL DEFAULT '127.0.0.1' CHECK(address='127.0.0.1'),
            port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535),value TEXT NOT NULL, UNIQUE(address,port));
        CREATE TABLE rules(id TEXT PRIMARY KEY,profile_id TEXT NOT NULL REFERENCES profiles ON DELETE CASCADE,value TEXT NOT NULL);
        CREATE TABLE preferences(id INTEGER PRIMARY KEY CHECK(id=1),dark INTEGER NOT NULL,forbid_forward INTEGER NOT NULL,
            tunnel_enabled INTEGER NOT NULL DEFAULT 0,tunnel_all INTEGER NOT NULL DEFAULT 0,
            appearance TEXT NOT NULL DEFAULT 'auto' CHECK(appearance IN ('auto','light','dark')),
            check_updates INTEGER NOT NULL DEFAULT 1 CHECK(check_updates IN (0,1)),
            show_egress INTEGER NOT NULL DEFAULT 1 CHECK(show_egress IN (0,1)),
            vpn_flow_limit INTEGER NOT NULL DEFAULT 64 CHECK(typeof(vpn_flow_limit)='integer' AND vpn_flow_limit BETWEEN 1 AND 65535));
        INSERT INTO preferences(id,dark,forbid_forward) VALUES(1,0,0);").map_err(store_error)?;
    tx.pragma_update(None, "user_version", BASE_VERSION)
        .map_err(store_error)?;
    tx.commit().map_err(store_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    mod policy;
    #[derive(Default)]
    struct Memory(RwLock<HashMap<(Uuid, Uuid), String>>, RwLock<Option<Uuid>>);
    impl Vault for Memory {
        fn write(&self, id: Uuid, key: Uuid, s: &Secret) -> Result<()> {
            self.0
                .write()
                .unwrap()
                .insert((id, key), s.expose().to_string());
            Ok(())
        }
        fn read(&self, id: Uuid, key: Uuid) -> Result<Secret> {
            self.0
                .read()
                .unwrap()
                .get(&(id, key))
                .map(Secret::new)
                .ok_or(Fault::Vault)
        }
        fn delete(&self, id: Uuid, key: Uuid) -> Result<()> {
            if *self.1.read().unwrap() == Some(id) {
                return Err(Fault::Vault);
            }
            self.0.write().unwrap().remove(&(id, key));
            Ok(())
        }
    }
    #[test]
    fn imports_rollback_vpn_passwords_and_links_together_and_preserve_old_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Arc::new(Memory::default());
        let mut store = Store::with_vault(dir.path(), vault.clone()).unwrap();
        let vpn = Profile {
            protocol: Protocol::EasyConnect,
            username: "fixture".into(),
            gateway: "https://vpn.test".into(),
            ..Profile::demo(false)
        };
        let old = Settings {
            profiles: vec![vpn.clone()],
            ..Default::default()
        };
        store.save(&old).unwrap();
        store.remember(vpn.id, &Secret::new("local-only")).unwrap();
        let read = store.passwords().export_reader();
        let mut next = old.clone();
        let new_id = Uuid::new_v4();
        let sub = Uuid::new_v4();
        next.profiles.push(Profile {
            id: new_id,
            alias: "Second".into(),
            ..vpn.clone()
        });
        next.profiles.push(Profile {
            id: sub,
            protocol: Protocol::Mihomo,
            gateway: "https://subscription.test".into(),
            options: ConnectionOptions::Mihomo {
                subscription: Uuid::new_v4(),
            },
            ..Profile::demo(true)
        });
        let next = Arc::new(next);
        let credentials = HashMap::from([
            (new_id, Secret::new("fixture-only")),
            (sub, Secret::new("https://subscription.test/fixture")),
        ]);
        store.db.execute_batch("CREATE TRIGGER fail_import BEFORE INSERT ON profiles BEGIN SELECT RAISE(ABORT,'rollback'); END;").unwrap();
        assert_eq!(store.save_import(&next, &credentials), Err(Fault::Storage));
        assert_eq!(store.load().unwrap(), old);
        assert_eq!(vault.0.read().unwrap().len(), 1);
        assert!(!store.passwords().has(new_id) && !store.passwords().has(sub));
        assert_eq!(read(vpn.id).unwrap().unwrap().expose(), "local-only");
        store.db.execute_batch("DROP TRIGGER fail_import;").unwrap();
        store.save_import(&next, &credentials).unwrap();
        assert_eq!(
            store.save_import(&next, &credentials),
            Err(Fault::InvalidProfile)
        );
        assert_eq!(
            store.passwords().get(new_id).unwrap().expose(),
            "fixture-only"
        );
        assert_eq!(
            store.passwords().get(vpn.id).unwrap().expose(),
            "local-only"
        );
        assert!(read(new_id).unwrap().is_none());
        store.forget_password(vpn.id).unwrap();
        assert!(matches!(read(vpn.id), Err(Fault::Stale)));
    }

    #[test]
    fn subscription_replacement_is_atomic_and_only_the_vault_sees_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Arc::new(Memory::default());
        let mut store = Store::with_vault(dir.path(), vault.clone()).unwrap();
        let profile = Profile {
            protocol: Protocol::Mihomo,
            gateway: "https://subscription.test".into(),
            options: ConnectionOptions::Mihomo {
                subscription: Uuid::new_v4(),
            },
            ..Profile::demo(false)
        };
        let id = profile.id;
        let mut config = Arc::new(Settings {
            profiles: vec![profile],
            ..Default::default()
        });
        let first = Secret::new("https://subscription.test/private?key=first");
        let second = Secret::new("https://subscription.test/private?key=second");
        store.save_subscription(&config, id, &first).unwrap();
        let old = store.password_key(id);
        let version: i64 = store
            .db
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, EGRESS_VERSION);
        let persisted: String = store
            .db
            .query_row("SELECT value FROM profiles", [], |r| r.get(0))
            .unwrap();
        assert!(!persisted.contains("private") && !persisted.contains("first"));
        assert_eq!(
            store.save_subscription(&config, id, &second),
            Err(Fault::Stale)
        );
        Arc::make_mut(&mut config).profiles[0].alias = "Renamed".to_string();
        store.save_shared(&config).unwrap();
        assert_eq!(store.password_key(id), old);
        let previous = config.clone();
        Arc::make_mut(&mut config).profiles[0].options = ConnectionOptions::Mihomo {
            subscription: Uuid::new_v4(),
        };
        store.db.execute_batch("CREATE TRIGGER fail_save BEFORE INSERT ON profiles BEGIN SELECT RAISE(ABORT,'rollback'); END;").unwrap();
        assert_eq!(
            store.save_subscription(&config, id, &second),
            Err(Fault::Storage)
        );
        assert_eq!(store.load().unwrap(), *previous);
        assert_eq!(store.password_key(id), old);
        assert!(
            store
                .passwords()
                .get(id)
                .unwrap()
                .matches(first.expose().as_bytes())
        );
        assert_eq!(vault.0.read().unwrap().len(), 1);
        store.db.execute_batch("DROP TRIGGER fail_save;").unwrap();
        store.save_subscription(&config, id, &second).unwrap();
        assert_ne!(store.password_key(id), old);
        assert_eq!(vault.0.read().unwrap().len(), 1);
        drop(store);
        let mut store = Store::with_vault(dir.path(), vault.clone()).unwrap();
        assert!(
            store
                .passwords()
                .get(id)
                .unwrap()
                .matches(second.expose().as_bytes())
        );
        store.forget(id).unwrap();
        assert!(vault.0.read().unwrap().is_empty());
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn old_atrust_credentials_and_terminal_survive_shared_vault_upgrade_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let keychain = Arc::new(Memory::default());
        let profile = Profile {
            protocol: Protocol::ATrust,
            gateway: "https://vpn.example".into(),
            username: "tester".into(),
            auto_connect: true,
            ..Profile::demo(false)
        };
        let id = profile.id;
        {
            let mut old = Store::with_vault(dir.path(), keychain.clone()).unwrap();
            old.save(&Settings {
                profiles: vec![profile],
                ..Default::default()
            })
            .unwrap();
            old.remember(id, &Secret::new("test-password")).unwrap();
            old.remember_session(id, &Secret::new("old-session"))
                .unwrap();
        }
        let reopen = || {
            Store::open_using(dir.path(), |path| {
                Ok(Arc::new(crate::sealed::SharedVault::open(
                    path,
                    keychain.clone(),
                )?))
            })
            .unwrap()
        };
        {
            let mut db = reopen();
            let mut cfg = db.load().unwrap();
            assert_eq!(cfg.profiles[0].terminal_id(), id);
            assert_eq!(keychain.0.read().unwrap().len(), 2);
            assert!(db.passwords().get(id).unwrap().matches(b"test-password"));
            assert!(db.session(id).unwrap().unwrap().matches(b"old-session"));
            assert_eq!(keychain.0.read().unwrap().len(), 1);
            cfg.profiles[0].alias = "renamed".into();
            db.save(&cfg).unwrap();
            db.remember_session(id, &Secret::new("new-session"))
                .unwrap();
        }
        {
            let mut db = reopen();
            assert_eq!(
                db.db
                    .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                    .unwrap(),
                TERMINAL_VERSION
            );
            assert_eq!(db.load().unwrap().profiles[0].terminal_id(), id);
            assert!(db.passwords().get(id).unwrap().matches(b"test-password"));
            assert!(db.session(id).unwrap().unwrap().matches(b"new-session"));
            db.forget(id).unwrap();
            assert!(!db.cleanup_pending());
        }
        let db = reopen();
        assert!(!db.has_session(id) && !db.passwords().has(id));
        assert_eq!(db.load().unwrap().profiles[0].terminal_id(), id);
        assert_eq!(keychain.0.read().unwrap().len(), 1);
    }
    #[test]
    fn startup_update_preference_survives_migration_and_vpn_saves() {
        let dir = tempfile::tempdir().unwrap();
        let open = || Store::with_vault(dir.path(), Arc::new(Memory::default())).unwrap();
        let db = open();
        assert!(db.check_updates_on_startup().unwrap());
        db.db
            .execute_batch("ALTER TABLE preferences DROP COLUMN check_updates;")
            .unwrap();
        drop(db);
        let mut db = open();
        assert!(db.check_updates_on_startup().unwrap());
        db.set_check_updates_on_startup(false).unwrap();
        db.save(&Settings::default()).unwrap();
        assert!(
            db.db
                .execute("UPDATE preferences SET check_updates=2", [])
                .is_err()
        );
        drop(db);
        let db = open();
        assert!(!db.check_updates_on_startup().unwrap());
        assert_eq!(
            db.db
                .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap(),
            BASE_VERSION
        );
        db.set_check_updates_on_startup(true).unwrap();
        assert!(db.check_updates_on_startup().unwrap());
    }
    #[test]
    fn legacy_update_use_proxy_column_is_tolerated() {
        let dir = tempfile::tempdir().unwrap();
        let open = || Store::with_vault(dir.path(), Arc::new(Memory::default())).unwrap();
        let db = open();
        db.db
            .execute_batch(
                "ALTER TABLE preferences ADD COLUMN update_use_proxy INTEGER NOT NULL DEFAULT 1;",
            )
            .unwrap();
        drop(db);
        let mut db = open();
        let loaded = db.load().unwrap();
        assert!(loaded.show_egress);
        db.save(&Settings::default()).unwrap();
        assert!(db.check_updates_on_startup().unwrap());
    }
    #[test]
    fn vpn_flow_limit_migrates_and_round_trips_without_changing_other_preferences() {
        let dir = tempfile::tempdir().unwrap();
        let open = || Store::with_vault(dir.path(), Arc::new(Memory::default())).unwrap();
        let mut db = open();
        assert_eq!(db.load().unwrap().vpn_flow_limit.get(), 64);
        let mut cfg = Settings {
            show_egress: false,
            ..Settings::default()
        };
        db.save(&cfg).unwrap();
        db.db
            .execute_batch("ALTER TABLE preferences DROP COLUMN vpn_flow_limit;")
            .unwrap();
        drop(db);
        let mut db = open();
        assert_eq!(db.load().unwrap(), cfg);
        for n in [1_u16, 128, u16::MAX] {
            cfg.vpn_flow_limit = n.try_into().unwrap();
            db.save(&cfg).unwrap();
            drop(db);
            db = open();
            assert_eq!(db.load().unwrap(), cfg);
        }
        for invalid in [0., -1., 1.5, 65536.] {
            assert!(
                db.db
                    .execute("UPDATE preferences SET vpn_flow_limit=?1", [invalid])
                    .is_err()
            );
        }
        assert_eq!(db.load().unwrap(), cfg);
        assert_eq!(
            db.db
                .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap(),
            BASE_VERSION
        );
    }
    #[test]
    fn show_egress_preference_migrates_and_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let open = || Store::with_vault(dir.path(), Arc::new(Memory::default())).unwrap();
        let db = open();
        assert!(db.load().unwrap().show_egress);
        db.db
            .execute_batch("ALTER TABLE preferences DROP COLUMN show_egress;")
            .unwrap();
        drop(db);
        let mut db = open();
        assert!(db.load().unwrap().show_egress);
        let cfg = Settings {
            show_egress: false,
            ..Settings::default()
        };
        db.save(&cfg).unwrap();
        assert!(
            db.db
                .execute("UPDATE preferences SET show_egress=2", [])
                .is_err()
        );
        drop(db);
        let db = open();
        assert!(!db.load().unwrap().show_egress);
        assert_eq!(
            db.db
                .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap(),
            BASE_VERSION
        );
    }
    #[test]
    fn appearance_preference_migrates_and_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let open = || Store::with_vault(dir.path(), Arc::new(Memory::default())).unwrap();
        let mut db = open();
        let mut cfg = db.load().unwrap();
        assert_eq!(cfg.appearance, Appearance::Auto);
        for (appearance, expected_dark) in [
            (Appearance::Dark, true),
            (Appearance::Light, false),
            (Appearance::Auto, false),
        ] {
            cfg.appearance = appearance;
            db.save(&cfg).unwrap();
            drop(db);
            db = open();
            assert_eq!(db.load().unwrap().appearance, appearance);
            assert_eq!(
                db.db
                    .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                    .unwrap(),
                BASE_VERSION
            );
            let legacy_dark: bool = db
                .db
                .query_row("SELECT dark FROM preferences WHERE id=1", [], |r| r.get(0))
                .unwrap();
            assert_eq!(legacy_dark, expected_dark);
        }
        for (legacy_dark, expected) in [(1, Appearance::Dark), (0, Appearance::Light)] {
            db.db
                .execute(
                    "UPDATE preferences SET dark=?1 WHERE id=1",
                    params![legacy_dark],
                )
                .unwrap();
            db.db
                .execute_batch("ALTER TABLE preferences DROP COLUMN appearance;")
                .unwrap();
            drop(db);
            db = open();
            assert_eq!(db.load().unwrap().appearance, expected);
        }
        assert!(
            db.db
                .execute("UPDATE preferences SET appearance='invalid' WHERE id=1", [])
                .is_err()
        );
    }

    #[test]
    fn tunnel_settings_survive_restarts_without_a_listener_or_profile_change() {
        let dir = tempfile::tempdir().unwrap();
        let open = || Store::with_vault(dir.path(), Arc::new(Memory::default())).unwrap();
        let mut db = open();
        let mut cfg = Settings {
            appearance: Appearance::Dark,
            profiles: vec![Profile::demo(false)],
            ..Default::default()
        };
        db.save(&cfg).unwrap();
        db.db
            .execute_batch(
                "ALTER TABLE preferences DROP COLUMN tunnel_enabled;
                            ALTER TABLE preferences DROP COLUMN tunnel_all;",
            )
            .unwrap();
        drop(db);
        let mut db = open();
        assert_eq!(db.load().unwrap(), cfg);
        cfg.tunnel_enabled = true;
        cfg.tunnel_all = true;
        db.save(&cfg).unwrap();
        drop(db);
        let mut db = open();
        assert_eq!(db.load().unwrap(), cfg);
        let original = db.load_shared().unwrap();
        db.disable_tunnel().unwrap();
        db.disable_tunnel().unwrap();
        cfg.tunnel_enabled = false;
        assert!(original.tunnel_enabled);
        assert_eq!(*db.load_shared().unwrap(), cfg);
        drop(db);
        assert_eq!(open().load().unwrap(), cfg);
    }
    #[test]
    fn moving_profiles_only_changes_their_order_and_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Arc::new(Memory::default());
        let open = || Store::with_vault(dir.path(), vault.clone()).unwrap();
        let mut db = open();
        let [a, b, c] = [
            Profile::demo(false),
            Profile::demo(true),
            Profile::demo(false),
        ];
        let mut config = Settings {
            profiles: vec![a.clone(), b.clone(), c.clone()],
            entries: vec![Entry::forward(
                a.id,
                15432,
                Target::new("db.lab.test", 5432).unwrap(),
            )],
            ..Default::default()
        };
        db.save(&config).unwrap();
        db.move_profile(a.id, c.id).unwrap();
        config.profiles.rotate_left(1);
        assert_eq!(db.load().unwrap(), config);
        assert_eq!(db.move_profile(b.id, Uuid::new_v4()), Err(Fault::Stale));
        db.move_profile(c.id, c.id).unwrap();
        assert_eq!(db.load().unwrap(), config);
        db.move_profile(a.id, b.id).unwrap();
        config.profiles.rotate_right(1);
        db.move_profile(c.id, b.id).unwrap();
        config.profiles.swap(1, 2);
        drop(db);
        assert_eq!(open().load().unwrap(), config);
    }
    #[test]
    fn shared_settings_are_weak_and_detect_writes_from_both_connections() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = Store::with_vault(dir.path(), Arc::new(Memory::default())).unwrap();
        let p = Profile::demo(false);
        let cfg = Arc::new(Settings {
            rules: vec![Rule {
                id: Uuid::new_v4(),
                profile: p.id,
                kind: RuleKind::Preferred { last: 443 },
                port: Some(443),
                pattern: Pattern::parse("db.lab.test").unwrap(),
            }],
            profiles: vec![p],
            ..Default::default()
        });
        db.save_shared(&cfg).unwrap();
        assert_eq!(Arc::strong_count(&cfg), 1);
        assert!(db.saved.config.upgrade().is_some());
        drop(cfg);
        assert!(db.saved.config.upgrade().is_none());
        let mut cfg = db.load_shared().unwrap();
        assert!(Arc::ptr_eq(&cfg, &db.saved.config.upgrade().unwrap()));
        Arc::make_mut(&mut cfg).forbid_forward = true;
        assert!(db.saved.config.upgrade().is_none());
        db.save_shared(&cfg).unwrap();
        db.db.execute("DELETE FROM rules", []).unwrap();
        db.save_shared(&cfg).unwrap();
        assert_eq!(db.load().unwrap(), *cfg);

        let other = Connection::open(dir.path().join("config.sqlite")).unwrap();
        other
            .execute("UPDATE preferences SET check_updates=0", [])
            .unwrap();
        db.save_shared(&cfg).unwrap();
        assert!(!db.check_updates_on_startup().unwrap());
        other.execute("DELETE FROM rules", []).unwrap();
        assert_eq!(db.save_shared(&cfg), Err(Fault::Stale));
        assert!(db.load().unwrap().rules.is_empty());
        other
            .pragma_update(None, "user_version", EGRESS_VERSION + 1)
            .unwrap();
        assert_eq!(db.save_shared(&cfg), Err(Fault::NewerDatabase));
    }

    #[test]
    fn preference_transactions_preserve_other_rows_order_and_database_version() {
        let dir = tempfile::tempdir().unwrap();
        let open = || Store::with_vault(dir.path(), Arc::new(Memory::default())).unwrap();
        let mut db = open();
        let version = |db: &Store| {
            db.db
                .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap()
        };
        let profiles = vec![Profile::demo(false), Profile::demo(true)];
        let (a, b) = (profiles[0].id, profiles[1].id);
        let mut cfg = Settings {
            profiles,
            entries: vec![Entry::forward(
                a,
                15432,
                Target::new("db.test", 5432).unwrap(),
            )],
            ..Default::default()
        };
        db.save(&cfg).unwrap();
        assert_eq!(version(&db), BASE_VERSION);
        db.db
            .execute_batch(
                "CREATE TEMP TRIGGER keep_profiles BEFORE DELETE ON profiles
                BEGIN SELECT RAISE(ABORT, 'unrelated profile'); END;
             CREATE TEMP TRIGGER keep_entries BEFORE DELETE ON entries
                BEGIN SELECT RAISE(ABORT, 'unrelated entry'); END;",
            )
            .unwrap();
        let prefer = |id, port| Rule {
            id: Uuid::new_v4(),
            profile: id,
            pattern: Pattern::parse("db.lab.test").unwrap(),
            port: Some(port),
            kind: RuleKind::Preferred { last: port + 10 },
        };
        for port in [440, 442, 444] {
            cfg.rules.push(prefer(a, port));
            db.save(&cfg).unwrap();
            assert_eq!(version(&db), SESSION_VERSION);
        }
        let before = cfg.clone();
        cfg.rules.remove(1);
        cfg.rules.push(prefer(b, 442));
        db.db
            .execute_batch(
                "CREATE TEMP TRIGGER fail_insert BEFORE INSERT ON rules
                BEGIN SELECT RAISE(ABORT, 'interrupted edit'); END;",
            )
            .unwrap();
        assert_eq!(db.save(&cfg), Err(Fault::Storage));
        assert_eq!(db.load().unwrap(), before);
        db.db.execute_batch("DROP TRIGGER fail_insert").unwrap();
        db.db
            .execute_batch(&format!(
                "CREATE TEMP TRIGGER keep_other BEFORE DELETE ON rules WHEN OLD.id='{}'
                BEGIN SELECT RAISE(ABORT, 'unrelated preference'); END;",
                cfg.rules[0].id
            ))
            .unwrap();
        db.save(&cfg).unwrap();
        cfg.forbid_forward = true;
        db.save(&cfg).unwrap();
        assert_eq!(db.load().unwrap(), cfg);
        drop(db);
        let mut db = open();
        assert_eq!(db.load().unwrap(), cfg);
        while cfg.rules.pop().is_some() {
            db.save(&cfg).unwrap();
        }
        assert_eq!(version(&db), BASE_VERSION);
        drop(db);
        assert_eq!(open().load().unwrap(), cfg);
    }

    #[test]
    fn saved_route_choices_round_trip_and_can_be_removed_offline() {
        let dir = tempfile::tempdir().unwrap();
        let open = || Store::with_vault(dir.path(), Arc::new(Memory::default())).unwrap();
        let mut config = Settings {
            profiles: vec![Profile::demo(false), Profile::demo(true)],
            ..Default::default()
        };
        for (profile, pattern, first, last) in [
            (
                config.profiles[0].id,
                Pattern::Range("10.1.0.9".parse().unwrap(), "10.1.0.27".parse().unwrap()),
                8080,
                8090,
            ),
            (
                config.profiles[1].id,
                Pattern::parse("*.test.example").unwrap(),
                1,
                u16::MAX,
            ),
        ] {
            config.rules.push(Rule {
                id: Uuid::new_v4(),
                profile,
                pattern,
                port: Some(first),
                kind: RuleKind::Preferred { last },
            });
        }
        open().save(&config).unwrap();
        let mut restored = open().load().unwrap();
        assert_eq!(restored, config);
        restored.rules.remove(0);
        open().save(&restored).unwrap();
        assert_eq!(open().load().unwrap(), restored);
    }

    #[test]
    fn unified_port_update_is_scoped_and_persistent() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Arc::new(Memory::default());
        let open = || Store::with_vault(dir.path(), vault.clone()).unwrap();
        let mut db = open();
        let p = Profile::demo(false);
        let mut cfg = Settings {
            entries: vec![Entry::socks(None, 28080), Entry::socks(Some(p.id), 11080)],
            profiles: vec![p],
            ..Default::default()
        };
        db.save(&cfg).unwrap();
        cfg.entries[0].port += 1;
        db.save_unified_port(&cfg.entries[0], 28080).unwrap();
        assert_eq!(
            db.save_unified_port(&cfg.entries[0], 28080),
            Err(Fault::Stale)
        );
        assert!(db.save_unified_port(&cfg.entries[1], 11080).is_err());
        drop(db);
        assert_eq!(open().load().unwrap(), cfg);
    }
    #[test]
    fn login_receipts_have_no_history_table_in_new_profiles() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::with_vault(dir.path(), Arc::new(Memory::default())).unwrap();
        let profile = Profile {
            protocol: Protocol::ATrust,
            username: "employee".into(),
            gateway: "https://vpn.example".into(),
            ..Profile::demo(false)
        };
        store
            .save(&Settings {
                profiles: vec![profile],
                ..Default::default()
            })
            .unwrap();
        assert!(!store.db.table_exists(None, "terminal_history").unwrap());
        assert!(store.db.table_exists(None, "terminal_only").unwrap());
    }

    #[test]
    fn idle_targets_do_not_create_access_or_migrate_between_profiles() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Arc::new(Memory::default());
        let open = || Store::with_vault(dir.path(), vault.clone()).unwrap();
        let mut db = open();
        let mut cfg = Settings::default();
        for protocol in [Protocol::ATrust, Protocol::EasyConnect] {
            cfg.profiles.push(Profile {
                protocol,
                gateway: "https://vpn.example".into(),
                ..Profile::demo(false)
            });
        }
        db.save(&cfg).unwrap();
        assert!(db.load().unwrap().idle_targets.is_empty());
        let a = cfg.profiles[0].id;
        let b = cfg.profiles[1].id;
        cfg.idle_targets
            .insert(a, Target::parse("Portal.Example:443", None).unwrap().into());
        cfg.idle_targets.insert(
            b,
            IdleTarget {
                target: Target::new("192.0.2.44", 8080).unwrap(),
                interval_minutes: 7u16.try_into().unwrap(),
            },
        );
        db.save(&cfg).unwrap();
        drop(db);
        let mut db = open();
        let restored = db.load().unwrap();
        assert_eq!(restored.idle_targets[&a].interval_minutes.get(), 2);
        assert_eq!(restored.idle_targets[&b].interval_minutes.get(), 7);
        assert_eq!(restored, cfg);
        assert_eq!(
            db.db
                .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap(),
            IDLE_TARGET_VERSION
        );
        assert!(cfg.manual_routes(a).is_empty() && cfg.manual_routes(b).is_empty());
        for host in [
            "127.0.0.1",
            "localhost",
            "dev.localhost",
            "0.0.0.0",
            "169.254.1.2",
            "224.0.0.2",
            "255.255.255.255",
            "vpn.example",
        ] {
            let mut invalid = cfg.clone();
            invalid
                .idle_targets
                .insert(a, Target::new(host, 443).unwrap().into());
            assert_eq!(db.save(&invalid), Err(Fault::InvalidTarget), "{host}");
        }
        let mut invalid = cfg.clone();
        invalid.profiles.pop();
        assert_eq!(db.save(&invalid), Err(Fault::InvalidProfile));
        assert_eq!(db.load().unwrap(), cfg);
        cfg.idle_targets.remove(&a);
        cfg.profiles.reverse();
        db.save(&cfg).unwrap();
        assert_eq!(db.load().unwrap(), cfg);
        cfg.idle_targets.clear();
        db.save(&cfg).unwrap();
        assert!(db.load().unwrap().idle_targets.is_empty());
        assert_eq!(
            db.db
                .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap(),
            BASE_VERSION
        );
    }

    #[test]
    fn terminal_and_gateway_preferences_are_stable_and_scoped_to_each_profile() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Arc::new(Memory::default());
        let open = || Store::with_vault(dir.path(), vault.clone()).unwrap();
        let mut db = open();
        let legacy = Profile {
            protocol: Protocol::ATrust,
            gateway: "https://vpn.example".into(),
            username: "fixture".into(),
            auto_connect: true,
            ..Profile::demo(false)
        };
        let other = Profile {
            id: Uuid::new_v4(),
            device_id: Some(Uuid::new_v4()),
            ..legacy.clone()
        };
        let easy = Profile {
            protocol: Protocol::EasyConnect,
            gateway: "https://ec.example".into(),
            ..Profile::demo(false)
        };
        let mut cfg = Settings {
            profiles: vec![legacy.clone(), other.clone(), easy],
            ..Default::default()
        };
        db.save(&cfg).unwrap();
        db.remember_session(legacy.id, &Secret::new("test"))
            .unwrap();
        cfg.profiles[0].device_id = Some(legacy.terminal_id());
        cfg.profiles[0].alias = "renamed".into();
        cfg.profiles[0].skip_node_certificate_check = true;
        db.save(&cfg).unwrap();
        drop(db);
        let mut db = open();
        let mut reloaded = db.load().unwrap();
        assert_eq!(reloaded, cfg);
        assert_eq!(
            db.db
                .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap(),
            NODE_POLICY_VERSION
        );
        assert_eq!(reloaded.profiles[0].terminal_id(), legacy.id);
        assert!(reloaded.profiles[0].skip_node_certificate_check);
        assert!(!reloaded.profiles[1].skip_node_certificate_check);
        assert!(!reloaded.profiles[2].skip_node_certificate_check);
        reloaded.profiles[0].skip_node_certificate_check = false;
        db.save(&reloaded).unwrap();
        assert_eq!(db.load().unwrap(), reloaded);
        assert_eq!(
            db.db
                .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap(),
            TERMINAL_VERSION
        );
        assert_ne!(legacy.terminal_id(), other.terminal_id());
        assert_eq!(reloaded.profiles[1].terminal_id(), other.device_id.unwrap());
        assert!(db.has_session(legacy.id) && !db.has_session(other.id));
        reloaded.profiles[0].device_id = Some(Uuid::new_v4());
        db.save(&reloaded).unwrap();
        assert!(!db.has_session(legacy.id));
    }

    #[test]
    fn old_terminal_enrollment_does_not_enable_a_node_exception() {
        let profile = Profile {
            protocol: Protocol::ATrust,
            gateway: "https://vpn.example".into(),
            device_id: Some(Uuid::new_v4()),
            ..Profile::demo(false)
        };
        for consent in [true, false] {
            let mut legacy = serde_json::to_value(&profile).unwrap();
            legacy
                .as_object_mut()
                .unwrap()
                .remove("skip_node_certificate_check");
            legacy["request_trust"] = serde_json::json!(consent);
            let loaded: Profile = serde_json::from_value(legacy).unwrap();
            assert_eq!(loaded, profile);
            assert!(
                serde_json::to_value(loaded)
                    .unwrap()
                    .get("request_trust")
                    .is_none()
            );
        }
        let easy = Profile {
            protocol: Protocol::EasyConnect,
            device_id: None,
            skip_node_certificate_check: true,
            ..profile
        };
        assert_eq!(easy.validate(), Err(Fault::InvalidProfile));
    }

    #[test]
    fn selected_local_realm_survives_restart_without_reusing_an_automatic_login() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Arc::new(Memory::default());
        let open = || Store::with_vault(dir.path(), vault.clone()).unwrap();
        let mut db = open();
        let mut p = Profile::demo(false);
        p.protocol = Protocol::ATrust;
        p.gateway = "https://vpn.example".into();
        p.username = "tester".into();
        p.auto_connect = true;
        let mut legacy = serde_json::to_value(&p).unwrap();
        legacy.as_object_mut().unwrap().remove("realm_selected");
        db.db
            .execute(
                "INSERT INTO profiles(id,position,value) VALUES(?1,0,?2)",
                params![p.id.to_string(), legacy.to_string()],
            )
            .unwrap();
        let mut cfg = db.load().unwrap();
        assert_eq!(cfg.profiles[0], p);
        db.remember(p.id, &Secret::new("fixture-only")).unwrap();
        db.remember_session(p.id, &Secret::new("old-session"))
            .unwrap();
        cfg.profiles[0].realm_selected = true;
        db.save(&cfg).unwrap();
        assert!(!db.has_session(p.id) && !db.passwords().has(p.id));
        db.remember(p.id, &Secret::new("local-password")).unwrap();
        drop(db);
        let mut db = open();
        assert_eq!(
            db.db
                .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap(),
            REALM_VERSION
        );
        assert_eq!(db.load().unwrap(), cfg);
        assert!(db.passwords().has(p.id));
        cfg.profiles[0].realm = "staff".into();
        db.save(&cfg).unwrap();
        assert!(!db.passwords().has(p.id));
    }

    #[test]
    fn expiry_keeps_only_the_terminal_and_forgetting_or_switching_identity_retires_it() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Arc::new(Memory::default());
        let open = || Store::with_vault(dir.path(), vault.clone()).unwrap();
        let p = Profile {
            protocol: Protocol::ATrust,
            gateway: "vpn.example".into(),
            username: "tester".into(),
            auto_connect: true,
            ..Profile::demo(false)
        };
        let id = p.id;
        let mut cfg = Settings {
            profiles: vec![p],
            ..Default::default()
        };
        let mut db = open();
        db.save(&cfg).unwrap();
        let terminal = Secret::new("test-terminal-only-opaque");
        let session = Secret::new("test-session-private");
        db.remember_session(id, &session).unwrap();
        db.remember(id, &Secret::new("password")).unwrap();
        // Simulate a database from before the recognition-only marker.
        db.db.execute_batch("DROP TABLE terminal_only").unwrap();
        drop(db);
        let mut db = open();
        assert!(db.has_session(id) && !db.has_terminal_login(id));
        db.expire_session(id, Some(&terminal)).unwrap();
        assert!(!db.has_session(id) && db.has_terminal_login(id));
        assert!(db.session(id).unwrap().is_none());
        assert!(db.passwords().has(id));
        db.forget_password(id).unwrap();
        drop(db);
        let mut db = open();
        assert!(!db.passwords().has(id));
        assert!(
            db.terminal_login(id)
                .unwrap()
                .unwrap()
                .matches(terminal.expose().as_bytes())
        );
        assert!(
            !fs::read(dir.path().join("config.sqlite"))
                .unwrap()
                .windows(terminal.expose().len())
                .any(|bytes| bytes == terminal.expose().as_bytes())
        );
        assert_eq!(vault.0.read().unwrap().len(), 1);
        db.remember_session(id, &session).unwrap();
        assert!(db.has_session(id) && !db.has_terminal_login(id));
        assert!(db.terminal_login(id).unwrap().is_none());
        db.expire_session(id, Some(&terminal)).unwrap();
        db.forget(id).unwrap();
        assert!(vault.0.read().unwrap().is_empty());
        db.expire_session(id, Some(&terminal)).unwrap();
        cfg.profiles[0].realm = "new".into();
        db.save(&cfg).unwrap();
        assert!(!db.has_terminal_login(id) && vault.0.read().unwrap().is_empty());
        db.remember_session(id, &session).unwrap();
        db.db
            .execute_batch(
                "CREATE TRIGGER fail_marker BEFORE INSERT ON terminal_only
            BEGIN SELECT RAISE(ABORT,'test'); END;",
            )
            .unwrap();
        assert_eq!(db.expire_session(id, Some(&terminal)), Err(Fault::Storage));
        assert!(!db.sessions().has(id) && vault.0.read().unwrap().is_empty());
    }

    #[test]
    fn plugin_options_roundtrip_and_credentials_follow_only_their_owner() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Arc::new(Memory::default());
        let open = || Store::with_vault(dir.path(), vault.clone()).unwrap();
        let mut db = open();
        let version = |db: &Store| {
            db.db
                .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap()
        };
        let profile = |protocol: Protocol| Profile {
            protocol,
            alias: protocol.label().into(),
            username: "fixture".into(),
            gateway: "https://vpn.example.test".into(),
            auto_connect: true,
            ..Profile::demo(false)
        };
        let mut cfg = Settings::default();
        for protocol in [Protocol::FortiClient, Protocol::AnyConnect] {
            let mut p = profile(protocol);
            p.realm = "staff".into();
            cfg.profiles.push(p);
            db.save(&cfg).unwrap();
            assert_eq!(version(&db), PLUGIN_OPTIONS_VERSION);
        }
        let mut ts = profile(Protocol::Tailscale);
        ts.options = ConnectionOptions::Tailnet {
            headscale: true,
            accept_routes: false,
        };
        let mut relay = profile(Protocol::PagaGateway);
        relay.options = ConnectionOptions::Relay {
            fingerprint: [2; 32],
            check: Target::new("db.corp.test", 443).unwrap(),
        };
        let (a, b) = (ts.id, relay.id);
        cfg.profiles.extend([ts, relay]);
        db.save(&cfg).unwrap();
        assert_eq!(
            db.remember(a, &Secret::new("unpersistable")),
            Err(Fault::InvalidProfile)
        );
        assert_eq!(
            db.remember_session(b, &Secret::new("unsupported")),
            Err(Fault::InvalidProfile)
        );
        db.remember_session(a, &Secret::new("fixture-device-identity"))
            .unwrap();
        db.remember(b, &Secret::new("fixture-relay-token")).unwrap();
        drop(db);
        let mut db = open();
        assert_eq!(version(&db), PLUGIN_OPTIONS_VERSION);
        assert_eq!(db.load().unwrap().profiles, cfg.profiles);
        let sqlite = fs::read(dir.path().join("config.sqlite")).unwrap();
        for marker in ["fixture-device-identity", "fixture-relay-token"] {
            assert!(
                !sqlite
                    .windows(marker.len())
                    .any(|data| data == marker.as_bytes())
            );
        }
        // An invalid replacement must roll back both reference retirement
        // and the configuration itself.
        let mut bad = cfg.clone();
        bad.profiles[2].username = "other".into();
        bad.profiles[3].options = ConnectionOptions::Standard;
        assert!(db.save(&bad).is_err());
        assert!(db.has_session(a) && db.passwords().has(b));
        assert_eq!(db.load().unwrap().profiles, cfg.profiles);
        cfg.profiles[2].options = ConnectionOptions::Tailnet {
            headscale: true,
            accept_routes: true,
        };
        cfg.profiles[3].options = ConnectionOptions::Relay {
            fingerprint: [2; 32],
            check: Target::new("db.corp.test", 80).unwrap(),
        };
        db.save(&cfg).unwrap();
        assert!(db.has_session(a) && db.passwords().has(b));
        cfg.profiles[2].gateway = TAILSCALE_CONTROL.into();
        cfg.profiles[2].options = ConnectionOptions::Tailnet {
            headscale: false,
            accept_routes: false,
        };
        db.save(&cfg).unwrap();
        assert!(!db.has_session(a) && db.passwords().has(b));
        cfg.profiles[3].options = ConnectionOptions::Relay {
            fingerprint: [3; 32],
            check: Target::new("db.corp.test", 80).unwrap(),
        };
        db.save(&cfg).unwrap();
        assert!(vault.0.read().unwrap().is_empty());
        db.save(&Settings::default()).unwrap();
        assert_eq!(version(&db), BASE_VERSION);
    }
    #[test]
    fn automatic_session_is_independent_private_and_scoped_to_login() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Arc::new(Memory::default());
        let open = || Store::with_vault(dir.path(), vault.clone()).unwrap();
        let mut p = Profile::demo(false);
        p.protocol = Protocol::ATrust;
        p.gateway = "vpn.example".into();
        p.username = "tester".into();
        let id = p.id;
        let mut cfg = Settings {
            profiles: vec![p],
            ..Default::default()
        };
        let marker = "fake-session-dev-only";
        let material = Secret::new(marker);
        let mut db = open();
        db.save(&cfg).unwrap();
        assert_eq!(
            db.remember_session(id, &material),
            Err(Fault::InvalidProfile)
        );
        cfg.profiles[0].auto_connect = true;
        db.save(&cfg).unwrap();
        db.remember_session(id, &material).unwrap();
        drop(db);
        let mut db = open();
        let reader = db.sessions();
        assert!(db.session(id).unwrap().unwrap().matches(marker.as_bytes()));
        assert!(reader.get(id).unwrap().matches(marker.as_bytes()));
        assert!(!db.passwords().has(id));
        assert!(
            !fs::read(dir.path().join("config.sqlite"))
                .unwrap()
                .windows(marker.len())
                .any(|s| s == marker.as_bytes())
        );
        db.remember(id, &Secret::new("tester-password")).unwrap();
        cfg.profiles[0].auto_connect = false;
        db.save(&cfg).unwrap();
        assert!(!db.has_session(id) && db.passwords().has(id));
        assert!(matches!(reader.get(id), Err(Fault::Reauthenticate)));
        cfg.profiles[0].auto_connect = true;
        db.save(&cfg).unwrap();
        db.remember_session(id, &material).unwrap();
        cfg.profiles[0].username = "other".into();
        db.save(&cfg).unwrap();
        assert!(!db.has_session(id) && !db.passwords().has(id));
        assert!(vault.0.read().unwrap().is_empty());
        db.remember_session(id, &material).unwrap();
        db.forget(id).unwrap();
        assert!(!reader.has(id));
        assert!(vault.0.read().unwrap().is_empty());
    }
    #[test]
    fn private_storage_single_instance_reopen_and_revoke() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Arc::new(Memory::default());
        let open = || Store::with_vault(dir.path(), vault.clone());
        let mut db = open().unwrap();
        assert!(matches!(open(), Err(Fault::AlreadyRunning)));
        let mut p = Profile::demo(false);
        p.protocol = Protocol::ATrust;
        p.gateway = "vpn.example".into();
        p.username = "tester".into();
        let mut cfg = Settings {
            profiles: vec![p.clone()],
            entries: vec![Entry::socks(Some(p.id), 11080)],
            ..Default::default()
        };
        db.save(&cfg).unwrap();
        assert!(!db.passwords().has(p.id));
        let marker = "pgl-test-do-not-persist-password";
        db.remember(p.id, &Secret::new(marker)).unwrap();
        drop(db);
        let mut db = open().unwrap();
        assert_eq!(db.load().unwrap(), cfg);
        assert_eq!(db.passwords().get(p.id).unwrap().expose(), marker);
        assert!(
            !fs::read(dir.path().join("config.sqlite"))
                .unwrap()
                .windows(marker.len())
                .any(|w| w == marker.as_bytes())
        );
        let mut bad = cfg.clone();
        bad.entries.push(Entry::socks(None, 11080));
        assert_eq!(db.save(&bad), Err(Fault::PortInUse));
        assert_eq!(db.load().unwrap(), cfg);
        cfg.profiles[0].alias = "Renamed".into();
        db.save(&cfg).unwrap();
        assert_eq!(db.passwords().get(p.id).unwrap().expose(), marker);
        cfg.profiles[0].gateway = "https://VPN.example:443/".into();
        db.save(&cfg).unwrap();
        assert_eq!(db.passwords().get(p.id).unwrap().expose(), marker);
        cfg.profiles[0].gateway = "http://vpn.example:443".into();
        db.save(&cfg).unwrap();
        assert!(db.passwords().get(p.id).is_err());
        assert!(vault.0.read().unwrap().is_empty());
        db.remember(p.id, &Secret::new(marker)).unwrap();
        cfg.profiles[0].gateway = "different.example".into();
        db.save(&cfg).unwrap();
        assert!(db.passwords().get(p.id).is_err());
        assert!(vault.0.read().unwrap().is_empty());
        db.remember(p.id, &Secret::new(marker)).unwrap();
        db.save(&Settings::default()).unwrap();
        assert!(vault.0.read().unwrap().is_empty());
        assert!(!db.passwords().has(p.id));
    }
    #[test]
    fn remembered_data_node_is_scoped_and_revocable_across_reopens() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Arc::new(Memory::default());
        let open = || Store::with_vault(dir.path(), vault.clone()).unwrap();
        let mut db = open();
        let p = Profile {
            protocol: Protocol::ATrust,
            gateway: "https://gateway.test".into(),
            username: "test".into(),
            ..Profile::demo(false)
        };
        let mut cfg = Settings {
            profiles: vec![p.clone()],
            ..Default::default()
        };
        db.save(&cfg).unwrap();
        db.remember(p.id, &Secret::new("ephemeral")).unwrap();
        let cert = pagalink_contracts::NodeCertificate {
            profile: p.id,
            gateway: p.https_endpoint().unwrap(),
            endpoint: "node.test:441".into(),
            sha256: [3; 32],
            chain_sha256: [5; 32],
            expired_at: 1_262_304_000,
            name_matches: false,
        };
        cert.remember(&mut cfg.profiles[0].node_certificates);
        db.save(&cfg).unwrap();
        drop(db);
        let mut db = open();
        assert_eq!(db.load().unwrap(), cfg);
        assert_eq!(db.passwords().get(p.id).unwrap().expose(), "ephemeral");
        for mut other in [
            p.clone(),
            Profile {
                id: Uuid::new_v4(),
                ..p.clone()
            },
        ] {
            if other.id == p.id {
                other.gateway = "https://gateway.test:4430".into();
            }
            other.node_certificates.push(cert.clone());
            assert!(
                db.save(&Settings {
                    profiles: vec![other],
                    ..Default::default()
                })
                .is_err()
            );
            assert_eq!(db.load().unwrap(), cfg);
        }
        cfg.profiles[0].node_certificates.clear();
        db.save(&cfg).unwrap();
        drop(db);
        let db = open();
        assert_eq!(db.load().unwrap(), cfg);
        assert_eq!(db.passwords().get(p.id).unwrap().expose(), "ephemeral");
    }
    #[test]
    fn an_old_profile_loads_strict_and_only_the_confirmed_origin_keeps_trust() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Arc::new(Memory::default());
        let open = || Store::with_vault(dir.path(), vault.clone()).unwrap();
        let mut db = open();
        let mut p = Profile::demo(false);
        p.protocol = Protocol::EasyConnect;
        p.gateway = "https://gateway.test:4430".into();
        p.username = "test".into();
        let mut legacy = serde_json::to_value(&p).unwrap();
        legacy.as_object_mut().unwrap().remove("certificate");
        legacy.as_object_mut().unwrap().remove("node_certificates");
        db.db
            .execute(
                "INSERT INTO profiles(id,position,value) VALUES(?1,0,?2)",
                params![p.id.to_string(), legacy.to_string()],
            )
            .unwrap();
        let mut cfg = db.load().unwrap();
        assert_eq!(cfg.profiles[0], p);
        db.remember(p.id, &Secret::new("ephemeral")).unwrap();
        let cert = GatewayCertificate {
            profile: p.id,
            protocol: p.protocol,
            target: p.https_endpoint().unwrap(),
            sha256: [42; 32],
            not_after: 4_000_000_000,
            name_matches: false,
        };
        cfg.profiles[0].certificate = Some(cert.clone());
        let mut other = cfg.clone();
        other.profiles[0].username = "another".into();
        assert_eq!(
            db.save_confirmed_certificate(&other, p.id),
            Err(Fault::Stale)
        );
        db.save_confirmed_certificate(&cfg, p.id).unwrap();
        assert!(db.passwords().has(p.id));
        // A normal removal and re-addition must invalidate the stored value.
        cfg.profiles[0].certificate = None;
        db.save(&cfg).unwrap();
        assert!(!db.passwords().has(p.id));
        db.remember(p.id, &Secret::new("ephemeral")).unwrap();
        cfg.profiles[0].certificate = Some(cert.clone());
        db.save(&cfg).unwrap();
        drop(db);
        let mut db = open();
        assert_eq!(db.load().unwrap(), cfg);
        assert_eq!(
            db.db
                .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap(),
            CERTIFICATE_VERSION
        );
        assert!(!db.passwords().has(p.id));
        db.remember(p.id, &Secret::new("test")).unwrap();
        cfg.profiles[0].alias = "New name".into();
        db.save(&cfg).unwrap();
        assert!(db.passwords().has(p.id));
        for gateway in [
            "http://gateway.test:4430",
            "gateway.test",
            "https://other.test:4430",
        ] {
            let mut altered = cfg.clone();
            altered.profiles[0].gateway = gateway.into();
            assert_eq!(db.save(&altered), Err(Fault::InvalidGateway));
            assert_eq!(db.load().unwrap(), cfg);
        }
        p.id = Uuid::new_v4();
        assert!(!cert.applies_to(&p));
        p.id = cert.profile;
        p.protocol = Protocol::ATrust;
        assert!(!cert.applies_to(&p));
        cfg.profiles[0].certificate = None;
        db.save(&cfg).unwrap();
        assert!(vault.0.read().unwrap().is_empty());
        assert_eq!(
            db.db
                .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap(),
            BASE_VERSION
        );
        drop(db);
        assert_eq!(open().load().unwrap(), cfg);
    }

    #[test]
    fn failed_commit_preserves_original_password_and_trust() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Arc::new(Memory::default());
        let mut db = Store::with_vault(dir.path(), vault.clone()).unwrap();
        let mut p = Profile::demo(false);
        p.protocol = Protocol::EasyConnect;
        p.gateway = "https://vpn.test:4430".into();
        p.username = "tester".into();
        let mut cfg = Settings {
            profiles: vec![p.clone()],
            ..Default::default()
        };
        db.save(&cfg).unwrap();
        db.remember(p.id, &Secret::new("original")).unwrap();
        // Every INSERT succeeds. A deferred foreign key fails only on COMMIT.
        db.db.execute_batch("CREATE TABLE fail_commit(id TEXT REFERENCES profiles(id) DEFERRABLE INITIALLY DEFERRED);
            CREATE TRIGGER fail_save AFTER INSERT ON profiles BEGIN
                INSERT INTO fail_commit(id) VALUES('absent');
            END;").unwrap();
        cfg.profiles[0].certificate = Some(GatewayCertificate {
            profile: p.id,
            protocol: p.protocol,
            target: p.https_endpoint().unwrap(),
            sha256: [1; 32],
            not_after: 4_000_000_000,
            name_matches: true,
        });
        assert_eq!(db.save(&cfg), Err(Fault::Storage));
        assert!(!db.cleanup_pending());
        assert_eq!(db.load().unwrap().profiles[0], p);
        assert!(db.passwords().get(p.id).unwrap().matches(b"original"));
        drop(db);
        let db = Store::with_vault(dir.path(), vault).unwrap();
        assert!(db.passwords().get(p.id).unwrap().matches(b"original"));
    }

    #[test]
    fn blocked_vault_cleanup_cannot_restore_a_retired_password_or_delete_a_new_one() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Arc::new(Memory::default());
        let open = || Store::with_vault(dir.path(), vault.clone()).unwrap();
        let mut db = open();
        let mut cfg = Settings::default();
        for name in ["a", "b"] {
            let mut p = Profile::demo(false);
            p.protocol = Protocol::EasyConnect;
            p.gateway = format!("https://{name}.test");
            p.username = "tester".into();
            cfg.profiles.push(p);
        }
        db.save(&cfg).unwrap();
        let b = cfg.profiles[1].id;
        *vault.1.write().unwrap() = Some(b);
        for p in &mut cfg.profiles {
            db.remember(p.id, &Secret::new("old")).unwrap();
            p.certificate = Some(GatewayCertificate {
                profile: p.id,
                protocol: p.protocol,
                target: p.https_endpoint().unwrap(),
                sha256: [2; 32],
                not_after: 4_000_000_000,
                name_matches: true,
            });
        }
        db.save(&cfg).unwrap();
        assert!(db.cleanup_pending());
        assert_eq!(db.load().unwrap(), cfg);
        assert_eq!(vault.0.read().unwrap().len(), 1);
        assert!(cfg.profiles.iter().all(|p| !db.passwords().has(p.id)));
        drop(db);
        let mut db = open();
        assert!(db.cleanup_pending());
        assert!(matches!(db.passwords().get(b), Err(Fault::Reauthenticate)));
        db.remember(b, &Secret::new("new")).unwrap();
        drop(db);
        *vault.1.write().unwrap() = None;
        let mut db = open();
        assert!(!db.cleanup_pending());
        assert!(db.passwords().get(b).unwrap().matches(b"new"));
        assert_eq!(vault.0.read().unwrap().len(), 1);
        db.forget(b).unwrap();
        assert!(vault.0.read().unwrap().is_empty());
    }

    #[test]
    fn mihomo_choices_reopen_but_no_longer_accept_enterprise_routes_or_mappings() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Arc::new(Memory::default());
        let open = || Store::with_vault(dir.path(), vault.clone()).unwrap();
        let mut store = open();
        let profile = Profile {
            protocol: Protocol::Mihomo,
            gateway: "https://subscription.test".into(),
            options: ConnectionOptions::Mihomo {
                subscription: Uuid::new_v4(),
            },
            ..Profile::demo(false)
        };
        let id = profile.id;
        let mut cfg = Settings {
            profiles: vec![profile],
            clash_defaults: [(
                id,
                wire::ClashDefaults {
                    mode: Some(wire::ClashMode::Global),
                    choices: [("a".repeat(64), "b".repeat(64))].into(),
                },
            )]
            .into(),
            rules: vec![Rule {
                id: Uuid::new_v4(),
                profile: id,
                kind: RuleKind::Explicit,
                pattern: Pattern::parse("fd02:1234::1/64").unwrap(),
                port: Some(8443),
            }],
            entries: vec![Entry::forward(
                id,
                22001,
                Target::mapping("[2001:db8::1]:443").unwrap(),
            )],
            ..Default::default()
        };
        cfg.entries[0].enabled = true;
        assert_eq!(store.save(&cfg), Err(Fault::InvalidProfile));
        cfg.entries.clear();
        assert_eq!(store.save(&cfg), Err(Fault::InvalidProfile));
        cfg.rules.clear();
        cfg.egress.reconcile(&cfg.profiles);
        let link = Secret::new("https://subscription.test/private?source=fixture");
        store
            .save_subscription(&Arc::new(cfg.clone()), id, &link)
            .unwrap();
        assert_eq!(
            store
                .db
                .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap(),
            EGRESS_VERSION
        );
        let row: String = store
            .db
            .query_row("SELECT value FROM profiles", [], |r| r.get(0))
            .unwrap();
        assert!(!row.contains("private") && row.contains(&"b".repeat(64)));
        let mut invalid = cfg.clone();
        invalid
            .clash_defaults
            .get_mut(&id)
            .unwrap()
            .choices
            .insert("Group".into(), "Node".into());
        assert_eq!(store.save(&invalid), Err(Fault::InvalidProfile));
        drop(store);
        let store = open();
        let saved = store.load().unwrap();
        assert_eq!(saved, cfg);
        assert!(saved.manual_routes(id).is_empty());
        assert!(
            store
                .passwords()
                .get(id)
                .unwrap()
                .matches(link.expose().as_bytes())
        );
    }

    #[test]
    fn group_binding_round_trip_is_source_scoped_and_versioned() {
        let dir = tempfile::tempdir().unwrap();
        let open = || Store::with_vault(dir.path(), Arc::new(Memory::default())).unwrap();
        let mut db = open();
        let source = Uuid::new_v4();
        let p = Profile {
            protocol: Protocol::Mihomo,
            options: ConnectionOptions::Mihomo {
                subscription: source,
            },
            gateway: "https://subscription.test".into(),
            ..Profile::demo(false)
        };
        let key = wire::ClashGroupKey::new(source, "PrivateGroup");
        assert_ne!(
            key,
            wire::ClashGroupKey::new(Uuid::new_v4(), "PrivateGroup")
        );
        let mut settings = Settings {
            rules: vec![Rule {
                id: Uuid::new_v4(),
                profile: p.id,
                kind: RuleKind::ClashGroup(key),
                pattern: Pattern::parse("*.example.test").unwrap(),
                port: Some(8443),
            }],
            profiles: vec![p],
            ..Default::default()
        };
        assert_eq!(db.save(&settings), Err(Fault::InvalidProfile));
        let legacy = settings.rules.pop().unwrap();
        db.save(&settings).unwrap();
        let tx = db.db.transaction().unwrap();
        Store::insert_rule(&tx, &legacy).unwrap();
        tx.execute_batch("DROP TABLE egress; PRAGMA user_version=14;")
            .unwrap();
        tx.commit().unwrap();
        let version = |db: &Store| {
            db.db
                .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap()
        };
        assert_eq!(version(&db), 14);
        let row: String = db
            .db
            .query_row("SELECT value FROM rules", [], |r| r.get(0))
            .unwrap();
        assert!(!row.contains("PrivateGroup"));
        drop(db);
        let mut db = open();
        let mut settings = db.load().unwrap();
        assert_eq!(settings.egress.selected, Some(legacy.profile));
        assert!(settings.rules.is_empty());
        assert_eq!(settings.egress.rules[0].id, legacy.id);
        assert_eq!(settings.egress.rules[0].port, Some(8443));
        assert!(settings.egress.subscriptions.is_empty());
        assert_eq!(
            settings.egress.remove_group(settings.egress.groups[0].id),
            Err(Fault::InvalidProfile)
        );
        let mut invalid = settings.clone();
        invalid.profiles[0] = Profile {
            id: settings.profiles[0].id,
            ..Profile::demo(true)
        };
        assert_eq!(db.save(&invalid), Err(Fault::InvalidProfile));
        assert_eq!(db.load().unwrap(), settings);
        settings.egress.rules.clear();
        settings
            .egress
            .remove_group(settings.egress.groups[0].id)
            .unwrap();
        db.save(&settings).unwrap();
        assert_eq!(version(&db), EGRESS_VERSION);
    }

    #[test]
    fn old_ip_bindings_migrate_atomically_and_retain_port_order_and_owner() {
        let dir = tempfile::tempdir().unwrap();
        let open = || Store::with_vault(dir.path(), Arc::new(Memory::default()));
        let mut store = open().unwrap();
        let mut cfg = Settings::default();
        for _ in 0..2 {
            let mut p = Profile::demo(false);
            p.gateway = "https://vpn.test".into();
            p.protocol = Protocol::EasyConnect;
            cfg.rules.push(Rule {
                id: Uuid::new_v4(),
                profile: p.id,
                kind: RuleKind::SupplementalBinding,
                port: Some(8443),
                pattern: Pattern::parse("10.1.2.0/24").unwrap(),
            });
            cfg.profiles.push(p);
        }
        store.save(&cfg).unwrap();
        store
            .db
            .execute_batch(
                "UPDATE rules SET value=json_set(value, '$.kind', 'Manual');
            PRAGMA user_version=3;
            CREATE TRIGGER fail_migrate BEFORE UPDATE ON rules WHEN old.rowid = 2
            BEGIN SELECT RAISE(ABORT,'fixture'); END;",
            )
            .unwrap();
        drop(store);
        assert!(matches!(open(), Err(Fault::Storage)));
        let db = Connection::open(dir.path().join("config.sqlite")).unwrap();
        let count = || {
            db.query_row(
                "SELECT count(*) FROM rules WHERE json_extract(value, '$.kind')='Manual'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap()
        };
        let version = || {
            db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap()
        };
        assert_eq!((count(), version()), (2, 3));
        db.execute_batch("DROP TRIGGER fail_migrate").unwrap();
        for _ in 0..2 {
            let store = open().unwrap();
            let got = store.load().unwrap();
            assert_eq!((count(), version()), (0, BINDINGS_VERSION));
            assert_eq!(got, cfg);
            for r in &got.rules {
                assert!(r.kind.is_binding());
                let routes = got.manual_routes(r.profile);
                assert_eq!(routes.len(), 1);
                assert_eq!((routes[0].first, routes[0].last), (8443, 8443));
            }
        }
    }

    #[test]
    fn failed_migration_rolls_back_and_future_version_is_untouched() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE rules(x); INSERT INTO rules VALUES(42)")
            .unwrap();
        assert_eq!(migrate(&mut db), Err(Fault::Storage));
        assert!(db.prepare("SELECT * FROM profiles").is_err());
        assert_eq!(
            db.query_row("SELECT x FROM rules", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            42
        );
        db.pragma_update(None, "user_version", 42).unwrap();
        assert_eq!(migrate(&mut db), Err(Fault::NewerDatabase));
        assert_eq!(
            db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap(),
            42
        );
    }
}
