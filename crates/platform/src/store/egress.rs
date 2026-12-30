//! Cross-subscription policy is a single ordered snapshot. Only source-scoped
//! hashes, never decrypted provider group names, are persisted here.
use super::*;
use wire::ClashGroupKey;

impl Store {
    pub(super) fn read_egress(db: &Connection) -> Result<EgressConfig> {
        let version: i64 = db
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .map_err(store_error)?;
        if version < EGRESS_VERSION {
            return Ok(EgressConfig::default());
        }
        let row: (Option<String>, String, String, String) = db
            .query_row(
                "SELECT selected,egress_groups,egress_rules,egress_mappings FROM egress WHERE id=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .map_err(store_error)?;
        Ok(EgressConfig {
            selected: row
                .0
                .map(|v| Uuid::parse_str(&v).map_err(|_| Fault::Storage))
                .transpose()?,
            groups: serde_json::from_str(&row.1).map_err(|_| Fault::Storage)?,
            rules: serde_json::from_str(&row.2).map_err(|_| Fault::Storage)?,
            subscriptions: serde_json::from_str(&row.3).map_err(|_| Fault::Storage)?,
        })
    }

    pub(super) fn write_egress(
        tx: &rusqlite::Transaction<'_>,
        config: &EgressConfig,
    ) -> Result<()> {
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS egress(
            id INTEGER PRIMARY KEY CHECK(id=1), selected TEXT, egress_groups TEXT NOT NULL,
            egress_rules TEXT NOT NULL, egress_mappings TEXT NOT NULL);",
        )
        .map_err(store_error)?;
        tx.execute(
            "INSERT OR REPLACE INTO egress VALUES(1,?1,?2,?3,?4)",
            params![
                config.selected.map(|id| id.to_string()),
                json(&config.groups)?,
                json(&config.rules)?,
                json(&config.subscriptions)?
            ],
        )
        .map_err(store_error)?;
        Ok(())
    }

    pub(super) fn migrate_egress(&mut self) -> Result<()> {
        let version: i64 = self
            .db
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .map_err(store_error)?;
        if !(MIHOMO_VERSION..EGRESS_VERSION).contains(&version) {
            return Ok(());
        }
        let previous = Self::read_settings(&self.db)?;
        let exits: HashMap<_, _> = previous
            .profiles
            .iter()
            .filter(|p| p.protocol.is_egress())
            .map(|p| (p.id, p))
            .collect();
        // Mobile also uses the v16 vault. Opening it must not create a
        // desktop-only table and prevent a roll-back of the mobile client.
        if exits.is_empty()
            && (version < WRAPPED_VERSION || cfg!(any(target_os = "android", target_os = "ios")))
        {
            return Ok(());
        }
        // A legacy vault read can itself upgrade a sealed credential through a
        // different SQLite connection. Finish these reads before BEGIN IMMEDIATE.
        let mut known = HashSet::new();
        for (&id, profile) in &exits {
            if previous.has_clash_bindings(id)
                && let Some(source) = profile.clash_source()
                && let Ok(Some(state)) = self.read_clash_policy(profile).and_then(|read| read())
            {
                known.extend(
                    state
                        .group_names()
                        .map(|name| (id, ClashGroupKey::new(source, name))),
                );
            }
        }
        let mut config = EgressConfig::default();
        config.reconcile(&previous.profiles);
        let mut groups = HashMap::new();
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(store_error)?;
        if Self::read_settings(&tx)? != previous {
            return Err(Fault::Stale);
        }
        for entry in &previous.entries {
            if matches!(entry.kind, EntryKind::Forward { profile, .. } if exits.contains_key(&profile))
            {
                tx.execute("DELETE FROM entries WHERE id=?1", [entry.id.to_string()])
                    .map_err(store_error)?;
            }
        }
        for rule in previous
            .rules
            .iter()
            .filter(|r| exits.contains_key(&r.profile))
        {
            tx.execute("DELETE FROM rules WHERE id=?1", [rule.id.to_string()])
                .map_err(store_error)?;
            let key = match rule.kind {
                RuleKind::Preferred { .. } => continue,
                RuleKind::ClashGroup(key) => Some(key),
                // Older explicit assignments had no group. Preserve their
                // targets as unmapped rather than assuming a new exit.
                _ => None,
            };
            let group = *groups.entry((rule.profile, key)).or_insert_with(|| {
                let id = Uuid::new_v4();
                config.groups.push(EgressGroup {
                    id,
                    name: format!("已迁移分组 #{}", config.groups.len() + 1),
                });
                if let Some(key) = key
                    && known.contains(&(rule.profile, key))
                {
                    config
                        .subscriptions
                        .entry(rule.profile)
                        .or_default()
                        .group_map
                        .insert(id, key);
                }
                id
            });
            config.rules.push(EgressRule {
                id: rule.id,
                enabled: true,
                matcher: EgressMatcher::from_pattern(rule.pattern.clone())?,
                port: rule.port,
                transport: None,
                action: EgressAction::Group(group),
            });
        }
        config.validate(&previous.profiles)?;
        Self::write_egress(&tx, &config)?;
        tx.pragma_update(None, "user_version", EGRESS_VERSION)
            .map_err(store_error)?;
        tx.commit().map_err(store_error)
    }
}
