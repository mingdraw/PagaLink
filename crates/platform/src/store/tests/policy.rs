use super::*;
use wire::{ClashCatalog, ClashGroup, ClashHit, ClashMode, ClashRoute, ClashState};

fn settings() -> Arc<Settings> {
    Arc::new(Settings {
        profiles: vec![Profile {
            protocol: Protocol::Mihomo,
            gateway: "https://subscription.test".into(),
            options: ConnectionOptions::Mihomo {
                subscription: Uuid::new_v4(),
            },
            ..Profile::demo(false)
        }],
        ..Default::default()
    })
}

fn example(name: &str) -> ClashState {
    ClashState {
        mode: ClashMode::Rule,
        nodes: 2,
        rules: 1,
        limited: false,
        warning: None,
        groups: vec![ClashGroup {
            name: name.into(),
            selected: Some(1),
            members: vec!["private-node".into(), "DIRECT".into()],
        }],
        catalog: Some(Arc::new(ClashCatalog {
            routes: vec![ClashRoute {
                target: name.into(),
                hit: ClashHit {
                    table: String::new(),
                    index: 1,
                    text: format!("DOMAIN,private-rule.test,{name}"),
                },
            }],
            ..Default::default()
        })),
    }
}

fn read(store: &Store, cfg: &Settings) -> Result<Option<ClashState>> {
    store.read_clash_policy(&cfg.profiles[0])?()
}

#[test]
fn empty_v16_vault_migrates_only_on_desktop_and_reopens_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(Memory::default());
    let open = || Store::with_vault(dir.path(), vault.clone()).unwrap();
    let store = open();
    let initial = store.load().unwrap();
    store
        .db
        .pragma_update(None, "user_version", WRAPPED_VERSION)
        .unwrap();
    drop(store);
    let desktop = !cfg!(any(target_os = "android", target_os = "ios"));
    for _ in 0..2 {
        let store = open();
        assert_eq!(store.load().unwrap(), initial);
        assert_eq!(store.db.table_exists(None, "egress").unwrap(), desktop);
        let version: i64 = store
            .db
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(
            version,
            if desktop {
                EGRESS_VERSION
            } else {
                WRAPPED_VERSION
            }
        );
    }
}

#[test]
fn v16_egress_migration_preserves_sealed_cache_and_rolls_back_on_failure() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(Memory::default());
    let open = || Store::with_vault(dir.path(), vault.clone());
    let mut cfg = settings();
    let first = cfg.profiles[0].clone();
    let mut second = settings().profiles[0].clone();
    second.alias = "Second".into();
    let vpn = Profile::demo(true);
    Arc::make_mut(&mut cfg)
        .profiles
        .extend([second.clone(), vpn.clone()]);
    let source = first.clash_source().unwrap();
    let cache =
        wire::ClashCache::new(source, 8, ClashMode::Rule, vec![1], b"original-archive").unwrap();
    let mut store = open().unwrap();
    store
        .save_clash_cache(
            &cfg,
            first.id,
            Some(&Secret::new("https://subscription.test/key")),
            &example("private-group"),
            &cache,
        )
        .unwrap();
    let key = wire::ClashGroupKey::new(source, "private-group");
    let tx = store.db.transaction().unwrap();
    for (profile, kind, host) in [
        (first.id, RuleKind::ClashGroup(key), "*.test.example"),
        (second.id, RuleKind::ClashGroup(key), "2001:db8::/64"),
        (first.id, RuleKind::Preferred { last: 443 }, "site.example"),
        (vpn.id, RuleKind::Explicit, "office.example"),
    ] {
        Store::insert_rule(
            &tx,
            &Rule {
                id: Uuid::new_v4(),
                profile,
                kind,
                pattern: Pattern::parse(host).unwrap(),
                port: Some(443),
            },
        )
        .unwrap();
    }
    for (id, port) in [(first.id, 22001), (vpn.id, 22002)] {
        let entry = Entry::forward(id, port, Target::new("service.test", 443).unwrap());
        tx.execute(
            "INSERT INTO entries(id,profile_id,port,value) VALUES(?1,?2,?3,?4)",
            params![
                entry.id.to_string(),
                id.to_string(),
                port,
                json(&entry).unwrap()
            ],
        )
        .unwrap();
    }
    tx.execute_batch(
        "DROP TABLE egress; PRAGMA user_version=16;
        CREATE TRIGGER fail BEFORE DELETE ON rules BEGIN SELECT RAISE(ABORT,'fixture'); END;",
    )
    .unwrap();
    tx.commit().unwrap();
    drop(store);
    assert!(matches!(open(), Err(Fault::Storage)));
    let db = Connection::open(dir.path().join("config.sqlite")).unwrap();
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM entries", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        2
    );
    assert_eq!(
        db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        16
    );
    assert!(!db.table_exists(None, "egress").unwrap());
    db.execute_batch("DROP TRIGGER fail").unwrap();
    let mut store = open().unwrap();
    let mut saved = store.load().unwrap();
    assert_eq!(saved.entries.len(), 1);
    assert_eq!(saved.entries[0].kind.profile(), Some(vpn.id));
    assert_eq!(saved.rules.len(), 1);
    assert_eq!(saved.rules[0].profile, vpn.id);
    assert_eq!(saved.egress.selected, Some(first.id));
    assert_eq!(saved.egress.rules.len(), 2);
    assert_eq!(saved.egress.rules[0].matcher.to_string(), "*.test.example");
    assert_eq!(saved.egress.rules[1].matcher.to_string(), "2001:db8::/64");
    assert_eq!(
        saved.egress.subscriptions[&first.id].group_map[&saved.egress.groups[0].id],
        key
    );
    assert!(!saved.egress.subscriptions.contains_key(&second.id));
    assert!(!json(&saved.egress).unwrap().contains("private-group"));
    assert_eq!(
        store.clash_cache_reader().unwrap()(&first)
            .unwrap()
            .archive(),
        b"original-archive"
    );
    assert_eq!(
        read(&store, &saved).unwrap(),
        Some(example("private-group"))
    );
    saved.profiles.remove(0);
    saved.egress.reconcile(&saved.profiles);
    store.save(&saved).unwrap();
    drop(store);
    let next = open().unwrap().load().unwrap();
    assert_eq!(next.egress.selected, Some(second.id));
    assert!(next.egress.subscriptions.is_empty());
    assert_eq!(next.egress.rules, saved.egress.rules);
}

#[test]
fn migrated_bindings_above_editor_limits_remain_usable_but_cannot_grow() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(Memory::default());
    let open = || Store::with_vault(dir.path(), vault.clone()).unwrap();
    let mut store = open();
    let cfg = settings();
    let first = &cfg.profiles[0];
    store.save(&cfg).unwrap();
    let source = first.clash_source().unwrap();
    let tx = store.db.transaction().unwrap();
    for index in 0..=MAX_EGRESS_RULES {
        let name = format!("group-{}", index % (MAX_EGRESS_GROUPS + 1));
        Store::insert_rule(
            &tx,
            &Rule {
                id: Uuid::new_v4(),
                profile: first.id,
                kind: RuleKind::ClashGroup(wire::ClashGroupKey::new(source, &name)),
                pattern: Pattern::parse(&format!("host-{index}.test")).unwrap(),
                port: None,
            },
        )
        .unwrap();
    }
    tx.execute_batch("DROP TABLE egress; PRAGMA user_version=16;")
        .unwrap();
    tx.commit().unwrap();
    drop(store);
    let mut store = open();
    let mut saved = store.load().unwrap();
    assert_eq!(saved.egress.rules.len(), MAX_EGRESS_RULES + 1);
    assert_eq!(saved.egress.groups.len(), MAX_EGRESS_GROUPS + 1);
    let target = Target::new(&format!("host-{MAX_EGRESS_RULES}.test"), 443).unwrap();
    let (index, last) = saved.egress.first_match(&target, Transport::Udp).unwrap();
    assert_eq!(index as usize, MAX_EGRESS_RULES + 1);
    assert!(
        wire::ClashOverride {
            rule_index: index,
            label: last.label(),
            action: wire::ClashAction::Reject,
        }
        .valid()
    );
    saved.egress.rules[0].enabled = false;
    store.save(&saved).unwrap();
    let mut extra = saved.egress.rules[0].clone();
    extra.id = Uuid::new_v4();
    saved.egress.rules.push(extra);
    assert_eq!(store.save(&saved), Err(Fault::InvalidProfile));
    saved.egress.rules.truncate(MAX_EGRESS_RULES);
    store.save(&saved).unwrap();
    assert_eq!(store.load().unwrap().egress, saved.egress);
}

#[test]
fn large_rule_catalog_reopens_and_keeps_old_readers_out_after_removal() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(Memory::default());
    let open = || Store::with_vault(dir.path(), vault.clone()).unwrap();
    let cfg = settings();
    let id = cfg.profiles[0].id;
    let mut state = example("Group");
    state.rules = 9134;
    let routes = &mut Arc::make_mut(state.catalog.as_mut().unwrap()).routes;
    let first = routes[0].clone();
    for index in 2..=state.rules {
        let mut row = first.clone();
        row.hit.index = index;
        routes.push(row);
    }
    let version = |store: &Store| {
        store
            .db
            .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap()
    };
    let mut store = open();
    let link = Secret::new("https://subscription.test/config");
    store
        .save_clash_policy(&cfg, id, Some(&link), &state)
        .unwrap();
    assert_eq!(version(&store), EGRESS_VERSION);
    drop(store);
    let mut store = open();
    assert_eq!(read(&store, &cfg).unwrap(), Some(state));
    store.save_shared(&cfg).unwrap();
    assert_eq!(version(&store), EGRESS_VERSION);
    store.save(&Settings::default()).unwrap();
    assert_eq!(version(&store), EGRESS_VERSION);
}

fn verify_cache(open: impl Fn() -> Store) {
    let mut cfg = settings();
    let id = cfg.profiles[0].id;
    let link = Secret::new("https://subscription.test/first?token=example");
    let mut store = open();
    let initial = example("private-group");
    store
        .save_clash_policy(&cfg, id, Some(&link), &initial)
        .unwrap();
    let key = store.password_key(id);
    let version: i64 = store
        .db
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, EGRESS_VERSION);
    let path = store.db.path().unwrap();
    let bytes = std::fs::read(path).unwrap();
    for text in [
        "private-group",
        "private-node",
        "private-rule.test",
        "first?token=example",
    ] {
        assert!(!bytes.windows(text.len()).any(|s| s == text.as_bytes()));
    }
    drop(store);
    let mut store = open();
    assert_eq!(read(&store, &cfg).unwrap(), Some(initial.clone()));
    Arc::make_mut(&mut cfg).profiles[0].alias = "offline edit".into();
    Arc::make_mut(&mut cfg).clash_defaults.insert(
        id,
        wire::ClashDefaults {
            mode: Some(ClashMode::Global),
            ..Default::default()
        },
    );
    store.save_shared(&cfg).unwrap();
    assert_eq!(read(&store, &cfg).unwrap(), Some(initial.clone()));
    let updated = example("updated");
    store.save_clash_policy(&cfg, id, None, &updated).unwrap();
    assert_eq!(store.password_key(id), key);
    assert_eq!(read(&store, &cfg).unwrap(), Some(updated.clone()));
    let mut replacement = cfg.clone();
    Arc::make_mut(&mut replacement).profiles[0].options = ConnectionOptions::Mihomo {
        subscription: Uuid::new_v4(),
    };
    assert_eq!(read(&store, &replacement), Err(Fault::Vault));
    assert_eq!(
        store.save_clash_policy(&replacement, id, None, &initial),
        Err(Fault::Stale)
    );
    let next = Secret::new("https://subscription.test/other");
    store.db.execute_batch("CREATE TRIGGER fail_edit BEFORE INSERT ON clash_policies BEGIN SELECT RAISE(ABORT,'fail'); END;").unwrap();
    assert_eq!(
        store.save_clash_policy(&replacement, id, Some(&next), &initial),
        Err(Fault::Storage)
    );
    assert_eq!(store.load().unwrap(), *cfg);
    assert_eq!(read(&store, &cfg).unwrap(), Some(updated));
    assert_eq!(store.password_key(id), key);
    store.db.execute_batch("DROP TRIGGER fail_edit").unwrap();
    store
        .save_clash_policy(&replacement, id, Some(&next), &initial)
        .unwrap();
    assert_ne!(store.password_key(id), key);
    assert_eq!(read(&store, &replacement).unwrap(), Some(initial));
    store.forget(id).unwrap();
    assert_eq!(read(&store, &replacement), Err(Fault::Reauthenticate));
    assert!(Store::policy_key(&store.db, id).unwrap().is_none());
}

fn verify_runtime(open: impl Fn() -> Store) {
    let mut cfg = settings();
    let id = cfg.profiles[0].id;
    let source = cfg.profiles[0].clash_source().unwrap();
    let mut store = open();
    let link = Secret::new("https://subscription.test/link?sample=only");
    let editor = example("Web");
    store
        .save_clash_policy(&cfg, id, Some(&link), &editor)
        .unwrap();
    let read_cache = store.clash_cache_reader().unwrap();
    assert!(matches!(
        read_cache(&cfg.profiles[0]),
        Err(Fault::ClashCacheMissing)
    ));
    let blob = b"private-node-archive-for-tests";
    let cache = wire::ClashCache::new(source, 8, editor.mode, vec![1], blob).unwrap();
    store
        .save_clash_cache(&cfg, id, None, &editor, &cache)
        .unwrap();
    assert_eq!(
        store
            .db
            .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        EGRESS_VERSION
    );
    assert!(
        !std::fs::read(store.db.path().unwrap())
            .unwrap()
            .windows(blob.len())
            .any(|w| w == blob)
    );
    let revision = store.clash_cache_revision(id).unwrap().unwrap();
    let key = store.password_key(id);
    drop(store);
    let mut store = open();
    let read_cache = store.clash_cache_reader().unwrap();
    let loaded = read_cache(&cfg.profiles[0]).unwrap();
    assert_eq!(loaded.hours(), 8);
    assert_eq!(loaded.archive(), blob);
    Arc::make_mut(&mut cfg).profiles[0].alias = "new alias".into();
    store.save_shared(&cfg).unwrap();
    assert_eq!(read_cache(&cfg.profiles[0]).unwrap().archive(), blob);
    let fresh = example("Media");
    let next = wire::ClashCache::new(source, 1, fresh.mode, vec![1], b"new-nodes").unwrap();
    store.db.execute_batch("CREATE TRIGGER fail_cache BEFORE INSERT ON clash_runtime BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap();
    assert_eq!(
        store.save_clash_cache(&cfg, id, None, &fresh, &next),
        Err(Fault::Storage)
    );
    assert_eq!(read_cache(&cfg.profiles[0]).unwrap().archive(), blob);
    assert_eq!(read(&store, &cfg).unwrap().unwrap(), editor);
    store.db.execute_batch("DROP TRIGGER fail_cache").unwrap();
    store
        .save_clash_cache(&cfg, id, None, &fresh, &next)
        .unwrap();
    assert_eq!(store.password_key(id), key);
    assert_ne!(revision, store.clash_cache_revision(id).unwrap().unwrap());
    assert_eq!(
        read_cache(&cfg.profiles[0]).unwrap().archive(),
        b"new-nodes"
    );
    assert_eq!(read(&store, &cfg).unwrap().unwrap(), fresh);
    let mut other = cfg.clone();
    Arc::make_mut(&mut other).profiles[0].options = ConnectionOptions::Mihomo {
        subscription: Uuid::new_v4(),
    };
    assert!(matches!(
        read_cache(&other.profiles[0]),
        Err(Fault::ClashCacheMissing)
    ));
    assert_eq!(
        store.save_clash_cache(&other, id, Some(&link), &editor, &cache),
        Err(Fault::Stale)
    );
    store
        .db
        .execute(
            "UPDATE clash_runtime SET payload=(SELECT payload FROM clash_policies)",
            [],
        )
        .unwrap();
    assert!(matches!(
        read_cache(&cfg.profiles[0]),
        Err(Fault::ClashCacheMissing)
    ));
    store.invalidate_clash_cache(id).unwrap();
    assert!(store.clash_cache_revision(id).unwrap().is_none());
    assert_eq!(read(&store, &cfg).unwrap().unwrap(), fresh);
    store
        .save_clash_cache(&cfg, id, None, &editor, &cache)
        .unwrap();
    store.forget(id).unwrap();
    assert!(store.clash_cache_revision(id).unwrap().is_none());
    assert!(matches!(
        read_cache(&cfg.profiles[0]),
        Err(Fault::Reauthenticate)
    ));
}

#[test]
fn runtime_cache_is_encrypted_atomic_and_scoped_to_the_subscription() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(Memory::default());
    verify_runtime(|| Store::with_vault(dir.path(), vault.clone()).unwrap());
    assert!(vault.0.read().unwrap().is_empty());
}

#[cfg(target_os = "macos")]
#[test]
fn runtime_cache_survives_macos_wrapping_key_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let os = Arc::new(Memory::default());
    verify_runtime(|| {
        Store::open_using(dir.path(), |p| {
            Ok(Arc::new(crate::sealed::SharedVault::open(p, os.clone())?))
        })
        .unwrap()
    });
    assert_eq!(os.0.read().unwrap().len(), 1);
}

#[test]
fn cached_editor_is_encrypted_atomic_and_scoped_to_the_subscription() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(Memory::default());
    verify_cache(|| Store::with_vault(dir.path(), vault.clone()).unwrap());
    assert!(vault.0.read().unwrap().is_empty());
}

#[cfg(target_os = "macos")]
#[test]
fn persisted_editor_key_survives_macos_envelope_cleanup_and_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let os = Arc::new(Memory::default());
    verify_cache(|| {
        Store::open_using(dir.path(), |p| {
            Ok(Arc::new(crate::sealed::SharedVault::open(p, os.clone())?))
        })
        .unwrap()
    });
    assert_eq!(os.0.read().unwrap().len(), 1);
}

#[test]
fn legacy_link_can_gain_a_catalog_and_revoking_the_profile_cleans_both_slots() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(Memory::default());
    let mut store = Store::with_vault(dir.path(), vault.clone()).unwrap();
    let cfg = settings();
    let id = cfg.profiles[0].id;
    let link = Secret::new("https://subscription.test/old");
    store.save_subscription(&cfg, id, &link).unwrap();
    assert_eq!(read(&store, &cfg), Ok(None));
    let valid = example("Media");
    for bad in [
        ClashState {
            catalog: None,
            ..valid.clone()
        },
        ClashState {
            groups: vec![ClashGroup {
                selected: None,
                ..valid.groups[0].clone()
            }],
            ..valid.clone()
        },
    ] {
        assert_eq!(
            store.save_clash_policy(&cfg, id, None, &bad),
            Err(Fault::SubscriptionInvalid)
        );
    }
    assert_eq!(read(&store, &cfg), Ok(None));
    store.save_clash_policy(&cfg, id, None, &valid).unwrap();
    assert_eq!(vault.0.read().unwrap().len(), 2);
    store
        .db
        .execute("UPDATE clash_policies SET payload=zeroblob(50)", [])
        .unwrap();
    assert_eq!(read(&store, &cfg), Err(Fault::Vault));
    store.save_clash_policy(&cfg, id, None, &valid).unwrap();
    assert_eq!(read(&store, &cfg).unwrap(), Some(valid));
    assert_eq!(vault.0.read().unwrap().len(), 2);
    store.save(&Settings::default()).unwrap();
    assert!(vault.0.read().unwrap().is_empty());
    assert!(Store::policy_key(&store.db, id).unwrap().is_none());
}
