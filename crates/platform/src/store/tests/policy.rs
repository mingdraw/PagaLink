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
fn large_rule_catalog_reopens_and_keeps_old_readers_out_until_removed() {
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
    assert_eq!(version(&store), EXTENDED_POLICY_VERSION);
    drop(store);
    let mut store = open();
    assert_eq!(read(&store, &cfg).unwrap(), Some(state));
    store.save_shared(&cfg).unwrap();
    assert_eq!(version(&store), EXTENDED_POLICY_VERSION);
    store.save(&Settings::default()).unwrap();
    assert!(version(&store) < EXTENDED_POLICY_VERSION);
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
    assert_eq!(version, POLICY_VERSION);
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
        CLASH_CACHE_VERSION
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
