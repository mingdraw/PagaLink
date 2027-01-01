use super::*;
use pagalink_platform::Vault;
use std::fs;

#[derive(Default)]
struct TestVault(RwLock<HashMap<(Uuid, Uuid), String>>);
impl Vault for TestVault {
    fn read(&self, id: Uuid, slot: Uuid) -> Result<Secret> {
        self.0
            .read()
            .unwrap()
            .get(&(id, slot))
            .map(Secret::new)
            .ok_or(Fault::Vault)
    }
    fn write(&self, id: Uuid, slot: Uuid, value: &Secret) -> Result<()> {
        self.0
            .write()
            .unwrap()
            .insert((id, slot), value.expose().into());
        Ok(())
    }
    fn delete(&self, id: Uuid, slot: Uuid) -> Result<()> {
        self.0.write().unwrap().remove(&(id, slot));
        Ok(())
    }
}

fn vpn() -> Profile {
    Profile {
        protocol: Protocol::ATrust,
        alias: "Fixture VPN".into(),
        gateway: "https://vpn.example.test".into(),
        username: "fixture".into(),
        device_id: Some(Uuid::new_v4()),
        skip_node_certificate_check: true,
        ..Profile::demo(false)
    }
}
fn exit() -> Profile {
    Profile {
        protocol: Protocol::Mihomo,
        alias: "Fixture exit".into(),
        gateway: "https://sub.example.test".into(),
        options: ConnectionOptions::Mihomo {
            subscription: Uuid::new_v4(),
        },
        ..Profile::demo(false)
    }
}
fn request(path: &Path, export: Option<&Settings>, scope: Scope) -> Request {
    Request {
        path: path.into(),
        scope,
        export: export.map(|cfg| export_items(cfg, scope).map(|(item, _)| item).collect()),
        include_passwords: true,
        password: Secret::new("fixture-密钥-123"),
    }
}

#[tokio::test]
async fn encrypted_transfer_previews_before_commit_and_restores_new_vault_slots() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.pagalink");
    let p = vpn();
    let sub = exit();
    let target = Target::new("site.example.test", 443).unwrap();
    let mut mapping = Entry::forward(p.id, 18789, target);
    mapping.enabled = true;
    let mut source = Settings {
        profiles: vec![p.clone(), sub.clone()],
        entries: vec![mapping],
        rules: vec![Rule {
            id: Uuid::new_v4(),
            profile: p.id,
            pattern: Pattern::parse("site.example.test").unwrap(),
            port: Some(443),
            kind: RuleKind::Explicit,
        }],
        tunnel_enabled: true,
        tunnel_all: true,
        appearance: Appearance::Dark,
        ..Default::default()
    };
    source.egress.selected = Some(sub.id);
    let group = Uuid::new_v4();
    source.egress.groups.push(EgressGroup {
        id: group,
        name: "Services".into(),
    });
    source.egress.rules.push(EgressRule {
        id: Uuid::new_v4(),
        enabled: true,
        matcher: EgressMatcher::Exact("app.example.test".into()),
        port: None,
        transport: None,
        action: EgressAction::Group(group),
    });
    source
        .egress
        .subscriptions
        .entry(sub.id)
        .or_default()
        .group_map
        .insert(
            group,
            ClashGroupKey::new(sub.clash_source().unwrap(), "test-group"),
        );
    source.clash_defaults.entry(sub.id).or_default().mode = Some(ClashMode::Rule);
    let link = "https://sub.example.test/fixture-only";
    let pass = "sample-only-password";
    export(
        &source,
        |id| Ok(Some(Secret::new(if id == p.id { pass } else { link }))),
        request(&path, Some(&source), Scope::All),
    )
    .unwrap();
    let mut bytes = fs::read(&path).unwrap();
    for marker in [link, pass, &p.gateway, &p.username] {
        assert!(!bytes.windows(marker.len()).any(|s| s == marker.as_bytes()));
    }
    let password = request(&path, None, Scope::All).password;
    let archive = Archive::open(&bytes, &password).unwrap();
    assert_eq!(archive.profiles[0].device_id, None);
    assert!(!archive.profiles[0].skip_node_certificate_check);
    assert_eq!(archive.passwords[&p.id].expose(), pass);
    assert_eq!(archive.links[&sub.id].expose(), link);
    assert!(Archive::open(&bytes, &Secret::new("incorrect")).is_err());
    *bytes.last_mut().unwrap() ^= 1;
    assert!(Archive::open(&bytes, &password).is_err());

    let vault = Arc::new(TestVault::default());
    let db = Store::with_vault(dir.path(), vault.clone()).unwrap();
    let mut backend = Backend::start(db, None, dir.path()).unwrap();
    let client = &backend.client;
    let (tx, rx) = async_channel::bounded(1);
    client
        .send(Action::ConfigFile(request(&path, None, Scope::All), tx))
        .unwrap();
    let Response::Preview(plan) = rx.recv().await.unwrap().unwrap() else {
        panic!()
    };
    assert_eq!(plan.password_count, 1);
    assert!(client.view().config.profiles.is_empty());
    assert!(vault.0.read().unwrap().is_empty());
    let stale = merge(plan.base.clone(), plan.version, archive).unwrap();
    // Accept exactly the reviewed bytes even if the selected file changes.
    fs::write(&path, b"replaced").unwrap();
    client.dispatch(Action::ImportConfig(plan)).await.unwrap();
    assert_eq!(
        client.dispatch(Action::ImportConfig(Box::new(stale))).await,
        Err(Fault::Stale)
    );
    let saved = client.view().config.clone();
    assert_eq!(saved.profiles.len(), 2);
    assert_ne!(saved.profiles[0].terminal_id(), p.terminal_id());
    assert_eq!(saved.rules, source.rules);
    assert_eq!(saved.clash_defaults, source.clash_defaults);
    assert_eq!(saved.egress, source.egress);
    assert!(!saved.tunnel_enabled && !saved.tunnel_all && !saved.entries[0].enabled);
    assert_eq!(saved.appearance, Appearance::Auto);
    backend.join();
    let db = Store::with_vault(dir.path(), vault).unwrap();
    assert_eq!(db.passwords().get(p.id).unwrap().expose(), pass);
    assert_eq!(db.passwords().get(sub.id).unwrap().expose(), link);
    assert!(db.clash_cache_revision(sub.id).unwrap().is_none());
}

#[test]
fn optional_passwords_and_scopes_limit_vault_reads() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vpn.pagalink");
    let cfg = Settings {
        profiles: vec![vpn(), exit()],
        ..Default::default()
    };
    let mut req = request(&path, Some(&cfg), Scope::Vpn);
    req.include_passwords = false;
    export(&cfg, |_| panic!("unexpected vault access"), req).unwrap();
    let Response::Preview(plan) =
        preview(Arc::default(), 0, request(&path, None, Scope::All)).unwrap()
    else {
        panic!()
    };
    assert_eq!(plan.additions().len(), 1);
    assert!(plan.credentials.is_empty());
    let only_exit = dir.path().join("exit.pagalink");
    export(
        &cfg,
        |id| {
            assert_eq!(id, cfg.profiles[1].id);
            Ok(None)
        },
        request(&only_exit, Some(&cfg), Scope::Egress),
    )
    .unwrap();
    let Response::Preview(plan) =
        preview(Arc::default(), 0, request(&only_exit, None, Scope::All)).unwrap()
    else {
        panic!()
    };
    assert_eq!(plan.additions(), &cfg.profiles[1..]);
    assert_eq!(plan.missing_links, 1);
    assert!(preview(plan.next, 1, request(&only_exit, None, Scope::All)).is_err());
}

#[test]
fn mixed_selection_exports_only_checked_profiles_and_their_dependencies() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("partial.pagalink");
    let a = vpn();
    let b = vpn_with_unique_alias();
    let sub = exit();
    let other = Profile {
        alias: "Other subscription".into(),
        ..exit()
    };
    let mut cfg = Settings {
        profiles: vec![b.clone(), a.clone(), other.clone(), sub.clone()],
        ..Default::default()
    };
    for (p, port) in [(&a, 18790), (&b, 18791)] {
        let host = format!("service-{port}.example.test");
        cfg.rules
            .push(route(p.id, &host, Some(443), RuleKind::Explicit));
        cfg.rules.push(route(
            p.id,
            &host,
            Some(80),
            RuleKind::Preferred { last: 90 },
        ));
        let target = Target::new(&host, 443).unwrap();
        cfg.idle_targets.insert(p.id, target.clone().into());
        cfg.entries.push(Entry::forward(p.id, port, target));
    }
    cfg.egress.selected = Some(other.id);
    let group = Uuid::new_v4();
    cfg.egress.groups.push(EgressGroup {
        id: group,
        name: "Shared".into(),
    });
    cfg.egress.rules.push(EgressRule {
        id: Uuid::new_v4(),
        enabled: true,
        matcher: EgressMatcher::Exact("app.example.test".into()),
        port: None,
        transport: None,
        action: EgressAction::Group(group),
    });
    for p in [&sub, &other] {
        cfg.clash_defaults.entry(p.id).or_default().mode = Some(ClashMode::Rule);
        cfg.egress
            .subscriptions
            .entry(p.id)
            .or_default()
            .group_map
            .insert(
                group,
                ClashGroupKey::new(p.clash_source().unwrap(), "test-group"),
            );
    }
    let mut req = request(&path, Some(&cfg), Scope::All);
    req.export = Some(HashSet::from([
        ExportItem::Profile(a.id),
        ExportItem::Profile(sub.id),
    ]));
    export(
        &cfg,
        |id| {
            if id == a.id {
                return Ok(Some(Secret::new("selected-fixture")));
            }
            assert_eq!(id, sub.id, "unchecked credential read");
            Ok(Some(Secret::new("https://sub.example.test/fixture-only")))
        },
        req,
    )
    .unwrap();
    let archive = Archive::open(
        &fs::read(&path).unwrap(),
        &request(&path, None, Scope::All).password,
    )
    .unwrap();
    assert_eq!(
        archive.profiles.iter().map(|p| p.id).collect::<Vec<_>>(),
        [a.id, sub.id]
    );
    assert_eq!(
        archive.passwords.keys().copied().collect::<Vec<_>>(),
        [a.id]
    );
    assert_eq!(archive.links.keys().copied().collect::<Vec<_>>(), [sub.id]);
    assert_eq!(archive.rules, cfg.rules[..2]);
    assert_eq!(archive.mappings, cfg.entries[..1]);
    assert_eq!(
        archive.idle_targets,
        HashMap::from([(a.id, cfg.idle_targets[&a.id].clone())])
    );
    assert_eq!(
        archive.defaults,
        HashMap::from([(sub.id, cfg.clash_defaults[&sub.id].clone())])
    );
    assert_eq!(archive.egress.selected, Some(sub.id));
    assert_eq!(archive.egress.subscriptions.len(), 1);
    assert_eq!(
        archive.egress.subscriptions[&sub.id],
        cfg.egress.subscriptions[&sub.id]
    );
    assert_eq!(archive.egress.groups, cfg.egress.groups);
    assert_eq!(archive.egress.rules, cfg.egress.rules);
    let plan = merge(Arc::default(), 0, archive).unwrap();
    assert_eq!(plan.additions().len(), 2);
    assert_eq!(plan.password_count, 1);

    let path = dir.path().join("partial-vpn.pagalink");
    let mut req = request(&path, Some(&cfg), Scope::All);
    req.export = Some(HashSet::from([ExportItem::Profile(b.id)]));
    req.include_passwords = false;
    export(&cfg, |_| panic!("unexpected vault access"), req).unwrap();
    let Response::Preview(plan) =
        preview(Arc::default(), 0, request(&path, None, Scope::All)).unwrap()
    else {
        panic!()
    };
    assert_eq!(plan.next.egress, EgressConfig::default());
    assert_eq!(plan.next.rules, cfg.rules[2..]);
    assert!(plan.next.clash_defaults.is_empty());
}

#[test]
fn shared_egress_can_still_be_exported_after_removing_the_last_subscription() {
    let mut cfg = Settings::default();
    cfg.egress.groups.push(EgressGroup {
        id: Uuid::new_v4(),
        name: "Shared".into(),
    });
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shared.pagalink");
    let req = request(&path, Some(&cfg), Scope::Egress);
    assert!(
        req.export
            .as_ref()
            .unwrap()
            .contains(&ExportItem::SharedEgress)
    );
    export(&cfg, |_| panic!("unexpected credential read"), req).unwrap();
    let Response::Preview(plan) =
        preview(Arc::default(), 0, request(&path, None, Scope::All)).unwrap()
    else {
        panic!()
    };
    assert_eq!(plan.next.egress, cfg.egress);
    assert!(plan.additions().is_empty());
}

#[test]
fn stale_or_empty_selection_fails_before_vault_or_file_access() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("empty.pagalink");
    let cfg = Settings {
        profiles: vec![vpn(), exit()],
        ..Default::default()
    };
    for items in [
        HashSet::new(),
        HashSet::from([ExportItem::Profile(Uuid::new_v4())]),
        HashSet::from([ExportItem::Profile(cfg.profiles[1].id)]),
    ] {
        let mut req = request(&path, Some(&cfg), Scope::Vpn);
        req.export = Some(items);
        assert!(export(&cfg, |_| panic!("unexpected vault access"), req).is_err());
        assert!(!path.exists());
    }
}

#[test]
fn injected_credentials_or_routes_cannot_target_the_local_store() {
    let p = vpn();
    let local = Arc::new(Settings {
        profiles: vec![p.clone()],
        ..Default::default()
    });
    let mut archive = Archive::default();
    archive.passwords.insert(p.id, Secret::new("unrelated"));
    assert!(merge(local.clone(), 0, archive).is_err());
    let mut archive = Archive::default();
    archive.mappings.push(Entry::forward(
        p.id,
        12345,
        Target::new("site.test", 443).unwrap(),
    ));
    assert!(merge(local.clone(), 0, archive).is_err());
    let sub = exit();
    let mut archive = Archive::default();
    archive
        .links
        .insert(sub.id, Secret::new("https://wrong.test/file"));
    archive.profiles.push(sub);
    assert!(merge(local.clone(), 0, archive).is_err());
    let mut archive = Archive::default();
    archive.profiles.push(vpn());
    archive.profiles.push(exit());
    archive
        .passwords
        .insert(archive.profiles[0].id, Secret::new("ignored"));
    let plan = merge(local, 0, archive).unwrap();
    assert!(plan.credentials.is_empty());
    assert_eq!(plan.skipped, 1);
    assert_eq!(plan.next.profiles[0], p);
}

fn route(profile: Uuid, target: &str, port: Option<u16>, kind: RuleKind) -> Rule {
    Rule {
        id: Uuid::new_v4(),
        profile,
        pattern: Pattern::parse(target).unwrap(),
        port,
        kind,
    }
}

#[tokio::test]
async fn encrypted_vpn_import_supplements_manual_routes_once_preserving_local_edits() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("routes.pagalink");
    let p = vpn();
    let id = p.id;
    let mut mapping = Entry::forward(id, 18789, Target::new("db.example.test", 443).unwrap());
    mapping.enabled = true;
    let source = Settings {
        profiles: vec![p.clone()],
        rules: vec![
            route(id, "*.example.test", Some(443), RuleKind::Explicit),
            route(id, "10.17.0.0/16", None, RuleKind::Explicit),
            route(id, "db.example.test", None, RuleKind::Confirmed),
            route(id, "10.11.0.1/32", None, RuleKind::Explicit),
            route(id, "old.example.test", None, RuleKind::Explicit),
            route(
                id,
                "app.example.test",
                Some(80),
                RuleKind::Preferred { last: 90 },
            ),
        ],
        entries: vec![mapping],
        ..Default::default()
    };
    let Response::Exported(summary) = export(
        &source,
        |_| Ok(Some(Secret::new("unused-fixture"))),
        request(&path, Some(&source), Scope::Vpn),
    )
    .unwrap() else {
        panic!()
    };
    assert!(summary.contains("5 条手动路由"));
    assert!(summary.contains("1 条冲突首选"));

    let mut local = p;
    local.device_id = Some(Uuid::new_v4());
    local.alias = "Local alias".into();
    let mut edit = source.rules[4].clone();
    edit.pattern = Pattern::parse("local.example.test").unwrap();
    let mut saved = Settings {
        profiles: vec![local],
        rules: vec![
            route(id, "10.11.0.1", None, RuleKind::Explicit),
            edit,
            route(id, "*.example.test", Some(80), RuleKind::Explicit),
        ],
        ..Default::default()
    };
    let vault = Arc::new(TestVault::default());
    let mut db = Store::with_vault(dir.path(), vault.clone()).unwrap();
    db.save(&saved).unwrap();
    let mut backend = Backend::start(db, None, dir.path()).unwrap();
    let client = &backend.client;
    let view = client.view();
    let Response::Preview(plan) = preview(
        view.config.clone(),
        view.version,
        request(&path, None, Scope::All),
    )
    .unwrap() else {
        panic!()
    };
    assert_eq!(
        plan.supplements().collect::<Vec<_>>(),
        vec![&saved.profiles[0]]
    );
    assert!(plan.additions().is_empty());
    assert!(plan.credentials.is_empty());
    assert_eq!(plan.skipped, 0);
    assert_eq!(plan.summary, "3 条手动路由 · 1 个映射");
    assert_eq!(client.view().config.rules, saved.rules);
    client.dispatch(Action::ImportConfig(plan)).await.unwrap();
    backend.join();
    let db = Store::with_vault(dir.path(), vault.clone()).unwrap();
    let result = db.load().unwrap();
    saved.rules.extend_from_slice(&source.rules[..3]);
    assert_eq!(result.rules, saved.rules);
    assert_eq!(result.profiles, saved.profiles);
    assert_eq!(result.entries.len(), 1);
    assert!(!result.entries[0].enabled);
    assert!(vault.0.read().unwrap().is_empty());
    assert!(matches!(
        preview(Arc::new(result), 1, request(&path, None, Scope::Vpn)),
        Err(message) if message.contains("无需重复导入")
    ));
}

#[test]
fn routes_never_merge_by_name_alone_or_across_accounts_and_gateways() {
    let p = vpn();
    let base = Arc::new(Settings {
        profiles: vec![p.clone()],
        ..Default::default()
    });
    let mut by_name = p.clone();
    by_name.id = Uuid::new_v4();
    let mut account = p.clone();
    account.username = "another-fixture".into();
    let mut gateway = p;
    gateway.gateway = "https://another.example.test".into();
    for profile in [by_name, account, gateway] {
        let archive = Archive {
            rules: vec![route(
                profile.id,
                "*.example.test",
                None,
                RuleKind::Explicit,
            )],
            profiles: vec![profile, vpn_with_unique_alias()],
            ..Default::default()
        };
        let plan = merge(base.clone(), 0, archive).unwrap();
        assert_eq!(plan.skipped, 1);
        assert_eq!(plan.supplements().count(), 0);
        assert!(plan.next.rules.is_empty());
    }
}

fn vpn_with_unique_alias() -> Profile {
    Profile {
        alias: "Another fixture".into(),
        ..vpn()
    }
}

#[test]
fn supplemental_import_rejects_cross_vpn_bindings_and_taken_ports() {
    let p = vpn();
    let other = vpn_with_unique_alias();
    let target = Target::new("db.example.test", 443).unwrap();
    let base = Arc::new(Settings {
        profiles: vec![p.clone(), other.clone()],
        rules: vec![route(other.id, "10.17.0.1", None, RuleKind::Explicit)],
        entries: vec![Entry::forward(other.id, 18789, target.clone())],
        ..Default::default()
    });
    let archive = Archive {
        profiles: vec![p.clone()],
        rules: vec![route(p.id, "10.17.0.1/32", None, RuleKind::Explicit)],
        ..Default::default()
    };
    assert!(matches!(merge(base.clone(), 0, archive), Err(e) if e.contains("路由")));
    let archive = Archive {
        profiles: vec![p.clone()],
        mappings: vec![Entry::forward(p.id, 18789, target)],
        ..Default::default()
    };
    assert!(matches!(merge(base, 0, archive), Err(e) if e.contains("端口")));
}
