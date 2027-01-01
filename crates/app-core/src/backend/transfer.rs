//! Offline, additive transfer. Only the reviewed in-memory plan can be applied.
//! No subscription request, new listener or login is triggered by reading a file.
use super::*;
use pagalink_platform::backup::{Archive, MAX_BYTES, validate_credential};
use std::io::{Read, Write};

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    All,
    Vpn,
    Egress,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExportItem {
    Profile(Uuid),
    // Groups and rules can outlive the last subscription.
    SharedEgress,
}

pub fn export_items(
    settings: &Settings,
    scope: Scope,
) -> impl Iterator<Item = (ExportItem, Option<&Profile>)> {
    let standalone = scope != Scope::Vpn
        && (!settings.egress.groups.is_empty() || !settings.egress.rules.is_empty())
        && !settings.profiles.iter().any(|p| p.protocol.is_egress());
    settings
        .profiles
        .iter()
        .filter(move |p| match scope {
            Scope::All => true,
            Scope::Vpn => !p.protocol.is_egress(),
            Scope::Egress => p.protocol.is_egress(),
        })
        .map(|p| (ExportItem::Profile(p.id), Some(p)))
        .chain(standalone.then_some((ExportItem::SharedEgress, None)))
}

pub struct Request {
    /// None opens a file. An empty export selection never means "all".
    pub export: Option<HashSet<ExportItem>>,
    pub include_passwords: bool,
    pub scope: Scope,
    pub path: PathBuf,
    pub password: Secret,
}

pub enum Response {
    Exported(String),
    Preview(Box<Plan>),
}
pub type Reply = std::result::Result<Response, String>;

pub struct Plan {
    base: Arc<Settings>,
    version: u64,
    next: Arc<Settings>,
    credentials: HashMap<Uuid, Secret>,
    supplemented: HashSet<Uuid>,
    pub password_count: usize,
    pub summary: String,
    pub skipped: usize,
    pub missing_links: usize,
}

impl Plan {
    pub fn additions(&self) -> &[Profile] {
        &self.next.profiles[self.base.profiles.len()..]
    }

    pub fn supplements(&self) -> impl Iterator<Item = &Profile> {
        self.base
            .profiles
            .iter()
            .filter(|p| self.supplemented.contains(&p.id))
    }
}

fn sanitize(profile: &mut Profile) {
    profile.device_id = None;
    profile.certificate = None;
    profile.node_certificates.clear();
    profile.skip_node_certificate_check = false;
}

fn summary(
    profiles: &[Profile],
    routes: &[Rule],
    mappings: usize,
    groups: usize,
    rules: usize,
) -> String {
    let exits = profiles.iter().filter(|p| p.protocol.is_egress()).count();
    let preferred = routes
        .iter()
        .filter(|r| matches!(r.kind, RuleKind::Preferred { .. }))
        .count();
    [
        (profiles.len() - exits, "个 VPN"),
        (exits, "份订阅"),
        (routes.len() - preferred, "条手动路由"),
        (preferred, "条冲突首选"),
        (mappings, "个映射"),
        (groups, "个分组"),
        (rules, "条出口规则"),
    ]
    .into_iter()
    .filter(|(n, _)| *n > 0)
    .map(|(n, label)| format!("{n} {label}"))
    .collect::<Vec<_>>()
    .join(" · ")
}

fn select(archive: &mut Archive, scope: Scope) {
    match scope {
        Scope::All => (),
        Scope::Vpn => {
            archive.profiles.retain(|p| !p.protocol.is_egress());
            archive.egress = EgressConfig::default();
            archive.defaults.clear();
            archive.links.clear();
        }
        Scope::Egress => {
            archive.profiles.retain(|p| p.protocol.is_egress());
            archive.passwords.clear();
            archive.rules.clear();
            archive.mappings.clear();
            archive.idle_targets.clear();
        }
    }
}

fn export(
    current: &Settings,
    read: impl Fn(Uuid) -> Result<Option<Secret>>,
    request: Request,
) -> Reply {
    let selected = request
        .export
        .as_ref()
        .filter(|items| !items.is_empty())
        .ok_or("请至少勾选一项配置")?;
    let mut standalone = false;
    let mut profiles = Vec::new();
    for (item, profile) in export_items(current, request.scope) {
        if selected.contains(&item) {
            if let Some(p) = profile {
                profiles.push(p.clone());
            } else {
                standalone = true;
            }
        }
    }
    if profiles.len() + usize::from(standalone) != selected.len() {
        return Err("所选配置已变化，请重新选择后导出".into());
    }
    let includes = |id| selected.contains(&ExportItem::Profile(id));
    let mut egress = EgressConfig::default();
    if standalone || profiles.iter().any(|p| p.protocol.is_egress()) {
        // Rules and groups are global. Policies, defaults and credentials are
        // per subscription. Never carry over an excluded default subscription.
        egress = current.egress.clone();
        egress.reconcile(&profiles);
    }
    let mut archive = Archive {
        profiles,
        rules: current
            .rules
            .iter()
            .filter(|r| includes(r.profile))
            .cloned()
            .collect(),
        mappings: current
            .entries
            .iter()
            .filter(|e| matches!(e.kind, EntryKind::Forward { profile, .. } if includes(profile)))
            .cloned()
            .collect(),
        idle_targets: current
            .idle_targets
            .iter()
            .filter(|(id, _)| includes(**id))
            .map(|(&id, target)| (id, target.clone()))
            .collect(),
        defaults: current
            .clash_defaults
            .iter()
            .filter(|(id, _)| includes(**id))
            .map(|(&id, defaults)| (id, defaults.clone()))
            .collect(),
        egress,
        ..Default::default()
    };
    let mut missing = 0;
    for p in &mut archive.profiles {
        sanitize(p);
        if !p.protocol.is_egress()
            && (!request.include_passwords || p.protocol.uses_key() || p.protocol.is_demo())
        {
            continue;
        }
        let Some(secret) =
            read(p.id).map_err(|_| "无法读取已保存的凭据，请解锁系统凭据库后重试")?
        else {
            missing += usize::from(p.protocol.is_egress());
            continue;
        };
        validate_credential(p, &secret).map_err(|_| "凭据与配置不一致，请核对后重新导出")?;
        if p.protocol.is_egress() {
            archive.links.insert(p.id, secret);
        } else {
            archive.passwords.insert(p.id, secret);
        }
    }
    let bytes = archive.seal(&request.password)?;
    let path = &request.path;
    let error = "写入配置文件失败，请检查保存位置和权限";
    let mut file =
        tempfile::NamedTempFile::new_in(path.parent().ok_or(error)?).map_err(|_| error)?;
    file.write_all(&bytes)
        .and_then(|_| file.as_file().sync_all())
        .map_err(|_| error)?;
    file.persist_noclobber(path).map_err(|e| {
        if e.error.kind() == std::io::ErrorKind::AlreadyExists {
            "文件已存在，请换一个文件名"
        } else {
            error
        }
    })?;
    let mut message = summary(
        &archive.profiles,
        &archive.rules,
        archive.mappings.len(),
        archive.egress.groups.len(),
        archive.egress.rules.len(),
    );
    if request.include_passwords && archive.profiles.iter().any(|p| !p.protocol.is_egress()) {
        message.push_str(&format!(" · {} 份密码", archive.passwords.len()));
    }
    if missing > 0 {
        message.push_str(&format!("。其中 {missing} 份订阅未保存链接"));
    }
    Ok(Response::Exported(message))
}

fn preview(base: Arc<Settings>, version: u64, request: Request) -> Reply {
    let read_error = "无法读取配置文件，请检查文件和访问权限";
    let path = request.path;
    let meta = path.symlink_metadata().map_err(|_| read_error)?;
    if !meta.is_file() || meta.len() > MAX_BYTES as u64 {
        return Err("请选择不超过 16 MiB 的 PagaLink 配置文件".into());
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes))
        .map_err(|_| read_error)?;
    let mut archive = Archive::open(&bytes, &request.password)?;
    select(&mut archive, request.scope);
    merge(base, version, archive).map(|plan| Response::Preview(Box::new(plan)))
}

// Only add missing manual routes to a verified existing VPN. The editor treats
// an IP and its single-host network as the same target, and both binding kinds
// as the same assignment. Preserve local edits even when their target changed.
fn merge_routes(
    next: &mut Settings,
    rules: Vec<Rule>,
    mappings: Vec<Entry>,
    added: &HashSet<Uuid>,
    matched: &HashSet<Uuid>,
) -> HashSet<Uuid> {
    let mut supplemented = HashSet::new();
    let manual = |r: &Rule| r.kind.is_binding() || r.kind == RuleKind::Confirmed;
    let key = |r: &Rule| {
        (
            r.profile,
            r.port,
            r.kind.is_binding(),
            r.pattern.ip_bounds().ok_or_else(|| r.pattern.clone()),
        )
    };
    let mut targets = HashSet::new();
    let mut local_ids = HashSet::new();
    for r in &next.rules {
        if matched.contains(&r.profile) {
            local_ids.insert((r.profile, r.id));
            if manual(r) {
                targets.insert(key(r));
            }
        }
    }
    for r in rules {
        if !added.contains(&r.profile) {
            if !matched.contains(&r.profile)
                || !manual(&r)
                || local_ids.contains(&(r.profile, r.id))
                || !targets.insert(key(&r))
            {
                continue;
            }
            supplemented.insert(r.profile);
        }
        next.rules.push(r);
    }
    let mut ports = HashMap::new();
    for entry in &next.entries {
        if let Some(id) = entry.kind.profile().filter(|id| matched.contains(id)) {
            local_ids.insert((id, entry.id));
            ports.insert(entry.port, entry.kind.clone());
        }
    }
    for entry in mappings {
        let Some(id) = entry.kind.profile() else {
            continue;
        };
        if !added.contains(&id) {
            if !matched.contains(&id)
                || local_ids.contains(&(id, entry.id))
                || ports.get(&entry.port) == Some(&entry.kind)
            {
                continue;
            }
            supplemented.insert(id);
        }
        next.entries.push(entry);
    }
    supplemented
}

fn merge(
    base: Arc<Settings>,
    version: u64,
    mut archive: Archive,
) -> std::result::Result<Plan, String> {
    // Validate in isolation first. Every route and credential must belong to
    // a complete profile in this archive, even if the UUID also exists locally.
    let invalid = "配置文件包含无效项目或关联";
    if archive.profiles.len() > 4096
        || archive.rules.len() > 100_000
        || archive.mappings.len() > 65535
    {
        return Err("配置项目过多，无法导入".into());
    }
    for p in &mut archive.profiles {
        if p.protocol.is_demo() {
            return Err(invalid.into());
        }
        sanitize(p);
        if p.protocol == Protocol::ATrust {
            p.device_id = Some(Uuid::new_v4());
        }
    }
    for e in &mut archive.mappings {
        if !matches!(e.kind, EntryKind::Forward { .. }) {
            return Err(invalid.into());
        }
        e.enabled = false;
    }
    let imported = Settings {
        profiles: archive.profiles,
        rules: archive.rules,
        entries: archive.mappings,
        idle_targets: archive.idle_targets,
        clash_defaults: archive.defaults,
        egress: archive.egress,
        ..Default::default()
    };
    Router::validate(&imported).map_err(|_| invalid)?;
    let mut next = (*base).clone();
    let mut added = HashSet::new();
    let mut matched = HashSet::new();
    let mut missing_links = 0;
    let mut skipped = 0;
    let mut credentials = HashMap::new();
    let mut password_count = 0;
    for mut profile in imported.profiles {
        let id = profile.id;
        let credential = if profile.protocol.is_egress() {
            archive.links.remove(&id)
        } else {
            archive.passwords.remove(&id)
        };
        if let Some(value) = &credential {
            validate_credential(&profile, value).map_err(|_| invalid)?;
        }
        if let Some(local) = base.profiles.iter().find(|p| p.id == id) {
            // A device ID never travels in the file. Compare the stable VPN
            // identity including UUID, protocol, endpoint, account and realm.
            profile.device_id = local.device_id;
            if local.protocol.is_matrix_vpn() && local.same_identity(&profile) {
                matched.insert(id);
            }
            skipped += 1;
            continue;
        }
        if base.profiles.iter().any(|p| {
            p.protocol.is_egress() == profile.protocol.is_egress()
                && p.alias.trim() == profile.alias.trim()
        }) {
            skipped += 1;
            continue;
        }
        if let Some(secret) = credential {
            password_count += usize::from(!profile.protocol.is_egress());
            credentials.insert(id, secret);
        } else if profile.protocol.is_egress() {
            missing_links += 1;
        }
        added.insert(id);
        next.profiles.push(profile);
    }
    if !archive.links.is_empty() || !archive.passwords.is_empty() {
        return Err(invalid.into());
    }
    next.idle_targets.extend(
        imported
            .idle_targets
            .into_iter()
            .filter(|(id, _)| added.contains(id)),
    );
    next.clash_defaults.extend(
        imported
            .clash_defaults
            .into_iter()
            .filter(|(id, _)| added.contains(id)),
    );
    let supplemented = merge_routes(
        &mut next,
        imported.rules,
        imported.entries,
        &added,
        &matched,
    );
    let egress = &mut next.egress;
    if egress.selected.is_none() {
        egress.selected = imported.egress.selected.filter(|id| added.contains(id));
    }
    egress.subscriptions.extend(
        imported
            .egress
            .subscriptions
            .into_iter()
            .filter(|(id, _)| added.contains(id)),
    );
    for group in imported.egress.groups {
        if let Some(old) = base
            .egress
            .groups
            .iter()
            .find(|g| g.id == group.id || g.name == group.name)
        {
            if old != &group {
                return Err("出口分组与本机冲突，请核对分组名称后重试".into());
            }
        } else {
            egress.groups.push(group);
        }
    }
    let existing: HashSet<_> = base.egress.rules.iter().map(|r| r.id).collect();
    egress.rules.extend(
        imported
            .egress
            .rules
            .into_iter()
            .filter(|r| !existing.contains(&r.id)),
    );
    egress.reconcile(&next.profiles);
    egress
        .validate_growth(&base.egress)
        .map_err(|_| "导入后出口分组或规则数量超过上限")?;
    Router::validate(&next).map_err(|e| match e {
        Fault::PortInUse => "固定映射端口与本机冲突，请先调整端口",
        _ => "路由或配置与本机冲突，未写入任何项目",
    })?;
    if next == *base {
        return Err(if skipped > 0 {
            "本机已有这些配置，无需重复导入"
        } else {
            "所选范围内没有可导入的配置"
        }
        .into());
    }
    let summary = summary(
        &next.profiles[base.profiles.len()..],
        &next.rules[base.rules.len()..],
        next.entries.len() - base.entries.len(),
        next.egress.groups.len() - base.egress.groups.len(),
        next.egress.rules.len() - base.egress.rules.len(),
    );
    Ok(Plan {
        base,
        version,
        next: Arc::new(next),
        credentials,
        password_count,
        summary,
        skipped: skipped - supplemented.len(),
        supplemented,
        missing_links,
    })
}

impl<U: update::Driver> Worker<U> {
    pub(super) fn config_file(&mut self, request: Request, reply: Sender<Reply>) {
        if self.view.temporary || self.login_checks.len() >= 2 {
            let _ = reply.try_send(Err("当前无法处理配置文件，请稍后重试".into()));
            return;
        }
        let current = self.view.config.clone();
        let version = self.view.version;
        let read = self.store.passwords().export_reader();
        self.login_checks.spawn_blocking(move || {
            if !reply.is_closed() {
                let result = if request.export.is_some() {
                    export(&current, read, request)
                } else {
                    preview(current, version, request)
                };
                let _ = reply.try_send(result);
            }
            None
        });
    }

    pub(super) async fn apply_import(&mut self, plan: Plan) -> Result<()> {
        if self.view.temporary
            || plan.version != self.view.version
            || !Arc::ptr_eq(&plan.base, &self.view.config)
        {
            return Err(Fault::Stale);
        }
        let prepared = Engine::prepare(&plan.next)?;
        self.store.save_import(&plan.next, &plan.credentials)?;
        self.publish_settings(plan.next.clone(), &prepared).await
    }
}
