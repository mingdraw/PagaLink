//! A successful pull is the authority for a subscription edit. A cached draft
//! is scoped to one saved profile, never an alternative source of live grants.
use super::*;
use sha2::{Digest, Sha256};

pub(crate) type DraftReply = Result<DraftEvent>;

pub(crate) enum DraftEvent {
    Loaded(Arc<ClashDraft>),
    NeedsPull,
    Review(GatewayCertificate, Sender<()>),
}

pub(crate) struct ClashDraft {
    version: u64,
    profile: Profile,
    // A newly entered URL is validated byte-for-byte, including its path and
    // query. Neither a saved nor a newly entered URL is part of the preview.
    entered: Option<[u8; 32]>,
    // An uncommitted pull is opaque to UI code and dies with this draft.
    pub(super) cache: DraftCache,
    state: ClashState,
}

pub(super) enum DraftCache {
    Saved(Uuid),
    Pulled(ClashCache),
}

pub(crate) struct ClashEdit {
    pub link: Option<Secret>,
    pub draft: Arc<ClashDraft>,
}

pub(crate) fn choice_key(name: &str) -> String {
    format!("{:x}", Sha256::digest(name.as_bytes()))
}

fn stamp(input: Option<&Secret>) -> Option<[u8; 32]> {
    input.map(|s| Sha256::digest(s.expose().as_bytes()).into())
}

impl ClashDraft {
    pub(super) fn loaded(
        version: u64,
        profile: Profile,
        entered: Option<[u8; 32]>,
        cache: DraftCache,
        state: ClashState,
    ) -> Result<Arc<Self>> {
        if matches!(&cache, DraftCache::Pulled(c) if Some(c.source()) != profile.clash_source())
            || !state.valid()
            || state.catalog.is_none()
            || state.warning.is_some()
            || state.groups.iter().any(|g| g.selected.is_none())
        {
            return Err(Fault::SubscriptionInvalid);
        }
        Ok(Arc::new(Self {
            version,
            profile,
            entered,
            cache,
            state,
        }))
    }

    #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
    pub(crate) fn sample(
        version: u64,
        profile: &Profile,
        source: Option<&Secret>,
        saved: bool,
        state: ClashState,
    ) -> Arc<Self> {
        let cache = if saved {
            DraftCache::Saved(Uuid::new_v4())
        } else {
            DraftCache::Pulled(
                ClashCache::new(
                    profile.clash_source().unwrap(),
                    24,
                    state.mode,
                    state.groups.iter().map(|g| g.selected.unwrap()).collect(),
                    b"fixture",
                )
                .unwrap(),
            )
        };
        Self::loaded(version, profile.clone(), stamp(source), cache, state).unwrap()
    }

    pub(crate) fn profile(&self) -> &Profile {
        &self.profile
    }
    pub(crate) fn saved(&self) -> bool {
        matches!(self.cache, DraftCache::Saved(_))
    }
    pub(crate) fn state(&self) -> &ClashState {
        &self.state
    }

    // Indices are local to a pull. Match preferences using the same stable
    // label hashes as the plugin, including after a provider reorders nodes.
    pub(crate) fn selections(&self, defaults: &ClashDefaults) -> (ClashState, bool) {
        let mut policy = self.state.clone();
        if let Some(mode) = defaults.mode {
            policy.mode = mode;
        }
        let mut found = 0;
        for group in &mut policy.groups {
            if let Some(wanted) = defaults.choices.get(&choice_key(&group.name)) {
                group.selected = group
                    .members
                    .iter()
                    .position(|m| choice_key(m) == *wanted)
                    .map(|i| i as u16);
                found += usize::from(group.selected.is_some());
            }
        }
        (policy, found != defaults.choices.len())
    }

    fn validate(&self, version: u64, p: &Profile, edit: &ClashEdit, cfg: &Settings) -> Result<()> {
        if version != self.version
            || !self.profile.same_login(p)
            || self.entered != stamp(edit.link.as_ref())
            || self.saved() && edit.link.is_some()
        {
            return Err(Fault::Stale);
        }
        if let Some(defaults) = cfg.clash_defaults.get(&p.id)
            && (!defaults.valid() || self.selections(defaults).1)
        {
            return Err(Fault::ClashChoiceMissing);
        }
        Ok(())
    }
}

pub(crate) fn validate_edit(
    view: &View,
    config: &Settings,
    change: Option<&(Uuid, ClashEdit)>,
) -> Result<()> {
    for p in &config.profiles {
        if p.protocol != Protocol::Mihomo {
            continue;
        }
        let Some((_, edit)) = change.filter(|(id, _)| *id == p.id) else {
            // Route edits and ordinary settings can include existing profiles.
            // They cannot introduce a URL or replace a saved policy.
            if view.profile(p.id).is_none_or(|old| !old.same_identity(p))
                || view.config.clash_defaults.get(&p.id) != config.clash_defaults.get(&p.id)
            {
                return Err(Fault::SubscriptionInvalid);
            }
            continue;
        };
        if edit.link.is_none() && view.profile(p.id).is_none_or(|old| !old.same_login(p)) {
            return Err(Fault::Stale);
        }
        edit.draft.validate(view.version, p, edit, config)?;
    }
    if let Some((id, _)) = change {
        let p = config
            .profiles
            .iter()
            .find(|p| p.id == *id)
            .ok_or(Fault::InvalidProfile)?;
        if p.protocol != Protocol::Mihomo {
            return Err(Fault::InvalidProfile);
        }
    }
    Ok(())
}

// Keep normal pulls to one request. Only an unpinned TLS connection failure
// warrants checking the origin. Never retry a rejected or invalid document.
async fn pull(
    engine: &Engine,
    draft: &Profile,
    source: Secret,
    reply: &Sender<DraftReply>,
) -> Result<(ClashState, ClashCache)> {
    if draft.certificate.is_some() {
        return engine.pull_clash(draft, source).await;
    }
    let failure = match engine.pull_clash(draft, Secret::new(source.expose())).await {
        Err(
            e @ (Fault::GatewayConnect
            | Fault::GatewayTls
            | Fault::Certificate
            | Fault::CertificateName
            | Fault::CertificateIssuer),
        ) => e,
        result => return result,
    };
    let cert = match engine.check_clash_site(draft).await {
        Ok(GatewayInfo::Untrusted(cert)) => cert,
        Err(Fault::CertificateTime) => return Err(Fault::CertificateTime),
        _ => return Err(failure),
    };
    if cert.not_after <= now() {
        return Err(Fault::CertificateTime);
    }
    let verified = cert.confirmed_profile(draft)?;
    let (accept, response) = async_channel::bounded(1);
    let expiry = cert.not_after;
    reply
        .send(Ok(DraftEvent::Review(cert, accept)))
        .await
        .map_err(|_| Fault::Cancelled)?;
    tokio::time::timeout(Duration::from_secs(CODE_TTL), response.recv())
        .await
        .map_err(|_| Fault::Expired)?
        .map_err(|_| Fault::Cancelled)?;
    if expiry <= now() {
        return Err(Fault::CertificateTime);
    }
    // This exception belongs to one fetch. Saving the draft never installs it.
    engine.pull_clash(&verified, source).await
}

impl Worker {
    // Only the open subscription editor can ask for this value. Never put it
    // in the shared View or the policy also displayed by Details and Routes.
    pub(super) fn read_clash_link(
        &mut self,
        version: u64,
        id: Uuid,
        reply: Sender<Result<Secret>>,
    ) {
        let Some(profile) = self.view.profile(id).filter(|p| {
            version == self.view.version
                && p.protocol == Protocol::Mihomo
                && self.view.saved.contains(&id)
        }) else {
            let _ = reply.try_send(Err(Fault::Stale));
            return;
        };
        if self.login_checks.len() >= 2 {
            let _ = reply.try_send(Err(Fault::Busy));
            return;
        }
        let origin = profile.gateway.clone();
        let passwords = self.store.passwords();
        self.login_checks.spawn(async move {
            if !reply.is_closed() {
                let result = tokio::task::spawn_blocking(move || {
                    let link = passwords.get(id)?;
                    if subscription_origin(link.expose())?.to_string() != origin {
                        return Err(Fault::Stale);
                    }
                    Ok(link)
                })
                .await
                .unwrap_or(Err(Fault::Storage));
                let _ = reply.try_send(result);
            }
            None
        });
    }

    pub(super) fn load_clash(
        &mut self,
        version: u64,
        draft: Box<Profile>,
        source: Option<Secret>,
        saved: bool,
        reply: Sender<DraftReply>,
    ) {
        if version != self.view.version
            || draft.protocol != Protocol::Mihomo
            || saved && source.is_some()
            || (source.is_none() && self.view.profile(draft.id) != Some(&draft))
            || draft.certificate.is_some()
                && self
                    .view
                    .profile(draft.id)
                    .and_then(|p| p.certificate.as_ref())
                    != draft.certificate.as_ref()
        {
            let _ = reply.try_send(Err(Fault::Stale));
            return;
        }
        if self.login_checks.len() >= 2 {
            let _ = reply.try_send(Err(Fault::Busy));
            return;
        }
        let local = saved.then(|| {
            let Some(revision) = self.store.clash_cache_revision(draft.id)? else {
                return Ok(None);
            };
            self.store
                .read_clash_policy(&draft)
                .map(|read| Some((revision, read)))
        });
        let passwords = self.store.passwords();
        let engine = self.engine.clone();
        self.login_checks.spawn(async move {
            let run = async {
                let entered = stamp(source.as_ref());
                let (state, cache) = if let Some(read) = local {
                    let Some((revision, read)) = read? else {
                        return Ok(DraftEvent::NeedsPull);
                    };
                    let Some(state) = tokio::task::spawn_blocking(read)
                        .await
                        .map_err(|_| Fault::Storage)??
                    else {
                        return Ok(DraftEvent::NeedsPull);
                    };
                    (state, DraftCache::Saved(revision))
                } else {
                    let source = match source {
                        Some(source) => source,
                        None => {
                            let id = draft.id;
                            tokio::task::spawn_blocking(move || passwords.get(id))
                                .await
                                .map_err(|_| Fault::Storage)??
                        }
                    };
                    let (state, cache) = pull(&engine, &draft, source, &reply).await?;
                    (state, DraftCache::Pulled(cache))
                };
                ClashDraft::loaded(version, *draft, entered, cache, state).map(DraftEvent::Loaded)
            };
            tokio::select! {
                biased;
                _ = reply.closed() => (),
                result = run => { let _ = reply.send(result).await; },
            }
            None
        });
    }
}
