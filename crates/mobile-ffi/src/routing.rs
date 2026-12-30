use super::*;
use pagalink_contracts::{RuleKind, Target, Transport};
use pagalink_core::route::Source;

#[derive(uniffi::Record, Debug, Clone)]
pub struct RouteScope {
    pub pattern: String,
    pub first: u16,
    pub last: u16,
}
#[derive(uniffi::Record, Debug)]
pub struct GrantedRoute {
    pub profile: String,
    pub scope: RouteScope,
    pub tcp: bool,
    pub dns_only: bool,
}
#[derive(uniffi::Record, Debug)]
pub struct RouteConflict {
    pub scope: RouteScope,
    pub owners: Vec<String>,
    pub selected: Option<String>,
}
#[derive(uniffi::Record, Debug)]
pub struct SavedPreference {
    pub key: String,
    pub profile: String,
    pub scope: RouteScope,
}
#[derive(uniffi::Enum, Debug)]
pub enum RouteSource {
    Dedicated,
    Explicit,
    Confirmed,
    Automatic,
    Preferred,
    LocalNetwork,
}
impl From<Source> for RouteSource {
    fn from(s: Source) -> Self {
        match s {
            Source::Dedicated => Self::Dedicated,
            Source::Explicit => Self::Explicit,
            Source::Confirmed => Self::Confirmed,
            Source::Automatic => Self::Automatic,
            Source::Preferred => Self::Preferred,
            Source::LocalNetwork => Self::LocalNetwork,
        }
    }
}
#[derive(uniffi::Record, Debug)]
pub struct PathResult {
    pub owner: Option<String>,
    pub candidates: Vec<String>,
    pub source: Option<RouteSource>,
    pub revision: Option<u64>,
    pub error: Option<String>,
    pub generation: Option<u64>,
    pub boot: Option<String>,
}
fn limit(count: u32) -> Result<usize> {
    if !(1..=256).contains(&count) {
        return Err(CoreError::Invalid);
    }
    Ok(count as usize)
}
fn target(host: &str, port: u16) -> Result<Target> {
    let target = Target::new(host, port)?;
    if target
        .host
        .parse()
        .is_ok_and(pagalink_tun_core::dns::virtual_ip)
    {
        return Err(CoreError::Invalid);
    }
    Ok(target)
}
#[uniffi::export]
impl MobileCore {
    pub fn routes(&self, offset: u32, count: u32) -> Result<Vec<GrantedRoute>> {
        let view = self.view()?;
        Ok(view
            .live_routes()
            .skip(offset as usize)
            .take(limit(count)?)
            .map(|(p, r)| GrantedRoute {
                profile: p.id.to_string(),
                scope: RouteScope {
                    pattern: r.pattern.to_string(),
                    first: r.first,
                    last: r.last,
                },
                tcp: r.channel.supports(Transport::Tcp),
                dns_only: r.dns_only(),
            })
            .collect())
    }
    pub fn conflicts(&self, offset: u32, count: u32) -> Result<Vec<RouteConflict>> {
        Ok(self
            .view()?
            .conflicts
            .items
            .iter()
            .skip(offset as usize)
            .take(limit(count)?)
            .map(|r| RouteConflict {
                scope: RouteScope {
                    pattern: r.pattern.to_string(),
                    first: r.first,
                    last: r.last,
                },
                owners: r.owners.iter().map(Uuid::to_string).collect(),
                selected: r.selected.map(|id| id.to_string()),
            })
            .collect())
    }
    pub fn preferences(&self, offset: u32, count: u32) -> Result<Vec<SavedPreference>> {
        Ok(self
            .view()?
            .config
            .rules
            .iter()
            .filter_map(|r| {
                let RuleKind::Preferred { last } = r.kind else {
                    return None;
                };
                Some(SavedPreference {
                    key: r.id.to_string(),
                    profile: r.profile.to_string(),
                    scope: RouteScope {
                        pattern: r.pattern.to_string(),
                        first: r.port?,
                        last,
                    },
                })
            })
            .skip(offset as usize)
            .take(limit(count)?)
            .collect())
    }
    /// Never construct a grant from an arbitrary string provided by the host.
    pub async fn prefer(&self, version: u64, scope: RouteScope, profile: String) -> Result<()> {
        let view = self.edit(version)?;
        let owner = id(&profile)?;
        let current = view
            .conflicts
            .items
            .iter()
            .find(|c| {
                c.first == scope.first
                    && c.last == scope.last
                    && c.pattern.to_string() == scope.pattern
                    && c.owners.contains(&owner)
            })
            .ok_or(CoreError::Stale)?;
        if current.selected == Some(owner) {
            return Ok(());
        }
        let mut settings = view.copy_config();
        settings.rules.retain(|r| !current.same_scope(r));
        settings.rules.push(current.preference(owner));
        self.dispatch(Action::Save(version, settings)).await
    }
    pub async fn clear_preference(&self, version: u64, key: String) -> Result<()> {
        let key = id(&key)?;
        let view = self.edit(version)?;
        let mut settings = view.copy_config();
        settings
            .rules
            .retain(|r| r.id != key || !matches!(r.kind, RuleKind::Preferred { .. }));
        if settings.rules.len() == view.config.rules.len() {
            return Err(CoreError::Stale);
        }
        self.dispatch(Action::Save(version, settings)).await
    }
    /// Read-only, with no network calls, including DNS.
    pub fn check_path(
        &self,
        profile: Option<String>,
        host: String,
        port: u16,
    ) -> Result<PathResult> {
        let bound = profile.as_deref().map(id).transpose()?;
        let target = target(&host, port)?;
        let view = self.view()?;
        let path = self.client.engine.diagnose(bound, &target);
        let owner = path.decision.owner().ok();
        let session = owner.and_then(|id| view.sessions.get(&id));
        Ok(PathResult {
            owner: owner.map(|id| id.to_string()),
            candidates: path.advertised_by.iter().map(Uuid::to_string).collect(),
            source: path.decision.source.map(Into::into),
            revision: path.authorization.ok(),
            error: path.authorization.err().map(|e| e.to_string()),
            generation: session.map(|s| s.id.generation),
            boot: session.map(|s| s.id.boot.to_string()),
        })
    }
    /// Only explicit user probes perform one TCP connect and immediate close.
    /// Bind it to the exact owner and resource revision of the displayed path.
    pub async fn verify_tcp(
        &self,
        profile: Option<String>,
        host: String,
        port: u16,
        expected: PathResult,
    ) -> Result<u64> {
        let target = target(&host, port)?;
        let bound = profile.as_deref().map(id).transpose()?;
        let revision = expected.revision.ok_or(CoreError::Stale)?;
        let owner = id(expected.owner.as_deref().ok_or(CoreError::Stale)?)?;
        let view = self.view()?;
        let session = view.sessions.get(&owner).ok_or(CoreError::Stale)?.id;
        if Some(session.generation) != expected.generation
            || expected.boot.as_deref() != Some(&session.boot.to_string())
        {
            return Err(CoreError::Stale);
        }
        let (reply, rx) = async_channel::bounded(1);
        self.client.send(Action::CheckPath {
            bound,
            session,
            revision,
            target,
            transport: Transport::Tcp,
            reply,
        })?;
        let result = rx.recv().await.map_err(|_| CoreError::Closed)??;
        Ok(result.result?.as_millis() as u64)
    }
}
