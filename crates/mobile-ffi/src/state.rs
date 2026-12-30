//! Explicit allow-list for observable state. Never pass an internal View,
//! user ID, challenge response, vault content or raw gateway notice to UniFFI.
use super::*;
use pagalink_app_core::backend::Change;
use pagalink_contracts::{ConnectionOptions, Phase, Profile, Protocol};
use pagalink_tun::Status;

#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum VpnKind {
    ATrust,
    EasyConnect,
}
impl VpnKind {
    fn protocol(self) -> Result<Protocol> {
        match self {
            Self::ATrust if cfg!(feature = "atrust") => Ok(Protocol::ATrust),
            Self::EasyConnect if cfg!(feature = "easyconnect") => Ok(Protocol::EasyConnect),
            _ => Err(Fault::Unsupported.into()),
        }
    }
    fn of(protocol: Protocol) -> Option<Self> {
        match protocol {
            Protocol::ATrust => Some(Self::ATrust),
            Protocol::EasyConnect => Some(Self::EasyConnect),
            _ => None,
        }
    }
}
#[derive(uniffi::Record, Clone, Debug)]
pub struct ProfileDraft {
    pub alias: String,
    pub kind: VpnKind,
    pub gateway: String,
    pub skip_node_certificate_check: bool,
}
impl ProfileDraft {
    fn build(self, old: Option<&Profile>) -> Result<Profile> {
        let protocol = self.kind.protocol()?;
        if self.skip_node_certificate_check && protocol != Protocol::ATrust {
            return Err(CoreError::Invalid);
        }
        let mut profile = Profile {
            id: old.map_or_else(Uuid::new_v4, |p| p.id),
            alias: self.alias.trim().into(),
            protocol,
            gateway: self.gateway.trim().into(),
            username: String::new(),
            realm: String::new(),
            realm_selected: false,
            demo_mfa: false,
            auto_connect: false,
            certificate: None,
            node_certificates: vec![],
            device_id: (protocol == Protocol::ATrust).then(Uuid::new_v4),
            skip_node_certificate_check: self.skip_node_certificate_check,
            options: ConnectionOptions::Standard,
        };
        let address = profile.address()?;
        profile.gateway = address.to_string();
        if let Some(previous) = old
            && previous.protocol == protocol
            && previous.address()? == address
        {
            profile = Profile {
                alias: profile.alias,
                skip_node_certificate_check: profile.skip_node_certificate_check,
                ..previous.clone()
            };
        }
        profile.validate()?;
        Ok(profile)
    }
}
#[derive(uniffi::Record, Clone, Debug)]
pub struct Capabilities {
    pub tunnel: bool,
    pub service_install: bool,
    pub socks: bool,
    pub plugin_upgrade: bool,
    pub protocols: Vec<VpnKind>,
}
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunnelState {
    Off,
    Starting,
    Recovering,
    Split,
    All,
    Fallback,
    Failed,
}
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionState {
    Offline,
    Starting,
    Authenticating,
    Waiting,
    Preparing,
    Ready,
    Degraded,
    Reconnecting,
    Reauthenticate,
    Unsupported,
    Stopping,
    Failed,
    SessionTimedOut,
    ForcedOffline,
    SessionEnded,
}
impl From<Phase> for SessionState {
    fn from(phase: Phase) -> Self {
        match phase {
            Phase::Offline => Self::Offline,
            Phase::Starting => Self::Starting,
            Phase::Authenticating => Self::Authenticating,
            Phase::Waiting => Self::Waiting,
            Phase::Preparing => Self::Preparing,
            Phase::Ready => Self::Ready,
            Phase::Degraded => Self::Degraded,
            Phase::Reconnecting => Self::Reconnecting,
            Phase::Reauthenticate => Self::Reauthenticate,
            Phase::Unsupported => Self::Unsupported,
            Phase::Stopping => Self::Stopping,
            Phase::Failed => Self::Failed,
            Phase::SessionTimedOut => Self::SessionTimedOut,
            Phase::ForcedOffline => Self::ForcedOffline,
            Phase::SessionEnded => Self::SessionEnded,
        }
    }
}
#[derive(uniffi::Record, Debug)]
pub struct ProfileState {
    pub profile: String,
    pub alias: String,
    pub kind: Option<VpnKind>,
    pub phase: SessionState,
    pub fault: Option<String>,
    pub saved: bool,
    pub resumable: bool,
    pub auto_connect: bool,
    pub route_count: u32,
    pub revision: Option<u64>,
    pub pending_challenge: Option<String>,
    pub sent: u64,
    pub received: u64,
    pub rx_bytes_per_second: f64,
    pub tx_bytes_per_second: f64,
}
#[derive(uniffi::Record, Debug)]
pub struct CoreSnapshot {
    pub sequence: u64,
    pub version: u64,
    pub capabilities: Capabilities,
    pub profiles: Vec<ProfileState>,
    pub tunnel: TunnelState,
    pub tunnel_message: Option<String>,
    pub node_question: Option<String>,
    pub conflict_count: u32,
    pub conflicts_truncated: bool,
    pub rx_bytes_per_second: f64,
    pub tx_bytes_per_second: f64,
    pub log_error: bool,
    pub stopped: bool,
}
#[derive(uniffi::Enum, Debug, PartialEq, Eq)]
pub enum EventKind {
    State,
    Session,
    Challenge,
    Certificate,
    Throughput,
    Stopped,
    Resync,
}
#[derive(uniffi::Record, Debug)]
pub struct CoreEvent {
    pub sequence: u64,
    pub changes: Vec<EventKind>,
}
#[uniffi::export]
impl MobileCore {
    pub fn snapshot(&self) -> CoreSnapshot {
        let view = self.client.view();
        let mut rates = self.telemetry.lock().unwrap();
        rates.record(&view);
        let (rx, tx) = rates.total_rates();
        let c = view.capabilities;
        let profiles = view
            .config
            .profiles
            .iter()
            .map(|p| {
                let s = view.sessions.get(&p.id);
                let (rx, tx) = rates.profile_rates(p.id);
                ProfileState {
                    profile: p.id.to_string(),
                    alias: p.alias.clone(),
                    kind: VpnKind::of(p.protocol),
                    phase: view.phase(p.id).into(),
                    fault: view
                        .start_errors
                        .get(&p.id)
                        .copied()
                        .or_else(|| s.and_then(|s| s.error))
                        .map(|e| e.to_string()),
                    saved: view.saved.contains(&p.id),
                    resumable: view.resumable.contains(&p.id),
                    auto_connect: p.auto_connect,
                    route_count: view.live_grants(p.id).map_or(0, |g| g.len() as u32),
                    revision: s.and_then(|s| s.snapshot.as_ref()).map(|r| r.revision),
                    pending_challenge: s
                        .and_then(|s| s.challenge.as_ref())
                        .map(|q| q.id.to_string()),
                    sent: s.map_or(0, |s| s.sent),
                    received: s.map_or(0, |s| s.received),
                    rx_bytes_per_second: rx,
                    tx_bytes_per_second: tx,
                }
            })
            .collect();
        let (tunnel, message) = match view.tun {
            Status::Off => (TunnelState::Off, None),
            Status::Authorizing => (TunnelState::Starting, None),
            Status::Recovering => (TunnelState::Recovering, None),
            Status::Running => (TunnelState::Split, None),
            Status::Full => (TunnelState::All, None),
            Status::Fallback(m) => (TunnelState::Fallback, Some(m.to_owned())),
            Status::Failed(m) => (TunnelState::Failed, Some(m.to_owned())),
        };
        CoreSnapshot {
            sequence: view.sequence,
            version: view.version,
            profiles,
            tunnel,
            tunnel_message: message,
            node_question: view.node_question.as_ref().map(|q| q.id.to_string()),
            capabilities: Capabilities {
                tunnel: c.supports_tunnel,
                service_install: c.supports_service_install,
                socks: c.supports_socks,
                plugin_upgrade: c.supports_plugin_upgrade,
                protocols: [VpnKind::ATrust, VpnKind::EasyConnect]
                    .into_iter()
                    .filter(|p| p.protocol().is_ok())
                    .collect(),
            },
            conflict_count: view.conflicts.items.len() as u32,
            conflicts_truncated: view.conflicts.truncated,
            log_error: view.log_error,
            stopped: view.stopped,
            rx_bytes_per_second: rx,
            tx_bytes_per_second: tx,
        }
    }
    /// Subscribe before reading the cursor, so a publication between snapshot
    /// and the next await always triggers a refresh. No unbounded event backlog.
    pub async fn next_event(&self, after: u64) -> CoreEvent {
        let mut rx = self.client.subscribe();
        loop {
            let view = self.client.view();
            if view.stopped || view.sequence != after {
                return CoreEvent {
                    sequence: view.sequence,
                    changes: vec![if view.stopped {
                        EventKind::Stopped
                    } else {
                        EventKind::Resync
                    }],
                };
            }
            drop(view);
            if let Ok(event) = rx.recv().await {
                let mut changes = Vec::new();
                for change in event.changes.iter() {
                    let kind = match change {
                        Change::State => EventKind::State,
                        Change::Session(..) => EventKind::Session,
                        Change::Challenge(..) => EventKind::Challenge,
                        Change::NodeCertificate => EventKind::Certificate,
                        Change::Throughput => EventKind::Throughput,
                        Change::Stopped => EventKind::Stopped,
                    };
                    if !changes.contains(&kind) {
                        changes.push(kind);
                    }
                }
                return CoreEvent {
                    sequence: event.sequence,
                    changes,
                };
            }
        }
    }
    pub fn profile(&self, profile: String) -> Result<ProfileDraft> {
        let view = self.view()?;
        let p = view.profile(id(&profile)?).ok_or(CoreError::Stale)?;
        Ok(ProfileDraft {
            alias: p.alias.clone(),
            kind: VpnKind::of(p.protocol).ok_or(Fault::Unsupported)?,
            gateway: p.gateway.clone(),
            skip_node_certificate_check: p.skip_node_certificate_check,
        })
    }
    pub async fn save_profile(
        &self,
        version: u64,
        profile: Option<String>,
        draft: ProfileDraft,
    ) -> Result<String> {
        let view = self.edit(version)?;
        let old = profile
            .as_deref()
            .map(id)
            .transpose()?
            .map(|id| view.profile(id).ok_or(CoreError::Stale))
            .transpose()?;
        let next = draft.build(old)?;
        let key = next.id;
        let mut cfg = view.copy_config();
        if let Some(old) = old {
            if !old.same_identity(&next) {
                cfg.rules.retain(|rule| rule.profile != key);
                cfg.entries
                    .retain(|entry| entry.kind.profile() != Some(key));
                cfg.idle_targets.remove(&key);
                cfg.clash_defaults.remove(&key);
            }
            *cfg.profiles
                .iter_mut()
                .find(|p| p.id == key)
                .ok_or(CoreError::Stale)? = next;
        } else {
            cfg.profiles.push(next);
        }
        self.dispatch(Action::Save(version, cfg)).await?;
        Ok(key.to_string())
    }
    pub async fn remove_profile(&self, version: u64, profile: String) -> Result<()> {
        let key = id(&profile)?;
        let view = self.edit(version)?;
        view.profile(key).ok_or(CoreError::Stale)?;
        let mut cfg = view.copy_config();
        cfg.profiles.retain(|p| p.id != key);
        cfg.entries.retain(|e| e.kind.profile() != Some(key));
        cfg.rules.retain(|r| r.profile != key);
        cfg.idle_targets.remove(&key);
        cfg.clash_defaults.remove(&key);
        self.dispatch(Action::Save(version, cfg)).await?;
        self.probes.lock().unwrap().remove(&key);
        Ok(())
    }
    pub async fn move_profile(&self, version: u64, profile: String, target: String) -> Result<()> {
        self.dispatch(Action::MoveProfile {
            version,
            profile: id(&profile)?,
            target: id(&target)?,
        })
        .await
    }
    pub async fn disconnect(&self, profile: String) -> Result<()> {
        self.dispatch(Action::Stop(id(&profile)?)).await
    }
    pub async fn disconnect_all(&self) -> Result<()> {
        self.dispatch(Action::StopAll).await
    }
    pub async fn forget_credentials(&self, profile: String) -> Result<()> {
        self.dispatch(Action::Forget(id(&profile)?)).await
    }
    pub async fn refresh(&self, profile: String) -> Result<()> {
        let session = self
            .view()?
            .sessions
            .get(&id(&profile)?)
            .ok_or(CoreError::Stale)?
            .id;
        self.dispatch(Action::Refresh(session)).await
    }
    pub fn export_report(&self, profile: String) -> Result<String> {
        Ok(self.view()?.profile_report(id(&profile)?)?)
    }
}
