use super::*;
use std::sync::Arc;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClashAction {
    Direct,
    Reject,
    RejectDrop,
    Group(String),
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashOverride {
    pub rule_index: u32,
    pub label: String,
    pub action: ClashAction,
}

impl ClashOverride {
    pub fn valid(&self) -> bool {
        (1..=crate::egress::IMPORTED_EGRESS_LIMIT as u32).contains(&self.rule_index)
            && self.label.starts_with("EGRESS,")
            && clean(&self.label, 512)
            && !matches!(&self.action, ClashAction::Group(name) if !clean(name, 256))
    }

    pub fn hit(&self) -> ClashHit {
        ClashHit {
            table: String::new(),
            index: self.rule_index,
            text: self.label.clone(),
        }
    }
}

/// Neither a node nor a mutable group index. Changing the underlying source
/// requires reselecting the group even if the new document reuses its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ClashGroupKey([u8; 32]);

impl ClashGroupKey {
    pub fn new(source: Uuid, label: &str) -> Self {
        use sha2::{Digest, Sha256};
        Self(
            Sha256::new()
                .chain_update(source.as_bytes())
                .chain_update(label.as_bytes())
                .finalize()
                .into(),
        )
    }
}

/// Applied after the VPN owner has been chosen. Never use this to grant access.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashBinding {
    pub group: ClashGroupKey,
    pub pattern: crate::Pattern,
    pub port: Option<u16>,
}

impl ClashBinding {
    pub fn matches(&self, target: &Target) -> bool {
        self.port.is_none_or(|port| port == target.port)
            && !matches!(
                self.pattern,
                crate::Pattern::Range(..) | crate::Pattern::SubdomainsExcept(..)
            )
            && self.pattern.valid()
            && self.pattern.matches(&target.host)
    }

    pub fn hit(&self, transport: Option<crate::Transport>) -> ClashHit {
        let mut text = format!("BIND,{}", self.pattern);
        if let Some(port) = self.port {
            let network = match transport {
                Some(crate::Transport::Tcp) => "TCP",
                Some(crate::Transport::Udp) => "UDP",
                None => "TCP/UDP",
            };
            text.push_str(&format!(",{network},{port}"));
        }
        ClashHit {
            table: String::new(),
            index: 0,
            text,
        }
    }
}

/// Only hashes of the user-selected group and member names are persisted.
/// Indexes belong to a single publication and cannot survive reordering.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashDefaults {
    pub mode: Option<ClashMode>,
    pub choices: std::collections::BTreeMap<String, String>,
}
impl ClashDefaults {
    pub fn valid(&self) -> bool {
        let key = |s: &str| {
            s.len() == 64
                && s.bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        };
        self.choices.len() <= 256 && self.choices.iter().all(|(g, m)| key(g) && key(m))
    }
    pub fn is_empty(&self) -> bool {
        self.mode.is_none() && self.choices.is_empty()
    }
}

/// Only display labels are published. Commands contain indices into this
/// revision, never a user-controlled address or a free-form policy string.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClashMode {
    Rule,
    Global,
    Direct,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClashChoice {
    Mode(ClashMode),
    Select { group: u16, member: u16 },
}

/// One observation from the actual TCP dial. No destination, key, provider
/// URL or resolved address is sent alongside the displayed policy labels.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashTrace {
    pub mode: ClashMode,
    pub rule: Option<ClashHit>,
    pub sub_rule: Option<ClashHit>,
    pub groups: Vec<String>,
    pub exit: ClashExit,
}

impl std::fmt::Debug for ClashTrace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClashTrace")
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashHit {
    /// Empty for the top-level rules. Index zero denotes either the generated
    /// MATCH of a node list or a manual BIND outside the subscription.
    pub table: String,
    pub index: u32,
    pub text: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClashExit {
    Direct,
    Node(String),
    Reject,
    RejectDrop,
}

fn clean(s: &str, limit: usize) -> bool {
    !s.trim().is_empty()
        && s.len() <= limit
        && !s.chars().any(char::is_control)
        && !s.contains("://")
}

impl ClashTrace {
    pub fn valid(&self, error: Option<Fault>) -> bool {
        let hit = |h: &ClashHit| h.index <= 100_000 && clean(&h.text, 512);
        let rejected = matches!(self.exit, ClashExit::Reject | ClashExit::RejectDrop);
        matches!(
            error,
            None | Some(
                Fault::ClashRejected
                    | Fault::ClashGroupMissing
                    | Fault::Network
                    | Fault::UdpUnsupported
            )
        ) && rejected == matches!(error, Some(Fault::ClashRejected | Fault::ClashGroupMissing))
            && (error != Some(Fault::ClashGroupMissing)
                || (matches!(self.exit, ClashExit::Reject)
                    && self.groups.is_empty()
                    && self.rule.as_ref().is_some_and(|h| {
                        (h.index == 0 && h.text.starts_with("BIND,"))
                            || (h.index > 0 && h.text.starts_with("EGRESS,"))
                    })))
            && self.groups.len() <= 256
            && self.groups.iter().all(|s| clean(s, 256))
            && self
                .rule
                .as_ref()
                .is_none_or(|h| self.mode == ClashMode::Rule && h.table.is_empty() && hit(h))
            && self.sub_rule.as_ref().is_none_or(|h| {
                self.rule.is_some() && h.index != 0 && clean(&h.table, 256) && hit(h)
            })
            && (self.mode != ClashMode::Direct
                || (self.groups.is_empty() && matches!(self.exit, ClashExit::Direct)))
            && !matches!(&self.exit, ClashExit::Node(name) if !clean(name, 256))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashGroup {
    pub name: String,
    /// None when a manually chosen member vanished from a live subscription.
    pub selected: Option<u16>,
    pub members: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashState {
    pub mode: ClashMode,
    pub rules: u32,
    pub nodes: u32,
    /// The profile contains conditions requiring metadata this TCP entrance
    /// cannot supply (the source process, inbound listener, etc.).
    pub limited: bool,
    pub groups: Vec<ClashGroup>,
    #[serde(default)]
    pub warning: Option<ClashWarning>,
    // Keep the IPC 25 encoding frozen. IPC 27 carries this separately in
    // ClashPolicy, and reattaches it to the same immutable publication.
    #[serde(skip)]
    pub catalog: Option<Arc<ClashCatalog>>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashRoute {
    pub target: String,
    pub hit: ClashHit,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashAutomatic {
    pub name: String,
    pub kind: String,
    pub members: Vec<String>,
    pub total: u32,
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashCatalog {
    pub automatic: Vec<ClashAutomatic>,
    pub routes: Vec<ClashRoute>,
    pub truncated: bool,
}
impl std::fmt::Debug for ClashCatalog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClashCatalog")
            .field("automatic", &self.automatic.len())
            .field("routes", &self.routes.len())
            .finish_non_exhaustive()
    }
}
impl ClashCatalog {
    const ROWS: usize = 16_384;
    const BYTES: usize = 1024 * 1024;
    const OLD_ROWS: usize = 4096;
    const OLD_BYTES: usize = 256 * 1024;

    fn automatic_cost(&self) -> usize {
        self.automatic
            .iter()
            .map(|g| {
                g.name.len()
                    + g.kind.len()
                    + 16
                    + g.members.iter().map(|s| s.len() + 2).sum::<usize>()
            })
            .sum()
    }
    fn cost(r: &ClashRoute) -> usize {
        r.target.len() + r.hit.table.len() + r.hit.text.len() + 16
    }
    pub fn fits_legacy(&self) -> bool {
        self.routes.len() <= Self::OLD_ROWS
            && self.automatic_cost() + self.routes.iter().map(Self::cost).sum::<usize>()
                <= Self::OLD_BYTES
    }

    // Preserve the actual numbering and the last rules of the top-level
    // table. No projection may affect the policy or capture resources.
    fn bounded(self: &Arc<Self>, version: u16, available: usize) -> Result<Arc<Self>> {
        let (rows, cap) = if version >= 29 {
            (Self::ROWS, Self::BYTES)
        } else {
            (Self::OLD_ROWS, Self::OLD_BYTES)
        };
        if available >= Self::BYTES && version >= 29 {
            return Ok(self.clone());
        }
        let mut space = available
            .min(cap)
            .checked_sub(self.automatic_cost())
            .ok_or(Fault::Protocol)?;
        if self.routes.len() <= rows && self.routes.iter().map(Self::cost).sum::<usize>() <= space {
            return Ok(self.clone());
        }
        let end = self.routes.partition_point(|r| r.hit.table.is_empty());
        let mut start = end;
        while start > end.saturating_sub(16) {
            let Some(left) = space.checked_sub(Self::cost(&self.routes[start - 1])) else {
                break;
            };
            space = left;
            start -= 1;
        }
        let mut routes = Vec::new();
        for r in self.routes[..start].iter().take(rows - (end - start)) {
            let Some(left) = space.checked_sub(Self::cost(r)) else {
                break;
            };
            space = left;
            routes.push(r.clone());
        }
        routes.extend_from_slice(&self.routes[start..end]);
        if routes.len() == end {
            for r in self.routes[end..].iter().take(rows - end) {
                let Some(left) = space.checked_sub(Self::cost(r)) else {
                    break;
                };
                space = left;
                routes.push(r.clone());
            }
        }
        Ok(Arc::new(Self {
            routes,
            automatic: self.automatic.clone(),
            truncated: true,
        }))
    }

    pub fn valid(&self) -> bool {
        if self.automatic.len() > 256 || self.routes.len() > Self::ROWS {
            return false;
        }
        let mut size = self.automatic_cost();
        self.automatic.iter().all(|a| {
            clean(&a.name, 256)
                && clean(&a.kind, 64)
                && a.members.len() <= 32
                && a.members.len() <= a.total as usize
                && a.members.iter().all(|m| clean(m, 256))
        }) && self.routes.iter().all(|r| {
            size += Self::cost(r);
            clean(&r.target, 256)
                && clean(&r.hit.text, 512)
                && r.hit.index <= 100_000
                && (r.hit.table.is_empty() || (r.hit.index > 0 && clean(&r.hit.table, 256)))
        }) && size <= Self::BYTES
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClashWarning {
    PolicyChanged,
    UpdateFailed,
    Download(crate::SubscriptionFailure),
}

impl ClashState {
    pub fn group_names(&self) -> impl Iterator<Item = &str> {
        self.groups.iter().map(|g| g.name.as_str()).chain(
            self.catalog
                .iter()
                .flat_map(|c| c.automatic.iter().map(|a| a.name.as_str())),
        )
    }

    pub fn valid(&self) -> bool {
        let label = |s: &str| clean(s, 256);
        !matches!(self.warning, Some(ClashWarning::Download(e)) if !e.valid() || e.denied())
            && self.catalog.as_ref().is_none_or(|catalog| catalog.valid())
            && self.groups.len() <= 256
            && self
                .groups
                .iter()
                .map(|g| g.name.len() + g.members.iter().map(String::len).sum::<usize>())
                .sum::<usize>()
                <= 768 * 1024
            && self.groups.iter().map(|g| g.members.len()).sum::<usize>() <= 32768
            && self.groups.iter().all(|g| {
                label(&g.name)
                    && !g.members.is_empty()
                    && g.selected.is_none_or(|i| usize::from(i) < g.members.len())
                    && g.members.iter().all(|s| label(s))
            })
    }

    pub fn accepts(&self, choice: ClashChoice) -> bool {
        match choice {
            ClashChoice::Mode(_) => true,
            ClashChoice::Select { group, member } => self
                .groups
                .get(usize::from(group))
                .is_some_and(|g| usize::from(member) < g.members.len()),
        }
    }

    pub fn publication(mut self, snapshot: Option<Snapshot>) -> Result<Message> {
        let catalog = self.catalog.take().ok_or(Fault::Protocol)?;
        Ok(Message::ClashPolicy {
            snapshot,
            state: self,
            catalog,
        })
    }
}

impl IpcSession {
    pub fn clash_publication(
        self,
        mut state: ClashState,
        snapshot: Option<Snapshot>,
    ) -> Result<Message> {
        // The state and resource snapshot share a single bounded frame with
        // the catalog. Reserve space for the IPC/session header and lengths.
        let base = postcard::experimental::serialized_size(&(&state, &snapshot))
            .map_err(|_| Fault::Protocol)?;
        let budget = MAX_FRAME.checked_sub(base + 128).ok_or(Fault::Protocol)?;
        state.catalog = Some(
            state
                .catalog
                .as_ref()
                .ok_or(Fault::Protocol)?
                .bounded(self.version(), budget)?,
        );
        state.publication(snapshot)
    }
}

impl Target {
    /// A Clash rule may depend on the resolved IP, a nested rule set, a keyword
    /// or a final MATCH. Only the selected plugin can evaluate it. Its concrete
    /// capture hints must not turn into an all-address grant for any other VPN.
    pub fn clash_destination(&self) -> bool {
        use std::net::IpAddr;
        match self.checked_ip() {
            Ok(Some(IpAddr::V4(ip))) => {
                !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !ip.is_broadcast()
                    && ip.octets()[..2] != [198, 19]
            }
            Ok(Some(IpAddr::V6(ip))) => {
                ip != crate::TUNNEL_IPV6 && (ip.octets()[0] & 0xe0 == 0x20 || ip.is_unique_local())
            }
            Ok(None) => true,
            Err(_) => false,
        }
    }
}
