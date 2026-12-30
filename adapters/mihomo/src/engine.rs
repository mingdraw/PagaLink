//! The session owns the cache, the refresh timer and credentials. An engine
//! accepts only sanitized policy inputs and returns the decision of this dial.
use super::subscription::Document;
use async_trait::async_trait;
use pagalink_contracts::{wire::*, *};
use pagalink_transport::{Tcp, Udp, egress};
use std::{net::SocketAddr, sync::Arc};

pub(crate) enum PolicyInput {
    Download { source: Uuid, doc: Document },
    Cached(Arc<ClashCache>),
}

pub(crate) struct CorePublication {
    pub state: ClashState,
    pub cache: Option<ClashCache>,
    pub changed: bool,
    pub legacy_capture: Vec<String>,
}

pub(crate) type Outcome<T> = (Result<T>, Option<Box<ClashTrace>>);

#[async_trait]
pub(crate) trait ClashCore: Send + Sync {
    async fn load(
        &self,
        input: PolicyInput,
        home: Arc<tempfile::TempDir>,
        preview: bool,
        defaults: Option<ClashDefaults>,
        legacy_capture: bool,
    ) -> Result<CorePublication>;
    async fn select(&self, choice: ClashChoice) -> Result<()>;
    async fn dial_tcp(
        &self,
        target: Target,
        policy: Option<ClashOverride>,
        report: bool,
    ) -> Outcome<Tcp>;
    async fn dial_udp(
        &self,
        target: Target,
        policy: Option<ClashOverride>,
        report: bool,
    ) -> Outcome<Udp>;
    async fn stop(&self);
}

// Every engine must bind before connect/send and resolve external names
// through the original interface. No application DNS or OS proxy fallback.
pub(crate) trait UnderlayDialer: Send + Sync {
    fn bind(&self, socket: &socket2::SockRef<'_>, peer: SocketAddr) -> Result<()>;
    fn lookup(&self, host: &str) -> Result<Vec<SocketAddr>>;
}

pub(crate) struct Physical;
impl UnderlayDialer for Physical {
    fn bind(&self, socket: &socket2::SockRef<'_>, peer: SocketAddr) -> Result<()> {
        if egress::virtual_ip(peer.ip()) {
            return Err(Fault::AccessDenied);
        }
        egress::bind_underlay(socket, peer).map_err(|_| Fault::Network)
    }
    fn lookup(&self, host: &str) -> Result<Vec<SocketAddr>> {
        normalize(host)?;
        let addresses =
            egress::control_addresses(&format!("{host}:443")).map_err(|_| Fault::Network)?;
        if addresses.iter().any(|a| egress::virtual_ip(a.ip())) {
            return Err(Fault::AccessDenied);
        }
        Ok(addresses)
    }
}

pub(crate) fn engine() -> Arc<dyn ClashCore> {
    Arc::new(super::bridge::GoCore)
}
