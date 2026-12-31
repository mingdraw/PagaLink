use crate::Engine;
use pagalink_contracts::*;
use std::{collections::HashMap, net::Ipv4Addr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::{JoinHandle, JoinSet},
    time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

pub const SOCKS_USER: &str = "pagalink";
pub const DEFAULT_UNIFIED_PORT: u16 = 28080;

// Skip all configured ports, including disabled mappings. Only an address
// collision is a reason to advance. Never wrap 65535 to an ephemeral port.
fn bind_unified(
    settings: &Settings,
    from: u16,
    own: Option<Uuid>,
) -> Result<std::net::TcpListener> {
    if from == 0 {
        return Err(Fault::PortInUse);
    }
    for port in from..=u16::MAX {
        if settings
            .entries
            .iter()
            .any(|e| Some(e.id) != own && e.port == port)
        {
            continue;
        }
        match std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
            Ok(socket) => return Ok(socket),
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(_) => break,
        }
    }
    Err(Fault::PortInUse)
}

/// A preview only. The worker holds the actual socket from bind through accept.
pub fn suggest_unified_port(settings: &Settings, from: u16, own: Option<Uuid>) -> Result<u16> {
    if let Some(entry) = settings
        .entries
        .iter()
        .find(|e| e.enabled && Some(e.id) == own && e.kind.profile().is_none() && e.port == from)
    {
        return Ok(entry.port);
    }
    Ok(bind_unified(settings, from, own)?.local_addr()?.port())
}
pub struct LocalAuth(Secret);
impl LocalAuth {
    pub fn username(&self) -> &'static str {
        SOCKS_USER
    }
    pub fn password(&self) -> &str {
        self.0.expose()
    }
}
struct Listener {
    config: Entry,
    auth: Option<Arc<LocalAuth>>,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}
impl Listener {
    async fn stop(self) {
        self.cancel.cancel();
        let _ = self.task.await;
    }
}
#[derive(Default)]
pub struct Entrances {
    running: HashMap<Uuid, Listener>,
    errors: HashMap<Uuid, Fault>,
}
impl Entrances {
    pub fn error(&self, id: Uuid) -> Option<Fault> {
        self.errors.get(&id).copied()
    }
    pub fn active(&self, id: Uuid) -> bool {
        self.running.get(&id).is_some_and(|l| !l.task.is_finished())
    }
    pub fn bound_port(&self, id: Uuid) -> Option<u16> {
        self.running.get(&id).map(|l| l.config.port)
    }
    pub fn auth(&self, id: Uuid) -> Option<Arc<LocalAuth>> {
        self.running.get(&id)?.auth.clone()
    }
    /// Remove obsolete listeners first. Retain unchanged ones and active flows across other edits.
    pub async fn synchronize(&mut self, config: &Settings, engine: &Engine) -> Result<()> {
        crate::Router::validate(config)?;
        self.bind_entries(config, engine).await
    }
    /// A save already validated these exact settings. Port availability and
    /// listener liveness still have to be checked at bind time.
    pub async fn synchronize_prepared(
        &mut self,
        prepared: &crate::PreparedConfig<'_>,
        engine: &Engine,
    ) -> Result<()> {
        self.bind_entries(prepared.config, engine).await
    }
    async fn bind_entries(&mut self, config: &Settings, engine: &Engine) -> Result<()> {
        self.errors.clear();
        let mut keep = HashMap::new();
        for (id, l) in self.running.drain() {
            if !l.task.is_finished() && config.entries.contains(&l.config) {
                keep.insert(id, l);
            } else {
                l.stop().await;
            }
        }
        self.running = keep;
        for e in &config.entries {
            if !e.enabled || self.running.contains_key(&e.id) {
                continue;
            }
            match start(e, config, engine.clone()).await {
                Ok(l) => {
                    self.running.insert(e.id, l);
                }
                Err(error) => {
                    self.errors.insert(e.id, error);
                }
            }
        }
        if self.errors.is_empty() {
            Ok(())
        } else {
            Err(Fault::PortInUse)
        }
    }
    pub async fn shutdown(&mut self) {
        for (_, l) in self.running.drain() {
            l.stop().await;
        }
        self.errors.clear();
    }
}
impl Drop for Entrances {
    fn drop(&mut self) {
        for l in self.running.values() {
            l.cancel.cancel();
        }
    }
}
async fn start(entry: &Entry, settings: &Settings, engine: Engine) -> Result<Listener> {
    let mut config = entry.clone();
    let listener = if config.kind.profile().is_none() {
        let socket = bind_unified(settings, config.port, Some(config.id))?;
        config.port = socket.local_addr()?.port();
        socket.set_nonblocking(true)?;
        TcpListener::from_std(socket)?
    } else {
        TcpListener::bind((Ipv4Addr::LOCALHOST, config.port))
            .await
            .map_err(|_| Fault::PortInUse)?
    };
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    let auth = matches!(config.kind, EntryKind::Socks { .. })
        .then(|| Arc::new(LocalAuth(Secret::new(Uuid::new_v4().simple().to_string()))));
    let password = auth.clone();
    let kind = config.kind.clone();
    let task = tokio::spawn(async move {
        // Limit clients awaiting a handshake or dial, not established relays.
        let pending = Arc::new(Semaphore::new(96));
        let mut clients = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _=stop.cancelled()=>break,
                Some(_)=clients.join_next()=>{},
                incoming=listener.accept()=>{
                    let Ok((socket,peer))=incoming else {sleep(Duration::from_millis(100)).await;continue;};
                    if !peer.ip().is_loopback() {continue;}
                    let Ok(permit)=pending.clone().try_acquire_owned() else {continue;};
                    let (engine,kind,password)=(engine.clone(),kind.clone(),password.clone());
                    clients.spawn(async move {
                        let _=handle(socket,kind,password,engine,permit).await;
                    });
                }
            }
        }
        drop(listener);
        clients.shutdown().await;
    });
    Ok(Listener {
        config,
        auth,
        cancel,
        task,
    })
}

async fn handle(
    mut socket: TcpStream,
    kind: EntryKind,
    auth: Option<Arc<LocalAuth>>,
    engine: Engine,
    pending: tokio::sync::OwnedSemaphorePermit,
) -> Result<()> {
    socket.set_nodelay(true)?;
    let bound = kind.profile();
    let socks = matches!(kind, EntryKind::Socks { .. });
    let target = match kind {
        EntryKind::Forward { target, .. } => target,
        EntryKind::Socks { .. } => {
            let auth = auth.as_ref().ok_or(Fault::Authentication)?;
            timeout(
                Duration::from_secs(8),
                handshake(&mut socket, auth, || engine.supports_ipv6(bound)),
            )
            .await
            .map_err(|_| Fault::Timeout)??
        }
    };
    match engine.open(bound, target).await {
        Ok(flow) => {
            drop(pending);
            if socks {
                reply(&mut socket, 0).await?;
            }
            flow.relay_tcp(socket).await
        }
        Err(e) => {
            if socks {
                let status = match e {
                    Fault::NoRoute | Fault::ProfileOffline => 3,
                    Fault::RouteAmbiguous
                    | Fault::AccessDenied
                    | Fault::ClashRejected
                    | Fault::Stale => 2,
                    Fault::Dns => 4,
                    Fault::UnsupportedAddress => 8,
                    Fault::Timeout => 6,
                    _ => 1,
                };
                reply(&mut socket, status).await?;
            }
            Err(e)
        }
    }
}
async fn reply(s: &mut TcpStream, status: u8) -> Result<()> {
    s.write_all(&[5, status, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    Ok(())
}
async fn field(s: &mut TcpStream) -> Result<Zeroizing<Vec<u8>>> {
    let len = s.read_u8().await?;
    let mut buf = Zeroizing::new(vec![0; len as usize]);
    s.read_exact(&mut buf).await?;
    Ok(buf)
}
async fn handshake(
    s: &mut TcpStream,
    auth: &LocalAuth,
    supports_ipv6: impl FnOnce() -> bool,
) -> Result<Target> {
    if s.read_u8().await? != 5 {
        return Err(Fault::Protocol);
    }
    if !field(s).await?.contains(&2) {
        s.write_all(&[5, 255]).await?;
        return Err(Fault::Authentication);
    }
    s.write_all(&[5, 2]).await?;
    let v = s.read_u8().await?;
    let username = field(s).await?;
    let password = field(s).await?;
    if v != 1 || username.as_slice() != SOCKS_USER.as_bytes() || !auth.0.matches(&password) {
        s.write_all(&[1, 1]).await?;
        return Err(Fault::Authentication);
    }
    drop(password);
    s.write_all(&[1, 0]).await?;
    let mut header = [0; 4];
    s.read_exact(&mut header).await?;
    if header[0] != 5 || header[2] != 0 {
        reply(s, 1).await?;
        return Err(Fault::Protocol);
    }
    if header[1] != 1 {
        reply(s, 7).await?;
        return Err(Fault::Unsupported);
    }
    let host = match header[3] {
        1 => Ipv4Addr::from(s.read_u32().await?).to_string(),
        4 if supports_ipv6() => std::net::Ipv6Addr::from(s.read_u128().await?).to_string(),
        3 => match std::str::from_utf8(&field(s).await?) {
            Ok(name) if !name.contains(':') => name.to_owned(),
            _ => {
                reply(s, 8).await?;
                return Err(Fault::UnsupportedAddress);
            }
        },
        _ => {
            reply(s, 8).await?;
            return Err(Fault::UnsupportedAddress);
        }
    };
    let result = Target::new(&host, s.read_u16().await?);
    if result.is_err() {
        reply(s, 8).await?;
    }
    result
}
