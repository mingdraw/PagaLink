//! Native VPN hosts publish a complete route plan and acknowledge it before
//! the packet pump starts. Every replacement has a new, non-reusable ID.
use pagalink_tun_core::{
    BATCH, PacketDevice, Power, Status,
    dns::Policy,
    driver::{self, CLOSED, Driver, NO_EXIT, Outcome, ROUTES},
};
pub use pagalink_tun_core::{MTU, MemoryProfile, RoutePlan, dns::Resolver, forward::Link};
pub use pagalink_tun_protocol::{ADDRESS, ADDRESS6};
use std::{
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{Mutex as AsyncMutex, Notify, mpsc, watch},
    time::timeout,
};

/// Android retains ownership of the original ParcelFileDescriptor. The
/// callback keeps it open until replacement/stop. Rust duplicates it.
pub enum Attachment {
    Android(i32),
    PacketFlow,
    Rejected,
}
pub trait TunCallbacks: Send + Sync + 'static {
    fn link(&self) -> Option<Link>;
    fn apply(&self, id: u64, plan: &RoutePlan) -> Attachment;
    fn active(&self, id: u64) -> bool;
    fn write(&self, id: u64, packets: &[Vec<u8>]) -> bool;
    /// Must be idempotent, ignore older IDs, and cancel a pending apply.
    fn stop(&self, id: u64);
}

type Batch = Vec<Vec<u8>>;
struct Flow {
    tx: mpsc::Sender<Batch>,
    rx: AsyncMutex<mpsc::Receiver<Batch>>,
}
impl Flow {
    fn new() -> Self {
        let (tx, rx) = mpsc::channel(4);
        Self {
            tx,
            rx: AsyncMutex::new(rx),
        }
    }
    async fn receive(&self) -> io::Result<Batch> {
        self.rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::ErrorKind::BrokenPipe.into())
    }
}
enum Device {
    Flow(Flow),
    #[cfg(target_os = "android")]
    Fd(pagalink_tun_fd::Device),
}
#[cfg(target_os = "android")]
fn android(fd: i32) -> io::Result<Device> {
    use std::os::fd::{FromRawFd, OwnedFd};
    // SAFETY: duplicate the borrowed handle inside the host lease. Only the
    // successful F_DUPFD_CLOEXEC result is owned by Rust. Use nonblocking I/O.
    unsafe {
        let copy = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3);
        if copy < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = OwnedFd::from_raw_fd(copy);
        let flags = libc::fcntl(copy, libc::F_GETFL);
        if flags < 0 || libc::fcntl(copy, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Device::Fd(pagalink_tun_fd::Device::new(owned)?))
    }
}
struct Active {
    id: u64,
    device: Device,
}
type State = Option<Arc<Active>>;
struct Inner {
    host: Arc<dyn TunCallbacks>,
    serial: Mutex<()>,
    next: AtomicU64,
    state: watch::Sender<State>,
}
#[derive(Clone)]
pub struct Bridge(Arc<Inner>);
impl Bridge {
    pub fn new(host: Arc<dyn TunCallbacks>) -> Self {
        Self(Arc::new(Inner {
            host,
            serial: Mutex::new(()),
            next: AtomicU64::new(1),
            state: watch::channel(None).0,
        }))
    }
    /// Nonblocking Swift -> Rust push. No stale packet is retried on another
    /// network. The caller can drop a batch on congestion or cancellation.
    pub fn input(&self, id: u64, batch: Batch) -> bool {
        if !(1..=BATCH).contains(&batch.len())
            || batch.iter().any(|p| {
                !matches!(
                    (p.first().map(|byte| byte >> 4), p.len()),
                    (Some(4), 20..=MTU) | (Some(6), 40..=MTU)
                )
            })
        {
            return false;
        }
        let state = self.0.state.borrow();
        match state.as_deref() {
            Some(Active {
                id: current,
                device: Device::Flow(flow),
            }) if *current == id => flow.tx.try_send(batch).is_ok(),
            _ => false,
        }
    }
    pub async fn run(
        &self,
        engine: pagalink_core::Engine,
        policy: watch::Receiver<Policy>,
        status: &watch::Sender<Status>,
        retry: &Notify,
        power: watch::Receiver<Power>,
    ) -> Outcome<()> {
        driver::run(
            Control {
                bridge: self.clone(),
                lease: None,
            },
            self.clone(),
            driver::Session {
                engine,
                policy,
                status,
                retry,
                power,
                memory: MemoryProfile::MobileLowMem,
            },
        )
        .await
    }
}
impl PacketDevice for Bridge {
    async fn read_batch(&self) -> io::Result<Batch> {
        let mut changes = self.0.state.subscribe();
        loop {
            let state = changes.borrow_and_update().clone();
            let Some(active) = state else {
                changes.changed().await.map_err(io::Error::other)?;
                continue;
            };
            let read = async {
                match &active.device {
                    Device::Flow(flow) => flow.receive().await,
                    #[cfg(target_os = "android")]
                    Device::Fd(device) => device.read_batch().await,
                }
            };
            tokio::select! {biased;
                _=changes.changed()=>continue,
                result=read=>return result,
            }
        }
    }
    async fn write_batch(&self, packets: &[Vec<u8>]) -> io::Result<()> {
        let mut changes = self.0.state.subscribe();
        let Some(active) = changes.borrow_and_update().clone() else {
            return Ok(());
        };
        let write = async {
            match &active.device {
                Device::Flow(_) if self.0.host.write(active.id, packets) => Ok(()),
                Device::Flow(_) => Err(io::ErrorKind::BrokenPipe.into()),
                #[cfg(target_os = "android")]
                Device::Fd(device) => device.write_batch(packets).await,
            }
        };
        tokio::select! {biased;
            _=changes.changed()=>Ok(()),
            result=write=>result,
        }
    }
}

struct Lease {
    bridge: Bridge,
    id: u64,
}
impl Drop for Lease {
    fn drop(&mut self) {
        let _ = self.bridge.0.next.compare_exchange(
            self.id + 1,
            self.id + 2,
            Ordering::AcqRel,
            Ordering::Relaxed,
        );
        self.bridge.0.state.send_if_modified(|current| {
            if current.as_ref().is_some_and(|a| a.id == self.id) {
                *current = None;
                true
            } else {
                false
            }
        });
        self.bridge.0.host.stop(self.id);
    }
}
struct Control {
    bridge: Bridge,
    lease: Option<Lease>,
}
#[async_trait::async_trait]
impl Driver for Control {
    async fn link(&mut self) -> Outcome<Link> {
        let link = self.bridge.0.host.link().ok_or(NO_EXIT)?;
        if link.v4.is_none() && link.v6.is_none() || link.tunnel.is_none() {
            return Err(NO_EXIT);
        }
        #[cfg(any(target_os = "android", target_os = "ios"))]
        link.check_bindings().map_err(|_| NO_EXIT)?;
        Ok(link)
    }
    async fn apply(&mut self, plan: &RoutePlan, link: &Link) -> Outcome<()> {
        if !plan.domains.is_empty() && link.dns.is_empty() {
            return Err(driver::DNS);
        }
        let bridge = self.bridge.clone();
        let id = bridge.0.next.fetch_add(1, Ordering::Relaxed);
        let plan = plan.clone();
        // Park the old fd before Android establishes a replacement. Android
        // closes the previous TUN as part of establishing the next one.
        bridge.0.state.send_replace(None);
        let pending = Lease {
            bridge: bridge.clone(),
            id,
        };
        let task = tokio::task::spawn_blocking(move || {
            let _guard = bridge.0.serial.lock().map_err(|_| CLOSED)?;
            if bridge.0.next.load(Ordering::Acquire) != id + 1 {
                return Err(CLOSED);
            }
            let attachment = bridge.0.host.apply(id, &plan);
            if bridge.0.next.load(Ordering::Acquire) != id + 1 {
                bridge.0.host.stop(id);
                return Err(CLOSED);
            }
            if !bridge.0.host.active(id) {
                return Err(ROUTES);
            }
            Ok(attachment)
        });
        let attachment = timeout(Duration::from_secs(12), task)
            .await
            .map_err(|_| CLOSED)?
            .map_err(|_| CLOSED)??;
        let device = match attachment {
            #[cfg(target_os = "android")]
            Attachment::Android(fd) => android(fd).map_err(|_| CLOSED)?,
            Attachment::PacketFlow => Device::Flow(Flow::new()),
            _ => return Err(ROUTES),
        };
        if self.bridge.0.host.link().as_ref() != Some(link) {
            return Err(NO_EXIT);
        }
        self.bridge
            .0
            .state
            .send_replace(Some(Arc::new(Active { id, device })));
        self.lease = Some(pending);
        Ok(())
    }
    async fn check(&mut self) -> Outcome<()> {
        if self
            .lease
            .as_ref()
            .is_some_and(|l| self.bridge.0.host.active(l.id))
        {
            Ok(())
        } else {
            Err(CLOSED)
        }
    }
    async fn stop(&mut self) {
        self.lease = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroU32;

    #[derive(Default)]
    struct Native(AtomicU64);
    impl TunCallbacks for Native {
        fn link(&self) -> Option<Link> {
            Some(Link {
                v4: NonZeroU32::new(5),
                tunnel: Some(NonZeroU32::MAX),
                ..Link::default()
            })
        }
        fn apply(&self, id: u64, _: &RoutePlan) -> Attachment {
            self.0.store(id, Ordering::Release);
            Attachment::PacketFlow
        }
        fn active(&self, id: u64) -> bool {
            self.0.load(Ordering::Acquire) == id
        }
        fn stop(&self, id: u64) {
            let _ = self
                .0
                .compare_exchange(id, 0, Ordering::AcqRel, Ordering::Acquire);
        }
        fn write(&self, id: u64, _: &[Vec<u8>]) -> bool {
            self.active(id)
        }
    }

    #[tokio::test]
    async fn flow_replacement_drops_queued_packets_and_rejects_stale_generations() {
        let host = Arc::new(Native::default());
        let bridge = Bridge::new(host.clone());
        let mut driver = Control {
            bridge: bridge.clone(),
            lease: None,
        };
        let path = host.link().unwrap();
        let plan = RoutePlan {
            full: false,
            included: vec![],
            excluded: vec![],
            domains: vec![],
            resolver: pagalink_tun_protocol::RESOLVER,
        };
        driver.apply(&plan, &path).await.unwrap();
        let first = host.0.load(Ordering::Acquire);
        assert!(!bridge.input(first, vec![]));
        assert!(!bridge.input(first, vec![vec![0x60; 20]]));
        assert!(!bridge.input(first, vec![vec![0x45; MTU + 1]]));
        for _ in 0..4 {
            assert!(bridge.input(first, vec![vec![0x45; 20]; BATCH]));
        }
        assert!(!bridge.input(first, vec![vec![0x45; 20]]));
        driver.apply(&plan, &path).await.unwrap();
        let next = host.0.load(Ordering::Acquire);
        assert_ne!(first, next);
        assert!(!bridge.input(first, vec![vec![0x45; 20]]));
        let batch = vec![vec![0x60; 40]];
        assert!(bridge.input(next, batch.clone()));
        assert_eq!(bridge.read_batch().await.unwrap(), batch);
        bridge.write_batch(&batch).await.unwrap();
        driver.stop().await;
        driver.stop().await;
        assert_eq!(host.0.load(Ordering::Acquire), 0);
        assert!(!bridge.input(next, batch));
    }
}
