//! Both ends of a session use the same flow control. The reader never waits on a
//! slow flow. A credit is returned only after the local destination consumed data.
use pagalink_contracts::{Fault, NodeCertificate, Result, Target, wire::*};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, BufWriter},
    sync::{Semaphore, mpsc, oneshot},
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;

pub const OPEN_TIMEOUT: Duration = Duration::from_secs(25);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const CONTROL_QUEUE: usize = MAX_FLOWS * (WINDOW + 4);

#[derive(Clone)]
pub struct Outbox {
    control: mpsc::Sender<Message>,
    data: mpsc::Sender<Message>,
    failed: CancellationToken,
}
impl Outbox {
    pub fn start(ipc: IpcSession, writer: impl AsyncWrite + Unpin + Send + 'static) -> Self {
        let (control, mut high) = mpsc::channel(CONTROL_QUEUE);
        let (data, mut normal) = mpsc::channel(MAX_FLOWS);
        let failed = CancellationToken::new();
        let ended = failed.clone();
        tokio::spawn(async move {
            let mut writer = BufWriter::with_capacity(64 * 1024, writer);
            let mut scratch = FrameBuf::with_capacity(CHUNK + 64);
            loop {
                let msg = tokio::select! {
                    biased;
                    Some(msg) = high.recv() => msg,
                    Some(msg) = normal.recv() => msg,
                    else => break,
                };
                let ok = timeout(WRITE_TIMEOUT, async {
                    ipc.frame(msg)?
                        .write_buffered(&mut writer, &mut scratch)
                        .await?;
                    // Coalesce already-queued frames with control priority and no added delay.
                    for _ in 0..16 {
                        if writer.buffer().len() >= 48 * 1024 {
                            break;
                        }
                        let next = match high.try_recv() {
                            Ok(msg) => msg,
                            Err(_) => match normal.try_recv() {
                                Ok(msg) => msg,
                                Err(_) => break,
                            },
                        };
                        ipc.frame(next)?
                            .write_buffered(&mut writer, &mut scratch)
                            .await?;
                    }
                    writer.flush().await.map_err(Fault::from)
                })
                .await;
                if !matches!(ok, Ok(Ok(()))) {
                    break;
                }
            }
            ended.cancel();
        });
        Self {
            control,
            data,
            failed,
        }
    }
    pub fn send(&self, msg: Message) -> Result<()> {
        self.control.try_send(msg).map_err(|_| {
            self.failed.cancel();
            Fault::ProcessLost
        })
    }
    pub async fn failed(&self) {
        self.failed.cancelled().await;
    }
    pub async fn finish(self) {
        let done = self.failed.clone();
        drop(self);
        done.cancelled().await;
    }
    fn signal(&self, flow: u64, signal: Signal) -> Result<()> {
        self.send(Message::Stream { flow, signal })
    }
    async fn ordered(&self, flow: u64, signal: Signal) -> Result<()> {
        self.data
            .send(Message::Stream { flow, signal })
            .await
            .map_err(|_| Fault::ProcessLost)
    }
}

#[derive(Default)]
pub struct Counters {
    pub sent: AtomicU64,
    pub received: AtomicU64,
    pub opened: AtomicU64,
    pub queued: AtomicU64,
    pub peak_queued: AtomicU64,
}
struct Block {
    bytes: Vec<u8>,
    stats: Arc<Counters>,
}
impl Drop for Block {
    fn drop(&mut self) {
        self.stats
            .queued
            .fetch_sub(self.bytes.len() as u64, Ordering::Relaxed);
    }
}

type OpenResult = Result<Option<Box<NodeCertificate>>>;

struct Route {
    target: Target,
    required: Option<Vec<Target>>,
    remote_fin: bool,
    incoming: mpsc::Sender<Option<Block>>,
    credits: Arc<Semaphore>,
    ready: Option<oneshot::Sender<OpenResult>>,
    cancel: CancellationToken,
}

#[derive(Default)]
struct Routes {
    entries: HashMap<u64, Route>,
    last_relay_end: Option<Instant>,
}

#[derive(Clone)]
pub struct Mux {
    pub out: Outbox,
    routes: Arc<Mutex<Routes>>,
    pub stats: Arc<Counters>,
}

impl Mux {
    pub fn new(out: Outbox) -> Self {
        Self {
            out,
            routes: Arc::default(),
            stats: Arc::default(),
        }
    }
    pub fn count(&self) -> usize {
        self.activity().0
    }
    /// Sample both values under one lock, even if a relay starts and finishes
    /// entirely between two controller ticks. Idle checks never move this clock.
    pub fn activity(&self) -> (usize, Option<Instant>) {
        let routes = self.routes.lock().unwrap();
        (routes.entries.len(), routes.last_relay_end)
    }
    pub fn register(&self, id: u64, target: Target) -> Result<Flow> {
        let mut routes = self.routes.lock().unwrap();
        if id == 0 || routes.entries.contains_key(&id) {
            return Err(Fault::Protocol);
        }
        if routes.entries.len() >= MAX_FLOWS {
            return Err(Fault::Busy);
        }
        let (tx, rx) = mpsc::channel(WINDOW + 1);
        let (ready, opened) = oneshot::channel();
        let cancel = CancellationToken::new();
        let credits = Arc::new(Semaphore::new(WINDOW));
        routes.entries.insert(
            id,
            Route {
                target,
                required: None,
                remote_fin: false,
                incoming: tx,
                credits: credits.clone(),
                ready: Some(ready),
                cancel: cancel.clone(),
            },
        );
        Ok(Flow {
            id,
            mux: self.clone(),
            rx,
            opened: Some(opened),
            credits,
            cancel,
            relay: false,
            finished: false,
        })
    }
    pub fn reject(&self, id: u64, err: Fault) -> Result<()> {
        self.out.signal(id, Signal::Reset(err))
    }
    pub fn dispatch(&self, id: u64, signal: Signal) -> Result<()> {
        let mut routes = self.routes.lock().unwrap();
        // Delayed data or credits from already retired flows can be discarded.
        let Some(route) = routes.entries.get_mut(&id) else {
            return Ok(());
        };
        if route.cancel.is_cancelled() {
            return Ok(());
        }
        if route.remote_fin && matches!(signal, Signal::Data(_) | Signal::Fin) {
            route.cancel.cancel();
            return self.reject(id, Fault::Protocol);
        }
        match signal {
            Signal::Opened => {
                if let Some(tx) = route.ready.take() {
                    let _ = tx.send(Ok(None));
                }
            }
            Signal::ReviewNode(cert) => {
                if let Some(tx) = route.ready.take() {
                    let _ = tx.send(Ok(Some(cert)));
                }
                route.cancel.cancel();
            }
            Signal::Data(bytes) => {
                if bytes.is_empty() || bytes.len() > CHUNK {
                    return Err(Fault::Protocol);
                }
                let stats = self.stats.clone();
                let n = bytes.len() as u64;
                let pending = stats.queued.fetch_add(n, Ordering::Relaxed) + n;
                stats.peak_queued.fetch_max(pending, Ordering::Relaxed);
                if route
                    .incoming
                    .try_send(Some(Block { bytes, stats }))
                    .is_err()
                {
                    if let Some(tx) = route.ready.take() {
                        let _ = tx.send(Err(Fault::Busy));
                    }
                    route.cancel.cancel();
                    self.reject(id, Fault::Busy)?;
                }
            }
            Signal::Credit => {
                if route.credits.available_permits() >= WINDOW {
                    return Err(Fault::Protocol);
                }
                route.credits.add_permits(1);
            }
            Signal::Fin => {
                route.remote_fin = true;
                if route.incoming.try_send(None).is_err() {
                    if let Some(tx) = route.ready.take() {
                        let _ = tx.send(Err(Fault::Protocol));
                    }
                    route.cancel.cancel();
                    self.reject(id, Fault::Protocol)?;
                }
            }
            Signal::Reset(err) => {
                if let Some(tx) = route.ready.take() {
                    let _ = tx.send(Err(err));
                }
                route.cancel.cancel();
            }
        }
        Ok(())
    }

    pub fn retain(&self, keep: impl Fn(&Target) -> bool) {
        self.recheck(keep, false, |_| false);
    }
    /// Atomically invalidate any outstanding dial from the previous policy and
    /// recheck the complete DNS chain of each accepted session-side stream.
    pub fn revalidate(&self, snapshot: &Snapshot) {
        self.revalidate_with(snapshot, |_| false);
    }
    pub fn revalidate_with(&self, snapshot: &Snapshot, bound: impl Fn(&Target) -> bool) {
        self.recheck(|t| snapshot.allows(t), true, bound);
    }
    fn recheck(
        &self,
        keep: impl Fn(&Target) -> bool,
        invalidate_dials: bool,
        bound: impl Fn(&Target) -> bool,
    ) {
        let mut routes = self.routes.lock().unwrap();
        for (&id, route) in routes.entries.iter_mut() {
            let pending = invalidate_dials && route.required.is_none();
            let allowed = keep(&route.target)
                && route
                    .required
                    .as_ref()
                    .is_none_or(|items| items.iter().all(|t| keep(t) || bound(t)));
            if (pending || !allowed) && !route.cancel.is_cancelled() {
                let reason = if allowed {
                    Fault::Stale
                } else {
                    Fault::AccessDenied
                };
                if let Some(tx) = route.ready.take() {
                    let _ = tx.send(Err(reason));
                }
                route.cancel.cancel();
                let _ = self.reject(id, reason);
            }
        }
    }
    pub fn close(&self) {
        self.retain(|_| false);
    }
}

pub struct Flow {
    id: u64,
    mux: Mux,
    rx: mpsc::Receiver<Option<Block>>,
    opened: Option<oneshot::Receiver<OpenResult>>,
    credits: Arc<Semaphore>,
    cancel: CancellationToken,
    relay: bool,
    finished: bool,
}
impl Flow {
    pub fn cancellation(&self) -> CancellationToken {
        self.cancel.clone()
    }
    pub fn request(
        &mut self,
        revision: u64,
        target: Target,
        nodes: Option<Vec<NodeCertificate>>,
        purpose: TcpPurpose,
    ) -> Result<()> {
        self.relay = purpose == TcpPurpose::Relay;
        self.mux.out.send(Message::OpenTcp {
            flow: self.id,
            revision,
            target,
            nodes,
            purpose,
        })
    }
    /// The session closes the socket itself. No counters, relay or interactive
    /// certificate review are associated with this result.
    pub fn poll_check(&mut self) -> Option<Result<()>> {
        let result = match self.opened.as_mut()?.try_recv() {
            Err(oneshot::error::TryRecvError::Empty) => return None,
            Err(oneshot::error::TryRecvError::Closed) => Err(Fault::ProcessLost),
            Ok(Ok(Some(_))) => Err(Fault::NodeChanged),
            Ok(Ok(None)) if self.cancel.is_cancelled() => Err(Fault::Cancelled),
            Ok(Ok(None)) => Ok(()),
            Ok(Err(e)) => Err(e),
        };
        self.finished = true;
        Some(result)
    }
    pub async fn opened(&mut self) -> OpenResult {
        let review = timeout(OPEN_TIMEOUT, self.opened.take().ok_or(Fault::Protocol)?)
            .await
            .map_err(|_| Fault::Timeout)?
            .map_err(|_| Fault::ProcessLost)??;
        if review.is_some() {
            self.finished = true;
            return Ok(review);
        }
        if self.cancel.is_cancelled() {
            return Err(Fault::Cancelled);
        }
        self.mux.stats.opened.fetch_add(1, Ordering::Relaxed);
        Ok(None)
    }
    pub fn finish_check(mut self, required: Vec<Target>) {
        self.finished = self.accept(required).is_ok();
    }
    pub fn review(mut self, cert: Box<NodeCertificate>) {
        let _ = self.mux.out.signal(self.id, Signal::ReviewNode(cert));
        self.finished = true;
    }
    pub fn accept(&self, required: Vec<Target>) -> Result<()> {
        let mut routes = self.mux.routes.lock().unwrap();
        let route = routes.entries.get_mut(&self.id).ok_or(Fault::Stale)?;
        if route.cancel.is_cancelled() || route.required.is_some() {
            return Err(Fault::Stale);
        }
        route.required = Some(required);
        self.mux.out.signal(self.id, Signal::Opened)
    }
    pub fn fail(mut self, err: Fault) {
        let _ = self.mux.reject(self.id, err);
        self.finished = true;
    }
    pub async fn relay(mut self, stream: impl AsyncRead + AsyncWrite + Unpin) -> Result<()> {
        let (mut input, mut output) = tokio::io::split(stream);
        let out = &self.mux.out;
        let id = self.id;
        let stats = &self.mux.stats;
        let progress = AtomicU64::new(0);
        let send = async {
            let mut buf = vec![0; CHUNK];
            loop {
                let credit = self.credits.acquire().await.map_err(|_| Fault::Cancelled)?;
                let n = input.read(&mut buf).await?;
                if n == 0 {
                    return out.ordered(id, Signal::Fin).await;
                }
                credit.forget();
                out.ordered(id, Signal::Data(buf[..n].to_vec())).await?;
                progress.fetch_add(1, Ordering::Relaxed);
                stats.sent.fetch_add(n as u64, Ordering::Relaxed);
            }
        };
        let receive = async {
            while let Some(block) = self.rx.recv().await {
                let Some(block) = block else {
                    timeout(WRITE_TIMEOUT, output.shutdown())
                        .await
                        .map_err(|_| Fault::Timeout)??;
                    return Ok(());
                };
                timeout(WRITE_TIMEOUT, output.write_all(&block.bytes))
                    .await
                    .map_err(|_| Fault::Timeout)??;
                stats
                    .received
                    .fetch_add(block.bytes.len() as u64, Ordering::Relaxed);
                drop(block);
                progress.fetch_add(1, Ordering::Relaxed);
                out.signal(id, Signal::Credit)?;
            }
            Err(Fault::ProcessLost)
        };
        let result = tokio::select! {
            biased;
            _=self.cancel.cancelled()=>Err(Fault::Cancelled),
            r=async {
                tokio::pin!(send,receive);
                tokio::select! {
                    sent=&mut send => {
                        sent?;
                        drain(receive,&progress).await
                    }
                    received=&mut receive => {
                        received?;
                        drain(send,&progress).await
                    }
                }
            }=>r,
        };
        self.finished = result.is_ok() || self.cancel.is_cancelled();
        result
    }
}
/// An idle full-duplex SSH connection can remain open. After either FIN the
/// surviving direction gets at least a full drain interval after its last block.
async fn drain(
    mut remaining: impl Future<Output = Result<()>> + Unpin,
    progress: &AtomicU64,
) -> Result<()> {
    loop {
        let before = progress.load(Ordering::Relaxed);
        if let Ok(result) = timeout(WRITE_TIMEOUT, &mut remaining).await {
            return result;
        }
        if before == progress.load(Ordering::Relaxed) {
            return Err(Fault::Timeout);
        }
    }
}
impl Drop for Flow {
    fn drop(&mut self) {
        {
            let mut routes = self.mux.routes.lock().unwrap();
            routes.entries.remove(&self.id);
            if self.relay && routes.entries.is_empty() {
                routes.last_relay_end = Some(Instant::now());
            }
        }
        if !self.finished && !self.cancel.is_cancelled() {
            let _ = self.mux.reject(self.id, Fault::Cancelled);
        }
        self.cancel.cancel();
    }
}

/// A single long-lived read owns the decoder, even when a supervisor select is cancelled.
pub fn inbox(
    ipc: IpcSession,
    reader: impl AsyncRead + Unpin + Send + 'static,
) -> mpsc::Receiver<Result<Message>> {
    inbox_with_failure(ipc, reader, || {})
}

/// The child can still observe the loss of its parent when its main task
/// is stuck in the adapter. The callback runs before waiting on the consumer.
pub fn inbox_with_failure(
    ipc: IpcSession,
    reader: impl AsyncRead + Unpin + Send + 'static,
    failed: impl FnOnce() + Send + 'static,
) -> mpsc::Receiver<Result<Message>> {
    let (tx, rx) = mpsc::channel(32);
    tokio::spawn(async move {
        let mut reader = BufReader::with_capacity(64 * 1024, reader);
        let mut scratch = FrameBuf::with_capacity(CHUNK + 64);
        let error = loop {
            let msg = match ipc.read_with(&mut reader, &mut scratch).await {
                Ok(msg) => msg,
                Err(error) => break error,
            };
            match timeout(WRITE_TIMEOUT, tx.send(Ok(msg))).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return,
                Err(_) => break Fault::Timeout,
            }
        };
        failed();
        let _ = tx.send(Err(error)).await;
    });
    rx
}
