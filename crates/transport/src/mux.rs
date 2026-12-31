//! Both ends of a session use the same flow control. The reader never waits on a
//! slow flow. A credit is returned only after the local destination consumed data.
use pagalink_contracts::{
    DnsExclusions, Fault, NodeCertificate, Result, Target, Transport, wire::*,
};
mod control;
mod udp;
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{Semaphore, mpsc, oneshot},
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;
pub use udp::{Association, Udp};

#[cfg(test)]
mod tests;

pub const OPEN_TIMEOUT: Duration = Duration::from_secs(25);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
// Data buffering stays fixed even when many sockets are open.
const DATA_QUEUE: usize = 64;
const CONTROL_QUEUE: usize = DATA_QUEUE * (WINDOW + 4);
const RELAY_BATCH: usize = WINDOW / 2;

// Only payloads and FIN must use the ordered queue. Keep the much larger
// control message variants out of its slots and out of pending send futures.
struct StreamWrite {
    flow: u64,
    bytes: Option<Vec<u8>>, // None is FIN, as on the receiving side.
}

impl StreamWrite {
    fn message(self) -> Message {
        Message::Stream {
            flow: self.flow,
            signal: self.bytes.map_or(Signal::Fin, Signal::Data),
        }
    }
}

#[derive(Clone)]
pub struct Outbox {
    control: control::Sender,
    data: mpsc::Sender<StreamWrite>,
    failed: CancellationToken,
    host_flow_limits: bool,
}
impl Outbox {
    pub fn start(ipc: IpcSession, mut writer: impl AsyncWrite + Unpin + Send + 'static) -> Self {
        let (control, mut high) = control::channel();
        let (data, mut normal) = mpsc::channel::<StreamWrite>(DATA_QUEUE);
        let failed = CancellationToken::new();
        let ended = failed.clone();
        tokio::spawn(async move {
            let mut scratch = FrameBuf::default();
            loop {
                let msg = tokio::select! {
                    biased;
                    Some(msg) = high.recv() => msg,
                    Some(write) = normal.recv() => write.message(),
                    else => break,
                };
                let ok = timeout(WRITE_TIMEOUT, async {
                    ipc.frame(msg)?
                        .write_batch(&mut writer, &mut scratch, || {
                            high.try_recv()
                                .or_else(|| normal.try_recv().ok().map(StreamWrite::message))
                                .map(|msg| ipc.frame(msg))
                                .transpose()
                        })
                        .await?;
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
            host_flow_limits: ipc.host_flow_limits(),
        }
    }
    pub fn send(&self, msg: Message) -> Result<()> {
        self.control.try_send(msg).map_err(|_| {
            self.failed.cancel();
            Fault::ProcessLost
        })
    }
    /// Optional diagnostics must never cancel an otherwise healthy session.
    pub fn try_notice(&self, notice: Notice) {
        let _ = self.control.try_notice(notice);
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
    async fn ordered(&self, flow: u64, bytes: Option<Vec<u8>>) -> Result<()> {
        self.data
            .send(StreamWrite { flow, bytes })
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
type Opening = (OpenResult, Option<Box<ClashTrace>>);

struct Route {
    target: Target,
    transport: Transport,
    udp_incoming: usize,
    failure: Option<Fault>,
    required: Option<Vec<Target>>,
    policy: Option<crate::TcpPolicy>,
    remote_fin: bool,
    incoming: mpsc::Sender<Option<Block>>,
    credits: Arc<Semaphore>,
    ready: Option<oneshot::Sender<Opening>>,
    cancel: CancellationToken,
}

impl Route {
    fn abort(&mut self, reason: Fault) {
        self.failure.get_or_insert(reason);
        // An opening flow is waiting on the reply, not the relay token.
        if let Some(reply) = self.ready.take() {
            let _ = reply.send((Err(reason), None));
        }
        self.cancel.cancel();
    }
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
        self.register_for(id, target, Transport::Tcp)
    }
    pub fn register_for(&self, id: u64, target: Target, transport: Transport) -> Result<Flow> {
        let mut routes = self.routes.lock().unwrap();
        if id == 0 || routes.entries.contains_key(&id) {
            return Err(Fault::Protocol);
        }
        // A current peer delegates admission to the host. Keep the same
        // ceiling on both ends when either binary predates this capability.
        if !self.out.host_flow_limits && routes.entries.len() >= MAX_FLOWS {
            return Err(Fault::Busy);
        }
        self.out.control.admit(routes.entries.len() + 1)?;
        let (tx, rx) = mpsc::channel(WINDOW + 1);
        let (ready, opened) = oneshot::channel();
        let cancel = CancellationToken::new();
        let credits = Arc::new(Semaphore::new(WINDOW));
        routes.entries.insert(
            id,
            Route {
                target,
                transport,
                udp_incoming: 0,
                failure: None,
                required: None,
                policy: None,
                remote_fin: false,
                incoming: tx,
                credits: credits.clone(),
                ready: Some(ready),
                cancel: cancel.clone(),
            },
        );
        Ok(Flow {
            id,
            transport,
            mux: self.clone(),
            rx,
            opened: Some(opened),
            clash: None,
            credits,
            cancel,
            relay: false,
            per_block_credit: false,
            finished: false,
            udp_failure: None,
        })
    }
    pub fn reject(&self, id: u64, err: Fault) -> Result<()> {
        self.out.signal(id, Signal::Reset(err))
    }
    /// Only for the plugin's ordered reader, before it owns a flow. Existing
    /// flows can still return credits, close and report errors immediately.
    pub async fn reject_open(&self, id: u64, err: Fault) -> Result<()> {
        self.out.control.wait_for_reply_space().await?;
        self.reject(id, err)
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
        if route.transport == Transport::Udp {
            let invalid = match &signal {
                Signal::Fin | Signal::ReviewNode(_) => true,
                Signal::Opened | Signal::ClashResult(..) => route.ready.is_none(),
                Signal::Data(packet) => {
                    route.ready.is_some()
                        || route.udp_incoming >= WINDOW
                        || packet.len() > MAX_DATAGRAM
                }
                Signal::Credit => {
                    route.ready.is_some() || route.credits.available_permits() >= WINDOW
                }
                Signal::Reset(_) => false,
            };
            if invalid {
                route.abort(Fault::Protocol);
                return self.reject(id, Fault::Protocol);
            }
        }
        if route.remote_fin && matches!(signal, Signal::Data(_) | Signal::Fin) {
            route.abort(Fault::Protocol);
            return self.reject(id, Fault::Protocol);
        }
        match signal {
            Signal::Opened => {
                if let Some(tx) = route.ready.take() {
                    let _ = tx.send((Ok(None), None));
                }
            }
            Signal::ClashResult(trace, error) => {
                if let Some(tx) = route.ready.take() {
                    let _ = tx.send((error.map_or(Ok(None), Err), Some(trace)));
                    if error.is_some() {
                        route.cancel.cancel();
                    }
                }
            }
            Signal::ReviewNode(cert) => {
                if let Some(tx) = route.ready.take() {
                    let _ = tx.send((Ok(Some(cert)), None));
                }
                route.cancel.cancel();
            }
            Signal::Data(bytes) => {
                if route.transport == Transport::Udp {
                    route.udp_incoming += 1;
                } else if bytes.is_empty() || bytes.len() > CHUNK {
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
                    route.abort(Fault::Busy);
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
                    route.abort(Fault::Protocol);
                    self.reject(id, Fault::Protocol)?;
                }
            }
            Signal::Reset(err) => route.abort(err),
        }
        Ok(())
    }

    pub fn retain(&self, keep: impl Fn(&Target) -> bool) {
        self.retain_for(|t, _| keep(t));
    }
    pub fn retain_for(&self, keep: impl Fn(&Target, Transport) -> bool) {
        self.recheck(keep, false, None, |_, _| false);
    }
    /// Atomically invalidate any outstanding dial from the previous policy and
    /// recheck the complete DNS chain of each accepted session-side stream.
    pub fn revalidate(&self, snapshot: &Snapshot) {
        self.revalidate_with(snapshot, |_, _| false);
    }
    pub fn revalidate_with(&self, snapshot: &Snapshot, bound: impl Fn(&Target, Transport) -> bool) {
        self.revalidate_with_dns(snapshot, None, bound);
    }
    pub fn revalidate_with_dns(
        &self,
        snapshot: &Snapshot,
        excluded: Option<&DnsExclusions>,
        bound: impl Fn(&Target, Transport) -> bool,
    ) {
        self.recheck(
            |t, kind| snapshot.resources.allows_for(t, kind),
            true,
            excluded,
            bound,
        );
    }
    pub fn revalidate_clash(&self, changed: bool) {
        self.recheck(
            |t, _| !changed && t.clash_destination(),
            true,
            None,
            |_, _| false,
        );
    }
    fn recheck(
        &self,
        keep: impl Fn(&Target, Transport) -> bool,
        invalidate_dials: bool,
        excluded: Option<&DnsExclusions>,
        bound: impl Fn(&Target, Transport) -> bool,
    ) {
        let mut routes = self.routes.lock().unwrap();
        for (&id, route) in routes.entries.iter_mut() {
            let pending = invalidate_dials && route.required.is_none();
            let allowed = keep(&route.target, route.transport)
                && route.required.as_ref().is_none_or(|items| {
                    if invalidate_dials
                        && route
                            .policy
                            .as_ref()
                            .is_some_and(|p| !p(&route.target, items))
                    {
                        return false;
                    }
                    // A native grant for a CNAME is not permission to use it
                    // in another service's DNS chain. Native-only dials have
                    // no required items and retain their independent grant.
                    items.is_empty()
                        || (!excluded.is_some_and(|e| e.matches(&route.target.host))
                            && items.iter().all(|t| {
                                !excluded.is_some_and(|e| e.matches(&t.host))
                                    && (keep(t, route.transport) || bound(t, route.transport))
                            }))
                });
            if (pending || !allowed) && !route.cancel.is_cancelled() {
                let reason = if allowed {
                    Fault::Stale
                } else {
                    Fault::AccessDenied
                };
                route.abort(reason);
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
    transport: Transport,
    mux: Mux,
    rx: mpsc::Receiver<Option<Block>>,
    opened: Option<oneshot::Receiver<Opening>>,
    clash: Option<Box<ClashTrace>>,
    credits: Arc<Semaphore>,
    cancel: CancellationToken,
    relay: bool,
    per_block_credit: bool,
    finished: bool,
    udp_failure: Option<Box<dyn FnOnce(Fault) + Send + Sync>>,
}
impl Flow {
    pub fn set_clash(&mut self, trace: Box<ClashTrace>) {
        self.clash = Some(trace);
    }

    pub fn take_clash(&mut self) -> Option<Box<ClashTrace>> {
        self.clash.take()
    }

    /// Let a slow local consumer free each slot as soon as that block has
    /// been written and flushed. The peer still has the full send window.
    pub fn acknowledge_each_block(&mut self) {
        self.per_block_credit = true;
    }

    pub fn cancellation(&self) -> CancellationToken {
        self.cancel.clone()
    }
    pub fn request_clash(
        &mut self,
        revision: u64,
        target: Target,
        binding: ClashBinding,
        purpose: TcpPurpose,
    ) -> Result<()> {
        self.relay = purpose == TcpPurpose::Relay;
        self.mux.out.send(Message::OpenClashTcp {
            flow: self.id,
            revision,
            target,
            purpose,
            binding,
        })
    }
    pub fn request_egress(
        &mut self,
        revision: u64,
        target: Target,
        policy: ClashOverride,
    ) -> Result<()> {
        self.relay = true;
        self.mux.out.send(Message::OpenEgress {
            flow: self.id,
            revision,
            target,
            transport: self.transport,
            policy,
        })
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
            Ok((Ok(Some(_)), _)) => Err(Fault::NodeChanged),
            Ok((Ok(None), _)) if self.cancel.is_cancelled() => Err(Fault::Cancelled),
            Ok((Ok(None), _)) => Ok(()),
            Ok((Err(e), _)) => Err(e),
        };
        self.finished = true;
        Some(result)
    }
    pub async fn opened(&mut self) -> OpenResult {
        let (outcome, clash) = timeout(OPEN_TIMEOUT, self.opened.take().ok_or(Fault::Protocol)?)
            .await
            .map_err(|_| Fault::Timeout)?
            .map_err(|_| Fault::ProcessLost)?;
        self.clash = clash;
        let review = outcome?;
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
    pub fn review(mut self, cert: Box<NodeCertificate>) {
        let _ = self.mux.out.signal(self.id, Signal::ReviewNode(cert));
        self.finished = true;
    }
    fn accept(&mut self, required: Vec<Target>) -> Result<()> {
        self.accept_with_policy(required, None)
    }
    fn accept_with_policy(
        &mut self,
        required: Vec<Target>,
        policy: Option<crate::TcpPolicy>,
    ) -> Result<()> {
        let mut routes = self.mux.routes.lock().unwrap();
        let route = routes.entries.get_mut(&self.id).ok_or(Fault::Stale)?;
        if route.cancel.is_cancelled() || route.required.is_some() {
            return Err(Fault::Stale);
        }
        route.required = Some(required);
        route.policy = policy;
        // Locally accepted flows never expect another open acknowledgement.
        route.ready = None;
        let signal = self
            .clash
            .take()
            .map_or(Signal::Opened, |t| Signal::ClashResult(t, None));
        self.mux.out.signal(self.id, signal)
    }
    pub fn fail(mut self, err: Fault) {
        let signal = self
            .clash
            .take()
            .map_or(Signal::Reset(err), |t| Signal::ClashResult(t, Some(err)));
        let _ = self.mux.out.signal(self.id, signal);
        self.finished = true;
    }
    pub async fn attach(mut self, mut socket: crate::Tcp, purpose: TcpPurpose) -> Result<()> {
        let required = std::mem::take(&mut socket.required);
        if purpose == TcpPurpose::IdleCheck {
            drop(socket);
            self.accept(required)?;
            self.finished = true;
            return Ok(());
        }
        self.accept_with_policy(required, socket.policy.take())?;
        let drain = socket.drain_on_error;
        let vectored = socket.vectored;
        let halves = tokio::io::split(socket.stream());
        if vectored {
            return self.forward::<WINDOW, true>(halves, drain).await;
        }
        self.forward::<RELAY_BATCH, false>(halves, drain).await
    }
    pub async fn relay(self, stream: impl AsyncRead + AsyncWrite + Unpin) -> Result<()> {
        self.forward::<RELAY_BATCH, false>(tokio::io::split(stream), false)
            .await
    }
    /// Both directions stay in one task, so a local TCP socket can lend its
    /// halves without the allocation and lock required by a generic split.
    pub async fn relay_tcp(self, mut stream: tokio::net::TcpStream) -> Result<()> {
        // Combine only blocks already queued, without enlarging the batch
        // or delaying credits for relays that acknowledge each block.
        self.forward::<RELAY_BATCH, true>(stream.split(), false)
            .await
    }
    async fn forward<const BATCH: usize, const VECTORED: bool>(
        mut self,
        (mut input, mut output): (impl AsyncRead + Unpin, impl AsyncWrite + Unpin),
        drain_on_error: bool,
    ) -> Result<()> {
        let out = &self.mux.out;
        let id = self.id;
        let stats = &self.mux.stats;
        let progress = AtomicU64::new(0);
        let send = async {
            let mut buf = Vec::with_capacity(CHUNK);
            loop {
                let credit = self.credits.acquire().await.map_err(|_| Fault::Cancelled)?;
                let n = match (&mut input).take(CHUNK as u64).read_buf(&mut buf).await {
                    Ok(n) => n,
                    Err(error) => {
                        if drain_on_error {
                            // A priority reset can otherwise overtake complete records.
                            // The peer confirms delivery by returning their credits.
                            drop(credit);
                            let _ =
                                timeout(WRITE_TIMEOUT, self.credits.acquire_many(WINDOW as u32))
                                    .await;
                        }
                        return Err(error.into());
                    }
                };
                if n == 0 {
                    return out.ordered(id, None).await;
                }
                credit.forget();
                let data = if n >= CHUNK / 2 {
                    std::mem::replace(&mut buf, Vec::with_capacity(CHUNK))
                } else {
                    let data = buf.clone();
                    buf.clear();
                    data
                };
                out.ordered(id, Some(data)).await?;
                progress.fetch_add(1, Ordering::Relaxed);
                stats.sent.fetch_add(n as u64, Ordering::Relaxed);
            }
        };
        let receive = async {
            let limit = if self.per_block_credit { 1 } else { BATCH };
            let mut batch = Vec::with_capacity(limit);
            while self.rx.recv_many(&mut batch, limit).await > 0 {
                // Only coalesce data already in the queue. A TLS socket may
                // buffer its last write even if no more input arrives.
                let fin = matches!(batch.last(), Some(None));
                timeout(WRITE_TIMEOUT, async {
                    if VECTORED && batch.len() > 1 {
                        write_blocks::<BATCH>(&mut output, &batch).await?;
                    } else {
                        for block in batch.iter().flatten() {
                            output.write_all(&block.bytes).await?;
                        }
                    }
                    if fin {
                        output.shutdown().await
                    } else {
                        output.flush().await
                    }
                })
                .await
                .map_err(|_| Fault::Timeout)??;
                for block in batch.drain(..).flatten() {
                    stats
                        .received
                        .fetch_add(block.bytes.len() as u64, Ordering::Relaxed);
                    drop(block);
                    progress.fetch_add(1, Ordering::Relaxed);
                    out.signal(id, Signal::Credit)?;
                }
                if fin {
                    return Ok(());
                }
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
// Keep the original buffers until the entire write and flush have completed.
// A partial write can end in the middle of any slice.
async fn write_blocks<const BATCH: usize>(
    out: &mut (impl AsyncWrite + Unpin),
    batch: &[Option<Block>],
) -> std::io::Result<()> {
    use std::io::{ErrorKind, IoSlice};
    let mut slices = [IoSlice::new(&[]); BATCH];
    let mut count = 0;
    for block in batch.iter().flatten() {
        slices[count] = IoSlice::new(&block.bytes);
        count += 1;
    }
    let mut remaining = &mut slices[..count];
    while !remaining.is_empty() {
        let n = out.write_vectored(remaining).await?;
        if n == 0 {
            return Err(ErrorKind::WriteZero.into());
        }
        IoSlice::advance_slices(&mut remaining, n);
    }
    Ok(())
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
        let failure = {
            let mut routes = self.mux.routes.lock().unwrap();
            let route = routes.entries.remove(&self.id);
            if self.relay && routes.entries.is_empty() {
                routes.last_relay_end = Some(Instant::now());
            }
            route.and_then(|r| r.failure)
        };
        if let Some(reason) = failure
            && reason != Fault::Cancelled
            && let Some(report) = self.udp_failure.take()
        {
            report(reason);
        }
        if !self.finished && !self.cancel.is_cancelled() {
            let _ = self.mux.reject(self.id, Fault::Cancelled);
        }
        self.cancel.cancel();
    }
}

#[derive(Default)]
struct StreamDispatch {
    pending: AtomicUsize,
    mux: OnceLock<Weak<Mux>>,
}

pub struct Inbox {
    rx: mpsc::Receiver<Result<Message>>,
    direct: Option<Arc<StreamDispatch>>,
    handling: bool,
}

impl Inbox {
    pub fn activate(&self, mux: &Arc<Mux>) {
        if let Some(state) = &self.direct {
            state.mux.get_or_init(|| Arc::downgrade(mux));
        }
    }

    pub async fn recv(&mut self) -> Option<Result<Message>> {
        let Some(state) = &self.direct else {
            return self.rx.recv().await;
        };
        // Only the next call proves that the previous command has finished.
        // An empty queue alone would race with processing a Reset or Stop.
        if self.handling {
            self.handling = false;
            state.pending.fetch_sub(1, Ordering::Release);
        }
        let msg = self.rx.recv().await;
        self.handling = matches!(msg, Some(Ok(_)));
        msg
    }
}

/// The child can still observe the loss of its parent when its main task
/// is stuck in the adapter. The callback runs before waiting on the consumer.
pub fn inbox_with_failure(
    ipc: IpcSession,
    reader: impl AsyncRead + Unpin + Send + 'static,
    inline: bool,
    failed: impl FnOnce() + Send + 'static,
) -> Inbox {
    let (tx, rx) = mpsc::channel(32);
    let direct = inline.then(|| Arc::new(StreamDispatch::default()));
    let inbox = Inbox {
        rx,
        direct: direct.clone(),
        handling: false,
    };
    tokio::spawn(async move {
        let mut reader = FrameReader::new(ipc, reader);
        let error = loop {
            let msg = match reader.recv().await {
                Ok(msg) => msg,
                Err(error) => break error,
            };
            if let Some(state) = &direct {
                if state.pending.load(Ordering::Acquire) == 0
                    && let Some(mux) = state.mux.get().and_then(Weak::upgrade)
                    && let Message::Stream {
                        flow,
                        signal: signal @ (Signal::Credit | Signal::Data(_)),
                    } = msg
                {
                    if let Err(err) = mux.dispatch(flow, signal) {
                        break err;
                    }
                    continue;
                }
                state.pending.fetch_add(1, Ordering::Relaxed);
            }
            match timeout(WRITE_TIMEOUT, tx.send(Ok(msg))).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return,
                Err(_) => break Fault::Timeout,
            }
        };
        failed();
        let _ = tx.send(Err(error)).await;
    });
    inbox
}
