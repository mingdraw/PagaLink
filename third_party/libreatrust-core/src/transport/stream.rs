//! One socket owner for a managed byte stream. A complete native frame can
//! enter the byte queue immediately, without a packet allocation or a task
//! waiting for the next frame. The chunk API still preserves packet boundaries.
use super::{
    AtrClient, AtrError, AtrResult, CancellationToken, IO_BATCH, MIN_CHARGE, TCP_BATCH_BYTES,
    TCP_WINDOW, TcpFailure, TcpSink, TcpTunnel, TlsStream, io::Session, tcp_payload,
};
use std::{
    collections::VecDeque,
    io::{self, ErrorKind},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, ReadBuf},
    sync::Notify,
};

/// Closed-set observations of a single managed stream. Neither request
/// contents nor addresses, gateway responses or raw errors cross this API.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpEvent {
    NodeFailed,
    InitFailed,
    AddressFailed,
    AuthorizationFailed,
    AwaitingStatus {
        sent_empty: bool,
    },
    ConnectFailed,
    Opened,
    ShortStatus,
    BoundStatus,
    ReusableStatus,
    FirstUpload,
    EmptyReply,
    FirstReply,
    UploadEof,
    LocalClosed,
    /// The outer TLS peer sent close_notify at a clean frame boundary.
    PeerTlsClosed,
    PeerCloseFrame,
    Interrupted,
    InvalidFrame,
}

/// Runs synchronously outside the stream queue lock. Observers must not block.
pub type TcpObserver = Arc<dyn Fn(TcpEvent) + Send + Sync>;

#[derive(Default)]
struct Queue {
    bytes: VecDeque<u8>,
    // Keep the original charge of even a tiny frame until its final byte
    // has been consumed. At most TCP_WINDOW / MIN_CHARGE entries are live.
    lengths: VecDeque<u16>,
    offset: usize,
    charged: usize,
    terminal: Option<Result<(), ErrorKind>>,
    received: bool,
    received_empty: bool,
    close_frame: bool,
    waiting: Option<Waker>,
}

impl Queue {
    fn push(&mut self, data: &[u8]) {
        debug_assert!(!data.is_empty() && data.len() <= u16::MAX as usize);
        debug_assert!(self.charged < TCP_WINDOW);
        // Grow on demand, without doubling a full 512 KiB window for the
        // one frame that is allowed to straddle its upper boundary.
        let needed = self.bytes.len() + data.len();
        if needed > self.bytes.capacity() {
            let capacity = (self.bytes.capacity() * 2)
                .max(needed)
                .min(TCP_WINDOW + u16::MAX as usize);
            self.bytes.reserve_exact(capacity - self.bytes.len());
        }
        self.bytes.extend(data);
        self.lengths.push_back(data.len() as u16);
        self.charged += data.len().max(MIN_CHARGE);
    }

    fn read(&mut self, buf: &mut ReadBuf<'_>) {
        let n = buf.remaining().min(self.bytes.len());
        let (first, second) = self.bytes.as_slices();
        let split = first.len().min(n);
        buf.put_slice(&first[..split]);
        if n > split {
            buf.put_slice(&second[..n - split]);
        }
        self.bytes.drain(..n);
        self.offset += n;
        while let Some(&len) = self.lengths.front() {
            let len = usize::from(len);
            if self.offset < len {
                break;
            }
            self.offset -= len;
            self.lengths.pop_front();
            self.charged -= len.max(MIN_CHARGE);
        }
    }
}

#[derive(Default)]
struct Shared {
    queue: Mutex<Queue>,
    full: AtomicBool,
    resume: Notify,
    closed: CancellationToken,
}

pub struct TcpStreamReader(Arc<Shared>);

impl Drop for TcpStreamReader {
    fn drop(&mut self) {
        self.0.closed.cancel();
    }
}

impl AsyncRead for TcpStreamReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut queue = self.0.queue.lock().unwrap();
        if queue.bytes.is_empty() {
            if let Some(end) = queue.terminal {
                return Poll::Ready(end.map_err(Into::into));
            }
            // Register under the same lock as the empty check. Never wake
            // or drop a displaced waker while holding the lock.
            if !queue
                .waiting
                .as_ref()
                .is_some_and(|w| w.will_wake(cx.waker()))
            {
                let old = queue.waiting.replace(cx.waker().clone());
                drop(queue);
                drop(old);
            }
            return Poll::Pending;
        }
        let was_full = queue.charged >= TCP_WINDOW;
        queue.read(buf);
        if was_full && queue.charged < TCP_WINDOW {
            self.0.full.store(false, Ordering::Release);
            drop(queue);
            self.0.resume.notify_one();
        }
        Poll::Ready(Ok(()))
    }
}

// Only the TLS task produces bytes. Even an aborted task must wake the
// consumer and distinguish truncation from a clean close after queued data.
struct Download {
    shared: Arc<Shared>,
    result: Result<(), ErrorKind>,
    observer: Option<TcpObserver>,
}

impl Download {
    fn report(&self, event: TcpEvent) {
        if let Some(observer) = &self.observer {
            observer(event);
        }
    }
}

impl Drop for Download {
    fn drop(&mut self) {
        let mut queue = self.shared.queue.lock().unwrap();
        queue.terminal = Some(self.result);
        let waiting = queue.waiting.take();
        drop(queue);
        if let Some(waker) = waiting {
            waker.wake();
        }
    }
}

impl TcpSink for Download {
    fn paused(&self) -> bool {
        self.shared.full.load(Ordering::Acquire)
    }

    fn resume(&self) -> &Notify {
        &self.shared.resume
    }

    fn receive(&self, frame: &[u8]) -> AtrResult<()> {
        let data = match tcp_payload(frame) {
            Ok(Some(data)) => data,
            Ok(None) => return Ok(()),
            Err(err @ AtrError::Tcp(TcpFailure::Closed)) => {
                self.shared.queue.lock().unwrap().close_frame = true;
                return Err(err);
            }
            Err(err) => return Err(err),
        };
        let mut queue = self.shared.queue.lock().unwrap();
        if data.is_empty() {
            let first = !queue.received_empty;
            queue.received_empty = true;
            drop(queue);
            if first {
                self.report(TcpEvent::EmptyReply);
            }
            return Ok(());
        }
        let first = !queue.received;
        queue.received = true;
        queue.push(data);
        if queue.charged >= TCP_WINDOW {
            self.shared.full.store(true, Ordering::Release);
        }
        let waiting = queue.waiting.take();
        drop(queue);
        if first {
            self.report(TcpEvent::FirstReply);
        }
        if let Some(waker) = waiting {
            waker.wake();
        }
        Ok(())
    }
}

impl TcpTunnel {
    /// Perform the same blocking, policy-checked handshake as connect_on.
    /// A bounded adapter pipe supplies uploads. Its EOF only ends that half.
    pub fn connect_stream_on(
        client: &AtrClient,
        host: &str,
        port: u16,
        runtime: &tokio::runtime::Handle,
        upload: impl AsyncRead + Unpin + Send + 'static,
    ) -> AtrResult<TcpStreamReader> {
        Self::connect_stream_with_ip_on(client, host, port, None, runtime, upload)
    }

    /// A resolved address must itself be managed on the same TCP port and
    /// node group. The original host still selects the application.
    pub fn connect_stream_with_ip_on(
        client: &AtrClient,
        host: &str,
        port: u16,
        resolved: Option<std::net::Ipv4Addr>,
        runtime: &tokio::runtime::Handle,
        upload: impl AsyncRead + Unpin + Send + 'static,
    ) -> AtrResult<TcpStreamReader> {
        Self::connect_stream_observed_on(client, host, port, resolved, runtime, upload, None)
    }

    /// The handshake independently validates the application's address mode
    /// and the group of any resolved peer before sending the first frame.
    pub fn connect_stream_observed_on(
        client: &AtrClient,
        host: &str,
        port: u16,
        resolved: Option<std::net::Ipv4Addr>,
        runtime: &tokio::runtime::Handle,
        upload: impl AsyncRead + Unpin + Send + 'static,
        observer: Option<TcpObserver>,
    ) -> AtrResult<TcpStreamReader> {
        let mut failure = TcpEvent::NodeFailed;
        let stream = Self::handshake(
            client,
            host,
            port,
            resolved,
            &mut failure,
            observer.as_ref(),
        )
        .inspect_err(|_| {
            if let Some(report) = &observer {
                report(failure);
            }
        })?;
        let reader = TcpStreamReader(Arc::default());
        let mut sink = Download {
            shared: reader.0.clone(),
            result: Err(ErrorKind::ConnectionAborted),
            observer,
        };
        sink.report(TcpEvent::Opened);
        runtime.spawn(async move {
            // Publish the download result before releasing the upload pipe.
            // Dropping the pipe may also wake a blocked writer.
            let mut upload = upload;
            let end = match pump(stream, &sink, &mut upload).await {
                Err(AtrError::Tcp(TcpFailure::Closed)) => {
                    sink.result = Ok(());
                    if sink.shared.queue.lock().unwrap().close_frame {
                        TcpEvent::PeerCloseFrame
                    } else {
                        // A raw transport EOF returns UnexpectedEof in
                        // Session::try_receive. Only rustls close_notify
                        // can produce plaintext EOF at a frame boundary.
                        TcpEvent::PeerTlsClosed
                    }
                }
                Err(AtrError::Tcp(TcpFailure::InvalidResponse)) => TcpEvent::InvalidFrame,
                Ok(()) => TcpEvent::LocalClosed,
                Err(_) if sink.shared.closed.is_cancelled() => TcpEvent::LocalClosed,
                Err(_) => TcpEvent::Interrupted,
            };
            sink.report(end);
            // Publish the terminal state and wake any pending read.
            drop(sink);
        });
        Ok(reader)
    }
}

async fn pump(
    stream: TlsStream,
    sink: &Download,
    upload: &mut (impl AsyncRead + Unpin),
) -> AtrResult<()> {
    let mut io = Session::tcp(stream, sink, sink.observer.clone())?;
    let stop = sink.shared.closed.cancelled();
    tokio::pin!(stop);
    let mut uploading = true;
    let mut uploaded = false;
    // Four TLS records including the native header. The pipe is cancel-safe
    // and never waits for a full buffer before returning a short request.
    let mut output = vec![0u8; 64 * 1024];
    'worker: loop {
        let mut frames = 0;
        let mut bytes = 0;
        while frames < IO_BATCH && bytes < TCP_BATCH_BYTES {
            tokio::select! {
                _ = &mut stop => break 'worker,
                n = upload.read(&mut output[4..]), if uploading => {
                    let n = n?;
                    if n == 0 {
                        uploading = false;
                        sink.report(TcpEvent::UploadEof);
                        continue;
                    }
                    let [hi, lo] = (n as u16).to_be_bytes();
                    output[..4].copy_from_slice(&[1, 0, hi, lo]);
                    tokio::select! {
                        biased;
                        // Do not append a close to a partially written record.
                        _ = &mut stop => return Ok(()),
                        result = io.send_tcp(&output[..4 + n], sink) => result?,
                    }
                    if !uploaded {
                        uploaded = true;
                        sink.report(TcpEvent::FirstUpload);
                    }
                    bytes += 4 + n;
                    frames += 1;
                }
                result = async {
                    // Avoid polling the idle upload pipe once per tiny frame.
                    // Each complete payload is published before the next await.
                    for _ in 0..8 {
                        if sink.paused() {
                            sink.resume().notified().await;
                            break;
                        }
                        bytes += io.next(|frame| {
                            sink.receive(frame)?;
                            Ok(frame.len())
                        }).await?;
                        frames += 1;
                        if frames >= IO_BATCH || bytes >= TCP_BATCH_BYTES {
                            break;
                        }
                    }
                    Ok::<_, AtrError>(())
                } => result?,
            }
        }
        tokio::task::yield_now().await;
    }
    io.close_tcp().await
}
