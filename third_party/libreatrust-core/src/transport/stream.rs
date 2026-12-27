//! One socket owner for a managed byte stream. A complete native frame can
//! enter the byte queue immediately, without a packet allocation or a task
//! waiting for the next frame. The chunk API still preserves packet boundaries.
use super::{
    AtrClient, AtrError, AtrResult, CancellationToken, IO_BATCH, MIN_CHARGE, TCP_BATCH_BYTES,
    TCP_WINDOW, TcpFailure, TcpSink, TcpTunnel, TlsStream, Wire, io::Session, tcp_payload,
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

#[derive(Default)]
struct Queue {
    bytes: VecDeque<u8>,
    // Keep the original charge of even a tiny frame until its final byte
    // has been consumed. At most TCP_WINDOW / MIN_CHARGE entries are live.
    lengths: VecDeque<u16>,
    offset: usize,
    charged: usize,
    terminal: Option<Result<(), ErrorKind>>,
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
        let Some(data) = tcp_payload(frame)?.filter(|data| !data.is_empty()) else {
            return Ok(());
        };
        let mut queue = self.shared.queue.lock().unwrap();
        queue.push(data);
        if queue.charged >= TCP_WINDOW {
            self.shared.full.store(true, Ordering::Release);
        }
        let waiting = queue.waiting.take();
        drop(queue);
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
        let stream = Self::handshake(client, host, port)?;
        let reader = TcpStreamReader(Arc::default());
        let mut sink = Download {
            shared: reader.0.clone(),
            result: Err(ErrorKind::ConnectionAborted),
        };
        runtime.spawn(async move {
            // Publish the download result before releasing the upload pipe.
            // Dropping the pipe may also wake a blocked writer.
            let mut upload = upload;
            if matches!(
                pump(stream, &sink, &mut upload).await,
                Err(AtrError::Tcp(TcpFailure::Closed))
            ) {
                sink.result = Ok(());
            }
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
    let mut io = Session::new(stream, Wire::Tcp)?;
    let stop = sink.shared.closed.cancelled();
    tokio::pin!(stop);
    let mut uploading = true;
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
    io.send(&[1, 1, 0, 0]).await
}
