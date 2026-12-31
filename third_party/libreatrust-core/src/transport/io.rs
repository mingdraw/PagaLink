//! Transfer an authenticated rustls connection to Tokio without losing any
//! plaintext already buffered during the synchronous aTrust handshake.
use super::*;
use tokio::net::TcpStream as Socket;
use tokio::time::timeout;

struct Ready<'a>(&'a Socket);
impl Read for Ready<'_> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        self.0.try_read(b)
    }
}
impl Write for Ready<'_> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.try_write(b)
    }
    fn write_vectored(&mut self, bufs: &[std::io::IoSlice<'_>]) -> std::io::Result<usize> {
        self.0.try_write_vectored(bufs)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(super) struct Session {
    socket: Socket,
    tls: ClientConnection,
    frames: Frames,
    timeout: Duration,
}
impl Session {
    pub fn new(stream: TlsStream, wire: Wire) -> AtrResult<Self> {
        let timeout = stream
            .sock
            .write_timeout()?
            .unwrap_or(Duration::from_secs(20));
        stream.sock.set_nonblocking(true)?;
        Ok(Self {
            socket: Socket::from_std(stream.sock)?,
            tls: stream.conn,
            frames: Frames::new(wire, timeout),
            timeout,
        })
    }

    pub(super) fn tcp(
        stream: TlsStream,
        sink: &dyn TcpSink,
        observer: Option<TcpObserver>,
    ) -> AtrResult<Self> {
        let mut io = Self::new(stream, Wire::Tcp)?;
        io.frames.status_observer = observer;
        // CONNECT may have left a full reply and payload in rustls. Process
        // the suffix before cancellation can win the first select, including
        // on a probe with no upload. Only read already decrypted plaintext.
        if let Some(frame) = io.frames.next(&mut io.tls.reader())? {
            sink.receive(frame)?;
        }
        Ok(io)
    }

    async fn flush(&mut self, inbox: Option<&dyn TcpSink>) -> AtrResult<()> {
        while self.tls.wants_write() {
            match self.tls.write_tls(&mut Ready(&self.socket)) {
                Ok(0) => return Err(std::io::Error::from(ErrorKind::WriteZero).into()),
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => match inbox {
                    Some(inbox) => self.backpressure(inbox).await?,
                    None => self.socket.writable().await?,
                },
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    pub async fn send(&mut self, bytes: &[u8]) -> AtrResult<()> {
        self.send_inner(bytes, None).await
    }

    pub(super) async fn send_tcp(&mut self, bytes: &[u8], inbox: &dyn TcpSink) -> AtrResult<()> {
        self.send_inner(bytes, Some(inbox)).await
    }

    // A full reply with RSV=0 ends at the TLS layer. RSV=1 ends the
    // framed stream, as do legacy short replies. This never pools a socket.
    // All calls are on local release, not on the upload pipe's half-close.
    pub(super) async fn close_tcp(&mut self) -> AtrResult<()> {
        if self.frames.tcp_reusable == Some(false) {
            self.tls.send_close_notify();
            self.send(&[]).await
        } else {
            self.send(&[1, 1, 0, 0]).await
        }
    }

    async fn send_inner(&mut self, mut bytes: &[u8], inbox: Option<&dyn TcpSink>) -> AtrResult<()> {
        timeout(self.timeout, async {
            while !bytes.is_empty() {
                let n = self.tls.writer().write(bytes)?;
                if n == 0 && !self.tls.wants_write() {
                    return Err(AtrError::NetworkFailed("TLS write stalled".into()));
                }
                bytes = &bytes[n..];
                self.flush(inbox).await?;
            }
            self.flush(inbox).await
        })
        .await
        .map_err(|_| AtrError::NetworkFailed("tunnel write timed out".into()))?
    }

    // The peer may be waiting for its response to be consumed before it
    // reads more of the request. Use the same receive window and deadlines
    // while blocked, and return regularly to retry the outstanding write.
    async fn backpressure(&mut self, inbox: &dyn TcpSink) -> AtrResult<()> {
        let mut bytes = 0;
        for _ in 0..IO_BATCH {
            if inbox.paused() {
                tokio::select! {
                    r = self.socket.writable() => return Ok(r?),
                    _ = inbox.resume().notified() => continue,
                }
            }
            if let Some(frame) = self.frames.next(&mut self.tls.reader())? {
                inbox.receive(frame)?;
                bytes += frame.len();
                if bytes >= TCP_BATCH_BYTES {
                    break;
                }
                continue;
            }
            tokio::select! {
                biased;
                r = self.socket.writable() => return Ok(r?),
                r = self.readable() => r?,
            }
            self.try_receive()?;
        }
        tokio::task::yield_now().await;
        Ok(())
    }

    async fn readable(&self) -> AtrResult<()> {
        if let Some(left) = self.frames.remaining()? {
            timeout(left, self.socket.readable()).await.map_err(|_| {
                AtrError::NetworkFailed("incomplete tunnel frame timed out".into())
            })??;
        } else {
            self.socket.readable().await?;
        }
        Ok(())
    }

    fn try_receive(&mut self) -> AtrResult<bool> {
        match self.tls.read_tls(&mut Ready(&self.socket)) {
            // Only a TLS close_notify or an explicit protocol close ends
            // a download cleanly. A raw socket EOF means truncation.
            Ok(0) => Err(std::io::Error::from(ErrorKind::UnexpectedEof).into()),
            Ok(_) => {
                self.tls
                    .process_new_packets()
                    .map_err(|e| AtrError::NetworkFailed(e.to_string()))?;
                Ok(true)
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(false),
            Err(e) if e.kind() == ErrorKind::Interrupted => Ok(true),
            Err(e) => Err(e.into()),
        }
    }

    // Cancel-safe at every await: the frame accumulator and rustls state
    // live on Session. A ready command may interrupt a pending socket read.
    pub async fn next<T>(&mut self, decode: impl FnOnce(&[u8]) -> AtrResult<T>) -> AtrResult<T> {
        loop {
            if let Some(frame) = self.frames.next(&mut self.tls.reader())? {
                return decode(frame);
            }
            if self.tls.wants_write() {
                self.send(&[]).await?;
            }
            if !self.try_receive()? {
                self.readable().await?;
            }
        }
    }
}
