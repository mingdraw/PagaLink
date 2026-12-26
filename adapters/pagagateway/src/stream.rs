//! macOS can queue several MiB on a fast upload, delaying the next response.
//! Only adjust a short path that actually starts with a sustained upload.
use pagalink_contracts::wire::CHUNK;
use pagalink_vpn_net::Connection;
use socket2::SockRef;
use std::{
    io::{self, IoSlice},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    net::TcpStream,
};

// Only bound the kernel queue for sustained small-block uploads. Keep
// automatic sizing on longer paths and when full-sized IPC blocks arrive.
const SMALL_BLOCK: usize = CHUNK / 2;
const SEND_WINDOW: usize = 1024 * 1024;
const BURST: usize = 2 * 1024 * 1024;
// Leave space for the frame headers when the IPC writer collects four
// blocks. Do not wait for a full block, including after a short TLS record.
const READ_LIMIT: u64 = 15 * 1024;

pub(super) struct PageStream {
    socket: Connection,
    upload: InitialUpload,
}

#[derive(Default)]
struct InitialUpload(usize);

impl InitialUpload {
    fn new(socket: &TcpStream, setup: Duration) -> Self {
        if setup <= Duration::from_millis(2)
            && SockRef::from(socket)
                .send_buffer_size()
                .is_ok_and(|n| n < SEND_WINDOW)
        {
            Self(BURST)
        } else {
            Self::default()
        }
    }

    fn written(
        &mut self,
        socket: &TcpStream,
        result: Poll<io::Result<usize>>,
        first_block: usize,
    ) -> Poll<io::Result<usize>> {
        if self.0 != 0
            && let Poll::Ready(Ok(n)) = result
            && n != 0
        {
            if first_block > SMALL_BLOCK {
                self.0 = 0;
                return result;
            }
            self.0 = self.0.saturating_sub(n);
            if self.0 == 0 {
                let _ = SockRef::from(socket).set_send_buffer_size(SEND_WINDOW);
            }
        }
        result
    }
}

impl PageStream {
    pub(super) fn new(socket: Connection, setup: Duration) -> Self {
        let upload = InitialUpload::new(socket.get_ref().0, setup);
        Self { socket, upload }
    }
}

impl AsyncRead for PageStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.remaining();
        let result = Pin::new(&mut (&mut self.socket).take(READ_LIMIT)).poll_read(cx, buf);
        if buf.remaining() < before {
            // A bidirectional stream keeps the system's automatic send window.
            self.upload = InitialUpload::default();
        }
        result
    }
}

impl AsyncWrite for PageStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.socket).poll_write(cx, data);
        this.upload
            .written(this.socket.get_ref().0, result, data.len())
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.socket).poll_write_vectored(cx, data);
        // Sample only the leading IPC block. The returned count can span
        // several small blocks, or stop in the middle of the first one.
        let first = data.first().map_or(0, |slice| slice.len());
        this.upload.written(this.socket.get_ref().0, result, first)
    }

    fn is_write_vectored(&self) -> bool {
        self.socket.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_a_completed_initial_burst_on_a_fast_path_changes_the_send_window() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (stream, peer) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let stream = stream.unwrap();
        let _peer = peer.unwrap();
        let sock = SockRef::from(&stream);
        sock.set_send_buffer_size(128 * 1024).unwrap();
        let small = sock.send_buffer_size().unwrap();
        let mut slow = InitialUpload::new(&stream, Duration::from_millis(50));
        let _ = slow.written(&stream, Poll::Ready(Ok(BURST)), SMALL_BLOCK);
        let mut wide = InitialUpload::new(&stream, Duration::ZERO);
        let _ = wide.written(&stream, Poll::Ready(Ok(1)), SMALL_BLOCK + 1);
        let _ = wide.written(&stream, Poll::Ready(Ok(BURST)), SMALL_BLOCK);
        let mut fast = InitialUpload::new(&stream, Duration::from_millis(1));
        let _ = fast.written(&stream, Poll::Ready(Ok(BURST - 1)), SMALL_BLOCK);
        assert!(fast.written(&stream, Poll::Pending, CHUNK).is_pending());
        let _ = fast.written(&stream, Poll::Ready(Ok(0)), CHUNK);
        assert!(matches!(
            fast.written(
                &stream,
                Poll::Ready(Err(io::ErrorKind::Interrupted.into())),
                CHUNK
            ),
            Poll::Ready(Err(_))
        ));
        assert_eq!(sock.send_buffer_size().unwrap(), small);
        let _ = fast.written(&stream, Poll::Ready(Ok(2)), 2);
        assert_eq!(sock.send_buffer_size().unwrap(), SEND_WINDOW);
        sock.set_send_buffer_size(2 * SEND_WINDOW).unwrap();
        let large = sock.send_buffer_size().unwrap();
        let _ = fast.written(&stream, Poll::Ready(Ok(BURST)), SMALL_BLOCK);
        let mut preset = InitialUpload::new(&stream, Duration::ZERO);
        let _ = preset.written(&stream, Poll::Ready(Ok(BURST)), SMALL_BLOCK);
        assert_eq!(sock.send_buffer_size().unwrap(), large);
    }
}
