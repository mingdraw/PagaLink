//! Incremental input for the TCP and L3 workers. Only the owning I/O task
//! touches the TLS stream. Reads never wait on a missing frame suffix.
use crate::error::{AtrError, AtrResult, TcpFailure};
use crate::transport::{TcpEvent, TcpObserver};
use rustls::{ClientConnection, StreamOwned};
use std::io::{ErrorKind, Read};
use std::net::TcpStream;
use std::time::{Duration, Instant};

pub(super) type TlsStream = StreamOwned<ClientConnection, TcpStream>;

#[derive(Clone, Copy)]
pub(super) enum Wire {
    Tcp,
    L3,
}

fn length(bytes: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?) as usize)
}

impl Wire {
    // Include headers in the size. Token-mode L3 carries up to 255 packets,
    // each prefixed by a u16 length. Walk lengths without allocating packets.
    fn size(self, b: &[u8]) -> Option<usize> {
        let header = b.get(..2)?;
        Some(match (self, header) {
            (Self::Tcp, [1, 0] | [0x53, 0]) => 4 + length(b, 2)?,
            (Self::Tcp, [1, 1]) => 4,
            (Self::Tcp, [5, 0x81]) if b.get(2..4)? == [0x53, 0] => 6 + length(b, 4)?,
            (Self::Tcp, [5, 0x81]) => 4,
            (Self::Tcp, [5, _]) => 10,
            (Self::L3, [5, 0x93 | 0x96]) => 5 + length(b, 3)?,
            (Self::L3, [5, 0x94]) => {
                let n = length(b, 2)?;
                if (1..=4096).contains(&n) {
                    return Some(4 + n);
                }
                let mut offset = 7 + b[2] as usize;
                let count = *b.get(offset - 1)?;
                for _ in 0..count {
                    offset += 2 + length(b, offset)?;
                }
                offset
            }
            (Self::L3, [5, _] | [0x53, 0]) => 4 + length(b, 2)?,
            _ => 2,
        })
    }
}

pub(super) struct Frames {
    wire: Wire,
    after_tcp_status: bool,
    // None for a legacy short reply or an as-yet incomplete suffix.
    pub(super) tcp_reusable: Option<bool>,
    pub(super) status_observer: Option<TcpObserver>,
    bytes: Vec<u8>,
    start: usize,
    end: usize,
    partial: Option<Instant>,
    timeout: Duration,
}

impl Frames {
    pub fn new(wire: Wire, timeout: Duration) -> Self {
        Self {
            wire,
            after_tcp_status: matches!(wire, Wire::Tcp),
            tcp_reusable: None,
            status_observer: None,
            bytes: vec![0; 16384],
            start: 0,
            end: 0,
            partial: None,
            timeout,
        }
    }

    pub fn remaining(&self) -> AtrResult<Option<Duration>> {
        self.partial
            .map(|since| {
                self.timeout.checked_sub(since.elapsed()).ok_or_else(|| {
                    AtrError::NetworkFailed("incomplete tunnel frame timed out".into())
                })
            })
            .transpose()
    }

    pub fn next(&mut self, reader: &mut impl Read) -> AtrResult<Option<&[u8]>> {
        let mut short_close = false;
        loop {
            self.remaining()?;
            let available = &self.bytes[self.start..self.end];
            // [5, status] may be the entire reply. A full reply also carries
            // RSV (0 or 1 for reusable), ATYP, BND.ADDR and BND.PORT. We
            // don't reuse the socket. Consume the opaque address only once.
            // Both close markers can also prefix a reusable IPv4 binding.
            // Prefer a complete binding when more bytes are available.
            let (address_tail, size) = match (self.after_tcp_status, available) {
                (true, _) if short_close => (false, Some(4)),
                (true, [0 | 1, 1, ..]) => (true, Some(8)),
                (true, [0 | 1, 3, 0, ..]) => return Err(TcpFailure::InvalidResponse.into()),
                (true, [0 | 1, 3, ..]) => (true, available.get(2).map(|&len| 5 + usize::from(len))),
                (true, [0 | 1, 4, ..]) => (true, Some(20)),
                _ => (false, self.wire.size(available)),
            };
            if let Some(n) = size.filter(|n| *n <= available.len()) {
                if self.after_tcp_status {
                    self.tcp_reusable = address_tail.then(|| available[0] == 1);
                    if let Some(report) = self.status_observer.take() {
                        report(match self.tcp_reusable {
                            None => TcpEvent::ShortStatus,
                            Some(true) => TcpEvent::ReusableStatus,
                            Some(false) => TcpEvent::BoundStatus,
                        });
                    }
                }
                let start = self.start;
                self.start += n;
                self.partial = None;
                self.after_tcp_status = false;
                if address_tail {
                    continue;
                }
                return Ok(Some(&self.bytes[start..self.start]));
            }
            if self.start != 0 {
                self.bytes.copy_within(self.start..self.end, 0);
                self.end -= self.start;
                self.start = 0;
            }
            if self.end != 0 {
                self.partial.get_or_insert_with(Instant::now);
            }
            // Read directly into reusable initialized storage. A partial
            // frame and any subsequent frames survive changes in readiness.
            if self.end == self.bytes.len() {
                self.bytes.resize(self.end + 16384, 0);
            }
            // The legacy ASCII close must also work with a peer that keeps
            // TLS open. A zero prefix commonly starts a split 0.0.0.0 binding,
            // so only accept that ambiguous close at clean plaintext EOF.
            let ascii_close = self.after_tcp_status && self.bytes[..self.end] == [1, 1, 0x30, 0x30];
            let zero_close = self.after_tcp_status && self.bytes[..self.end] == [1, 1, 0, 0];
            match reader.read(&mut self.bytes[self.end..]) {
                Ok(0) if ascii_close || zero_close => short_close = true,
                Ok(0) if matches!(self.wire, Wire::Tcp) && self.end == 0 => {
                    return Err(TcpFailure::Closed.into());
                }
                Ok(0) => {
                    return Err(AtrError::NetworkFailed(
                        "connection closed by server".into(),
                    ));
                }
                Ok(n) => self.end += n,
                Err(e) if ascii_close && e.kind() == ErrorKind::WouldBlock => short_close = true,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(None),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fragment<'a>(&'a [u8]);
    impl Read for Fragment<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() {
                return Err(ErrorKind::WouldBlock.into());
            }
            self.0.read(buf)
        }
    }

    #[test]
    fn plaintext_eof_only_completes_tcp_at_a_frame_boundary() {
        for mut bytes in [&[][..], &[1, 0, 0, 2, 7][..]] {
            let clean = bytes.is_empty();
            let mut frames = Frames::new(Wire::Tcp, Duration::from_secs(1));
            let error = frames.next(&mut bytes).unwrap_err();
            assert_eq!(matches!(error, AtrError::Tcp(TcpFailure::Closed)), clean);
        }
    }

    #[test]
    fn split_at_every_byte() {
        for (wire, b) in [
            (Wire::Tcp, &[1, 0, 0, 3, 1, 2, 3][..]),
            (Wire::Tcp, &[5, 0x81, 0x53, 0, 0, 1, 1]),
            (Wire::L3, &[5, 0x93, 0, 0, 1, 7]),
            (Wire::L3, &[5, 0x94, 0, 1, 7]),
            (Wire::L3, &[5, 0x94, 0, 0, 0, 0, 2, 0, 1, 42, 0, 2, 11, 22]),
        ] {
            for i in 1..b.len() {
                let mut f = Frames::new(wire, Duration::from_secs(1));
                assert!(f.next(&mut Fragment(&b[..i])).unwrap().is_none());
                assert!(f.remaining().unwrap().is_some());
                assert_eq!(f.next(&mut Fragment(&b[i..])).unwrap(), Some(b));
                assert!(f.remaining().unwrap().is_none());
            }
        }
    }

    #[test]
    fn status_suffix_is_consumed_once_and_never_relayed_as_data() {
        let payload = [1, 0, 0, 3, 7, 8, 9];
        for mut bytes in [
            vec![0, 1, 1, 0, 0, 2, 80, 80],
            vec![1, 1, 10, 0, 1, 0, 1, 187],
            vec![1, 1, 0, 0, 0, 0, 0, 0],
            vec![1, 3, 2, b'a', b'b', 1, 0],
            [&[1, 4][..], &[1; 16], &[1, 0]].concat(),
            vec![0, 3, 2, b'a', b'b', 1, 0],
            vec![0, 3, 3, b'a', b'b', b'c', 1, 1],
            [&[0, 3, 255][..], &[b'a'; 255], &[1, 0]].concat(),
            [&[0, 4][..], &[1; 16], &[1, 0]].concat(),
        ] {
            bytes.extend_from_slice(&payload);
            for split in 0..bytes.len() {
                let mut f = Frames::new(Wire::Tcp, Duration::from_secs(1));
                assert!(f.next(&mut Fragment(&bytes[..split])).unwrap().is_none());
                assert_eq!(
                    f.tcp_reusable,
                    (split >= bytes.len() - payload.len()).then(|| bytes[0] == 1)
                );
                assert_eq!(
                    f.next(&mut Fragment(&bytes[split..])).unwrap(),
                    Some(&payload[..])
                );
                assert_eq!(f.tcp_reusable, Some(bytes[0] == 1));
                assert!(f.remaining().unwrap().is_none());
                // Later two-byte extensions are independent of the handshake.
                for extension in [[0, 1], [0, 3], [0, 4]] {
                    assert_eq!(
                        f.next(&mut Fragment(&extension)).unwrap(),
                        Some(&extension[..])
                    );
                }
            }
        }
    }

    #[test]
    fn short_status_allows_immediate_close_or_data() {
        for frame in [&[1, 1, 0x30, 0x30][..], &[1, 0, 0, 1, 7]] {
            for split in 0..frame.len() {
                let mut f = Frames::new(Wire::Tcp, Duration::from_secs(1));
                assert!(f.next(&mut Fragment(&frame[..split])).unwrap().is_none());
                assert_eq!(f.next(&mut Fragment(&frame[split..])).unwrap(), Some(frame));
                assert_eq!(f.tcp_reusable, None);
            }
        }
    }

    #[test]
    fn reusable_address_and_an_immediate_short_close_can_share_a_prefix() {
        for marker in [[1, 1, 0, 0], [1, 1, 0x30, 0x30]] {
            let mut f = Frames::new(Wire::Tcp, Duration::from_secs(1));
            assert_eq!(
                f.next(&mut marker.as_slice()).unwrap(),
                Some(marker.as_slice())
            );
            assert_eq!(f.tcp_reusable, None);
            let mut f = Frames::new(Wire::Tcp, Duration::from_secs(1));
            let reply = [marker.as_slice(), &[2, 3, 1, 187, 1, 0, 0, 1, 42]].concat();
            assert_eq!(f.next(&mut reply.as_slice()).unwrap(), Some(&reply[8..]));
            assert_eq!(f.tcp_reusable, Some(true));
        }
    }

    #[test]
    fn incomplete_or_empty_domain_status_is_not_a_clean_close() {
        for mut bytes in [
            &[0, 3][..],
            &[0, 3, 0, 1, 0],
            &[0, 3, 2, b'a', b'b', 1],
            &[1, 1, 10, 0, 1, 0],
            &[1, 3, 0, 0, 0],
            &[1, 4, 0, 1],
        ] {
            let mut f = Frames::new(Wire::Tcp, Duration::from_secs(1));
            let err = f.next(&mut bytes).unwrap_err();
            assert!(!matches!(err, AtrError::Tcp(TcpFailure::Closed)));
        }
    }

    #[test]
    fn complete_and_split_maximum_tcp_frames_share_the_read_buffer() {
        let mut large = vec![1, 0, 0xff, 0xff];
        large.extend((0..u16::MAX).map(|i| (i % 251) as u8));
        let short = [1, 0, 0, 1, 7];
        let data = [large.as_slice(), &short, &large, &short].concat();
        for cut in [
            4,
            16384,
            65535,
            large.len() + 2,
            large.len() + short.len() + 3,
        ] {
            let mut f = Frames::new(Wire::Tcp, Duration::from_secs(1));
            let mut packets = Vec::new();
            for part in [&data[..cut], &data[cut..]] {
                let mut input = Fragment(part);
                while let Some(packet) = f.next(&mut input).unwrap() {
                    packets.push(packet.to_vec());
                }
            }
            assert_eq!(packets.len(), 4);
            assert_eq!(packets.concat(), data);
            assert!(f.remaining().unwrap().is_none());
        }
    }

    #[test]
    fn deadline_only_applies_to_partial_frames() {
        let mut f = Frames::new(Wire::Tcp, Duration::from_secs(1));
        assert!(f.next(&mut Fragment(&[])).unwrap().is_none());
        assert!(f.remaining().unwrap().is_none());
        assert!(f.next(&mut Fragment(&[1])).unwrap().is_none());
        f.partial = Some(Instant::now() - Duration::from_secs(2));
        assert!(f.remaining().is_err());
    }
}
