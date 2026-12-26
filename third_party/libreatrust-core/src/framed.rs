//! Incremental input for the TCP and L3 workers. Only the owning I/O task
//! touches the TLS stream. Reads never wait on a missing frame suffix.
use crate::error::{AtrError, AtrResult, TcpFailure};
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
        loop {
            self.remaining()?;
            let available = &self.bytes[self.start..self.end];
            // The handshake has consumed [5, status]. A short reply ends
            // there. For a full IPv4 reply, keep the reserved byte, address
            // type, address and port together even across separate TLS reads.
            // Waiting unconditionally for these bytes would stall short replies.
            let address_tail = self.after_tcp_status && available.starts_with(&[0, 1]);
            let size = if address_tail {
                Some(8)
            } else {
                self.wire.size(available)
            };
            if let Some(n) = size.filter(|n| *n <= available.len()) {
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
            match reader.read(&mut self.bytes[self.end..]) {
                Ok(0) if matches!(self.wire, Wire::Tcp) && self.end == 0 => {
                    return Err(TcpFailure::Closed.into());
                }
                Ok(0) => {
                    return Err(AtrError::NetworkFailed(
                        "connection closed by server".into(),
                    ));
                }
                Ok(n) => self.end += n,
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
    fn ipv4_status_suffix_is_consumed_once_and_never_relayed_as_data() {
        let payload = [1, 0, 0, 3, 7, 8, 9];
        let mut bytes = vec![0, 1, 1, 0, 0, 2, 80, 80];
        bytes.extend_from_slice(&payload);
        for split in 0..bytes.len() {
            let mut f = Frames::new(Wire::Tcp, Duration::from_secs(1));
            assert!(f.next(&mut Fragment(&bytes[..split])).unwrap().is_none());
            assert_eq!(
                f.next(&mut Fragment(&bytes[split..])).unwrap(),
                Some(&payload[..])
            );
            assert!(f.remaining().unwrap().is_none());
            // A later two-byte extension is independent of the handshake.
            assert_eq!(f.next(&mut Fragment(&[0, 1])).unwrap(), Some(&[0, 1][..]));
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
