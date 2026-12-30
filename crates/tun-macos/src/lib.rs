//! macOS utun framing and launchd driver.
#![cfg(target_os = "macos")]
mod macos;
mod service;
pub use macos::run;
use pagalink_tun_core::{BATCH, MTU, PacketDevice};
pub use service::manage_service;
use std::io;
use tokio::net::UnixDatagram;

pub struct Utun(pub UnixDatagram);

fn family(packet: &[u8]) -> Option<[u8; 4]> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => Some(nix::libc::AF_INET.to_be_bytes()),
        6 if packet.len() >= 40 => Some(nix::libc::AF_INET6.to_be_bytes()),
        _ => None,
    }
}

impl PacketDevice for Utun {
    async fn read_batch(&self) -> io::Result<Vec<Vec<u8>>> {
        // One extra byte detects a datagram truncated by recv().
        let mut frame = [0; MTU + 5];
        let mut batch = Vec::new();
        for _ in 0..BATCH {
            let n = if batch.is_empty() {
                self.0.recv(&mut frame).await?
            } else {
                match self.0.try_recv(&mut frame) {
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
            };
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            if n > 4 && n <= MTU + 4 && family(&frame[4..n]).is_some_and(|af| af == frame[..4]) {
                batch.push(frame[4..n].to_vec());
            }
        }
        Ok(batch)
    }

    async fn write_batch(&self, packets: &[Vec<u8>]) -> io::Result<()> {
        let mut frame = Vec::with_capacity(MTU + 4);
        for packet in packets {
            frame.clear();
            frame.extend_from_slice(&family(packet).ok_or(io::ErrorKind::InvalidData)?);
            frame.extend_from_slice(packet);
            if self.0.send(&frame).await? != frame.len() {
                return Err(io::ErrorKind::WriteZero.into());
            }
        }
        Ok(())
    }
}

#[tokio::test]
async fn strips_only_matching_af_and_preserves_boundaries() {
    let (device, peer) = UnixDatagram::pair().unwrap();
    let device = Utun(device);
    let mut wrong = vec![0; 24];
    wrong[4] = 0x45;
    peer.send(&wrong).await.unwrap();
    let mut v4 = vec![0; 20];
    v4[0] = 0x45;
    let mut v6 = vec![0; 40];
    v6[0] = 0x60;
    let packets = vec![v4, v6];
    let peer = Utun(peer);
    peer.write_batch(&packets).await.unwrap();
    assert_eq!(device.read_batch().await.unwrap(), packets);
}
