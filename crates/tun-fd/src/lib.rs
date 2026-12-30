//! Linux TUN and Android VpnService deliver unframed IP on nonblocking fds.
#![cfg(unix)]
use pagalink_tun_core::{BATCH, MTU, PacketDevice};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::fd::OwnedFd,
};
use tokio::io::unix::AsyncFd;

pub struct Device(AsyncFd<File>);
impl Device {
    /// The caller must set O_NONBLOCK before transferring ownership.
    pub fn new(fd: OwnedFd) -> io::Result<Self> {
        // SAFETY: File takes exclusive ownership. Its descriptor is never
        // replaced, closed or exposed during the lifetime of AsyncFd.
        Ok(Self(unsafe { AsyncFd::register(File::from(fd))? }))
    }
}

impl PacketDevice for Device {
    async fn read_batch(&self) -> io::Result<Vec<Vec<u8>>> {
        loop {
            let mut ready = self.0.readable().await?;
            let mut batch = Vec::new();
            for _ in 0..BATCH {
                // Read one extra byte to reject a truncated jumbo datagram.
                let mut bytes = vec![0; MTU + 1];
                match ready.try_io(|fd| fd.get_ref().read(&mut bytes)) {
                    Ok(Ok(0)) => return Err(io::ErrorKind::UnexpectedEof.into()),
                    Ok(Ok(n)) if n <= MTU => {
                        bytes.truncate(n);
                        batch.push(bytes);
                    }
                    Ok(Ok(_)) => (),
                    Ok(Err(e)) => return Err(e),
                    Err(_) => break,
                }
            }
            if !batch.is_empty() {
                return Ok(batch);
            }
            tokio::task::yield_now().await;
        }
    }
    async fn write_batch(&self, packets: &[Vec<u8>]) -> io::Result<()> {
        if packets.len() > BATCH {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        for packet in packets {
            if !(20..=MTU).contains(&packet.len()) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            loop {
                let mut ready = self.0.writable().await?;
                match ready.try_io(|fd| fd.get_ref().write(packet)) {
                    Ok(Ok(n)) if n == packet.len() => break,
                    Ok(Ok(_)) => return Err(io::ErrorKind::WriteZero.into()),
                    Ok(Err(e)) => return Err(e),
                    Err(_) => (),
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[tokio::test]
async fn raw_device_keeps_packet_boundaries_and_drops_truncation() {
    let (socket, peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
    socket.set_nonblocking(true).unwrap();
    let device = Device::new(socket.into()).unwrap();
    let packets = [vec![0x45; 20], vec![0x60; MTU]];
    peer.send(&[0; MTU + 1]).unwrap();
    for packet in &packets {
        peer.send(packet).unwrap();
    }
    let batch = device.read_batch().await.unwrap();
    assert_eq!(batch, packets);
    device.write_batch(&batch).await.unwrap();
    for packet in &packets {
        let mut bytes = [0; MTU];
        let n = peer.recv(&mut bytes).unwrap();
        assert_eq!(&bytes[..n], packet);
    }
}
