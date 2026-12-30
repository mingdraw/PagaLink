//! The app owns forwarding. Only the separately installed service touches
//! Wintun, IP Helper or system DNS. The two pipes have the same verified peer.
#![cfg(all(windows, any(feature = "client", feature = "service")))]
#[cfg(feature = "client")]
mod client;
mod identity;
#[cfg(feature = "client")]
pub use client::{manage_service, run};
#[cfg(feature = "service")]
mod network;
#[cfg(feature = "service")]
mod service;
#[cfg(feature = "service")]
mod wintun;
#[cfg(feature = "service")]
pub use service::service_main;

const NAME: &str = "PagaLinkNetwork";
const PIPE: &str = r"\\.\pipe\PagaLink.Network.v1";
const PROBE: &str = r"\\.\pipe\PagaLink.Network.v1.probe";
const EXE: &str = "pagalink-network-service.exe";
fn data_pipe(id: u64) -> String {
    format!("{PIPE}.packets.{id:016x}")
}

use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
async fn read_batch(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<Vec<u8>>> {
    let count = stream.read_u8().await?;
    if !(1..=32).contains(&count) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut batch = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let n = stream.read_u16().await? as usize;
        if !(20..=pagalink_tun_protocol::MTU).contains(&n) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut packet = vec![0; n];
        stream.read_exact(&mut packet).await?;
        if !matches!(packet[0] >> 4, 4 | 6) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        batch.push(packet);
    }
    Ok(batch)
}
async fn write_batch(stream: &mut (impl AsyncWrite + Unpin), batch: &[Vec<u8>]) -> io::Result<()> {
    if !(1..=32).contains(&batch.len()) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut frame = Vec::with_capacity(batch.len() * (pagalink_tun_protocol::MTU + 2) + 1);
    frame.push(batch.len() as u8);
    for packet in batch {
        if !(20..=pagalink_tun_protocol::MTU).contains(&packet.len()) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        frame.extend_from_slice(&(packet.len() as u16).to_be_bytes());
        frame.extend_from_slice(packet);
    }
    stream.write_all(&frame).await
}
