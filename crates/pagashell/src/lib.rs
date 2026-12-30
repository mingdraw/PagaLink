//! Per-user desktop transport for an explicitly opened PagaShell file session.
//! One authenticated local stream becomes exactly one authorized SSH leg.
//! No IP listener, full VPN inventory, SSH credentials or file paths.
#![cfg(any(target_os = "linux", target_os = "macos", windows))]
#![deny(unsafe_op_in_unsafe_fn)]

use pagalink_contracts::{Fault, Target, Uuid};
use pagalink_core::Engine;
use std::{future::Future, io, net::IpAddr, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    task::JoinSet,
    time::{sleep, timeout},
};

#[cfg(unix)]
#[path = "unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "windows.rs"]
mod platform;

const MAGIC: &[u8; 8] = b"PLSFTP\0\x01";
const LIMIT: usize = 64;
const HEADER_TIMEOUT: Duration = Duration::from_secs(3);
const READY: u8 = 1;
const UNCLAIMED: u8 = 2;
const AMBIGUOUS: u8 = 3;
const DENIED: u8 = 4;
const UNAVAILABLE: u8 = 5;
const CHANGED: u8 = 6;

pub fn bind(engine: Engine) -> io::Result<impl Future<Output = ()> + Send> {
    Ok(serve(platform::Listener::bind()?, engine))
}

#[cfg(all(unix, feature = "integration-tests"))]
#[doc(hidden)]
pub fn bind_fixture(
    engine: Engine,
    dir: &std::path::Path,
    child: u32,
) -> io::Result<impl Future<Output = ()> + Send + use<>> {
    Ok(serve(platform::Listener::fixture(dir, child)?, engine))
}

async fn serve(mut listener: platform::Listener, engine: Engine) {
    let mut peers = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            Some(_) = peers.join_next(), if !peers.is_empty() => {}
            accepted = listener.accept() => match accepted {
                Ok(Some(stream)) if peers.len() < LIMIT => {
                    let engine = engine.clone();
                    peers.spawn(async move {
                        let _ = transfer(stream, &engine).await;
                    });
                }
                Ok(_) => {}
                Err(_) => sleep(Duration::from_millis(100)).await,
            }
        }
    }
}

async fn request(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<(Target, Option<Uuid>)> {
    let invalid = io::ErrorKind::InvalidData;
    let mut header = [0; 28];
    stream.read_exact(&mut header).await?;
    let port = u16::from_be_bytes([header[8], header[9]]);
    let len = u16::from_be_bytes([header[10], header[11]]) as usize;
    if &header[..8] != MAGIC || !(1..=254).contains(&len) {
        return Err(invalid.into());
    }
    let pin = Uuid::from_slice(&header[12..]).map_err(|_| invalid)?;
    let mut host = [0; 254];
    stream.read_exact(&mut host[..len]).await?;
    let name = std::str::from_utf8(&host[..len]).map_err(|_| invalid)?;
    let target = Target::new(name, port).map_err(|_| invalid)?;
    if target.host == "localhost"
        || target.host.ends_with(".localhost")
        || target.host.parse::<IpAddr>().is_ok_and(|ip| {
            ip.is_loopback()
                || ip.is_multicast()
                || ip.is_unspecified()
                || matches!(ip, IpAddr::V4(v) if v.is_broadcast() || v.octets()[..2] == [198, 19])
        })
    {
        return Err(invalid.into());
    }
    Ok((target, (!pin.is_nil()).then_some(pin)))
}

async fn transfer(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    engine: &Engine,
) -> io::Result<()> {
    let (target, pin) = timeout(HEADER_TIMEOUT, request(&mut stream)).await??;
    // The client waits for READY before sending SSH. EOF (including a
    // cancelled login) drops the pending registration and its queue slot.
    let opened = tokio::select! {
        biased;
        _ = stream.read_u8() => return Ok(()),
        result = engine.open_file_transfer(target, pin) => result,
    };
    let mut header = [0; 25];
    header[..8].copy_from_slice(MAGIC);
    header[8] = match &opened {
        Ok(Some((_, id))) if !id.is_nil() => {
            header[9..].copy_from_slice(id.as_bytes());
            READY
        }
        Ok(None) if pin.is_none() => UNCLAIMED,
        // Never enumerate other networks or invite the client to guess.
        Err(Fault::RouteAmbiguous) if pin.is_none() => AMBIGUOUS,
        Err(Fault::AccessDenied) => DENIED,
        Err(Fault::Stale) => CHANGED,
        _ => UNAVAILABLE,
    };
    timeout(HEADER_TIMEOUT, stream.write_all(&header)).await??;
    if header[8] == READY
        && let Ok(Some((flow, _))) = opened
    {
        let _ = flow.relay(stream).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
