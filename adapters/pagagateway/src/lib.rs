#![forbid(unsafe_code)]

use async_trait::async_trait;
use pagalink_contracts::{
    wire::{MAX_DATAGRAM, MAX_RESOURCES, SessionId},
    *,
};
use pagalink_transport::{Adapter, Prompts, Tcp, Tunnel, Udp};
use pagalink_vpn_net::{Connection, Gateway};
use serde::{Deserialize, Serialize};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::{Instant, timeout},
};
use zeroize::Zeroizing;

pub struct PagaGateway;

#[cfg(target_os = "macos")]
mod stream;

#[derive(Serialize)]
struct Open<'a> {
    version: u8,
    kind: &'static str,
    client_id: &'a str,
    token: &'a str,
    host: &'a str,
    port: u16,
    timeout_ms: u64,
}

#[derive(Deserialize)]
struct Reply {
    version: u8,
    kind: String,
    #[serde(default)]
    error: String,
}

impl Reply {
    fn verify(self, transport: Transport) -> Result<()> {
        match (self.version, self.kind.as_str(), self.error.as_str()) {
            (1, "ready", "") if transport == Transport::Tcp => Ok(()),
            (1, "readyUdp", "") if transport == Transport::Udp => Ok(()),
            (1, "error", code) => Err(match code {
                "udpUnavailable" if transport == Transport::Udp => Fault::UdpUnsupported,
                "unauthorized" => Fault::RelayAuth,
                "clientOffline" | "workUnavailable" => Fault::RelayOffline,
                "clientBusy" | "gatewayBusy" => Fault::Busy,
                "targetDenied" => Fault::AccessDenied,
                "targetTimeout" => Fault::Timeout,
                "targetUnavailable" => Fault::RelayTarget,
                "invalidTarget" => Fault::InvalidTarget,
                _ => Fault::Protocol,
            }),
            _ => Err(Fault::Protocol),
        }
    }
}

struct Relay {
    gateway: Gateway,
    client: String,
    token: Secret,
    check: Target,
    routes: Mutex<Grants>,
    verified: Mutex<Instant>,
}

impl Relay {
    // Page v1 sends the hostname to the remote Client unchanged. Never look
    // it up here: that would leak private DNS and change its ACL semantics.
    async fn open(&self, target: &Target, transport: Transport) -> Result<(Connection, Duration)> {
        timeout(Duration::from_secs(12), async {
            let mut socket = self.gateway.relay().await?;
            let message = Open {
                version: 1,
                kind: if transport == Transport::Udp {
                    "openUdp"
                } else {
                    "open"
                },
                client_id: &self.client,
                token: self.token.expose(),
                host: &target.host,
                port: target.port,
                timeout_ms: 9500,
            };
            let body = Zeroizing::new(serde_json::to_vec(&message).map_err(|_| Fault::Protocol)?);
            if body.len() > 8192 {
                return Err(Fault::InvalidProfile);
            }
            let start = Instant::now();
            socket.write_u32(body.len() as u32).await?;
            socket.write_all(&body).await?;
            socket.flush().await?;
            drop(body);
            let len = socket.read_u32().await? as usize;
            if !(1..=8192).contains(&len) {
                return Err(Fault::Protocol);
            }
            let mut data = Zeroizing::new(vec![0; len]);
            socket.read_exact(&mut data).await?;
            serde_json::from_slice::<Reply>(&data)
                .map_err(|_| Fault::Protocol)?
                .verify(transport)?;
            let ready = Instant::now();
            *self.verified.lock().unwrap() = ready;
            Ok((socket, ready - start))
        })
        .await
        .map_err(|_| Fault::Timeout)?
    }
}

#[async_trait]
impl Adapter for PagaGateway {
    fn plugin(&self) -> PluginInfo {
        Protocol::PagaGateway
            .plugin()
            .info(env!("CARGO_PKG_VERSION"))
    }

    async fn authenticate(
        &self,
        _: SessionId,
        config: Profile,
        token: Secret,
        _: Prompts,
    ) -> Result<Arc<dyn Tunnel>> {
        config.validate_login()?;
        if config.protocol != Protocol::PagaGateway
            || token.expose().trim().is_empty()
            || token.expose().chars().any(char::is_control)
        {
            return Err(Fault::RelayAuth);
        }
        let endpoint = config.https_endpoint()?;
        let ConnectionOptions::Relay { fingerprint, check } = config.options else {
            return Err(Fault::InvalidProfile);
        };
        let relay = Relay {
            gateway: Gateway::new(endpoint, Some(fingerprint)),
            client: config.username,
            token,
            check,
            routes: Mutex::default(),
            verified: Mutex::new(Instant::now()),
        };
        // No authentication-only method exists. Verify one user-selected service
        // and close without an application payload. No wildcard is inferred.
        let (mut probe, _) = relay.open(&relay.check, Transport::Tcp).await?;
        let _ = probe.shutdown().await;
        relay.set_manual_routes(vec![])?;
        Ok(Arc::new(relay))
    }
}

#[async_trait]
impl Tunnel for Relay {
    fn set_manual_routes(&self, mut routes: Vec<Resource>) -> Result<()> {
        if routes.len() >= MAX_RESOURCES || !routes.iter().all(Resource::manual) {
            return Err(Fault::InvalidTarget);
        }
        // A manual selector covering the same host can be withdrawn without
        // revoking the separately verified, exact service.
        routes.push(Resource {
            pattern: Pattern::Exact(self.check.host.clone()),
            first: self.check.port,
            last: self.check.port,
            // This is only a candidate. The remote Client performs a separate
            // UDP ACL check on openUdp, even for the TCP login check target.
            channel: Channel::NativeBoth,
        });
        *self.routes.lock().unwrap() = routes.into();
        Ok(())
    }
    async fn resources(&self) -> Result<Grants> {
        Ok(self.routes.lock().unwrap().clone())
    }
    async fn dial_tcp(&self, target: Target) -> Result<Tcp> {
        if !self.routes.lock().unwrap().allows(&target) {
            return Err(Fault::AccessDenied);
        }
        let (socket, _setup) = self.open(&target, Transport::Tcp).await?;
        if !self.routes.lock().unwrap().allows(&target) {
            return Err(Fault::Stale);
        }
        // Only the authorized byte stream can combine writes. The Page open
        // request and its reply must remain a separate, flushed exchange.
        #[cfg(target_os = "macos")]
        let socket = stream::PageStream::new(socket, _setup);
        Ok(Tcp::new(socket, vec![]).with_vectored_writes())
    }
    async fn dial_udp(&self, target: Target) -> Result<Udp> {
        let allowed = || {
            self.routes
                .lock()
                .unwrap()
                .allows_for(&target, Transport::Udp)
        };
        if !allowed() {
            return Err(Fault::AccessDenied);
        }
        let (socket, _) = self.open(&target, Transport::Udp).await?;
        if !allowed() {
            return Err(Fault::Stale);
        }
        // Page v1 datagrams are a big-endian u16 length and payload. Keep the
        // two loops alive independently so a partial frame cannot be cancelled
        // by traffic in the opposite direction.
        Ok(Udp::new(vec![], move |mut link| async move {
            let (tx, mut rx) = link.split();
            let (mut read, mut write) = tokio::io::split(socket);
            let upload = async {
                loop {
                    let packet = rx.recv().await?;
                    write.write_u16(packet.len() as u16).await?;
                    write.write_all(&packet).await?;
                    write.flush().await?;
                }
            };
            let download = async {
                loop {
                    let n = usize::from(read.read_u16().await?);
                    if n > MAX_DATAGRAM {
                        return Err(Fault::Protocol);
                    }
                    let mut packet = vec![0; n];
                    read.read_exact(&mut packet).await?;
                    tx.send(packet).await?;
                }
            };
            tokio::select! { result = upload => result, result = download => result }
        }))
    }
    async fn health(&self) -> Result<()> {
        if self.verified.lock().unwrap().elapsed() >= Duration::from_secs(20) {
            // The upstream has no "ping" for open clients. Check only TLS on
            // refresh, never repeatedly dial the user's service in the background.
            self.gateway.relay().await?;
            *self.verified.lock().unwrap() = Instant::now();
        }
        Ok(())
    }
    async fn shutdown(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_page_v1_tcp_ready_can_turn_into_a_stream() {
        for (version, kind, code, expected) in [
            (1, "ready", "", Ok(())),
            (2, "ready", "", Err(Fault::Protocol)),
            (1, "readyUdp", "", Err(Fault::Protocol)),
            (1, "ready", "error", Err(Fault::Protocol)),
            (1, "error", "unauthorized", Err(Fault::RelayAuth)),
            (1, "error", "targetDenied", Err(Fault::AccessDenied)),
            (1, "error", "clientOffline", Err(Fault::RelayOffline)),
        ] {
            assert_eq!(
                Reply {
                    version,
                    kind: kind.to_owned(),
                    error: code.to_owned()
                }
                .verify(Transport::Tcp),
                expected
            );
        }
        for (kind, error, expected) in [
            ("readyUdp", "", Ok(())),
            ("ready", "", Err(Fault::Protocol)),
            ("error", "udpUnavailable", Err(Fault::UdpUnsupported)),
            ("error", "targetDenied", Err(Fault::AccessDenied)),
        ] {
            assert_eq!(
                Reply {
                    version: 1,
                    kind: kind.into(),
                    error: error.into()
                }
                .verify(Transport::Udp),
                expected
            );
        }
    }
}
