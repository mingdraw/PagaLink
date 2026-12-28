#![forbid(unsafe_code)]

mod auth;
use async_trait::async_trait;
use pagalink_contracts::{
    wire::{GatewayInfo, SessionId},
    *,
};
use pagalink_transport::{Adapter, Prompts, Tunnel};
use pagalink_vpn_net::{
    Gateway,
    http::{self, Portal, Response, Socket},
    ip::{self, Framing, Inbound, Policy},
};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, ReadHalf},
    time::timeout,
};

pub struct AnyConnect;

#[async_trait]
impl Adapter for AnyConnect {
    fn plugin(&self) -> PluginInfo {
        Protocol::AnyConnect
            .plugin()
            .info(env!("CARGO_PKG_VERSION"))
    }
    async fn check_gateway(
        &self,
        address: &GatewayAddress,
        pin: Option<[u8; 32]>,
        review: Option<pagalink_gateway_tls::Review>,
    ) -> Result<GatewayInfo> {
        Gateway::check(address, pin, review).await
    }
    async fn authenticate(
        &self,
        id: SessionId,
        config: Profile,
        password: Secret,
        prompts: Prompts,
    ) -> Result<Arc<dyn Tunnel>> {
        config.validate_login()?;
        if config.protocol != Protocol::AnyConnect || password.expose().is_empty() {
            return Err(Fault::Authentication);
        }
        let mut client = Portal::new(
            &config,
            &prompts,
            "Open AnyConnect VPN Agent v9.20 (PagaLink)",
        )
        .await?;
        auth::login(&mut client, &config, &password, &prompts).await?;
        drop(password);
        let (socket, policy, codec) = timeout(Duration::from_secs(15), connect(&mut client))
            .await
            .map_err(|_| Fault::GatewayTimeout)??;
        ip::start(id, policy, socket, codec, None).await
    }
}

async fn connect(portal: &mut Portal) -> Result<(Socket, Policy, Cstp)> {
    let mut socket = portal
        .send(
            "CONNECT",
            "/CSCOSSLC/tunnel",
            &[
                ("X-CSTP-Version", "1"),
                ("X-CSTP-Base-MTU", "1500"),
                ("X-CSTP-MTU", "1400"),
                ("X-CSTP-Address-Type", "IPv4"),
                ("X-CSTP-Local-Bypass", "false"),
            ],
            "",
        )
        .await?;
    let reply = http::headers(&mut socket).await?;
    reply.ok()?;
    if reply.one("X-CSTP-Content-Encoding")?.is_some() {
        return Err(Fault::Unsupported);
    }
    let (policy, codec) = configuration(&reply)?;
    Ok((socket, policy, codec))
}

fn configuration(reply: &Response) -> Result<(Policy, Cstp)> {
    let addr = reply
        .one("X-CSTP-Address")?
        .ok_or(Fault::TunnelSetup)?
        .parse()
        .map_err(|_| Fault::TunnelSetup)?;
    let mtu = reply
        .one("X-CSTP-MTU")?
        .unwrap_or("1400")
        .parse::<usize>()
        .map_err(|_| Fault::TunnelSetup)?;
    let mut policy = Policy::new(addr, mtu.min(1400))?;
    for (header, dest) in [
        ("X-CSTP-Split-Include", &mut policy.include),
        ("X-CSTP-Split-Exclude", &mut policy.exclude),
    ] {
        for route in reply
            .values(header)
            .flat_map(|v| v.split(','))
            .map(str::trim)
        {
            if route.contains(':') {
                return Err(Fault::UnsupportedAddress);
            }
            let (address, mask) = route.split_once('/').unwrap_or((route, "32"));
            dest.push(ip::network(address, mask)?);
        }
    }
    for server in reply.values("X-CSTP-DNS") {
        if server.contains(':') {
            continue;
        }
        policy
            .dns
            .push(server.parse().map_err(|_| Fault::ResourceResponse)?);
    }
    for domain in reply
        .values("X-CSTP-Default-Domain")
        .chain(reply.values("X-CSTP-Split-DNS"))
    {
        policy.domains.extend(Pattern::dns_filter(domain));
    }
    let interval = reply
        .one("X-CSTP-DPD")?
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(30);
    // CSTP sends the route policy with CONNECT. Never replay the login to
    // refresh it. A server disconnect, an expired lease or a required
    // rekey ends the policy and all streams, including between refreshes.
    let mut lifetime = None;
    let mut session_timeout = None;
    for name in [
        "X-CSTP-Lease-Duration",
        "X-CSTP-Session-Timeout",
        "X-CSTP-Session-Timeout-Remaining",
        "X-CSTP-Rekey-Time",
    ] {
        if name == "X-CSTP-Rekey-Time"
            && !matches!(
                reply.one("X-CSTP-Rekey-Method")?,
                Some("new-tunnel" | "ssl")
            )
        {
            continue;
        }
        for value in reply.values(name) {
            let seconds = value.parse::<u32>().map_err(|_| Fault::ResourceResponse)?;
            if seconds > 0 {
                lifetime = Some(lifetime.map_or(seconds, |old: u32| old.min(seconds)));
                if matches!(
                    name,
                    "X-CSTP-Session-Timeout" | "X-CSTP-Session-Timeout-Remaining"
                ) {
                    session_timeout =
                        Some(session_timeout.map_or(seconds, |old: u32| old.min(seconds)));
                }
            }
        }
    }
    Ok((
        policy,
        Cstp {
            interval: Duration::from_secs(interval),
            lifetime: lifetime.map(|n| Duration::from_secs(n.into())),
            session_timeout: lifetime.is_some() && lifetime == session_timeout,
        },
    ))
}

struct Cstp {
    interval: Duration,
    lifetime: Option<Duration>,
    session_timeout: bool,
}

fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 8);
    append(&mut out, kind, payload);
    out
}
fn append(header: &mut Vec<u8>, kind: u8, payload: &[u8]) {
    header.extend_from_slice(b"STF\x01");
    header.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    header.extend_from_slice(&[kind, 0]);
    header.extend_from_slice(payload);
}

async fn read_cstp<'a>(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    buf: &'a mut [u8; 4096],
) -> Result<Inbound<'a>> {
    let mut header = [0; 8];
    stream.read_exact(&mut header).await?;
    let len = u16::from_be_bytes([header[4], header[5]]) as usize;
    if header[..4] != *b"STF\x01" || header[7] != 0 || len > 4096 {
        return Err(Fault::Protocol);
    }
    let payload = &mut buf[..len];
    stream.read_exact(payload).await?;
    match header[6] {
        0 => Ok(Inbound::Ip(payload)),
        3 => Ok(Inbound::Respond(frame(4, payload))),
        4 | 7 => Ok(Inbound::Ignore),
        5 | 9 => Err(Fault::SessionEnded(SessionEnd::Ended)),
        8 => Err(Fault::Unsupported),
        _ => Err(Fault::Protocol),
    }
}

impl Framing for Cstp {
    async fn read_frame<'a>(
        &self,
        stream: &mut ReadHalf<Socket>,
        buf: &'a mut [u8; 4096],
    ) -> Result<Inbound<'a>> {
        read_cstp(stream, buf).await
    }
    fn encapsulate(&self, ip: &[u8], batch: &mut Vec<u8>) {
        append(batch, 0, ip)
    }
    fn interval(&self) -> Duration {
        self.interval
    }
    fn lifetime(&self) -> Option<Duration> {
        self.lifetime
    }
    fn expiry_reason(&self) -> Fault {
        if self.session_timeout {
            Fault::SessionEnded(SessionEnd::Timeout)
        } else {
            Fault::Reauthenticate
        }
    }
    fn heartbeat(&self, _: u8) -> Vec<u8> {
        frame(3, &[])
    }
    fn close(&self) -> Vec<u8> {
        frame(5, b"\xb0Disconnected")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn earliest_nonzero_cstp_lifetime_limits_the_grant() {
        let mut response=&b"HTTP/1.1 200 OK\r\nX-CSTP-Address: 10.7.1.3\r\nX-CSTP-Session-Timeout: 0\r\nX-CSTP-Session-Timeout-Remaining: 120\r\nX-CSTP-Lease-Duration: 1800\r\nX-CSTP-Rekey-Time: 10\r\n\r\n"[..];
        let (_, codec) = configuration(&http::headers(&mut response).await.unwrap()).unwrap();
        assert_eq!(codec.lifetime(), Some(Duration::from_secs(120)));
        assert_eq!(
            codec.expiry_reason(),
            Fault::SessionEnded(SessionEnd::Timeout)
        );
        let mut response=&b"HTTP/1.1 200 OK\r\nX-CSTP-Address: 10.7.1.3\r\nX-CSTP-Session-Timeout: 120\r\nX-CSTP-Lease-Duration: 60\r\n\r\n"[..];
        let (_, codec) = configuration(&http::headers(&mut response).await.unwrap()).unwrap();
        assert_eq!(codec.lifetime(), Some(Duration::from_secs(60)));
        assert_eq!(codec.expiry_reason(), Fault::Reauthenticate);
    }
    #[tokio::test]
    async fn cstp_handles_split_includes_control_echo_and_disconnect() {
        let mut bytes=&b"HTTP/1.1 200 CONNECTED\r\nX-CSTP-Address: 10.4.0.4\r\nX-CSTP-Split-Include: 10.0.0.0/255.0.0.0\r\nX-CSTP-Split-Exclude: 10.5.0.0/16\r\nX-CSTP-Split-DNS: corp.test\r\nX-CSTP-DNS: 10.4.0.1\r\n\r\n"[..];
        let (policy, _) = configuration(&http::headers(&mut bytes).await.unwrap()).unwrap();
        assert_eq!(policy.include[0].prefix_len(), 8);
        assert_eq!(policy.exclude[0].prefix_len(), 16);
        assert!(policy.domains.iter().any(|d| d.matches("in.corp.test")));
        let ping = frame(3, b"test");
        let mut buf = [0; 4096];
        let Inbound::Respond(pong) = read_cstp(&mut ping.as_slice(), &mut buf).await.unwrap()
        else {
            panic!()
        };
        assert_eq!(pong, frame(4, b"test"));
        assert!(matches!(
            read_cstp(&mut frame(9, &[]).as_slice(), &mut buf).await,
            Err(Fault::SessionEnded(SessionEnd::Ended))
        ));
        assert!(matches!(
            read_cstp(&mut b"STF\x01\xff\xff\x00\x00".as_slice(), &mut buf).await,
            Err(Fault::Protocol)
        ));
    }
}
