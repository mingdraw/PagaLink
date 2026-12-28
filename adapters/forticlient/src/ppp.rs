//! FortiGate TLS record envelope with synchronous PPP (RFC 1661/1332).
//! Negotiate one IPv4 link. No system pppd, default route, or PAP credentials.
use pagalink_contracts::{Fault, Result, SessionEnd, Uuid};
use pagalink_vpn_net::{
    http::{self, Socket},
    ip::{Framing, Inbound, Policy},
};
use std::{net::Ipv4Addr, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf};

const LCP: u16 = 0xc021;
const IPCP: u16 = 0x8021;
const IP: u16 = 0x0021;

pub struct Ppp {
    magic: [u8; 4],
    pub dns: Vec<Ipv4Addr>,
}

fn frame(buf: &mut Vec<u8>, proto: u16, data: &[u8]) {
    let len = (data.len() + 4) as u16;
    buf.extend_from_slice(&(len + 6).to_be_bytes());
    buf.extend_from_slice(b"PP");
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&[0xff, 3]);
    buf.extend_from_slice(&proto.to_be_bytes());
    buf.extend_from_slice(data);
}
fn control(proto: u16, code: u8, id: u8, body: &[u8]) -> Vec<u8> {
    let mut data = vec![code, id];
    data.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
    data.extend_from_slice(body);
    let mut out = Vec::with_capacity(data.len() + 10);
    frame(&mut out, proto, &data);
    out
}
async fn packet<'a>(
    stream: &mut (impl AsyncRead + Unpin),
    buf: &'a mut [u8; 4096],
) -> Result<(u16, &'a [u8])> {
    let total = stream.read_u16().await? as usize;
    let magic = stream.read_u16().await?;
    let length = stream.read_u16().await? as usize;
    if magic != 0x5050 || !(1..=4096).contains(&length) || total != length + 6 {
        return Err(Fault::Protocol);
    }
    let bytes = &mut buf[..length];
    stream.read_exact(bytes).await?;
    let data = bytes.strip_prefix(&[255, 3]).unwrap_or(bytes);
    let (proto, payload) = match data {
        [one, tail @ ..] if one & 1 == 1 => (u16::from(*one), tail),
        [hi, lo, tail @ ..] if lo & 1 == 1 => (u16::from_be_bytes([*hi, *lo]), tail),
        _ => return Err(Fault::Protocol),
    };
    Ok((proto, payload))
}
fn parse_control(data: &[u8]) -> Result<(u8, u8, &[u8])> {
    if data.len() < 4 {
        return Err(Fault::Protocol);
    }
    let len = u16::from_be_bytes([data[2], data[3]]) as usize;
    if !(4..=data.len()).contains(&len) {
        return Err(Fault::Protocol);
    }
    Ok((data[0], data[1], &data[4..len]))
}
fn options(mut data: &[u8]) -> Result<Vec<&[u8]>> {
    let mut result = vec![];
    while !data.is_empty() {
        let n = *data.get(1).ok_or(Fault::Protocol)? as usize;
        if !(2..=data.len()).contains(&n) || result.len() > 64 {
            return Err(Fault::Protocol);
        }
        result.push(&data[..n]);
        data = &data[n..];
    }
    Ok(result)
}

fn echo(magic: [u8; 4], id: u8, data: &[u8]) -> Vec<u8> {
    let mut body = magic.to_vec();
    body.extend_from_slice(data.get(4..).unwrap_or_default());
    control(LCP, 10, id, &body)
}

async fn send(socket: &mut (impl AsyncWrite + Unpin), data: &[u8]) -> Result<()> {
    socket.write_all(data).await?;
    socket.flush().await?;
    Ok(())
}

fn peer_request(proto: u16, body: &[u8], policy: &mut Policy) -> Result<(u8, Vec<u8>)> {
    let mut reject = vec![];
    for item in options(body)? {
        match (proto, item) {
            (LCP, [1, 4, hi, lo]) => {
                let mru = u16::from_be_bytes([*hi, *lo]) as usize;
                if mru < 576 {
                    return Err(Fault::TunnelSetup);
                }
                policy.mtu = policy.mtu.min(mru);
            }
            (LCP, [2 | 5, 6, _, _, _, _]) | (LCP, [7 | 8, 2]) | (IPCP, [3, 6, _, _, _, _]) => {}
            (LCP, [3, ..]) => return Err(Fault::Unsupported),
            _ => reject.extend_from_slice(item),
        }
    }
    Ok(if reject.is_empty() {
        (2, body.to_vec())
    } else {
        (4, reject)
    })
}

fn revised(
    proto: u16,
    code: u8,
    requested: &[u8],
    response: &[u8],
    policy: &mut Policy,
) -> Result<Vec<u8>> {
    let suggestions = options(response)?;
    let mut next = vec![];
    for original in options(requested)? {
        let Some(&item) = suggestions.iter().find(|s| s[0] == original[0]) else {
            next.extend_from_slice(original);
            continue;
        };
        if code == 4 {
            if item != original || proto == IPCP && item[0] == 3 {
                return Err(Fault::TunnelSetup);
            }
            continue;
        }
        match (proto, item) {
            (LCP, [1, 4, hi, lo]) => {
                let mru = u16::from_be_bytes([*hi, *lo]) as usize;
                if mru < 576 {
                    return Err(Fault::TunnelSetup);
                }
                policy.mtu = policy.mtu.min(mru);
                next.extend_from_slice(&[1, 4]);
                next.extend_from_slice(&(policy.mtu as u16).to_be_bytes());
            }
            (LCP, [5, 6, ..]) => {}
            (IPCP, [3, 6, a, b, c, d]) if policy.address.octets() == [*a, *b, *c, *d] => {
                next.extend_from_slice(item)
            }
            (IPCP, [129 | 131, 6, ..]) => next.extend_from_slice(item),
            _ => return Err(Fault::TunnelSetup),
        }
    }
    Ok(next)
}

pub async fn negotiate(stream: &mut Socket, policy: &mut Policy) -> Result<Ppp> {
    let mut link = Ppp {
        magic: Uuid::new_v4().as_bytes()[..4].try_into().unwrap(),
        dns: vec![],
    };
    let mut proto = LCP;
    let mut id = 1u8;
    let mut request = vec![1, 4];
    request.extend_from_slice(&(policy.mtu as u16).to_be_bytes());
    request.extend_from_slice(&[5, 6]);
    request.extend_from_slice(&link.magic);
    send(stream, &control(proto, 1, id, &request)).await?;
    let mut local_ack = false;
    let mut peer_ack = false;
    // Some gateways send HTTP 200 before the first PPP packet, most start
    // directly with the 6-byte envelope. A non-success must never reach Ready.
    if stream.fill_buf().await?.first() == Some(&b'H') {
        http::headers(stream).await?.ok()?;
    }
    let mut buffer = [0; 4096];
    for _ in 0..64 {
        let (protocol, data) = packet(stream, &mut buffer).await?;
        if !matches!(protocol, LCP | IPCP) {
            if matches!(protocol, 0xc023 | 0xc223 | 0xc227) {
                return Err(Fault::Unsupported);
            }
            let mut rejected = protocol.to_be_bytes().to_vec();
            rejected.extend_from_slice(&data[..data.len().min(128)]);
            send(stream, &control(LCP, 8, id, &rejected)).await?;
            continue;
        }
        let (code, seq, body) = parse_control(data)?;
        match (protocol, code) {
            (LCP, 9) => send(stream, &echo(link.magic, seq, body)).await?,
            (LCP | IPCP, 5) => {
                send(stream, &control(protocol, 6, seq, &[])).await?;
                return Err(Fault::Reauthenticate);
            }
            (_, 1) if protocol == proto => {
                let (reply, options) = peer_request(protocol, body, policy)?;
                send(stream, &control(protocol, reply, seq, &options)).await?;
                peer_ack = reply == 2;
            }
            (_, 2) if protocol == proto && seq == id => {
                if request != body {
                    return Err(Fault::TunnelSetup);
                }
                local_ack = true;
            }
            (_, 3 | 4) if protocol == proto && seq == id => {
                request = revised(proto, code, &request, body, policy)?;
                id = id.wrapping_add(1);
                send(stream, &control(protocol, 1, id, &request)).await?;
                local_ack = false;
            }
            (LCP, 7 | 8) => return Err(Fault::Unsupported),
            _ => {}
        }
        if !local_ack || !peer_ack {
            continue;
        }
        if proto == IPCP {
            for opt in options(&request)? {
                if let [129 | 131, 6, a, b, c, d] = opt {
                    let ip = Ipv4Addr::new(*a, *b, *c, *d);
                    if !ip.is_unspecified() {
                        link.dns.push(ip);
                    }
                }
            }
            if policy.dns.is_empty() {
                policy.dns.clone_from(&link.dns);
            }
            return Ok(link);
        }
        if !options(&request)?.iter().any(|v| v[0] == 5) {
            link.magic = [0; 4];
        }
        proto = IPCP;
        id = id.wrapping_add(1);
        local_ack = false;
        peer_ack = false;
        request = vec![3, 6];
        request.extend_from_slice(&policy.address.octets());
        if policy.dns.is_empty() {
            request.extend_from_slice(&[129, 6, 0, 0, 0, 0, 131, 6, 0, 0, 0, 0]);
        }
        send(stream, &control(IPCP, 1, id, &request)).await?;
    }
    Err(Fault::TunnelSetup)
}

impl Framing for Ppp {
    async fn read_frame<'a>(
        &self,
        stream: &mut ReadHalf<Socket>,
        buf: &'a mut [u8; 4096],
    ) -> Result<Inbound<'a>> {
        let (proto, data) = packet(stream, buf).await?;
        match proto {
            IP => Ok(Inbound::Ip(data)),
            LCP | IPCP => {
                let (code, id, body) = parse_control(data)?;
                match (proto, code) {
                    (LCP, 9) => Ok(Inbound::Respond(echo(self.magic, id, body))),
                    (_, 5 | 6) => Err(Fault::SessionEnded(SessionEnd::Ended)),
                    (_, 1) => Err(Fault::Network),
                    _ => Ok(Inbound::Ignore),
                }
            }
            _ => Ok(Inbound::Ignore),
        }
    }
    fn encapsulate(&self, ip: &[u8], batch: &mut Vec<u8>) {
        frame(batch, IP, ip)
    }
    fn interval(&self) -> Duration {
        Duration::from_secs(20)
    }
    fn heartbeat(&self, id: u8) -> Vec<u8> {
        control(LCP, 9, id, &self.magic)
    }
    fn close(&self) -> Vec<u8> {
        control(LCP, 5, 0, &[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn fortinet_frames_are_bounded_and_ppp_naks_cannot_change_the_lease() {
        let frame = control(IPCP, 1, 11, &[3, 6, 10, 1, 2, 3]);
        let mut buf = [0; 4096];
        let (protocol, bytes) = packet(&mut frame.as_slice(), &mut buf).await.unwrap();
        assert_eq!(protocol, IPCP);
        assert_eq!(
            parse_control(bytes).unwrap(),
            (1, 11, &[3, 6, 10, 1, 2, 3][..])
        );
        assert!(
            packet(&mut b"\x00\x01PP\xff\xfe".as_slice(), &mut buf)
                .await
                .is_err()
        );
        assert!(options(&[1, 0]).is_err());
        let mut p = Policy::new("10.1.2.3".parse().unwrap(), 1400).unwrap();
        assert!(revised(IPCP, 3, &[3, 6, 10, 1, 2, 3], &[3, 6, 10, 1, 2, 5], &mut p).is_err());
        assert_eq!(
            peer_request(LCP, &[5, 6, 1, 2, 3, 4, 9, 2], &mut p).unwrap(),
            (4, vec![9, 2])
        );
    }
}
