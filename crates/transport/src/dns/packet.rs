//! Shared, transport-independent A query codec. No system resolver calls.
use super::Answer;
use pagalink_contracts::{Fault, Result, Uuid, normalize};
use simple_dns::{CLASS, Name, Packet, PacketFlag, Question, RCODE, TYPE, rdata::RData};
use std::{net::Ipv4Addr, time::Duration};

pub fn question(name: &str) -> Result<Question<'_>> {
    question_of(name, TYPE::A)
}
fn question_of(name: &str, kind: TYPE) -> Result<Question<'_>> {
    Ok(Question::new(
        Name::new(name).map_err(|_| Fault::Dns)?,
        kind.into(),
        CLASS::IN.into(),
        false,
    ))
}

pub fn query(host: &str) -> Result<(u16, Vec<u8>)> {
    query_of(host, TYPE::A)
}
pub(crate) fn query_of(host: &str, kind: TYPE) -> Result<(u16, Vec<u8>)> {
    let id = Uuid::new_v4().as_u128() as u16;
    let mut query = Packet::new_query(id);
    query.set_flags(PacketFlag::RECURSION_DESIRED);
    query.questions.push(question_of(host, kind)?);
    Ok((id, query.build_bytes_vec().map_err(|_| Fault::Dns)?))
}

pub fn parse(packet: &[u8], id: u16, host: &str) -> Result<Answer> {
    let (addresses, cnames, ttl) = records(
        packet,
        id,
        host,
        TYPE::A,
        |data| match data {
            RData::A(a) => Some(Ipv4Addr::from(a.address)),
            _ => None,
        },
        usable,
    )?;
    Ok(Answer {
        addresses,
        cnames,
        ttl,
    })
}

// Only the outer control socket can use IPv6. Session DNS remains A-only.
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
pub(crate) fn control_v6(packet: &[u8], id: u16, host: &str) -> Result<Vec<std::net::Ipv6Addr>> {
    use std::net::Ipv6Addr;
    let (addresses, _, _) = records(
        packet,
        id,
        host,
        TYPE::AAAA,
        |data| match data {
            RData::AAAA(a) => Some(Ipv6Addr::from(a.address)),
            _ => None,
        },
        |ip| {
            !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && ip.to_ipv4_mapped().is_none()
        },
    )?;
    Ok(addresses)
}

fn records<I: Copy + Eq>(
    packet: &[u8],
    id: u16,
    host: &str,
    kind: TYPE,
    extract: impl Fn(&RData<'_>) -> Option<I>,
    usable: impl Fn(I) -> bool,
) -> Result<(Vec<I>, Vec<String>, Duration)> {
    if packet.len() > 4096 {
        return Err(Fault::Dns);
    }
    let reply = Packet::parse(packet).map_err(|_| Fault::Dns)?;
    if reply.id() != id
        || !reply.has_flags(PacketFlag::RESPONSE)
        || reply.has_flags(PacketFlag::TRUNCATION)
        || reply.rcode() != RCODE::NoError
    {
        return Err(Fault::Dns);
    }
    let [actual] = reply.questions.as_slice() else {
        return Err(Fault::Dns);
    };
    let expected = question_of(host, kind)?;
    if actual.qname != expected.qname
        || actual.qtype != expected.qtype
        || actual.qclass != expected.qclass
    {
        return Err(Fault::Dns);
    }
    let mut current = host.to_owned();
    let mut cnames = Vec::new();
    let mut ttl = u32::MAX;
    for _ in 0..=8 {
        let mut alias = None;
        let mut addresses = Vec::new();
        let mut has_address = false;
        for rr in &reply.answers {
            if rr.class != CLASS::IN
                || normalize(&rr.name.to_string()).ok().as_ref() != Some(&current)
            {
                continue;
            }
            ttl = ttl.min(rr.ttl);
            if let Some(ip) = extract(&rr.rdata) {
                has_address = true;
                if usable(ip) && !addresses.contains(&ip) {
                    addresses.push(ip);
                }
            } else if let RData::CNAME(name) = &rr.rdata {
                let next = normalize(&name.0.to_string())?;
                if alias.as_ref().is_some_and(|a| a != &next) {
                    return Err(Fault::Dns);
                }
                alias = Some(next);
            }
        }
        if has_address {
            if alias.is_some() {
                return Err(Fault::Dns);
            }
            if addresses.is_empty() {
                return Err(Fault::AccessDenied);
            }
            return Ok((addresses, cnames, Duration::from_secs(u64::from(ttl))));
        }
        current = alias.ok_or(Fault::Dns)?;
        if current == host || cnames.contains(&current) {
            return Err(Fault::Dns);
        }
        cnames.push(current.clone());
    }
    Err(Fault::Dns)
}
pub fn usable(ip: Ipv4Addr) -> bool {
    ip.octets()[0] != 0 && ip.octets()[0] < 224 && !ip.is_loopback()
}
