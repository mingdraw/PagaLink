//! The privileged boundary accepts only validated routes and resolver suffixes.
//! Never import the desktop, settings, VPN protocols or session IPC here.
#![forbid(unsafe_code)]
use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    io::{self, ErrorKind},
    net::{IpAddr, Ipv4Addr},
    path::Path,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[cfg(any(windows, target_os = "linux", test))]
pub mod release;

pub const VERSION: u32 = 1;
/// Service-side watchdog. The client normally reports health every five seconds.
pub const LEASE: std::time::Duration = std::time::Duration::from_secs(45);
pub const MAX_FRAME: usize = 2 * 1024 * 1024;
pub const POOL: Ipv4Net = Ipv4Net::new_assert(Ipv4Addr::new(198, 19, 0, 0), 16);
pub const ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 19, 0, 1);
pub const RESOLVER: Ipv4Addr = Ipv4Addr::new(198, 19, 0, 2);
pub const ADDRESS6: &str = "fd7a:7061:6761:6c69::1";
pub const MTU: usize = 1400;

#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub full: bool,
    pub routes: Vec<IpNet>,
    pub domains: Vec<String>,
    pub v4: Option<u32>,
    pub v6: Option<u32>,
}
#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub enum Request {
    Probe(u32),
    Start(u32),
    Apply(Plan),
    Check,
    KeepAlive,
    RefreshSources,
    Stop,
}
#[derive(Serialize, Deserialize, Debug, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub enum Reply {
    Ready(u32),
    Started { index: u32, channel: u64 },
    Applied,
    UnsupportedDns,
    RouteConflict,
    NetworkChanged,
    Invalid,
    Stopped,
}

fn valid_domain(value: &str) -> bool {
    value.len() <= 253
        && value.contains('.')
        && value.parse::<IpAddr>().is_err()
        && value.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
        })
}

impl Plan {
    /// Also run in the service. Only the built-in virtual pool is allowed to
    /// overlap reserved ranges. Full capture requires a previous split ACK.
    pub fn validate(&self, split_ready: bool) -> io::Result<()> {
        if (self.full && !split_ready)
            || self.v4.or(self.v6).is_none()
            || self.v4 == Some(0)
            || self.v6 == Some(0)
            || self.routes.is_empty()
            || self.routes.len() > 20481
            || self.domains.len() > 4096
            || self.domains.iter().map(String::len).sum::<usize>() > 256 * 1024
            || !self.domains.iter().all(|d| {
                (self.full && d == ".")
                    || valid_domain(d)
                    || (cfg!(windows) && d.strip_prefix('.').is_some_and(valid_domain))
            })
            || self.domains.iter().collect::<BTreeSet<_>>().len() != self.domains.len()
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        let mut seen = BTreeSet::new();
        let mut size = 0u64;
        let mut budgets = [1u128 << 124, 1u128 << 120];
        for net in &self.routes {
            if net.addr() != net.network() || !seen.insert(*net) {
                return Err(ErrorKind::InvalidInput.into());
            }
            match net {
                IpNet::V4(route) if *route == POOL => (),
                IpNet::V4(route) => {
                    if route.prefix_len() < 4
                        || route.network().octets()[0] >= 224
                        || [
                            [0, 0, 0, 0],
                            [127, 0, 0, 0],
                            [169, 254, 0, 0],
                            [198, 19, 0, 0],
                        ]
                        .iter()
                        .any(|addr| route.contains(&Ipv4Addr::from(*addr)))
                        || route.network().octets()[0] == 0
                        || route.network().is_loopback()
                        || route.network().is_link_local()
                        || POOL.contains(&route.network())
                    {
                        return Err(ErrorKind::InvalidInput.into());
                    }
                    size += 1u64 << (32 - route.prefix_len());
                }
                IpNet::V6(route) => {
                    let unique = route.network().is_unique_local();
                    if !(unique && route.prefix_len() >= 7
                        || route.network().segments()[0] >> 13 == 1 && route.prefix_len() >= 3)
                    {
                        return Err(ErrorKind::InvalidInput.into());
                    }
                    if !self.full {
                        let b = &mut budgets[usize::from(unique)];
                        *b = b
                            .checked_sub(1u128 << (128 - route.prefix_len()))
                            .ok_or(ErrorKind::InvalidInput)?;
                    }
                }
            }
        }
        if !seen.contains(&IpNet::V4(POOL)) || (!self.full && size > 1 << 28) {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(())
    }
}

/// The service, not just its client, enforces split-first. If the user
/// process stalls or disappears after a partial update, never leave that
/// update installed while waiting for another command.
pub trait Network {
    fn install(&mut self, plan: Plan) -> Reply;
    fn check(&mut self) -> Reply;
    fn refresh_sources(&mut self) -> Reply {
        Reply::Invalid
    }
}

#[derive(Default)]
pub struct Lease {
    split: Option<Plan>,
    full: bool,
}

impl Lease {
    /// Err carries the final response. Drop the device and its policy before
    /// sending it. Ok keeps the authenticated connection open.
    pub fn handle(&mut self, net: &mut impl Network, request: Request) -> Result<Reply, Reply> {
        let failure = match request {
            Request::KeepAlive => return Ok(Reply::Applied),
            Request::Stop => return Err(Reply::Stopped),
            Request::RefreshSources => {
                let reply = net.refresh_sources();
                return if reply == Reply::Applied {
                    Ok(reply)
                } else {
                    Err(reply)
                };
            }
            Request::Apply(p) if p.validate(self.split.is_some()).is_ok() => {
                let full = p.full;
                let split = (!full).then(|| p.clone());
                let result = net.install(p);
                if result == Reply::Applied {
                    self.full = full;
                    if !full {
                        self.split = split;
                    }
                    return Ok(result);
                }
                if !full {
                    return Err(result);
                }
                result
            }
            Request::Check if self.split.is_some() => {
                let result = net.check();
                if result == Reply::Applied {
                    return Ok(result);
                }
                if !self.full {
                    return Err(result);
                }
                result
            }
            _ => return Err(Reply::Invalid),
        };
        if let Some(split) = &self.split
            && net.install(split.clone()) == Reply::Applied
        {
            self.full = false;
            Ok(failure)
        } else {
            Err(failure)
        }
    }
}

pub async fn read<T: DeserializeOwned>(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<T> {
    let n = stream.read_u32().await? as usize;
    if !(1..=MAX_FRAME).contains(&n) {
        return Err(ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; n];
    stream.read_exact(&mut bytes).await?;
    serde_json::from_slice(&bytes).map_err(|_| ErrorKind::InvalidData.into())
}
pub async fn write(
    stream: &mut (impl AsyncWrite + Unpin),
    value: &impl Serialize,
) -> io::Result<()> {
    let bytes = serde_json::to_vec(value).map_err(io::Error::other)?;
    if bytes.len() > MAX_FRAME {
        return Err(ErrorKind::InvalidInput.into());
    }
    stream.write_u32(bytes.len() as u32).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await
}

pub fn digest(path: &Path) -> io::Result<String> {
    digest_file(std::fs::File::open(path)?)
}
pub fn digest_file(mut file: std::fs::File) -> io::Result<String> {
    if !file.metadata()?.is_file() {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut hash = Sha256::new();
    io::copy(&mut file, &mut hash)?;
    Ok(format!("{:x}", hash.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn plan() -> Plan {
        Plan {
            full: false,
            routes: vec![POOL.into(), "10.0.0.0/8".parse().unwrap()],
            domains: vec!["corp.test".into()],
            v4: Some(3),
            v6: None,
        }
    }
    #[test]
    fn privileged_boundary_rejects_default_reserved_routes_and_untrusted_dns() {
        plan().validate(false).unwrap();
        for route in [
            "0.0.0.0/0",
            "::/0",
            "127.0.0.0/8",
            "0.0.0.1/32",
            "198.19.2.0/24",
            "198.18.0.0/15",
            "fe80::/10",
            "2001:db8::1/64",
            "169.254.0.0/16",
            "224.0.0.0/4",
        ] {
            let mut p = plan();
            p.routes.push(route.parse().unwrap());
            assert!(p.validate(true).is_err(), "{route}");
        }
        for domain in [
            ".",
            "",
            "bad..test",
            "a..",
            "corp.test\nexample.org",
            "../test",
            "*.test",
            "127.0.0.1",
            "a.test\0",
        ] {
            let mut p = plan();
            p.domains.push(domain.into());
            assert!(p.validate(true).is_err());
        }
        let mut p = plan();
        p.full = true;
        p.domains.push(".".into());
        assert!(p.validate(false).is_err());
        p.validate(true).unwrap();
        p.domains.push(".internal.test".into());
        assert_eq!(p.validate(true).is_ok(), cfg!(windows));
        p.domains.push("..invalid.test".into());
        assert!(p.validate(true).is_err());
    }
    #[test]
    fn partial_full_changes_are_undone_even_without_another_client_command() {
        #[derive(Default)]
        struct Fake {
            attempted: Vec<bool>,
            fail_full: bool,
            fail_split: bool,
        }
        impl Network for Fake {
            fn install(&mut self, p: Plan) -> Reply {
                self.attempted.push(p.full);
                if (p.full && self.fail_full) || (!p.full && self.fail_split) {
                    Reply::RouteConflict
                } else {
                    Reply::Applied
                }
            }
            fn check(&mut self) -> Reply {
                Reply::UnsupportedDns
            }
        }
        let mut net = Fake::default();
        let mut lease = Lease::default();
        let mut full = plan();
        full.full = true;
        assert_eq!(
            lease.handle(&mut net, Request::Apply(full.clone())),
            Err(Reply::Invalid)
        );
        assert!(net.attempted.is_empty());
        assert_eq!(
            lease.handle(&mut net, Request::Apply(plan())),
            Ok(Reply::Applied)
        );
        net.fail_full = true;
        assert_eq!(
            lease.handle(&mut net, Request::Apply(full.clone())),
            Ok(Reply::RouteConflict)
        );
        assert_eq!(
            lease.handle(&mut net, Request::KeepAlive),
            Ok(Reply::Applied)
        );
        assert_eq!(net.attempted, [false, true, false]);
        net.fail_full = false;
        assert_eq!(
            lease.handle(&mut net, Request::Apply(full.clone())),
            Ok(Reply::Applied)
        );
        assert_eq!(
            lease.handle(&mut net, Request::Check),
            Ok(Reply::UnsupportedDns)
        );
        assert_eq!(net.attempted, [false, true, false, true, false]);
        net.fail_split = true;
        net.fail_full = true;
        assert_eq!(
            lease.handle(&mut net, Request::Apply(full)),
            Err(Reply::RouteConflict)
        );
        assert_eq!(
            lease.handle(&mut net, Request::Check),
            Err(Reply::UnsupportedDns)
        );
        assert_eq!(lease.handle(&mut net, Request::Stop), Err(Reply::Stopped));
    }
    #[tokio::test]
    async fn oversized_and_undeclared_commands_are_rejected() {
        assert!(
            read::<Request>(&mut &u32::MAX.to_be_bytes()[..])
                .await
                .is_err()
        );
        assert!(serde_json::from_str::<Request>(r#"{"Execute":"run"}"#).is_err());
        let (mut a, mut b) = tokio::io::duplex(256);
        write(&mut a, &Request::Apply(plan())).await.unwrap();
        let Request::Apply(actual) = read(&mut b).await.unwrap() else {
            panic!()
        };
        assert_eq!(actual, plan());
    }
}
