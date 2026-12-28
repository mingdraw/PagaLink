//! In-memory, opt-in pair of isolated services. No network sockets or real gateways.
#![forbid(unsafe_code)]
use async_trait::async_trait;
use pagalink_contracts::{wire::*, *};
use pagalink_transport::{
    Adapter, Prompts, Tcp, Tunnel,
    dns::{Answer, Cache, Resolved},
};
use std::{
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub struct Demo;
struct Service {
    second: bool,
    inner: Mutex<State>,
}
struct State {
    enabled: bool,
    fault: Option<DemoAction>,
    cache: Cache,
    revision: u64,
}

#[async_trait]
impl Adapter for Demo {
    fn plugin(&self) -> PluginInfo {
        Protocol::DemoA.plugin().info(env!("CARGO_PKG_VERSION"))
    }
    async fn authenticate(
        &self,
        id: SessionId,
        config: Profile,
        password: Secret,
        prompts: Prompts,
    ) -> Result<Arc<dyn Tunnel>> {
        if !config.protocol.is_demo() || !password.expose().is_empty() {
            return Err(Fault::InvalidProfile);
        }
        if config.demo_mfa
            && !prompts
                .ask(ChallengeKind::Demo, vec![])
                .await?
                .matches(b"246810")
        {
            return Err(Fault::Authentication);
        }
        Ok(Arc::new(Service {
            second: config.protocol == Protocol::DemoB,
            inner: Mutex::new(State {
                enabled: true,
                fault: None,
                cache: Cache::new(id),
                revision: 0,
            }),
        }))
    }
}
fn grants(state: &State, second: bool) -> Vec<Resource> {
    let mut entries = vec![
        ("ssh.corp.test", 22),
        ("10.0.0.8", 22),
        ("192.0.2.53", 53),
        ("split.corp.test", 443),
        (if second { "10.0.0.12" } else { "10.0.0.11" }, 443),
    ];
    if state.enabled {
        entries.push(("db.corp.test", 5432));
        if state.fault != Some(DemoAction::RevokeDbAddress) {
            entries.push(("10.0.0.8", 5432));
        }
    }
    entries
        .into_iter()
        .map(|(host, port)| Resource {
            pattern: Pattern::parse(host).unwrap(),
            first: port,
            last: port,
            channel: Channel::Simulated,
        })
        .collect()
}

#[async_trait]
impl Tunnel for Service {
    async fn resources(&self) -> Result<Grants> {
        let mut state = self.inner.lock().unwrap();
        state.revision += 1;
        let rev = state.revision;
        state.cache.replace(rev);
        Ok(grants(&state, self.second).into())
    }
    async fn dial_tcp(&self, target: Target) -> Result<Tcp> {
        let resolved = {
            let mut state = self.inner.lock().unwrap();
            let rules = grants(&state, self.second);
            let allowed = |t: &Target| rules.iter().any(|r| r.allows(t));
            if !allowed(&target) {
                return Err(Fault::AccessDenied);
            }
            if let Ok(ip) = target.host.parse::<Ipv4Addr>() {
                Resolved::literal(ip)
            } else {
                match state.fault {
                    Some(DemoAction::TimeoutDns) => return Err(Fault::Dns),
                    Some(DemoAction::OnlyIpv6) => return Err(Fault::UnsupportedAddress),
                    _ => {}
                }
                let rev = state.revision;
                let octet = if target.host == "split.corp.test" {
                    if self.second { 12 } else { 11 }
                } else {
                    8
                };
                let answer = Answer {
                    addresses: vec![Ipv4Addr::new(10, 0, 0, octet)],
                    cnames: vec![],
                    ttl: Duration::from_secs(30),
                };
                match state.cache.lookup(&target, allowed)? {
                    Some(ip) => ip,
                    None => state.cache.insert(rev, &target, answer, allowed)?,
                }
            }
        };
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        if target.port == 53 {
            // The two in-memory resolvers publish different answers for the
            // same synthetic name. No sockets or host DNS are involved.
            let address = if self.second { 12 } else { 11 };
            tokio::spawn(async move {
                let Ok(size) = server.read_u16().await else {
                    return;
                };
                let mut query = vec![0; size as usize];
                if server.read_exact(&mut query).await.is_err()
                    || query.get(12..) != Some(b"\x03lab\x04test\x00\x00\x01\x00\x01".as_slice())
                {
                    return;
                }
                query[2..4].copy_from_slice(&[0x81, 0x80]);
                query[6..8].copy_from_slice(&[0, 1]);
                query.extend_from_slice(&[
                    0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 10, 0, 0, address,
                ]);
                let _ = server.write_u16(query.len() as u16).await;
                let _ = server.write_all(&query).await;
            });
            return Ok(Tcp::new(client, resolved.required));
        }
        let greeting = format!(
            "{} {}:{}\n",
            if self.second { "B" } else { "A" },
            resolved.ip,
            target.port
        );
        tokio::spawn(async move {
            if server.write_all(greeting.as_bytes()).await.is_err() {
                return;
            }
            let mut buf = [0u8; CHUNK];
            while let Ok(n) = server.read(&mut buf).await {
                if n == 0 || server.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
            let _ = server.shutdown().await;
        });
        Ok(Tcp::new(client, resolved.required))
    }
    fn demo(&self, action: DemoAction) -> Result<()> {
        let mut state = self.inner.lock().unwrap();
        match action {
            DemoAction::RevokeDb => state.enabled = false,
            DemoAction::Recover => {
                state.fault = None;
                state.enabled = true;
            }
            DemoAction::Exit => std::process::exit(70),
            DemoAction::Stall => std::thread::park(),
            DemoAction::Expire => return Err(Fault::SessionEnded(SessionEnd::Timeout)),
            DemoAction::Kick => return Err(Fault::SessionEnded(SessionEnd::Administrator)),
            DemoAction::DropChannel => return Err(Fault::Network),
            DemoAction::Refresh => {}
            fault => state.fault = Some(fault),
        }
        Ok(())
    }
    async fn health(&self) -> Result<()> {
        Ok(())
    }
    async fn shutdown(&self) {
        self.inner.lock().unwrap().cache.replace(0);
    }
}
