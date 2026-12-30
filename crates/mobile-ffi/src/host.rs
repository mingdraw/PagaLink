use super::*;
use ipnet::IpNet;
use pagalink_app_core::Network;
use pagalink_contracts::Secret;
use pagalink_tun::mobile::{self as tun, Attachment, Link, Resolver};
use std::{
    net::{IpAddr, Ipv4Addr},
    num::NonZeroU32,
};

#[derive(uniffi::Enum)]
pub enum KeyRead {
    Found { value: Vec<u8> },
    Missing,
    Unavailable,
}
/// Only the AES wrapping key normally reaches this adapter. A locked key
/// store must return Unavailable rather than Missing.
#[uniffi::export(with_foreign)]
pub trait SecureVault: Send + Sync {
    fn read_key(&self, key: String) -> KeyRead;
    fn write_key(&self, key: String, value: Vec<u8>) -> bool;
    fn delete_key(&self, key: String) -> bool;
}
pub(super) struct VaultAdapter(pub Arc<dyn SecureVault>);
impl pagalink_platform::Vault for VaultAdapter {
    fn read(&self, id: Uuid, key: Uuid) -> pagalink_contracts::Result<Secret> {
        match self.0.read_key(format!("{id}/{key}")) {
            KeyRead::Found { value } => String::from_utf8(value)
                .map(Secret::new)
                .map_err(|_| Fault::Vault),
            KeyRead::Missing => Err(Fault::Reauthenticate),
            KeyRead::Unavailable => Err(Fault::Vault),
        }
    }
    fn write(&self, id: Uuid, key: Uuid, value: &Secret) -> pagalink_contracts::Result<()> {
        self.0
            .write_key(format!("{id}/{key}"), value.expose().as_bytes().to_vec())
            .then_some(())
            .ok_or(Fault::Vault)
    }
    fn delete(&self, id: Uuid, key: Uuid) -> pagalink_contracts::Result<()> {
        self.0
            .delete_key(format!("{id}/{key}"))
            .then_some(())
            .ok_or(Fault::Vault)
    }
}

#[uniffi::export(with_foreign)]
pub trait SocketProtector: Send + Sync {
    fn protect(&self, fd: i32) -> bool;
    fn resolve_physical(&self, hostname: String) -> Vec<String>;
}
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelMode {
    Off,
    Split,
    All,
}
#[derive(uniffi::Record, Clone, Debug)]
pub struct TunnelPlan {
    pub generation: u64,
    pub mode: TunnelMode,
    pub mtu: u16,
    pub address: String,
    pub address_v6: Option<String>,
    pub included_routes: Vec<String>,
    pub excluded_routes: Vec<String>,
    pub match_domains: Vec<String>,
    pub dns_server: String,
}
#[derive(uniffi::Enum)]
pub enum TunnelAttachment {
    Rejected,
    Android { fd: i32 },
    PacketFlow,
}
#[uniffi::export(with_foreign)]
pub trait TunnelHost: Send + Sync {
    /// The Android fd remains owned by the host. Keep it open until Rust
    /// replaces this plan or calls stop(generation), even on VPN revocation.
    fn apply(&self, plan: TunnelPlan) -> TunnelAttachment;
    fn active(&self, generation: u64) -> bool;
    fn write_packets(&self, generation: u64, packets: Vec<Vec<u8>>) -> bool;
    fn stop(&self, generation: u64);
}

#[derive(uniffi::Record, Clone)]
pub struct PhysicalNetwork {
    pub ipv4_interface: Option<u32>,
    pub ipv6_interface: Option<u32>,
    pub gateway: Option<String>,
    pub dns_servers: Vec<String>,
    pub lan_prefixes: Vec<String>,
    pub sleeping: bool,
}
#[derive(Clone)]
pub(super) struct PathState {
    pub sleeping: bool,
    link: Link,
    network: Network,
}
impl PathState {
    pub fn event(&self) -> NetworkEvent {
        NetworkEvent {
            sleeping: self.sleeping,
            network: Some(self.network.clone()),
        }
    }
}
impl PhysicalNetwork {
    pub(super) fn validate(self) -> Result<PathState> {
        let index = |value: u32| {
            NonZeroU32::new(value)
                .filter(|v| *v != NonZeroU32::MAX)
                .ok_or(CoreError::Invalid)
        };
        let v4 = self.ipv4_interface.map(index).transpose()?;
        let v6 = self.ipv6_interface.map(index).transpose()?;
        if self.lan_prefixes.len() > 256 || self.dns_servers.len() > 32 {
            return Err(CoreError::Invalid);
        }
        let mut lan = Vec::new();
        let mut attached = std::collections::BTreeSet::new();
        for prefix in self.lan_prefixes {
            let net = prefix
                .parse::<IpNet>()
                .map_err(|_| CoreError::Invalid)?
                .trunc();
            match net {
                IpNet::V4(n)
                    if n.prefix_len() >= 8
                        && !n.network().is_loopback()
                        && !n.network().is_link_local()
                        && !n.network().is_multicast()
                        && !n.network().is_unspecified()
                        && !n.contains(&tun::ADDRESS)
                        && !pagalink_tun_core::dns::virtual_ip(n.network().into()) =>
                {
                    // Record all attached prefixes below even if a family
                    // has no default. Only expose a usable interface to the
                    // network picker when the host has actually supplied it.
                    if let Some(index) = v4 {
                        lan.push((n, index));
                    }
                }
                IpNet::V6(n)
                    if n.prefix_len() >= 32
                        && (n.network().is_unique_local()
                            || n.network().segments()[0] >> 13 == 1)
                        && !n.contains(&tun::ADDRESS6.parse::<std::net::Ipv6Addr>().unwrap()) => {}
                _ => return Err(CoreError::Invalid),
            }
            attached.insert(net);
        }
        let router = self
            .gateway
            .map(|s| s.parse::<Ipv4Addr>().map_err(|_| CoreError::Invalid))
            .transpose()?;
        if router.is_some_and(|ip| {
            v4.is_none()
                || ip.is_multicast()
                || ip.is_unspecified()
                || ip.is_loopback()
                || pagalink_tun_core::dns::virtual_ip(ip.into())
        }) {
            return Err(CoreError::Invalid);
        }
        let mut dns = Vec::new();
        for value in self.dns_servers {
            let ip = value.parse::<IpAddr>().map_err(|_| CoreError::Invalid)?;
            let interface = if ip.is_ipv4() { v4 } else { v6 }.ok_or(CoreError::Invalid)?;
            dns.push(Resolver::physical(ip, interface).map_err(|_| CoreError::Invalid)?);
        }
        Ok(PathState {
            sleeping: self.sleeping,
            network: Network::from_host(v4.or(v6).is_some(), lan),
            link: Link {
                v4,
                v6,
                router,
                dns,
                attached,
                tunnel: Some(NonZeroU32::MAX),
                ..Default::default()
            },
        })
    }
}
#[test]
fn attached_networks_follow_each_physical_family_and_reject_the_virtual_pool() {
    let path = |v6, net: &str| PhysicalNetwork {
        ipv4_interface: Some(2),
        ipv6_interface: v6,
        gateway: None,
        dns_servers: vec![],
        lan_prefixes: vec!["192.0.2.0/24".into(), net.into()],
        sleeping: false,
    };
    let dual = path(Some(3), "2001:db8::15/64").validate().unwrap();
    assert_eq!(dual.network.local_interfaces().count(), 1);
    assert_eq!(dual.link.attached.len(), 2);
    assert!(
        dual.link
            .attached
            .contains(&"2001:db8::/64".parse().unwrap())
    );
    let mut policy = pagalink_tun_core::dns::Policy::default();
    policy.all_traffic = true;
    for (v4, v6) in [(Some(2), None), (None, Some(3))] {
        let mut mobile = path(v6, "2001:db8::/64");
        mobile.ipv4_interface = v4;
        let partial = mobile.validate().unwrap();
        assert_eq!(partial.link.attached.len(), 2);
        assert_eq!(
            partial.network.local_interfaces().count(),
            usize::from(v4.is_some())
        );
        assert!(tun::RoutePlan::new(&policy, &partial.link, false).is_ok());
        assert_eq!(
            tun::RoutePlan::new(&policy, &partial.link, true),
            Err(pagalink_tun_core::driver::NO_EXIT)
        );
    }
    for net in [
        "::/0",
        "fc00::/7",
        "fe80::/64",
        "fd7a:7061:6761:6c69::/64",
        "198.19.0.0/16",
    ] {
        assert!(path(Some(3), net).validate().is_err());
    }
}
pub(super) struct Host {
    pub sockets: Arc<dyn SocketProtector>,
    pub tunnel: Arc<dyn TunnelHost>,
    pub path: RwLock<PathState>,
}
impl mobile::SocketProtector for Host {
    fn protect(&self, fd: i32) -> bool {
        self.sockets.protect(fd)
    }
    fn interface(&self, ipv6: bool) -> Option<NonZeroU32> {
        let path = self.path.read().ok()?;
        if path.sleeping {
            return None;
        }
        if ipv6 { path.link.v6 } else { path.link.v4 }
    }
    fn resolve(&self, name: &str) -> Vec<IpAddr> {
        self.sockets
            .resolve_physical(name.into())
            .into_iter()
            .take(32)
            .filter_map(|s| s.parse().ok())
            .collect()
    }
}
impl tun::TunCallbacks for Host {
    fn link(&self) -> Option<Link> {
        let path = self.path.read().ok()?;
        (!path.sleeping && path.network.has_link()).then(|| path.link.clone())
    }
    fn apply(&self, id: u64, plan: &tun::RoutePlan) -> Attachment {
        let native = TunnelPlan {
            generation: id,
            mode: if plan.full {
                TunnelMode::All
            } else {
                TunnelMode::Split
            },
            mtu: tun::MTU as u16,
            address: tun::ADDRESS.to_string(),
            address_v6: plan
                .included
                .iter()
                .any(|n| n.addr().is_ipv6())
                .then(|| tun::ADDRESS6.into()),
            included_routes: plan.included.iter().map(ToString::to_string).collect(),
            excluded_routes: plan.excluded.iter().map(ToString::to_string).collect(),
            match_domains: plan.domains.clone(),
            dns_server: plan.resolver.to_string(),
        };
        match self.tunnel.apply(native) {
            TunnelAttachment::Android { fd } if cfg!(target_os = "android") && fd >= 0 => {
                Attachment::Android(fd)
            }
            TunnelAttachment::PacketFlow if !cfg!(target_os = "android") => Attachment::PacketFlow,
            _ => Attachment::Rejected,
        }
    }
    fn active(&self, id: u64) -> bool {
        self.tunnel.active(id)
    }
    fn write(&self, id: u64, packets: &[Vec<u8>]) -> bool {
        self.tunnel.write_packets(id, packets.to_vec())
    }
    fn stop(&self, id: u64) {
        self.tunnel.stop(id);
    }
}
