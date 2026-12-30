//! All mutations target one nonpersistent TUN and a private lookup table.
//! A source-pinned socket first consults main, then fails closed. Ordinary
//! unbound traffic sees the capture table before the system's main rule.
use crate::INTERFACE;
use ipnet::IpNet;
use netlink_packet_core::{NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL};
use netlink_packet_route::{
    RouteNetlinkMessage as Message,
    address::{AddressAttribute, AddressMessage},
    link::{LinkAttribute, LinkFlags, LinkMessage},
    route::{
        RouteAddress, RouteAttribute as Attr, RouteMessage, RouteProtocol, RouteScope, RouteType,
    },
    rule::{RuleAction, RuleAttribute as Field, RuleMessage},
};
use nix::{libc, net::if_::if_nametoindex};
use pagalink_tun_protocol::{ADDRESS, ADDRESS6, MTU, Plan};
use pagalink_underlay::linux::{
    self, CAPTURE_PRIORITY, CAPTURE_TABLE, SOURCE_PRIORITY, exchange, family, matches_rule,
};
use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    io::{self, ErrorKind},
    net::IpAddr,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
};

const CREATE: u16 = NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
const TAG: RouteProtocol = linux::RULE_TAG;
const ALIAS: &str = "PagaLink temporary interface v1";
fn device() -> io::Result<(File, u32)> {
    let fd = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open("/dev/net/tun")?;
    // SAFETY: zeroed ifreq is initialized with a fixed NUL-terminated name
    // and the flags field required by TUNSETIFF. No persistence or queue sharing.
    unsafe {
        let mut req: libc::ifreq = std::mem::zeroed();
        for (dest, src) in req.ifr_name.iter_mut().zip(INTERFACE.bytes()) {
            *dest = src as libc::c_char;
        }
        req.ifr_ifru.ifru_flags =
            (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL) as libc::c_short;
        if libc::ioctl(fd.as_raw_fd(), libc::TUNSETIFF, &mut req) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let index = if_nametoindex(INTERFACE)?;
    let mut link = LinkMessage::default();
    link.header.index = index;
    link.header.flags = LinkFlags::Up;
    link.header.change_mask = LinkFlags::Up;
    link.attributes = vec![
        LinkAttribute::Mtu(MTU as u32),
        LinkAttribute::IfAlias(ALIAS.into()),
    ];
    exchange(Message::NewLink(link), NLM_F_ACK)?;
    Ok((fd, index))
}
fn address(index: u32, ip: IpAddr) -> io::Result<()> {
    let mut msg = AddressMessage::default();
    msg.header.family = family(ip.is_ipv6());
    msg.header.index = index;
    msg.header.prefix_len = if ip.is_ipv6() { 128 } else { 32 };
    msg.attributes = vec![AddressAttribute::Local(ip), AddressAttribute::Address(ip)];
    exchange(Message::NewAddress(msg), CREATE)?;
    Ok(())
}
fn rule(v6: bool, source: Option<IpAddr>, priority: u32) -> RuleMessage {
    if let Some(ip) = source {
        return linux::guard_rule(v6, Field::Source(ip), priority);
    }
    let mut r = RuleMessage::default();
    r.header.family = family(v6);
    r.header.action = RuleAction::ToTable;
    r.attributes = vec![
        Field::Priority(priority),
        Field::Protocol(TAG),
        Field::Table(CAPTURE_TABLE),
    ];
    r
}
fn output_rule(v6: bool, name: &str, priority: u32) -> RuleMessage {
    linux::guard_rule(v6, Field::Oifname(name.to_owned()), priority)
}
fn owned(row: &RuleMessage, v6: bool) -> bool {
    if !row.attributes.contains(&Field::Protocol(TAG)) {
        return false;
    }
    if matches_rule(row, &rule(v6, None, CAPTURE_PRIORITY)) {
        return true;
    }
    row.attributes.iter().any(|attr| match attr {
        Field::Oifname(name) => [SOURCE_PRIORITY, SOURCE_PRIORITY + 1]
            .iter()
            .any(|p| matches_rule(row, &output_rule(v6, name, *p))),
        Field::Source(ip) if ip.is_ipv6() == v6 => [SOURCE_PRIORITY, SOURCE_PRIORITY + 1]
            .iter()
            .any(|p| matches_rule(row, &rule(v6, Some(*ip), *p))),
        _ => false,
    })
}
fn route(index: u32, net: IpNet) -> RouteMessage {
    let mut msg = RouteMessage::default();
    msg.header.address_family = family(net.addr().is_ipv6());
    msg.header.destination_prefix_length = net.prefix_len();
    msg.header.protocol = TAG;
    msg.header.kind = RouteType::Unicast;
    msg.header.scope = if net.addr().is_ipv6() {
        RouteScope::Universe
    } else {
        RouteScope::Link
    };
    let destination = match net.network() {
        IpAddr::V4(v) => RouteAddress::Inet(v),
        IpAddr::V6(v) => RouteAddress::Inet6(v),
    };
    msg.attributes = vec![
        Attr::Table(CAPTURE_TABLE),
        Attr::Oif(index),
        Attr::Destination(destination),
    ];
    msg
}

fn routes(v6: bool) -> io::Result<Vec<RouteMessage>> {
    let mut req = RouteMessage::default();
    req.header.address_family = family(v6);
    Ok(exchange(Message::GetRoute(req), NLM_F_DUMP)?
        .into_iter()
        .filter_map(|m| match m {
            Message::NewRoute(row) if row.attributes.contains(&Attr::Table(CAPTURE_TABLE)) => {
                Some(row)
            }
            _ => None,
        })
        .collect())
}
fn conflict(rule: &RuleMessage) -> bool {
    rule.attributes.iter().any(|attr| {
        matches!(attr,Field::Priority(p) if (1..=CAPTURE_PRIORITY).contains(p))
            || matches!(attr, Field::Table(CAPTURE_TABLE))
    })
}
/// Rules are not tied to the fd. Recover tagged orphans even after SIGKILL.
pub fn recover() -> io::Result<()> {
    // A surviving peer can still hold a duplicate of the old TUN fd. Never
    // remove its policy while packets may still be queued on that interface.
    if if_nametoindex(INTERFACE).is_ok() {
        return Ok(());
    }
    for v6 in [false, true] {
        for row in linux::rules(v6)?.into_iter().filter(|r| owned(r, v6)) {
            exchange(Message::DelRule(row), NLM_F_ACK)?;
        }
    }
    Ok(())
}

pub struct Interface {
    pub file: File,
    pub index: u32,
    v6: bool,
    rules: Vec<RuleMessage>,
    installed: BTreeSet<IpNet>,
}
impl Interface {
    pub fn start() -> io::Result<Self> {
        if pagalink_underlay::tunnel_active()? {
            return Err(ErrorKind::AddrInUse.into());
        }
        recover()?;
        for v6 in [false, true] {
            if linux::rules(v6)?.iter().any(conflict) || !routes(v6)?.is_empty() {
                return Err(ErrorKind::AddrInUse.into());
            }
        }
        let (file, index) = device()?;
        let mut this = Self {
            file,
            index,
            v6: false,
            rules: Vec::new(),
            installed: BTreeSet::new(),
        };
        this.guard_sources()?;
        address(index, ADDRESS.into())?;
        this.v6 = address(index, ADDRESS6.parse().unwrap()).is_ok();
        Ok(this)
    }
    pub fn guard_sources(&mut self) -> io::Result<()> {
        let sources = linux::sources()?;
        if sources.is_empty() || sources.len() > 256 {
            return Err(ErrorKind::NetworkUnreachable.into());
        }
        for (index, source) in sources {
            let name = linux::physical_name(index)?;
            for priority in [SOURCE_PRIORITY + 1, SOURCE_PRIORITY] {
                self.add_rule(rule(source.is_ipv6(), Some(source), priority))?;
                for v6 in [false, true] {
                    self.add_rule(output_rule(v6, &name, priority))?;
                }
            }
        }
        Ok(())
    }
    fn add_rule(&mut self, rule: RuleMessage) -> io::Result<()> {
        if !self.rules.contains(&rule) {
            // Preserve guards for in-flight sockets on prior networks. A
            // pathological number of handoffs must not grow state forever.
            if self.rules.len() >= 2048 {
                return Err(ErrorKind::StorageFull.into());
            }
            exchange(Message::NewRule(rule.clone()), CREATE)?;
            self.rules.push(rule);
        }
        Ok(())
    }
    pub fn link(&self, plan: &Plan) -> bool {
        if if_nametoindex(INTERFACE).ok() != Some(self.index) {
            return false;
        }
        [plan.v4, plan.v6].into_iter().enumerate().all(|(n, i)| {
            let route = linux::default_route(n == 1);
            i != Some(self.index)
                && match route {
                    Ok(r) => Some(r.interface.get()) == i,
                    Err(e) => i.is_none() && e.kind() == ErrorKind::NetworkUnreachable,
                }
        })
    }
    pub fn apply(&mut self, plan: &Plan) -> io::Result<()> {
        if (plan.full && plan.v6.is_some() || plan.routes.iter().any(|net| net.addr().is_ipv6()))
            && !self.v6
        {
            return Err(ErrorKind::NetworkUnreachable.into());
        }
        self.guard_sources()?;
        let next = plan.routes.iter().copied().collect::<BTreeSet<_>>();
        for n in next
            .difference(&self.installed)
            .copied()
            .collect::<Vec<_>>()
        {
            exchange(Message::NewRoute(route(self.index, n)), CREATE)?;
            self.installed.insert(n);
        }
        for v6 in [false, true] {
            if next.iter().any(|net| net.addr().is_ipv6() == v6) {
                self.add_rule(rule(v6, None, CAPTURE_PRIORITY))?;
            }
        }
        for n in self
            .installed
            .difference(&next)
            .copied()
            .collect::<Vec<_>>()
        {
            exchange(Message::DelRoute(route(self.index, n)), NLM_F_ACK)?;
            self.installed.remove(&n);
        }
        self.check()
    }
    pub fn check(&self) -> io::Result<()> {
        let mut found = BTreeSet::new();
        for v6 in [false, true] {
            let active = linux::rules(v6)?;
            if active
                .iter()
                .any(|r| conflict(r) && !self.rules.iter().any(|ours| matches_rule(r, ours)))
                || self
                    .rules
                    .iter()
                    .filter(|r| r.header.family == family(v6))
                    .any(|r| !active.iter().any(|row| matches_rule(row, r)))
            {
                return Err(ErrorKind::AddrInUse.into());
            }
            for row in routes(v6)? {
                if row.header.protocol != TAG
                    || row.header.kind != RouteType::Unicast
                    || !row.attributes.contains(&Attr::Oif(self.index))
                {
                    return Err(ErrorKind::AddrInUse.into());
                }
                let addr = row
                    .attributes
                    .iter()
                    .find_map(|a| match a {
                        Attr::Destination(RouteAddress::Inet(x)) => Some(IpAddr::V4(*x)),
                        Attr::Destination(RouteAddress::Inet6(x)) => Some(IpAddr::V6(*x)),
                        _ => None,
                    })
                    .ok_or(ErrorKind::InvalidData)?;
                let n = IpNet::new(addr, row.header.destination_prefix_length)
                    .map_err(io::Error::other)?;
                if !found.insert(n) {
                    return Err(ErrorKind::InvalidData.into());
                }
            }
        }
        if found != self.installed {
            return Err(ErrorKind::NotFound.into());
        }
        Ok(())
    }
}
impl Drop for Interface {
    fn drop(&mut self) {
        // Remove capture rules first. Stopping the application also closes
        // the last copy of the nonpersistent device and its address rows.
        let captures = |r: &&RuleMessage| r.attributes.contains(&Field::Priority(CAPTURE_PRIORITY));
        for row in self.rules.iter().rev().filter(captures) {
            let _ = exchange(Message::DelRule(row.clone()), NLM_F_ACK);
        }
        for net in &self.installed {
            let _ = exchange(Message::DelRoute(route(self.index, *net)), NLM_F_ACK);
        }
        for row in self.rules.iter().rev().filter(|r| !captures(r)) {
            let _ = exchange(Message::DelRule(row.clone()), NLM_F_ACK);
        }
    }
}

#[test]
fn rule_ownership_requires_protocol_priority_and_matching_selector() {
    for addr in ["192.0.2.1", "2001:db8::1"] {
        let ip: IpAddr = addr.parse().unwrap();
        let v6 = ip.is_ipv6();
        for mut item in [
            rule(v6, None, CAPTURE_PRIORITY),
            rule(v6, Some(ip), SOURCE_PRIORITY),
            rule(v6, Some(ip), SOURCE_PRIORITY + 1),
            output_rule(v6, "eth0", SOURCE_PRIORITY),
            output_rule(v6, "eth0", SOURCE_PRIORITY + 1),
        ] {
            assert!(owned(&item, v6));
            assert!(conflict(&item));
            item.attributes.push(Field::SuppressPrefixLen(u32::MAX));
            if item.attributes.contains(&Field::Table(CAPTURE_TABLE)) {
                item.header.table = 252;
            } else {
                item.attributes
                    .push(Field::Table(u32::from(item.header.table)));
            }
            assert!(owned(&item, v6));
            let mut foreign = item.clone();
            foreign.attributes.push(Field::FwMark(42));
            assert!(!owned(&foreign, v6));
            foreign = item.clone();
            foreign.header.tos = 8;
            assert!(!owned(&foreign, v6));
            item.attributes.retain(|a| a != &Field::Protocol(TAG));
            assert!(!owned(&item, v6));
        }
    }
}
