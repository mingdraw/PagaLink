//! Read-only route discovery and ordinary-user source address selection.
//! The system service owns policy changes. No SO_BINDTODEVICE or SO_MARK.
use crate::{DefaultRoute, choose, physical};
use netlink_packet_core::{
    NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::{
    AddressFamily, RouteNetlinkMessage as Message,
    route::{RouteAddress, RouteAttribute, RouteMessage, RouteType},
    rule::{RuleAction, RuleAttribute, RuleMessage},
};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use std::{
    io::{self, ErrorKind},
    net::IpAddr,
    num::NonZeroU32,
    time::Duration,
};

pub const SOURCE_PRIORITY: u32 = 10010;
pub const CAPTURE_PRIORITY: u32 = 10012;
pub const CAPTURE_TABLE: u32 = 19819;
pub const RULE_TAG: netlink_packet_route::route::RouteProtocol =
    netlink_packet_route::route::RouteProtocol::Other(197);

pub fn family(v6: bool) -> AddressFamily {
    if v6 {
        AddressFamily::Inet6
    } else {
        AddressFamily::Inet
    }
}

/// The connected socket is dedicated to one request. Check the sender and
/// multipart sequence, including interrupted dumps and negative ACKs.
pub fn exchange(request: Message, flags: u16) -> io::Result<Vec<Message>> {
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    socket.bind_auto()?;
    socket.connect(&SocketAddr::new(0, 0))?;
    socket2::SockRef::from(&socket).set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut message = NetlinkMessage::from(request);
    message.header.flags = NLM_F_REQUEST | flags;
    message.header.sequence_number = 1;
    message.finalize();
    let mut bytes = vec![0; message.buffer_len()];
    message.serialize(&mut bytes);
    if socket.send(&bytes, 0)? != bytes.len() {
        return Err(ErrorKind::WriteZero.into());
    }
    let mut results = Vec::new();
    let mut buf = vec![0u8; 65536];
    loop {
        let (n, sender) = socket.recv_from(&mut &mut buf[..], 0)?;
        if sender.port_number() != 0 || n == 0 || n >= buf.len() {
            return Err(ErrorKind::InvalidData.into());
        }
        let mut offset = 0;
        while offset < n {
            let reply = NetlinkMessage::<Message>::deserialize(&buf[offset..n])
                .map_err(io::Error::other)?;
            let size = reply.header.length as usize;
            if reply.header.sequence_number != 1
                || size < 16
                || size > n - offset
                || reply.header.flags & NLM_F_DUMP_INTR != 0
            {
                return Err(ErrorKind::InvalidData.into());
            }
            match reply.payload {
                NetlinkPayload::Done(done) if done.code == 0 => return Ok(results),
                NetlinkPayload::Error(err) => {
                    return match err.code {
                        Some(code) => Err(io::Error::from_raw_os_error(-code.get())),
                        None => Ok(results),
                    };
                }
                NetlinkPayload::InnerMessage(item) if results.len() < 65536 => results.push(item),
                _ => return Err(ErrorKind::InvalidData.into()),
            }
            offset += size.next_multiple_of(4);
        }
    }
}

pub fn default_route(v6: bool) -> io::Result<DefaultRoute> {
    let links = if_addrs::get_if_addrs()?;
    let mut req = RouteMessage::default();
    req.header.address_family = family(v6);
    let routes = exchange(Message::GetRoute(req), NLM_F_DUMP)?;
    choose(
        routes.into_iter().filter_map(|msg| {
            let Message::NewRoute(route) = msg else {
                return None;
            };
            let h = route.header;
            if h.address_family != family(v6)
                || h.destination_prefix_length != 0
                || h.source_prefix_length != 0
                || h.kind != RouteType::Unicast
                || h.table != 254
            {
                return None;
            }
            let (mut interface, mut gateway, mut metric) = (None, None, 0);
            for attr in route.attributes {
                match attr {
                    RouteAttribute::Oif(i) => interface = NonZeroU32::new(i),
                    RouteAttribute::Gateway(RouteAddress::Inet(a)) => gateway = Some(a.into()),
                    RouteAttribute::Gateway(RouteAddress::Inet6(a)) => gateway = Some(a.into()),
                    RouteAttribute::Priority(m) => metric = m,
                    RouteAttribute::Table(t) if t != 254 => return None,
                    _ => (),
                }
            }
            Some(DefaultRoute {
                interface: interface?,
                gateway,
                metric,
            })
        }),
        |i| {
            links
                .iter()
                .any(|l| l.index == Some(i.get()) && l.ip().is_ipv6() == v6 && physical(l))
        },
    )
}

pub fn sources() -> io::Result<Vec<(NonZeroU32, IpAddr)>> {
    let mut ips: Vec<_> = if_addrs::get_if_addrs()?
        .iter()
        .filter(|l| physical(l))
        .filter_map(|link| {
            let ip = link.ip();
            if ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_loopback()
                || matches!(ip, IpAddr::V4(a) if a.is_link_local() || a.octets()[..2] == [198,19])
                || matches!(ip, IpAddr::V6(a) if a.is_unicast_link_local())
            {
                return None;
            }
            Some((NonZeroU32::new(link.index?)?, ip))
        })
        .collect();
    ips.sort_unstable();
    ips.dedup();
    Ok(ips)
}

pub fn rules(v6: bool) -> io::Result<Vec<RuleMessage>> {
    let mut query = RuleMessage::default();
    query.header.family = family(v6);
    Ok(exchange(Message::GetRule(query), NLM_F_DUMP)?
        .into_iter()
        .filter_map(|m| match m {
            Message::NewRule(rule) if rule.header.family == family(v6) => Some(rule),
            _ => None,
        })
        .collect())
}

/// Reconstruct only the selectors the helper owns. The kernel additionally
/// reports FRA_TABLE and the default, disabled prefix suppression on dumps.
pub fn matches_rule(row: &RuleMessage, expected: &RuleMessage) -> bool {
    use netlink_packet_route::rule::RuleFlags;
    let detached = row.header.flags == RuleFlags::OifDetached
        && expected
            .attributes
            .iter()
            .any(|a| matches!(a, RuleAttribute::Oifname(_)));
    let table = u32::from(expected.header.table);
    row.header.family == expected.header.family
        && row.header.action == expected.header.action
        && row.header.src_len == expected.header.src_len
        && row.header.dst_len == 0
        && row.header.tos == 0
        && (row.header.flags.is_empty() || detached)
        && (row.header.table == expected.header.table
            || (row.header.table == 252
                && expected
                    .attributes
                    .contains(&RuleAttribute::Table(CAPTURE_TABLE))))
        && expected
            .attributes
            .iter()
            .all(|a| row.attributes.contains(a))
        && row.attributes.iter().all(|a| {
            expected.attributes.contains(a)
                || *a == RuleAttribute::SuppressPrefixLen(u32::MAX)
                || *a == RuleAttribute::Table(table)
        })
}

pub fn guard_rule(v6: bool, selector: RuleAttribute, priority: u32) -> RuleMessage {
    let mut row = RuleMessage::default();
    row.header.family = family(v6);
    if matches!(selector, RuleAttribute::Source(_)) {
        row.header.src_len = if v6 { 128 } else { 32 };
    }
    if priority == SOURCE_PRIORITY {
        row.header.table = 254;
        row.header.action = RuleAction::ToTable;
    } else {
        row.header.action = RuleAction::Unreachable;
    }
    row.attributes = vec![
        RuleAttribute::Priority(priority),
        RuleAttribute::Protocol(RULE_TAG),
        selector,
    ];
    row
}

fn protected(v6: bool, selector: RuleAttribute, rules: &[RuleMessage]) -> bool {
    [SOURCE_PRIORITY, SOURCE_PRIORITY + 1]
        .into_iter()
        .all(|priority| {
            let expected = guard_rule(v6, selector.clone(), priority);
            rules
                .iter()
                .any(|r| r.header.flags.is_empty() && matches_rule(r, &expected))
        })
}

pub fn bind_interface(socket: &socket2::Socket, v6: bool, index: NonZeroU32) -> io::Result<()> {
    socket.bind(&std::net::SocketAddr::new(source(v6, index)?, 0).into())
}

pub fn source(v6: bool, index: NonZeroU32) -> io::Result<IpAddr> {
    let ip = sources()?
        .into_iter()
        .find(|(i, ip)| *i == index && ip.is_ipv6() == v6)
        .ok_or(ErrorKind::NetworkUnreachable)?
        .1;
    if crate::tunnel_active()? && !protected(v6, RuleAttribute::Source(ip), &rules(v6)?) {
        return Err(ErrorKind::NetworkUnreachable.into());
    }
    Ok(ip)
}

pub fn physical_name(index: NonZeroU32) -> io::Result<String> {
    if_addrs::get_if_addrs()?
        .into_iter()
        .find(|iface| iface.index == Some(index.get()) && physical(iface))
        .map(|iface| iface.name)
        .ok_or_else(|| ErrorKind::NetworkUnreachable.into())
}

/// Go ListenPacket, netcheck and other UDP listeners perform their own bind.
/// Pin their unicast output instead of binding their local endpoint twice.
/// The service installs matching main/unreachable rules for the output device.
#[allow(unsafe_code)]
pub fn pin_datagram(socket: &socket2::Socket, v6: bool, index: NonZeroU32) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let name = physical_name(index)?;
    if crate::tunnel_active()? && !protected(v6, RuleAttribute::Oifname(name), &rules(v6)?) {
        return Err(ErrorKind::NetworkUnreachable.into());
    }
    let (level, key) = if v6 {
        (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_IF)
    } else {
        (libc::IPPROTO_IP, libc::IP_UNICAST_IF)
    };
    // SAFETY: a live borrowed socket and a network-byte-order interface index.
    // Unlike Windows, Linux uses network byte order for both address families.
    let value = index.get().to_be();
    if unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            key,
            (&value as *const u32).cast(),
            size_of::<u32>() as _,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn resolved_link(
    bus: &zbus::blocking::Connection,
    index: i32,
) -> io::Result<zbus::blocking::Proxy<'_>> {
    let manager = zbus::blocking::Proxy::new(
        bus,
        "org.freedesktop.resolve1",
        "/org/freedesktop/resolve1",
        "org.freedesktop.resolve1.Manager",
    )
    .map_err(io::Error::other)?;
    let path: zbus::zvariant::OwnedObjectPath = manager
        .call("GetLink", &(index,))
        .map_err(io::Error::other)?;
    zbus::blocking::Proxy::new(
        bus,
        "org.freedesktop.resolve1",
        path,
        "org.freedesktop.resolve1.Link",
    )
    .map_err(io::Error::other)
}

/// Only query the physical link through resolve1. Never read a mixed list
/// from resolv.conf, and never use the tunnel's scoped resolver as upstream.
pub fn dns_servers(index: NonZeroU32) -> io::Result<Vec<IpAddr>> {
    let bus = zbus::blocking::Connection::system().map_err(io::Error::other)?;
    let link = resolved_link(&bus, index.get().try_into().map_err(io::Error::other)?)?;
    let addresses: Vec<(i32, Vec<u8>)> = link.get_property("DNS").map_err(io::Error::other)?;
    Ok(addresses
        .into_iter()
        .filter_map(|(family, bytes)| match family {
            2 => Some(IpAddr::from(<[u8; 4]>::try_from(bytes).ok()?)),
            10 => Some(IpAddr::from(<[u8; 16]>::try_from(bytes).ok()?)),
            _ => None,
        })
        .filter(|ip| {
            !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_unspecified()
                && !matches!(ip.to_canonical(),IpAddr::V4(a) if a.octets()[..2] == [198,19])
        })
        .collect())
}
