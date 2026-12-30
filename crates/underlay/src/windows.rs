//! Keep the Windows IP Helper and synchronous DNS calls in this boundary.
use crate::{DefaultRoute, choose};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
    os::windows::io::AsRawSocket,
};
use windows_sys::Win32::NetworkManagement::{
    Dns::{
        DNS_QUERY_BYPASS_CACHE, DNS_QUERY_NO_MULTICAST, DNS_QUERY_NO_NETBT, DNS_QUERY_REQUEST,
        DNS_QUERY_REQUEST_VERSION1, DNS_QUERY_RESULT, DNS_QUERY_RESULTS_VERSION1,
        DNS_QUERY_TREAT_AS_FQDN, DNS_TYPE_A, DNS_TYPE_AAAA, DnsFree, DnsFreeRecordList, DnsQueryEx,
        DnsSectionAnswer,
    },
    IpHelper::{
        FreeMibTable, GetIfEntry2, GetIpForwardTable2, GetIpInterfaceEntry, MIB_IF_ROW2,
        MIB_IPINTERFACE_ROW,
    },
    Ndis::IfOperStatusUp,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET_ERROR,
    WSAGetLastError, setsockopt,
};

pub fn default_route(v6: bool) -> io::Result<DefaultRoute> {
    let family = if v6 { AF_INET6 } else { AF_INET };
    let mut table = std::ptr::null_mut();
    // SAFETY: IP Helper allocates a table for this family, freed below after
    // the last read. The returned DefaultRoute contains only copied values.
    let result = unsafe { GetIpForwardTable2(family, &mut table) };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    if table.is_null() {
        return Err(io::ErrorKind::NetworkUnreachable.into());
    }
    // SAFETY: NumEntries is the documented length of the variable array.
    let rows = unsafe {
        std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
    };
    let selected = choose(
        rows.iter().filter_map(|row| {
            if row.DestinationPrefix.PrefixLength != 0 || row.Loopback || row.ValidLifetime == 0 {
                return None;
            }
            let interface = NonZeroU32::new(row.InterfaceIndex)?;
            let mut link = MIB_IPINTERFACE_ROW {
                Family: family,
                InterfaceIndex: interface.get(),
                ..Default::default()
            };
            // SAFETY: the caller-owned row is valid and has both lookup keys.
            if unsafe { GetIpInterfaceEntry(&mut link) } != 0 || !link.Connected {
                return None;
            }
            // SAFETY: check the address family before accessing either union field.
            let gateway = unsafe {
                match row.NextHop.si_family {
                    AF_INET => IpAddr::from(row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()),
                    AF_INET6 => IpAddr::from(row.NextHop.Ipv6.sin6_addr.u.Byte),
                    _ => return None,
                }
            };
            Some(DefaultRoute {
                interface,
                gateway: (!gateway.is_unspecified()).then_some(gateway),
                metric: row.Metric.saturating_add(link.Metric),
            })
        }),
        physical_index,
    );
    // SAFETY: this is the original pointer returned by GetIpForwardTable2.
    unsafe { FreeMibTable(table.cast()) };
    selected
}

pub fn bind_interface(socket: &socket2::Socket, v6: bool, index: NonZeroU32) -> io::Result<()> {
    if !physical_index(index) {
        return Err(io::ErrorKind::NetworkUnreachable.into());
    }
    let (level, option, value) = if v6 {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, index.get())
    } else {
        (IPPROTO_IP, IP_UNICAST_IF, index.get().to_be())
    };
    // SAFETY: the socket stays borrowed and the DWORD lives across setsockopt.
    let result = unsafe {
        setsockopt(
            socket.as_raw_socket() as _,
            level,
            option,
            (&value as *const u32).cast(),
            std::mem::size_of::<u32>() as i32,
        )
    };
    if result == SOCKET_ERROR {
        // SAFETY: thread-local error from the immediately preceding Winsock call.
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}

pub fn dns_servers(index: NonZeroU32) -> io::Result<Vec<IpAddr>> {
    use windows_sys::Win32::{
        Foundation::ERROR_BUFFER_OVERFLOW,
        NetworkManagement::IpHelper::{GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH},
        Networking::WinSock::{AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6},
    };
    if !physical_index(index) {
        return Err(io::ErrorKind::NetworkUnreachable.into());
    }
    let mut size = 16384;
    for _ in 0..3 {
        if size > 4 * 1024 * 1024 {
            break;
        }
        let mut arena = vec![0u64; (size as usize).div_ceil(8)];
        let mut adapter = arena.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: the API writes a linked list into the aligned byte arena.
        // It stays live and is never reallocated during the traversal.
        let code = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                0,
                std::ptr::null(),
                adapter,
                &mut size,
            )
        };
        if code == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        let mut addresses = Vec::new();
        // SAFETY: follow only OS-returned pointers, checking the family and
        // size before reading the address as SOCKADDR_IN or SOCKADDR_IN6.
        unsafe {
            while !adapter.is_null() {
                let entry = &*adapter;
                adapter = entry.Next;
                if entry.Anonymous1.Anonymous.IfIndex != index.get()
                    && entry.Ipv6IfIndex != index.get()
                {
                    continue;
                }
                let mut dns = entry.FirstDnsServerAddress;
                while !dns.is_null() && addresses.len() < 32 {
                    let item = &*dns;
                    dns = item.Next;
                    let ptr = item.Address.lpSockaddr;
                    let len = item.Address.iSockaddrLength;
                    if ptr.is_null() || len < 2 {
                        continue;
                    }
                    match (*ptr).sa_family {
                        AF_INET if len as usize >= std::mem::size_of::<SOCKADDR_IN>() => addresses
                            .push(IpAddr::from(
                                (*ptr.cast::<SOCKADDR_IN>())
                                    .sin_addr
                                    .S_un
                                    .S_addr
                                    .to_ne_bytes(),
                            )),
                        AF_INET6 if len as usize >= std::mem::size_of::<SOCKADDR_IN6>() => {
                            addresses
                                .push(IpAddr::from((*ptr.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte))
                        }
                        _ => (),
                    }
                }
            }
        }
        return Ok(addresses);
    }
    Err(io::ErrorKind::InvalidData.into())
}

/// MIB_IF_ROW2 identifies hardware independently of editable adapter names.
pub fn physical_index(index: NonZeroU32) -> bool {
    let mut row = MIB_IF_ROW2 {
        InterfaceIndex: index.get(),
        ..Default::default()
    };
    // SAFETY: GetIfEntry2 initializes a caller-owned row for the supplied index.
    let status = unsafe { GetIfEntry2(&mut row) };
    status == 0 && row.OperStatus == IfOperStatusUp
        && row.InterfaceAndOperStatusFlags._bitfield & 1 != 0 // HardwareInterface
        && !matches!(row.Type, 23 | 24 | 53 | 131) // PPP, loopback, virtual, tunnel
}

/// Query only the selected physical link. Do not use a cached answer supplied
/// by an unrelated VPN, or fall back to multi-interface name resolution.
pub fn resolve_on(host: &str, port: u16, index: NonZeroU32) -> io::Result<Vec<SocketAddr>> {
    if !physical_index(index) || host.contains('\0') || host.is_empty() {
        return Err(io::ErrorKind::NetworkUnreachable.into());
    }
    let name: Vec<_> = host.encode_utf16().chain([0]).collect();
    let mut addresses = Vec::new();
    for kind in [DNS_TYPE_A, DNS_TYPE_AAAA] {
        let request = DNS_QUERY_REQUEST {
            Version: DNS_QUERY_REQUEST_VERSION1,
            QueryName: name.as_ptr(),
            QueryType: kind,
            QueryOptions: u64::from(
                DNS_QUERY_BYPASS_CACHE
                    | DNS_QUERY_NO_MULTICAST
                    | DNS_QUERY_NO_NETBT
                    | DNS_QUERY_TREAT_AS_FQDN,
            ),
            InterfaceIndex: index.get(),
            ..Default::default()
        };
        let mut result = DNS_QUERY_RESULT {
            Version: DNS_QUERY_RESULTS_VERSION1,
            ..Default::default()
        };
        // SAFETY: no callback means a synchronous operation. The name, request
        // and result live until it returns. The DNS API owns the linked list.
        let code = unsafe { DnsQueryEx(&request, &mut result, std::ptr::null_mut()) };
        if code != 0 || result.pQueryRecords.is_null() {
            continue;
        }
        // SAFETY: the list remains valid until DnsFree. Access only the
        // address union member corresponding to the record type and size.
        unsafe {
            let mut row = result.pQueryRecords;
            while !row.is_null() && addresses.len() < 32 {
                let item = &*row;
                row = item.pNext;
                if item.Flags.DW & 3 != DnsSectionAnswer as u32 || item.wType != kind {
                    continue;
                }
                let ip = match (item.wType, item.wDataLength) {
                    (DNS_TYPE_A, 4) => IpAddr::from(item.Data.A.IpAddress.to_ne_bytes()),
                    (DNS_TYPE_AAAA, 16) => IpAddr::from(item.Data.AAAA.Ip6Address.IP6Byte),
                    _ => continue,
                };
                if !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !ip.is_loopback()
                    && ip.to_canonical() == ip
                    && !matches!(ip, IpAddr::V4(v4) if v4.octets()[..2] == [198,19])
                {
                    addresses.push(SocketAddr::new(ip, port));
                }
            }
            DnsFree(result.pQueryRecords.cast(), DnsFreeRecordList);
        }
    }
    if addresses.is_empty() {
        return Err(io::ErrorKind::NotFound.into());
    }
    Ok(addresses)
}
