//! Keep the Windows IP Helper and synchronous DNS calls in this boundary.
use std::{
    io,
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
};
use windows_sys::Win32::NetworkManagement::{
    Dns::{
        DNS_QUERY_BYPASS_CACHE, DNS_QUERY_NO_MULTICAST, DNS_QUERY_NO_NETBT, DNS_QUERY_REQUEST,
        DNS_QUERY_REQUEST_VERSION1, DNS_QUERY_RESULT, DNS_QUERY_RESULTS_VERSION1,
        DNS_QUERY_TREAT_AS_FQDN, DNS_TYPE_A, DNS_TYPE_AAAA, DnsFree, DnsFreeRecordList, DnsQueryEx,
        DnsSectionAnswer,
    },
    IpHelper::{GetIfEntry2, MIB_IF_ROW2},
    Ndis::IfOperStatusUp,
};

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
