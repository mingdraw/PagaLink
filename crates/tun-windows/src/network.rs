//! Service-owned Wintun addresses, temporary IP Helper rows and local NRPT.
//! Never write group policy or delete a foreign route or resolver key.
use ipnet::IpNet;
use pagalink_tun_protocol::{ADDRESS, ADDRESS6, MTU, Plan, RESOLVER, Reply};
use std::{
    collections::BTreeSet,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::{Duration, Instant},
};
use windows_sys::Win32::{NetworkManagement::IpHelper::*, Networking::WinSock::*};
use winreg::{
    RegKey,
    enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE},
};

const NRPT: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
const GROUP_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
const MARKER: u128 = 0x50414741_4c4e_4b56_0000_000000000000;

#[link(name = "dnsapi")]
unsafe extern "system" {
    fn DnsFlushResolverCache() -> i32;
}
fn flush() -> io::Result<()> {
    // SAFETY: DNSAPI takes no arguments and returns a BOOL.
    if unsafe { DnsFlushResolverCache() } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
fn ours(name: &str) -> bool {
    name.len() == 38
        && name.starts_with('{')
        && name.ends_with('}')
        && uuid::Uuid::parse_str(name).is_ok_and(|id| id.as_u128() >> 64 == MARKER >> 64)
}
pub fn cleanup_dns() -> io::Result<()> {
    let key = match RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(NRPT, KEY_READ | KEY_WRITE)
    {
        Ok(k) => k,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let keys = key.enum_keys().collect::<io::Result<Vec<_>>>()?;
    let mut removed = false;
    for name in keys.into_iter().filter(|n| ours(n)) {
        key.delete_subkey(name)?;
        removed = true;
    }
    if removed {
        flush()?;
    }
    Ok(())
}

fn dns_available() -> io::Result<()> {
    // Enterprise policy takes precedence over local rules. Do not try to
    // circumvent or overwrite it if the local rules cannot be relied upon.
    match RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(GROUP_POLICY) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(k) if k.enum_keys().next().is_none() => Ok(()),
        _ => Err(io::ErrorKind::PermissionDenied.into()),
    }
}
fn namespaces(domains: &[String]) -> Vec<Vec<String>> {
    let mut result = Vec::new();
    let mut part = Vec::new();
    let mut chars = 0;
    for value in domains {
        if chars + value.len() + 1 > 8000 || part.len() >= 50 {
            result.push(std::mem::take(&mut part));
            chars = 0;
        }
        chars += value.len() + 1;
        part.push(value.clone());
    }
    if !part.is_empty() {
        result.push(part);
    }
    result
}

fn overlaps(namespace: &str, domain: &str) -> bool {
    let actual = namespace.trim_matches('.').to_ascii_lowercase();
    let other = domain.trim_matches('.');
    actual.is_empty()
        || other.is_empty()
        || actual == other
        || actual
            .strip_suffix(other)
            .is_some_and(|prefix| prefix.ends_with('.'))
        || other
            .strip_suffix(&actual)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn avoid_conflicts(
    root: &RegKey,
    domains: impl Iterator<Item = impl AsRef<str>>,
) -> io::Result<()> {
    let domains = domains.collect::<Vec<_>>();
    for key in root.enum_keys() {
        let key = key?;
        if ours(&key) {
            continue;
        }
        let names: Vec<String> = root.open_subkey(key)?.get_value("Name")?;
        if names
            .iter()
            .any(|n| domains.iter().any(|d| overlaps(n, d.as_ref())))
        {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
    }
    Ok(())
}

fn effective_dns() -> io::Result<()> {
    use std::process::Stdio;
    let mut child = crate::service::powershell()?
        .arg(include_str!("../../../packaging/windows/check-nrpt.ps1"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let until = Instant::now() + Duration::from_secs(7);
    while Instant::now() < until {
        if let Some(exit) = child.try_wait()? {
            return if exit.success() {
                Ok(())
            } else {
                Err(io::ErrorKind::InvalidData.into())
            };
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    let _ = child.kill();
    let _ = child.wait();
    Err(io::ErrorKind::TimedOut.into())
}

#[derive(Default)]
struct Rules {
    entries: Vec<(String, Vec<String>)>,
    verified: Option<Instant>,
}
impl Rules {
    fn install(&mut self, domains: &[String]) -> io::Result<()> {
        if !domains.is_empty() {
            dns_available()?;
        }
        let next = namespaces(domains);
        if next.iter().eq(self.entries.iter().map(|(_, names)| names)) && self.check().is_ok() {
            return Ok(());
        }
        let (root, _) = RegKey::predef(HKEY_LOCAL_MACHINE).create_subkey(NRPT)?;
        if !domains.is_empty() {
            avoid_conflicts(&root, domains.iter())?;
        }
        let mut created = Vec::new();
        for names in next {
            let id =
                uuid::Uuid::from_u128(MARKER | (uuid::Uuid::new_v4().as_u128() & u64::MAX as u128));
            let name = id.braced().to_string();
            let (entry, _) = root.create_subkey(&name)?;
            entry.set_value("Version", &2u32)?;
            entry.set_value("DisplayName", &"PagaLink")?;
            entry.set_value("Name", &names)?;
            entry.set_value("GenericDNSServers", &RESOLVER.to_string())?;
            entry.set_value("ConfigOptions", &8u32)?;
            created.push((name, names));
        }
        for (key, _) in self.entries.drain(..) {
            match root.delete_subkey(key) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => (),
            }
        }
        self.entries = created;
        self.verified = None;
        flush()?;
        self.check()
    }
    fn check(&mut self) -> io::Result<()> {
        if self.entries.is_empty() {
            return Ok(());
        }
        dns_available()?;
        let root = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(NRPT)?;
        avoid_conflicts(&root, self.entries.iter().flat_map(|(_, n)| n))?;
        for (key, names) in &self.entries {
            let entry = root.open_subkey(key)?;
            if entry.get_value::<Vec<String>, _>("Name")? != *names
                || entry.get_value::<u32, _>("Version")? != 2
                || entry.get_value::<u32, _>("ConfigOptions")? != 8
                || entry.get_value::<String, _>("GenericDNSServers")? != RESOLVER.to_string()
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        if self
            .verified
            .is_none_or(|at| at.elapsed() >= Duration::from_secs(30))
        {
            effective_dns()?;
            self.verified = Some(Instant::now());
        }
        Ok(())
    }
}

fn address(ip: IpAddr) -> SOCKADDR_INET {
    match ip {
        IpAddr::V4(ip) => {
            let mut addr = SOCKADDR_IN {
                sin_family: AF_INET,
                ..Default::default()
            };
            addr.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
            SOCKADDR_INET { Ipv4: addr }
        }
        IpAddr::V6(ip) => {
            let mut addr = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                ..Default::default()
            };
            addr.sin6_addr.u.Byte = ip.octets();
            SOCKADDR_INET { Ipv6: addr }
        }
    }
}
fn success(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}
fn set_address(index: u32, ip: IpAddr) -> io::Result<()> {
    // SAFETY: all IP Helper rows are initialized before their specific keys.
    unsafe {
        let mut link = MIB_IPINTERFACE_ROW::default();
        InitializeIpInterfaceEntry(&mut link);
        link.Family = if ip.is_ipv4() { AF_INET } else { AF_INET6 };
        link.InterfaceIndex = index;
        success(GetIpInterfaceEntry(&mut link))?;
        link.NlMtu = MTU as u32;
        link.UseAutomaticMetric = false;
        link.Metric = 1;
        link.DadTransmits = 0;
        link.SitePrefixLength = 0;
        success(SetIpInterfaceEntry(&mut link))?;
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        InitializeUnicastIpAddressEntry(&mut row);
        row.InterfaceIndex = index;
        row.Address = address(ip);
        row.OnLinkPrefixLength = if ip.is_ipv4() { 32 } else { 128 };
        row.DadState = IpDadStatePreferred;
        success(CreateUnicastIpAddressEntry(&row))
    }
}
fn route(index: u32, net: IpNet) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    // SAFETY: initialize defaults before setting valid network prefix and next hop.
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceIndex = index;
    row.DestinationPrefix.Prefix = address(net.network());
    row.DestinationPrefix.PrefixLength = net.prefix_len();
    row.NextHop = address(if net.addr().is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    });
    row.Metric = 0;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row
}

pub struct Network {
    index: u32,
    routes: BTreeSet<IpNet>,
    dns: Rules,
    plan: Option<Plan>,
    ipv6: bool,
}
/// A foreign, equally or more specific live route can win even though every
/// row that we inserted is still present. Treat a tie as a conflict as well.
fn exclusive(index: u32, routes: &BTreeSet<IpNet>) -> bool {
    let mut table = std::ptr::null_mut();
    // SAFETY: use IP Helper's family-tagged table only until FreeMibTable.
    unsafe {
        if GetIpForwardTable2(AF_UNSPEC, &mut table) != 0 || table.is_null() {
            return false;
        }
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let conflict = rows.iter().any(|row| {
            if row.InterfaceIndex == index
                || row.ValidLifetime == 0
                || row.DestinationPrefix.PrefixLength == 0
            {
                return false;
            }
            let addr = row.DestinationPrefix.Prefix;
            let ip = match addr.si_family {
                AF_INET => IpAddr::from(addr.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()),
                AF_INET6 => IpAddr::from(addr.Ipv6.sin6_addr.u.Byte),
                _ => return false,
            };
            (1..=row.DestinationPrefix.PrefixLength)
                .any(|prefix| IpNet::new(ip, prefix).is_ok_and(|net| routes.contains(&net.trunc())))
        });
        FreeMibTable(table.cast());
        !conflict
    }
}
impl Network {
    pub fn new(index: u32) -> io::Result<Self> {
        if index == 0 || pagalink_underlay::tunnel_active()? {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        set_address(index, ADDRESS.into())?;
        let ipv6 = set_address(index, ADDRESS6.parse().unwrap()).is_ok();
        Ok(Self {
            index,
            ipv6,
            routes: Default::default(),
            dns: Default::default(),
            plan: None,
        })
    }
    fn valid_link(&self, p: &Plan) -> bool {
        [p.v4, p.v6].into_iter().enumerate().all(|(n, i)| {
            i != Some(self.index)
                && match pagalink_underlay::default_route(n == 1) {
                    Ok(r) => Some(r.interface.get()) == i,
                    Err(e) => i.is_none() && e.kind() == io::ErrorKind::NetworkUnreachable,
                }
        })
    }
}
impl pagalink_tun_protocol::Network for Network {
    fn install(&mut self, p: Plan) -> Reply {
        if !self.valid_link(&p) {
            return Reply::NetworkChanged;
        }
        if !self.ipv6 && p.routes.iter().any(|net| net.addr().is_ipv6()) {
            return Reply::RouteConflict;
        }
        let expected = p.routes.iter().copied().collect::<BTreeSet<_>>();
        if !exclusive(self.index, &expected) {
            return Reply::RouteConflict;
        }
        let new = expected
            .difference(&self.routes)
            .copied()
            .collect::<Vec<_>>();
        let old = self
            .routes
            .difference(&expected)
            .copied()
            .collect::<Vec<_>>();
        for n in new {
            // SAFETY: owned interface, validated prefix. Never replace an existing row.
            if unsafe { CreateIpForwardEntry2(&route(self.index, n)) } != 0 {
                return Reply::RouteConflict;
            }
            self.routes.insert(n);
        }
        if self.dns.install(&p.domains).is_err() {
            let _ = cleanup_dns();
            self.dns = Rules::default();
            return Reply::UnsupportedDns;
        }
        for n in old {
            // SAFETY: only delete rows successfully installed by this instance.
            if unsafe { DeleteIpForwardEntry2(&route(self.index, n)) } != 0 {
                return Reply::RouteConflict;
            }
            self.routes.remove(&n);
        }
        self.plan = Some(p);
        self.check()
    }
    fn check(&mut self) -> Reply {
        let Some(p) = &self.plan else {
            return Reply::Invalid;
        };
        if !self.valid_link(p) {
            return Reply::NetworkChanged;
        }
        if !exclusive(self.index, &self.routes) {
            return Reply::RouteConflict;
        }
        for &n in &self.routes {
            let mut row = route(self.index, n);
            // SAFETY: GetIpForwardEntry2 writes into the caller-owned row.
            if unsafe { GetIpForwardEntry2(&mut row) } != 0 || row.InterfaceIndex != self.index {
                return Reply::RouteConflict;
            }
        }
        if self.dns.check().is_err() {
            return Reply::UnsupportedDns;
        }
        Reply::Applied
    }
}
impl Drop for Network {
    fn drop(&mut self) {
        let _ = cleanup_dns();
        for &net in &self.routes {
            // SAFETY: the adapter is still open and owns all these temporary rows.
            unsafe {
                DeleteIpForwardEntry2(&route(self.index, net));
            }
        }
    }
}

#[test]
fn orphan_selector_only_accepts_our_guid_and_limits_multi_sz() {
    assert!(ours("{50414741-4c4e-4b56-8172-123456789abc}"));
    assert!(!ours("{50414741-4c4e-4b57-8172-123456789abc}"));
    assert!(!ours("{50414741-4c4e-4b56-..}"));
    let values = namespaces(&["corp.test".into(), ".sub.test".into(), ".".into()]);
    assert_eq!(values[0], ["corp.test", ".sub.test", "."]);
    assert!(overlaps(".sub.CORP.test", "corp.test"));
    assert!(!overlaps(".othercorp.test", "corp.test"));
    assert!(overlaps(".org.test", "."));
    assert!(
        namespaces(&vec!["test.invalid".into(); 51])
            .iter()
            .all(|part| part.len() <= 50)
    );
}
