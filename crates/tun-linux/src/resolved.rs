//! Only a working systemd-resolved stub with link-scoped DNS is supported.
//! Never edit resolv.conf, global DNS, or another link's settings.
use pagalink_tun_protocol::RESOLVER;
use std::io::{self, ErrorKind};
use zbus::blocking::{Connection, Proxy};

const NAME: &str = "org.freedesktop.resolve1";
const ROOT: &str = "/org/freedesktop/resolve1";
const MANAGER: &str = "org.freedesktop.resolve1.Manager";

fn stub(text: &str) -> bool {
    let mut servers = text
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_ascii_whitespace();
            (parts.next() == Some("nameserver")).then(|| parts.next().unwrap_or_default())
        })
        .peekable();
    servers.peek().is_some() && servers.all(|s| s == "127.0.0.53")
}
fn supported() -> io::Result<()> {
    let text = std::fs::read_to_string("/etc/resolv.conf")?;
    if !stub(&text) {
        return Err(ErrorKind::Unsupported.into());
    }
    Ok(())
}
fn conflict(domain: &str, other: &str) -> bool {
    let other = other.trim_end_matches('.').to_ascii_lowercase();
    domain == "." || domain == other || other.strip_suffix(domain).is_some_and(|p| p.ends_with('.'))
}
fn servers() -> Vec<(i32, Vec<u8>)> {
    vec![(2, RESOLVER.octets().to_vec())]
}

pub struct Resolver {
    bus: Connection,
    index: i32,
    configured: bool,
}
impl Resolver {
    pub fn new() -> io::Result<Self> {
        supported()?;
        let bus = Connection::system().map_err(io::Error::other)?;
        let this = Self {
            bus,
            index: 0,
            configured: false,
        };
        this.domains()?;
        Ok(this)
    }
    fn manager(&self) -> io::Result<Proxy<'_>> {
        Proxy::new(&self.bus, NAME, ROOT, MANAGER).map_err(io::Error::other)
    }
    fn domains(&self) -> io::Result<Vec<(i32, String, bool)>> {
        self.manager()?
            .get_property("Domains")
            .map_err(io::Error::other)
    }
    fn exclusive(&self, domains: &[String]) -> io::Result<()> {
        if self.domains()?.iter().any(|(index, other, _)| {
            *index != self.index && domains.iter().any(|d| conflict(d, other))
        }) {
            return Err(ErrorKind::AddrInUse.into());
        }
        Ok(())
    }
    fn revert(&mut self) -> io::Result<()> {
        if self.configured {
            self.manager()?
                .call::<_, _, ()>("RevertLink", &(self.index,))
                .map_err(io::Error::other)?;
            self.configured = false;
        }
        Ok(())
    }
    pub fn apply(&mut self, index: u32, domains: &[String]) -> io::Result<()> {
        supported()?;
        self.index = i32::try_from(index).map_err(io::Error::other)?;
        if domains.is_empty() {
            return self.revert();
        }
        self.exclusive(domains)?;
        self.configured = true;
        let mgr = self.manager()?;
        let names: Vec<_> = domains.iter().map(|d| (d.as_str(), true)).collect();
        mgr.call::<_, _, ()>("SetLinkDefaultRoute", &(self.index, false))
            .map_err(io::Error::other)?;
        mgr.call::<_, _, ()>("SetLinkDNS", &(self.index, servers()))
            .map_err(io::Error::other)?;
        mgr.call::<_, _, ()>("SetLinkDomains", &(self.index, names))
            .map_err(io::Error::other)?;
        self.check(domains)
    }
    pub fn check(&self, domains: &[String]) -> io::Result<()> {
        supported()?;
        if domains.is_empty() && !self.configured {
            return Ok(());
        }
        self.exclusive(domains)?;
        let link = pagalink_underlay::linux::resolved_link(&self.bus, self.index)?;
        let actual: Vec<(String, bool)> = link.get_property("Domains").map_err(io::Error::other)?;
        let addresses: Vec<(i32, Vec<u8>)> = link.get_property("DNS").map_err(io::Error::other)?;
        let default: bool = link
            .get_property("DefaultRoute")
            .map_err(io::Error::other)?;
        if default
            || addresses != servers()
            || actual.len() != domains.len()
            || !domains
                .iter()
                .all(|d| actual.iter().any(|(name, route)| *route && name == d))
        {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(())
    }
}
impl Drop for Resolver {
    fn drop(&mut self) {
        let _ = self.revert();
    }
}

#[test]
fn only_a_local_stub_without_foreign_nameservers_supports_scoped_dns() {
    assert!(stub("# local\n nameserver 127.0.0.53\nsearch example.test"));
    assert!(!stub("nameserver 127.0.0.53\nnameserver 192.0.2.1"));
    assert!(!stub("# nameserver 127.0.0.53"));
    assert!(conflict("corp.test", "sub.corp.test."));
    assert!(!conflict("corp.test", "othercorp.test"));
    assert!(!conflict("corp.test", "."));
    assert!(conflict(".", "test"));
}
