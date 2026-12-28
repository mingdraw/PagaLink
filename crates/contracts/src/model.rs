use crate::{Fault, Result, Uuid};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::Ipv4Addr;
use std::num::NonZeroU16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Protocol {
    ATrust,
    EasyConnect,
    DemoA,
    DemoB,
    FortiClient,
    AnyConnect,
    Tailscale,
    PagaGateway,
}
impl Protocol {
    pub fn label(self) -> &'static str {
        match self {
            Self::ATrust => "aTrust",
            Self::EasyConnect => "EasyConnect",
            Self::FortiClient => "FortiClient",
            Self::AnyConnect => "AnyConnect",
            Self::Tailscale => "Tailscale",
            Self::PagaGateway => "PagaGateway",
            Self::DemoA => "模拟 VPN A",
            Self::DemoB => "模拟 VPN B",
        }
    }
    pub fn is_demo(self) -> bool {
        matches!(self, Self::DemoA | Self::DemoB)
    }
    pub fn uses_group(self) -> bool {
        matches!(self, Self::ATrust | Self::AnyConnect | Self::FortiClient)
    }
    pub fn uses_key(self) -> bool {
        matches!(self, Self::Tailscale | Self::PagaGateway)
    }
    pub fn secret_label(self) -> &'static str {
        match self {
            Self::Tailscale => "预授权密钥",
            Self::PagaGateway => "访问令牌",
            _ => "密码",
        }
    }
}

pub const TAILSCALE_CONTROL: &str = "https://controlplane.tailscale.com";

/// Only non-secret configuration belongs in the profile. Access tokens,
/// registration keys and node private keys use the protected credential path.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionOptions {
    #[default]
    Standard,
    Tailnet {
        headscale: bool,
        accept_routes: bool,
    },
    Relay {
        fingerprint: [u8; 32],
        /// The relay has no login endpoint. Verify a single explicit grant.
        check: Target,
    },
}

pub fn relay_fingerprint(input: &str) -> Result<[u8; 32]> {
    let input = input.trim();
    let input = input
        .get(..7)
        .filter(|v| v.eq_ignore_ascii_case("sha256:"))
        .map_or(input, |_| &input[7..]);
    let hex: String = input.trim().chars().filter(|&c| c != ':').collect();
    if hex.len() != 64 || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(Fault::InvalidProfile);
    }
    let mut digest = [0; 32];
    for (i, byte) in digest.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| Fault::InvalidProfile)?;
    }
    Ok(digest)
}

/// The configured portal is an origin, never a login path or a URL containing
/// credentials. Existing profiles without a scheme keep their HTTPS meaning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}
impl Scheme {
    fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayAddress {
    pub scheme: Scheme,
    pub target: Target,
}
impl GatewayAddress {
    pub fn parse(input: &str) -> Result<Self> {
        let input = input.trim();
        let (scheme, address) = match input.split_once("://") {
            Some((s, a)) if s.eq_ignore_ascii_case("http") => (Scheme::Http, a),
            Some((s, a)) if s.eq_ignore_ascii_case("https") => (Scheme::Https, a),
            Some(_) => return Err(Fault::InvalidGateway),
            None => (Scheme::Https, input),
        };
        let address = address.strip_suffix('/').unwrap_or(address);
        let target = Target::parse(address, Some(scheme.default_port()))
            .map_err(|_| Fault::InvalidGateway)?;
        Ok(Self { scheme, target })
    }
}
impl fmt::Display for GatewayAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.scheme {
            Scheme::Http => "http://",
            Scheme::Https => "https://",
        })?;
        if self.target.port == self.scheme.default_port() {
            f.write_str(&self.target.host)
        } else {
            self.target.fmt(f)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayCertificate {
    pub profile: Uuid,
    pub protocol: Protocol,
    pub target: Target,
    pub sha256: [u8; 32],
    pub not_after: u64,
    pub name_matches: bool,
}

impl GatewayCertificate {
    pub fn applies_to(&self, profile: &Profile) -> bool {
        self.profile == profile.id
            && self.protocol == profile.protocol
            && profile.gateway_probe() != crate::GatewayProbe::None
            && profile.https_endpoint().as_ref() == Ok(&self.target)
    }

    /// A connection may have followed a same-host HTTP portal. Bind trust to
    /// the exact HTTPS destination shown to the user, never to the redirect.
    pub fn confirmed_profile(&self, profile: &Profile) -> Result<Profile> {
        let mut next = profile.clone();
        let origin = profile.address()?;
        if profile.certificate.is_some() || !self.target.valid() {
            return Err(Fault::Stale);
        }
        if origin.scheme == Scheme::Http && origin.target.host == self.target.host {
            next.gateway = GatewayAddress {
                scheme: Scheme::Https,
                target: self.target.clone(),
            }
            .to_string();
        }
        if !self.applies_to(&next) {
            return Err(Fault::Stale);
        }
        next.certificate = Some(self.clone());
        Ok(next)
    }
}

/// A user-approved exception for one expired aTrust data-node presentation.
/// Never used as a login pin or as a source of routing information.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCertificate {
    pub profile: Uuid,
    pub gateway: Target,
    pub endpoint: String,
    pub sha256: [u8; 32],
    pub chain_sha256: [u8; 32],
    pub expired_at: u64,
    pub name_matches: bool,
}

impl NodeCertificate {
    pub const LIMIT: usize = 64;

    pub fn valid(&self) -> bool {
        !self.profile.is_nil()
            && self.gateway.valid()
            && self.expired_at > 0
            && (Target::parse(&self.endpoint, None).is_ok_and(|t| t.to_string() == self.endpoint)
                || self
                    .endpoint
                    .parse::<std::net::SocketAddr>()
                    .is_ok_and(|addr| {
                        addr.is_ipv6() && addr.port() != 0 && addr.to_string() == self.endpoint
                    }))
    }

    pub fn applies_to(&self, profile: &Profile) -> bool {
        self.profile == profile.id
            && profile.protocol == Protocol::ATrust
            && self.valid()
            && profile.address().is_ok_and(|a| {
                a.target.host == self.gateway.host
                    && (a.scheme == Scheme::Http || a.target.port == self.gateway.port)
            })
    }

    pub fn remember(&self, list: &mut Vec<Self>) {
        list.retain(|old| old.endpoint != self.endpoint || old.gateway != self.gateway);
        list.insert(0, self.clone());
        list.truncate(Self::LIMIT);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub id: Uuid,
    pub alias: String,
    pub protocol: Protocol,
    /// HTTP or HTTPS origin. Only the gateway may use the host resolver.
    pub gateway: String,
    pub username: String,
    pub realm: String,
    /// A gateway can list a local password method with an empty suffix.
    /// Distinguish choosing that method from legacy automatic discovery.
    #[serde(default)]
    pub realm_selected: bool,
    pub demo_mfa: bool,
    #[serde(default)]
    pub auto_connect: bool,
    #[serde(default)]
    pub certificate: Option<GatewayCertificate>,
    #[serde(default)]
    pub node_certificates: Vec<NodeCertificate>,
    /// Issued locally once per aTrust profile and gateway, never per binary.
    #[serde(default)]
    pub device_id: Option<Uuid>,
    /// Local opt-in for this aTrust profile's data nodes only. Never alias
    /// the previous request_trust field: that applied to SMS enrollment.
    #[serde(default)]
    pub skip_node_certificate_check: bool,
    #[serde(default)]
    pub options: ConnectionOptions,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfileField {
    Alias,
    Gateway,
    Username,
    Realm,
    RelayCheck,
}

impl Profile {
    /// A Tailscale plugin can inspect a self-hosted HTTPS endpoint. The
    /// official control service always uses the component's public trust.
    pub fn gateway_probe(&self) -> crate::GatewayProbe {
        if self.protocol == Protocol::Tailscale
            && !matches!(
                self.options,
                ConnectionOptions::Tailnet {
                    headscale: true,
                    ..
                }
            )
        {
            crate::GatewayProbe::None
        } else {
            self.protocol.plugin().capabilities.probe
        }
    }

    /// Older clients presented the profile UUID. Preserve that exact identity
    /// for existing enrollments, including before the first edit after upgrade.
    pub fn terminal_id(&self) -> Uuid {
        self.device_id.unwrap_or(self.id)
    }

    /// Changing gateway trust separately invalidates password references.
    /// Existing local port assignments are independent of certificate rotation.
    pub fn same_identity(&self, other: &Self) -> bool {
        self.id == other.id
            && self.protocol == other.protocol
            && match (&self.options, &other.options) {
                (
                    ConnectionOptions::Tailnet { headscale: a, .. },
                    ConnectionOptions::Tailnet { headscale: b, .. },
                ) => a == b,
                (
                    ConnectionOptions::Relay { fingerprint: a, .. },
                    ConnectionOptions::Relay { fingerprint: b, .. },
                ) => a == b,
                (ConnectionOptions::Standard, ConnectionOptions::Standard) => true,
                _ => false,
            }
            && self.terminal_id() == other.terminal_id()
            && (self.gateway == other.gateway
                || matches!((self.address(), other.address()), (Ok(a), Ok(b)) if a == b))
            && self.username == other.username
            && self.realm == other.realm
            && (self.realm_selected == other.realm_selected || !self.realm.is_empty())
    }

    pub fn same_login(&self, other: &Self) -> bool {
        self.same_identity(other) && self.certificate == other.certificate
    }

    pub fn demo(second: bool) -> Self {
        Self {
            id: Uuid::new_v4(),
            alias: if second {
                "测试环境"
            } else {
                "研发环境"
            }
            .into(),
            protocol: if second {
                Protocol::DemoB
            } else {
                Protocol::DemoA
            },
            gateway: String::new(),
            username: String::new(),
            realm: String::new(),
            realm_selected: false,
            demo_mfa: false,
            auto_connect: false,
            certificate: None,
            node_certificates: vec![],
            device_id: None,
            skip_node_certificate_check: false,
            options: ConnectionOptions::Standard,
        }
    }

    pub fn username_error(value: &str) -> Option<&'static str> {
        if value.trim().is_empty() {
            Some("请输入登录账号")
        } else if value.len() > 256 {
            Some("登录账号最多 256 字节")
        } else if value.chars().any(char::is_control) {
            Some("登录账号不能包含换行或控制字符")
        } else {
            None
        }
    }

    /// A gateway can be saved and inspected before the first login.
    pub fn validate_login(&self) -> Result<()> {
        self.validate()?;
        if !self.protocol.is_demo() && Self::username_error(&self.username).is_some() {
            return Err(Fault::Authentication);
        }
        Ok(())
    }

    /// Report the first invalid entry in form order, without echoing its value.
    pub fn field_error(&self) -> Option<(ProfileField, &'static str)> {
        use ProfileField::*;
        if self.alias.trim().is_empty() {
            return Some((Alias, "请输入 VPN 名称"));
        }
        if self.alias.chars().count() > 64 {
            return Some((Alias, "VPN 名称最多 64 个字符"));
        }
        if self.alias.chars().any(char::is_control) {
            return Some((Alias, "VPN 名称不能包含换行或控制字符"));
        }
        if !self.protocol.is_demo() {
            if self.gateway.trim().is_empty() {
                return Some((Gateway, "请输入网关地址"));
            }
            if self.address().is_err() {
                if self.protocol == Protocol::FortiClient {
                    return Some((
                        Gateway,
                        "请填写域名或 IPv4，可加 :端口（1–65535），不含路径或参数",
                    ));
                }
                return Some((
                    Gateway,
                    "请填写有效的 HTTP 或 HTTPS 地址，端口范围为 1–65535，不含路径或参数",
                ));
            }
        }
        if !self.username.is_empty()
            && let Some(error) = Self::username_error(&self.username)
        {
            return Some((Username, error));
        }
        if self.protocol.uses_key() && self.https_endpoint().is_err() {
            return Some((Gateway, "该服务仅支持 TLS，请填写主机和端口或 HTTPS 地址"));
        }
        match (self.protocol, &self.options) {
            (Protocol::Tailscale, ConnectionOptions::Tailnet { headscale, .. }) => {
                let official = self
                    .address()
                    .is_ok_and(|a| a.to_string() == TAILSCALE_CONTROL);
                if official == *headscale {
                    return Some((Gateway, "请核对 Tailscale 官方或 Headscale 自建服务选择"));
                }
                if !(1..=63).contains(&self.username.len())
                    || self.username.starts_with('-')
                    || self.username.ends_with('-')
                    || !self
                        .username
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    return Some((
                        Username,
                        "设备名称使用 1–63 位英文字母、数字和短横线，首尾不能为短横线",
                    ));
                }
            }
            (Protocol::PagaGateway, ConnectionOptions::Relay { check, .. }) => {
                if !(1..=64).contains(&self.username.len())
                    || !self
                        .username
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                {
                    return Some((
                        Username,
                        "Client ID 使用 1–64 位英文字母、数字、短横线或下划线",
                    ));
                }
                // This is evaluated on the relay client. An explicitly approved
                // loopback service there is not a listener on the desktop.
                if !check.valid()
                    || self.https_endpoint().as_ref() == Ok(check)
                    || check.host.parse::<Ipv4Addr>().is_ok_and(|ip| {
                        ip.is_unspecified()
                            || ip.is_multicast()
                            || ip.is_broadcast()
                            || ip.is_link_local()
                    })
                {
                    return Some((
                        RelayCheck,
                        "验证目标必须是获准的远端 TCP 服务，不能填写中转服务器自身",
                    ));
                }
            }
            (p, ConnectionOptions::Standard) if !p.uses_key() => {}
            _ => return Some((Gateway, "请重新核对该连接类型的专属设置")),
        }
        if self.gateway_probe() == crate::GatewayProbe::None && self.certificate.is_some() {
            return Some((Gateway, "该连接类型不接受登录网关证书例外"));
        }
        if self.realm.len() > 256 {
            return Some((
                Realm,
                if self.protocol == Protocol::AnyConnect {
                    "用户组最多 256 字节"
                } else {
                    "认证域最多 256 字节"
                },
            ));
        }
        if self.realm.chars().any(char::is_control) {
            return Some((
                Realm,
                if self.protocol == Protocol::AnyConnect {
                    "用户组不能包含换行或控制字符"
                } else {
                    "认证域不能包含换行或控制字符"
                },
            ));
        }
        if self.realm_selected
            && (self.protocol != Protocol::ATrust
                || !crate::wire::LoginRealm::valid_label(&self.realm)
                || self.realm.trim() != self.realm
                || self.realm.contains(['@', '/', '?', '#']))
        {
            return Some((Realm, "请重新选择网关提供的认证域"));
        }
        None
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.is_nil() {
            return Err(Fault::InvalidProfile);
        }
        if self
            .certificate
            .as_ref()
            .is_some_and(|cert| !cert.applies_to(self))
            || self.node_certificates.len() > NodeCertificate::LIMIT
            || self
                .node_certificates
                .iter()
                .any(|cert| !cert.applies_to(self))
        {
            return Err(Fault::InvalidGateway);
        }
        if let Some((field, _)) = self.field_error() {
            return Err(match field {
                ProfileField::Gateway => Fault::InvalidGateway,
                _ => Fault::InvalidProfile,
            });
        }
        if self.device_id.is_some_and(|id| id.is_nil())
            || ((self.skip_node_certificate_check || self.device_id.is_some())
                && self.protocol != Protocol::ATrust)
        {
            return Err(Fault::InvalidProfile);
        }
        if self.protocol.is_demo() {
            if !self.gateway.is_empty()
                || !self.realm.is_empty()
                || !self.username.is_empty()
                || self.auto_connect
            {
                return Err(Fault::InvalidProfile);
            }
        } else if self.demo_mfa || (!self.protocol.uses_group() && !self.realm.is_empty()) {
            return Err(Fault::InvalidProfile);
        }
        Ok(())
    }

    pub fn address(&self) -> Result<GatewayAddress> {
        GatewayAddress::parse(&self.gateway)
    }

    pub fn endpoint(&self) -> Result<Target> {
        Ok(self.address()?.target)
    }

    pub fn https_endpoint(&self) -> Result<Target> {
        let address = self.address()?;
        if address.scheme != Scheme::Https {
            return Err(Fault::GatewayUpgrade);
        }
        Ok(address.target)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Target {
    pub host: String,
    pub port: u16,
}
/// Validate canonical wire input and return its address without a second parse.
/// An abbreviated, hex or octal IP must never be treated as a DNS name.
fn normalized_ip(name: &str) -> Result<Option<Ipv4Addr>> {
    if name.len() > 253 {
        return Err(Fault::InvalidTarget);
    }
    if let Ok(ip) = name.parse() {
        return Ok(Some(ip));
    }
    let mut numeric = true;
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(Fault::InvalidTarget);
        }
        numeric = numeric
            && (label.bytes().all(|b| b.is_ascii_digit())
                || label
                    .strip_prefix("0x")
                    .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit())));
    }
    (!numeric).then_some(None).ok_or(Fault::InvalidTarget)
}

impl Target {
    pub fn new(host: &str, port: u16) -> Result<Self> {
        if port == 0 {
            return Err(Fault::InvalidTarget);
        }
        Ok(Self {
            host: normalize(host)?,
            port,
        })
    }
    pub fn parse(addr: &str, default: Option<u16>) -> Result<Self> {
        let (host, port) = match addr.rsplit_once(':') {
            Some((host, port)) => (host, parse_port(port)?),
            None => (addr, default.ok_or(Fault::InvalidTarget)?),
        };
        Self::new(host, port)
    }
    pub fn valid(&self) -> bool {
        self.checked_ip().is_ok()
    }
    pub(crate) fn checked_ip(&self) -> Result<Option<Ipv4Addr>> {
        if self.port == 0 {
            return Err(Fault::InvalidTarget);
        }
        normalized_ip(&self.host)
    }
    /// Background checks require one explicit TCP service, never a local
    /// listener, a broadcast address or the login endpoint itself.
    pub fn valid_idle_target(&self, profile: &Profile) -> bool {
        let Ok(ip) = self.checked_ip() else {
            return false;
        };
        !profile.protocol.is_demo()
            && self.host != "localhost"
            && !self.host.ends_with(".localhost")
            && ip.is_none_or(|ip| {
                !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !ip.is_broadcast()
                    && !ip.is_link_local()
            })
            && profile.address().is_ok_and(|addr| addr.target != *self)
    }
}
impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

pub fn parse_port(s: &str) -> Result<u16> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Fault::InvalidTarget);
    }
    s.parse::<u16>()
        .ok()
        .filter(|p| *p > 0)
        .ok_or(Fault::InvalidTarget)
}

pub fn normalize(name: &str) -> Result<String> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.contains(':') {
        return Err(Fault::UnsupportedAddress);
    }
    if name.len() > 253 {
        return Err(Fault::InvalidTarget);
    }
    let canonical = name.to_ascii_lowercase();
    normalized_ip(&canonical)?;
    Ok(canonical)
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Pattern {
    Exact(String),
    Subdomains(String),
    Network(Ipv4Net),
    /// Inclusive server-published range, never accepted as a user wildcard.
    Range(Ipv4Addr, Ipv4Addr),
}
impl Pattern {
    /// A bare gateway DNS suffix includes its apex. A leading dot or "*."
    /// selects descendants only. A resolver address is never a domain rule.
    pub fn dns_filter(list: &str) -> impl Iterator<Item = Self> + '_ {
        list.split([';', ',', '|', '\n', '\r'])
            .map(str::trim)
            .flat_map(|raw| {
                let sub = raw.strip_prefix("*.").or_else(|| raw.strip_prefix('.'));
                let Some(name) = normalize(sub.unwrap_or(raw))
                    .ok()
                    .filter(|s| s.parse::<Ipv4Addr>().is_err())
                else {
                    return [None, None];
                };
                [
                    sub.is_none().then(|| Self::Exact(name.clone())),
                    Some(Self::Subdomains(name)),
                ]
            })
            .flatten()
    }
    pub fn interval(&self) -> Option<(Ipv4Addr, Ipv4Addr)> {
        match self {
            Self::Exact(s) => s.parse().ok().map(|ip| (ip, ip)),
            Self::Network(net) => Some((net.network(), net.broadcast())),
            Self::Range(a, b) => Some((*a, *b)),
            Self::Subdomains(_) => None,
        }
    }
    pub fn intersection(&self, other: &Self) -> Option<Self> {
        if let (Some((a, b)), Some((c, d))) = (self.interval(), other.interval()) {
            let (low, high) = (a.max(c), b.min(d));
            return (low <= high).then_some(Self::Range(low, high));
        }
        match (self, other) {
            (Self::Exact(s), p) | (p, Self::Exact(s)) => {
                p.matches(s).then(|| Self::Exact(s.clone()))
            }
            (Self::Subdomains(a), Self::Subdomains(b)) if a == b || self.matches(b) => {
                Some(other.clone())
            }
            (Self::Subdomains(a), Self::Subdomains(_)) if other.matches(a) => Some(self.clone()),
            _ => None,
        }
    }
    pub fn parse(s: &str) -> Result<Self> {
        if let Some(suffix) = s.strip_prefix("*.") {
            let suffix = normalize(suffix)?;
            if suffix.parse::<Ipv4Addr>().is_ok() {
                return Err(Fault::InvalidTarget);
            }
            return Ok(Self::Subdomains(suffix));
        }
        if s.contains('/') {
            let net: Ipv4Net = s.parse().map_err(|_| Fault::InvalidTarget)?;
            return Ok(Self::Network(net.trunc()));
        }
        Ok(Self::Exact(normalize(s)?))
    }
    pub fn matches(&self, host: &str) -> bool {
        let ip = match self {
            Self::Network(_) | Self::Range(_, _) => host.parse::<Ipv4Addr>().ok(),
            Self::Exact(_) | Self::Subdomains(_) => None,
        };
        self.matches_with_ip(host, ip)
    }
    pub fn matches_with_ip(&self, host: &str, ip: Option<Ipv4Addr>) -> bool {
        match self {
            Self::Exact(s) => host == s,
            Self::Subdomains(s) => host
                .strip_suffix(s.as_str())
                .is_some_and(|p| p.ends_with('.')),
            Self::Network(net) => ip.is_some_and(|ip| net.contains(&ip)),
            Self::Range(a, b) => ip.is_some_and(|ip| (*a..=*b).contains(&ip)),
        }
    }
    pub fn overlaps(&self, other: &Self) -> bool {
        if let (Some((a, b)), Some((c, d))) = (self.interval(), other.interval()) {
            return a <= d && c <= b;
        }
        match (self, other) {
            (Self::Exact(a), Self::Exact(b)) => a == b,
            (Self::Exact(s), Self::Subdomains(d)) | (Self::Subdomains(d), Self::Exact(s)) => {
                s.strip_suffix(d.as_str()).is_some_and(|p| p.ends_with('.'))
            }
            (Self::Subdomains(a), Self::Subdomains(b)) => {
                a == b
                    || a.strip_suffix(b.as_str()).is_some_and(|p| p.ends_with('.'))
                    || b.strip_suffix(a.as_str()).is_some_and(|p| p.ends_with('.'))
            }
            _ => false,
        }
    }
    pub fn covers(&self, other: &Self) -> bool {
        if let (Some((a, b)), Some((x, y))) = (self.interval(), other.interval()) {
            return a <= x && y <= b;
        }
        match (self, other) {
            (Self::Exact(a), Self::Exact(b)) => a == b,
            (Self::Subdomains(a), Self::Exact(b)) | (Self::Subdomains(a), Self::Subdomains(b)) => {
                a == b && matches!(other, Self::Subdomains(_))
                    || b.strip_suffix(a.as_str()).is_some_and(|p| p.ends_with('.'))
            }
            _ => false,
        }
    }
    pub fn specificity(&self) -> u16 {
        match self {
            Self::Exact(_) => u16::MAX,
            Self::Subdomains(s) => s.len() as u16,
            Self::Network(net) => net.prefix_len() as u16,
            Self::Range(_, _) => 0,
        }
    }
    pub fn valid(&self) -> bool {
        match self {
            Self::Exact(s) => normalized_ip(s).is_ok(),
            Self::Subdomains(s) => matches!(normalized_ip(s), Ok(None)),
            Self::Network(net) => net.addr() == net.network(),
            Self::Range(a, b) => a <= b,
        }
    }
}
impl fmt::Display for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(s) => f.write_str(s),
            Self::Subdomains(s) => write!(f, "*.{s}"),
            Self::Network(net) => net.fmt(f),
            Self::Range(a, b) if a == b => a.fmt(f),
            Self::Range(a, b) => write!(f, "{a}-{b}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Channel {
    NativeTcp,
    Userspace,
    Simulated,
    GatewayRoute,
    Manual,
    /// Select a VPN for name resolution. The resulting IP still needs a TCP route.
    GatewayDns,
    ManualDns,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Resource {
    pub pattern: Pattern,
    pub first: u16,
    pub last: u16,
    pub channel: Channel,
}
impl Resource {
    pub fn manual(&self) -> bool {
        (self.channel == Channel::ManualDns && self.valid())
            || (self.channel == Channel::Manual
                && self.valid()
                && self.pattern.interval().is_some_and(|(a, b)| {
                    a.octets()[0] > 0
                        && b.octets()[0] < 224
                        && !(a.octets()[0] <= 127 && b.octets()[0] >= 127)
                }))
    }
    pub fn dns_only(&self) -> bool {
        matches!(self.channel, Channel::GatewayDns | Channel::ManualDns)
    }
    pub fn valid(&self) -> bool {
        self.first > 0
            && self.first <= self.last
            && self.pattern.valid()
            && (!self.dns_only() || self.pattern.interval().is_none())
    }
    pub fn allows(&self, t: &Target) -> bool {
        (self.first..=self.last).contains(&t.port) && self.pattern.matches(&t.host)
    }
    pub fn ports(&self) -> String {
        match (self.first, self.last) {
            (1, 65535) => "*".into(),
            (a, b) if a == b => a.to_string(),
            (a, b) => format!("{a}–{b}"),
        }
    }
}

/// Explicit rules are user overrides. Confirmed ownership has no longest-prefix tie-break.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleKind {
    Explicit,
    Confirmed,
    /// An administrator-provided destination for an otherwise empty L3 tunnel.
    Manual,
    /// A preference for this intersection, never an access grant.
    Preferred {
        last: u16,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: Uuid,
    pub profile: Uuid,
    pub kind: RuleKind,
    pub pattern: Pattern,
    pub port: Option<u16>,
}
impl Rule {
    pub fn manual_resource(&self) -> Option<Resource> {
        let channel = match self.kind {
            RuleKind::Manual => Channel::Manual,
            RuleKind::Explicit if self.pattern.interval().is_none() => Channel::ManualDns,
            _ => return None,
        };
        Some(Resource {
            pattern: self.pattern.clone(),
            first: self.port.unwrap_or(1),
            last: self.port.unwrap_or(u16::MAX),
            channel,
        })
    }
}
/// The editor removes a saved preference and appends its replacement. Only
/// recognize this edit when every other rule stays in its original order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreferenceEdit<'a> {
    pub removed: Option<&'a Rule>,
    pub appended: Option<&'a Rule>,
}

impl<'a> PreferenceEdit<'a> {
    pub fn between(old: &'a [Rule], new: &'a [Rule]) -> Option<Self> {
        let common = old.iter().zip(new).take_while(|(a, b)| a == b).count();
        let removed = old.get(common);
        let mut rest = &new[common..];
        if let Some(rule) = removed {
            if !matches!(rule.kind, RuleKind::Preferred { .. }) {
                return None;
            }
            rest = rest.strip_prefix(&old[common + 1..])?;
        }
        let appended = match rest {
            [] if removed.is_some() => None,
            [rule] if matches!(rule.kind, RuleKind::Preferred { .. }) => Some(rule),
            _ => return None,
        };
        if let (Some(a), Some(b)) = (removed, appended)
            && (a.kind, a.port, &a.pattern) != (b.kind, b.port, &b.pattern)
        {
            return None;
        }
        Some(Self { removed, appended })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryKind {
    Socks { profile: Option<Uuid> },
    Forward { profile: Uuid, target: Target },
}
impl EntryKind {
    pub fn profile(&self) -> Option<Uuid> {
        match *self {
            Self::Socks { profile } => profile,
            Self::Forward { profile, .. } => Some(profile),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub id: Uuid,
    pub enabled: bool,
    pub port: u16,
    pub kind: EntryKind,
}
impl Entry {
    pub fn socks(profile: Option<Uuid>, port: u16) -> Self {
        Self {
            id: Uuid::new_v4(),
            enabled: true,
            port,
            kind: EntryKind::Socks { profile },
        }
    }
    pub fn forward(profile: Uuid, port: u16, target: Target) -> Self {
        Self {
            id: Uuid::new_v4(),
            enabled: false,
            port,
            kind: EntryKind::Forward { profile, target },
        }
    }
    /// A mapping can request a route, subject to the owning plugin's policy.
    pub fn manual_resource(&self) -> Option<(Uuid, Resource)> {
        let EntryKind::Forward { profile, target } = &self.kind else {
            return None;
        };
        self.enabled.then(|| {
            (
                *profile,
                Resource {
                    pattern: Pattern::Exact(target.host.clone()),
                    first: target.port,
                    last: target.port,
                    channel: if target.host.parse::<Ipv4Addr>().is_ok() {
                        Channel::Manual
                    } else {
                        Channel::ManualDns
                    },
                },
            )
        })
    }
}
/// One local opt-in per VPN. The interval is never part of the login profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdleTarget {
    #[serde(flatten)]
    pub target: Target,
    #[serde(default = "IdleTarget::default_minutes")]
    pub interval_minutes: NonZeroU16,
}

impl IdleTarget {
    pub const fn default_minutes() -> NonZeroU16 {
        NonZeroU16::new(2).unwrap()
    }
}

impl From<Target> for IdleTarget {
    fn from(target: Target) -> Self {
        Self {
            target,
            interval_minutes: Self::default_minutes(),
        }
    }
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Appearance {
    #[default]
    Auto,
    Light,
    Dark,
}

impl Appearance {
    pub fn is_dark(self, system_dark: bool) -> bool {
        match self {
            Self::Auto => system_dark,
            Self::Light => false,
            Self::Dark => true,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "auto" => Some(Self::Auto),
            "light" => Some(Self::Light),
            "dark" => Some(Self::Dark),
            _ => None,
        }
    }
}

#[derive(Default, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub profiles: Vec<Profile>,
    /// Local-only opt-in. A check target is never a route or a grant.
    #[serde(default)]
    pub idle_targets: std::collections::HashMap<Uuid, IdleTarget>,
    pub entries: Vec<Entry>,
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub appearance: Appearance,
    pub forbid_forward: bool,
    /// The macOS transparent proxy has no listening socket.
    #[serde(default)]
    pub tunnel_enabled: bool,
    #[serde(default)]
    pub tunnel_all: bool,
}

impl Settings {
    pub fn validate_idle_targets(&self) -> Result<()> {
        for (id, idle) in &self.idle_targets {
            let profile = self
                .profiles
                .iter()
                .find(|p| p.id == *id)
                .ok_or(Fault::InvalidProfile)?;
            if !idle.target.valid_idle_target(profile) {
                return Err(Fault::InvalidTarget);
            }
        }
        Ok(())
    }

    pub fn manual_routes(&self, id: Uuid) -> Vec<Resource> {
        let Some(profile) = self
            .profiles
            .iter()
            .find(|p| p.id == id && !p.protocol.is_demo())
        else {
            return vec![];
        };
        let rules = self
            .rules
            .iter()
            .filter(|r| r.profile == id)
            .filter_map(Rule::manual_resource);
        let mappings = self
            .entries
            .iter()
            .filter(|e| e.kind.profile() == Some(id))
            .filter_map(Entry::manual_resource)
            .map(|(_, route)| route);
        rules
            .chain(mappings)
            .filter(|r| profile.protocol.plugin().accepts_route(r))
            .collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    Offline,
    Starting,
    Authenticating,
    Waiting,
    Preparing,
    Ready,
    Degraded,
    Reconnecting,
    Reauthenticate,
    Unsupported,
    Stopping,
    Failed,
    SessionTimedOut,
    ForcedOffline,
    SessionEnded,
}
impl Phase {
    pub fn label(self) -> &'static str {
        match self {
            Self::Offline => "未连接",
            Self::Starting => "启动中",
            Self::Authenticating => "认证中",
            Self::Waiting => "等待验证",
            Self::Preparing => "准备资源",
            Self::Ready => "已连接",
            Self::Degraded => "通道异常",
            Self::Reconnecting => "重连中",
            Self::Reauthenticate => "需要重新登录",
            Self::Unsupported => "暂不支持",
            Self::Stopping => "断开中",
            Self::Failed => "连接失败",
            Self::SessionTimedOut => "会话超时",
            Self::ForcedOffline => "被强制下线",
            Self::SessionEnded => "会话已结束",
        }
    }
    pub fn active(self) -> bool {
        matches!(
            self,
            Self::Starting
                | Self::Authenticating
                | Self::Waiting
                | Self::Preparing
                | Self::Ready
                | Self::Degraded
                | Self::Reconnecting
                | Self::Stopping
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_preference_edit_preserves_the_entire_unedited_sequence() {
        let make = |port| Rule {
            id: Uuid::new_v4(),
            profile: Uuid::new_v4(),
            kind: RuleKind::Preferred { last: port },
            pattern: Pattern::parse("db.lab.test").unwrap(),
            port: Some(port),
        };
        let mut old = vec![make(80), make(443), make(5432)];
        let mut new = old.clone();
        assert!(PreferenceEdit::between(&old, &new).is_none());
        new.remove(1);
        let edit = PreferenceEdit::between(&old, &new).unwrap();
        assert_eq!((edit.removed, edit.appended), (Some(&old[1]), None));
        new.push(make(443));
        let edit = PreferenceEdit::between(&old, &new).unwrap();
        assert_eq!((edit.removed, edit.appended), (Some(&old[1]), new.last()));
        let edit = PreferenceEdit::between(&new[..2], &new).unwrap();
        assert_eq!((edit.removed, edit.appended), (None, new.last()));
        new[2] = make(445);
        assert!(PreferenceEdit::between(&old, &new).is_none());
        new[2] = make(443);
        new.swap(0, 1);
        assert!(PreferenceEdit::between(&old, &new).is_none());
        new.swap(0, 1);
        old[1].kind = RuleKind::Explicit;
        assert!(PreferenceEdit::between(&old, &new).is_none());
        assert!(PreferenceEdit::between(&old, &old[..1]).is_none());
    }

    #[test]
    fn validate_inputs_without_parsing_urls_as_hosts() {
        assert_eq!(
            Target::parse("Db.corp.Test.:5432", None).unwrap().host,
            "db.corp.test"
        );
        for s in [
            "a..b",
            "x..",
            "127.1",
            "1.02.3.4",
            "0x7f000001",
            "::1",
            "x@y",
            "a?b",
            "https://a",
            "a-",
            "a\0",
        ] {
            assert!(normalize(s).is_err(), "{s}");
        }
        let mut profile = Profile::demo(false);
        profile.protocol = Protocol::ATrust;
        profile.username = "alice".into();
        for s in [
            "ftp://corp.test",
            "http://",
            "http://vpn.example:",
            "https://vpn.example:65536",
            "http://user@vpn.example",
            "http://vpn.example/path",
            "http://vpn.example?token=secret",
            "http://vpn.example#anchor",
            "https://vpn.example//",
            "https://a:b@c",
            "x:0",
            "x:443/path",
            "x/#code",
        ] {
            profile.gateway = s.into();
            assert!(profile.validate().is_err());
        }
        profile.gateway = "https://VPN.Example:8443/".into();
        assert_eq!(profile.endpoint().unwrap().to_string(), "vpn.example:8443");
    }

    #[test]
    fn gateway_port_defaults_are_specific_to_the_scheme() {
        for (raw, canonical, port) in [
            ("http://vpn.example", "http://vpn.example", 80),
            ("HTTP://Vpn.Example:80/", "http://vpn.example", 80),
            ("http://vpn.example:443", "http://vpn.example:443", 443),
            ("http://10.0.0.8:8080/", "http://10.0.0.8:8080", 8080),
            ("https://vpn.example", "https://vpn.example", 443),
            (" https://Vpn.Example:443/ ", "https://vpn.example", 443),
            ("https://vpn.example:80", "https://vpn.example:80", 80),
            ("vpn.example", "https://vpn.example", 443),
            ("vpn.example:9443", "https://vpn.example:9443", 9443),
        ] {
            let address = GatewayAddress::parse(raw).unwrap();
            assert_eq!(address.target.port, port);
            assert_eq!(address.to_string(), canonical);
            assert_eq!(GatewayAddress::parse(canonical).unwrap(), address);
        }
    }

    #[test]
    fn direct_certificate_decision_binds_to_the_final_https_origin() {
        let mut p = Profile::demo(false);
        p.protocol = Protocol::ATrust;
        p.gateway = "http://vpn.example:8080".into();
        let offer = GatewayCertificate {
            profile: p.id,
            protocol: p.protocol,
            target: Target::new("vpn.example", 8443).unwrap(),
            sha256: [7; 32],
            not_after: 1_925_078_400,
            name_matches: false,
        };
        let approved = offer.confirmed_profile(&p).unwrap();
        assert_eq!(approved.gateway, "https://vpn.example:8443");
        assert!(offer.applies_to(&approved));
        assert_eq!(approved.certificate.as_ref(), Some(&offer));
        assert_eq!(p.gateway, "http://vpn.example:8080");
        assert!(p.certificate.is_none());
        assert_eq!(offer.confirmed_profile(&approved), Err(Fault::Stale));
        for address in ["http://other.example", "https://vpn.example:443"] {
            p.gateway = address.into();
            assert_eq!(offer.confirmed_profile(&p), Err(Fault::Stale));
        }
    }

    #[test]
    fn only_equivalent_gateway_spellings_keep_identity() {
        let mut old = Profile::demo(false);
        old.protocol = Protocol::ATrust;
        old.gateway = "vpn.example".into();
        old.username = "test".into();
        let mut new = old.clone();
        new.gateway = "https://VPN.example:443/".into();
        assert!(old.same_identity(&new));
        new.gateway = "https://vpn.example:8443".into();
        assert!(!old.same_identity(&new));
        new.gateway = "http://vpn.example:443".into();
        assert!(!old.same_identity(&new));
        assert_eq!(new.https_endpoint(), Err(Fault::GatewayUpgrade));
    }

    #[test]
    fn zero_alloc_validation_and_pattern_matching_match_legacy_semantics() {
        for host in [
            "db.corp.test",
            "10.0.0.1",
            "a-b.c1",
            "Db.corp.test",
            "db.corp.test.",
            "127.0.0.01",
            "127.1",
            "0x7f000001",
            "0x",
            "",
            "-a.test",
            "a-.test",
            "a..b",
            "::1",
        ] {
            let expected = normalize(host).as_deref() == Ok(host);
            assert_eq!(normalized_ip(host).is_ok(), expected, "host={host:?}");
            let target = Target {
                host: host.into(),
                port: 443,
            };
            assert_eq!(
                target.valid(),
                Target::new(host, 443).as_ref() == Ok(&target)
            );
        }
        assert!(
            !Target {
                host: "db.corp.test".into(),
                port: 0
            }
            .valid()
        );
        let untruncated: Ipv4Net = "10.0.0.5/24".parse().unwrap();
        let truncated = untruncated.trunc();
        let patterns = [
            Pattern::Exact("db.corp.test".into()),
            Pattern::Exact("Db.corp.test".into()),
            Pattern::Exact("db.corp.test.".into()),
            Pattern::Exact("10.0.0.5".into()),
            Pattern::Subdomains("corp.test".into()),
            Pattern::Subdomains("a.corp.test".into()),
            Pattern::Subdomains("10.0.0.1".into()),
            Pattern::Subdomains("Corp.Test".into()),
            Pattern::Network(untruncated),
            Pattern::Network(truncated),
            Pattern::Range(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 10)),
            Pattern::Range(Ipv4Addr::new(10, 0, 0, 10), Ipv4Addr::new(10, 0, 0, 1)),
        ];
        for p in &patterns {
            let legacy = match p {
                Pattern::Range(a, b) => a <= b,
                _ => Pattern::parse(&p.to_string()).as_ref() == Ok(p),
            };
            assert_eq!(p.valid(), legacy, "pattern={p:?}");
        }
        let valid_patterns: Vec<_> = patterns.iter().filter(|p| p.valid()).collect();
        for host in [
            "db.corp.test",
            "corp.test",
            "notcorp.test",
            "10.0.0.5",
            "10.0.0.200",
        ] {
            let ip = host.parse::<Ipv4Addr>().ok();
            for p in &valid_patterns {
                assert_eq!(p.matches_with_ip(host, ip), p.matches(host));
            }
        }
        for a in &valid_patterns {
            for b in &valid_patterns {
                assert_eq!(a.overlaps(b), a.intersection(b).is_some(), "{a:?} vs {b:?}");
                let expected_cover = match (a.interval(), b.interval()) {
                    (Some((x1, x2)), Some((y1, y2))) => x1 <= y1 && y2 <= x2,
                    _ => a.intersection(b).as_ref() == Some(*b),
                };
                assert_eq!(a.covers(b), expected_cover, "{a:?} covers {b:?}");
            }
        }
    }
}
