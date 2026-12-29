//! Keep application and L3 protocol scopes. DNS records never grant a port.
use ec_compat::{
    config::{PortPolicy, parse_port_policy},
    xml::parse_xml,
};
use pagalink_contracts::{wire::MAX_RESOURCES, *};
use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
};

#[derive(Clone, Default)]
pub struct Policy {
    pub grants: Grants,
    pub restricted: bool,
    pub servers: Vec<Ipv4Addr>,
    pub hosts: HashMap<String, Ipv4Addr>,
    pub(super) dns_names: HashSet<Pattern>,
    pub(super) scoped_servers: HashMap<Pattern, Vec<Ipv4Addr>>,
    // When a gateway publishes only named services, its L3 ranges
    // constrain DNS answers without making those addresses directly routable.
    pub(super) dns_bounds: Grants,
}
pub use pagalink_transport::dns::packet::usable;

fn pattern(text: &str) -> Option<Pattern> {
    if text.contains(':') {
        return None;
    }
    if let Some((a, b)) = text.split_once(['~', '-'])
        && let (Ok(a), Ok(b)) = (a.trim().parse::<Ipv4Addr>(), b.trim().parse::<Ipv4Addr>())
    {
        return (a <= b && usable(a) && usable(b)).then_some(Pattern::Range(a, b));
    }
    if let Some((a, mask)) = text.split_once('/')
        && let Ok(ip) = mask.parse::<Ipv4Addr>()
    {
        let bits = u32::from(ip);
        let prefix = bits.leading_ones();
        if prefix == 0 || bits != u32::MAX << (32 - prefix) {
            return None;
        }
        return Pattern::parse(&format!("{a}/{prefix}")).ok();
    }
    Pattern::parse(text).ok()
}
fn add_ports(
    rules: &mut Grants,
    pattern: Pattern,
    ports: &PortPolicy,
    channel: Channel,
) -> Result<()> {
    let rules = rules.edit();
    let mut push = |first, last| {
        if rules.len() >= MAX_RESOURCES {
            return Err(Fault::Protocol);
        }
        rules.push(Resource {
            pattern: pattern.clone(),
            first,
            last,
            channel,
        });
        Ok(())
    };
    if ports.unrestricted {
        return push(1, u16::MAX);
    }
    ports.ranges.iter().try_for_each(|p| push(p.start, p.end))
}
impl Policy {
    pub fn servers_for(&self, host: &str) -> &[Ipv4Addr] {
        self.scoped_servers
            .iter()
            .filter(|(p, _)| p.matches(host))
            .max_by_key(|(p, _)| p.specificity())
            .map_or(self.servers.as_slice(), |(_, servers)| servers.as_slice())
    }
    /// L3 entries supply only destination prefixes. They never supersede an
    /// explicit policy or turn resolver/portal endpoints into resources.
    pub fn add_l3(&mut self, entries: &[(String, String, String)]) -> Result<()> {
        if self.restricted {
            return Ok(());
        }
        // A named service may use the network to check the resolved IP. An
        // explicit IP ACL for that protocol already supplies its own limit.
        let scope = |transport| {
            // A later configuration document cannot widen a DNS bound
            // already supplied for this protocol by the resources document.
            if self
                .dns_bounds
                .iter()
                .any(|r| r.channel.supports(transport))
            {
                return None;
            }
            let mut named = false;
            for r in self.grants.iter().filter(|r| r.channel.supports(transport)) {
                if r.pattern.is_ip() {
                    return None;
                }
                named = true;
            }
            Some(named)
        };
        let tcp = scope(Transport::Tcp);
        let udp = scope(Transport::Udp);
        for (hosts, ports, proto) in entries {
            let (tcp, udp) = match proto.as_str() {
                "tcp" | "6" => (tcp, None),
                "udp" | "17" => (None, udp),
                "" | "all" => (tcp, udp),
                _ => continue,
            };
            let Ok(ports) = parse_port_policy(ports) else {
                continue;
            };
            for item in hosts.split([',', ';', '|']).map(str::trim) {
                let Some(pattern) = pattern(item) else {
                    continue;
                };
                if !pattern.interval().is_some_and(|(a, b)| {
                    usable(a) && usable(b) && a.octets()[0] != 0 && b.octets()[0] < 224
                }) {
                    continue;
                }
                for (bound, destination) in
                    [(false, &mut self.grants), (true, &mut self.dns_bounds)]
                {
                    let channel = match (tcp == Some(bound), udp == Some(bound)) {
                        (true, true) => Channel::GatewayRoute,
                        (true, false) => Channel::GatewayTcp,
                        (false, true) => Channel::GatewayUdp,
                        (false, false) => continue,
                    };
                    add_ports(destination, pattern.clone(), &ports, channel)?;
                }
            }
        }
        Ok(())
    }
    pub fn with_manual(&mut self, routes: &[Resource]) -> Result<()> {
        let grants = self.grants.edit();
        if !self.restricted && !grants.iter().any(|r| r.channel.supports(Transport::Tcp)) {
            // An existing UDP ACL does not revoke the legacy TCP fallback,
            // but a manual TCP supplement cannot widen the published UDP ACL.
            let tcp_only = !grants.is_empty();
            grants.extend(
                routes
                    .iter()
                    .filter(|r| r.channel == Channel::Manual && r.manual())
                    .cloned()
                    .map(|mut r| {
                        if tcp_only {
                            r.channel = Channel::ManualTcp;
                        }
                        r
                    }),
            );
        }
        // A DNS selector permits only the name lookup. Cache::insert and
        // revalidation still require a separate grant for the resulting IP.
        grants.extend(
            routes
                .iter()
                .filter(|r| {
                    r.channel == Channel::ManualDns
                        && r.manual()
                        && !self.dns_names.contains(&r.pattern)
                })
                .cloned(),
        );
        grants.extend(self.dns_names.iter().cloned().map(|pattern| Resource {
            pattern,
            first: 1,
            last: u16::MAX,
            channel: Channel::GatewayDns,
        }));
        if grants.len() > MAX_RESOURCES {
            return Err(Fault::Protocol);
        }
        grants.sort_by_cached_key(|r| (r.pattern.to_string(), r.first, r.last));
        Ok(())
    }
    #[cfg(test)]
    pub fn allows(&self, t: &Target) -> bool {
        self.grants.allows(t)
    }
    pub fn allows_resolution(&self, t: &Target, transport: Transport) -> bool {
        self.grants.allows_for(t, transport) || self.dns_bounds.allows_for(t, transport)
    }
    pub fn from_gateway(
        xml: &[u8],
        config: ec_compat::config::GatewayConfiguration,
    ) -> Result<Self> {
        let servers = config
            .l3_dns
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();
        let mut policy = Self::parse(xml, servers)?;
        for rule in config.dns_rules {
            policy.add_dns(&rule.filter, &rule.servers, &rule.data)?;
        }
        if config.l3_restricted {
            policy.restricted = true;
            policy.grants.edit().retain(|r| {
                !matches!(
                    r.channel,
                    Channel::GatewayRoute | Channel::GatewayTcp | Channel::GatewayUdp
                )
            });
            policy.dns_bounds.edit().clear();
        } else if !config.l3_routes.is_empty() {
            policy.add_l3(&config.l3_routes)?;
        }
        Ok(policy)
    }
    fn add_dns(&mut self, filter: &str, servers: &str, data: &str) -> Result<()> {
        let mut scoped = Vec::new();
        for raw in servers.split([';', ',', '|']) {
            if let Ok(ip) = raw.trim().parse::<Ipv4Addr>()
                && usable(ip)
                && !scoped.contains(&ip)
                && scoped.len() < 4
            {
                scoped.push(ip);
            }
        }
        let append = |dst: &mut Vec<Ipv4Addr>| {
            for &ip in &scoped {
                if dst.len() < 4 && !dst.contains(&ip) {
                    dst.push(ip);
                }
            }
        };
        if matches!(filter, "" | "*") {
            append(&mut self.servers);
        }
        for name in Pattern::dns_filter(filter) {
            self.dns_names.insert(name.clone());
            if self.dns_names.len() > MAX_RESOURCES {
                return Err(Fault::Protocol);
            }
            if !scoped.is_empty() {
                append(self.scoped_servers.entry(name).or_default());
            }
        }
        for row in data.split(';') {
            let mut parts = row.split(':');
            if let (Some(_), Some(name), Some(ip), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
                && let Ok(name) = normalize(name.trim())
                && name.parse::<Ipv4Addr>().is_err()
                && let Ok(ip) = ip.trim().parse::<Ipv4Addr>()
                && usable(ip)
            {
                self.dns_names.insert(Pattern::Exact(name.clone()));
                if self.dns_names.len() > MAX_RESOURCES {
                    return Err(Fault::Protocol);
                }
                // The resource response is read first and takes precedence.
                self.hosts.entry(name).or_insert(ip);
            }
        }
        Ok(())
    }
    pub fn parse(xml: &[u8], servers: Vec<Ipv4Addr>) -> Result<Self> {
        let xml = if xml.iter().all(u8::is_ascii_whitespace) {
            b"<Resource/>".as_slice()
        } else {
            xml
        };
        let doc =
            parse_xml(xml, "resources").map_err(|_| Fault::EasyResponse(EasyStage::Resources))?;
        let root = doc.root_element();
        if !root.has_tag_name("Resource") {
            return Err(Fault::EasyResponse(EasyStage::Resources));
        }
        if ec_compat::xml::direct_child(root, "ErrorCode")
            .is_some_and(|n| n.text().map(str::trim) != Some("1"))
        {
            return Err(Fault::EasyRejected);
        }
        let mut policy = Self::default();
        let mut networks = Vec::new();
        policy
            .servers
            .extend(servers.into_iter().filter(|ip| usable(*ip)));
        for node in root.descendants().filter(|n| n.is_element()) {
            let attr = |key| node.attribute(key).unwrap_or_default().trim();
            if node.ancestors().filter(|n| n.is_element()).any(|parent| {
                !matches!(
                    parent.attribute("action"),
                    None | Some("" | "include" | "allow")
                ) || !matches!(parent.attribute("exclude"), None | Some("0" | "false"))
                    || matches!(parent.attribute("enabled"), Some("0" | "false"))
                    || matches!(parent.attribute("type"), Some("deny" | "exclude" | "block"))
                    || matches!(parent.tag_name().name(), "Deny" | "Exclude" | "Block")
            }) {
                policy.restricted = true;
                continue;
            }
            match node.tag_name().name() {
                "Route"
                    if matches!(attr("proto"), "" | "all" | "tcp" | "6" | "udp" | "17")
                        && matches!(attr("type"), "" | "include" | "ip" | "l3")
                        && matches!(attr("action"), "" | "include" | "allow") =>
                {
                    let host = ["network", "host", "ip"]
                        .iter()
                        .map(|key| attr(key))
                        .find(|x| !x.is_empty())
                        .unwrap_or_default();
                    let mask = if attr("mask").is_empty() {
                        attr("netmask")
                    } else {
                        attr("mask")
                    };
                    networks.push((
                        if mask.is_empty() {
                            host.to_owned()
                        } else {
                            format!("{host}/{mask}")
                        },
                        attr("port").to_owned(),
                        attr("proto").to_owned(),
                    ));
                }
                "Rc" => {
                    let proto = attr("proto").to_ascii_lowercase();
                    let kind = attr("type").to_ascii_lowercase();
                    if matches!(kind.as_str(), "l3" | "ip")
                        && matches!(proto.as_str(), "" | "tcp" | "6" | "udp" | "17" | "all")
                        && (attr("port").is_empty() || proto.is_empty())
                    {
                        networks.push((attr("host").into(), attr("port").into(), proto));
                        continue;
                    }
                    if !matches!(kind.as_str(), "tcp" | "udp" | "l3" | "1" | "" | "ip") {
                        continue;
                    }
                    let channel = match (kind.as_str(), proto.as_str()) {
                        ("tcp", "udp" | "17") | ("udp", "tcp" | "6") => continue,
                        ("tcp", "" | "all") | (_, "tcp" | "6") => Channel::UserspaceTcp,
                        ("udp", "" | "all") | (_, "udp" | "17") => Channel::UserspaceUdp,
                        (_, "all") => Channel::Userspace,
                        _ => continue,
                    };
                    if attr("port").is_empty() {
                        continue;
                    }
                    let ports = parse_port_policy(attr("port")).map_err(|_| Fault::AccessDenied)?;
                    for host in attr("host").split([',', ';']).map(str::trim) {
                        let Some(pattern) = pattern(host) else {
                            continue;
                        };
                        add_ports(&mut policy.grants, pattern, &ports, channel)?;
                    }
                }
                "Dns" => policy.add_dns(attr("filter"), attr("dnsserver"), attr("data"))?,
                _ => {}
            }
        }
        policy.add_l3(&networks)?;
        Ok(policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn missing_resources_use_only_positive_routes_then_manual_destinations() {
        let manual = Resource {
            pattern: Pattern::parse("10.1.2.3").unwrap(),
            first: 22,
            last: 22,
            channel: Channel::Manual,
        };
        let dst = Target::new("10.1.2.3", 22).unwrap();
        for doc in [
            "",
            "<Resource/>",
            "<Resource><Rc proto='udp' port='53' host='10.4.0.1'/></Resource>",
        ] {
            let mut p = Policy::parse(doc.as_bytes(), vec![]).unwrap();
            assert!(!p.grants.iter().any(|r| r.channel.supports(Transport::Tcp)));
            let has_udp = !p.grants.is_empty();
            p.with_manual(std::slice::from_ref(&manual)).unwrap();
            assert!(p.allows(&dst));
            assert_eq!(p.grants.allows_for(&dst, Transport::Udp), !has_udp);
            assert!(!p.allows(&Target::new("10.1.2.3", 23).unwrap()));
        }
        for doc in [
            "<Resource><Exclude><Route network='10.1.0.0/16'/></Exclude></Resource>",
            "<Resource><Rc action='deny' proto='tcp' port='22' host='10.1.2.3'/></Resource>",
            "<Resource><Rc action='deny' proto='udp' port='22' host='10.1.2.3'/></Resource>",
            "<Resource><Rc enabled='0' proto='udp' port='22' host='10.1.2.3'/></Resource>",
            "<Resource><Route action='deny' network='10.1.0.0/16'/></Resource>",
        ] {
            let mut p = Policy::parse(doc.as_bytes(), vec![]).unwrap();
            p.with_manual(std::slice::from_ref(&manual)).unwrap();
            assert!(!p.allows(&dst));
            assert!(!p.grants.allows_for(&dst, Transport::Udp));
        }
        let mut p = Policy::parse(
            br#"<Resource><Route network="10.2.3.0" mask="255.255.255.0" port="443"/></Resource>"#,
            vec![],
        )
        .unwrap();
        p.with_manual(&[manual]).unwrap();
        assert!(p.allows(&Target::new("10.2.3.1", 443).unwrap()));
        assert!(!p.allows(&Target::new("10.2.3.1", 80).unwrap()));
        assert!(!p.allows(&dst));
        let mut p = Policy::parse(br#"<Resource><Route network="10.2.0.0/16"/><Rc type="ip" proto="tcp" host="10.1.2.3" port="22"/></Resource>"#,vec![]).unwrap();
        p.add_l3(&[("10.8.0.0/16".into(), "".into(), "tcp".into())])
            .unwrap();
        assert_eq!(
            p.grants
                .iter()
                .filter(|r| r.channel.supports(Transport::Tcp))
                .count(),
            1
        );
        assert!(p.allows(&dst));
    }

    #[test]
    fn udp_and_tcp_service_ports_and_dns_bounds_stay_separate() {
        let mut p = Policy::parse(
            br#"<Resource>
            <Rc proto="17" port="443" host="video.test"/>
            <Rc proto="tcp" port="8443" host="10.1.2.3"/>
            <Rc type="udp" proto="tcp" port="53" host="other.test"/>
            <Route network="10.1.0.0/16" proto="udp" port="443"/>
        </Resource>"#,
            vec![],
        )
        .unwrap();
        p.add_l3(&[("10.2.0.0/16".into(), "".into(), "all".into())])
            .unwrap();
        let udp = Transport::Udp;
        let named = Target::new("video.test", 443).unwrap();
        let ip = Target::new("10.1.2.3", 443).unwrap();
        let tcp = Target::new("10.1.2.3", 8443).unwrap();
        assert!(p.grants.allows_for(&named, udp));
        assert!(!p.allows(&named));
        assert!(!p.grants.allows_for(&ip, udp));
        assert!(p.allows_resolution(&ip, udp));
        assert!(!p.allows_resolution(&Target::new("10.2.2.3", 443).unwrap(), udp));
        assert!(!p.allows_resolution(&ip, Transport::Tcp));
        assert!(p.allows(&tcp));
        assert!(!p.allows_resolution(&tcp, udp));
        assert!(
            !p.grants
                .allows_if(&Target::new("other.test", 53).unwrap(), |_| true)
        );
    }

    #[test]
    fn tunnel_prefix_bounds_dns_for_named_services_without_publishing_raw_ips() {
        let xml = br#"<Resource><Rc type="tcp" host="db.test" port="5432"/></Resource>"#;
        let cfg = ec_compat::config::parse_gateway_configuration(br#"<Conf><L3VPN iptunDns="10.1.2.53"><Routes><Route ip="10.1.2.0" mask="24" port="5432"/></Routes></L3VPN></Conf>"#).unwrap();
        let p = Policy::from_gateway(xml, cfg).unwrap();
        let addr = Target::new("10.1.2.3", 5432).unwrap();
        assert!(p.allows(&Target::new("db.test", 5432).unwrap()));
        assert!(!p.allows(&addr));
        assert!(p.allows_resolution(&addr, Transport::Tcp));
        assert!(!p.allows_resolution(&Target::new("10.1.3.3", 5432).unwrap(), Transport::Tcp));
        assert!(!p.allows_resolution(&Target::new("10.1.2.3", 22).unwrap(), Transport::Tcp));
        assert_eq!(p.servers, [Ipv4Addr::new(10, 1, 2, 53)]);
        let cfg = ec_compat::config::parse_gateway_configuration(br#"<Conf><L3VPN iptunRoute="10.1.2.0/24"><Exclude><Routes><Route ip="10.1.2.3"/></Routes></Exclude></L3VPN></Conf>"#).unwrap();
        let mut restricted = Policy::from_gateway(b"<Resource/>", cfg).unwrap();
        restricted
            .with_manual(&[Resource {
                pattern: Pattern::parse("10.1.2.3").unwrap(),
                first: 5432,
                last: 5432,
                channel: Channel::Manual,
            }])
            .unwrap();
        assert!(!restricted.allows_resolution(&addr, Transport::Tcp));
    }

    #[test]
    fn dns_filters_use_only_their_own_most_specific_resolvers() {
        let p=Policy::parse(br#"<Resource><Dns filter="corp.test" dnsserver="10.1.0.53;10.1.0.54"/><Dns filter="*.hr.corp.test" dnsserver="10.2.0.53"/></Resource>"#,vec![Ipv4Addr::new(10,0,0,53)]).unwrap();
        assert_eq!(
            p.servers_for("db.hr.corp.test"),
            [Ipv4Addr::new(10, 2, 0, 53)]
        );
        assert_eq!(
            p.servers_for("git.corp.test"),
            [Ipv4Addr::new(10, 1, 0, 53), Ipv4Addr::new(10, 1, 0, 54)]
        );
        assert_eq!(
            p.servers_for("differentcorp.test"),
            [Ipv4Addr::new(10, 0, 0, 53)]
        );
    }
    #[test]
    fn gateway_dns_wins_over_an_identical_saved_domain_until_withdrawn() {
        let manual = Resource {
            pattern: Pattern::parse("*.office.test").unwrap(),
            first: 443,
            last: 443,
            channel: Channel::ManualDns,
        };
        for (xml, channel) in [
            (
                "<Resource><Dns filter='*.office.test' dnsserver='10.1.0.53'/></Resource>",
                Channel::GatewayDns,
            ),
            ("<Resource/>", Channel::ManualDns),
        ] {
            let mut p = Policy::parse(xml.as_bytes(), vec![]).unwrap();
            p.with_manual(std::slice::from_ref(&manual)).unwrap();
            assert_eq!(p.grants.len(), 1);
            assert_eq!(p.grants[0].channel, channel);
            assert!(p.allows(&Target::new("db.office.test", 443).unwrap()));
            assert!(!p.allows_resolution(&Target::new("10.1.0.1", 443).unwrap(), Transport::Tcp));
        }
    }

    #[test]
    fn vpn_dns_suffix_and_manual_selection_still_need_authorized_ipv4() {
        let mut p = Policy::parse(br#"<Resource><Dns filter="Corp.Test;*.project.test" data="a:db.example:10.1.2.3" /><Route network="10.1.2.0/24"/></Resource>"#,vec![]).unwrap();
        p.with_manual(&[Resource {
            pattern: Pattern::parse("git.example").unwrap(),
            first: 22,
            last: 22,
            channel: Channel::ManualDns,
        }])
        .unwrap();
        for host in [
            "corp.test",
            "host.corp.test",
            "db.example",
            "a.project.test",
            "git.example",
        ] {
            assert!(p.allows(&Target::new(host, 22).unwrap()));
        }
        for host in ["project.test", "othercorp.test", "10.1.3.1", "git.example"] {
            assert!(!p.allows(&Target::new(host, 443).unwrap()));
        }
        assert!(p.allows(&Target::new("10.1.2.3", 443).unwrap()));
    }

    #[test]
    fn never_turn_dns_web_or_ambiguous_protocol_into_authorization() {
        let xml=br#"<Resource><Dns data="a:db.test:10.1.0.7;b:private.test:10.1.0.8" dnsserver="192.0.2.53"/>
        <Rcs><Rc host="db.test;10.1.0.1~10.1.0.7;10.2.0.1/255.255.0.0" proto="tcp" port="22,5432-5433"/>
        <Rc host="web.test" type="web" proto="https" port="443"/>
        <Rc host="dns.test" proto="udp" port="53"/><Rc host="other.test" type="1" port="22"/></Rcs></Resource>"#;
        let p = Policy::parse(xml, vec![]).unwrap();
        assert_eq!(p.servers.len(), 1);
        for (name, port, expected) in [
            ("db.test", 22, true),
            ("10.1.0.7", 5432, true),
            ("10.1.0.8", 5432, false),
            ("10.2.9.8", 5433, true),
            ("db.test", 80, false),
            ("web.test", 443, false),
            ("other.test", 22, false),
            ("dns.test", 53, false),
            ("private.test", 22, false),
        ] {
            assert_eq!(p.allows(&Target::new(name, port).unwrap()), expected);
        }
        assert!(
            Policy::parse(
                b"<Resource><Rc host='x' port='x' proto='tcp'/></Resource>",
                vec![]
            )
            .is_err()
        );
    }
}
