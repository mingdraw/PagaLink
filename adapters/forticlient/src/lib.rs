#![forbid(unsafe_code)]

mod ppp;

use async_trait::async_trait;
use pagalink_contracts::{
    wire::{ChallengeKind, GatewayInfo, SessionId},
    *,
};
use pagalink_transport::{Adapter, Prompts, Tunnel};
use pagalink_vpn_net::{
    Gateway,
    http::Portal,
    ip::{self, Lease, Policy},
};
use roxmltree::{Document, ParsingOptions};
use std::{borrow::Cow, collections::BTreeMap, sync::Arc, time::Duration};
use tokio::time::timeout;
use url::form_urlencoded;
use zeroize::Zeroizing;

pub struct FortiClient;
const AGENT: &str = concat!("PagaLink/", env!("CARGO_PKG_VERSION"));
const IDENTITY: (&str, &str) = ("Accept-Encoding", "identity");
const FORM: &[(&str, &str)] = &[
    ("Content-Type", "application/x-www-form-urlencoded"),
    IDENTITY,
    ("Cache-Control", "no-store"),
];

fn encode(values: &[(&str, &str)]) -> Zeroizing<String> {
    let mut fields = form_urlencoded::Serializer::new(String::new());
    for (k, v) in values {
        fields.append_pair(k, v);
    }
    Zeroizing::new(fields.finish())
}

/// FortiOS uses a comma-separated AJAX response. Some versions use '&'
/// instead. Split before percent-decoding so encoded delimiters stay data.
fn login_fields(text: &str) -> Result<BTreeMap<Cow<'_, str>, Cow<'_, str>>> {
    if text.contains("saml/") || text.contains("saml_login") {
        return Err(Fault::LoginForm);
    }
    let mut fields = BTreeMap::new();
    for section in text.trim().split([',', '\r', '\n']) {
        for (key, value) in form_urlencoded::parse(section.trim().as_bytes()) {
            if matches!(
                key.as_ref(),
                "ret" | "tokeninfo" | "reqid" | "polid" | "grp" | "portal" | "peer" | "magic"
            ) && fields.insert(key, value).is_some()
            {
                return Err(Fault::LoginForm);
            }
        }
    }
    Ok(fields)
}

fn has_session(portal: &Portal) -> bool {
    portal.cookie("SVPNCOOKIE").is_some_and(|value| {
        let value = value.trim_matches('"');
        !value.is_empty() && !value.eq_ignore_ascii_case("deleted")
    })
}

async fn login(
    portal: &mut Portal,
    p: &Profile,
    password: &Secret,
    prompts: &Prompts,
) -> Result<()> {
    let body = encode(&[
        ("username", &p.username),
        ("credential", password.expose()),
        ("realm", &p.realm),
        ("ajax", "1"),
        ("just_logged_in", "1"),
    ]);
    let reply = portal
        .request("POST", "/remote/logincheck", FORM, &body)
        .await?;
    drop(body);
    match reply.status {
        200 | 401 => {}
        403 | 405 => return Err(Fault::Authentication),
        _ => return Err(Fault::LoginForm),
    }
    let values = login_fields(reply.text().map_err(|_| Fault::LoginForm)?)?;
    let value = |name: &str| values.get(name).map_or("", |s| s.as_ref());
    if value("ret") == "0" {
        return Err(Fault::Authentication);
    }
    if value("ret") == "6" {
        return Err(Fault::LoginForm);
    }
    if !value("tokeninfo").is_empty() || value("ret") == "4" {
        if has_session(portal) || (value("reqid").is_empty() && value("magic").is_empty()) {
            return Err(Fault::LoginForm);
        }
        let code = prompts.ask(ChallengeKind::Otp, vec![]).await?;
        if code.expose().trim().is_empty() {
            return Err(Fault::Authentication);
        }
        let body = encode(&[
            ("username", &p.username),
            ("realm", &p.realm),
            ("reqid", value("reqid")),
            ("polid", value("polid")),
            ("grp", value("grp")),
            ("portal", value("portal")),
            ("peer", value("peer")),
            ("code", code.expose()),
            ("code2", ""),
            ("magic", value("magic")),
        ]);
        let reply = portal
            .request("POST", "/remote/logincheck", FORM, &body)
            .await?;
        if matches!(reply.status, 401 | 403 | 405) {
            return Err(Fault::Authentication);
        }
        reply.ok()?;
        let values = login_fields(reply.text().map_err(|_| Fault::LoginForm)?)?;
        if values.get("ret").is_some_and(|v| v != "1") || values.contains_key("tokeninfo") {
            return Err(Fault::Authentication);
        }
    } else if reply.status != 200 || !matches!(value("ret"), "" | "1") {
        return Err(Fault::Authentication);
    }
    if !has_session(portal) {
        return Err(Fault::Authentication);
    }
    Ok(())
}

fn configuration(text: &str) -> Result<Policy> {
    let doc = Document::parse_with_options(
        text,
        ParsingOptions {
            nodes_limit: 32768,
            ..Default::default()
        },
    )
    .map_err(|_| Fault::ResourceResponse)?;
    let root = doc.root_element();
    if !root.has_tag_name("sslvpn-tunnel") {
        return Err(Fault::ResourceResponse);
    }
    let assigned = root
        .descendants()
        .filter(|n| n.has_tag_name("assigned-addr"))
        .find_map(|n| n.attribute("ipv4"))
        .ok_or(Fault::TunnelSetup)?;
    let mtu = root
        .attribute("mtu")
        .unwrap_or("1400")
        .parse::<usize>()
        .map_err(|_| Fault::ResourceResponse)?;
    let mut policy = Policy::new(
        assigned.parse().map_err(|_| Fault::TunnelSetup)?,
        mtu.min(1400),
    )?;
    for node in root.descendants().filter(|n| n.is_element()) {
        if node.ancestors().any(|a| a.has_tag_name("ipv6")) {
            continue;
        }
        match node.tag_name().name() {
            "dns" => {
                if let Some(domain) = node.attribute("domain") {
                    policy.domains.extend(Pattern::dns_filter(domain));
                }
                if let Some(ip) = node
                    .attribute("ip")
                    .filter(|s| !s.is_empty() && !s.contains(':'))
                {
                    policy
                        .dns
                        .push(ip.parse().map_err(|_| Fault::ResourceResponse)?);
                }
            }
            "split-tunnel-info" => {
                let exclude = match node.attribute("negate") {
                    Some("1" | "true") => true,
                    None | Some("0" | "false") => false,
                    _ => return Err(Fault::ResourceResponse),
                };
                for entry in node.children().filter(|n| n.is_element()) {
                    if !entry.has_tag_name("addr") {
                        return Err(Fault::ResourceResponse);
                    }
                    let addr = entry.attribute("ip").ok_or(Fault::ResourceResponse)?;
                    let mask = entry.attribute("mask").ok_or(Fault::ResourceResponse)?;
                    let net = ip::network(addr, mask)?;
                    if exclude {
                        policy.exclude.push(net);
                    } else {
                        policy.include.push(net);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(policy)
}

struct Allocation {
    portal: Portal,
    negotiated_mtu: usize,
    negotiated_dns: Vec<std::net::Ipv4Addr>,
}
impl Allocation {
    async fn configuration(&mut self) -> Result<Policy> {
        self.portal.disconnect();
        let response = self
            .portal
            .request("GET", "/remote/fortisslvpn_xml", &[IDENTITY], "")
            .await?;
        if matches!(response.status, 300..=399 | 401 | 403) || !has_session(&self.portal) {
            return Err(Fault::Reauthenticate);
        }
        response.ok().map_err(|_| Fault::ResourceResponse)?;
        configuration(response.text().map_err(|_| Fault::ResourceResponse)?)
    }
}

#[async_trait]
impl Lease for Allocation {
    async fn refresh(&mut self) -> Result<Policy> {
        let mut p = self.configuration().await?;
        p.mtu = p.mtu.min(self.negotiated_mtu);
        if p.dns.is_empty() {
            p.dns.clone_from(&self.negotiated_dns);
        }
        Ok(p)
    }
    async fn logout(&mut self) {
        self.portal.disconnect();
        let _ = self.portal.request("GET", "/remote/logout", &[], "").await;
    }
}

#[async_trait]
impl Adapter for FortiClient {
    fn plugin(&self) -> PluginInfo {
        Protocol::FortiClient
            .plugin()
            .info(env!("CARGO_PKG_VERSION"))
    }
    async fn check_gateway(
        &self,
        address: &GatewayAddress,
        pin: Option<[u8; 32]>,
        review: Option<pagalink_gateway_tls::Review>,
    ) -> Result<GatewayInfo> {
        Gateway::check(address, pin, review).await
    }
    async fn authenticate(
        &self,
        id: SessionId,
        p: Profile,
        password: Secret,
        prompts: Prompts,
    ) -> Result<Arc<dyn Tunnel>> {
        p.validate_login()?;
        if p.protocol != Protocol::FortiClient || password.expose().is_empty() {
            return Err(Fault::Authentication);
        }
        let mut portal = Portal::new(&p, &prompts, AGENT).await?;
        login(&mut portal, &p, &password, &prompts).await?;
        drop(password);
        prompts.preparing().await?;
        let mut allocation = Allocation {
            portal,
            negotiated_mtu: 1400,
            negotiated_dns: vec![],
        };
        let result = timeout(Duration::from_secs(45), async {
            // A tunnel-only portal need not expose the web UI or the legacy
            // HTML configuration. Only the authorized XML can grant routes.
            let mut policy = allocation.configuration().await?;
            // Use the verified origin (including its non-default port) for
            // virtual hosts. Successful gateways can switch directly to PPP.
            let mut stream = allocation
                .portal
                .send("GET", "/remote/sslvpn-tunnel", &[IDENTITY], "")
                .await?;
            let codec =
                ppp::negotiate(&mut stream, &mut policy)
                    .await
                    .map_err(|err| match err {
                        Fault::Protocol | Fault::Network | Fault::GatewayTransfer => {
                            Fault::TunnelSetup
                        }
                        Fault::Authentication | Fault::LoginForm => Fault::Reauthenticate,
                        _ => err,
                    })?;
            Ok::<_, Fault>((policy, stream, codec))
        })
        .await
        .unwrap_or(Err(Fault::GatewayTimeout));
        let (policy, stream, codec) = match result {
            Ok(v) => v,
            Err(e) => {
                let _ = timeout(Duration::from_secs(2), allocation.logout()).await;
                return Err(e);
            }
        };
        allocation.negotiated_mtu = policy.mtu;
        allocation.negotiated_dns.clone_from(&codec.dns);
        ip::start(id, policy, stream, codec, Some(Box::new(allocation))).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn login_result_and_challenge_fields_are_not_url_paths() {
        let fields = login_fields("ret=1,redir=/remote/index&lang=zh").unwrap();
        assert_eq!(fields["ret"], "1");
        let fields =
            login_fields("ret=4,tokeninfo=ftm,reqid=42,grp=staff%2Cdev%26ops&magic=a%2Bb%3D")
                .unwrap();
        assert_eq!(fields["grp"], "staff,dev&ops");
        assert_eq!(fields["magic"], "a+b=");
        assert_eq!(fields["reqid"], "42");
        assert_eq!(login_fields("ret=0,ret=1"), Err(Fault::LoginForm));
        assert_eq!(
            login_fields("ret=1,redir=/remote/saml/login"),
            Err(Fault::LoginForm)
        );
    }

    #[test]
    fn split_exclusions_are_independent_of_includes() {
        let sample = r#"<sslvpn-tunnel><assigned-addr ipv4="10.10.0.2"/><ipv4><dns ip="10.0.0.53" domain="office.test"/><split-tunnel-info><addr ip="10.0.0.0" mask="255.0.0.0"/></split-tunnel-info><split-tunnel-info negate="1"><addr ip="10.1.0.0" mask="255.255.0.0"/></split-tunnel-info></ipv4></sslvpn-tunnel>"#;
        let p = configuration(sample).unwrap();
        assert_eq!(p.include[0].prefix_len(), 8);
        assert_eq!(p.exclude[0].prefix_len(), 16);
        assert_eq!(p.dns.len(), 1);
        assert!(p.domains.iter().any(|p| p.matches("db.office.test")));
        assert!(configuration(&sample.replace("negate=\"1\"", "negate=\"other\"")).is_err());
        assert!(configuration(&sample.replace("255.255.0.0", "255.0.255.0")).is_err());
    }
}
