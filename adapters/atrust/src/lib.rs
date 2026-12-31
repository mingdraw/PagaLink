//! Only use managed TCP/UDP services and explicitly granted DNS inside this session.
#![forbid(unsafe_code)]
mod diagnostics;
mod dns;
mod returning;
use async_trait::async_trait;
use libreatrust_core::{
    self as atr, AtrClient, AuthChallenge, AuthConfig, AuthSession, ClientConfig,
    PasswordLoginInput, RouteDecision,
};
use pagalink_contracts::{wire::*, *};
use pagalink_transport::{Adapter, Dial, Prompts, Tcp, Tunnel, Udp, blocking};
use std::sync::{Arc, Mutex};

pub struct ATrust;
struct Session {
    profile: Uuid,
    returning: Arc<returning::Returning>,
    login_path: LoginPath,
    auth: AuthConfig,
    state: Arc<Mutex<Authorized>>,
    reports: Arc<Mutex<diagnostics::Reports>>,
}
struct Authorized {
    client: AtrClient,
    grants: Grants,
    excluded: Arc<DnsExclusions>,
    selectors: Vec<Resource>,
    cache: dns::ScopedCache,
    revision: u64,
    terminal: Option<Secret>,
}

fn classify(e: atr::AtrError) -> Fault {
    use atr::AtrError::*;
    use atr::HttpFailure as H;
    use atr::TcpFailure as T;
    match e {
        Tcp(failure) => match failure {
            T::Resolve => Fault::NodeDns,
            T::Connect => Fault::NodeConnect,
            T::Tls => Fault::NodeTls,
            T::Certificate => Fault::NodeCertificate,
            T::Issuer => Fault::NodeIssuer,
            T::Name => Fault::NodeName,
            T::Validity {
                expired,
                boundary,
                port,
                published,
                attempted,
            } => Fault::NodeValidity {
                expired,
                boundary,
                port,
                published,
                attempted,
            },
            T::Changed => Fault::NodeChanged,
            T::Timeout => Fault::NodeTimeout,
            T::Closed => Fault::NodeClosed,
            T::InvalidResponse => Fault::NodeResponse,
            T::Rejected(code) => Fault::NodeRejected(code),
            T::Destination(2) => Fault::TargetDenied,
            T::Destination(code @ (3 | 4)) => Fault::TargetUnreachable(code),
            T::Destination(5) => Fault::TargetRefused,
            T::Destination(code) => Fault::TargetFailure(code),
        },
        Http(H::Certificate) => Fault::Certificate,
        Http(H::UnknownIssuer) => Fault::CertificateIssuer,
        Http(H::WrongHost) => Fault::CertificateName,
        Http(H::CertificateTime) => Fault::CertificateTime,
        Http(H::CertificateChanged) => Fault::CertificateChanged,
        Http(H::Tls) => Fault::GatewayTls,
        Http(H::Timeout) => Fault::GatewayTimeout,
        Http(H::Refused) => Fault::GatewayRefused,
        Http(H::Connect) => Fault::GatewayConnect,
        Http(H::Transfer) => Fault::GatewayTransfer,
        Http(H::Status(code @ 300..=399)) => Fault::AuthRedirect(code),
        Http(H::Status(code)) => Fault::AuthHttp(code),
        Http(H::SmsRequest {
            issue,
            status,
            code,
            retry_after,
        }) => Fault::SmsRequest {
            problem: match issue {
                atr::SmsIssue::Quota => SmsProblem::Quota,
                atr::SmsIssue::RateLimited => SmsProblem::RateLimited,
                atr::SmsIssue::NoPhone => SmsProblem::NoPhone,
                atr::SmsIssue::Captcha => SmsProblem::Captcha,
                atr::SmsIssue::Rejected => SmsProblem::Rejected,
                atr::SmsIssue::Unconfirmed => SmsProblem::Unconfirmed,
            },
            http: status,
            code,
            retry_after,
        },
        Http(H::Terminal(code)) => AuthProblem::terminal_reply(code)
            .map_or(Fault::AuthResponse, |issue| {
                Fault::AuthRejected(issue, Some(code))
            }),
        Http(H::ReportRejected(code)) => Fault::AuthRejected(AuthProblem::ReportRejected, code),
        Http(H::CheckRejected(code)) => Fault::AuthRejected(AuthProblem::CheckRejected, code),
        Http(H::BindingRejected(code)) => Fault::AuthRejected(AuthProblem::BindingRejected, code),
        Http(H::ReplacementRejected(code)) => {
            Fault::AuthRejected(AuthProblem::ReplacementRejected, code)
        }
        Http(H::BindingRequired) => Fault::AuthRejected(AuthProblem::TerminalRequired, None),
        Http(H::BindingLimit) => Fault::AuthRejected(AuthProblem::TerminalLimit, None),
        Http(H::LinkUnavailable) => Fault::AuthRejected(AuthProblem::TerminalReport, None),
        Http(H::ResourceRejected) => Fault::ResourceResponse,
        Http(H::ConfigRejected(code)) => Fault::AuthRejected(AuthProblem::Configuration, code),
        Http(H::PasswordRejected(issue, code)) => Fault::AuthRejected(
            match issue {
                atr::PasswordIssue::Domain => AuthProblem::Realm,
                atr::PasswordIssue::Credentials => AuthProblem::Credentials,
                atr::PasswordIssue::Locked => AuthProblem::Locked,
                atr::PasswordIssue::Other => AuthProblem::Password,
            },
            code,
        ),
        Http(H::AuthConfig) => Fault::AuthConfig,
        Http(H::PasswordResponse) | ParseFailed(_) => Fault::AuthResponse,
        Unauthorized(_) => Fault::Authentication,
        ChallengeRequired(_) | Unsupported(_) => Fault::Unsupported,
        CryptoFailed(_) => Fault::AuthParameters,
        NetworkFailed(_) => Fault::Gateway,
        NotFound(_) => Fault::AccessDenied,
        InvalidState(_) => Fault::Reauthenticate,
        _ => Fault::Gateway,
    }
}

fn auth_config(gateway: &Target) -> AuthConfig {
    AuthConfig {
        server_host: gateway.host.clone(),
        server_port: gateway.port,
        io_timeout_ms: 12000,
        ..Default::default()
    }
}

// Both preview and authentication must agree on which methods can use a
// password. Names are for display only. Never follow an advertised login URL.
fn login_methods(methods: Vec<atr::AuthMethodInfo>) -> Result<LoginMethods> {
    let mut result = LoginMethods::default();
    for method in methods {
        let name = method.auth_name;
        if method.auth_type.eq_ignore_ascii_case("auth/psw") {
            let domain = method.login_domain.ok_or(Fault::AuthConfig)?;
            if let Some(existing) = result
                .passwords
                .iter_mut()
                .find(|r| r.domain.eq_ignore_ascii_case(&domain))
            {
                if existing.name.is_empty() {
                    existing.name = name;
                }
            } else {
                result.passwords.push(LoginRealm { name, domain });
            }
        } else {
            result.other.push(name);
        }
        if result.passwords.len() + result.other.len() > LoginRealm::MAX_CHOICES {
            return Err(Fault::AuthConfig);
        }
    }
    result.valid().then_some(result).ok_or(Fault::AuthConfig)
}

pub async fn inspect_methods(
    address: &GatewayAddress,
    pin: Option<[u8; 32]>,
    review: Option<pagalink_gateway_tls::Review>,
) -> Result<LoginMethods> {
    if address.scheme != Scheme::Https || !address.target.valid() {
        return Err(Fault::InvalidGateway);
    }
    atr::set_verbose_logging(false);
    let cfg = AuthConfig {
        gateway_sha256: pin,
        certificate_review: review,
        ..auth_config(&address.target)
    };
    blocking(move || {
        let session = AuthSession::new(cfg).map_err(classify)?;
        login_methods(session.inspect_methods().map_err(classify)?)
    })
    .await
}

fn password_realm(
    username: &str,
    configured: &str,
    selected: bool,
    methods: LoginMethods,
    prompts: &Prompts,
) -> Result<String> {
    let mut choices = methods.passwords;
    // The password form was opened for a particular gateway method. If
    // that method disappears, never send these credentials to its successor.
    if selected {
        return choices
            .into_iter()
            .find(|choice| choice.domain.eq_ignore_ascii_case(configured))
            .map(|choice| choice.domain)
            .ok_or(Fault::RealmChanged);
    }
    if choices.is_empty() {
        // An empty list gives us no information about the gateway's default.
        return if methods.other.is_empty() {
            Ok(configured.to_owned())
        } else {
            Err(Fault::NoPasswordMethod)
        };
    }
    // Never replace a user-specified realm or reinterpret an email address.
    if !configured.is_empty() || username.contains('@') {
        return Ok(configured.to_owned());
    }
    if choices.len() == 1 {
        return Ok(choices.remove(0).domain);
    }
    let selection = prompts.ask_blocking(ChallengeKind::LoginRealm(choices.clone()), vec![])?;
    let index = selection
        .expose()
        .parse::<usize>()
        .map_err(|_| Fault::Protocol)?;
    choices
        .get(index)
        .map(|choice| choice.domain.clone())
        .ok_or(Fault::Protocol)
}

fn resources(snapshot: &atr::ResourceSnapshot) -> Result<Vec<Resource>> {
    let mut rules = vec![];
    let mut push = |pattern, first: u16, last: u16, protocol: &str, group: &str| {
        let grant = Resource {
            pattern,
            first: first.max(1),
            last,
            channel: match protocol {
                "all" => Channel::NativeBoth,
                "tcp" => Channel::NativeTcp,
                "udp" => Channel::NativeUdp,
                _ => return,
            },
        };
        if snapshot.best_nodes.contains_key(group) && grant.valid() {
            rules.push(grant);
        }
    };
    for (name, r) in snapshot
        .domain_resources
        .iter()
        .chain(snapshot.additional_domains.iter().map(|(d, r)| (d, r)))
    {
        let wildcard;
        let name = if name.starts_with('.') {
            wildcard = format!("*{name}");
            &wildcard
        } else {
            name
        };
        if !name.contains(':')
            && let Ok(pattern) = Pattern::parse(name)
        {
            push(
                pattern,
                r.port_min,
                r.port_max,
                &r.protocol,
                &r.node_group_id,
            );
        }
    }
    for r in &snapshot.ip_resources {
        push(
            Pattern::Range(r.ip_min, r.ip_max),
            r.port_min,
            r.port_max,
            &r.protocol,
            &r.node_group_id,
        );
    }
    // Sort once, after DNS selectors and manual rules have been applied.
    Ok(rules)
}

fn parse_snapshot(bytes: &[u8], host: &str) -> Result<atr::ResourceSnapshot> {
    // The SDK already checked HTTP and gateway status. A successful empty
    // list, including omitted node configuration, revokes every prior grant.
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(atr::ResourceSnapshot::default());
    }
    if let Ok(snapshot) = atr::parse_resource_bytes(bytes, host) {
        return Ok(snapshot);
    }
    let payload: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| Fault::ResourceResponse)?;
    let empty = |value: &serde_json::Value| {
        value.is_null()
            || value.as_array().is_some_and(Vec::is_empty)
            || value.as_object().is_some_and(|v| v.is_empty())
    };
    if payload.get("data").is_some_and(empty)
        || payload.pointer("/data/appList").is_some_and(empty)
        || payload.pointer("/data/appList/data").is_some_and(empty)
        || payload
            .pointer("/data/appList/data/appInfo")
            .is_some_and(empty)
        || payload
            .pointer("/data/appList/data/appInfo")
            .and_then(|s| s.as_array())
            .is_some_and(|list| {
                list.iter()
                    .all(|group| group.get("apps").is_some_and(empty))
            })
        || (payload.pointer("/data/sdpPolicy").is_some()
            && payload.pointer("/data/appList").is_none())
        || (payload.get("data").is_none()
            && payload.get("code").and_then(|c| c.as_i64()) == Some(0))
    {
        return Ok(atr::ResourceSnapshot::default());
    }
    Err(Fault::ResourceResponse)
}

fn load(auth: &mut AuthSession, client: &mut AtrClient) -> Result<Vec<Resource>> {
    let bytes = auth.client_resource_bytes().map_err(classify)?;
    let mut snapshot = parse_snapshot(&bytes, &client.client_config().server_host)?;
    // The SDK indexes IP resources in list order. A broad network must
    // not shadow the application id and node group for a specific service.
    // Only consider groups with a WAN endpoint, just as resources() does.
    // Preserve the gateway's order for ties and never try a different app
    // after a node has evaluated the requested destination.
    snapshot.ip_resources.sort_by_cached_key(|rule| {
        (
            !snapshot.best_nodes.contains_key(&rule.node_group_id),
            u32::from(rule.ip_max).saturating_sub(u32::from(rule.ip_min)),
            rule.port_max.saturating_sub(rule.port_min),
            rule.protocol == "all",
        )
    });
    let grants = resources(&snapshot)?;
    client.set_session(auth.session_material());
    client.set_resource(snapshot);
    Ok(grants)
}

#[async_trait]
impl Adapter for ATrust {
    fn plugin(&self) -> PluginInfo {
        Protocol::ATrust.plugin().info(env!("CARGO_PKG_VERSION"))
    }
    fn ipc_offer(&self) -> IpcOffer {
        Protocol::ATrust.plugin().ipc
    }
    async fn check_gateway(
        &self,
        address: &GatewayAddress,
        pin: Option<[u8; 32]>,
        review: Option<pagalink_gateway_tls::Review>,
    ) -> Result<GatewayInfo> {
        inspect_methods(address, pin, review)
            .await
            .map(GatewayInfo::LoginMethods)
    }
    async fn authenticate(
        &self,
        id: SessionId,
        cfg: Profile,
        password: Secret,
        prompts: Prompts,
    ) -> Result<Arc<dyn Tunnel>> {
        cfg.validate_login()?;
        if cfg.protocol != Protocol::ATrust
            || (password.expose().is_empty() && prompts.resume.is_none())
        {
            return Err(Fault::InvalidProfile);
        }
        let gateway = cfg.https_endpoint()?;
        atr::set_verbose_logging(false);
        blocking(move || {
            let (mut auth, methods, config, mut returning) =
                pagalink_gateway_tls::with_first_handshake_review(
                    cfg.certificate.as_ref().map(|cert| cert.sha256),
                    prompts.can_review_certificate(),
                    |pin, review| {
                        let config = AuthConfig {
                            login_domain: cfg.realm.clone(),
                            gateway_sha256: pin,
                            retain_login_cookies: cfg.auto_connect,
                            ..auth_config(&gateway)
                        };
                        let mut auth = AuthSession::new(AuthConfig {
                            certificate_review: review,
                            // Only login answers carry the request. The gateway still
                            // decides which challenges and approvals are required.
                            request_terminal_trust: true,
                            report_terminal_mac: prompts.report_atrust_mac,
                            ..config.clone()
                        })
                        .map_err(classify)?;
                        let mut returning = returning::Returning::new(&cfg)?;
                        let methods = returning.prepare(
                            &mut auth,
                            &prompts,
                            !password.expose().is_empty(),
                        )?;
                        Ok((auth, methods, config, returning))
                    },
                    |cert| {
                        prompts.confirm_certificate_blocking(
                            &cfg,
                            cert.sha256,
                            cert.not_after,
                            cert.name_matches,
                        )
                    },
                )?;
            let mut login_path = match &methods {
                returning::Prepared::Online(path) => *path,
                returning::Prepared::Password(_) => LoginPath::Password,
            };
            let mut expected_login = None;
            let mut challenge = if let returning::Prepared::Password(methods) = methods {
                let methods = login_methods(methods)?;
                let remember_choice = !cfg.realm_selected
                    && cfg.realm.is_empty()
                    && !cfg.username.contains('@')
                    && !methods.passwords.is_empty();
                let domain = password_realm(
                    &cfg.username,
                    returning.choice.as_deref().unwrap_or(&cfg.realm),
                    cfg.realm_selected || returning.choice.is_some(),
                    methods,
                    &prompts,
                )?;
                if remember_choice {
                    returning.choice = Some(domain.clone());
                }
                let login = PasswordLoginInput {
                    username: cfg.username.clone(),
                    password: password.expose().to_owned(),
                    login_domain: domain,
                };
                expected_login = Some(login.login_name());
                auth.submit_prepared_password(login).map_err(classify)?
            } else {
                AuthChallenge::Done(auth.session_material())
            };
            drop(password);
            for _ in 0..12 {
                challenge = match challenge {
                    AuthChallenge::Done(online) => {
                        // Some gateways include the selected domain in onlineInfo,
                        // others return only the submitted account.
                        if let Some(name) = &expected_login
                            && online.username != cfg.username
                            && online.username != *name
                        {
                            return Err(Fault::Reauthenticate);
                        }
                        prompts.preparing_blocking()?;
                        let mut client = AtrClient::new(ClientConfig {
                            server_host: gateway.host,
                            server_port: gateway.port,
                            gateway_sha256: config.gateway_sha256,
                            skip_node_certificate_check: cfg.skip_node_certificate_check,
                            auto_detect_interface: false,
                            connect_timeout_ms: 10000,
                            io_timeout_ms: 12000,
                            ..Default::default()
                        })
                        .map_err(classify)?;
                        let first = match load(&mut auth, &mut client) {
                            Err(Fault::Authentication | Fault::AuthHttp(401))
                                if login_path.passwordless() =>
                            {
                                prompts.session_expired_blocking(
                                    returning.terminal(&auth, &online.username),
                                )?;
                                return Err(Fault::Reauthenticate);
                            }
                            other => other?,
                        };
                        return Ok(Arc::new(Session {
                            profile: cfg.id,
                            returning: Arc::new(returning),
                            login_path,
                            auth: config,
                            reports: Arc::default(),
                            state: Arc::new(Mutex::new(Authorized {
                                client,
                                grants: first.into(),
                                excluded: Arc::default(),
                                selectors: vec![],
                                cache: dns::ScopedCache::new(id),
                                revision: 0,
                                terminal: None,
                            })),
                        }) as Arc<dyn Tunnel>);
                    }
                    AuthChallenge::ConfirmDeviceBinding { report_link } => {
                        let kind = ChallengeKind::ATrustBind { report_link };
                        let expected = kind.confirmation().ok_or(Fault::Protocol)?;
                        let answer = prompts.ask_blocking(kind, vec![])?;
                        if !answer.matches(expected.as_bytes()) {
                            return Err(Fault::Cancelled);
                        }
                        auth.confirm_device_binding().map_err(classify)?
                    }
                    AuthChallenge::SelectTrustedDevices {
                        limit,
                        required,
                        devices,
                    } => {
                        let selection = TerminalSelection {
                            limit,
                            required,
                            devices: devices
                                .into_iter()
                                .map(|d| TrustedTerminal {
                                    name: d.name,
                                    platform: d.platform,
                                    bound_at: d.bound_at,
                                })
                                .collect(),
                        };
                        if !selection.valid() {
                            return Err(Fault::AuthRejected(AuthProblem::TerminalLimit, None));
                        }
                        let answer = prompts.ask_blocking(
                            ChallengeKind::ATrustReplace(selection.clone()),
                            vec![],
                        )?;
                        let rows = selection.selected(&answer).ok_or(Fault::Cancelled)?;
                        auth.replace_trusted_devices(&rows).map_err(classify)?
                    }
                    AuthChallenge::ConfirmSmsDispatch => {
                        let answer =
                            prompts.ask_blocking(ChallengeKind::ATrustSmsDispatch, vec![])?;
                        if !answer.matches(SEND_ATRUST_SMS.as_bytes()) {
                            return Err(Fault::Cancelled);
                        }
                        auth.request_sms_code().map_err(classify)?
                    }
                    AuthChallenge::NeedSmsCode {
                        custom,
                        previous,
                        status,
                        ..
                    } => {
                        let code = prompts.ask_blocking(
                            ChallengeKind::ATrustSms {
                                custom,
                                previous,
                                status,
                            },
                            vec![],
                        )?;
                        login_path = LoginPath::SmsVerified;
                        auth.submit_sms_code(code.expose()).map_err(classify)?
                    }
                    AuthChallenge::NeedCaptcha { image } => {
                        let reply = prompts.atrust_captcha_blocking(image)?;
                        if reply.report_link {
                            auth.submit_captcha_with_link(reply.value.expose())
                        } else {
                            auth.submit_captcha(reply.value.expose())
                        }
                        .map_err(classify)?
                    }
                    AuthChallenge::NeedCallbackUrl { .. } => return Err(Fault::Unsupported),
                };
            }
            Err(Fault::Authentication)
        })
        .await
    }
}

// Legacy records were already scoped to the profile's realm by the store.
// A new save carries the realm inside the authenticated payload as well.
fn decode_session(
    raw: &Secret,
    realm: &str,
) -> Result<(String, String, String, atr::SessionMaterial)> {
    serde_json::from_str(raw.expose())
        .or_else(|_| {
            serde_json::from_str(raw.expose())
                .map(|(origin, account, material)| (origin, account, realm.to_owned(), material))
        })
        .map_err(|_| Fault::Reauthenticate)
}

#[async_trait]
impl Tunnel for Session {
    fn take_atrust_tcp_reports(&self) -> Vec<ATrustTcpReport> {
        self.reports.lock().unwrap().drain()
    }
    fn login_path(&self) -> Option<LoginPath> {
        Some(self.login_path)
    }
    fn set_manual_routes(&self, routes: Vec<Resource>) -> Result<()> {
        if routes.len() > MAX_RESOURCES
            || !routes
                .iter()
                .all(|r| r.channel == Channel::ManualDns && r.manual())
        {
            return Err(Fault::InvalidTarget);
        }
        self.state.lock().unwrap().selectors = routes;
        Ok(())
    }
    fn dns_exclusions(&self) -> Option<Arc<DnsExclusions>> {
        Some(self.state.lock().unwrap().excluded.clone())
    }
    fn saved_session(&self) -> Option<Secret> {
        let guard = self.state.lock().unwrap();
        self.returning.active(guard.client.session()?.clone())
    }
    fn take_terminal_login(&self) -> Option<Secret> {
        self.state.lock().unwrap().terminal.take()
    }
    async fn resources(&self) -> Result<Grants> {
        {
            let mut state = self.state.lock().unwrap();
            if state.revision == 0 {
                let Authorized {
                    client,
                    selectors,
                    grants,
                    ..
                } = &mut *state;
                state.excluded = dns::selectors(client, selectors, grants.edit())?;
                state.revision = 1;
                state.cache.replace(1);
                return Ok(state.grants.clone());
            }
        }
        let state = self.state.clone();
        let config = self.auth.clone();
        let returning = self.returning.clone();
        blocking(move || {
            // AuthSession::client_resource_bytes caches forever per instance. Use
            // a fresh authenticated context to re-check login and fetch new ACLs.
            let mut next = state.lock().unwrap().client.clone();
            let material = next.session().cloned().ok_or(Fault::Reauthenticate)?;
            let expected = material.username.clone();
            let mut auth = AuthSession::new(config).map_err(classify)?;
            auth.continue_session(material);
            let mut grants = load(&mut auth, &mut next).map_err(|err| {
                if auth.logout_reason().is_some()
                    || matches!(err, Fault::Authentication | Fault::AuthHttp(401))
                {
                    let mut guard = state.lock().unwrap();
                    if guard.client.session().is_some() {
                        guard.terminal = returning.terminal(&auth, &expected);
                        guard.client.clear_session();
                    }
                    match auth.logout_reason() {
                        Some(reason) => Fault::SessionEnded(match reason {
                            atr::LogoutReason::Timeout => SessionEnd::Timeout,
                            atr::LogoutReason::Administrator => SessionEnd::Administrator,
                            atr::LogoutReason::OtherLogin => SessionEnd::OtherLogin,
                            atr::LogoutReason::OutsideHours => SessionEnd::OutsideHours,
                            atr::LogoutReason::Ended => SessionEnd::Ended,
                        }),
                        None => Fault::Reauthenticate,
                    }
                } else {
                    err
                }
            })?;
            let mut guard = state.lock().unwrap();
            if guard.client.session().is_none() {
                return Err(Fault::Cancelled);
            }
            guard.excluded = dns::selectors(&next, &guard.selectors, &mut grants)?;
            guard.client = next;
            guard.grants = grants.into();
            guard.revision += 1;
            guard.cache.replace(guard.revision);
            Ok(guard.grants.clone())
        })
        .await
    }
    async fn dial_tcp(&self, target: Target) -> Result<Tcp> {
        self.dial(target, None).await
    }
    async fn dial_udp(&self, target: Target) -> Result<Udp> {
        let (client, grants, excluded, cache, revision) = {
            let mut state = self.state.lock().unwrap();
            let rev = state.revision;
            (
                state.client.clone(),
                state.grants.clone(),
                state.excluded.clone(),
                state.cache.for_dial(rev, None),
                rev,
            )
        };
        let (ip, required) =
            dns::udp_destination(&client, &grants, &excluded, &cache, revision, target).await?;
        let current = || self.state.lock().unwrap().grants.same_instance(&grants);
        if !current() {
            return Err(Fault::Stale);
        }
        let socket = Arc::new(
            blocking(move || client.open_udp_tunnel(&ip.host, ip.port).map_err(classify)).await?,
        );
        if !current() {
            return Err(Fault::Stale);
        }
        Ok(Udp::new(required, move |mut link| async move {
            let (tx, mut rx) = link.split();
            let upload = async {
                loop {
                    let packet = rx.recv().await?;
                    if socket
                        .send_datagram(packet.to_vec())
                        .await
                        .map_err(classify)?
                        != packet.len()
                    {
                        return Err(Fault::Network);
                    }
                }
            };
            let download = async {
                loop {
                    let packet = socket.recv_datagram().await.map_err(classify)?;
                    tx.send(packet).await?;
                }
            };
            tokio::select! { result = upload => result, result = download => result }
        }))
    }
    async fn dial_with_nodes(&self, target: Target, trusted: Vec<NodeCertificate>) -> Result<Dial> {
        let gateway = Target::new(&self.auth.server_host, self.auth.server_port)?;
        if trusted.len() > NodeCertificate::LIMIT {
            return Err(Fault::Protocol);
        }
        let mut reviews = atr::NodeReviews::default();
        for cert in trusted {
            if cert.profile != self.profile || !cert.valid() {
                return Err(Fault::Protocol);
            }
            // An HTTP portal can be redirected to a different HTTPS port.
            if cert.gateway != gateway {
                continue;
            }
            reviews.approved.insert(
                cert.endpoint,
                pagalink_gateway_tls::ExpiredPeer {
                    sha256: cert.sha256,
                    chain_sha256: cert.chain_sha256,
                    expired_at: cert.expired_at,
                    name_matches: cert.name_matches,
                },
            );
        }
        let rejected = reviews.rejected.clone();
        match self.dial(target, Some(reviews)).await {
            Err(Fault::NodeValidity { expired: true, .. })
                if let Some((endpoint, peer)) = rejected.get() =>
            {
                Ok(Dial::Review(Box::new(NodeCertificate {
                    profile: self.profile,
                    gateway,
                    endpoint: endpoint.clone(),
                    sha256: peer.sha256,
                    chain_sha256: peer.chain_sha256,
                    expired_at: peer.expired_at,
                    name_matches: peer.name_matches,
                })))
            }
            result => result.map(Dial::Connected),
        }
    }
    async fn health(&self) -> Result<()> {
        let guard = self.state.lock().unwrap();
        let c = &guard.client;
        if c.session().is_some() && (guard.grants.is_empty() || c.best_node().is_some()) {
            Ok(())
        } else {
            Err(Fault::Reauthenticate)
        }
    }
    async fn shutdown(&self) {
        let mut state = self.state.lock().unwrap();
        state.client.clear_session();
        state.cache.replace(0);
    }
}

impl Session {
    async fn dial(&self, target: Target, reviews: Option<atr::NodeReviews>) -> Result<Tcp> {
        let (mut client, grants, excluded, cache, revision) = {
            let mut state = self.state.lock().unwrap();
            let revision = state.revision;
            (
                state.client.clone(),
                state.grants.clone(),
                state.excluded.clone(),
                state.cache.for_dial(revision, reviews.as_ref()),
                revision,
            )
        };
        client.node_reviews = reviews;
        let started = std::time::Instant::now();
        let domain = target.host.parse::<std::net::Ipv4Addr>().is_err();
        let dns::TcpDestination {
            service,
            named,
            resolved,
            path,
            required,
        } = dns::destination(&client, &grants, &excluded, &cache, revision, target)
            .await
            .inspect_err(|_| {
                if domain {
                    diagnostics::Trace::new(&self.reports, started, ATrustTcpPath::Unselected)
                        .selection_failed();
                }
            })?;
        if !self.state.lock().unwrap().grants.same_instance(&grants) {
            return Err(Fault::Stale);
        }
        // Select one destination before the handshake. A node refusal or a
        // failure after opening the stream never retries with another address.
        let trace = path.map(|path| diagnostics::Trace::new(&self.reports, started, path));
        let runtime = tokio::runtime::Handle::current();
        let (writer, upload) = tokio_util::io::simplex::new(4 * CHUNK);
        let reader = blocking(move || {
            atr::TcpTunnel::connect_stream_observed_on(
                &client,
                &service.host,
                service.port,
                resolved,
                &runtime,
                upload,
                trace.map(diagnostics::Trace::observer),
            )
            .map_err(classify)
        })
        .await?;
        if !self.state.lock().unwrap().grants.same_instance(&grants) {
            return Err(Fault::Stale);
        }
        let literal = named.is_none() && required.is_empty();
        let socket = Tcp::new(tokio::io::join(reader, writer), required).drain_on_read_error();
        if literal {
            return Ok(socket);
        }
        let state = Arc::downgrade(&self.state);
        Ok(socket.with_revalidation(move |original, required| {
            state.upgrade().is_some_and(|state| {
                let current = state.lock().unwrap();
                dns::permits_tcp(
                    &current.client,
                    &current.grants,
                    &current.excluded,
                    named.as_ref(),
                    original,
                    required,
                )
            })
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pagalink_transport::dns::Cache;

    #[test]
    fn dns_sharing_follows_the_exact_node_exceptions() {
        let mut scope = dns::ScopedCache::new(SessionId {
            profile: Uuid::new_v4(),
            generation: 1,
            boot: Uuid::new_v4(),
        });
        scope.replace(2);
        let mut reviews = atr::NodeReviews::default();
        let strict = scope.for_dial(2, Some(&reviews));
        reviews.approved.insert(
            "node.test:441".into(),
            pagalink_gateway_tls::ExpiredPeer {
                sha256: [1; 32],
                chain_sha256: [2; 32],
                expired_at: 1,
                name_matches: true,
            },
        );
        let reviewed = scope.for_dial(2, Some(&reviews));
        assert!(!Arc::ptr_eq(&strict, &reviewed));
        assert!(Arc::ptr_eq(&reviewed, &scope.for_dial(2, Some(&reviews))));
        reviews.approved.values_mut().next().unwrap().chain_sha256 = [3; 32];
        let changed = scope.for_dial(2, Some(&reviews));
        assert!(!Arc::ptr_eq(&reviewed, &changed));
        assert!(!Arc::ptr_eq(&changed, &scope.for_dial(2, None)));
    }

    fn dns_cache() -> Mutex<Cache> {
        Mutex::new(Cache::new(SessionId {
            profile: Uuid::new_v4(),
            generation: 1,
            boot: Uuid::new_v4(),
        }))
    }
    #[test]
    fn gateway_account_preserves_input_and_applies_a_realm_once() {
        for (username, realm, expected) in [
            ("alex.z", "", "alex.z"),
            ("alex.z", "engineering", "alex.z@engineering"),
            ("alex.z@example.test", "", "alex.z@example.test"),
            ("alex.z@example.test", "staff", "alex.z@example.test@staff"),
            ("alex.z@engineering", "engineering", "alex.z@engineering"),
        ] {
            let login = PasswordLoginInput {
                username: username.into(),
                password: String::new(),
                login_domain: realm.into(),
            };
            assert_eq!(login.login_name(), expected);
        }
    }

    #[test]
    fn gateway_errors_keep_only_the_category_or_http_status() {
        use atr::{AtrError as E, HttpFailure as H};
        for (source, expected) in [
            (E::Http(H::Certificate), Fault::Certificate),
            (E::Http(H::UnknownIssuer), Fault::CertificateIssuer),
            (E::Http(H::WrongHost), Fault::CertificateName),
            (E::Http(H::CertificateTime), Fault::CertificateTime),
            (E::Http(H::Connect), Fault::GatewayConnect),
            (E::Http(H::Tls), Fault::GatewayTls),
            (E::Http(H::Refused), Fault::GatewayRefused),
            (E::Http(H::AuthConfig), Fault::AuthConfig),
            (E::Http(H::Status(302)), Fault::AuthRedirect(302)),
            (E::Http(H::Status(403)), Fault::AuthHttp(403)),
            (E::Http(H::PasswordResponse), Fault::AuthResponse),
            (
                E::ParseFailed("private-response".into()),
                Fault::AuthResponse,
            ),
            (
                E::Unauthorized("private-response".into()),
                Fault::Authentication,
            ),
        ] {
            let failure = classify(source);
            assert_eq!(failure, expected);
            assert!(!failure.to_string().contains("private-response"));
        }
    }

    #[test]
    fn empty_publication_is_an_empty_snapshot_and_malformed_is_not() {
        for body in [
            "",
            "  ",
            r#"{"data":{}}"#,
            r#"{"data":{"sdpPolicy":{}}}"#,
            r#"{"data":{"appList":{"data":{"appInfo":[{"apps":[]}]}}}}"#,
            r#"{"data":{"appList":{"data":{"appInfo":[]}}}}"#,
        ] {
            assert!(
                resources(&parse_snapshot(body.as_bytes(), "vpn.example").unwrap())
                    .unwrap()
                    .is_empty()
            );
        }
        for body in [
            "not json",
            r#"{"data":{"appList":{"data":{"appInfo":[{}]}}}}"#,
            r#"{"code":42}"#,
        ] {
            assert!(matches!(
                parse_snapshot(body.as_bytes(), "vpn.example"),
                Err(Fault::ResourceResponse)
            ));
        }
    }
    #[test]
    fn only_explicit_transport_with_serving_node() {
        let data=br#"{"data":{"appList":{"data":{"appInfo":[{"apps":[{"id":"db","nodeGroupId":"n","addressList":[{"protocol":"tcp","port":"5432","host":"db.corp.test"},{"protocol":"udp","port":"53","host":"10.0.0.1"},{"protocol":"tcp","port":"22","host":"10.0.0.8"}]}]}],"config":{"nodeGroupConf":{"majorNodeGroup":{"id":"n"},"nodeGroupList":[{"id":"n","addressInfo":[{"type":"wan","address":"vpn.example"}]}]}}}}}}"#;
        let mut snapshot = atr::parse_resource_bytes(data, "vpn.example").unwrap();
        let two_ports=String::from_utf8_lossy(data).replace(
            r#""port":"5432","host":"db.corp.test"}"#,
            r#""port":"5432","host":"db.corp.test"},{"protocol":"tcp","port":"443","host":"db.corp.test"}"#);
        let both = atr::parse_resource_bytes(two_ports.as_bytes(), "vpn.example").unwrap();
        assert_eq!(resources(&both).unwrap().len(), 4);
        let mut client = AtrClient::new(ClientConfig {
            server_host: "vpn.example".into(),
            ..Default::default()
        })
        .unwrap();
        client.set_resource(both);
        for port in [443, 5432] {
            assert!(matches!(
                client.route_tcp("db.corp.test", port),
                RouteDecision::Managed(_)
            ));
        }
        let rules = resources(&snapshot).unwrap();
        assert_eq!(rules.len(), 3);
        let udp_allowed = |host, port| {
            rules
                .iter()
                .any(|r| r.allows_for(&Target::new(host, port).unwrap(), Transport::Udp))
        };
        assert!(udp_allowed("10.0.0.1", 53));
        assert!(!udp_allowed("10.0.0.8", 22));
        for (host, port, granted) in [
            ("db.corp.test", 5432, true),
            ("db.corp.test", 22, false),
            ("a.db.corp.test", 5432, false),
            ("10.0.0.8", 22, true),
            ("10.0.0.1", 53, false),
        ] {
            assert_eq!(
                rules
                    .iter()
                    .any(|r| r.allows(&Target::new(host, port).unwrap())),
                granted
            );
        }
        snapshot.best_nodes.clear();
        assert!(resources(&snapshot).unwrap().is_empty());
    }

    #[tokio::test]
    async fn nested_dns_exclusions_restrict_gateway_manual_and_cached_targets() {
        let mut client = AtrClient::new(ClientConfig {
            server_host: "vpn.example".into(),
            server_port: 443,
            auto_detect_interface: false,
            ..Default::default()
        })
        .unwrap();
        let payload = serde_json::json!({"data":{
            "appList":{"data":{"appInfo":[{"apps":[{"id":"svc","nodeGroupId":"n","addressList":[
                {"protocol":"udp","port":"53","host":"10.0.0.53"},
                {"protocol":"all","port":"22-443","host":"10.0.0.9"},
                {"protocol":"all","port":"22","host":"native.corp.test"},
                {"protocol":"tcp","port":"443","host":"*.app.test"}
            ]}]}],"config":{"nodeGroupConf":{"majorNodeGroup":{"id":"n"},"nodeGroupList":[
                {"id":"n","addressInfo":[{"type":"wan","address":"vpn.example"}]}
            ]}}}},
            "sdpPolicy":{"data":{"clientOption":{"dnsOptionV2":{
                "enable":1,"firstDNS":"10.0.0.53","autoGenerateTunnelApp":{
                    "enable":1,"dnsFilterConf":{"enable":1,
                        "whiteList":["*.CORP.Test.","*.skip.corp.test","api.blocked.corp.test"],
                        "blackList":["*.skip.corp.test", "blocked.corp.test;native.corp.test", "x.manual.test"]
                    }
                }
            }}}}
        }});
        let mut snapshot =
            parse_snapshot(&serde_json::to_vec(&payload).unwrap(), "vpn.example").unwrap();
        snapshot
            .dns_resource
            .insert("blocked.corp.test".into(), "10.0.0.9".parse().unwrap());
        let mut grants = resources(&snapshot).unwrap();
        client.set_resource(snapshot);
        let manual = ["blocked.corp.test", "*.manual.test"].map(|name| Resource {
            pattern: Pattern::parse(name).unwrap(),
            first: 1,
            last: u16::MAX,
            channel: Channel::ManualDns,
        });
        let excluded = dns::selectors(&client, &manual, &mut grants).unwrap();
        let grants: Grants = grants.into();
        for (name, allowed) in [
            ("db.corp.test", true),
            ("a.b.corp.test", true),
            ("corp.test", false),
            ("nocorp.test", false),
            ("skip.corp.test", true),
            ("db.skip.corp.test", false),
            ("blocked.corp.test", false),
            ("api.blocked.corp.test", false),
            ("x.manual.test", false),
            ("y.manual.test", true),
            ("native.corp.test", false),
            ("db.app.test", true),
            ("app.test", false),
        ] {
            let t = Target::new(name, 443).unwrap();
            assert_eq!(grants.allows(&t), allowed, "{name}");
        }
        let native = Target::new("native.corp.test", 22).unwrap();
        let cache = dns_cache();
        assert!(grants.allows(&native));
        let destination = dns::destination(&client, &grants, &excluded, &cache, 0, native.clone())
            .await
            .unwrap();
        assert!(destination.required.is_empty());
        assert_eq!(destination.service, native);
        assert!(destination.named.is_some());
        let t = Target::new("blocked.corp.test", 443).unwrap();
        assert!(matches!(
            dns::destination(&client, &grants, &excluded, &cache, 0, t).await,
            Err(Fault::AccessDenied)
        ));
        let answer = pagalink_transport::dns::Answer {
            addresses: vec!["10.0.0.9".parse().unwrap()],
            cnames: vec![native.host],
            ttl: std::time::Duration::from_secs(30),
        };
        // The alias also has a native app on this port. Neither a cached
        // answer nor an independent app authorizes DNS via that alias.
        let db = Target::new("db.corp.test", 22).unwrap();
        cache
            .lock()
            .unwrap()
            .insert(0, &db, answer, |t| grants.allows(t))
            .unwrap();
        assert!(matches!(
            dns::destination(&client, &grants, &excluded, &cache, 0, db.clone()).await,
            Err(Fault::AccessDenied)
        ));
        assert!(matches!(
            dns::udp_destination(&client, &grants, &excluded, &cache, 0, db).await,
            Err(Fault::AccessDenied)
        ));
    }

    #[tokio::test]
    async fn native_tcp_ignores_cached_dns_and_dns_only_dials_still_check_each_alias_and_port() {
        let mut client = AtrClient::new(ClientConfig {
            server_host: "vpn.example".into(),
            server_port: 443,
            auto_detect_interface: false,
            ..Default::default()
        })
        .unwrap();
        let body = serde_json::json!({"data":{"appList":{"data":{
            "appInfo":[{"apps":[
                {"id":"named","nodeGroupId":"a","addressList":[
                    {"protocol":"all","port":"443","host":"*.corp.test"},
                    {"protocol":"tcp","port":"80-443","host":"alias.site.test"},
                    {"protocol":"udp","port":"53","host":"10.0.0.53"},
                    {"protocol":"tcp","port":"443","host":"10.0.0.8"},
                    {"protocol":"tcp","port":"80","host":"10.0.0.9"}
                ]},
                {"id":"other","nodeGroupId":"b","addressList":[
                    {"protocol":"tcp","port":"443","host":"10.0.0.7"}
                ]}
            ]}],
            "config":{"nodeGroupConf":{"majorNodeGroup":{"id":"a"},"nodeGroupList":[
                {"id":"a","addressInfo":[{"type":"wan","address":"vpn.example"}]},
                {"id":"b","addressInfo":[{"type":"wan","address":"other.example"}]}
            ]}}
        }}}});
        let mut snapshot =
            parse_snapshot(&serde_json::to_vec(&body).unwrap(), "vpn.example").unwrap();
        snapshot.dns_server = Some("10.0.0.53".into());
        snapshot.dns_filters = vec!["*.corp.test".into()];
        let mut rules = resources(&snapshot).unwrap();
        client.set_resource(snapshot);
        let excluded = dns::selectors(&client, &[], &mut rules).unwrap();
        let mut grants: Grants = rules.into();
        let name = Target::new("login.corp.test", 443).unwrap();
        let alias = Target::new("alias.site.test", 443).unwrap();
        let cache = dns_cache();
        let answer = pagalink_transport::dns::Answer {
            addresses: [7, 9, 8]
                .map(|n| std::net::Ipv4Addr::new(10, 0, 0, n))
                .to_vec(),
            cnames: vec![alias.host.clone()],
            ttl: std::time::Duration::from_secs(30),
        };
        cache
            .lock()
            .unwrap()
            .insert(0, &name, answer, |t| grants.allows(t))
            .unwrap();
        // The DNS result is already cached. The wildcard application on
        // 443 still takes the name, without inheriting the cached CNAME.
        let native = dns::destination(&client, &grants, &excluded, &cache, 0, name.clone())
            .await
            .unwrap();
        assert_eq!(native.service, name);
        assert!(native.required.is_empty());
        assert_eq!(native.named.unwrap().app_id, "named");
        // The same name on port 80 is DNS-only. A native alias grant on
        // that port does not authorize its use in another service's chain.
        let name = Target::new(&name.host, 80).unwrap();
        let alias = Target::new(&alias.host, 80).unwrap();
        let dial = async |grants: &Grants| {
            dns::destination(&client, grants, &excluded, &cache, 0, name.clone()).await
        };
        assert!(matches!(dial(&grants).await, Err(Fault::AccessDenied)));
        let original = grants.clone();
        grants.edit().push(Resource {
            pattern: Pattern::parse(&alias.host).unwrap(),
            first: 80,
            last: 80,
            channel: Channel::GatewayDns,
        });
        let connected = dial(&grants).await.unwrap();
        assert_eq!(connected.service, Target::new("10.0.0.9", 80).unwrap());
        assert!(connected.named.is_none());
        assert_eq!(
            connected.required,
            [alias, Target::new("10.0.0.9", 80).unwrap()]
        );
        let valid = |grants: &Grants| {
            dns::permits_tcp(
                &client,
                grants,
                &excluded,
                connected.named.as_ref(),
                &name,
                &connected.required,
            )
        };
        assert!(valid(&grants));
        assert!(!valid(&original));
        grants.edit().push(Resource {
            pattern: Pattern::parse(&name.host).unwrap(),
            first: 80,
            last: 80,
            channel: Channel::NativeTcp,
        });
        assert!(
            !valid(&grants),
            "a new domain tunnel supersedes the DNS-only route"
        );
    }

    #[tokio::test]
    async fn gateway_dns_is_automatic_scoped_and_replaced_on_refresh() {
        let cache = dns_cache();
        let mut client = AtrClient::new(ClientConfig {
            server_host: "vpn.example".into(),
            server_port: 443,
            auto_detect_interface: false,
            ..Default::default()
        })
        .unwrap();
        let mut payload = serde_json::json!({"data":{
            "appList":{"data":{"appInfo":[{"apps":[{"id":"svc","nodeGroupId":"n","addressList":[
                {"protocol":"udp","port":"53","host":"10.0.0.53"},
                {"protocol":"tcp","port":"443","host":"10.0.0.9"},
                {"protocol":"tcp","port":"443","host":"native.test","ip":["10.0.0.9"]},
                {"protocol":"udp","port":"8080","host":"static.test","ip":["10.0.0.9"]}
            ]}]}],"config":{"nodeGroupConf":{"majorNodeGroup":{"id":"n"},"nodeGroupList":[
                {"id":"n","addressInfo":[{"type":"wan","address":"vpn.example"}]}
            ]}}}},
            "sdpPolicy":{"data":{"clientOption":{"dnsOptionV2":{
                "enable":1,"firstDNS":"10.255.0.1","secondDNS":"10.0.0.53",
                "whitelist":["Corp.Test, *.private.test", "corp.test;*;10.0.0.44;bad/name"]
            }}}}
        }});
        let load = |client: &mut AtrClient, body: &serde_json::Value| {
            let snapshot =
                parse_snapshot(&serde_json::to_vec(body).unwrap(), "vpn.example").unwrap();
            let mut grants = resources(&snapshot).unwrap();
            client.set_resource(snapshot);
            dns::selectors(client, &[], &mut grants).unwrap();
            grants
        };
        let grants: Grants = load(&mut client, &payload).into();
        let allowed = |rules: &[Resource], name: &str| {
            rules.iter().any(|g| {
                g.channel == Channel::GatewayDns && g.allows(&Target::new(name, 443).unwrap())
            })
        };
        for name in [
            "corp.test",
            "db.corp.test",
            "app.private.test",
            "static.test",
        ] {
            assert!(allowed(&grants, name));
        }
        for name in [
            "othercorp.test",
            "private.test",
            "10.0.0.44",
            "native.test",
            "outside.test",
        ] {
            assert!(!allowed(&grants, name));
        }
        assert_eq!(grants.iter().filter(|r| r.dns_only()).count(), 4);
        let excluded = DnsExclusions::default();
        assert!(
            dns::udp_destination(
                &client,
                &grants,
                &excluded,
                &cache,
                0,
                Target::new("10.0.0.53", 53).unwrap()
            )
            .await
            .is_ok()
        );
        assert!(matches!(
            dns::udp_destination(
                &client,
                &grants,
                &excluded,
                &cache,
                0,
                Target::new("static.test", 443).unwrap()
            )
            .await,
            Err(Fault::AccessDenied)
        ));
        let destination = dns::destination(
            &client,
            &grants,
            &excluded,
            &cache,
            0,
            Target::new("static.test", 443).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(destination.service.host, "10.0.0.9");
        assert!(matches!(
            dns::destination(
                &client,
                &grants,
                &excluded,
                &cache,
                0,
                Target::new("static.test", 22).unwrap()
            )
            .await,
            Err(Fault::AccessDenied)
        ));
        let options = &mut payload["data"]["sdpPolicy"]["data"]["clientOption"]["dnsOptionV2"];
        options["enable"] = 0.into();
        let updated = load(&mut client, &payload);
        assert!(!allowed(&updated, "db.corp.test"));
        payload["data"]["sdpPolicy"]["data"]["clientOption"] = serde_json::json!({
            "dnsOption":{"firstDNS":"10.0.0.53","whiteList":"*.new.test"}
        });
        let updated = load(&mut client, &payload);
        assert!(allowed(&updated, "app.new.test"));
        assert!(!allowed(&updated, "db.corp.test"));
        payload["data"]["sdpPolicy"]["data"]["clientOption"]["dnsOption"]["firstDNS"] =
            "10.0.0.54".into();
        assert!(!allowed(&load(&mut client, &payload), "app.new.test"));
    }

    #[tokio::test]
    async fn scoped_dns_requires_a_managed_resolver_and_rechecks_the_tcp_destination() {
        let cache = dns_cache();
        let mut client = AtrClient::new(ClientConfig {
            server_host: "vpn.example".into(),
            server_port: 443,
            auto_detect_interface: false,
            ..Default::default()
        })
        .unwrap();
        let data=br#"{"data":{"appList":{"data":{"appInfo":[{"apps":[{"id":"svc","nodeGroupId":"n","addressList":[{"protocol":"udp","port":"53","host":"10.0.0.53"},{"protocol":"tcp","port":"443","host":"10.0.0.9"},{"protocol":"tcp","port":"443","host":"native.test"}]}]}],"config":{"nodeGroupConf":{"majorNodeGroup":{"id":"n"},"nodeGroupList":[{"id":"n","addressInfo":[{"type":"wan","address":"vpn.example"}]}]}}}}}}"#;
        let mut snapshot = atr::parse_resource_bytes(data, "vpn.example").unwrap();
        let mut grants = resources(&snapshot).unwrap();
        let selectors = [Resource {
            pattern: Pattern::parse("*.corp.test").unwrap(),
            first: 1,
            last: u16::MAX,
            channel: Channel::ManualDns,
        }];
        snapshot.dns_server = Some("10.0.0.54".into());
        client.set_resource(snapshot.clone());
        dns::selectors(&client, &selectors, &mut grants).unwrap();
        assert!(!grants.iter().any(Resource::dns_only));
        snapshot.dns_server = Some("10.0.0.53".into());
        snapshot
            .dns_resource
            .insert("db.corp.test".into(), "10.0.0.9".parse().unwrap());
        snapshot
            .dns_resource
            .insert("other.corp.test".into(), "10.0.0.8".parse().unwrap());
        client.set_resource(snapshot);
        let excluded = dns::selectors(&client, &selectors, &mut grants).unwrap();
        assert!(grants.iter().any(Resource::dns_only));
        let grants: Grants = grants.into();
        let destination = dns::destination(
            &client,
            &grants,
            &excluded,
            &cache,
            0,
            Target::new("db.corp.test", 443).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(destination.service.host, "10.0.0.9");
        assert_eq!(destination.required, [destination.service]);
        assert!(destination.named.is_none());
        for (host, port) in [
            ("db.corp.test", 22),
            ("other.corp.test", 443),
            ("unrelated.test", 443),
        ] {
            assert!(matches!(
                dns::destination(
                    &client,
                    &grants,
                    &excluded,
                    &cache,
                    0,
                    Target::new(host, port).unwrap()
                )
                .await,
                Err(Fault::AccessDenied)
            ));
        }
        let destination = dns::destination(
            &client,
            &grants,
            &excluded,
            &cache,
            0,
            Target::new("native.test", 443).unwrap(),
        )
        .await
        .unwrap();
        assert!(destination.required.is_empty());
        assert_eq!(destination.service.host, "native.test");
        assert_eq!(destination.named.unwrap().app_id, "svc");
    }
}
