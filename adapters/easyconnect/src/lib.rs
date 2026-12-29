//! EasyConnect L3 with a dedicated userspace stack. All business lookups go
//! through that stack. No host socket is used to open a business destination.
#![forbid(unsafe_code)]
mod dns;
mod policy;
#[cfg(test)]
mod refresh_tests;
#[cfg(test)]
mod udp_tests;

use async_trait::async_trait;
use ec_compat::{
    auth::{AuthChallengeKind, AuthChallengeResponse, AuthState},
    engine::{netstack::VirtualNetstack, session::AuthenticatedEngineSession},
    session_status::{SessionEndReason, SessionStatus},
};
use pagalink_contracts::{wire::*, *};
use pagalink_transport::{
    Adapter, Prompts, Tcp, Tunnel, Udp, blocking,
    dns::{Cache, Resolved},
};
use policy::{Policy, usable};
use serde_json::json;
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub struct EasyConnect;
const MTU: usize = 1400;
struct Session {
    portal: Arc<Mutex<Option<AuthenticatedEngineSession>>>,
    stack: VirtualNetstack,
    state: Mutex<State>,
}
struct State {
    policy: Arc<Policy>,
    manual: Vec<Resource>,
    cache: Arc<Mutex<Cache>>,
    revision: u64,
}
fn config(gateway: &Target, pin: Option<[u8; 32]>) -> serde_json::Value {
    let user_agent = match std::env::consts::OS {
        "macos" => "EasyConnect_mac",
        "windows" => "EasyConnect_windows",
        "linux" => "EasyConnect_linux",
        _ => "PagaLink",
    };
    json!({
        "base_url":format!("https://{gateway}"),
        "tls":{"leaf_sha256":pin.map(hex::encode)},
        "timeout_seconds":12,
        "user_agent":user_agent,
        "endpoints":{
            "discovery":"/por/login_auth.csp?apiversion=1",
            "password_config":"/public/psw_config?apiversion=1",
            "password_login":"/por/login_psw.csp?anti_replay=1&encrypt=1&apiversion=1",
            "session_config":"/por/conf.csp?apiversion=1",
            "resource_list":"/por/rclist.csp?apiversion=1",
            "logout":"/por/logout.csp?apiversion=1"
        }
    })
}
fn stage(name: &str) -> EasyStage {
    match name {
        "discovery" => EasyStage::Discovery,
        "password_config" => EasyStage::PasswordConfig,
        "password_login" => EasyStage::Password,
        "session_config" => EasyStage::Session,
        "resource_list" => EasyStage::Resources,
        "tunnel_token" => EasyStage::Token,
        "session status" | "logout" => EasyStage::Status,
        _ => EasyStage::Challenge,
    }
}

fn login_error(err: ec_compat::Error) -> Fault {
    use ec_compat::{Error, TransportFailure as Kind};
    match err {
        Error::SetupTimeout => Fault::EasySetupTimeout,
        Error::SetupInterrupted => Fault::EasySetupInterrupted,
        Error::Transport(kind) => match kind {
            Kind::UnknownIssuer => Fault::CertificateIssuer,
            Kind::WrongHost => Fault::CertificateName,
            Kind::CertificateTime => Fault::CertificateTime,
            Kind::CertificateChanged => Fault::CertificateChanged,
            Kind::Certificate => Fault::Certificate,
            Kind::Tls => Fault::GatewayTls,
            Kind::Refused => Fault::GatewayRefused,
            Kind::Timeout => Fault::GatewayTimeout,
            Kind::Connect => Fault::GatewayConnect,
            Kind::Transfer => Fault::GatewayTransfer,
        },
        Error::Http(name, code @ 300..=399) => Fault::EasyRedirect(stage(name), code),
        Error::Http(name, code) => Fault::EasyHttp(stage(name), code),
        Error::Response(name) => Fault::EasyResponse(stage(name)),
        Error::SetupRejected(name) => Fault::EasySetupRejected(stage(name)),
        Error::PasswordConfig => Fault::EasyPasswordConfig,
        Error::ChangePassword => Fault::EasyChangePassword,
        Error::NoLayer3 => Fault::EasyNoLayer3,
        Error::Auth(20004 | 20009 | 20053, _) => Fault::EasyCredentials,
        Error::Auth(20020 | 20040 | 20042, _) => Fault::EasyLocked,
        Error::Auth(20005..=20007 | 20048 | 20262, _) => Fault::EasyPolicy,
        Error::Auth(20008 | 20017, _)
        | Error::Auth(
            _,
            AuthState::CertificateRequired
            | AuthState::HidRequired
            | AuthState::SsoRequired
            | AuthState::SecondaryUnknown,
        ) => Fault::Unsupported,
        Error::Auth(..) => Fault::EasyRejected,
        // Never forward upstream strings, XML, or authentication material to IPC.
        Error::Message(_) => Fault::EasyResponse(EasyStage::Password),
    }
}

pub async fn check_gateway(
    gateway: &Target,
    pin: Option<[u8; 32]>,
    review: Option<pagalink_gateway_tls::Review>,
) -> Result<bool> {
    if !gateway.valid() {
        return Err(Fault::InvalidGateway);
    }
    let cfg = config(gateway, pin);
    blocking(move || ec_compat::engine::session::check_gateway(&cfg, review).map_err(login_error))
        .await
}

// One retry shared by the three authenticated GETs. Stay inside work()'s
// 22 s watchdog even when a blocking read times out late in a refresh.
struct PolicyReads {
    deadline: Instant,
    refresh: bool,
    retry_available: bool,
}
impl PolicyReads {
    fn new(refresh: bool) -> Self {
        Self {
            deadline: Instant::now() + Duration::from_secs(21),
            refresh,
            retry_available: refresh,
        }
    }
    fn get<T>(
        &mut self,
        stage: EasyStage,
        mut read: impl FnMut(Duration) -> ec_compat::Result<T>,
    ) -> Result<T> {
        use ec_compat::{Error, TransportFailure as Kind};
        let mut limit = Duration::from_secs(match stage {
            EasyStage::Status => 3,
            EasyStage::Session | EasyStage::Resources => 12,
            _ => return Err(Fault::Protocol),
        });
        let timed_out = if self.refresh {
            Fault::EasyRefreshTimeout(stage)
        } else {
            Fault::GatewayTimeout
        };
        loop {
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(timed_out);
            }
            match read(limit.min(remaining)) {
                Err(Error::Transport(Kind::Timeout | Kind::Connect | Kind::Transfer))
                    if self.retry_available =>
                {
                    self.retry_available = false;
                    limit = (limit * 2).min(Duration::from_secs(12));
                }
                Err(Error::Transport(Kind::Timeout)) => return Err(timed_out),
                Err(Error::Message(_)) => return Err(Fault::EasyResponse(stage)),
                other => return other.map_err(login_error),
            }
        }
    }
}

fn policy(session: &AuthenticatedEngineSession, reads: &mut PolicyReads) -> Result<Policy> {
    // Always re-read the authenticated configuration on refresh, even when
    // timequery is absent. Never publish a cached policy as proof of login.
    let refresh = reads.refresh;
    let configuration = reads.get(EasyStage::Session, |limit| {
        session.l3_configuration(refresh, limit)
    })?;
    let resource = match reads.get(EasyStage::Resources, |limit| session.resource_xml(limit)) {
        Ok(xml) => xml,
        Err(Fault::EasyHttp(EasyStage::Resources, 404 | 405)) => Zeroizing::new(Vec::new()),
        Err(e) => return Err(e),
    };
    Policy::from_gateway(&resource, configuration)
}

// Some gateways require reading a fresh policy to establish liveness.
// Return that policy so a normal refresh never reads it twice.
fn check_session(
    portal: &mut Option<AuthenticatedEngineSession>,
    reads: &mut PolicyReads,
) -> Result<Option<Policy>> {
    let session = portal.as_ref().ok_or(Fault::Reauthenticate)?;
    match reads.get(EasyStage::Status, |limit| session.session_status(limit))? {
        SessionStatus::Ended(reason) => {
            // Do not send logout to the replacement session.
            portal.take();
            Err(Fault::EasySessionEnded(match reason {
                SessionEndReason::PrivateKick => EasySessionEnd::OtherLogin,
                SessionEndReason::AdminKick => EasySessionEnd::Administrator,
                SessionEndReason::Timeout => EasySessionEnd::Timeout,
                SessionEndReason::OutsideTimePlan => EasySessionEnd::OutsideHours,
                SessionEndReason::SessionChanged => EasySessionEnd::Replaced,
                _ => EasySessionEnd::Ended,
            }))
        }
        SessionStatus::Online => Ok(None),
        SessionStatus::CheckConfiguration => {
            policy(session, reads)
                .map(Some)
                .map_err(|error| match error {
                    Fault::EasyResponse(EasyStage::Session) => Fault::EasySessionUnconfirmed,
                    other => other,
                })
        }
    }
}

fn refresh_policy(portal: &mut Option<AuthenticatedEngineSession>) -> Result<Policy> {
    let mut reads = PolicyReads::new(true);
    if let Some(fresh) = check_session(portal, &mut reads)? {
        return Ok(fresh);
    }
    policy(portal.as_ref().ok_or(Fault::Reauthenticate)?, &mut reads)
}

async fn lost_channel_reason(
    portal: Arc<Mutex<Option<AuthenticatedEngineSession>>>,
    failure: Fault,
) -> Fault {
    // One last read on the old session, no retry, no credential submission.
    // The optional logout reason shares the 3 s limit. If even the outer
    // deadline expires, don't assume it is safe to sign in again.
    let mut reads = PolicyReads {
        deadline: Instant::now() + Duration::from_secs(3),
        refresh: true,
        retry_available: false,
    };
    let check = blocking(move || check_session(&mut portal.lock().unwrap(), &mut reads).map(drop));
    match tokio::time::timeout(Duration::from_secs(4), check).await {
        Ok(Err(reason)) if !reason.is_session_network_error(Protocol::EasyConnect) => reason,
        Ok(_) => failure,
        Err(_) => Fault::EasySessionUnconfirmed,
    }
}

#[async_trait]
impl Adapter for EasyConnect {
    fn plugin(&self) -> PluginInfo {
        Protocol::EasyConnect
            .plugin()
            .info(env!("CARGO_PKG_VERSION"))
    }
    async fn check_gateway(
        &self,
        address: &GatewayAddress,
        pin: Option<[u8; 32]>,
        review: Option<pagalink_gateway_tls::Review>,
    ) -> Result<GatewayInfo> {
        check_gateway(&address.target, pin, review)
            .await
            .map(|captcha| GatewayInfo::PasswordSetup { captcha })
    }
    fn portal_error(&self, error: Fault) -> Fault {
        match error {
            Fault::Timeout => Fault::EasySetupTimeout,
            _ => error,
        }
    }
    async fn authenticate(
        &self,
        id: SessionId,
        cfg: Profile,
        password: Secret,
        prompts: Prompts,
    ) -> Result<Arc<dyn Tunnel>> {
        cfg.validate_login()?;
        if cfg.protocol != Protocol::EasyConnect || password.expose().is_empty() {
            return Err(Fault::InvalidProfile);
        }
        let target = cfg.https_endpoint()?;
        blocking(move || {
            let mut prompt_error = None;
            let login = pagalink_gateway_tls::with_first_handshake_review(
                cfg.certificate.as_ref().map(|cert| cert.sha256),
                prompts.can_review_certificate(),
                |pin, review| {
                    AuthenticatedEngineSession::authenticate_with_review(
                        &config(&target, pin),
                        &cfg.username,
                        password.expose(),
                        review,
                        |challenge| {
                            let kind = match challenge.kind {
                                AuthChallengeKind::GraphicCaptcha => ChallengeKind::Captcha,
                                AuthChallengeKind::Sms => ChallengeKind::Sms,
                                AuthChallengeKind::Token => ChallengeKind::Otp,
                                AuthChallengeKind::RadiusChallenge => ChallengeKind::Radius,
                            };
                            let answer = prompts
                                .ask_blocking(kind, challenge.image_bytes.clone())
                                .map_err(|e| {
                                    prompt_error = Some(e);
                                    ec_compat::Error::Message("cancelled".into())
                                })?;
                            Ok(AuthChallengeResponse::Code(Zeroizing::new(
                                answer.expose().to_owned(),
                            )))
                        },
                    )
                    .map_err(login_error)
                },
                |cert| {
                    prompts.confirm_certificate_blocking(
                        &cfg,
                        cert.sha256,
                        cert.not_after,
                        cert.name_matches,
                    )
                },
            );
            drop(password);
            let portal = login.map_err(|e| prompt_error.unwrap_or(e))?;
            let start = || {
                prompts.preparing_blocking()?;
                let policy = policy(&portal, &mut PolicyReads::new(false))?;
                // Our pinned runtime subset omits the cleartext renewal worker.
                let plane = portal.establish_data_plane().map_err(|error| match error {
                    ec_compat::Error::Message(_) => Fault::EasyTunnel,
                    other => login_error(other),
                })?;
                let stack = VirtualNetstack::start(plane, MTU).map_err(|_| Fault::EasyTunnel)?;
                Ok((policy, stack))
            };
            let (policy, stack) = match start() {
                Ok(value) => value,
                Err(e) => {
                    let _ = portal.logout();
                    return Err(e);
                }
            };
            Ok(Arc::new(Session {
                portal: Arc::new(Mutex::new(Some(portal))),
                stack,
                state: Mutex::new(State {
                    policy: Arc::new(policy),
                    manual: Vec::new(),
                    cache: Arc::new(Mutex::new(Cache::new(id))),
                    revision: 0,
                }),
            }) as Arc<dyn Tunnel>)
        })
        .await
    }
}

impl Session {
    async fn resolve_peer(&self, target: &Target, transport: Transport) -> Result<(Resolved, u64)> {
        self.health().await?;
        let (policy, rev, cache) = {
            let state = self.state.lock().unwrap();
            if !state.policy.grants.allows_for(target, transport) {
                return Err(Fault::AccessDenied);
            }
            (state.policy.clone(), state.revision, state.cache.clone())
        };
        let resolved = if let Ok(ip) = target.host.parse::<Ipv4Addr>() {
            Resolved::literal(ip)
        } else {
            Cache::resolve(
                &cache,
                rev,
                target,
                |t| policy.allows_resolution(t, transport),
                dns::lookup(&self.stack, &policy, &target.host),
            )
            .await?
        };
        if !usable(resolved.ip) {
            return Err(Fault::AccessDenied);
        }
        if self.state.lock().unwrap().revision != rev {
            return Err(Fault::Stale);
        }
        Ok((resolved, rev))
    }
}

#[async_trait]
impl Tunnel for Session {
    fn permits_resolved_ip(&self, target: &Target, transport: Transport) -> bool {
        self.state
            .lock()
            .unwrap()
            .policy
            .dns_bounds
            .allows_for(target, transport)
    }
    fn set_manual_routes(&self, routes: Vec<Resource>) -> Result<()> {
        if routes.len() > MAX_RESOURCES || !routes.iter().all(Resource::manual) {
            return Err(Fault::InvalidTarget);
        }
        self.state.lock().unwrap().manual = routes;
        Ok(())
    }
    async fn resources(&self) -> Result<Grants> {
        let initial = self.state.lock().unwrap().revision == 0;
        let updated = if initial {
            None
        } else {
            let portal = self.portal.clone();
            Some(blocking(move || refresh_policy(&mut portal.lock().unwrap())).await?)
        };
        let mut state = self.state.lock().unwrap();
        let State { policy, manual, .. } = &mut *state;
        if let Some(mut next) = updated {
            next.with_manual(manual)?;
            *policy = Arc::new(next);
        } else {
            Arc::make_mut(policy).with_manual(manual)?;
        }
        state.revision += 1;
        let rev = state.revision;
        state.cache.lock().unwrap().replace(rev);
        Ok(state.policy.grants.clone())
    }
    async fn dial_tcp(&self, target: Target) -> Result<Tcp> {
        let (resolved, rev) = self.resolve_peer(&target, Transport::Tcp).await?;
        let ip = resolved.ip;
        let stream = self
            .stack
            .connect_tcp(SocketAddr::from((ip, target.port)))
            .await
            .map_err(|_| Fault::Network)?;
        if self.state.lock().unwrap().revision != rev {
            return Err(Fault::Stale);
        }
        Ok(Tcp::new(stream, resolved.required))
    }
    async fn dial_udp(&self, target: Target) -> Result<Udp> {
        let (resolved, rev) = self.resolve_peer(&target, Transport::Udp).await?;
        let socket = self.stack.bind_udp().await.map_err(|_| Fault::Network)?;
        if self.state.lock().unwrap().revision != rev {
            return Err(Fault::Stale);
        }
        Ok(pagalink_vpn_net::ip::udp_peer(
            socket,
            (resolved.ip, target.port).into(),
            resolved.required,
            MTU,
        ))
    }
    async fn health(&self) -> Result<()> {
        if !self.stack.is_healthy() {
            return Err(Fault::Network);
        }
        Ok(())
    }
    async fn disconnect_reason(&self, failure: Fault) -> Fault {
        if !failure.is_session_network_error(Protocol::EasyConnect)
            || self.stack.is_healthy()
            || self.state.lock().unwrap().revision == 0
        {
            return failure;
        }
        lost_channel_reason(self.portal.clone(), failure).await
    }
    async fn shutdown(&self) {
        self.state.lock().unwrap().cache.lock().unwrap().replace(0);
        let portal = self.portal.clone();
        let _ = blocking(move || {
            if let Some(s) = portal.lock().unwrap().take() {
                s.logout().map_err(|_| Fault::Gateway)?;
            }
            Ok(())
        })
        .await;
    }
}
