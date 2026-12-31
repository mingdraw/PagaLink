//! One profile per private transport, shared by desktop plugins and native hosts.
#![forbid(unsafe_code)]
#[cfg(test)]
mod handshake_tests;
mod portal;
use pagalink_contracts::{wire::*, *};
use pagalink_transport::{
    Adapter, ChallengeReply, LoginEvent, Prompts, Tunnel,
    mux::{self, Inbox, Mux, Outbox},
};
use std::{sync::Arc, time::Duration};
use tokio::time::{Instant, MissedTickBehavior, interval_at, timeout};

/// Each binary supplies exactly one adapter. Never dispatch from a profile to
/// another implementation in this address space.
pub fn run(adapter: &dyn Adapter) -> ! {
    run_with_workers(adapter, 2)
}

/// Chosen by the plugin entry point, independently of profiles and IPC input.
pub fn run_with_workers(adapter: &dyn Adapter, workers: usize) -> ! {
    // On platforms with blocking stdin a cancelled read can stay blocked.
    // Exit after bounded cleanup rather than joining it at runtime drop.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .max_blocking_threads(16)
        .enable_all()
        .build()
        .expect("session runtime");
    // Keep synchronous adapter calls off the pipe reader's scheduler. If the
    // main loop wedges, it must still observe EOF and arm the orphan deadline.
    let ok = runtime.block_on(serve(adapter)).is_ok();
    std::process::exit(if ok { 0 } else { 1 });
}

/// Never send an extended reply to an unmodified build-38 host. Its launcher
/// clears the environment, and its decoder only knows Identify / Hello.
async fn handshake(
    stdin: &mut (impl tokio::io::AsyncRead + Unpin),
    stdout: &mut (impl tokio::io::AsyncWrite + Unpin),
    plugin: &PluginInfo,
    offer: IpcOffer,
    negotiate: bool,
) -> Result<IpcSession> {
    let hello = Frame::read(stdin).await?;
    if !matches!(hello.msg, Message::Identify) {
        return Err(Fault::Protocol);
    }
    let id = hello.session;
    if !negotiate {
        // If a future adapter needs a newer host, do not acknowledge a legacy
        // handshake: that host may send authentication immediately after Hello.
        let agreed = offer.negotiate(IpcOffer::LEGACY)?;
        Frame::new(id, Message::Hello(plugin.clone()))
            .write(stdout)
            .await?;
        return Ok(agreed.session(id));
    }
    Frame::new(id, Message::Offer(plugin.clone(), offer))
        .write(stdout)
        .await?;
    let Message::Negotiate(host) = Frame::read(stdin).await?.accept(id)? else {
        return Err(Fault::Protocol);
    };
    let agreed = offer.negotiate(host)?;
    Frame::new(id, Message::Agreement(agreed))
        .write(stdout)
        .await?;
    Ok(agreed.session(id))
}

async fn serve(adapter: &dyn Adapter) -> Result<()> {
    // The parent always supplies dedicated pipes. Register them directly with
    // the reactor so SSH-sized frames don't queue behind blocking gateway I/O.
    #[cfg(unix)]
    let (stdin, stdout) = {
        use std::os::fd::AsFd;
        use tokio::net::unix::pipe::{Receiver, Sender};
        (
            Receiver::from_owned_fd(std::io::stdin().as_fd().try_clone_to_owned()?)?,
            Sender::from_owned_fd(std::io::stdout().as_fd().try_clone_to_owned()?)?,
        )
    };
    #[cfg(not(unix))]
    let (stdin, stdout) = (tokio::io::stdin(), tokio::io::stdout());
    let negotiate = match std::env::var_os(NEGOTIATION_ENV) {
        None => false,
        Some(v) if v == "1" => true,
        _ => return Err(Fault::PluginMismatch),
    };
    serve_stream(adapter, stdin, stdout, negotiate, Some(parent_lost)).await
}

// This watchdog must only run in the disposable desktop child. A broken
// mobile channel must never exit, park, or otherwise terminate the host.
fn parent_lost() {
    if std::thread::Builder::new()
        .name("parent-lost".into())
        .spawn(|| {
            std::thread::sleep(Duration::from_secs(4));
            std::process::exit(1);
        })
        .is_err()
    {
        std::process::exit(1);
    }
}

/// Drive an adapter over a host-owned, bounded byte stream. This entry point
/// does not read environment variables, use stdio or terminate the process.
pub async fn serve_io(
    adapter: &dyn Adapter,
    reader: impl tokio::io::AsyncRead + Unpin + Send + 'static,
    writer: impl tokio::io::AsyncWrite + Unpin + Send + 'static,
    negotiate: bool,
) -> Result<()> {
    serve_stream(adapter, reader, writer, negotiate, None).await
}

/// Feature-selected adapter registry for native hosts. The desktop binaries
/// still pass exactly one adapter to run and never depend on this registry.
pub fn embedded(
    protocol: Protocol,
    channel: tokio::io::DuplexStream,
) -> Result<impl Future<Output = Result<()>> + Send + 'static> {
    let adapter = embedded_adapter(protocol).ok_or(Fault::Unsupported)?;
    let (reader, writer) = tokio::io::split(channel);
    Ok(serve_io(adapter, reader, writer, true))
}

pub fn embedded_adapter(protocol: Protocol) -> Option<&'static dyn Adapter> {
    match protocol {
        #[cfg(feature = "atrust")]
        Protocol::ATrust => Some(&pagalink_atrust::ATrust),
        #[cfg(feature = "easyconnect")]
        Protocol::EasyConnect => Some(&pagalink_easyconnect::EasyConnect),
        #[cfg(feature = "forticlient")]
        Protocol::FortiClient => Some(&pagalink_forticlient::FortiClient),
        #[cfg(feature = "anyconnect")]
        Protocol::AnyConnect => Some(&pagalink_anyconnect::AnyConnect),
        #[cfg(feature = "pagagateway")]
        Protocol::PagaGateway => Some(&pagalink_pagagateway::PagaGateway),
        #[cfg(feature = "demo")]
        Protocol::DemoA | Protocol::DemoB => Some(&pagalink_fixtures::Demo),
        // Mesh and Go runtimes assume process-local globals. They require
        // their dedicated desktop plugins and are not advertised on mobile.
        _ => None,
    }
}

async fn serve_stream(
    adapter: &dyn Adapter,
    mut stdin: impl tokio::io::AsyncRead + Unpin + Send + 'static,
    mut stdout: impl tokio::io::AsyncWrite + Unpin + Send + 'static,
    negotiate: bool,
    watchdog: Option<fn()>,
) -> Result<()> {
    let plugin = adapter.plugin();
    let ipc = timeout(
        Duration::from_secs(10),
        handshake(
            &mut stdin,
            &mut stdout,
            &plugin,
            adapter.ipc_offer(),
            negotiate,
        ),
    )
    .await
    .map_err(|_| Fault::Timeout)??;
    let id = ipc.id;
    let first = timeout(Duration::from_secs(10), ipc.read(&mut stdin))
        .await
        .map_err(|_| Fault::Timeout)??;
    if matches!(first, Message::Stop) {
        return Ok(());
    }
    if let Message::CheckGateway {
        protocol,
        gateway,
        pin,
    } = first
    {
        protocol.plugin().verify(&plugin)?;
        // This dedicated exchange cannot enter the login or tunnel loop.
        // EOF, cancellation or any extra command ends the child immediately.
        let query = async {
            let origin = GatewayAddress::parse(&gateway)?;
            if protocol.is_demo() || (pin.is_some() && origin.scheme != Scheme::Https) {
                return Err(Fault::InvalidGateway);
            }
            // The leaf is bound to the final HTTPS endpoint. The pre-login
            // aTrust picker can approve a same-host HTTP upgrade once.
            let review = (pin.is_none()
                && (origin.scheme == Scheme::Https
                    || plugin.capabilities.probe == GatewayProbe::LoginMethods))
                .then(pagalink_gateway_tls::Review::default);
            let address = portal::secure_address(origin).await?;
            let result = adapter.check_gateway(&address, pin, review.clone()).await;
            if matches!(
                result,
                Err(Fault::CertificateIssuer | Fault::CertificateName)
            ) && let Some(cert) = review.and_then(|r| r.rejected())
            {
                return Ok(GatewayInfo::Untrusted(GatewayCertificate {
                    profile: id.profile,
                    protocol,
                    target: address.target,
                    sha256: cert.sha256,
                    not_after: cert.not_after,
                    name_matches: cert.name_matches,
                }));
            }
            result
        };
        let response = tokio::select! {
            biased;
            _ = ipc.read(&mut stdin) => return Err(Fault::Cancelled),
            // Optional HTTP upgrade (10s), then at most two 12s HTTPS reads.
            r = timeout(Duration::from_secs(36), query) =>
                r.unwrap_or(Err(Fault::GatewayTimeout)).map(Message::GatewayInfo).unwrap_or_else(Message::Failure),
        };
        return ipc.frame(response)?.write(&mut stdout).await;
    }
    let preview = matches!(first, Message::PreviewClash(_));
    let mut clash_defaults = None;
    let (profile, routes) = match first {
        Message::Init(profile) | Message::PreviewClash(profile) => (profile, vec![]),
        Message::InitClash {
            profile,
            routes,
            defaults,
        } if valid_routes(ipc, profile.protocol, &routes) => {
            clash_defaults = Some(defaults);
            (profile, routes)
        }
        Message::InitWithRoutes(profile, routes)
            if valid_routes(ipc, profile.protocol, &routes) =>
        {
            (profile, routes)
        }
        _ => return Err(Fault::Protocol),
    };
    let protocol = profile.protocol;
    protocol.plugin().verify(&plugin)?;
    if profile.id != id.profile {
        return Err(Fault::Stale);
    }
    profile.validate_login()?;
    if ipc.confirms_init() {
        ipc.frame(Message::Initialized)?.write(&mut stdout).await?;
    }
    if preview {
        let Message::Authenticate(link) = timeout(Duration::from_secs(5), ipc.read(&mut stdin))
            .await
            .map_err(|_| Fault::Timeout)??
        else {
            return Err(Fault::Protocol);
        };
        if link.expose().len() > 4096 {
            return Err(Fault::Protocol);
        }
        let result = tokio::select! {
                biased;
                _ = ipc.read(&mut stdin) => return Err(Fault::Cancelled),
                result = timeout(Duration::from_secs(40), adapter.preview_clash(profile, link)) => {
                    result.unwrap_or(Err(Fault::Timeout))
                }
        };
        let reply = match result
            .and_then(|(state, cache)| Ok((ipc.clash_publication(state, None)?, cache)))
        {
            Ok((reply, cache)) => {
                if ipc.clash_cache() {
                    for part in cache.parts() {
                        ipc.frame(part)?.write(&mut stdout).await?;
                    }
                }
                reply
            }
            Err(error) => ipc.failure(error),
        };
        return ipc.frame(reply)?.write(&mut stdout).await;
    }
    let inline = matches!(protocol, Protocol::ATrust | Protocol::PagaGateway);
    let mut input = mux::inbox_with_failure(ipc, stdin, inline, move || {
        if let Some(arm) = watchdog {
            arm();
        }
    });
    let out = Outbox::start(ipc, stdout);
    let drained = out.clone();
    let save_session = plugin.capabilities.resume && profile.auto_connect;
    let login = login(ipc, profile, adapter, &out, &mut input, clash_defaults);
    let result = match tokio::select! {
        _=out.failed()=>return Err(Fault::ProcessLost),
        res=timeout(Duration::from_secs(360),login)=>res.unwrap_or(Err(Fault::Timeout))
    } {
        Ok(tunnel) => {
            if !routes.is_empty() {
                tunnel.set_manual_routes(routes)?;
            }
            let mux = Arc::new(Mux::new(out.clone()));
            input.activate(&mux);
            let result = tokio::select! {
                _=out.failed()=>Err(Fault::ProcessLost),
                fault=tunnel.closed()=>Err(fault),
                res=work(&tunnel,&mux,&mut input,protocol,save_session,ipc,watchdog.is_some())=>res,
            };
            mux.close();
            if let Err(err) = result
                && err != Fault::Cancelled
            {
                if save_session && err.invalidates_session() {
                    let _ = out.send(Message::SessionExpired(tunnel.take_terminal_login()));
                }
                let _ = out.send(ipc.failure(err));
            }
            let _ = timeout(Duration::from_secs(3), tunnel.shutdown()).await;
            result
        }
        Err(e) => {
            if e != Fault::Cancelled {
                let _ = out.send(ipc.failure(e));
            }
            Err(e)
        }
    };
    let _ = out.send(Message::Stopped);
    drop(out);
    let _ = timeout(Duration::from_millis(500), drained.finish()).await;
    match result {
        Err(Fault::Cancelled) => Ok(()),
        other => other,
    }
}

async fn receive(input: &mut Inbox) -> Result<Message> {
    input.recv().await.ok_or(Fault::ProcessLost)?
}
async fn login(
    ipc: IpcSession,
    profile: Profile,
    adapter: &dyn Adapter,
    out: &Outbox,
    input: &mut Inbox,
    clash_defaults: Option<ClashDefaults>,
) -> Result<Arc<dyn Tunnel>> {
    let mut resume = None;
    let mut auth = receive(input).await?;
    let mut cache = ClashCacheReader::default();
    while let Message::ClashCachePart(part) = auth {
        if !ipc.clash_cache() || profile.protocol != Protocol::Mihomo {
            return Err(Fault::Protocol);
        }
        cache.push(part)?;
        auth = receive(input).await?;
    }
    let (password, interactive) = match auth {
        Message::ResumeLogin {
            material,
            password,
            review,
        } if profile.protocol.plugin().capabilities.resume
            && profile.auto_connect
            && material.expose().len() <= 65536
            && password.expose().len() <= 4096 =>
        {
            resume = Some(Arc::new(material));
            (password, review && profile.certificate.is_none())
        }
        Message::Authenticate(value) if value.expose().len() <= 4096 => (value, false),
        Message::AuthenticateWithReview(value)
            if !profile.protocol.is_demo()
                && profile.certificate.is_none()
                && value.expose().len() <= 4096 =>
        {
            (value, true)
        }
        Message::Stop => return Err(Fault::Cancelled),
        _ => return Err(Fault::Protocol),
    };
    out.send(Message::Phase(Phase::Authenticating))?;
    let (mut prompts, mut questions) = Prompts::channel();
    prompts.clash_defaults = clash_defaults;
    prompts.legacy_clash_routes = ipc.clash() && ipc.version() < 32;
    if let Some(source) = profile.clash_source() {
        prompts.clash_cache = cache.finish(source)?.map(Arc::new);
    }
    prompts.report_atrust_mac = profile.protocol == Protocol::ATrust && ipc.reports_atrust_mac();
    let legacy_link_prompt = profile.protocol == Protocol::ATrust
        && ipc.supports_captcha_link()
        && !prompts.report_atrust_mac;
    let can_retire = resume.is_some();
    prompts.resume = resume;
    if interactive {
        prompts.enable_certificate_review();
    }
    let task = async move {
        let mut profile = profile;
        if !profile.protocol.is_demo() {
            profile.gateway = portal::secure_address(profile.address()?)
                .await
                .map_err(|error| adapter.portal_error(error))?
                .to_string();
        }
        adapter
            .authenticate(ipc.id, profile, password, prompts)
            .await
    };
    tokio::pin!(task);
    let mut pending = None;
    let mut preparing = false;
    let mut first_prompt = true;
    loop {
        tokio::select! {
            res=&mut task=>{
                if res.is_ok() && !preparing { out.send(Message::Phase(Phase::Preparing))?; }
                return res;
            }
            Some(event)=questions.recv()=>match event {
                LoginEvent::SessionExpired{terminal,sent} if can_retire && pending.is_none()=>{
                    out.send(Message::SessionExpired(terminal))?;
                    sent.send(()).map_err(|_| Fault::Cancelled)?;
                }
                LoginEvent::Challenge{mut challenge,reply} if pending.is_none() && !preparing=>{
                    if challenge.kind == ChallengeKind::ATrustCaptcha && !legacy_link_prompt {
                        challenge.kind = ChallengeKind::Captcha;
                    }
                    if let ChallengeKind::ATrustBind { report_link } = challenge.kind
                        && !ipc.supports_binding()
                    {
                        return Err(if report_link {
                            Fault::AuthRejected(AuthProblem::TerminalClient, Some(75_500_503))
                        } else {
                            Fault::AuthRejected(AuthProblem::TerminalRequired, None)
                        });
                    }
                    if matches!(challenge.kind, ChallengeKind::ATrustReplace(_))
                        && !ipc.supports_terminal_selection()
                    {
                        return Err(Fault::AuthRejected(AuthProblem::TerminalLimit, None));
                    }
                    let certificate = match &challenge.kind {
                        ChallengeKind::Certificate(cert) if first_prompt && interactive => Some(cert.sha256),
                        ChallengeKind::Certificate(_) => return Err(Fault::Protocol),
                        _ => None,
                    };
                    first_prompt = false;
                    pending=Some((challenge.id,challenge.expires_at,certificate,challenge.kind == ChallengeKind::ATrustCaptcha,reply));
                    out.send(Message::Challenge(challenge))?;
                }
                LoginEvent::Preparing if pending.is_none() && !preparing=>{
                    preparing=true;
                    out.send(Message::Phase(Phase::Preparing))?;
                }
                _=>return Err(Fault::Protocol),
            },
            msg=receive(input)=> match msg? {
                Message::Stop=>return Err(Fault::Cancelled),
                Message::Ping=>out.send(Message::Pong)?,
                message @ (Message::Answer { .. } | Message::ATrustCaptchaWithLink { .. } | Message::ConfirmCertificate { .. })=>{
                    let Some((expected,expiry,certificate,captcha,reply))=pending.take() else{return Err(Fault::Stale)};
                    let (value,report_link) = match (message, certificate) {
                        (Message::Answer{id,value}, None) if id == expected => (value,false),
                        (Message::ATrustCaptchaWithLink{id,value}, None)
                            if id == expected && captcha && !value.expose().is_empty() => (value,true),
                        (Message::ConfirmCertificate{id,sha256}, Some(digest))
                            if id == expected && sha256 == digest => (Secret::new("confirmed"),false),
                        _ => return Err(Fault::Stale),
                    };
                    if now()>=expiry {return Err(Fault::Expired)}
                    if value.expose().len()>512 {return Err(Fault::Authentication)}
                    reply.send(ChallengeReply{value,report_link}).map_err(|_|Fault::Expired)?;
                    out.send(Message::Phase(Phase::Authenticating))?;
                }
                _=>return Err(Fault::Protocol),
            }
        }
    }
}

fn valid_routes(ipc: IpcSession, protocol: Protocol, routes: &[Resource]) -> bool {
    routes.len() <= MAX_RESOURCES
        && routes.iter().all(|r| {
            (protocol.is_egress() && ipc.version() < 32 && r.manual())
                || protocol.plugin().accepts_route(r)
        })
}

async fn work(
    tunnel: &Arc<dyn Tunnel>,
    mux: &Mux,
    input: &mut Inbox,
    protocol: Protocol,
    save_session: bool,
    ipc: IpcSession,
    isolated: bool,
) -> Result<()> {
    use sha2::{Digest, Sha256};
    let mut last_material = None;
    let mut current: Option<Snapshot> = None;
    let mut refresh_epoch = 0;
    let mut refresh_requested = true;
    let mut reload_subscription = false;
    let mut pending_choice = None;
    let mut choice_stale = false;
    let mut jobs = tokio::task::JoinSet::new();
    let mut interval = interval_at(
        Instant::now() + Duration::from_secs(30),
        Duration::from_secs(30),
    );
    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut last_flow = 0;
    let mut last_derp_retry = None;
    let mut dials = tokio::task::JoinSet::new();
    let mut changes = tunnel.resources_changed();
    loop {
        if refresh_requested && jobs.is_empty() {
            refresh_requested = false;
            let explicit = std::mem::take(&mut reload_subscription);
            if let Some(choice) = pending_choice.take() {
                tunnel.select_clash(choice)?;
            }
            let tunnel = tunnel.clone();
            jobs.spawn(async move {
                // A subscription and its nested providers have separate
                // bounded downloads. Keep the original VPN watchdog intact.
                let budget = if protocol == Protocol::Mihomo { 40 } else { 22 };
                let result = timeout(Duration::from_secs(budget), async {
                    tunnel.health().await?;
                    let resources = tunnel.refresh_resources(explicit).await?;
                    tunnel.health().await?;
                    Ok::<_, Fault>(resources)
                })
                .await
                .unwrap_or(Err(Fault::Timeout));
                // Keep the final logout check out of the refresh watchdog.
                // While this job runs, new dials stay blocked and Stop/Ping work.
                match result {
                    Ok(resources) => Ok(resources),
                    Err(failure) => Err(tunnel.disconnect_reason(failure).await),
                }
            });
        }
        tokio::select! {
            Some(res)=jobs.join_next()=>{
                let mut resources=res.map_err(|_|Fault::ProcessLost)??;
                ipc.prepare_dns_rules(&mut resources);
                if !ipc.datagrams() {
                    resources.legacy_tcp();
                }
                if protocol == Protocol::Mihomo && !ipc.clash_config() {
                    resources.edit().retain(|r| !matches!(r.pattern, Pattern::Network6(_)));
                }
                // An explicit refresh during I/O requires a fresh read. Never
                // re-open the listener on an obsolete intermediate result.
                let snapshot=Snapshot{revision:current.as_ref().map_or(1,|s|s.revision+1),refresh_epoch,resources};
                snapshot.validate()?;
                if protocol == Protocol::Mihomo {
                    let changed = tunnel.take_policy_change();
                    mux.revalidate_clash(changed);
                    // A control arriving during a heartbeat waits for the
                    // in-progress load. Never apply old indices to new nodes.
                    if changed && pending_choice.take().is_some() {
                        choice_stale = true;
                    }
                } else {
                    mux.revalidate_with_dns(&snapshot, tunnel.dns_exclusions().as_deref(),
                        |t, transport| tunnel.permits_resolved_ip(t, transport));
                }
                if refresh_requested {continue;}
                // A normal policy refresh can also rotate the server cookie.
                // Couple it to this epoch and never retain a second plaintext copy.
                let update = if save_session {
                    tunnel.saved_session().filter(|value| {
                        // A previous epoch may have been discarded while waking.
                        // Re-publish once per explicit refresh, not on every tick.
                        let key = (refresh_epoch, Sha256::digest(value.expose().as_bytes()));
                        last_material.replace(key) != Some(key)
                    })
                } else { None };
                if protocol == Protocol::Mihomo {
                    let mut state = tunnel.clash_state().ok_or(Fault::Protocol)?;
                    if std::mem::take(&mut choice_stale) {
                        state.warning = Some(ClashWarning::PolicyChanged);
                    } else if !ipc.clash_download_errors() && matches!(state.warning, Some(ClashWarning::Download(_))) {
                        state.warning = Some(ClashWarning::UpdateFailed);
                    }
                    if ipc.clash_config() {
                        let policy = ipc.clash_publication(state, Some(snapshot.clone()))?;
                        if let Some(cache) = tunnel.take_clash_cache() && ipc.clash_cache() {
                            for part in cache.parts() {
                                mux.out.send(part)?;
                            }
                        }
                        mux.out.send(policy)?;
                    } else {
                        state.catalog = None;
                        mux.out.send(Message::ClashPublish { snapshot: snapshot.clone(), state })?;
                    }
                } else {
                    mux.out.send(Message::Publish(snapshot.clone(),update,tunnel.login_path()))?;
                }
                current=Some(snapshot);
            }
            Some(_)=dials.join_next()=>{},
            change=&mut changes, if jobs.is_empty()=>{
                change?;
                changes=tunnel.resources_changed();
                refresh_requested=true;
            }
            _=interval.tick()=>refresh_requested=true,
            msg=receive(input)=>match msg? {
                Message::Ping=>{
                    mux.out.send(Message::Pong)?;
                    // Sample at most once per supervisor heartbeat. This path
                    // never refreshes policy or mutates the control session.
                    if protocol == Protocol::ATrust && current.is_some()
                        && let Some(notice) = ipc.atrust_tcp_notice(&tunnel.take_atrust_tcp_reports())
                    {
                        mux.out.try_notice(notice);
                    }
                    if protocol == Protocol::Tailscale && current.is_some() {
                        let retry = tunnel.derp_retry();
                        if retry != last_derp_retry {
                            if let Some(update) = ipc.relay_update(retry)? {
                                mux.out.send(update)?;
                            }
                            last_derp_retry = retry;
                        }
                    }
                }
                Message::Stop=>return Err(Fault::Cancelled),
                Message::Refresh(epoch) if epoch > refresh_epoch => {
                    refresh_epoch = epoch;
                    reload_subscription = true;
                    refresh_requested = true;
                }
                Message::RecheckClash(epoch) if protocol == Protocol::Mihomo && epoch > refresh_epoch => {
                    refresh_epoch = epoch;
                    refresh_requested = true;
                }
                Message::ClashControl { epoch, revision, choice } if protocol == Protocol::Mihomo && epoch > refresh_epoch => {
                    refresh_epoch = epoch;
                    if current.as_ref().is_some_and(|s| s.revision == revision) && pending_choice.is_none() {
                        pending_choice = Some(choice);
                    } else {
                        choice_stale = true;
                    }
                    refresh_requested = true;
                }
                Message::UpdateRoutes{epoch,routes} if epoch > refresh_epoch && valid_routes(ipc, protocol, &routes) => {
                    tunnel.set_manual_routes(routes)?;
                    refresh_epoch = epoch;
                    refresh_requested = true;
                }
                Message::Demo(action) if protocol.is_demo()=>{
                    if !isolated && matches!(action, DemoAction::Exit | DemoAction::Stall) {
                        return Err(Fault::ProcessLost);
                    }
                    tunnel.demo(action)?;
                    refresh_requested=true;
                }
                request @ (Message::OpenTcp {..} | Message::OpenClashTcp {..} | Message::OpenUdp{..} | Message::OpenEgress{..}) => {
                    use pagalink_transport::ClashRequest;
                    let (flow, revision, target, nodes, purpose, transport, binding) = match request {
                        Message::OpenEgress {flow, revision, target, transport, policy}
                            if protocol.is_egress() && ipc.clash_egress() =>
                            (flow, revision, target, None, TcpPurpose::Relay, transport, Some(ClashRequest::Egress(policy))),
                        Message::OpenUdp {flow,revision,target,binding} if ipc.datagrams()
                            && (binding.is_none() || protocol == Protocol::Mihomo) =>
                            (flow, revision, target, None, TcpPurpose::Relay, Transport::Udp, binding.map(ClashRequest::Legacy)),
                        Message::OpenTcp {flow,revision,target,nodes,purpose} =>
                            (flow,revision,target,nodes,purpose,Transport::Tcp,None),
                        Message::OpenClashTcp {flow,revision,target,purpose,binding}
                            if protocol == Protocol::Mihomo && ipc.clash_bindings() =>
                            (flow,revision,target,None,purpose,Transport::Tcp,Some(ClashRequest::Legacy(binding))),
                        _ => return Err(Fault::Protocol),
                    };
                    if flow<=last_flow {mux.reject_open(flow,Fault::Stale).await?; continue;}
                    last_flow=flow;
                    let Some(snapshot)=current.as_ref() else{mux.reject_open(flow,Fault::ProfileOffline).await?;continue};
                    if refresh_requested || !jobs.is_empty() || snapshot.revision!=revision {
                        mux.reject_open(flow,Fault::Stale).await?;
                    } else if !(if protocol == Protocol::Mihomo { target.clash_destination() } else { snapshot.resources.allows_for(&target, transport) }) {
                        mux.reject_open(flow,Fault::AccessDenied).await?;
                    } else {
                        let mut peer=match mux.register_for(flow,target.clone(),transport){
                            Ok(peer)=>peer,
                            Err(e)=>{mux.reject_open(flow,e).await?;continue}
                        };
                        let tunnel=tunnel.clone();
                        dials.spawn(async move {
                            use pagalink_transport::Dial;
                            let stop=peer.cancellation();
                            let mut trace = None;
                            let dial = async {
                                if transport == Transport::Udp {
                                    let (socket, hit) = tunnel.dial_clash_udp(target, binding).await;
                                    if ipc.clash_details() { trace = hit; }
                                    return socket.map(Dial::Datagram);
                                }
                                match nodes {
                                    Some(trusted) => tunnel.dial_with_nodes(target, trusted).await,
                                    None if ipc.clash_details() => {
                                        let (socket, hit) = tunnel.dial_clash(target, binding).await;
                                        trace = hit;
                                        socket.map(Dial::Connected)
                                    }
                                    None => tunnel.dial_tcp(target).await.map(Dial::Connected),
                                }
                            };
                            let result=tokio::select!{
                                _=stop.cancelled()=>return,
                                res=timeout(mux::OPEN_TIMEOUT,dial)=>res.unwrap_or(Err(Fault::Timeout)),
                            };
                            if let Some(hit) = trace {
                                peer.set_clash(hit);
                            }
                            match result {
                                Ok(Dial::Review(_)) if purpose == TcpPurpose::IdleCheck => peer.fail(Fault::NodeChanged),
                                Ok(Dial::Review(cert)) => peer.review(cert),
                                Ok(Dial::Datagram(socket))=>{ let _ = peer.attach_udp(socket).await; }
                                Ok(Dial::Connected(socket))=>{ let _ = peer.attach(socket, purpose).await; }
                                // The control loop owns session revocation. A concurrent
                                // dial can only fail its own stream, even on old IPC.
                                Err(e)=>peer.fail(e.login_fault()),
                            }
                        });
                    }
                }
                Message::Stream{signal:Signal::ClashResult(..),..}=>return Err(Fault::Protocol),
                Message::Stream{flow,signal}=>mux.dispatch(flow,signal)?,
                _=>return Err(Fault::Protocol),
            }
        }
    }
}
