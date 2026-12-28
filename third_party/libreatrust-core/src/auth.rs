use crate::error::{AtrError, AtrResult, HttpFailure, PasswordIssue};
use crate::types::{
    AuthChallenge, AuthConfig, AuthMethodInfo, CallbackTarget, CookieRecord, PasswordLoginInput,
    SessionMaterial, SmsLoginInput,
};
use base64::Engine as _;
use rand::RngCore;
use reqwest::StatusCode;
use reqwest::blocking::{Client, Response};
use reqwest::cookie::Jar;
use reqwest::header::{HeaderValue, SET_COOKIE};
use rsa::{BigUint, RsaPublicKey, pkcs1v15::Pkcs1v15Encrypt};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;

mod logout;
mod sms;
mod terminal;
pub use logout::LogoutReason;

#[derive(Debug, Clone)]
enum PendingFlow {
    Password(PasswordLoginInput),
    Dispatch(AuthStep),
    Bind {
        report_link: bool,
    },
    Replace(terminal::Replacement),
    AuthStep(AuthStep),
    SmsLogin(SmsLoginInput),
    SmsVerify {
        phone: String,
        login_domain: String,
        code: String,
    },
}

#[derive(Debug)]
pub struct AuthSession {
    config: AuthConfig,
    client: Client,
    cookie_jar: Arc<Jar>,
    base_url: Url,
    base_host: String,
    csrf_token: String,
    pub_key: String,
    pub_key_exp: String,
    anti_replay_rand: String,
    device_id: String,
    sign_key_hex: String,
    connection_id: String,
    env: String,
    ticket: String,
    sid: String,
    username: String,
    // Consumed by the first resource fetch after an onlineInfo check. A
    // live policy refresh uses a fresh context and must recheck isLogin.
    verified_online: bool,
    client_resource_bytes: Option<Vec<u8>>,
    cookies: HashMap<(String, String), CookieRecord>,
    pending: Option<PendingFlow>,
    enrollment: terminal::Enrollment,
    logout_reason: Option<LogoutReason>,
}

#[derive(Debug, Deserialize)]
struct AuthConfigResponse<T = AuthConfigData> {
    data: T,
}

#[derive(Deserialize)]
struct MethodList {
    #[serde(rename = "authServerInfoList")]
    methods: Vec<AuthMethodInfo>,
}

#[derive(Debug, Deserialize)]
struct AuthConfigData {
    #[serde(rename = "authServerInfoList")]
    auth_server_info_list: Vec<AuthMethodInfo>,
    #[serde(rename = "pubKey")]
    pub_key: String,
    #[serde(rename = "pubKeyExp")]
    pub_key_exp: String,
    #[serde(rename = "antiReplayRand")]
    anti_replay_rand: String,
    #[serde(default, rename = "antiMITMAttackData")]
    report_parameters: Option<terminal::ReportParameters>,
    #[serde(flatten)]
    state: OnlineState,
}

// An online portal need not advertise a password form or encryption
// parameters. Do not insist on a full login document to verify a session.
#[derive(Debug, Deserialize)]
struct OnlineState {
    #[serde(rename = "isLogin")]
    is_login: i32,
    #[serde(default, rename = "csrfToken")]
    csrf_token: String,
    #[serde(default)]
    security: Option<AuthConfigSecurity>,
}

#[derive(Debug, Deserialize)]
struct AuthConfigSecurity {
    #[serde(default, rename = "csrfToken")]
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
struct PasswordResponse {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    message: String,
    #[serde(default)]
    data: LoginResponseData,
}

#[derive(Debug, Default, Deserialize)]
struct LoginResponseData {
    #[serde(default)]
    ticket: String,
    #[serde(default, rename = "nextService")]
    next_service: Option<String>,
    #[serde(default, rename = "graphCheckCodeEnable")]
    graph_check_code_enable: i32,
}

// Only inspect a bounded, structured error. Nothing from a free-form gateway
// message is forwarded to the UI, IPC, or logs.
fn rejection(response: Response) -> Value {
    use std::io::Read;
    const LIMIT: u64 = 64 * 1024;
    let mut bytes = Vec::new();
    match response.take(LIMIT + 1).read_to_end(&mut bytes) {
        Ok(len) if len as u64 <= LIMIT => serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        _ => Value::Null,
    }
}

fn service_code(body: &Value) -> Option<u32> {
    // The protocol's eight-digit numeric service codes are distinct from
    // arbitrary strings and short user-entered verification codes.
    let value = body.get("code")?;
    let code = match value.as_str() {
        Some(s) if s.len() == 8 && s.bytes().all(|b| b.is_ascii_digit()) => s.parse().ok()?,
        _ => value.as_u64()?,
    };
    (10_000_000..=99_999_999)
        .contains(&code)
        .then_some(code as u32)
}

// A terminal approval is never a password error or proof of a logged-in
// session. A completed approval still requires the next sign-in.
fn check_terminal(body: &Value) -> AtrResult<()> {
    if let Some(code @ (75_500_311 | 75_500_312 | 75_500_500..=75_500_503 | 75_500_505)) =
        service_code(body)
    {
        return Err(AtrError::Http(HttpFailure::Terminal(code)));
    }
    Ok(())
}

fn check_login_state(body: &Value) -> AtrResult<()> {
    check_terminal(body)?;
    if body.get("success").is_some_and(|v| v != true)
        || body.get("code").is_some_and(|v| v != 0 && v != "0")
    {
        return Err(AtrError::Http(HttpFailure::ConfigRejected(service_code(
            body,
        ))));
    }
    Ok(())
}

fn auth_reply<T: serde::de::DeserializeOwned>(response: Response) -> AtrResult<T> {
    let status = response.status();
    let body = rejection(response);
    check_terminal(&body)?;
    if !status.is_success() {
        return Err(AtrError::Http(HttpFailure::Status(status.as_u16())));
    }
    serde_json::from_value(body).map_err(|_| AtrError::Http(HttpFailure::PasswordResponse))
}

fn password_issue(body: &Value) -> PasswordIssue {
    let message = body
        .get("message")
        .or_else(|| body.get("msg"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let mentions = |words: &[&str]| words.iter().any(|word| message.contains(word));
    if mentions(&["锁定", "冻结", "locked", "too many attempts"]) {
        PasswordIssue::Locked
    } else if mentions(&[
        "认证域",
        "登录域",
        "logindomain",
        "login domain",
        "auth domain",
    ]) {
        PasswordIssue::Domain
    } else if mentions(&[
        "账号或密码",
        "帐号或密码",
        "用户名或密码",
        "密码错误",
        "invalid credentials",
        "invalid password",
        "incorrect password",
    ]) {
        PasswordIssue::Credentials
    } else {
        PasswordIssue::Other
    }
}

#[derive(Debug, Deserialize)]
struct AuthIdItem {
    #[serde(default, rename = "authId")]
    auth_id: String,
    #[serde(default, rename = "authType")]
    auth_type: String,
}

#[derive(Debug, Deserialize)]
struct AuthStepResponse {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    message: String,
    #[serde(default)]
    data: AuthStepData,
}

#[derive(Debug, Default, Deserialize)]
struct AuthStepData {
    #[serde(default, rename = "nextService")]
    next_service: String,
    #[serde(default, rename = "nextServiceList")]
    next_service_list: Vec<AuthIdItem>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SmsMode {
    WithAuthId,
    WithoutAuthId,
    Custom,
}

#[derive(Debug, Clone)]
struct AuthStep {
    service: String,
    auth_id: String,
    sms_mode: Option<SmsMode>,
    report_link: bool,
}

fn auth_step_from_data(data: AuthStepData) -> AuthStep {
    let mut service = data.next_service;
    // A gateway can list several authentication types. Never attach another
    // method's ID to an explicitly selected step.
    let selected = if service.is_empty() {
        data.next_service_list.first()
    } else {
        data.next_service_list
            .iter()
            .find(|item| item.auth_type == service)
            .or(match data.next_service_list.as_slice() {
                [only] if only.auth_type.is_empty() => Some(only),
                _ => None,
            })
    };
    let auth_id = selected
        .map(|item| item.auth_id.clone())
        .unwrap_or_default();
    if service.is_empty() {
        service = selected
            .map(|item| item.auth_type.clone())
            .unwrap_or_default();
    }
    if service.is_empty() && selected.is_some() {
        // An opaque ID does not authorize sending a text or completing login.
        service = "unspecified".into();
    }
    let sms_mode = match service.as_str() {
        "auth/sms" => Some(if auth_id.is_empty() {
            SmsMode::WithoutAuthId
        } else {
            SmsMode::WithAuthId
        }),
        "auth/customSms" => Some(SmsMode::Custom),
        _ => None,
    };
    AuthStep {
        service,
        auth_id,
        sms_mode,
        report_link: false,
    }
}

#[derive(Debug, Deserialize)]
struct SmsResponse {
    code: i64,
    message: String,
    data: LoginResponseData,
}

#[derive(Debug, Deserialize)]
struct OnlineInfoResponse {
    data: OnlineInfoData,
}

#[derive(Debug, Deserialize)]
struct OnlineInfoData {
    username: String,
}

impl AuthSession {
    pub fn new(config: AuthConfig) -> AtrResult<Self> {
        if config.server_host.is_empty() {
            return Err(AtrError::InvalidArgument("server_host is empty".into()));
        }
        let base_host = if config.server_port == 443 {
            config.server_host.clone()
        } else {
            format!("{}:{}", config.server_host, config.server_port)
        };
        let base_url = Url::parse(&format!("https://{}", base_host))?;
        let jar = Arc::new(Jar::default());
        let builder = Client::builder();
        // PagaLink creates a new AuthSession on resource refresh. Its HTTPS
        // connection must stay outside our own default packet tunnel.
        #[cfg(target_os = "macos")]
        let builder = match pagalink_transport::egress::interface(&config.server_host)? {
            Some(name) => builder.interface(&name),
            None => builder,
        };
        let client = builder
            .cookie_provider(jar.clone())
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .no_proxy()
            .use_preconfigured_tls(
                pagalink_gateway_tls::client(
                    &config.server_host,
                    config.gateway_sha256,
                    config.certificate_review.clone(),
                )
                .map_err(|_| AtrError::Http(crate::error::HttpFailure::Tls))?,
            )
            .timeout(Duration::from_millis(config.io_timeout_ms.max(1)))
            .build()?;

        Ok(Self {
            config,
            client,
            cookie_jar: jar,
            base_url,
            base_host,
            csrf_token: String::new(),
            pub_key: String::new(),
            pub_key_exp: String::new(),
            anti_replay_rand: String::new(),
            device_id: String::new(),
            sign_key_hex: random_hex(64),
            connection_id: String::new(),
            env: String::new(),
            ticket: String::new(),
            sid: String::new(),
            username: String::new(),
            verified_online: false,
            client_resource_bytes: None,
            cookies: HashMap::new(),
            pending: None,
            enrollment: terminal::Enrollment::default(),
            logout_reason: None,
        })
    }

    pub fn available_methods(&mut self) -> AtrResult<Vec<AuthMethodInfo>> {
        let (_, methods) = self.auth_config_init()?;
        Ok(methods)
    }

    // A read-only preview needs only the list. Some portals offering only
    // external sign-in have no password encryption parameters at all.
    pub fn inspect_methods(mut self) -> AtrResult<Vec<AuthMethodInfo>> {
        let config: AuthConfigResponse<MethodList> =
            self.fetch_auth_config(&[("needTicket", "1")])?;
        Ok(config.data.methods)
    }

    pub fn resolve_login_url(&self, login_url: &str) -> AtrResult<String> {
        Ok(self.base_url.join(login_url)?.to_string())
    }

    pub fn login_with_password(
        &mut self,
        input: PasswordLoginInput,
        device_id: String,
    ) -> AtrResult<AuthChallenge> {
        self.prepare_password_login(device_id)?;
        self.submit_prepared_password(input)
    }

    // Keep the method list, cookie jar and anti-replay parameters from one
    // configuration request while the caller resolves the login domain.
    pub fn prepare_password_login(&mut self, device_id: String) -> AtrResult<Vec<AuthMethodInfo>> {
        self.reset_identity(device_id);
        self.available_methods()
    }

    pub fn submit_prepared_password(
        &mut self,
        input: PasswordLoginInput,
    ) -> AtrResult<AuthChallenge> {
        self.pending = Some(PendingFlow::Password(input.clone()));
        self.continue_password(&input, "", false, pagalink_underlay::physical_mac)
    }

    pub fn login_with_sms(
        &mut self,
        input: SmsLoginInput,
        device_id: String,
    ) -> AtrResult<AuthChallenge> {
        self.reset_identity(device_id);
        self.pending = Some(PendingFlow::SmsLogin(input.clone()));
        self.run_sms_send(&input, "")
    }

    pub fn submit_captcha(&mut self, captcha: &str) -> AtrResult<AuthChallenge> {
        self.answer_captcha(captcha, false)
    }

    /// Legacy per-answer permission. A replacement captcha, login retry or
    /// later binding decision cannot reuse it.
    pub fn submit_captcha_with_link(&mut self, captcha: &str) -> AtrResult<AuthChallenge> {
        if !self.config.request_terminal_trust
            || !matches!(self.pending, Some(PendingFlow::Password(_)))
            || captcha.trim().is_empty()
        {
            return Err(AtrError::InvalidState("no pending password captcha".into()));
        }
        self.answer_captcha(captcha, true)
    }

    fn answer_captcha(&mut self, captcha: &str, report_link: bool) -> AtrResult<AuthChallenge> {
        let pending = self
            .pending
            .clone()
            .ok_or_else(|| AtrError::InvalidState("no pending challenge".into()))?;
        match pending {
            PendingFlow::Password(input) => {
                let _ = self.auth_config_init()?;
                self.continue_password(
                    &input,
                    captcha,
                    report_link,
                    pagalink_underlay::physical_mac,
                )
            }
            PendingFlow::SmsLogin(input) => self.run_sms_send(&input, captcha),
            PendingFlow::SmsVerify {
                phone,
                login_domain,
                code,
            } => self.run_sms_verify(&phone, &login_domain, &code, captcha),
            PendingFlow::Dispatch(_)
            | PendingFlow::Bind { .. }
            | PendingFlow::Replace(_)
            | PendingFlow::AuthStep(_) => Err(AtrError::InvalidState(
                "captcha is not expected here".into(),
            )),
        }
    }

    /// A gateway challenge alone must not spend an SMS. Consume it before
    /// attempting dispatch, even when the outcome is unknown or rejected.
    pub fn request_sms_code(&mut self) -> AtrResult<AuthChallenge> {
        let step = match self.pending.take() {
            Some(PendingFlow::Dispatch(step)) => step,
            other => {
                self.pending = other;
                return Err(AtrError::InvalidState("no pending SMS dispatch".into()));
            }
        };
        match step.sms_mode {
            Some(SmsMode::Custom) => self.begin_custom_sms(),
            Some(_) => self.begin_sms(step),
            None => Err(AtrError::InvalidState(
                "missing SMS authentication mode".into(),
            )),
        }
    }

    pub fn submit_sms_code(&mut self, code: &str) -> AtrResult<AuthChallenge> {
        if code.trim().is_empty() || code.len() > 512 || code.chars().any(char::is_control) {
            return Err(AtrError::InvalidArgument("invalid SMS response".into()));
        }
        let pending = self
            .pending
            .clone()
            .ok_or_else(|| AtrError::InvalidState("no pending sms flow".into()))?;
        match pending {
            PendingFlow::AuthStep(step) => {
                let next = self.complete_auth_step(&step, code)?;
                self.continue_auth(next)
            }
            PendingFlow::SmsLogin(input) => {
                self.pending = Some(PendingFlow::SmsVerify {
                    phone: input.phone,
                    login_domain: input.login_domain,
                    code: code.to_string(),
                });
                let (phone, login_domain, stored_code) = match self.pending.clone() {
                    Some(PendingFlow::SmsVerify {
                        phone,
                        login_domain,
                        code,
                    }) => (phone, login_domain, code),
                    _ => return Err(AtrError::InvalidState("sms flow lost".into())),
                };
                self.run_sms_verify(&phone, &login_domain, &stored_code, "")
            }
            PendingFlow::SmsVerify {
                phone,
                login_domain,
                ..
            } => self.run_sms_verify(&phone, &login_domain, code, ""),
            PendingFlow::Password(_)
            | PendingFlow::Bind { .. }
            | PendingFlow::Replace(_)
            | PendingFlow::Dispatch(_) => {
                Err(AtrError::InvalidState("no SMS answer expected".into()))
            }
        }
    }

    pub fn complete_callback(&mut self, target: CallbackTarget) -> AtrResult<AuthChallenge> {
        let callback = Url::parse(&target.callback_url)?;
        let ticket = self.extract_ticket_from_callback(&callback)?;
        self.ticket = ticket;
        self.finish_login(true, None, None)
    }

    pub fn complete_callback_with_device(
        &mut self,
        target: CallbackTarget,
        device_id: String,
    ) -> AtrResult<AuthChallenge> {
        self.reset_identity(device_id);
        self.complete_callback(target)
    }

    pub fn prepare_callback_login(&mut self, device_id: String) {
        self.reset_identity(device_id);
    }

    /// A reconnect starts a new connection identity. A policy refresh of a
    /// live connection must keep the identity used for the original login.
    pub fn import_session(&mut self, mut session: SessionMaterial) {
        session.connection_id = self.build_connection_id(&session.device_id);
        session.sign_key_hex = random_hex(64);
        self.continue_session(session);
    }

    pub fn continue_session(&mut self, session: SessionMaterial) {
        self.enrollment = terminal::Enrollment::default();
        self.pending = None;
        self.logout_reason = None;
        self.verified_online = false;
        self.device_id = session.device_id;
        self.connection_id = session.connection_id;
        self.sign_key_hex = session.sign_key_hex;
        self.username = session.username;
        self.client_resource_bytes = None;
        self.ticket.clear();
        self.sid = session.sid;
        self.cookies.clear();
        for cookie in session.cookies {
            self.install_cookie(cookie);
        }
        self.env = self.build_env(&self.device_id);
    }

    /// Export only the gateway's own persistent recognition state. Never copy
    /// a session identifier into another password flow, even under an alias.
    pub fn terminal_cookies(&self) -> Vec<CookieRecord> {
        let mut cookies: Vec<_> = self
            .cookies
            .values()
            .filter(|c| {
                self.config.retain_login_cookies
                    && c.host == self.base_host
                    && c.value != self.sid
                    && c.value != self.ticket
                    && terminal_cookie(c)
            })
            .cloned()
            .collect();
        cookies.sort_by(|a, b| (&a.name, &a.path).cmp(&(&b.name, &b.path)));
        cookies
    }

    pub fn install_terminal_cookies(&mut self, cookies: Vec<CookieRecord>) {
        if self.config.retain_login_cookies {
            for cookie in cookies.into_iter().filter(terminal_cookie) {
                self.install_cookie(cookie);
            }
        }
    }

    /// A rejected login cannot grant access. Start with a clean jar and
    /// fresh keys. Only the server can establish another online session.
    pub fn password_retry(&self) -> AtrResult<Self> {
        let mut next = Self::new(self.config.clone())?;
        next.install_terminal_cookies(self.terminal_cookies());
        Ok(next)
    }

    /// Check the gateway's new configuration before disclosing a password.
    /// None requires both an explicit online result and the same account
    /// under a newly issued session. No local trust decision can produce it.
    pub fn prepare_returning_login(
        &mut self,
        device_id: String,
        expected: &str,
        has_password: bool,
    ) -> AtrResult<Option<Vec<AuthMethodInfo>>> {
        self.reset_identity(device_id);
        let config: AuthConfigResponse<Value> = self.fetch_auth_config(&[("needTicket", "1")])?;
        if config.data.get("isLogin") != Some(&Value::from(1)) {
            if !has_password && config.data.get("isLogin") == Some(&Value::from(0)) {
                return Ok(Some(vec![]));
            }
            let data = serde_json::from_value(config.data)
                .map_err(|_| AtrError::Http(HttpFailure::AuthConfig))?;
            return self
                .apply_auth_config(data)
                .map(|(_, methods)| Some(methods));
        }
        let state = serde_json::from_value(config.data)
            .map_err(|_| AtrError::Http(HttpFailure::AuthConfig))?;
        self.apply_online_state(state)?;
        self.username = self.online_info()?;
        self.sync_sid_from_cookies();
        if expected.is_empty() || self.username != expected || self.sid.is_empty() {
            return Err(AtrError::InvalidState(
                "unconfirmed returning account".into(),
            ));
        }
        self.verified_online = true;
        Ok(None)
    }

    pub fn resume_session(&mut self, session: SessionMaterial) -> AtrResult<SessionMaterial> {
        self.import_session(session);
        if !self.session_online()? {
            return Err(AtrError::Unauthorized(
                "stored session is not logged in".into(),
            ));
        }
        let username = self.online_info()?;
        self.username = username;
        self.sync_sid_from_cookies();
        self.verified_online = true;
        Ok(self.session_material())
    }

    pub fn session_material(&self) -> SessionMaterial {
        SessionMaterial {
            username: self.username.clone(),
            sid: self.sid.clone(),
            device_id: self.device_id.clone(),
            connection_id: self.connection_id.clone(),
            sign_key_hex: self.sign_key_hex.clone(),
            cookies: self.collect_cookies(),
        }
    }

    pub fn client_resource_bytes(&mut self) -> AtrResult<Vec<u8>> {
        if let Some(bytes) = self.client_resource_bytes.clone() {
            return Ok(bytes);
        }
        let bytes = self.fetch_client_resource()?;
        self.client_resource_bytes = Some(bytes.clone());
        Ok(bytes)
    }

    /// Only inspected after a failed refresh of an already published session.
    pub fn logout_reason(&self) -> Option<LogoutReason> {
        self.logout_reason
    }

    fn reset_identity(&mut self, device_id: String) {
        self.enrollment = terminal::Enrollment::default();
        self.logout_reason = None;
        self.verified_online = false;
        self.client_resource_bytes = None;
        self.device_id = device_id;
        self.connection_id = self.build_connection_id(&self.device_id);
        self.sign_key_hex = random_hex(64);
        self.env = self.build_env(&self.device_id);
        self.ticket.clear();
        self.sid.clear();
        self.username.clear();
        self.pending = None;
    }

    fn continue_password(
        &mut self,
        input: &PasswordLoginInput,
        captcha: &str,
        report_link: bool,
        lookup: impl FnOnce(std::net::IpAddr) -> Option<[u8; 6]>,
    ) -> AtrResult<AuthChallenge> {
        let response = self.post_password(input, captcha)?;
        if response.data.graph_check_code_enable != 0 {
            let image = self.fetch_captcha()?;
            self.pending = Some(PendingFlow::Password(input.clone()));
            return Ok(AuthChallenge::NeedCaptcha { image });
        }
        self.ticket = response.data.ticket;
        self.sync_sid_from_cookies();
        self.pending = None;
        let link = self.password_report_link(report_link, lookup)?;
        self.finish_login(false, response.data.next_service.as_deref(), link)
    }

    fn run_sms_send(&mut self, input: &SmsLoginInput, captcha: &str) -> AtrResult<AuthChallenge> {
        let _ = self.auth_config_init()?;
        let captcha_enabled = self.send_sms(input, captcha)?;
        if captcha_enabled != 0 && captcha.is_empty() {
            let image = self.fetch_captcha()?;
            self.pending = Some(PendingFlow::SmsLogin(input.clone()));
            return Ok(AuthChallenge::NeedCaptcha { image });
        }
        let step = self.auth_check()?;
        self.continue_auth(step)
    }

    fn run_sms_verify(
        &mut self,
        phone: &str,
        login_domain: &str,
        code: &str,
        captcha: &str,
    ) -> AtrResult<AuthChallenge> {
        let response = self.post_sms_verify(phone, login_domain, code, captcha)?;
        if response.data.graph_check_code_enable != 0 {
            let image = self.fetch_captcha()?;
            self.pending = Some(PendingFlow::SmsVerify {
                phone: phone.to_string(),
                login_domain: login_domain.to_string(),
                code: code.to_string(),
            });
            return Ok(AuthChallenge::NeedCaptcha { image });
        }
        self.ticket = response.data.ticket;
        self.sync_sid_from_cookies();
        self.finish_login(false, response.data.next_service.as_deref(), None)
    }

    fn finish_login(
        &mut self,
        update_mod: bool,
        next: Option<&str>,
        link: Option<[u8; 6]>,
    ) -> AtrResult<AuthChallenge> {
        if update_mod {
            let _ = self.auth_config_mod()?;
        }
        self.pending = None;
        let step = match self.report_env(link)? {
            Some(step) => step,
            // The first factor can already have moved the login to the
            // binding page. A second authCheck can invalidate that step.
            None if next == Some(terminal::BIND) => terminal::binding_step(false),
            None => self.auth_check()?,
        };
        self.continue_auth(step)
    }

    fn complete_login(&mut self) -> AtrResult<AuthChallenge> {
        self.pending = None;
        let username = self.online_info()?;
        self.username = username.clone();
        self.sync_sid_from_cookies();
        Ok(AuthChallenge::Done(SessionMaterial {
            username,
            sid: self.sid.clone(),
            device_id: self.device_id.clone(),
            connection_id: self.connection_id.clone(),
            sign_key_hex: self.sign_key_hex.clone(),
            cookies: self.collect_cookies(),
        }))
    }

    fn continue_auth(&mut self, mut step: AuthStep) -> AtrResult<AuthChallenge> {
        for _ in 0..8 {
            match step.service.as_str() {
                "" => return self.complete_login(),
                "auth/authCheck" => step = self.auth_check()?,
                terminal::BIND => return self.offer_binding(step.report_link),
                "auth/preEnhancedAuth" | "auth/enhancedConfirm" | "auth/enhancedDone" => {
                    step = self.enhanced_step(&step)?;
                }
                "auth/sms" | "auth/customSms" => {
                    self.pending = Some(PendingFlow::Dispatch(step));
                    return Ok(AuthChallenge::ConfirmSmsDispatch);
                }
                service => {
                    return Err(AtrError::Unsupported(format!(
                        "unsupported next authentication service: {service}"
                    )));
                }
            }
        }
        Err(AtrError::Http(HttpFailure::CheckRejected(None)))
    }

    fn begin_sms(&mut self, step: AuthStep) -> AtrResult<AuthChallenge> {
        let mode = step
            .sms_mode
            .ok_or_else(|| AtrError::InvalidState("missing SMS authentication mode".into()))?;
        if mode == SmsMode::WithAuthId {
            let _ = self.auth_config_refresh()?;
        }
        self.log_phone_number(&step.auth_id);
        let receipt = self.trigger_password_sms_step(&step)?;
        if mode == SmsMode::WithoutAuthId {
            let _ = self.auth_config_refresh()?;
        }
        let auth_id = step.auth_id.clone();
        self.pending = Some(PendingFlow::AuthStep(step));
        Ok(receipt.challenge(auth_id, false))
    }

    fn begin_custom_sms(&mut self) -> AtrResult<AuthChallenge> {
        let receipt = self.send_custom_sms()?;
        self.pending = Some(PendingFlow::AuthStep(AuthStep {
            service: "auth/customSms".into(),
            auth_id: String::new(),
            sms_mode: Some(SmsMode::Custom),
            report_link: false,
        }));
        Ok(receipt.challenge(String::new(), true))
    }

    fn complete_auth_step(&mut self, step: &AuthStep, code: &str) -> AtrResult<AuthStep> {
        match step.sms_mode {
            Some(SmsMode::Custom) => self.custom_sms_check_code(code),
            Some(SmsMode::WithAuthId) | Some(SmsMode::WithoutAuthId) => {
                self.password_sms_check(step, code)
            }
            None => Err(AtrError::InvalidState("invalid authentication step".into())),
        }
    }

    fn fetch_client_resource(&mut self) -> AtrResult<Vec<u8>> {
        self.logout_reason = None;
        if !std::mem::take(&mut self.verified_online)
            && self.ticket.is_empty()
            && !self.session_online()?
        {
            return Err(AtrError::Unauthorized(
                "stored session is not logged in".into(),
            ));
        }
        let mut url = self.base_url.join("/controller/v1/user/clientResource")?;
        {
            let mut qp = url.query_pairs_mut();
            for (k, v) in self.shared_params() {
                qp.append_pair(&k, &v);
            }
        }
        let payload = json!({
            "resourceType": {
                "sdpPolicy": {},
                "appList": {},
                "favoriteAppList": {},
                "featureCenter": {},
                "uemSpace": { "params": { "action": "login" } }
            }
        });
        let resp = self
            .client
            .post(url)
            .header("User-Agent", &self.config.user_agent)
            .header("Content-Type", "application/json;charset=utf-8")
            .header("x-csrf-token", &self.csrf_token)
            .header("x-sdp-traceid", self.trace_id())
            .body(payload.to_string())
            .send()?;
        self.capture_cookies(&resp)?;
        let status = resp.status();
        let bytes = resp.bytes()?.to_vec();
        if let Err(error) = validate_client_resource_response(status, &bytes) {
            if matches!(
                error,
                AtrError::Unauthorized(_) | AtrError::Http(HttpFailure::Status(403))
            ) {
                self.logout_reason = serde_json::from_slice(&bytes)
                    .ok()
                    .and_then(|body| logout::reason(&body))
                    .or((status == StatusCode::UNAUTHORIZED).then_some(LogoutReason::Ended));
            }
            return Err(error);
        }
        // Resource requests can rotate the control-plane cookie too. The
        // node handshake reads the session field, not the HTTP cookie jar.
        self.sync_sid_from_cookies();
        Ok(bytes)
    }

    fn auth_config_init(&mut self) -> AtrResult<(bool, Vec<AuthMethodInfo>)> {
        self.auth_config_impl(&[("needTicket", "1")])
    }

    fn auth_config_mod(&mut self) -> AtrResult<(bool, Vec<AuthMethodInfo>)> {
        self.auth_config_impl(&[("mod", "1")])
    }

    fn auth_config_refresh(&mut self) -> AtrResult<(bool, Vec<AuthMethodInfo>)> {
        self.auth_config_impl(&[("mod", "1"), ("needTicket", "1")])
    }

    fn fetch_auth_config<T: serde::de::DeserializeOwned>(
        &mut self,
        extra: &[(&str, &str)],
    ) -> AtrResult<AuthConfigResponse<T>> {
        use std::io::Read;
        let mut url = self.base_url.join("/passport/v1/public/authConfig")?;
        {
            let mut qp = url.query_pairs_mut();
            for (k, v) in self.shared_params() {
                qp.append_pair(&k, &v);
            }
            for (k, v) in extra {
                qp.append_pair(k, v);
            }
        }
        crate::log::diag_log!("[libreatrust][auth] GET {}", url);
        let resp = self
            .client
            .get(url)
            .header("User-Agent", &self.config.user_agent)
            .header("x-csrf-token", &self.csrf_token)
            .header("x-sdp-rid", self.base64_rid())
            .header("x-sdp-traceid", self.trace_id())
            .send()
            .map_err(|err| {
                crate::log::diag_log!("[libreatrust][auth] authConfig request failed: {}", err);
                err
            })?;
        let status = resp.status();
        // An expiry response may explicitly remove a recognition cookie.
        self.capture_cookies(&resp)?;
        if matches!(
            status,
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::UNPROCESSABLE_ENTITY
        ) {
            let body = rejection(resp);
            check_terminal(&body)?;
            self.logout_reason = logout::reason(&body)
                .or((status == StatusCode::UNAUTHORIZED).then_some(LogoutReason::Ended));
            return Err(AtrError::Http(
                if status == StatusCode::UNPROCESSABLE_ENTITY {
                    HttpFailure::ConfigRejected(service_code(&body))
                } else {
                    HttpFailure::Status(status.as_u16())
                },
            ));
        }
        if !status.is_success() {
            if status.is_client_error() {
                check_terminal(&rejection(resp))?;
            }
            return Err(AtrError::Http(HttpFailure::Status(status.as_u16())));
        }
        const MAX_CONFIG: u64 = 1024 * 1024;
        let mut body = Vec::new();
        resp.take(MAX_CONFIG + 1)
            .read_to_end(&mut body)
            .map_err(|_| AtrError::Http(HttpFailure::Transfer))?;
        if body.len() as u64 > MAX_CONFIG {
            return Err(AtrError::Http(HttpFailure::AuthConfig));
        }
        // The response body carries csrfToken and other auth-server session
        // material, so log only enough to diagnose transport issues.
        crate::log::diag_log!(
            "[libreatrust][auth] authConfig response status={} body_len={}",
            status,
            body.len()
        );
        let body: Value =
            serde_json::from_slice(&body).map_err(|_| AtrError::Http(HttpFailure::AuthConfig))?;
        if let Err(error) = check_login_state(&body) {
            self.logout_reason = logout::reason(&body);
            return Err(error);
        }
        if body.pointer("/data/isLogin").and_then(Value::as_i64) == Some(0) {
            self.logout_reason = Some(logout::reason(&body).unwrap_or(LogoutReason::Ended));
        }
        serde_json::from_value(body).map_err(|_| AtrError::Http(HttpFailure::AuthConfig))
    }

    fn auth_config_impl(
        &mut self,
        extra: &[(&str, &str)],
    ) -> AtrResult<(bool, Vec<AuthMethodInfo>)> {
        let parsed: AuthConfigResponse = self.fetch_auth_config(extra)?;
        self.apply_auth_config(parsed.data)
    }

    fn session_online(&mut self) -> AtrResult<bool> {
        let config: AuthConfigResponse<OnlineState> =
            self.fetch_auth_config(&[("needTicket", "1")])?;
        self.apply_online_state(config.data)
    }

    fn apply_online_state(&mut self, state: OnlineState) -> AtrResult<bool> {
        self.csrf_token = if state.csrf_token.is_empty() {
            state
                .security
                .as_ref()
                .map(|security| security.csrf_token.clone())
                .unwrap_or_default()
        } else {
            state.csrf_token
        };
        match state.is_login {
            0 | 1 => Ok(state.is_login == 1),
            _ => Err(AtrError::Http(HttpFailure::AuthConfig)),
        }
    }

    fn apply_auth_config(
        &mut self,
        data: AuthConfigData,
    ) -> AtrResult<(bool, Vec<AuthMethodInfo>)> {
        let online = self.apply_online_state(data.state)?;
        self.pub_key = data.pub_key;
        self.pub_key_exp = data.pub_key_exp;
        self.anti_replay_rand = data.anti_replay_rand;
        self.enrollment.set_parameters(data.report_parameters);
        Ok((online, data.auth_server_info_list))
    }

    fn post_password(
        &mut self,
        input: &PasswordLoginInput,
        captcha: &str,
    ) -> AtrResult<PasswordResponse> {
        let body = self.password_payload(input, captcha)?;
        let url = self.base_url.join("/passport/v1/auth/psw")?;
        let resp = self
            .client
            .post(url_with_params(url, &self.shared_params())?)
            .header("User-Agent", &self.config.user_agent)
            .header("Content-Type", "application/json;charset=utf-8")
            .header("x-csrf-token", &self.csrf_token)
            .header("x-sdp-env", &self.env)
            .header("x-sdp-traceid", self.trace_id())
            .body(body)
            .send()?;
        if resp.status() == StatusCode::UNPROCESSABLE_ENTITY {
            self.capture_cookies(&resp)?;
            let body = rejection(resp);
            check_terminal(&body)?;
            // An explicit challenge still requires the user's answer. A 422
            // can never establish a session, even if the body carries a ticket.
            if body
                .pointer("/data/graphCheckCodeEnable")
                .and_then(Value::as_i64)
                == Some(1)
                && body
                    .pointer("/data/ticket")
                    .is_none_or(|ticket| ticket.as_str() == Some(""))
            {
                return Ok(PasswordResponse {
                    code: 1,
                    message: String::new(),
                    data: LoginResponseData {
                        graph_check_code_enable: 1,
                        ..Default::default()
                    },
                });
            }
            return Err(AtrError::Http(HttpFailure::PasswordRejected(
                password_issue(&body),
                service_code(&body),
            )));
        }
        if !resp.status().is_success() {
            let status = resp.status();
            if status.is_client_error() {
                check_terminal(&rejection(resp))?;
            }
            return Err(AtrError::Http(HttpFailure::Status(status.as_u16())));
        }
        self.enrollment.record_link(&resp);
        self.record_response_cookies(&resp, self.config.retain_login_cookies);
        let response: PasswordResponse = auth_reply(resp)?;
        let captcha_challenge = response.data.graph_check_code_enable != 0;
        if response.code != 0 && !captcha_challenge {
            return Err(AtrError::Unauthorized(if response.message.is_empty() {
                format!("password authentication failed with code {}", response.code)
            } else {
                response.message.clone()
            }));
        }
        Ok(response)
    }

    fn password_payload(&self, input: &PasswordLoginInput, captcha: &str) -> AtrResult<String> {
        let key_bytes =
            hex::decode(&self.pub_key).map_err(|e| AtrError::CryptoFailed(e.to_string()))?;
        let n = BigUint::from_bytes_be(&key_bytes);
        let e = BigUint::from(
            self.pub_key_exp
                .parse::<u32>()
                .map_err(|e| AtrError::ParseFailed(e.to_string()))?,
        );
        let pub_key = RsaPublicKey::new(n, e)?;
        let msg = format!("{}_{}", input.password, self.anti_replay_rand);
        let cipher =
            pub_key.encrypt(&mut rsa::rand_core::OsRng, Pkcs1v15Encrypt, msg.as_bytes())?;
        let payload = json!({
            "username": input.login_name(),
            "password": hex::encode(cipher),
            "rememberPwd": "0"
        });
        Ok(self.login_answer(payload, captcha))
    }

    // A request for future recognition, never proof of binding or completion
    // of the current challenge. Keep it out of queries and SMS dispatch.
    fn terminal_trust_request(&self) -> Option<&'static str> {
        self.config.request_terminal_trust.then_some("1")
    }

    fn login_answer(&self, mut payload: Value, captcha: &str) -> String {
        if let Some(request) = self.terminal_trust_request() {
            payload["skipSecondaryAuth"] = json!(request);
        }
        if !captcha.is_empty() {
            payload["graphCheckCode"] = json!(captcha);
        }
        payload.to_string()
    }

    fn send_sms(&mut self, input: &SmsLoginInput, captcha: &str) -> AtrResult<i32> {
        let mut url = self.base_url.join("/passport/v1/public/sendSms")?;
        {
            let mut qp = url.query_pairs_mut();
            for (k, v) in self.shared_params() {
                qp.append_pair(&k, &v);
            }
        }
        let mut payload = json!({
            "phone": format!("{}@{}", input.phone, input.login_domain),
            "graphCheckCode": captcha
        });
        if captcha.is_empty() {
            payload["graphCheckCode"] = json!("");
        }
        let resp = self
            .client
            .post(url)
            .header("User-Agent", &self.config.user_agent)
            .header("Content-Type", "application/json;charset=utf-8")
            .header("x-csrf-token", &self.csrf_token)
            .header("x-sdp-env", &self.env)
            .header("x-sdp-traceid", self.trace_id())
            .body(payload.to_string())
            .send()?;
        self.capture_cookies(&resp)?;
        let parsed: SmsResponse = auth_reply(resp)?;
        if parsed.code != 0 && parsed.code != 75_500_401 {
            return Err(AtrError::Unauthorized(format!(
                "sendSms failed: {}",
                parsed.message
            )));
        }
        Ok(parsed.data.graph_check_code_enable)
    }

    fn post_sms_verify(
        &mut self,
        phone: &str,
        login_domain: &str,
        code: &str,
        captcha: &str,
    ) -> AtrResult<SmsResponse> {
        let mut url = self.base_url.join("/passport/v1/auth/smsCheckCode")?;
        {
            let mut qp = url.query_pairs_mut();
            for (k, v) in self.shared_params() {
                qp.append_pair(&k, &v);
            }
        }
        let payload = json!({
            "code": code,
            "phone": format!("{}@{}", phone, login_domain)
        });
        let resp = self
            .client
            .post(url)
            .header("User-Agent", &self.config.user_agent)
            .header("Content-Type", "application/json;charset=utf-8")
            .header("x-csrf-token", &self.csrf_token)
            .header("x-sdp-env", &self.env)
            .header("x-sdp-traceid", self.trace_id())
            .body(self.login_answer(payload, captcha))
            .send()?;
        self.record_response_cookies(&resp, self.config.retain_login_cookies);
        let reply: SmsResponse = auth_reply(resp)?;
        if reply.code != 0 && reply.data.graph_check_code_enable == 0 {
            return Err(AtrError::Unauthorized("SMS verification rejected".into()));
        }
        Ok(reply)
    }

    fn log_phone_number(&mut self, auth_id: &str) {
        let result = (|| -> AtrResult<()> {
            let mut url = self.base_url.join("/passport/v1/public/phoneNumber")?;
            {
                let mut qp = url.query_pairs_mut();
                for (k, v) in self.shared_params() {
                    qp.append_pair(&k, &v);
                }
                if !auth_id.is_empty() {
                    qp.append_pair("authId", auth_id);
                }
            }
            let resp = self
                .client
                .get(url)
                .header("User-Agent", &self.config.user_agent)
                .header("x-csrf-token", &self.csrf_token)
                .header("x-sdp-traceid", self.trace_id())
                .send()?;
            self.capture_cookies(&resp)?;
            let value: Value = serde_json::from_str(&resp.text()?)?;
            let numbers = value
                .get("data")
                .and_then(|data| data.get("phoneNumber"))
                .and_then(|value| match value {
                    Value::Array(values) => {
                        Some(values.iter().filter_map(Value::as_str).collect::<Vec<_>>())
                    }
                    Value::String(value) if !value.is_empty() => Some(vec![value.as_str()]),
                    _ => None,
                })
                .unwrap_or_default();
            if !numbers.is_empty() {
                // Phone numbers are PII; log only that some were found.
                crate::log::diag_log!(
                    "[libreatrust][auth] available phone numbers: count={}",
                    numbers.len()
                );
            }
            Ok(())
        })();
        if let Err(error) = result {
            crate::log::diag_log!("[libreatrust][auth] phone number lookup skipped: {error}");
        }
    }

    fn trigger_password_sms_step(&mut self, step: &AuthStep) -> AtrResult<sms::Receipt> {
        let mut url = self.base_url.join("/passport/v1/auth/sms")?;
        {
            let mut qp = url.query_pairs_mut();
            for (k, v) in self.shared_params() {
                qp.append_pair(&k, &v);
            }
            qp.append_pair("action", "sendsms");
            if step.sms_mode == Some(SmsMode::WithAuthId) {
                qp.append_pair("isPrevEffect", "0");
                qp.append_pair("taskId", "");
                qp.append_pair("authId", &step.auth_id);
            }
        }
        let resp = self
            .client
            .get(url)
            .header("User-Agent", &self.config.user_agent)
            .header("x-csrf-token", &self.csrf_token)
            .header("x-sdp-traceid", self.trace_id())
            .send()?;
        self.capture_cookies(&resp)?;
        sms::dispatch_reply(resp)
    }

    fn password_sms_check(&mut self, step: &AuthStep, code: &str) -> AtrResult<AuthStep> {
        let mut url = self.base_url.join("/passport/v1/auth/sms")?;
        {
            let mut qp = url.query_pairs_mut();
            for (k, v) in self.shared_params() {
                qp.append_pair(&k, &v);
            }
            qp.append_pair("action", "checkcode");
        }
        // Unlike primary login, SMS answers have an explicit negative value.
        let skip = self.terminal_trust_request().unwrap_or("0");
        let resp = if step.sms_mode == Some(SmsMode::WithoutAuthId) {
            let payload = [("code", code), ("skipSecondaryAuth", skip)];
            self.client
                .post(url)
                .header("User-Agent", &self.config.user_agent)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("x-csrf-token", &self.csrf_token)
                .header("x-sdp-traceid", self.trace_id())
                .form(&payload)
                .send()?
        } else {
            let payload = json!({
                "isPrevEffect": false,
                "code": code,
                "skipSecondaryAuth": skip,
                "taskId": "",
                "authId": step.auth_id
            });
            self.client
                .post(url)
                .header("User-Agent", &self.config.user_agent)
                .header("Content-Type", "application/json;charset=utf-8")
                .header("x-csrf-token", &self.csrf_token)
                .header("x-sdp-traceid", self.trace_id())
                .body(payload.to_string())
                .send()?
        };
        self.record_response_cookies(&resp, self.config.retain_login_cookies);
        let parsed: AuthStepResponse = auth_reply(resp)?;
        if parsed.code != 0 {
            return Err(AtrError::Unauthorized(format!(
                "smsCheckCode failed: {} {}",
                parsed.code, parsed.message
            )));
        }
        Ok(auth_step_from_data(parsed.data))
    }

    fn send_custom_sms(&mut self) -> AtrResult<sms::Receipt> {
        let url = self.base_url.join("/passport/v1/auth/customSms")?;
        let mut params = self.shared_params();
        params.push(("action".into(), "sendcustomsms".into()));
        let url = url_with_params(url, &params)?;
        let payload = json!({
            "isPrevEffect": "0",
            "taskId": ""
        });
        let resp = self
            .client
            .post(url)
            .header("User-Agent", &self.config.user_agent)
            .header("Content-Type", "application/json;charset=utf-8")
            .header("x-csrf-token", &self.csrf_token)
            .header("x-sdp-traceid", self.trace_id())
            .body(payload.to_string())
            .send()?;
        self.capture_cookies(&resp)?;
        sms::dispatch_reply(resp)
    }

    fn custom_sms_check_code(&mut self, code: &str) -> AtrResult<AuthStep> {
        let url = self.base_url.join("/passport/v1/auth/customSms")?;
        let mut params = self.shared_params();
        params.push(("action".into(), "checkcustomcode".into()));
        let url = url_with_params(url, &params)?;
        let payload = json!({
            "isPrevEffect": false,
            "customCode": code,
            "skipSecondaryAuth": self.terminal_trust_request().unwrap_or("0"),
            "taskId": ""
        });
        let resp = self
            .client
            .post(url)
            .header("User-Agent", &self.config.user_agent)
            .header("Content-Type", "application/json;charset=utf-8")
            .header("x-csrf-token", &self.csrf_token)
            .header("x-sdp-traceid", self.trace_id())
            .body(payload.to_string())
            .send()?;
        self.record_response_cookies(&resp, self.config.retain_login_cookies);
        let parsed: AuthStepResponse = auth_reply(resp)?;
        if parsed.code != 0 {
            return Err(AtrError::Unauthorized(format!(
                "customSMSCheckCode failed: {} {}",
                parsed.code, parsed.message
            )));
        }
        Ok(auth_step_from_data(parsed.data))
    }

    fn auth_check(&mut self) -> AtrResult<AuthStep> {
        let mut url = self.base_url.join("/passport/v1/auth/authCheck")?;
        {
            let mut qp = url.query_pairs_mut();
            for (k, v) in self.shared_params() {
                qp.append_pair(&k, &v);
            }
        }
        let resp = self
            .client
            .get(url)
            .header("User-Agent", &self.config.user_agent)
            .header("x-csrf-token", &self.csrf_token)
            .header("x-sdp-traceid", self.trace_id())
            .send()?;
        self.capture_cookies(&resp)?;
        self.enrollment.record_link(&resp);
        terminal::checked_step(resp, Some(&mut self.enrollment))
    }

    fn report_env(&mut self, link: Option<[u8; 6]>) -> AtrResult<Option<AuthStep>> {
        if self.ticket.is_empty() {
            return Err(AtrError::InvalidState("ticket is empty".into()));
        }
        // Sign the same canonical query and exact JSON bytes we transmit.
        let mut params = self.shared_params();
        params.sort_unstable();
        let url = url_with_params(
            self.base_url.join("/controller/v1/public/reportEnv")?,
            &params,
        )?;
        let mut payload = json!({
            "ticket": self.ticket,
            "deviceId": self.device_id,
            "env": {
                "endpoint": {
                    "device_id": self.device_id,
                    "device": { "type": "browser" }
                }
            }
        });
        if let Some(address) = link {
            let mac = address.map(|byte| format!("{byte:02x}")).join(":");
            payload["env"]["endpoint"]["mac_addresses"] = json!([mac]);
        }
        let body = payload.to_string();
        let signature = self.enrollment.signature(&url, body.as_bytes());
        let mut request = self
            .client
            .post(url)
            .header("User-Agent", &self.config.user_agent)
            .header("Content-Type", "application/json;charset=utf-8")
            .header("x-csrf-token", &self.csrf_token)
            .header("x-sdp-traceid", self.trace_id());
        if let Some(signature) = signature {
            request = request.header("X-Request-Sig", signature);
        }
        let resp = request.body(body).send()?;
        self.enrollment.record_link(&resp);
        self.capture_cookies(&resp)?;
        if !resp.status().is_success() && resp.status() != StatusCode::UNPROCESSABLE_ENTITY {
            return Err(AtrError::Http(HttpFailure::Status(resp.status().as_u16())));
        }
        let http = resp.status();
        let parsed = rejection(resp);
        if let Some(step) = self.enrollment.binding_reply(
            http,
            &parsed,
            terminal::Source::Report {
                with_link: link.is_some(),
            },
        ) {
            return Ok(Some(step));
        }
        check_terminal(&parsed)?;
        if !http.is_success()
            || !parsed.get("code").is_some_and(|c| c == 0 || c == "0")
            || parsed.get("success").is_some_and(|v| v != true)
        {
            return Err(AtrError::Http(HttpFailure::ReportRejected(service_code(
                &parsed,
            ))));
        }
        Ok(None)
    }

    fn online_info(&mut self) -> AtrResult<String> {
        let mut url = self.base_url.join("/passport/v1/user/onlineInfo")?;
        {
            let mut qp = url.query_pairs_mut();
            for (k, v) in self.shared_params() {
                qp.append_pair(&k, &v);
            }
        }
        let resp = self
            .client
            .get(url)
            .header("User-Agent", &self.config.user_agent)
            .header("x-csrf-token", &self.csrf_token)
            .header("x-sdp-traceid", self.trace_id())
            .send()?;
        self.capture_cookies(&resp)?;
        let body: Value = auth_reply(resp)?;
        check_login_state(&body)?;
        let parsed: OnlineInfoResponse = serde_json::from_value(body)
            .map_err(|_| AtrError::Http(HttpFailure::PasswordResponse))?;
        if parsed.data.username.trim().is_empty() {
            return Err(AtrError::Http(HttpFailure::PasswordResponse));
        }
        Ok(parsed.data.username)
    }

    fn fetch_captcha(&mut self) -> AtrResult<Vec<u8>> {
        let mut url = self.base_url.join("/passport/v1/public/checkCode")?;
        {
            let mut qp = url.query_pairs_mut();
            for (k, v) in self.shared_params() {
                qp.append_pair(&k, &v);
            }
            qp.append_pair("rnd", &self.millis().to_string());
        }
        let mut resp = self
            .client
            .get(url)
            .header("User-Agent", &self.config.user_agent)
            .header("Accept", "image/webp,image/apng,image/*,*/*;q=0.8")
            .send()?;
        self.capture_cookies(&resp)?;
        let mut buf = Vec::new();
        resp.copy_to(&mut buf)?;
        Ok(buf)
    }

    fn capture_cookies(&mut self, response: &Response) -> AtrResult<()> {
        self.record_response_cookies(response, false);
        Ok(())
    }

    fn record_response_cookies(&mut self, response: &Response, login_response: bool) {
        if response.url().origin() != self.base_url.origin() {
            return;
        }
        for value in response.headers().get_all(SET_COOKIE).iter() {
            self.record_cookie(value, response.url(), login_response);
        }
    }

    fn record_cookie(&mut self, value: &HeaderValue, url: &Url, login_response: bool) {
        // reqwest already applied the response to the live jar. An ordinary
        // response can renew the expiry of an existing recognition cookie,
        // but cannot introduce a new value, scope or insecure replacement.
        if let Ok(mut cookie) = parse_set_cookie(value, url, &self.base_host, true) {
            let key = (cookie.name.clone(), cookie.path.clone());
            if cookie_expired(&cookie) {
                self.cookies.remove(&key);
                if cookie.name == "sid" {
                    self.sid.clear();
                }
            } else {
                cookie.from_login_response &= login_response
                    || self.cookies.get(&key).is_some_and(|old| {
                        terminal_cookie(old) && old.value == cookie.value && old.host == cookie.host
                    });
                self.cookies.insert(key, cookie);
            }
        }
    }

    fn install_cookie(&mut self, mut cookie: CookieRecord) {
        if cookie_expired(&cookie) || cookie.host != self.base_host || cookie.scheme != "https" {
            if cookie.name == "sid" {
                self.sid.clear();
            }
            return;
        }
        if cookie.path.is_empty() {
            cookie.path = "/".into(); // Earlier saves used a root-only jar.
        }
        if !cookie.path.starts_with('/')
            || cookie.path.contains([';', '\r', '\n'])
            || cookie.name.contains([';', '=', '\r', '\n'])
            || cookie.value.contains([';', '\r', '\n'])
        {
            return;
        }
        let mut value = format!(
            "{}={}; Secure; Path={}",
            cookie.name, cookie.value, cookie.path
        );
        if let Some(deadline) = cookie.expires_unix {
            let remaining = deadline.saturating_sub(unix_seconds());
            if remaining <= 0 {
                return;
            }
            value.push_str(&format!("; Max-Age={remaining}"));
        }
        self.cookie_jar.add_cookie_str(&value, &self.base_url);
        self.cookies
            .insert((cookie.name.clone(), cookie.path.clone()), cookie);
    }

    fn collect_cookies(&self) -> Vec<CookieRecord> {
        self.cookies
            .values()
            .filter(|c| !cookie_expired(c))
            .cloned()
            .collect()
    }

    fn sync_sid_from_cookies(&mut self) {
        if let Some(cookie) = self.cookies.get(&("sid".to_owned(), "/".to_owned())) {
            if cookie_expired(cookie) {
                self.sid.clear();
            } else {
                self.sid.clone_from(&cookie.value);
            }
        }
    }

    fn extract_ticket_from_callback(&mut self, callback: &Url) -> AtrResult<String> {
        if callback.origin() != self.base_url.origin()
            || !callback.username().is_empty()
            || callback.password().is_some()
        {
            return Err(AtrError::Unsupported(
                "callback outside gateway origin".into(),
            ));
        }
        let response = self
            .client
            .get(callback.clone())
            .header("User-Agent", &self.config.user_agent)
            .header("x-csrf-token", &self.csrf_token)
            .header("x-sdp-traceid", self.trace_id())
            .send()?;
        self.capture_cookies(&response)?;
        if response.status().is_redirection()
            && let Some(location) = response.headers().get("Location")
        {
            let location = location.to_str().unwrap_or_default();
            if let Some(ticket) = self.extract_ticket_from_redirect(location)? {
                return Ok(ticket);
            }
        }
        let ticket = callback
            .query_pairs()
            .find(|(k, _)| k == "ticket")
            .map(|(_, v)| v.to_string())
            .ok_or_else(|| AtrError::ParseFailed("ticket missing".into()))?;
        Ok(ticket)
    }

    fn extract_ticket_from_redirect(&self, location: &str) -> AtrResult<Option<String>> {
        let url = Url::parse(location)?;
        if let Some(ticket) = url
            .query_pairs()
            .find(|(k, _)| k == "ticket")
            .map(|(_, v)| v.to_string())
        {
            return Ok(Some(ticket));
        }
        if let Some(data) = url
            .query_pairs()
            .find(|(k, _)| k == "data")
            .map(|(_, v)| v.to_string())
        {
            let payload: serde_json::Value = serde_json::from_str(&data)?;
            if let Some(ticket) = payload.get("ticket").and_then(|v| v.as_str()) {
                return Ok(Some(ticket.to_string()));
            }
        }
        Ok(None)
    }

    fn shared_params(&self) -> Vec<(String, String)> {
        vec![
            ("clientType".into(), self.config.client_type.clone()),
            ("platform".into(), self.config.platform.clone()),
            ("lang".into(), "en-US".into()),
        ]
    }

    fn build_env(&self, device_id: &str) -> String {
        let payload = json!({ "deviceId": device_id }).to_string();
        base64::engine::general_purpose::STANDARD.encode(payload.as_bytes())
    }

    fn build_connection_id(&self, device_id: &str) -> String {
        let digest = md5::compute(device_id.as_bytes());
        format!("{:X}-{}", digest, self.micros())
    }

    fn base64_rid(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.base_host.as_bytes())
    }

    fn trace_id(&self) -> String {
        format!("{:x}", self.millis())
    }

    fn millis(&self) -> u128 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
    }

    fn micros(&self) -> u128 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_micros()
    }
}

fn unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn cookie_expired(cookie: &CookieRecord) -> bool {
    cookie.value.is_empty()
        || cookie
            .expires_unix
            .is_some_and(|until| until <= unix_seconds())
}

fn terminal_cookie(c: &CookieRecord) -> bool {
    c.from_login_response
        && c.expires_unix.is_some()
        && !cookie_expired(c)
        && c.scheme == "https"
        && !c.name.eq_ignore_ascii_case("sid")
        && !c.name.eq_ignore_ascii_case("ticket")
}

fn parse_set_cookie(
    value: &HeaderValue,
    url: &Url,
    host: &str,
    login_response: bool,
) -> AtrResult<CookieRecord> {
    let invalid = || AtrError::ParseFailed("invalid set-cookie".into());
    let parsed = cookie_store::Cookie::parse(value.to_str().map_err(|_| invalid())?, url)
        .map_err(|_| invalid())?;
    let expires_unix = match parsed.expires {
        cookie_store::CookieExpiration::AtUtc(date) => Some(date.unix_timestamp()),
        cookie_store::CookieExpiration::SessionEnd => None,
    };
    Ok(CookieRecord {
        host: host.to_string(),
        scheme: "https".into(),
        name: parsed.name().to_string(),
        value: parsed.value().to_string(),
        path: String::from(&parsed.path),
        expires_unix,
        from_login_response: login_response
            && parsed.secure() == Some(true)
            && expires_unix.is_some()
            && !parsed.name().eq_ignore_ascii_case("sid"),
    })
}

fn url_with_params(mut url: Url, params: &[(String, String)]) -> AtrResult<Url> {
    {
        let mut qp = url.query_pairs_mut();
        for (k, v) in params {
            qp.append_pair(k, v);
        }
    }
    Ok(url)
}

fn validate_client_resource_response(status: StatusCode, body: &[u8]) -> AtrResult<()> {
    if !status.is_success() {
        if status == StatusCode::FORBIDDEN {
            return Err(AtrError::Http(HttpFailure::Status(403)));
        }
        if status == StatusCode::UNAUTHORIZED {
            return Err(AtrError::Unauthorized("clientResource HTTP 401".into()));
        }
        return Err(AtrError::NetworkFailed(format!(
            "clientResource http status {}",
            status.as_u16()
        )));
    }

    let Ok(payload) = serde_json::from_slice::<Value>(body) else {
        return Ok(());
    };
    let code = json_i64(&payload, &["code", "Code", "errCode", "errorCode"]);
    if code.is_some_and(|c| c != 0)
        || payload.get("success").and_then(Value::as_bool) == Some(false)
    {
        if logout::reason(&payload).is_some() {
            return Err(AtrError::Unauthorized("session ended".into()));
        }
        // Fail closed on unconfirmed policy without discarding a still-valid
        // session or replaying credentials on an unrelated service error.
        return Err(AtrError::Http(HttpFailure::ResourceRejected));
    }

    Ok(())
}

fn json_i64(payload: &Value, keys: &[&str]) -> Option<i64> {
    keys.iter().find_map(|key| {
        payload
            .get(*key)
            .and_then(|value| value.as_i64().or_else(|| value.as_str()?.parse().ok()))
    })
}

fn random_hex(len: usize) -> String {
    let mut bytes = vec![0u8; len.div_ceil(2)];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let hex = hex::encode(bytes);
    hex[..len].to_string()
}

#[cfg(test)]
mod tests {
    use super::{
        AuthChallenge, AuthConfig, AuthIdItem, AuthSession, AuthStepData, HttpFailure,
        PasswordResponse, PendingFlow, SmsMode, auth_step_from_data, check_terminal,
        parse_set_cookie, service_code, validate_client_resource_response,
    };
    use crate::error::AtrError;
    use base64::Engine as _;
    use reqwest::StatusCode;
    use reqwest::header::HeaderValue;
    use serde_json::json;

    #[test]
    fn password_captcha_response_allows_missing_ticket() {
        let response: PasswordResponse = serde_json::from_str(
            r#"{"code":1,"message":"captcha required","data":{"graphCheckCodeEnable":1}}"#,
        )
        .expect("captcha response should parse before a ticket is issued");

        assert_eq!(response.code, 1);
        assert_eq!(response.message, "captcha required");
        assert_eq!(response.data.graph_check_code_enable, 1);
        assert!(response.data.ticket.is_empty());
    }

    #[test]
    fn maps_auth_steps_and_sms_modes() {
        let with_id = auth_step_from_data(AuthStepData {
            next_service: String::new(),
            next_service_list: vec![AuthIdItem {
                auth_id: "auth-1".into(),
                auth_type: "auth/sms".into(),
            }],
        });
        assert_eq!(with_id.service, "auth/sms");
        assert_eq!(with_id.auth_id, "auth-1");
        assert_eq!(with_id.sms_mode, Some(SmsMode::WithAuthId));

        let without_id = auth_step_from_data(AuthStepData {
            next_service: "auth/sms".into(),
            next_service_list: Vec::new(),
        });
        assert_eq!(without_id.sms_mode, Some(SmsMode::WithoutAuthId));

        let custom = auth_step_from_data(AuthStepData {
            next_service: "auth/customSms".into(),
            next_service_list: Vec::new(),
        });
        assert_eq!(custom.sms_mode, Some(SmsMode::Custom));
    }

    fn test_auth_session() -> AuthSession {
        AuthSession::new(AuthConfig {
            server_host: "auth.example.org".into(),
            server_port: 443,
            ..Default::default()
        })
        .unwrap()
    }

    #[test]
    fn terminal_request_is_independent_of_cookie_retention_and_survives_password_retry() {
        let mut auth = test_auth_session();
        for retain in [false, true] {
            auth.config.retain_login_cookies = retain;
            for request in [false, true] {
                auth.config.request_terminal_trust = request;
                let retry = auth.password_retry().unwrap();
                let body = retry.login_answer(json!({"code":"fixture"}), "fixture-graphic");
                let answer: serde_json::Value = serde_json::from_str(&body).unwrap();
                assert_eq!(answer["code"], "fixture");
                assert_eq!(answer["graphCheckCode"], "fixture-graphic");
                assert_eq!(
                    answer.get("skipSecondaryAuth"),
                    request.then_some(&json!("1"))
                );
                assert_eq!(retry.config.retain_login_cookies, retain);
            }
        }
    }

    #[test]
    fn service_codes_require_exact_values_and_only_terminal_replies_are_classified() {
        for value in [json!(75500501), json!("75500501")] {
            let body = json!({"code":value});
            assert!(matches!(
                check_terminal(&body),
                Err(AtrError::Http(HttpFailure::Terminal(75_500_501)))
            ));
        }
        for value in [
            json!(" 75500501"),
            json!("075500501"),
            json!("+75500501"),
            json!("005501"),
            json!(-75500501),
            json!(75500501.1),
            json!(true),
        ] {
            assert_eq!(service_code(&json!({"code": value})), None);
        }
        assert!(check_terminal(&json!({"code":75500504,"trusted":true})).is_ok());
        assert!(check_terminal(&json!({"code":0, "data":{"code":75500505}})).is_ok());
    }

    #[test]
    fn sms_step_requires_dispatch_before_accepting_any_code() {
        let mut auth = test_auth_session();
        assert!(matches!(
            auth.request_sms_code(),
            Err(AtrError::InvalidState(_))
        ));
        for service in ["auth/sms", "auth/customSms"] {
            let step = auth_step_from_data(AuthStepData {
                next_service: service.into(),
                next_service_list: Vec::new(),
            });
            assert!(matches!(
                auth.continue_auth(step).unwrap(),
                AuthChallenge::ConfirmSmsDispatch
            ));
            assert!(matches!(
                auth.submit_sms_code("123456"),
                Err(AtrError::InvalidState(_))
            ));
            assert!(matches!(auth.pending, Some(PendingFlow::Dispatch(_))));
        }
    }

    #[test]
    fn parses_set_cookie_headers() {
        let cookie = parse_set_cookie(
            &HeaderValue::from_static("sid=abc123; Path=/; HttpOnly"),
            &url::Url::parse("https://svc.example.org/").unwrap(),
            "svc.example.org",
            false,
        )
        .unwrap();
        assert_eq!(cookie.name, "sid");
        assert_eq!(cookie.value, "abc123");
        assert_eq!(cookie.host, "svc.example.org");
        assert_eq!(cookie.scheme, "https");
    }

    #[test]
    fn rejects_malformed_set_cookie_headers() {
        let url = url::Url::parse("https://svc/").unwrap();
        assert!(
            parse_set_cookie(
                &HeaderValue::from_static("no-equals-sign"),
                &url,
                "svc",
                false
            )
            .is_err()
        );
        let header = HeaderValue::from_bytes(b"sid=\xff\xfe").unwrap();
        assert!(parse_set_cookie(&header, &url, "svc", false).is_err());
        let header = HeaderValue::from_static("id=test; Domain=different.example");
        assert!(parse_set_cookie(&header, &url, "svc", true).is_err());
    }

    #[test]
    fn only_persistent_gateway_cookies_from_login_keep_their_scope_on_retry() {
        use reqwest::cookie::CookieStore;
        let mut auth = test_auth_session();
        let url = auth.base_url.join("/passport/v1/auth/sms").unwrap();
        for (raw, login_response) in [
            (
                "recognition=expected; Secure; Max-Age=300; Path=/passport",
                true,
            ),
            ("sid=private; Secure; Max-Age=300; Path=/", true),
            ("other=unrelated; Secure; Max-Age=300; Path=/", false),
            ("old=deleted; Secure; Max-Age=0; Path=/", true),
            (
                "older=expired; Secure; Expires=Fri, 02 Jan 1970 00:00:00 GMT; Path=/",
                true,
            ),
            ("temporary=short; Secure; Path=/", true),
            ("plain=unsafe; Max-Age=300; Path=/", true),
        ] {
            auth.install_cookie(
                parse_set_cookie(
                    &HeaderValue::from_static(raw),
                    &url,
                    &auth.base_host,
                    login_response,
                )
                .unwrap(),
            );
        }
        assert_eq!(auth.collect_cookies().len(), 5);
        assert!(auth.password_retry().unwrap().collect_cookies().is_empty());
        auth.config.retain_login_cookies = true;
        let fresh = auth.password_retry().unwrap();
        assert_eq!(fresh.collect_cookies().len(), 1);
        assert_eq!(
            fresh.cookie_jar.cookies(&url).unwrap(),
            "recognition=expected"
        );
        assert!(fresh.cookie_jar.cookies(&auth.base_url).is_none());
        assert!(fresh.sid.is_empty() && fresh.ticket.is_empty());
    }

    #[test]
    fn only_same_secure_persistent_renewal_keeps_recognition_and_revocation_wins() {
        for (renewal, keep) in [
            ("device=x; Secure; Path=/passport; Max-Age=90", true),
            ("device=y; Secure; Path=/passport; Max-Age=90", false),
            ("device=x; Secure; Path=/passport", false),
            ("device=x; Path=/passport; Max-Age=90", false),
            ("device=x; Secure; Path=/passport; Max-Age=0", false),
        ] {
            let mut auth = test_auth_session();
            auth.config.retain_login_cookies = true;
            let url = auth.base_url.join("/passport/v1/auth/psw").unwrap();
            auth.record_cookie(
                &HeaderValue::from_static("device=x; Secure; Path=/passport; Max-Age=30"),
                &url,
                true,
            );
            auth.record_cookie(&HeaderValue::from_static(renewal), &url, false);
            auth.record_cookie(
                &HeaderValue::from_static("ticket=secret; Secure; Path=/; Max-Age=120"),
                &url,
                true,
            );
            auth.record_cookie(
                &HeaderValue::from_static("device=x; Secure; Path=/; Max-Age=120"),
                &url,
                false,
            );
            let cookies = auth.terminal_cookies();
            assert_eq!(cookies.len(), usize::from(keep));
            assert!(cookies.iter().all(|cookie| cookie.path == "/passport"));
        }
    }

    #[test]
    fn extracts_ticket_from_plain_redirect() {
        let session = test_auth_session();
        let ticket = session
            .extract_ticket_from_redirect("https://target.example.org/home?ticket=ST-123&other=1")
            .unwrap();
        assert_eq!(ticket.as_deref(), Some("ST-123"));
    }

    #[test]
    fn extracts_ticket_from_json_data_redirect() {
        let session = test_auth_session();
        let ticket = session
            .extract_ticket_from_redirect(
                "https://target.example.org/?data=%7B%22ticket%22%3A%22ST-456%22%7D",
            )
            .unwrap();
        assert_eq!(ticket.as_deref(), Some("ST-456"));
    }

    #[test]
    fn reports_missing_redirect_ticket_as_none() {
        let session = test_auth_session();
        let ticket = session
            .extract_ticket_from_redirect("https://target.example.org/home?x=1")
            .unwrap();
        assert_eq!(ticket, None);
    }

    #[test]
    fn rejects_invalid_redirect_location() {
        let session = test_auth_session();
        assert!(session.extract_ticket_from_redirect("not a url").is_err());
    }

    #[test]
    fn accepts_client_resource_responses_with_data_or_zero_code() {
        assert!(
            validate_client_resource_response(StatusCode::OK, br#"{"data":{"resource":"x"}}"#)
                .is_ok()
        );
        assert!(
            validate_client_resource_response(StatusCode::OK, br#"{"code":0,"message":"ok"}"#)
                .is_ok()
        );
        assert!(validate_client_resource_response(StatusCode::OK, b"not-json").is_ok());
    }

    #[test]
    fn rejects_client_resource_business_failures() {
        let error = validate_client_resource_response(
            StatusCode::OK,
            br#"{"code":500,"message":"session expired"}"#,
        )
        .unwrap_err();
        assert!(matches!(error, AtrError::Unauthorized(_)));
        let error = validate_client_resource_response(
            StatusCode::OK,
            br#"{"success":false,"message":"denied"}"#,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            AtrError::Http(HttpFailure::ResourceRejected)
        ));
    }

    #[test]
    fn maps_client_resource_http_failures() {
        let error = validate_client_resource_response(StatusCode::UNAUTHORIZED, b"").unwrap_err();
        assert!(matches!(error, AtrError::Unauthorized(_)));
        let error = validate_client_resource_response(StatusCode::INTERNAL_SERVER_ERROR, b"boom")
            .unwrap_err();
        assert!(matches!(error, AtrError::NetworkFailed(_)));
    }

    #[test]
    fn builds_env_payload_and_connection_id() {
        let session = test_auth_session();
        let env = session.build_env("device-9");
        let decoded = String::from_utf8(
            base64::engine::general_purpose::STANDARD
                .decode(env)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(decoded, r#"{"deviceId":"device-9"}"#);
        let connection_id = session.build_connection_id("device-9");
        let (digest, suffix) = connection_id.split_once('-').unwrap();
        assert_eq!(digest.len(), 32);
        assert!(digest.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(suffix.chars().all(|c| c.is_ascii_digit()));
    }
}
