use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    pub server_host: String,
    pub server_port: u16,
    pub user_agent: String,
    pub connect_timeout_ms: u64,
    pub io_timeout_ms: u64,
    pub node_probe_timeout_ms: u64,
    #[serde(default)]
    pub gateway_sha256: Option<[u8; 32]>,
    /// Local PagaLink policy, never supplied through a resource snapshot or AuthConfig.
    #[serde(skip)]
    pub skip_node_certificate_check: bool,
    pub bind_interface: Option<String>,
    pub auto_detect_interface: bool,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            server_host: String::new(),
            server_port: 443,
            user_agent: String::from("Mozilla/5.0"),
            connect_timeout_ms: 20_000,
            io_timeout_ms: 20_000,
            node_probe_timeout_ms: 3_000,
            gateway_sha256: None,
            skip_node_certificate_check: false,
            bind_interface: None,
            auto_detect_interface: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionMaterial {
    pub username: String,
    pub sid: String,
    pub device_id: String,
    pub connection_id: String,
    pub sign_key_hex: String,
    pub cookies: Vec<CookieRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CookieRecord {
    pub host: String,
    pub scheme: String,
    pub name: String,
    pub value: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub expires_unix: Option<i64>,
    /// A Secure persistent cookie returned by the gateway at login.
    /// Its presence is not evidence of terminal authorization.
    #[serde(default, alias = "from_trust_request")]
    pub from_login_response: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthConfig {
    pub server_host: String,
    pub server_port: u16,
    pub user_agent: String,
    pub client_type: String,
    pub platform: String,
    pub login_domain: String,
    pub preferred_auth_type: Option<String>,
    /// Ask the gateway to recognize this terminal on subsequent logins.
    /// This preference neither authorizes a session nor changes local storage.
    #[serde(skip)]
    pub request_terminal_trust: bool,
    /// Local policy for the initial password login report. A gateway cannot
    /// enable it through a configuration response or persisted session.
    #[serde(skip)]
    pub report_terminal_mac: bool,
    /// Local auto-connect preference, never part of an authentication request.
    #[serde(skip)]
    pub retain_login_cookies: bool,
    pub io_timeout_ms: u64,
    #[serde(default)]
    pub gateway_sha256: Option<[u8; 32]>,
    #[serde(skip)]
    pub certificate_review: Option<pagalink_gateway_tls::Review>,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            server_host: String::new(),
            server_port: 443,
            user_agent: String::from("Mozilla/5.0"),
            client_type: String::from("SDPClient"),
            platform: default_platform_name().into(),
            login_domain: String::new(),
            preferred_auth_type: None,
            request_terminal_trust: false,
            report_terminal_mac: false,
            retain_login_cookies: false,
            io_timeout_ms: 20_000,
            gateway_sha256: None,
            certificate_review: None,
        }
    }
}

fn default_platform_name() -> &'static str {
    match std::env::consts::OS {
        // Case-sensitive aTrust HTTP API value, distinct from the OS display name.
        "macos" => "Mac",
        "windows" => "Windows",
        "linux" => "Linux",
        other => other,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthMethodInfo {
    #[serde(rename = "loginDomain")]
    pub login_domain: Option<String>,
    #[serde(rename = "authType")]
    pub auth_type: String,
    #[serde(default, rename = "authName")]
    pub auth_name: String,
    #[serde(default, rename = "loginUrl")]
    pub login_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordLoginInput {
    pub username: String,
    pub password: String,
    pub login_domain: String,
}

impl PasswordLoginInput {
    /// PagaLink: preserve the entered account when the domain is optional.
    /// Don't append the same realm twice to an already qualified account.
    pub fn login_name(&self) -> String {
        if self.login_domain.is_empty()
            || self
                .username
                .rsplit_once('@')
                .is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case(&self.login_domain))
        {
            return self.username.clone();
        }
        format!("{}@{}", self.username, self.login_domain)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmsLoginInput {
    pub phone: String,
    pub login_domain: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallbackTarget {
    pub callback_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuthChallengeKind {
    Captcha,
    SmsCode,
    CallbackUrl,
}

/// Display-only fields. The gateway's opaque binding ID stays in AuthSession.
#[derive(Clone, Serialize, Deserialize)]
pub struct TrustedDevice {
    pub name: String,
    pub platform: String,
    pub bound_at: String,
}

impl std::fmt::Debug for TrustedDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustedDevice").finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AuthChallenge {
    NeedCaptcha {
        image: Vec<u8>,
    },
    /// No phone lookup or second-factor SMS request has been made yet.
    ConfirmSmsDispatch,
    /// Binding and any requested follow-up report still need confirmation.
    ConfirmDeviceBinding {
        report_link: bool,
    },
    SelectTrustedDevices {
        limit: u32,
        required: u8,
        devices: Vec<TrustedDevice>,
    },
    NeedSmsCode {
        auth_id: String,
        custom: bool,
        previous: bool,
        status: u16,
    },
    NeedCallbackUrl {
        auth_url: String,
        kind: AuthChallengeKind,
    },
    Done(SessionMaterial),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ProtocolKind {
    Tcp,
    Udp,
    Icmp,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteHit {
    pub app_id: String,
    pub node_group_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr_pretend: Option<bool>,
    /// Internal policy evidence. Never serialize application addresses.
    #[serde(skip)]
    pub static_ip: Option<std::net::Ipv4Addr>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum RouteDecision {
    Direct,
    Managed(RouteHit),
}
