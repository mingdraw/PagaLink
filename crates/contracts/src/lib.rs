//! Data shared by the desktop and the session process. Nothing here dials a host.
#![forbid(unsafe_code)]

mod egress;
mod grants;
mod model;
mod plugin;
pub mod wire;
pub use egress::*;
pub use grants::{GrantLookup, Grants};
pub use model::*;
pub use plugin::*;
pub use uuid::Uuid;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub type Result<T> = std::result::Result<T, Fault>;

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthProblem {
    #[error(
        "读取 aTrust 登录配置时收到 HTTP 422，本次配置请求未提交账号或密码。请核对客户端入口和网关版本"
    )]
    Configuration,
    #[error("aTrust 密码登录被拒绝（HTTP 422），请核对认证域，留空可按网关提供的选项登录")]
    Realm,
    #[error("aTrust 密码登录被拒绝（HTTP 422），网关提示账号或密码有误，请核对登录信息")]
    Credentials,
    #[error("aTrust 密码登录受限（HTTP 422），网关提示账号锁定或尝试次数过多，请暂停重试")]
    Locked,
    #[error("aTrust 在提交密码时返回 HTTP 422，请核对认证域和网关支持的登录方式")]
    Password,
    #[error("网关要求绑定授信终端。请复制终端标识，按企业流程完成绑定后再连接")]
    TerminalRequired,
    #[error("网关显示该终端正在等待管理员审批")]
    TerminalPending,
    #[error("网关已批准终端授信，请重新连接以完成登录")]
    TerminalApproved,
    #[error("授信终端数量已达上限，当前无法自助移除。请在终端管理中核对绑定，或联系管理员")]
    TerminalLimit,
    #[error("终端已绑定其他账号，请联系管理员核对绑定关系")]
    TerminalInUse,
    #[error("网关未识别本机的终端上报，请联系管理员核对终端接入要求")]
    TerminalReport,
    #[error("网关未识别当前终端，无法完成授信。请核对终端绑定要求或联系管理员")]
    TerminalClient,
    /// IPC 24. The primary factor has already issued a ticket. These are
    /// separate failures and must not trigger another password submission.
    #[error("网关未接受终端信息上报，无法继续授信。请核对终端接入要求")]
    ReportRejected,
    #[error("网关未通过登录复核，请重新连接或联系管理员核对终端状态")]
    CheckRejected,
    #[error("网关未接受终端绑定申请，未移除任何旧终端。请核对自助绑定权限")]
    BindingRejected,
    #[error("网关未确认终端替换结果，请核对已绑定的终端后再试")]
    ReplacementRejected,
}

impl AuthProblem {
    pub(crate) fn requires_ipc24(self) -> bool {
        matches!(
            self,
            Self::ReportRejected
                | Self::CheckRejected
                | Self::BindingRejected
                | Self::ReplacementRejected
        )
    }

    /// Documented aTrust terminal replies only. Login success and SMS
    /// dispatch receipts never establish that the terminal was approved.
    pub fn terminal_reply(code: u32) -> Option<Self> {
        Some(match code {
            75_500_311 => Self::TerminalLimit,
            75_500_312 => Self::TerminalInUse,
            75_500_500 => Self::TerminalRequired,
            75_500_501 => Self::TerminalPending,
            75_500_502 => Self::TerminalReport,
            75_500_503 => Self::TerminalClient,
            75_500_505 => Self::TerminalApproved,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq, Serialize, Deserialize)]
pub enum SmsProblem {
    #[error("网关提示短信发送次数已达上限，请暂停重试，联系管理员核对发送记录")]
    Quota,
    #[error("网关限制了短信请求频率，请勿连续重试")]
    RateLimited,
    #[error("网关提示账号未配置有效手机号，请联系管理员核对")]
    NoPhone,
    #[error("网关在短信发送前要求额外的图形验证，当前客户端暂不支持这一步")]
    Captcha,
    #[error("网关未接受短信发送请求，请联系管理员核对短信服务")]
    Rejected,
    #[error("无法确认网关是否受理短信请求，请先核对发送记录，避免重复请求")]
    Unconfirmed,
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq, Serialize, Deserialize)]
pub enum EasyStage {
    #[error("读取登录入口")]
    Discovery,
    #[error("读取密码配置")]
    PasswordConfig,
    #[error("提交密码")]
    Password,
    #[error("处理二次验证")]
    Challenge,
    #[error("读取隧道配置")]
    Session,
    #[error("读取授权资源")]
    Resources,
    #[error("检查会话")]
    Status,
    #[error("申请隧道令牌")]
    Token,
}

/// Only fixed categories may cross the worker boundary, never the logout body.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionEnd {
    #[error("网关报告账号已在其他设备登录")]
    OtherLogin,
    #[error("管理员已断开连接")]
    Administrator,
    #[error("登录会话已超时，请重新连接")]
    Timeout,
    #[error("当前不在网关允许的访问时段内")]
    OutsideHours,
    #[error("网关已更换会话，当前连接已停止，请重新连接")]
    Replaced,
    #[error("登录会话已结束，请重新连接")]
    Ended,
    #[error("控制服务器已移除此设备，请重新注册")]
    DeviceRemoved,
    #[error("设备授权已过期，请重新输入预授权密钥")]
    DeviceExpired,
}
// Preserve the public name and the six original discriminants for IPC 20/21.
pub use SessionEnd as EasySessionEnd;

/// The subscription URL, redirect target and HTTP response can all contain
/// secrets. Only fixed categories and numeric status codes leave the plugin.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq, Serialize, Deserialize)]
pub enum SubscriptionFailure {
    #[error("订阅站点返回 HTTP {0}，{hint}", hint = Self::hint(*.0))]
    Http(u16),
    #[error("订阅跳转已停止（HTTP {0}），请使用同一站点和端口的 HTTPS 直达链接")]
    Redirect(u16),
    #[error("订阅站点未返回完整的 HTTP 响应头，请稍后重试或更换订阅入口")]
    NoResponse,
    #[error("订阅内容传输中断，请检查网络后重新拉取")]
    Interrupted,
    #[error("订阅内容超过 8 MiB，请使用精简配置")]
    TooLarge,
    #[error("订阅站点返回了空内容，请核对订阅入口和访问权限")]
    Empty,
    #[error("订阅站点返回了网页，请复制 Clash 订阅链接并检查站点是否要求登录或验证")]
    WebPage,
    #[error("订阅压缩格式不受支持或内容损坏，请使用未压缩或 gzip 格式的订阅")]
    Encoding,
}

impl SubscriptionFailure {
    fn hint(status: u16) -> &'static str {
        match status {
            401 | 403 => "请核对订阅权限、订阅开关和客户端类型",
            404 | 410 => "请在订阅中心核对 Clash 订阅链接是否有效",
            406 | 415 => "请确认站点支持 Clash 客户端和配置格式",
            429 => "请求过于频繁，请稍后再试",
            500..=599 => "订阅服务暂时不可用，请稍后重试或更换订阅入口",
            _ => "请核对 Clash 订阅入口和访问权限",
        }
    }

    pub fn denied(self) -> bool {
        matches!(self, Self::Http(401 | 403 | 410))
    }

    fn valid(self) -> bool {
        match self {
            Self::Http(status) => (100..=999).contains(&status) && status != 200,
            Self::Redirect(status) => (300..400).contains(&status),
            _ => true,
        }
    }
}

/// Contains no upstream error strings, hostnames or authentication data.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq, Serialize, Deserialize)]
pub enum Fault {
    #[error("地址或端口无效，请使用域名或 IPv4 和 1–65535 端口")]
    InvalidTarget,
    #[error("配置无效，请检查名称、网关、账号和认证域")]
    InvalidProfile,
    #[error("没有匹配的路由，请连接对应 VPN 或在「资源与路由」中添加规则")]
    NoRoute,
    #[error("多个 VPN 匹配同一目标，请指定 VPN")]
    RouteAmbiguous,
    #[error("VPN 未就绪，请先连接对应的 VPN")]
    ProfileOffline,
    #[error("目标或端口未获该 VPN 授权")]
    AccessDenied,
    #[error("网关未发布可用的 TCP 资源")]
    NoResources,
    #[error("该登录方式、资源类型或设备要求暂不支持")]
    Unsupported,
    #[error("当前连接不支持该地址类型，IPv6 TCP 请使用支持该能力的 Clash(Mihomo) 插件")]
    UnsupportedAddress,
    #[error("此会话或资源版本已失效")]
    Stale,
    #[error("验证已过期，请重新登录")]
    Expired,
    #[error("登录失败，请核对账号、密码及所选的认证域或用户组")]
    Authentication,
    #[error("网关证书校验失败，请核对主机名、证书有效期和受信任的根证书")]
    Certificate,
    #[error("无法确认网关身份或建立连接，请检查网关地址和证书")]
    Gateway,
    #[error("会话已结束，请重新登录")]
    Reauthenticate,
    #[error("VPN 内解析失败，未使用系统 DNS")]
    Dns,
    #[error("连接超时")]
    Timeout,
    #[error("连接中断")]
    Network,
    #[error("会话进程意外退出")]
    ProcessLost,
    #[error("找不到或无法启动该 VPN 的会话插件，请检查应用安装")]
    MissingProcess,
    #[error("VPN 插件类型、能力或通信版本不匹配，请安装兼容的插件")]
    PluginMismatch,
    #[error("会话协议不匹配或消息格式错误")]
    Protocol,
    #[error("已取消")]
    Cancelled,
    #[error("已达到并发上限，请稍后再试")]
    Busy,
    #[error("本机端口已被占用或无法绑定，请更换端口")]
    PortInUse,
    #[error("无法读写本地配置")]
    Storage,
    #[error("配置由更新版本创建，已保留原库")]
    NewerDatabase,
    #[error("PagaLink 已在运行")]
    AlreadyRunning,
    #[error("系统凭据库不可用或访问被拒")]
    Vault,
    #[error("网关地址无效，请填写 HTTP 或 HTTPS 地址，可附加 1–65535 端口，不含账号、路径或参数")]
    InvalidGateway,
    #[error("HTTP 入口未跳转到同一主机的 HTTPS 服务，请直接填写 HTTPS 网关地址")]
    GatewayUpgrade,
    #[error("网关拒绝了连接，请检查地址和端口")]
    GatewayRefused,
    #[error("无法连接网关，请检查域名解析、端口和网络连接")]
    GatewayConnect,
    #[error("网关 TLS 握手失败，请检查 HTTPS 端口及网关的 TLS 配置")]
    GatewayTls,
    #[error("网关请求超时，请检查网络连接和网关地址")]
    GatewayTimeout,
    #[error("与网关的通信中断，未能读取完整响应")]
    GatewayTransfer,
    #[error("aTrust 认证接口要求跳转（HTTP {0}），请核对客户端接入地址。暂不支持浏览器单点登录。")]
    AuthRedirect(u16),
    #[error("aTrust 认证接口返回 HTTP {0}，请核对接入地址和访问权限")]
    AuthHttp(u16),
    #[error("无法读取 aTrust 认证配置，请确认该地址是 aTrust 客户端网关，并核对网关版本")]
    AuthConfig,
    #[error("无法解析 aTrust 登录响应，请确认网关版本和认证方式")]
    AuthResponse,
    #[error("无法使用网关提供的登录参数，请确认 aTrust 认证方式和版本")]
    AuthParameters,
    #[error("已通过认证，但无法解析网关下发的资源")]
    ResourceResponse,
    #[error("网关证书链不受信任，请向管理员核对证书链和企业根证书")]
    CertificateIssuer,
    #[error("网关证书与填写的 IP 或域名不匹配，请向管理员确认与证书匹配的网关域名和端口")]
    CertificateName,
    #[error("网关证书已过期或尚未生效，请检查本机时间和证书有效期")]
    CertificateTime,
    #[error("{0}{extra}", extra = .1.map(|code| format!("（网关错误码 {code}）")).unwrap_or_default())]
    AuthRejected(AuthProblem, Option<u32>),
    #[error("aTrust {problem}{wait}（HTTP {http}{extra}）",
        wait = .retry_after.map(|n| format!("。网关建议等待 {n} 秒")).unwrap_or_default(),
        extra = .code.map(|n| format!("，网关错误码 {n}")).unwrap_or_default())]
    SmsRequest {
        problem: SmsProblem,
        http: u16,
        code: Option<u32>,
        retry_after: Option<u32>,
    },
    #[error("此 aTrust 网关未提供账号密码登录，请核对客户端入口和允许的登录方式")]
    NoPasswordMethod,
    #[error("EasyConnect {0}时收到 HTTP {1}，请核对客户端入口和访问权限")]
    EasyHttp(EasyStage, u16),
    #[error(
        "EasyConnect {0}时要求跳转（HTTP {1}），已停止。请核对客户端入口，暂不支持浏览器单点登录"
    )]
    EasyRedirect(EasyStage, u16),
    #[error("EasyConnect {0}时收到无法识别的响应，请核对客户端入口和网关版本")]
    EasyResponse(EasyStage),
    #[error("EasyConnect 网关返回的密码配置缺失或不受支持，请核对网关版本和认证方式")]
    EasyPasswordConfig,
    #[error("EasyConnect 网关提示账号或密码错误，请核对后再试")]
    EasyCredentials,
    #[error("EasyConnect 网关已锁定账号或来源 IP，请暂停重试并联系管理员")]
    EasyLocked,
    #[error("EasyConnect 网关限制了本次登录，请联系管理员核对账号状态和登录策略")]
    EasyPolicy,
    #[error("EasyConnect 网关要求修改密码，请先在官方客户端完成修改")]
    EasyChangePassword,
    #[error("EasyConnect 认证未通过，请核对登录方式和二次验证要求")]
    EasyRejected,
    #[error("EasyConnect 网关未下发三层隧道配置，请核对账号的 VPN 访问权限")]
    EasyNoLayer3,
    #[error("EasyConnect 登录后未能建立数据隧道，请核对网关端口和隧道协议版本")]
    EasyTunnel,
    #[error("EasyConnect 网关在{0}时拒绝请求，请核对客户端入口与允许的登录方式")]
    EasySetupRejected(EasyStage),
    #[error("网关证书已更换，已停止连接。请向管理员核实换证，撤销旧信任后重新连接。")]
    CertificateChanged,
    #[error("网关的登录方式已变化，请重新选择认证域后登录")]
    RealmChanged,
    #[error("EasyConnect {0}")]
    EasySessionEnded(EasySessionEnd),
    #[error("EasyConnect 无法识别会话状态，重新读取隧道配置也未能确认会话，已断开连接")]
    EasySessionUnconfirmed,
    #[error("无法解析 aTrust 接入节点的地址，请检查原网络的 DNS")]
    NodeDns,
    #[error("无法连接 aTrust 接入节点，请检查原网络能否访问节点端口")]
    NodeConnect,
    #[error("aTrust 接入节点 TLS 握手失败，请核对节点端口和 TLS 配置")]
    NodeTls,
    #[error("aTrust 接入节点的证书校验失败")]
    NodeCertificate,
    #[error("aTrust 接入节点的证书链不受信任，请核对节点的企业根证书")]
    NodeIssuer,
    #[error("aTrust 接入节点的证书名称不匹配，请核对网关下发的节点地址")]
    NodeName,
    #[error("aTrust 接入节点（端口 {port}）的证书链中有证书{status}", status=if *.expired { "已过期" } else { "尚未生效" })]
    NodeValidity {
        expired: bool,
        boundary: Option<u64>,
        port: u16,
        published: u16,
        attempted: u16,
    },
    #[error("aTrust 接入节点的证书与已确认的证书不一致，请核对是否换证")]
    NodeChanged,
    #[error("等待 aTrust 接入节点响应超时")]
    NodeTimeout,
    #[error("aTrust 接入节点在确认目标连接前中断了通信")]
    NodeClosed,
    #[error("无法识别 aTrust 接入节点的握手响应，请核对网关版本")]
    NodeResponse,
    #[error("aTrust 接入节点拒绝了本次访问，请核对会话与资源策略{extra}", extra=.0.map(|n|format!("（节点错误码 {n}）")).unwrap_or_default())]
    NodeRejected(Option<i64>),
    #[error("aTrust 接入节点禁止连接此目标端口（状态 2）")]
    TargetDenied,
    #[error("aTrust 接入节点无法到达目标网络或主机（状态 {0}）")]
    TargetUnreachable(u8),
    #[error("aTrust 接入节点报告目标端口拒绝连接（状态 5）")]
    TargetRefused,
    #[error("aTrust 接入节点连接目标失败（状态 {0}）")]
    TargetFailure(u8),
    #[error("网关需要重新登录，请输入密码")]
    PasswordRequired,
    #[error("EasyConnect {0}时网关请求超时，未能完成本次会话复核")]
    EasyRefreshTimeout(EasyStage),
    #[error("EasyConnect 读取登录配置超时，尚未提交密码")]
    EasySetupTimeout,
    #[error("EasyConnect 读取登录配置时网络中断，尚未提交密码")]
    EasySetupInterrupted,
    #[error("中转认证失败，请核对 Client ID 和访问令牌，不能使用注册令牌")]
    RelayAuth,
    #[error("中转 Client 不在线或暂时无法接受新连接")]
    RelayOffline,
    #[error("中转 Client 无法连接到指定目标，请核对授权、目标和端口")]
    RelayTarget,
    #[error("未获控制服务器授权，请核对服务地址、预授权密钥和设备审批状态")]
    TailnetRegistration,
    #[error("设备授权已过期，请重新输入预授权密钥")]
    TailnetExpired,
    #[error("无法建立 IPv4 数据通道，请核对服务端分配的地址和隧道策略")]
    TunnelSetup,
    #[error("网关未提供支持的密码登录表单，可能需要浏览器单点登录或客户端证书")]
    LoginForm,
    #[error("无法确定 AnyConnect 用户组，请在「编辑连接」中核对用户组后重试")]
    AnyConnectGroup,
    /// IPC 22. Older plugins retain the EasyConnect-specific variant above.
    #[error("{0}")]
    SessionEnded(SessionEnd),
    #[error("订阅下载失败，请检查 HTTPS 链接、订阅有效期和网络")]
    SubscriptionDownload,
    #[error("无法加载 Clash 配置，请检查节点、策略组、规则和引用的资源")]
    SubscriptionInvalid,
    #[error("Clash 已按分流规则拒绝此连接")]
    ClashRejected,
    #[error("已读取 Clash 配置，但加载引用的规则集、代理集合或地理数据失败")]
    ClashProvider,
    #[error("已保存的策略组或节点已更改，请编辑 Clash 配置，重新拉取并选择节点")]
    ClashChoiceMissing,
    /// IPC 28. Older peers receive the original subscription failure codes.
    #[error("{0}")]
    Subscription(#[from] SubscriptionFailure),
    /// IPC 29. A route was explicitly pinned to a group that no longer exists.
    #[error("出口分组未映射或策略组已失效，请在「流量出口」中检查分组映射")]
    ClashGroupMissing,
    #[error("缺少可用的节点缓存，请在「编辑订阅」中拉取订阅并保存一次")]
    ClashCacheMissing,
    #[error("当前 VPN 插件、网关或所选节点不支持 UDP 转发")]
    UdpUnsupported,
    // Local negotiation errors. Never add these to the frozen v20 fault table.
    #[serde(skip)]
    #[error("主程序与插件版本不兼容或缺少所需功能，请在「插件管理」中检查并更新插件")]
    PluginVersion,
    #[serde(skip)]
    #[error("主程序或该 VPN 插件缺少必要的通信能力，已停止连接")]
    PluginCapability,
}

impl Fault {
    /// Before the first usable snapshot, there is no online session to
    /// disconnect. Older clients also only understand these login faults.
    pub fn login_fault(self) -> Self {
        match self {
            Self::SessionEnded(SessionEnd::DeviceExpired | SessionEnd::DeviceRemoved) => {
                Self::TailnetExpired
            }
            Self::SessionEnded(_) => Self::Reauthenticate,
            other => other,
        }
    }

    pub fn invalidates_session(self) -> bool {
        matches!(
            self,
            Self::Reauthenticate | Self::TailnetExpired | Self::SessionEnded(_)
        )
    }

    /// Session-level transport failures only. Never use this classification
    /// to retry a login submission, an individual dial or a business request.
    pub fn is_session_network_error(self, protocol: Protocol) -> bool {
        matches!(self, Self::Network | Self::Timeout)
            || (matches!(
                protocol,
                Protocol::FortiClient
                    | Protocol::AnyConnect
                    | Protocol::PagaGateway
                    | Protocol::Tailscale
            ) && matches!(
                self,
                Self::GatewayTimeout
                    | Self::GatewayConnect
                    | Self::GatewayTransfer
                    | Self::GatewayRefused
            ))
            || (protocol == Protocol::EasyConnect
                && matches!(
                    self,
                    Self::GatewayTimeout
                        | Self::GatewayConnect
                        | Self::GatewayTransfer
                        | Self::EasyRefreshTimeout(
                            EasyStage::Status | EasyStage::Session | EasyStage::Resources
                        )
                ))
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
    pub fn matches(&self, input: &[u8]) -> bool {
        use subtle::ConstantTimeEq;
        self.0.as_bytes().ct_eq(input).into()
    }
}
impl std::fmt::Debug for Secret {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt.write_str("[已隐藏]")
    }
}

impl From<std::io::Error> for Fault {
    fn from(_: std::io::Error) -> Self {
        Self::Network
    }
}
