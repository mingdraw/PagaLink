# PagaLink 的 ec-compat 运行库

2026-12-29，PagaLink contributors 将 HTTPS 登录、资源请求、现代令牌和数据通道接入跨平台物理解析和套接字绑定。非 macOS 平台不保留跨网络变化的空闲 HTTPS 连接。证书、会话 Cookie 和隧道认证规则保持不变。

上游为 [class-undefined/easy-connect 的 vendor/ec-compat](https://github.com/class-undefined/easy-connect/tree/fa6e74409ea9597bb32185a504b2b7c6a5d0a9ed/vendor/ec-compat)，固定提交 `fa6e74409ea9597bb32185a504b2b7c6a5d0a9ed`，版本 1.4.1。2026-12-23 由 PagaLink contributors 修改。

仅保留认证、资源、数据面、会话状态、用户态网络栈及其必需模块。保留原 LICENSE、LICENSES、NOTICE.md、PROVENANCE.md 和 THIRD_PARTY_NOTICES.md。此目录仍按 GPL-3.0-only AND AGPL-3.0-only 提供。

- Cargo.toml 与 src/lib.rs 只构建库。排除原应用、系统路由、守护进程、二进制分析工具、CLI、代理和通用 DNS。业务 DNS 在 PagaLink 适配器中经用户态栈查询。
- src/probe.rs 仅抽取 HTTPS 会话代码，强制同源、无重定向、无自动重试。src/trust.rs 和 src/modern.rs 默认验证证书链和网关主机名。
- src/engine/session.rs 和 src/engine/data_plane.rs 去掉旧式 TIMQ 续期及相关测试和依赖。保留 HTTPS 会话状态读取、注销和数据面心跳。会话过期需要重新认证。依赖该旧式续期的网关不在支持范围。
- 2026-12-24，PagaLink contributors 移除上述两个文件中额外的项目级心跳间隔设置。控制和数据通道沿用协议默认间隔，保留确认超时和网关下线处理。
- 运行库最低 Rust 版本按所用标准库接口修订为 1.87。统一认证返回类型、精简测试数组。移除探测用途的 Cookie 统计和重试分支，HTTPS 错误只返回分类。
- 2026-12-24，PagaLink contributors 在 `src/trust.rs` 与 Cargo.toml 补充系统信任根，保留 WebPKI 根和主机身份校验。`src/modern.rs` 发送 HTTP Host 时保留非默认端口。
- 同日修改 `src/lib.rs`、`src/probe.rs`、`src/auth.rs` 与 `src/engine/session.rs`。登录和只读检查共用密码配置读取与公钥参数验证。按类别传递连接、TLS、HTTP、认证及响应错误，不向桌面端发送原文。图形码和其他挑战仍由正式登录处理。
- 新增 `src/token_http.rs`，使用 `httparse` 对两份 HTTPS 响应做限长解析，任一请求被拒绝时均停止。临时测试证书只在测试子进程加载。
- 2026-12-24，PagaLink contributors 将 HTTPS 检查、认证、令牌和会话操作接入 `pagalink-gateway-tls`。只有当前项目指定的网关主机和端口可使用已核实的叶证书 SHA-256。`src/modern.rs` 另行检查数据通道证书，并核对令牌交换所用证书。证书变更、有效期异常或握手失败时终止，无全局跳过验证开关。
- 同日，PagaLink contributors 在 `src/engine/session.rs` 为首次登录握手增加可选的证书核对入口。上层确认指纹后才能重新握手。首次握手已通过时，后续错误不会触发重新登录。`src/password.rs` 的密码更改流程保持原有验证方式，不开启交互核对。

- 2026-12-24，PagaLink contributors 在 `src/config.rs` 与 `src/engine/session.rs` 提取 L3VPN 下发的网段和端口，并在会话内同步更新路由和 DNS。排除项、禁用项及不明结构不会被展开成允许访问的路由。
- 2026-12-24，PagaLink contributors 在 `src/config.rs` 提取启用的 DNS 规则。在 `src/session_status.rs` 和 `src/engine/session.rs` 区分 XML、JSON 会话状态、明确失效和无法判断的响应。状态接口不兼容时，调用方需通过当前会话重新获取有效的三层配置。明确失效、会话被替换或请求被拒绝时停止连接。

- 2026-12-24，PagaLink contributors 在 `Cargo.toml`、`src/probe.rs` 和 `src/modern.rs` 接入 macOS 原网络出口选择。虚拟网卡启停或出口变化时重建 HTTPS 连接池，保留 Cookie 和证书策略。令牌与数据通道连接也使用原出口。

- 2026-12-25，PagaLink contributors 在 `src/engine/session.rs` 为已登录的状态、三层配置和资源 GET 增加调用方时限。可选的下线原因查询共用状态查询的剩余时间。适配器在一次刷新中最多重试一个临时传输错误，底层 HTTP、登录、验证码和注销均不自动重试。

- 2026-12-25，PagaLink contributors 在 `src/engine/netstack.rs` 将用户态 TCP 每方向缓冲从 256 KiB 调至 1 MiB，加入本机双栈延迟模拟。MTU、协议心跳和并发限制不变。

- 2026-12-25，PagaLink contributors 在 `src/engine/session.rs`、`src/lib.rs` 区分登录前首次读取入口及密码配置时的网络超时和中断。只在提交密码和请求挑战之前标记这两个只读步骤，底层不增加重试。上层仅在已建立过连接的自动恢复期间使用该标记。

- 2026-12-26，PagaLink contributors 在 `src/engine/ip_packet.rs`、`data_plane.rs`、`netstack.rs` 统一 IPv4 头部与长度校验。用户态网络栈直接借用已解密记录中的整包，跨记录残包使用有界缓冲，换通道时清空。保留原有返回独立数据包的接口、来源检查、心跳与重连处理，加入分片、粘包和批量收包回放测试。

- 2026-12-29，PagaLink contributors 在 `src/config.rs` 中保留 L3VPN 正向路由的协议字段。TCP、UDP 与全协议路由分开核验，继续排除禁用项和拒绝项。

升级时需复核所有改动、原有声明和认证链。禁止用未修改版本直接覆盖并发版。
