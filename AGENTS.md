# PagaLink 开发约定

适用于整个工作区。本文沿用「落地架构设计与开发验证计划」会话中最终确认的架构和交付方式。改动前按需查阅 [实现说明](docs/architecture.md)、[使用与构建说明](README.md)、[本机验收记录](docs/verification-log.md) 和 [真实网关验收清单](docs/gateway-checklist.md)。早期草案中的每项目 SOCKS5、macOS 无虚拟网卡等设想已被后续决策取代。

## 产品目标

PagaLink 是 Rust + GPUI Kit 桌面 VPN 聚合客户端，优先支持 macOS Apple Silicon 和 Windows x64。核心场景是 aTrust 与 EasyConnect 同时在线，即使两边的域名、IP 和端口完全相同，也能按用户选择访问各自的服务。一条会话断开、失效或崩溃时，另一条的长连接应继续工作。

- 独立实现接入，不依赖原厂客户端、后台、隧道 SDK、上游 CLI、Go 辅助进程、虚拟机或 Docker。
- 桌面 VPN 业务通道支持 IPv4 和域名 TCP。UDP 需要协商 `DATAGRAMS` 并经对应网关或节点授权。只有 Mihomo 支持 IPv6 单播目标及网段。固定映射和回环 SOCKS5 仅支持 TCP。不得据此宣称支持 ICMP 或全平台 IPv6 接管。
- 使用中文说明改动和验证结果。保留已有工作，按任务范围修改。仅分析问题时不改代码。产品行为或架构变化时同步相关说明，验收记录只写实际执行过的项目。

## 模块边界

| 位置 | 职责与边界 |
| --- | --- |
| `apps/desktop` | GPUI Kit 窗口、托盘、交互与后台编排。UI 通过有界队列提交命令，读取不可变视图。阻塞操作、数据库和网络工作放在后台。 |
| `crates/core` | 管理会话进程、本机入口、候选路由、冲突、授权预检和诊断。业务拨号交给选定会话。 |
| `apps/session` | 每种 VPN 独立构建[会话插件](docs/plugins.md)。每个活动配置独占一个普通权限的 `pagalink-session-<插件标识>` 进程，负责认证、资源刷新、最终授权、DNS、拨号及退出。 |
| `crates/contracts` | 共享标识、目标规范化、资源、结构化错误和版本化 IPC。保持独立于 UI、厂商实现和系统网络。 |
| `crates/transport`、`crates/gateway-tls` | 前者提供适配器契约、流控、会话内 DNS 和原出口选择，后者提供网关 TLS 与指定证书校验。 |
| `adapters/atrust`、`adapters/easyconnect` | 分别封装 `libreatrust-core` 的授权托管 TCP 和 `ec-compat` 的用户态 L3 栈。协议差异在适配层处理，缺失的能力明确报错。 |
| `adapters/mihomo` | 桌面[剩余流量出口](docs/mihomo.md)。独立会话内通过 `ClashCore` 调用静态链接的 Go Mihomo。切换内核须通过[兼容性与物理出口验证](docs/rust-clash-poc.md)。 |
| `crates/platform` | 单实例锁、SQLite 迁移、文件权限、系统凭据库和网络接口快照。 |
| `crates/tun`、`packaging/macos` | Rust 侧计算路由、处理分域 DNS 和转发流量。macOS 特权组件只负责受控的系统网络操作，不接触 VPN 登录材料或决定业务归属。 |
| `tests/fixtures`、`apps/session/tests` | 同址模拟服务、故障注入、回环网关和跨进程回归。模拟入口只用于测试。 |

## 会话与授权

- 主进程只启动同目录的会话程序。使用专用标准输入输出管道，先校验协议版本、启动标识和能力，再传本次认证材料。标准输出只写协议帧。变更不兼容的帧或字段语义时同步更新 `crates/contracts/src/wire.rs` 中的 `VERSION`、收发两端及兼容性测试。
- 以 `SessionId { profile, generation, boot }` 隔离会话。每次重建都换代，挑战绑定会话与一次性 ID。取消、过期、重连后丢弃旧回复、计时器和异步结果。子进程提供故障隔离，不能当作系统安全沙盒。
- 约每 30 秒及手动刷新时复核通道和资源。使用 `refresh_epoch` 排除迟到结果，完整快照按 `revision` 递增替换。内容相同也可递增。界面「资源与路由」显示网关条数与最近成功同步时间，内部保留版本校验。
- 认证、有效资源响应、通道健康和业务可达分别判断。通道正常时允许空快照上线，同时撤销旧权限并提示缺少路由。刷新时复核在途拨号与已开流，撤权即停止受影响的流。网络变化或唤醒后先复核再放行。
- 仅对可重试的网络故障做有界退避。禁止重放业务请求、验证码或已被拒绝的认证。保持缓冲和并发有界、控制消息可达、TCP 半关闭有序。断开先撤销访问，再按协议能力尝试注销并限时回收。托盘存在时关窗保留连接，明确退出须清理入口、会话和临时网络状态。

## 路由与 DNS

**先选 VPN，再由该 VPN 解析和连接。** 以 `crates/core/src/route.rs` 的 `decide_live` 和 `crates/core/src/manager.rs` 为准。UI 的筛选、分页和冲突展示上限不得改变实际选路。

| 情况 | 新请求应如何处理 |
| --- | --- |
| 固定 TCP 映射或指定 VPN 的诊断请求 | 只用指定配置。离线、拒绝或解析失败即结束，即使另一个 VPN 提供同址服务也不能改投。 |
| 统一入口 | 从 `Ready` 且当前资源匹配目标及端口的配置中选择。首选和显式规则只能在候选中生效。无选择且候选唯一时自动使用，仍有多个时返回 `RouteAmbiguous`，不按登录顺序、延迟或网关网段长短猜测。 |
| 首选离线或撤回该路由 | 保留已存首选，对新请求按剩余候选重新选路。首选恢复后重新生效，现有连接不迁移。没有在线候选时仍检查显式和已确认的离线归属。 |
| 已选中 VPN 后失败 | 禁止改投其他 VPN、公共 DNS 或公网直连。透明入口必须区分未命中与已命中但失败。只有原本不归 VPN 的普通流量才可走原出口。 |

- 企业 VPN 矩阵、批量操作、冲突和固定映射排除 Mihomo。桌面订阅多份单活，切换时先等待旧会话退出。仅无企业归属且未被保留的目标可交给就绪的剩余流量出口。规则模式先按顺序查本地出口规则，再交给订阅。缺映射、插件不支持、被拒绝或拨号失败均停止。IPC 32 的 `CLASH_EGRESS` 才能传新动作。v17 配置库只保存来源绑定的组名摘要和非敏感规则。
- 「统一路由 → 路由冲突」负责选择并保存首选。「资源与路由」保留添加路由，手动规则和 TCP 映射置顶、离线可管理。固定映射只监听回环地址，端口占用时提示，不能静默换端口。
- 连接和刷新时同步网关域名、静态记录及 DNS 规则。禁止向多个 VPN 并发查询来猜归属。`*.corp.test` 只匹配子域。缓存按会话、快照版本、规范化域名和记录类型隔离，遵守 TTL，换快照或注销时失效。
- DNS 规则不授予 TCP 权限。按协议复核原目标、别名链、最终地址和端口。aTrust 只用获授权应用的同组节点，拒绝 Direct。EasyConnect 先读网关资源和正向 L3 路由，缺少路由且无明确排除时才按获准范围补手动 IP 路由。不得用本机规则绕过网关拒绝。

## 平台入口与防回环

- **macOS** 在「连接概览」管理一张可选的 utun，不启动 SOCKS5 监听。组件由用户手动安装、更新和卸载，保留调用方身份与签名校验。网卡默认「仅 VPN 流量」。桌面出口就绪时仅把已启用网卡的运行范围提升到全部流量，停用出口恢复用户偏好。禁止自动提权、启停网卡或覆盖用户偏好。全流量检查失败时回退到仅 VPN，基础分流或分域 DNS 检查失败时停止接管。
- **受管域名** 的临时 IPv4 地址只在本次运行有效。建连时还原域名并结合端口重新选路。映射失效时拒绝，不能把临时地址当真实业务 IP 保存或直连。
- **外层连接** 通过 `crates/transport/src/egress.rs` 保持网关认证、刷新、接入节点和数据通道走原出口，避免重新进入 utun。不能绑定所需出口时停止该次连接。停用、退出或控制连接丢失后撤回临时路由和分域 DNS。
- **Windows** 保留一个默认关闭、仅回环、随机密码认证的统一 SOCKS5 CONNECT 入口。默认从 `28080` 起避让占用，按域名选路使用 SOCKS5h。两端均保留手动 TCP 映射。

## 认证、配置与隐私

- 登录只走 HTTPS。HTTP 入口仅允许一次无凭据的同主机 HTTPS 跳转。网关证书例外须在提交凭据前由用户核对，绑定配置、协议、端点和指纹。过期、尚未生效或已记住的指纹变化时停止。aTrust 数据节点信任单独管理，跳过节点校验默认关闭，仅限用户选定的 VPN，绝不影响登录网关或其他项目。
- aTrust 有多个密码入口时先选域，再输入凭据。终端身份按 VPN 稳定保存。密码、图形和短信验证提交时自动申请授信，是否免验由网关决定。图形挑战由用户手动完成，不自动重发短信。
- 「自动连接」由用户点击连接触发。aTrust 优先恢复有效会话，不主动续期。EasyConnect 使用已存密码登录，保留协议默认心跳，不恢复额外空闲保活或旧式 TIMQ 续期。
- SQLite 保存配置与偏好。密码默认不保存。macOS 用钥匙串保护主密钥，密码和会话分项加密，Windows 用系统凭据库。更换身份、删除项目或移除凭据时撤销旧引用，防止迟到刷新写回。数据库变更覆盖迁移、失败回滚和旧版本保护。
- 日志按 VPN 分目录、按 UTC 日滚动保留 7 天。日志、诊断、命令行和测试样例不得含真实账号、密码、验证码、Cookie、令牌、网关原文或客户网络信息。「检查路径」只读本机状态，「验证目标 TCP」仅连接用户指定的获准端口并随即关闭。

## Git 提交与更新说明

- 新提交采用英文 Conventional Commits。标题写成 `type(scope): imperative summary`，技术正文也用英文。一个提交聚焦一项改动。优先使用稳定的小写模块名，单个 VPN 用插件标识，例如 `fix(atrust): restore routes after reconnect`。跨模块可省略 scope。版本准备使用 `chore(release): prepare vX.Y.Z`。
- 用户可见的功能、修复、性能优化和回退分别用 `feat`、`fix`、`perf`、`revert`。在提交末尾单独写 `Release-note: <中文用户说明>`，每项一行。内部维护用 `docs`、`test`、`ci`、`build`、`refactor`、`style` 或 `chore`，默认不进升级日志。其他无需展示的提交标记 `Release-note: skip`。
- 按[提交约定与检索方法](docs/releases.md#从提交生成更新说明)检查更新记录。用 `python3 scripts/release_notes.py --log <上个版本标签>..HEAD` 检索待发布变更。发布前核对中文说明、插件范围和版本标签。
- 发版时直接推送版本标签触发 [PagaLink releases](.github/workflows/release.yml)，无需提前单独运行 `Desktop verification`。确认工作流已在目标提交上启动后，返回标签和运行链接即可。默认不等待结果或持续监控，用户反馈问题时再排查。

## 验证与交付

按影响范围运行短测。跨模块改动对照 [工作流](.github/workflows/verify.yml) 在仓库根目录执行以下检查。纯文档改动核对链接、命令和实现一致性即可。

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

| 改动范围 | 补充验证 |
| --- | --- |
| 选路、DNS、IPC、撤权或网络变化 | `cargo test --locked -p pagalink-session --test isolation`。核对同名同址、首选离线与恢复、固定映射拒绝、旧事件失效和另一侧长连接。T04 按 A 先登录、B 先登录各测一轮，每轮每条线 100 次，400 次均须返回对应标记。 |
| 桌面出口、策略组或订阅迁移 | `cargo test --locked -p pagalink-session --test protocols`，另测版本协商、企业归属优先、切换订阅、TCP/UDP 动作、缺映射拒绝和 v17 事务回滚。 |
| 认证、证书、会话恢复或协议适配 | `cargo test --locked -p pagalink-session --test gateway_login` 使用回环模拟网关。修改 `third_party/libreatrust-core` 时另跑该库单测，它不在 workspace 成员中。 |
| 桌面 UI | 按 [源码构建](README.md#从源码构建) 启用 `pagalink-desktop/visual-check`，检查 `--render-check` 和 `--render-check --small` 的实际画面。 |
| macOS 网卡组件 | `python3 scripts/check-macos-service.py` 检查安装脚本与临时套接字。实际安装、流量接管和网络恢复须单独验证。 |

默认不运行长测或整批 `--ignored`，不使用真实凭据、发送真实短信或改动系统网络。真实网关由用户在客户端按验收清单验证，除非本次明确安排了获准的联调。分别报告平台、构建、模拟与实机结果、未测项和限制。发现跨 VPN 错连、受管流量泄露、凭据泄露或身份校验异常时停止发布。

需要 macOS 试用版本时，默认只交付可运行的 `.app`。新版本使用未占用的 `CFBundleVersion`，避免覆盖已有测试包。打包和自检使用同一编号。

```sh
build=$(plutil -extract CFBundleVersion raw -o - packaging/macos/Info.plist) &&
  PAGALINK_APP_BUILD="$build" bash scripts/package-macos.sh release &&
  PAGALINK_APP_BUILD="$build" python3 scripts/verify-package.py --app-only --smoke
```

产物位于 `dist/build-<构建号>/PagaLink.app`。测包内会话程序时同时设置 `PAGALINK_APP_BUILD` 和 `PAGALINK_TEST_APP=1`。本地临时签名不代表已公证。未要求时不制作安装包、归档或对外发布。

自有代码遵循 `AGPL-3.0-only`。修改派生库时保留来源和许可，更新对应的 [aTrust 修改记录](third_party/libreatrust-core/PAGALINK.md) 或 [EasyConnect 修改记录](third_party/ec-compat/PAGALINK.md)。分发前按 [第三方声明](THIRD_PARTY_NOTICES.md) 核对许可证、依赖清单和对应可构建源码。
