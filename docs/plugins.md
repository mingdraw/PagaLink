# VPN 插件架构与接入

**桌面每种 VPN 对应一个可独立构建的插件，每个在线配置独占一个进程。** 组件版本随适配器发布。每个 VPN 的凭据、证书、路由和会话仍按配置 ID 管理。升级插件不需要重建已有 VPN 配置。

[会话启动器](../crates/core/src/manager/plugin.rs)默认使用 `ProcessLauncher`。移动端由 `InProcessLauncher` 通过有界内存管道启动 [`serve_io`](../apps/session/src/lib.rs)，保留握手、授权、撤权、换代和取消。嵌入的协议随宿主一起构建，不提供进程崩溃隔离或单插件更新。移动端接入见[宿主说明](headless-and-tun.md)。

```text
桌面 / Core
  ├─ 配置 A ── 独立管道 ── pagalink-session-atrust       进程 1 ── 网关 A
  ├─ 配置 B ── 独立管道 ── pagalink-session-atrust       进程 2 ── 网关 B
  └─ 配置 C ── 独立管道 ── pagalink-session-easyconnect  进程 3 ── 网关 C
```

例如 A、B 均发布同一地址和端口时，先在「统一路由」选择首选配置，也可以用两个不同的本地 TCP 端口分别绑定 A、B。若两个 VPN 都匹配且未指定归属，统一入口会提示冲突。断开 A 后，指定 A 的映射会拒绝新连接，B 的已有流保持不变。全局并发上限仍为 16 条活动会话，同一个配置不会重复启动。厂商对单账号的并发限制仍然生效。

## 各层职责

| 位置 | 职责 |
| --- | --- |
| [协议与插件注册表](../crates/contracts/src/plugin.rs) | `Protocol` 保留既有配置序列化值。`SUPPORTED` 提供可选 VPN 列表。`plugin()` 给出固定标识、数据通道、网关预检、会话恢复、节点核对、补充路由和 IPv6 TCP 能力。 |
| [插件启动](../crates/core/src/manager/plugin.rs)与[会话管理](../crates/core/src/manager.rs) | 只从主程序同目录按固定名称启动，拒绝符号链接。每次检查网关、开始连接或断线重连都重新握手。按配置 UUID 保存状态，按 `SessionId { profile, generation, boot }` 丢弃迟到事件。 |
| [插件入口](../apps/session/src/bin)和[会话运行库](../apps/session/src/lib.rs) | 每个入口注入一个适配器。运行库处理管道、认证交互、资源版本、拨号和退出。只读网关检查完成即退出。 |
| [Adapter 与 Tunnel](../crates/transport/src/lib.rs) | `Adapter` 报告插件信息、检查网关、处理登录。`Tunnel` 在本次会话内复核目标、刷新资源、解析、拨号和关闭。不可用的能力明确报错。 |
| [aTrust](../adapters/atrust) / [EasyConnect](../adapters/easyconnect) | 各自封装第三方库。aTrust 使用获授权的托管 TCP 和 UDP 隧道，EasyConnect 使用独立用户态网络栈。测试服务由 [Demo](../tests/fixtures) 单独提供。 |
| [FortiClient](../adapters/forticlient) / [AnyConnect](../adapters/anyconnect) | 插件 ID 分别为 `forticlient`、`anyconnect`。认证、PPP 或 CSTP 各自维护。[公共网络库](../crates/vpn-net)提供 HTTPS、会话内 IPv4 栈、DNS 和分流策略。 |
| [Tailscale](../adapters/tailscale) | 插件 ID 为 `tailscale`。官方和自建 Headscale 是同一类型的两种控制服务。每个 VPN 独占用户态节点。详见[外层连接和证书适配](../third_party/tailscale-rs/PAGALINK.md)。 |
| [PagaGateway](../adapters/pagagateway) | 插件 ID 为 `pagagateway`。直接实现 Page v1 的 TLS 中转访问端，按目标建立 TCP 连接或 UDP 关联。 |
| [Clash(Mihomo)](../adapters/mihomo) | 插件 ID 为 `mihomo`。在独立会话进程内静态链接 Mihomo，作为[流量出口](mihomo.md)返回实际拨号结果。支持多份订阅，同一时刻只启用一份。 |

「域名或 IP 绑定」中可交给插件补充的 IP 路由和域名分别由 `manual_ip` 与 `manual_domain` 控制。IPv6 目标还需 `ipv6_tcp` 和对应的 IPC 能力，目前仅 Mihomo 支持。Tailscale 的路由只来自当前网络映射。网关只读检查根据配置的 `gateway_probe()` 开放，Tailscale 只有自建 Headscale 支持此检查。各类型的字段和维护方式见[协议配置与连接指南](protocols.md)。

## 插件通信兼容性

**以构建 38 的 IPC 20 为兼容基线。** 主程序和插件各自声明实现的协议范围。每次启动单独协商，同一主程序可同时运行不同 IPC 的插件。已有进程继续使用自己的版本，重连或新建连接时重新选择。

Windows 和 Linux 在 IPC 31 增加可选能力 [`PHYSICAL_EGRESS`](../crates/contracts/src/wire/negotiation.rs)，不改变现有帧格式。未协商该位的旧插件仍可在未接管时用于原有入口。旧会话占用期间不能启用网卡，接管中也不能把配置、认证或网关检查交给缺少出口保护的插件。先停用网卡或断开旧会话并更新插件。仅凭相同版本号或 `DATAGRAMS` 不能推断已支持出口保护。

| 主程序 | 插件 | 本次会话 |
| --- | --- | --- |
| 构建 38 | 构建 38 或 39 | IPC 20 |
| 构建 39 | 构建 38 | IPC 20 |
| 构建 39 | 构建 39 | IPC 21，可协商诊断通知 |
| 构建 52 | 最高支持 IPC 20 或 21 的旧插件 | 按最高共同版本通信，旧插件维持原有登录流程 |
| 最高支持 IPC 20 或 21 的旧主程序 | 构建 52 | 按最高共同版本通信，无法显示新绑定确认时停止 |
| 构建 52 | 构建 52 | IPC 22，支持 aTrust 绑定确认和通用会话结束原因 |
| 构建 52 与 53 混用 | 与主程序不同的另一版 | IPC 22，可申请绑定，不能选择移除设备 |
| 构建 53 | 构建 53 | IPC 23，支持用户选择要移除的授信终端 |
| 构建 53 与 54 混用 | 与主程序不同的另一版 | IPC 23，保留设备选择和普通图形验证 |
| 构建 54 | 构建 54 | IPC 24，图形验证可单次授权上报网卡地址，区分各步拒绝原因 |
| 构建 54 | 构建 55 | IPC 24，保留旧主程序的图形验证选项，未勾选时不自动上报 |
| 构建 55 | 构建 54 | IPC 24，旧插件发出专用图形挑战时，新主程序使用带上报请求的回复 |
| 构建 55 | 构建 55 | IPC 24，aTrust 双方启用首次终端上报携带网卡地址的可选能力，无需图形挑战 |
| 当前主程序 | 原有六种企业 VPN 插件 | IPC 20–34，使用双方支持的最高共同版本 |
| 支持 Mihomo 的主程序 | Mihomo | 从 IPC 25 开始，订阅必须协商 `CLASH` |
| 构建 68 与构建 67 混用 | Mihomo | IPC 25，保留订阅，不传分流详情 |
| 构建 68 | Mihomo 0.1.1 | IPC 26，协商 `CLASH_DETAILS` 后支持分流诊断 |
| 构建 69 与构建 67 或 68 混用 | Mihomo | 分别使用 IPC 25 或 26，保留对应版本的分流能力 |
| 构建 69 | Mihomo 0.1.2 | IPC 27，协商 `CLASH_CONFIG` 后支持预览、保存预选策略、分组规则和 IPv6 TCP |
| 构建 70 | Mihomo 0.1.2 | 复用 IPC 27 的 `CLASH_CONFIG` 拉取订阅，主程序保存加密的分流列表，编辑时本地读取 |
| 构建 71 | Mihomo 0.1.3 | 沿用 IPC 27，请求完整 Clash 配置。详情显示已保存或当前策略组、节点和规则 |
| 构建 72 | Mihomo 0.1.4 | IPC 28，支持 gzip 订阅，显示主站 HTTP 状态码和下载失败原因 |
| 构建 73 | Mihomo 0.1.5 | IPC 29，支持策略组绑定和扩展规则列表。内置 `GEOIP,CN` 双栈数据，只接受 HTTPS 订阅 |
| 构建 74 | Mihomo 0.1.6 | IPC 30，拉取时返回可加密保存的节点和规则，连接和网络复核直接使用缓存 |
| 构建 75 | aTrust 0.1.12、EasyConnect 0.1.3、FortiClient 0.1.5、AnyConnect 0.1.4、Tailscale 0.1.5、PagaGateway 0.1.6、Mihomo 0.1.7 | IPC 31，双方协商 `DATAGRAMS` 后支持网卡 UDP 转发 |
| 当前主程序 | Mihomo 0.2.0 起 | IPC 32 起协商 `CLASH_EGRESS` 后执行本地出口规则。需要动作覆写且未协商时拒绝并提示升级 |
| 当前主程序 | 所有支持主程序控制并发的插件 | IPC 33，协商 `HOST_FLOW_LIMITS` 后每个企业 VPN 独立使用设置值，Clash 出口不设固定并发上限 |
| 构建 90 起 | aTrust 0.1.13 起 | IPC 34，协商 `DNS_EXCLUSIONS` 后可发布带排除项的 DNS 通配规则 |
| 构建 91 | aTrust 0.1.14 | 沿用 IPC 34，插件在会话内核验原生域名与解析地址的同组 TCP 授权，处理带域名的建连回执 |
| 构建 92 起 | aTrust 0.1.15 起 | 沿用 IPC 34，按应用和端口区分地址伪装、显式解析和仅 DNS 规则。双方协商 `NOTICES` 后可传递脱敏 TCP 诊断 |
| 构建 93 起 | aTrust 0.1.16 起 | 沿用 IPC 34，原生域名建连前不再插入空数据帧。TCP 诊断增加等待回执、空帧、首次业务上行和对端关闭方式 |
| 没有共同版本，或任一端缺少对方的必要能力 | 对应插件 | 在发送凭据前停止，只影响该插件的本次请求 |

aTrust 的[可选 TCP 诊断](../crates/contracts/src/wire/atrust_tcp.rs)在 0.1.15 使用主题 2，0.1.16 起用主题 3 为每条原记录增加可选的分帧信息。构建 93 可读取旧主题，缺少的新字段不会出现在日志里。构建 92 会跳过新主题，混装时不显示相应诊断。每次回复 `Pong` 后最多发送 16 条域名连接状态，同一批内保留每条连接最近的状态和首次收发证据。仅含会话内序号、枚举、耗时及布尔值。队列拥堵时可丢弃整批。诊断不参与心跳、授权或重试。

1. [启动器](../crates/core/src/manager/plugin.rs)清空环境。新主程序显式设置 `PAGALINK_IPC_NEGOTIATE=1` 表示能识别扩展握手。首帧始终使用 IPC 20 的 `Identify` 和新的会话标识。旧插件照常回复 `Hello(PluginInfo)`。新插件遇到旧主程序时先确认能完整使用 IPC 20，才能回复旧式 `Hello`。
2. 双方支持协商时，在同一管道上依次交换 `Offer`、`Negotiate` 和 `Agreement`。这些帧仍使用基线编码。主程序按类型取 `PluginSpec.ipc`，插件使用 `Adapter::ipc_offer()`。双方独立选择最高共同版本和该版本支持的能力交集，核对必要能力和结果。协商失败不重试旧握手，不改投其他插件或公网直连。
3. 核对插件 ID、语义版本格式、完整基础能力、配置 ID、代次和启动标识后，才发检查请求或配置。自 IPC 21 起，插件还须验证配置与手动路由并回复 `Initialized`，主程序收到确认后才发登录材料。IPC 20 维持原来的顺序，没有初始化确认帧。每次收发、心跳、复用流和退出都固定使用本次协商结果。
4. [帧定义](../crates/contracts/src/wire.rs)保留 IPC 20 的字段顺序、类型和枚举编号。[能力协商](../crates/contracts/src/wire/negotiation.rs)将可选诊断与认证、授权分开。自 IPC 21 起，仅在双方启用 `NOTICES` 后接收 `Notice`，主题编号非零，载荷最多 1024 字节。未知主题跳过，不计作心跳。已知主题的损坏内容、未协商的消息或版本切换会终止本次会话。新增可选提示使用独立主题和受限结构，不得承载凭据、路由授权或控制命令。IPC 20 保留原有的 `DerpRetry` 消息。
5. IPC 22 的 `ATrustBind` 只携带是否需补充网卡地址，确认通过一次性挑战回复。网卡地址留在会话插件内处理。IPC 20、21 不传该挑战，插件停止并提示终端要求。新插件向旧主程序报告通用会话结束时，按原能力撤销会话并提示重新登录或设备授权失效。EasyConnect 继续使用原有的六类下线回执。单条 TCP 流复位不能携带新的会话结束错误。
6. IPC 23 的 `ATrustReplace` 仅在用户确认绑定且网关返回名额限制时显示。挑战包含上限、所需移除数量及最多 32 行经过校验的显示信息。用户回复仅携带本次选择的行号，插件独立核对数量、顺序和范围。旧主程序遇到此步骤会收到上限提示，不接收新挑战，也不会触发移除。
7. IPC 24 支持专用图形挑战 `ATrustCaptcha` 和敏感回复 `ATrustCaptchaWithLink`，后者仅对本次挑战生效。协商到 IPC 20 至 23 时回退到普通 `Captcha`，新的上报、复核、绑定和替换拒绝原因转为旧端已有的 `AuthResponse`。
8. 构建 55 在 IPC 24 的可选能力中增加 `ATRUST_INITIAL_MAC`，仅 aTrust 声明。双方启用后，插件在密码登录取得票据时尝试随首次终端报告提交出口网卡地址。此时图片使用普通 `Captcha` 和 `Answer`，是否上报不依赖验证码内容。其他协议和旧主程序均不会启用这项能力。MAC 地址和旧设备的绑定 ID 不经过 IPC。
9. IPC 25 新增 [Clash 状态与操作](../crates/contracts/src/wire/clash.rs)。仅 Mihomo 使用 `ClashPublish` 一起发布接管目标、模式、节点数、规则数和可选组。桌面以会话标识、快照版本和选项下标发送 `ClashControl`，会话按刷新代次和版本复核。完整链接通过原有认证通道传入，IPC 25–29 下节点密钥和订阅正文留在插件内。其他插件不接受这些帧。
10. IPC 26 为 Mihomo 增加可选能力 `CLASH_DETAILS`。实际拨号时，`Signal::ClashResult` 按流 ID 一次返回分流详情和建连结果。未协商能力时不发送新帧，原有订阅继续使用 `Opened` 和 `Reset`。已退役的两个 IPC 26 消息编号保留且一律拒绝，后续消息编号保持稳定。
11. IPC 27 的 `CLASH_CONFIG` 依赖 `CLASH_DETAILS`。`PreviewClash` 在独立进程解析草稿，`InitClash` 可在连接时传递保存的预选策略。`ClashPolicy` 携带状态和规则目录，只有在线发布包含授权快照。预览不发布路由。未协商能力时不发送预选策略、IPv6 目标或新消息，需要这些能力的操作会提示升级。
12. IPC 28 在双方启用 `CLASH_CONFIG` 时接收 `SubscriptionFailure`。只传固定错误类别和数字状态码。主站返回 401、403、410 时停止会话，不能用这些状态发布继续在线的警告。新插件与旧主程序协商到 IPC 25–27 时，保留原有的拒绝、下载失败和更新失败提示。
13. IPC 29 在双方启用 `CLASH_CONFIG` 时支持 `OpenClashTcp`。命中绑定的连接附带组标识、范围和可选端口。规则模式下原组不存在时返回 `ClashGroupMissing`。不支持绑定的旧插件不会收到该请求，主程序拒绝将该连接降级为普通拨号。其他连接沿用 `OpenTcp`。规则目录扩大至 16,384 条、1 MiB，编码后仍须符合帧上限，协商到 IPC 27 或 28 时限制在原有 4,096 条、256 KiB 范围内。
14. IPC 30 在双方启用 `CLASH_CONFIG` 时支持[分片传输缓存](../crates/contracts/src/wire/clash_cache.rs)。拉取或在线更新成功时插件在 `ClashPolicy` 前发送 `ClashCachePart`。主程序在插件确认初始化后、发送认证帧前回传缓存。每片最多 1 MiB，接收端核对顺序、总长、订阅标识和所属会话。`RecheckClash` 仅重新发布当前资源，`Refresh` 仍触发手动订阅更新。旧主程序继续按协商版本使用插件。当前桌面遇到不能传输缓存的旧 Mihomo 插件时会提示升级。
15. IPC 31 的 `DATAGRAMS` 增加按传输协议区分的资源和 `OpenUdp`。每个关联固定一个目标，可附带 Mihomo 策略组绑定。每帧 `Data` 承载一份完整数据报，空包也占一个额度。会话按 UDP 授权复核，拒绝不会回退为 TCP 或公网直连。未协商时只发布旧格式的 TCP 资源，不发送 UDP 请求。新旧插件可同时在线。
16. IPC 32 新增 Mihomo 专用能力 `CLASH_EGRESS` 和敏感消息 `OpenEgress`。企业 VPN 检查通过且命中本地出口规则后，主程序带上目标、协议、版本、规则序号和已解析的动作。会话按当前版本、模式和组复核，返回同一次拨号的 `ClashTrace`。缺少映射、组失效或旧插件无法执行时均拒绝，不降级为普通拨号。未命中本地规则时由订阅处理。新版主程序忽略旧插件的接管范围，新插件为旧主程序保留原有发布与拨号方式。
17. IPC 33 的可选能力 `HOST_FLOW_LIMITS` 不增加消息或字段。协商成功后，由主程序在选定会话并复核授权后统一判断是否允许新建流。任一端不支持时，双方仍执行原有的 64 条限制，主程序设置的更低上限也生效。调整上限不改变已有流、授权或路由归属。
18. IPC 34 的 `DNS_EXCLUSIONS` 仅由 aTrust 声明。新增的 `SubdomainsExcept` 只用于会话发布的 DNS 规则，禁止写入本机规则或出口动作。快照总计最多包含 8,192 个排除项，仍受帧大小限制。新插件对未协商该能力的主程序省略带排除项的整条通配规则，保留其他可表示的授权。旧插件无法提供新解析结果，使用完整功能需要同时更新主程序和 aTrust 插件。

主程序不会扫描下载目录、用户配置目录或 PATH，也不接受网关或配置提供的可执行路径。握手用于兼容性检查，无法证明文件来自可信发布者。插件与桌面拥有相同的普通用户权限，并能处理本配置的认证材料。请只从可信源码构建并使用可信安装包。

## 查看本机版本

出口规则由主程序保存在 v17 配置库中。升级前请[备份配置目录](../README.md#本机数据与回滚)。更新插件本身不会迁移配置库。首次打开含旧订阅的配置库时，主程序在事务内完成[绑定转换和映射清理](mihomo.md#跨订阅出口规则)。

「插件管理」按 `Protocol::SUPPORTED` 列出七种插件。Tailscale 官方和 Headscale 共用一行，测试用的 Demo 不展示。版本来自本机插件握手时返回的 `PluginInfo.version`。桌面构建号、厂商客户端版本、网关服务端版本和 IPC 版本与它各自独立。

开启「启动时检查更新」时，应用启动后会在后台探测本机插件版本并静默检查插件更新（失败时静默跳过），有可用更新时在顶栏「插件管理」菜单显示提示。关闭该选项时，仅在首次打开页面和点击「重新读取」时探测本机。桌面后端为每种类型启动一个临时进程，只执行本机握手和退出。IPC 列给出本次探测实际选中的协议，页脚显示主程序支持的范围。某个插件无法启动、握手不兼容或超时，其他行仍会显示各自的结果。本机探测不访问更新源。在线会话继续使用原有进程。若其插件版本或 IPC 与本机读取结果不同，会在该行下方单独标注。

## 更新已有类型

1. 在「插件管理」点「检查插件更新」。桌面端读取 GitHub 上与当前主程序版本、平台和架构匹配的[独立发布](releases.md#单独发布一个插件)，同时核对当前主程序正式版随附的插件。每行只提供高于本机握手版本的最新候选。无法读取本机版本时，请先恢复完整安装目录。
2. 点击目标行的「更新」查看版本及说明，再点「下载插件」。下载不会覆盖正在使用的文件。断开全部 VPN 后点「重启并安装」。更新器只替换选中插件和对应的许可文件，保留其他插件和桌面组件。重启后可重新读取本机版本，再更新下一个插件。
3. 更新主程序会保留本机的七个生产插件。升级后，若新版随附了更高版本的插件，可以在这里单独检查并安装。若旧插件与候选主程序握手失败，安装将停止。需要整套替换时，请从 [GitHub Releases](https://github.com/mingdraw/PagaLink/releases/latest) 下载完整安装包。

**首次使用 Clash(Mihomo) 需要完整更换应用。** 旧主程序未注册该类型，不能直接放入新插件。旧订阅需要数据库版本 10。迁移旧手动路由、保存预选策略、IP 绑定或 IPv6 映射需要版本 12。保存可离线编辑的分流列表需要版本 13。策略组绑定和超出旧显示上限的列表需要版本 14。构建 74 需要支持 IPC 30 的 Mihomo 插件，保存可连接的节点缓存需要版本 15。插件可独立升级，旧主程序无法读取超出支持范围的数据库，回退前需备好对应版本的配置。构建 37 或更早版本的 IPC 19 不在支持范围内。

v0.2.2 可分别更新 aTrust 0.1.17、EasyConnect 0.1.4、FortiClient 0.1.6、AnyConnect 0.1.5、Tailscale 0.1.6、PagaGateway 0.1.7 和 Clash(Mihomo) 0.2.1。这批插件沿用 IPC 34，修复 Windows 开启虚拟网卡后网关或节点域名解析可能超时的问题。请在「插件管理」更新实际使用的插件。

构建 42 的 aTrust 和 PagaGateway 插件升级到 0.1.3。FortiClient 和 Tailscale 保持 0.1.3，EasyConnect 和 AnyConnect 保持 0.1.2。六个插件仍支持 IPC 20 和 21。Tailscale 的外层连接、TLS、中继和探测使用[仓库内的固定版本](../third_party/tailscale-rs/PAGALINK.md)。单独调整协议实现时应以插件管理页读取的本机版本及会话实际版本为准。

源码适配器的 `Tunnel::resources` 返回 [`Grants`](../crates/contracts/src/grants.rs)。已有的 `Vec<Resource>` 可用 `.into()` 转换。需要修改规则时使用 `edit()`，写入不会改变已发布的快照。拨号返回 `Tcp::new`。需要后台转发的适配器用 `with_driver` 绑定任务，在断开、撤权或结束探测时取消。

PagaGateway 在收到 `ready` 后用 `with_vectored_writes` 启用业务流的向量写入。aTrust 用 `drain_on_read_error` 在读异常时等待已交付的完整块得到确认，超时或撤权会结束等待。两个选项都默认关闭。此处的 Rust 接口变化要求重新编译受影响的源码，已经构建的旧插件仍按原协议通信。

构建 43 的 aTrust 升至 0.1.4，减少资源刷新时的重复查表和主机名分配。PagaGateway 仍为 0.1.3。[逐块确认](architecture.md)由主程序在 PagaGateway 下载方向启用，流窗口、确认消息格式和 IPC 版本保持不变。旧主程序单独换入新插件仍按原有批次处理下载。新主程序配合支持 IPC 20 或 21 的旧中转插件也能逐块确认。

构建 44 的 PagaGateway 升至 0.1.4，调整 macOS 低延迟连接的持续上传缓冲。其余五个插件的版本与构建 43 相同，IPC 版本不变。

构建 45 的 aTrust 和 PagaGateway 均升至 0.1.5。aTrust 恢复 TCP 接收窗口的系统自动调节，单独配置 3 个工作线程以支持同一会话的并行下载。PagaGateway 恢复默认 TLS 分片大小，macOS 上仅对低延迟连接的连续小块上传调整发送缓冲。主程序在发布会话终态时同步标记回收完成，避免立即重连时停在断开中。仍使用 IPC 20 和 21。

构建 46 的 aTrust 升至 0.1.6。登录答案自动附带终端授信申请，继续按网关要求完成图形、短信验证和审批。此改动可单独更新 aTrust 插件，原有终端标识、会话存储格式和 IPC 20、21 均保持不变。

构建 48 的 aTrust 升至 0.1.7，将上传转发并入托管 TCP 收发任务，复用收发缓冲，并按资源快照索引应用域名和静态 DNS。沿用 IPC 20、21 和原会话材料格式，可单独构建插件。构建 47 仍使用 aTrust 0.1.6。

构建 52 的 aTrust 0.1.8 增加授信终端绑定和下线原因识别，AnyConnect 0.1.3、FortiClient 0.1.4 和 Tailscale 0.1.4 传递各自能确认的会话终止事件。主程序需一同更新才能使用 IPC 22 的新交互和下线原因。EasyConnect 的原有回执可直接由新主程序识别。

构建 53 的 aTrust 升至 0.1.9。选择移除授信终端需要主程序与插件同时支持 IPC 23，其他插件仍可独立按最高共同版本运行。

构建 54 的 aTrust 升至 0.1.10。插件按认证响应中的明确绑定步骤继续，避免重复使用本轮票据。保留原配置的终端标识。图形验证中的单次上报选择及分步错误需要主程序和插件同时支持 IPC 24。

构建 55 的 aTrust 升至 0.1.11。使用配套主程序时默认上报本次登录所用物理网卡的 MAC 地址，图形验证不再显示上报选项。固定终端标识和会话存储格式不变。未新增消息或变更既有帧的字段语义。

| 改动 | 交付范围 |
| --- | --- |
| 升级某个第三方库或修正协议实现，IPC 和声明的能力保持兼容 | 更新对应 `adapters/<id>/Cargo.toml` 的包版本和锁文件，单独构建该插件。保留该插件对旧会话材料的读取兼容性，无法恢复时要求重新登录。 |
| 共享运行库修复且帧兼容 | 重新构建受影响的插件，逐一验证。 |
| 增加可选诊断 | 为新格式分配未使用的主题，按协商结果发送。旧主程序可跳过或不接收该提示，现有协议号保持不变。 |
| 新增 VPN 类型、变更主程序授权能力或引入必要的新交互 | 更新主程序及相关插件。涉及不兼容帧或语义时新增协议版本和对应编解码，保留旧版本路径。无法安全降级时仅提高受影响类型的最低版本或必要能力，并覆盖拒绝测试。 |

以下命令在仓库根目录运行，以 EasyConnect 为例。`build-release.py` 用于独立构建，`update-plugin.py` 会直接从源码构建并生成可运行的应用副本。后者需要已经打包且包含目标插件的兼容应用目录。首次加入 Mihomo 需要更新完整应用。

```sh
python3 scripts/build-release.py --plugin easyconnect
build=$(plutil -extract CFBundleVersion raw -o - packaging/macos/Info.plist)
python3 scripts/update-plugin.py easyconnect --from-dir "dist/build-$build" --out-dir dist/trial-ec
```

Windows 或 Linux 上可使用 `python scripts/update-plugin.py easyconnect --from-dir dist --out-dir dist/trial-ec`。底包须与当前系统和架构匹配并使用插件架构，输出目录须未占用。[构建脚本](../scripts/build-release.py)禁用默认功能，只选择对应的 feature 与二进制。构建图可用下面的命令核对。

```sh
cargo tree --locked -p pagalink-session --no-default-features --features easyconnect --edges normal,build
```

[更新脚本](../scripts/update-plugin.py)在临时目录复制底包，只替换所选插件，按 `dependencies.tsv` 的 `components` 列合并该插件的依赖与许可文件。只要另一个组件仍使用旧版依赖，旧版的声明和许可文件就会保留。本地单独构建时，其他厂商的声明须与源码一致。发布流水线先核验正式底包的 SHA-256，再将未更新插件的厂商声明与底包逐字节比对。目标插件的声明仍与本次源码核对。缺少组件归属列的旧包需要先完整升级一次。

完整构建时核对各组件的锁定依赖图。单独更新时以底包中未更新的组件与本次新编译插件的依赖图为准，缺项、多项或归属错误都会停止。macOS 脚本仅支持本地临时签名包，会重新签名并验证整个副本。原桌面程序通过 `--check-update` 验证七个生产插件后才输出。底包的主程序构建号不变，可在「插件管理」核对插件版本。

独立构建 Mihomo 用 `python3 scripts/build-release.py --plugin mihomo`。依赖由 [go.mod](../adapters/mihomo/core/go.mod) 和 go.sum 锁定，[构建脚本](../adapters/mihomo/build.rs)生成静态归档，工具链见[源码构建](../README.md#从源码构建)。桌面主程序和其他插件均不链接此内核。

生成副本时旧应用仍可运行。切换运行包前先退出旧应用，重新打开新副本后再连接。macOS 提示网卡组件身份变化时，由用户在「连接概览」更新授权。需要回退时退出新副本并打开保留的底包。应用内更新也通过重启切换，不会热替换运行中的插件。

## 验证混装与会话隔离

保留两个可信的本地构建。在 macOS 上可用下面的命令复查[新旧主程序交叉组合](../scripts/test-ipc-compat.py)和[单插件替换](../apps/session/tests/protocols/ssl.rs)。

```sh
build=$(plutil -extract CFBundleVersion raw -o - packaging/macos/Info.plist)
python3 scripts/test-ipc-compat.py --baseline dist/build-38 --current "dist/build-$build" --smoke
PAGALINK_APP_BUILD="$build" PAGALINK_TEST_APP=1 cargo test --locked -p pagalink-session --test protocols \
  ssl::upgrading_only_forticlient_from_build_38_keeps_live_ipc20_streams -- --ignored --exact
```

第一项在临时副本中交叉检查新旧主程序共有的六种生产插件，Mihomo 只随当前主程序保留。双向混装另用 Demo 验证窗口和会话。第二项在临时插件目录连接回环 AnyConnect、FortiClient，两条 IPC 20 长连接在线时先放入错误类型，再只换入新版 FortiClient。核对两个原进程、会话标识和三条流的独立回显。测试不会修改原应用，也不会在用户正在运行的应用里替换文件。

若还保留 IPC 19 的构建 37，可为第一条命令追加 `--incompatible dist/build-37`。脚本在两个方向各混入一个不兼容的插件，要求其他五种类型都完成握手，并确认主程序在检查该插件时明确退出并报错。

## 新增 VPN 类型

1. 在 [model.rs](../crates/contracts/src/model.rs) 追加稳定的 `Protocol` 值和名称，在注册表添加独立小写字母及数字标识、支持列表和实际能力。新旧配置要覆盖读写和身份变更测试。新增凭据或信任语义时同步处理存储迁移、撤销和界面确认。
2. 在 `adapters/<id>` 实现 `Adapter` 和 `Tunnel`，以适配器自己的 `env!("CARGO_PKG_VERSION")` 生成插件信息。登录、网关检查、资源刷新和最终授权都在插件进程内完成。新协议不应复用其他厂商的认证、持久会话或证书例外。
3. 在 [apps/session/Cargo.toml](../apps/session/Cargo.toml) 声明可选适配器依赖、同名 feature、默认功能及 `pagalink-session-<id>` 二进制。入口可参考 [atrust.rs](../apps/session/src/bin/atrust.rs)。[打包脚本](../scripts/plugins.py)从显式二进制目标生成文件清单。核对单插件依赖树、声明和目标平台签名。
4. 复用现有登录表单和网关预检时按能力选择流程。若需新输入或挑战，补充受限的结构化消息、界面及取消逻辑。复核针对厂商的终端标识、认证域、节点策略、重试错误和提示文案。
5. 运行下列短测，补充新协议的回环网关、同类型双配置同址访问、单侧失败和另一侧长连接用例。再按[真实网关验收清单](gateway-checklist.md)记录获准的实测结果。

```sh
cargo test --locked -p pagalink-session --test plugins --test gateway_login --test isolation --test protocols
python3 scripts/test-plugin-update.py
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```
