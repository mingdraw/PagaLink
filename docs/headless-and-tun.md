# 无头内核与虚拟网卡

本文描述当前工作区的实现。原[合并设计](core-decoupling-and-tun-plan.md)保留阶段目标。[本机验收记录](verification-log.md)列出已执行项目。Windows 和 Linux 的组件仍需在目标系统上验证，移动端交付绑定和宿主示例。未经验证的版本请勿用作生产接管入口。

## 从桌面迁移

1. 退出 PagaLink 后，备份配置目录和对应版本的程序。保留系统凭据库，单独复制 SQLite 文件不能恢复受系统密钥保护的内容。Windows、Linux 和移动端启用分项加密存储时数据库版本至少为 16。旧程序会拒绝打开新库。首次读取旧凭据时，先保存加密条目再清除原条目。回退旧库可能需要重新登录。
2. Windows 和 Linux 首次升级到包含 `pagalink-network-service` 的版本时手动替换整个程序目录。旧更新器不认识新增文件。以后更换程序、变更签名或移动目录时，按组件状态手动更新。主程序与会话插件保持普通用户权限。网卡组件和 VPN 插件分开管理。
3. 三端均在「连接概览」的「虚拟网卡」卡片中安装组件、选择接管范围和启停网卡。首次安装后建议先启用「仅 VPN 流量」。Windows 和 Linux 的「本机代理」固定在「设置」中，可独立启停、修改端口和复制凭据。回环 SOCKS5 默认关闭，从 28080 起避让占用，使用随机密码和 SOCKS5h。固定 TCP 映射不自动换端口。macOS 继续使用一张可选 utun 和固定映射。
4. 仅在基础分流、分域 DNS 和物理出口均健康时手动选择「全部流量」。全流量安装或复核失败时尝试恢复已验证的基础分流。基础分流也失败则停止接管。组件不可用时可以手动启用本机代理或配置固定映射。不会自动启动代理、修改全局代理或弹出提权窗口。
5. 卸载前停用网卡，点击「卸载组件」，核对路由和 DNS 已恢复，再移除应用。回退版本时先用当前程序卸载组件并退出，恢复整套旧程序与备份的旧配置，避免混用新旧数据库。

## 代码入口与边界

| 阶段 | 实现与调用方式 |
| --- | --- |
| 2A | [app-core](../crates/app-core/src/backend.rs) 持有命令队列、会话、日志、遥测和不可变视图。宿主通过 [PlatformHost](../crates/platform/src) 提供目录和凭据库，通过 `Client::network_event` 报告网络变化。桌面根据 `View.capabilities` 展示入口。 |
| 2B | [SessionLauncher](../crates/core/src/manager/plugin.rs) 在桌面启动同目录插件，在移动端经有界双向管道启动 [serve_io](../apps/session/src/lib.rs)。两条路径共享协商、授权和撤权逻辑。同进程插件随宿主更新，无法隔离整个进程的崩溃。 |
| 2C | [tun-core](../crates/tun-core/src) 根据快照和物理局域网前缀计算分流、处理 DNS 和转发 IP 包。[tun](../crates/tun/src) 选择桌面驱动。[tun-fd](../crates/tun-fd/src/lib.rs) 在 Linux 和 Android 异步读写文件描述符。 |
| 2D | [egress](../crates/transport/src/egress.rs) 在建立外层连接前选取原出口，平台枚举与套接字设置见 [underlay](../crates/underlay/src)。认证、资源刷新、订阅、接入节点和数据通道都要避免被网卡重新接收。 |
| 2E | [网络服务](../apps/network-service/src) 使用独立的[网卡控制协议](../crates/tun-protocol/src/lib.rs)，只执行受限的网络操作。网关认证、权限检查、VPN 选择及业务转发留在普通权限进程。 |
| 2F | [mobile-ffi](../crates/mobile-ffi/src/lib.rs) 对接 UniFFI 与 [tun-mobile](../crates/tun-mobile/src/lib.rs)。默认嵌入 aTrust 和 EasyConnect。移动端不启动桌面服务、会话子程序、SOCKS5 或固定端口监听。 |

`Client::subscribe` 的通知只提示视图已更新，允许合并。使用 `sequence` 追踪发布进度，用当前 `version` 提交需要版本校验的修改。收到过期错误后重新读取快照，避免自动重放认证。需要确认命令已执行时等待异步回执。会话换代和刷新序号分别阻止旧会话消息与迟到的资源响应写回。

### 选路和出口

- 对受管目标先选 VPN，再由该会话解析并核对目标、端口和权限。匹配多个在线候选时，若缺少生效的规则或首选，返回冲突。只有未命中 VPN 的普通流量可以按原出口转发。命中后失败不得换线、走公共 DNS 或直连。
- 受管域名返回本次运行的临时地址。连接时还原原域名，按协议和端口重新判定。条目失效后拒绝旧地址。大范围接管避开实际连接的 IPv4 和 IPv6 局域网，显式获准的具体目标仍按路由处理。检测到某一地址族的物理网段却不能确认该族出口时拒绝全流量。网卡接收 IP 包不代表所有 VPN 都支持 UDP、IPv6 或 ICMP。
- Windows 和 Linux 上，支持物理出口保护的新插件从首次对外连接起就选择物理出口。若只有无法识别的虚拟出口或缺少可绑定的接口，连接可在启用网卡之前失败。切换网络和唤醒后失效旧出口，再复核会话。不得通过未绑定的重试绕过错误。
- IPC 31 起以 `PHYSICAL_EGRESS` 能力位区分支持程度。Windows 和 Linux 上旧插件与透明接管互斥。旧会话存活时先更新或断开，接管中拒绝启动缺少该能力的插件，在发送凭据前终止。其他帧版本及独立更新约束见[会话插件](plugins.md)。
- 桌面[流量出口](mihomo.md)独立启停。出口就绪时，已启用的虚拟网卡按全部流量运行并接管根 DNS。回退到仅 VPN 时撤销根 DNS 并提示手动重试。停用出口恢复用户选择的范围，始终保留用户的网卡开关。

## 平台组件

三端手动安装、更新或卸载虚拟网卡组件时，由系统处理管理员授权，PagaLink 在后台执行操作，不打开终端窗口。可在「连接概览 → 虚拟网卡」查看操作结果。

### macOS

[utun 驱动](../crates/tun-macos/src) 转换地址族包头，沿用手动管理的 launchd 组件、调用方身份校验和临时分域解析。安装方式见[项目首页](../README.md)。本地自检使用临时套接字，不安装服务。

### Windows 和 Linux 的安装授权

在「连接概览 → 虚拟网卡」中点击「安装组件」，按系统提示完成授权后点击「启用」。首次安装、更新和卸载需要各自确认，日常启停不重复申请管理员授权。若取消授权，应用会重新检查当前状态，不会自动重试安装。

请使用带[官方发布证明](releases.md#新增随包资源)的完整包。Windows 无 Authenticode 签名时和 Linux 都会在请求授权前、授权后分别[离线验证](../crates/tun-protocol/src/release.rs)当前版本、架构、主程序和服务文件。缺失、错版或改动过的证明无法用于安装。旧包和普通本地构建没有官方证明，仍可使用本机代理和固定映射。更换整个应用或移动目录后，若卡片显示「更新组件」，需重新授权绑定新程序。仅更新会话插件可沿用原证明。

网卡服务首次升级到通信协议 2 需要一次管理员授权。之后在同一位置升级官方桌面包时，新客户端把发布证明交给已安装服务。服务核对调用进程身份、实际运行文件和已安装服务的摘要，接受原授权客户端，或由新证明绑定同一服务且版本高于安装时版本的客户端。服务文件变化、移动安装目录或无法验证时仍需手动处理。macOS 继续按应用签名哈希授权。

### Windows

- 带官方证明的完整包无需商业代码签名证书。UAC 仍可能显示「未知发布者」。若设备[只允许提升已签名且验证通过的程序](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration/)，请使用符合管理员策略的签名包。[打包脚本](../scripts/package-windows.ps1)仍支持通过 `PAGALINK_WINDOWS_SIGNER` 指定当前用户 `Cert:\CurrentUser\My` 的证书指纹。主程序和服务需同时通过 Authenticode 且证书一致，错签或仅单个文件带签名会停止安装。
- 用户手动授权 UAC 后，[安装脚本](../packaging/windows/network.ps1) 在 `%ProgramFiles%\PagaLinkNetwork` 安装 `PagaLinkNetwork` 服务，记录客户端路径与摘要。优先复用该目录中摘要、签名和许可文件均符合预期的 Wintun。缺失或校验不通过时下载 [Wintun 官方 0.14.1 原包](https://www.wintun.net/builds/wintun-0.14.1.zip)，核对压缩包、对应架构 DLL 的摘要及签名，保留许可。详见[第三方声明](../THIRD_PARTY_NOTICES.md)。
- [服务和客户端](../crates/tun-windows/src) 分开传送控制帧和 IP 包，校验命名管道对端、服务身份和活动登录用户。IP Helper 写入路由。NRPT 规则区分精确域名与子域，服务在启动、断开和退出时清理带 `50414741-4c4e-4b56-` 标记的自身规则并刷新缓存。另行核对[有效 NRPT 策略](https://learn.microsoft.com/en-us/powershell/module/dnsclient/get-dnsclientnrptpolicy?view=windowsserver2025-ps)，防止本地写入未实际生效。外层连接按地址族设置单播接口，解析使用物理接口上的 `DnsQueryEx`。

### Linux

- 需要可用的 `/dev/net/tun`、systemd、polkit 和 [systemd-resolved 的 D-Bus 分域接口](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.resolve1.html)。当前要求 `/etc/resolv.conf` 仅通过 `127.0.0.53` 查询。混用其他服务器、缺少分域能力或不满足前提时停止接管并提示，程序不会覆写该文件。
- 需要 `/usr/bin/pkexec`、`pkcheck` 和桌面 polkit 授权代理。请在本机文件系统完整解压，保留两份程序的执行权限，不允许其他用户或组写入。点击安装时，[客户端](../crates/tun-linux/src/client.rs)保持已校验的服务文件打开，通过 [pkexec](https://polkit.pages.freedesktop.org/polkit/pkexec.1.html) 请求系统授权。授权窗口可能显示 `/proc/<进程号>/fd/<文件描述符>`。需要交互授权但没有可用的桌面代理时，操作会失败，不会改在终端中询问密码。
- [安装器](../crates/tun-linux/src/install.rs) 从运行中的服务映像安装到 `/usr/libexec/pagalink`，写入[内置 systemd 单元](../packaging/linux/pagalink-network.service)和 [polkit 策略](../packaging/linux/app.pagalink.network.policy)。控制套接字为 `/run/pagalink/network.sock`。服务核对登录用户、进程、可执行文件和授权，将非持久化 TUN 文件描述符通过 `SCM_RIGHTS` 交给普通权限客户端。
- [路由与 DNS](../crates/tun-linux/src) 使用 netlink 管理源地址、出口接口和独立路由表，通过 resolved 设置链路级 DNS 与路由域，停用后撤回。检查或清理只针对组件持有的状态，避免手动清空系统规则或其他 VPN 的路由。

## 移动端构建与宿主接入

使用根目录的 [build-mobile.sh](../scripts/build-mobile.sh)。生成物写入 `${CARGO_TARGET_DIR:-target}/mobile/<配置>.<随机后缀>`，最后一行输出本次目录。除 Rust 工具链外，Android 需要 SDK 36、NDK 和 cargo-ndk，iOS 需要带真机与模拟器 SDK 的 Xcode。仅生成绑定用 `bindings`，单个平台用 `android` 或 `ios`。Linux 构建主机支持 `bindings` 和 `android`。

```sh
rustup target add aarch64-linux-android aarch64-apple-ios aarch64-apple-ios-sim
cargo install cargo-ndk --version 4.1.2 --locked
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/28.2.13676358"
bash scripts/build-mobile.sh all release
```

设置 `out` 为脚本打印的绝对目录。在安装了 JDK 17 和 Gradle 8.12.1 的环境中构建调试 APK。用 Xcode 验证 Swift Package 的两个 arm64 目标。下列 Xcode 命令不签名。

```sh
gradle -p "$out/android" assembleDebug lintDebug
(
  cd "$out/ios" || exit 1
  for dest in 'generic/platform=iOS' 'generic/platform=iOS Simulator'
  do
    xcodebuild -scheme PacketTunnelExample -configuration Release \
      -destination "$dest" CODE_SIGNING_ALLOWED=NO ARCHS=arm64 build || exit 1
  done
)
```

| 产物 | 用法 |
| --- | --- |
| `bindings` | 生成的 Kotlin、Swift 与 FFI 头文件。绑定和本机库必须来自同一次构建。可对照 [Swift 与 Kotlin 冒烟入口](../crates/mobile-ffi/examples/smoke)。 |
| `android` | 含 `arm64-v8a/libpagalink_mobile.so` 的 [Android 示例](../crates/mobile-ffi/examples/android)，最低 API 26。调试包位于 `build/outputs/apk/debug`。示例只提供系统 VPN 授权、启动和停止，未提供完整配置或登录界面。 |
| `ios` | 在 Xcode 中添加此本地 [Swift Package](../crates/mobile-ffi/examples/ios/Package.swift)。`PagaLinkCore` 引用 `Artifacts/PagaLinkCore.xcframework`。`PacketTunnelExample` 提供扩展示例，部署目标 iOS 15，支持 arm64 真机和 arm64 模拟器。 |

Android 保持 API 26 下限。Kotlin 使用 UniFFI 的 `java_8_compatible` 选项，直连网段通过 [RouteInfo.getGateway](https://developer.android.com/reference/android/net/RouteInfo) 判断。示例在取得系统 VPN 授权后才启动 [systemExempted 前台服务](https://developer.android.com/develop/background-work/services/fgs/service-types)。Lint 8.10.1 只识别该类型下的精确闹钟权限，示例仅在这一服务声明处排除该误报，未申请闹钟权限。[备份规则](../crates/mobile-ffi/examples/android/src/main/res/xml/data_extraction_rules.xml)将配置和密钥数据排除在云备份和设备迁移之外。

### 宿主生命周期

1. 保持一个后端写入配置目录。`MobileCore.open` 接受私有数据目录、`SecureVault`、`SocketProtector`、`TunnelHost` 和初始 `PhysicalNetwork`。宿主只通过密钥库保护主密钥，数据库由 Rust 管理。不能读取密钥时不要重新生成并覆盖已有密钥。
2. 获取 `snapshot()`，使用 `nextEvent` 等待序号变化并重新读取。Kotlin 示例发布 `StateFlow`，Swift 使用 `AsyncStream`。读取详情、分页路由和冲突使用独立接口。登录秘密只作单次入参，密码、令牌、验证码不进入事件、快照或报告。
3. 在发送凭据前检查网关证书。按提示向用户展示端点与指纹，取得决定后再登录。节点证书单独确认。使用当前挑战键回复认证域、图形和短信挑战或替换终端。点选题按原图像素坐标提交，发送短信须用户确认。取消、换代、超时后不重复提交。可按[回环测试](../crates/mobile-ffi/tests/loopback.rs)串联认证与首选路由操作。
4. `setTunnel` 请求切换模式后观察实际状态。`checkPath` 仅读取本地判定，`verifyTcp` 仅对用户指定的授权目标进行建连验证。`exportReport` 按 VPN 导出脱敏结果。休眠时调用 `sleep`，恢复与换网时刷新物理路径和局域网前缀，调用 `networkChanged`。关闭时取消订阅并调用 `shutdown`。
5. Android 的 [PagaVpnService](../crates/mobile-ffi/examples/android/src/main/kotlin/app/pagalink/example/PagaVpnService.kt) 使用 `filesDir` 和 AndroidKeyStore。依照 [VpnService](https://developer.android.com/reference/android/net/VpnService) 请求系统授权，排除宿主应用、保护外层套接字并绑定物理网络。用 `Builder` 应用路由，Rust 复制设备描述符并管理副本。需要分域时，系统 DNS 交给虚拟地址，未受管查询通过物理网络解析。撤销授权须同时停止转发并关闭描述符。
6. iOS 在 Packet Tunnel Extension 中继承示例 [PacketTunnelProvider](../crates/mobile-ffi/examples/ios/Sources/PacketTunnelProvider.swift)，配置 Network Extension、App Group 和 Keychain Sharing 权限。在扩展 `Info.plist` 填写 `PagaLinkAppGroup` 和包含实际前缀的 `PagaLinkKeychainGroup`，须与签名授权相符。主应用与扩展共享容器和密钥组，主应用不并发启动第二个写入者。由 `NWPathMonitor` 监听切换，外层连接绑定物理接口，使用 [NEPacketTunnelFlow](https://developer.apple.com/documentation/networkextension/nepackettunnelflow) 按代次批量交换包，丢弃被替换设备的旧回复。

### 内存与回归

`MobileLowMem` 限制 96 条 TCP 流和 64 个 UDP 关联，临时地址表最多保留 1,024 项，单批最多 32 包。接收新 TCP 连接时先取得容量许可，再分配窗口。移动端按 VPN 和 UTC 日限制日志，每天最多 1 MiB，保留 7 天。打包时不要引入未使用的桌面插件。

```sh
cargo test --locked -p pagalink-mobile-ffi --test loopback
cargo test --locked -p pagalink-session --test isolation
cargo build --locked -p pagalink-session --no-default-features \
  --features demo,atrust,easyconnect --example mobile-memory
python3 scripts/check-mobile-memory.py "${CARGO_TARGET_DIR:-target}/debug/examples/mobile-memory"
```

[回环内存检查](../scripts/check-mobile-memory.py) 在 macOS 或 Linux 单独启动预构建进程，以十进制 35 MB 为门槛，覆盖双会话和并发回显。该数字不包含 Android 运行时或 iOS 扩展宿主。iOS 仍需用 Instruments 测量真实协议、网络变化和长时间运行中的扩展内存，对照设计的 50 MB 预算。

## 实机检查表

可先在不提权的环境运行 `python3 scripts/test-release.py`，核对可执行文件清单、发布证明的打包流程、Linux 服务和 polkit 策略。在 PowerShell 中执行 `./scripts/check-windows-service.ps1` 可检查脚本语法、服务控制命令的无窗口参数和退出码、组件暂存校验和七种模拟 NRPT 生效结果。两者均不改动系统网络。

仅在获准的测试设备和网络中执行。事先保留网络恢复途径。记录系统版本、架构、构建、实际模式、结果与清理情况，隐去实际网关、网络地址和身份材料。

| 范围 | 观察与通过条件 |
| --- | --- |
| 三端桌面 | 首次启动、组件缺失和连接失败不主动提权。手动安装、更新和卸载时核对系统授权提示，并确认全程没有终端窗口闪现。操作完成、取消或停用网卡后状态正确。切换概览、托盘和设置时状态一致。主程序普通权限，未授权客户端无法修改网络。 |
| 分流与回退 | 先确认基础分流。再开启全流量，分别核对物理双栈出口、局域网、网关和受管域名。制造全流量检查失败后恢复基础分流。基础分流失败后停止接管、清理临时状态。 |
| 双 VPN | 按[真实网关清单](gateway-checklist.md)核对同址双线、首选离线与恢复、指定入口拒绝、刷新撤权和另一侧长连接。两种登录顺序都要验证。不可见目标不得经其他 VPN、公共 DNS 或公网泄露。 |
| Windows / Linux 组件 | 用带证明的正式包验证首次授权、取消后重试、安装后启停、移动目录后更新、卸载。删除证明、替换任一程序或混用其他架构的证明，确认在授权前停止。 |
| Windows | 核对同证书签名包可用，错签、失效签名及错误 Wintun 文件被拒绝。以 `Get-Service PagaLinkNetwork`、`Get-NetRoute`、`Get-DnsClientNrptPolicy -Effective` 比较前后状态。覆盖组策略覆盖、客户端退出、服务异常退出与重启、卸载后无所属 NRPT 和路由残留。 |
| Linux | 核对 `systemctl status pagalink-network`、`ip -4 rule`、`ip -6 rule`、两族 `route show table all` 和 `resolvectl status`。测试控制通道断开、进程异常退出与重启后的 TUN、规则及 DNS 回收。验证不支持的 DNS 环境下不改 `resolv.conf`，本机代理可独立使用。 |
| Android 与 iOS | 在真机验证物理出口保护失败、Wi-Fi 与蜂窝切换、休眠、撤销权限、再次启动和旧代次丢包。核对密钥库锁定、认证交互、内存峰值与脱敏输出。 |

升级发布仍须验证对应六个平台的原生构建和包内容。遇到跨 VPN 错连、受管流量或凭据泄露、身份校验异常，立即停用并停止发布。
