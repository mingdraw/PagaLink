<div align="center">

<img src="packaging/PagaLink.png" alt="PagaLink" width="76" />

<h1>PagaLink</h1>

<p><strong>Rust + GPUI Kit 桌面 VPN 聚合客户端</strong> — 让多个独立 VPN 同时在线，即使域名、IP 和端口完全相同，也能按你的选择精确分流。</p>

<p>
  <a href="#核心特性">核心特性</a> ·
  <a href="#界面预览">界面预览</a> ·
  <a href="#下载与安装">下载安装</a> ·
  <a href="#支持的协议">支持协议</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#从源码构建">从源码构建</a> ·
  <a href="#文档索引">文档索引</a>
</p>

</div>

![PagaLink 连接概览](docs/images/overview.png)

## 核心特性

- **多 VPN 并发与同址隔离**：每个活动 VPN 独占一个普通权限会话进程（`pagalink-session-<类型>`），单条会话断开、失效或崩溃不影响其他 VPN 的长连接；不依赖原厂客户端、后台服务、上游 CLI 或虚拟机。
- **先选 VPN，再解析与连接**：按域名、IP 和端口从在线候选中选路；遇到重叠路由可在「统一路由 → 路由冲突」一键指定首选 VPN，或用独立回环端口的固定 TCP 映射分别访问。
- **现代仪表盘、独立图标与托盘控制**：顶部居中胶囊导航（连接概览 / 统一路由 / 路由诊断 / 日志 / 插件管理 / 设置）、三卡控制区（实时吞吐、虚拟网卡、流量出口；在「设置」中关闭「显示流量出口」后，实时吞吐与虚拟网卡按 2:1 展示）、四项关键指标卡（在线企业 VPN / 企业路由 / 活动连接 / 累计流量）与固定 3 列 VPN 矩阵、七种协议专属双色矢量图标（自动适配浅/深色主题）、`⌘K / Ctrl+K` 命令面板，以及 macOS / Windows GPU 绘制托盘控制面板（Linux 提供精简 D-Bus 菜单）。
- **虚拟网卡与本机入口**：桌面源码支持 macOS `utun`、Windows Wintun 和 Linux TUN；组件均需手动安装，默认「仅 VPN 流量」，外层连接无法绑定物理出口时停止，防止回环泄露；Windows / Linux 另保留默认关闭的回环 SOCKS5h 入口。
- **[流量出口](docs/mihomo.md)** 支持多份 Clash(Mihomo) 订阅，同一时刻只启用一份。企业 VPN 先处理自己的目标。规则模式下，剩余目标先按本地出口规则分流，再查订阅内置规则。启用和重连使用加密缓存。「日志」可查看实际命中规则、策略组路径和节点。
- **分项凭据保护与独立插件更新** 使用 macOS 钥匙串、Windows 凭据库或 Linux Secret Service 保护敏感凭据。主程序支持 IPC 20–32。完整出口功能需要 Mihomo 插件 0.2.0 和 IPC 32 的 `CLASH_EGRESS`。业务 UDP 和 Windows / Linux 透明接管分别需要 IPC 31 起的 `DATAGRAMS` 和 `PHYSICAL_EGRESS`。首次引入新协议类型需完整更新应用。

> macOS 虚拟网卡可通过七种插件转发 TCP 和 UDP。网关必须授权对应的协议、目标与端口，Clash 策略组和所选节点也需支持 UDP。各插件支持 IPv4 和域名，仅 Mihomo 另支持 IPv6 单播地址和网段绑定。固定映射和 Windows、Linux 的 SOCKS5 入口仍只转发 TCP。暂不支持 ICMP。

## 界面预览

| 统一路由与冲突选择 | Clash(Mihomo) 策略分流 |
| :---: | :---: |
| ![统一路由与冲突选择](docs/images/routes.png) | ![Clash(Mihomo) 策略分流](docs/images/mihomo.png) |
| **TCP / UDP 路由诊断** | **七种协议与独立图标** |
| ![TCP / UDP 路由诊断](docs/images/diagnosis.png) | ![七种协议与独立图标](docs/images/add-vpn.png) |
| **命令面板（⌘K / Ctrl+K）** | **托盘控制面板（macOS / Windows）** |
| ![命令面板](docs/images/command-palette.png) | <img src="docs/images/tray-popover.png" alt="托盘控制面板" width="260" /> |

## 下载与安装

**升级到 v0.2.0 前，请先退出应用并[备份配置目录](#本机数据与回滚)。** 旧版无法打开迁移到版本 17 的数据库。Windows 和 Linux 从 `v0.1.5` 起、macOS 从 `v0.1.4` 起，可在「设置 → 应用更新」中升级。首次升级到 v0.2.0 会下载完整包，后续版本可按文件增量更新。

使用更早版本时，请手动下载完整安装包。Windows 和 Linux 请解压到新目录。已安装虚拟网卡服务的用户首次升级后需在「连接概览」更新组件并授权。手动安装无需下载 `.json` 和 `.parts` 附件。

**[PagaLink v0.2.0](https://github.com/mingdraw/PagaLink/releases/tag/v0.2.0)** 提供以下原生安装包，用 [checksums.txt](https://github.com/mingdraw/PagaLink/releases/download/v0.2.0/checksums.txt) 核对 SHA-256，源码压缩包可下载 [v0.2.0 源码](https://github.com/mingdraw/PagaLink/archive/refs/tags/v0.2.0.zip)。

| 平台 | Intel / AMD 64 位 | ARM 64 位 | 使用方法 |
| --- | --- | --- | --- |
| Linux | [amd64](https://github.com/mingdraw/PagaLink/releases/download/v0.2.0/pagalink_v0.2.0_linux_amd64.tar.gz) | [arm64](https://github.com/mingdraw/PagaLink/releases/download/v0.2.0/pagalink_v0.2.0_linux_arm64.tar.gz) | 解压 tar.gz，进入目录执行 `./PagaLink` |
| macOS | [Intel](https://github.com/mingdraw/PagaLink/releases/download/v0.2.0/pagalink_v0.2.0_macos_amd64.dmg) | [Apple 芯片](https://github.com/mingdraw/PagaLink/releases/download/v0.2.0/pagalink_v0.2.0_macos_arm64.dmg) | 打开 DMG，拖入「应用程序」 |
| Windows | [x64](https://github.com/mingdraw/PagaLink/releases/download/v0.2.0/pagalink_v0.2.0_windows_amd64.zip) | [ARM64](https://github.com/mingdraw/PagaLink/releases/download/v0.2.0/pagalink_v0.2.0_windows_arm64.zip) | 完整解压 ZIP，运行 `PagaLink.exe` |

Linux 版在 Ubuntu 22.04 构建，需带图形驱动的 X11 / Wayland 桌面、D-Bus、XKB 和中文字体。保存凭据需启用 Secret Service（如 GNOME Keyring）。macOS 试用包使用临时签名（未经公证）。Windows 便携包默认没有 Authenticode 发布者签名，授权时系统可能显示「未知发布者」。

## 支持的协议

各协议详细字段、认证域、终端授信、证书例外与空闲保活说明见[协议配置与连接指南](docs/protocols.md)。

| 协议 | 已接入路径 | 主要限制 |
| --- | --- | --- |
| [aTrust](docs/protocols.md#atrust) | 密码、短信确认、图形点选/文字码、会话恢复、直接上线、自动申请终端授信、授权 TCP、UDP 与网关 DNS | UDP 需要可用的托管节点和目标 IPv4 授权。无浏览器 SSO、设备合规或 L3-only 资源 |
| [EasyConnect](docs/protocols.md#easyconnect) | 密码与交互挑战、HTTPS 状态检查、用户态 L3、隧道 IPv4 DNS、TCP 和 UDP、注销、有界断线重连 | 未启用旧式 TIMQ 续期，数据通道含旧协议兼容风险 |
| [FortiClient](docs/protocols.md#forticlient) | SSL VPN、Realm、密码、动态码、PPP 与隧道 DNS（直接填主机或 `主机:端口`） | 不支持 IPsec、浏览器 SSO、客户端证书 |
| [AnyConnect](docs/protocols.md#anyconnect) | 用户组、XML 表单、密码、动态码、TLS CSTP 与分域 DNS | 不支持浏览器 SSO、客户端证书、DTLS 或强制终端检查 |
| [Tailscale / Headscale](docs/protocols.md#tailscale-和-headscale) | 官方与自建、自动加密保存设备身份、节点 IPv4、MagicDNS、可选子网与局域网重叠直连保护 | 实验性；使用预授权密钥注册，无浏览器登录、出口节点和入站服务 |
| [PagaGateway](docs/protocols.md#pagagateway) | TLS 1.3 中转、指定 Client ID、访问令牌、远端域名解析、TCP 和 UDP | 需指定 TCP 验证目标，UDP 需远端单独允许 |
| [Clash(Mihomo)](docs/mihomo.md) | HTTPS 订阅预览、分组映射、跨订阅出口规则、IPv6 地址及网段、TCP 和 UDP 分流 | 独立于企业 VPN 矩阵。接管系统剩余流量需手动启用虚拟网卡并成功切到全部流量 |

## 快速开始

1. 点击顶栏右侧 `+` 或概览页「添加 VPN」配置企业 VPN。要添加 Clash，请在概览「流量出口」卡片点「添加订阅」（若在设置中隐藏了该卡片，可通过 `⌘K` 打开），粘贴 HTTPS 链接并点「拉取订阅」，确认策略组和节点后保存。
2. 点击「连接」按提示完成认证。遇自签名或名称不匹配的网关证书时，通过独立渠道核对完整 SHA-256 指纹后确认信任，详见[网关证书信任](docs/protocols.md#信任指定-vpn-的网关证书)。Clash 在出口区单独启停。要更换链接，请打开「管理与规则 → 订阅与策略组 → 编辑订阅」，修改后重新拉取并保存。
3. **启用网络入口**：
   - **虚拟网卡**在 macOS、Windows 和 Linux 上都位于「连接概览」。首次使用时点击「安装组件」并完成授权，按需点击「启用」。默认「仅 VPN 流量」。出口就绪后，已启用的网卡临时请求「全部流量」，关闭出口后恢复原偏好。若网卡回退到仅 VPN，请查看提示并手动重试。
   - **安装条件**见[组件安装与验证](docs/headless-and-tun.md)。请完整解压带发布证明的官方 Windows / Linux 包，保留程序同目录下的网卡组件和 `Resources`。Windows 通过 UAC 授权，首次安装或本地驱动校验失败时需联网下载并校验 Wintun。Linux 通过 polkit 授权，需要 systemd、TUN 和支持分域 DNS 的 systemd-resolved。旧包没有这份证明时请更新完整应用。
   - **本机代理**在 Windows 和 Linux 的「设置」中独立启停。回环 SOCKS5 默认关闭，从 `28080` 起避让占用，用户名为 `pagalink`，每次重建监听时更换随机密码。按域名分流请使用 SOCKS5h。macOS 不监听 SOCKS5 端口，请取消指向旧端口的系统或浏览器代理。
   - **固定 TCP 映射**：适用于不支持代理的数据库或 SSH 工具（仅监听 `127.0.0.1`，无额外认证，注意保留服务端证书/主机密钥校验）。
   - **[跨 VPN 复制文件](docs/cross-vpn-transfer.md)**　连接两条 VPN 后，在配套 PagaShell 的「新建文件传输」中直接选择两台原有 SSH 服务。两端均命中时自动显示「PagaLink 快速」。两边无需配对、配置映射或启用虚拟网卡，分别核对 SSH 指纹后即可双向拖放。

### 日常操作与快捷键

- **企业 VPN 绑定与出口规则** 分开维护。企业 VPN 在详情页「添加路由 → 域名或 IP 绑定」填写域名、IP 或 CIDR 网段和可选端口，仍受网关授权限制。Clash 在「统一路由 → 出口规则」管理[跨订阅出口规则](docs/mihomo.md#跨订阅出口规则)，每个自定义分组可分别映射到各订阅的策略组。缺映射时命中即拒绝。
- **冲突处理与路由诊断**：在「统一路由」解决冲突并管理首选。「路由诊断」可选 TCP 或 UDP，支持域名、IP、`[IPv6]:端口` 和 HTTP(S) 链接（HTTP 默认 80，HTTPS 和无协议地址默认 443）。「检查路径」只读本机归属和所选协议的最近记录；手动验证建立一次 TCP 连接或 UDP 转发关联后立即关闭，可核对[实际命中规则、策略组和节点](docs/mihomo.md#查看实际分流结果)。UDP 验证不发测试数据，不能确认目标是否回包。
- **实时连接日志**：顶部「日志」按协议、目标、VPN、规则、策略组或节点搜索，最多在内存中保留最近 1000 条连接，手动清空或重新启用虚拟网卡后从头记录。UDP 的「已关联」仅表示已建立转发通道，远端是否响应仍需在应用中确认；只记录经过 PagaLink 的连接，不读取网页路径或内容。
- **快捷面板、排序与窗口操作**：按 `⌘K`（Windows / Linux 为 `Ctrl+K`）打开命令面板，支持快速启停 VPN、跳转页面与实时查询路由归属。在「VPN 连接矩阵」拖动卡片或六点手柄可调整顺序（与托盘同步）；macOS 双击标题栏空白处可按系统设置放大/还原并支持拖动。
- **托盘状态与唤醒复核**：托盘图标绿点表示 macOS 虚拟网卡运行中，黄点表示有 VPN 在线而网卡未启用；托盘可用时关窗保留连接，按 `⌘Q` 或在托盘选择「退出 PagaLink」会清理全部连接和临时网络状态。电脑唤醒后自动分别复核在线 VPN 与已启用的虚拟网卡，保留健康连接。

## 从源码构建

使用 **Rust 1.100.1**、**GPUI Kit 1.1.0**、**Python 3.11+** 构建。macOS 建议 15+ 并安装 Xcode 命令行工具。Windows 需对应架构 MSVC、C++ 桌面工具、含 `fxc.exe` 的 Windows SDK 和 CMake。Windows 发布构建使用 `clang-cl` 隐去 AWS-LC 的本机源码路径。x64 需将 `clang-cl` 加入 PATH，并安装 NASM 或与 CI 一样设置 `AWS_LC_SYS_PREBUILT_NASM=1`。Linux 依赖清单见[验证工作流](.github/workflows/verify.yml)。运行应用无需 Python。

完整构建和单独构建 Mihomo 还需要 **Go 1.25+** 及本机 C 编译器（CI 使用 Go 1.27.x）。Windows 另将 `PAGALINK_MIHOMO_LLVM` 指向含 `bin` 的 [LLVM-MinGW UCRT](https://github.com/mstorsjo/llvm-mingw/releases/tag/20261215) 解压目录，Rust 仍使用 MSVC。直接在 Windows 运行下方的 `go test` 时，按[验证工作流](.github/workflows/verify.yml)设置 `CGO_ENABLED=1`，并将 `CC` 指向对应架构的 MinGW Clang。运行应用或单独构建其他插件无需 Go。

```sh
cargo build --locked --workspace
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
(cd adapters/mihomo/core && go test -mod=readonly ./... && go mod verify)
```

制作离线源码包前，在联网环境运行 `cargo fetch --locked` 及 `(cd adapters/mihomo/core && go mod download)`，再依次执行 `python3 scripts/package-source.py` 和 `python3 scripts/verify-package.py --source-only`。解压后 Go 构建自动使用包内的 vendor 目录。

直接运行 `target/debug/pagalink-desktop`（Windows 为 `.exe`），主程序须与 `pagalink-session-<类型>` 插件位于同一目录。执行 `--check-plugins` 可离线核对插件版本与 IPC 兼容性。

### 常用开发、打包与验证命令

| 操作 | 命令 |
| --- | --- |
| 桌面界面渲染自检（需 macOS 调试构建） | `cargo build --locked -p pagalink-desktop -p pagalink-session --features pagalink-desktop/visual-check && target/debug/pagalink-desktop --render-check && target/debug/pagalink-desktop --render-check --small` |
| macOS 打包临时签名 `.app`（保留按构建号目录） | `build=$(plutil -extract CFBundleVersion raw -o - packaging/macos/Info.plist) && PAGALINK_APP_BUILD="$build" bash scripts/package-macos.sh release` |
| macOS 校包并运行冒烟测试 | `PAGALINK_APP_BUILD="$build" python3 scripts/verify-package.py --app-only --smoke` |
| Windows / Linux 打包 | `./scripts/package-windows.ps1` / `bash scripts/package-linux.sh` |
| 校验当前包并制作发布压缩包 | `python3 scripts/verify-package.py --app-only --pack` |
| 单独构建插件或在兼容底包副本中替换插件 | `python3 scripts/build-release.py --plugin mihomo` 或 `python3 scripts/update-plugin.py easyconnect --from-dir "dist/build-$build" --out-dir dist/trial-ec` |
| 跨进程隔离 / 登录 / 插件 / 协议回归 | `cargo test --locked -p pagalink-session --test isolation --test gateway_login --test plugins --test protocols` |
| macOS 网卡安装脚本检查（不装组件） | `python3 scripts/check-macos-service.py` |
| 构建移动端绑定与两个冒烟工程 | `bash scripts/build-mobile.sh all release`，见[工具链和运行说明](docs/headless-and-tun.md#移动端构建与宿主接入) |
| 跨版本 IPC 混装检查 | `python3 scripts/test-ipc-compat.py --baseline dist/build-38 --current "dist/build-$build" --smoke` |

### 图标与品牌资源

应用图标使用[曲线盾牌](packaging/PagaLink-app.svg)，48 像素及以下使用[小尺寸稿](packaging/PagaLink-small.svg)。修改后在 macOS 运行 `bash scripts/brand.sh`，重新生成窗口和 Linux 使用的 PNG、Windows 的 ICO 及 macOS 的 ICNS。桌面端直接嵌入[托盘图标](packaging/PagaLink-tray.svg)，右下角为连接状态点留白。

各 VPN 使用独立的 [SVG 图标](apps/desktop/assets/vpn)，`currentColor` 为主色，继承的 `fill` 为辅助色。调整浅色、深色主题的配色只需修改 [vpn_icons.rs](apps/desktop/src/ui/vpn_icons.rs) 中对应的两组颜色。

更多单插件兼容细节与独立发布说明见[插件架构与接入](docs/plugins.md)和[自动更新与发布](docs/releases.md)。

## 本机数据与回滚

| 平台 | 数据目录 |
| --- | --- |
| macOS | `~/Library/Application Support/app.PagaLink.PagaLink/` |
| Windows | `%LOCALAPPDATA%\PagaLink\PagaLink\data\` |
| Linux | `$XDG_DATA_HOME/pagalink/`（默认 `~/.local/share/pagalink/`） |

- **配置库与加密**：配置保存在 `config.sqlite`，未做全库加密。旧版订阅需要数据库版本 10；迁移旧版手动路由、保存 IP 绑定、IPv6 路由或预选策略使用版本 12；离线分流列表使用版本 13；策略组绑定和扩展列表使用版本 14；**保存可连接的 Clash 缓存后使用版本 15，构建 73 及更早版本无法读取。** 订阅站点域名和端口可见，分流列表和节点缓存分别加密；完整订阅链接、密码、访问令牌、设备身份和可恢复会话由系统凭据库分项保护；验证码、点选位置和预授权密钥不保存。
- **升级前请备份整个配置目录。** 桌面端首次打开版本 16 或已有 Clash 订阅的库，以及首次保存出口配置时，都会升级到 **版本 17**。旧程序无法打开升级后的库。旧 Clash 绑定转为有序出口规则，无法确认的策略组需要补映射。指向 Clash 的旧固定 TCP 映射和冲突首选会移除。移动端现有版本 16 的凭据库存储不变。恢复备份后部分连接可能需要重新登录。
- **日志与诊断报告**：运行日志按 VPN 分目录写入 `logs/vpn-<编号>/YYYY-MM-DD.log`（UTC 日滚动，保留 7 天），不含账号、密码、验证码、令牌或业务目标。顶部「日志」里的连接记录只保存在内存中。反馈问题时使用「复制脱敏报告」。
- **升级与回滚**：升级前先明确退出应用并备份整个配置目录；旧版本拒绝打开更高版本的数据库。应用更新支持在「设置 → 应用更新」中检查、下载并校验重启安装，详见[自动更新与发布](docs/releases.md)。

## 文档索引

| 文档 | 内容 |
| --- | --- |
| [docs/architecture.md](docs/architecture.md) | 架构边界、进程生命周期、IPC、路由/DNS、macOS `utun` 与适配器决策 |
| [docs/cross-vpn-transfer.md](docs/cross-vpn-transfer.md) | PagaShell 快速链路自动识别、同址隔离、断线处理、吞吐和 CPU 对照 |
| [docs/headless-and-tun.md](docs/headless-and-tun.md) | 无头控制面、五端网卡与出口、组件安装回退、移动端 SDK 和实机验收 |
| [docs/protocols.md](docs/protocols.md) | 七种 VPN 协议配置、认证域、终端授信、证书例外、空闲保活与排查 |
| [docs/mihomo.md](docs/mihomo.md) | 订阅链接、规则顺序、策略组、平台接管范围和多 VPN 分流 |
| [docs/plugins.md](docs/plugins.md) | 插件注册表、IPC 20–32 兼容性、单插件构建与新增协议步骤 |
| [docs/rust-clash-poc.md](docs/rust-clash-poc.md) | Rust 内核评估、实测边界和继续使用 Go Mihomo 的原因 |
| [docs/releases.md](docs/releases.md) | 自动更新校验、资源清单、提交约定、升级日志检索与六平台发布 |
| [docs/gateway-checklist.md](docs/gateway-checklist.md) | 真实网关验收步骤与可重复本机回环联调 |
| [docs/verification-log.md](docs/verification-log.md) | 各构建实测记录、性能对照、模拟验证与未测范围 |

## 工程与许可

自有代码遵循 [AGPL-3.0-only](LICENSE)。整包还包含 GPLv3 与 AGPLv3 组合条款的第三方组件，详见[第三方声明](THIRD_PARTY_NOTICES.md)、[更新记录](CHANGELOG.md)以及各派生库修改记录：

- [libreatrust-core（aTrust）](third_party/libreatrust-core/PAGALINK.md)
- [ec-compat（EasyConnect）](third_party/ec-compat/PAGALINK.md)
- [tailscale-rs（Tailscale / Headscale）](third_party/tailscale-rs/PAGALINK.md)
- [netstack-smoltcp（虚拟网卡本地协议栈）](third_party/netstack-smoltcp/PAGALINK.md)
- [hyper-util（外层 HTTP 建连前的套接字设置）](third_party/hyper-util/PAGALINK.md)
