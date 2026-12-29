# PagaLink

**Rust + GPUI Kit 桌面 VPN 聚合客户端** — 让多个独立 VPN 同时在线，即使域名、IP 和端口完全相同，也能按你的选择精确分流。

[下载安装](#下载与安装) · [界面预览](#界面预览) · [支持协议](#支持的协议) · [快速开始](#快速开始) · [从源码构建](#从源码构建) · [文档索引](#文档索引)

![PagaLink 连接概览](docs/images/overview.png)

## 核心特性

- **多 VPN 并发与同址隔离**：每个活动 VPN 独占一个普通权限会话进程（`pagalink-session-<类型>`），单条会话断开、失效或崩溃不影响其他 VPN 的长连接。
- **先选 VPN，再解析与连接**：按域名、IP 和端口从在线候选中选路；遇到重叠路由可在「统一路由 → 路由冲突」指定首选 VPN，或使用独立回环端口的固定 TCP 映射分别访问。
- **现代仪表盘与托盘控制**：顶部统一胶囊导航、三卡仪表盘（实时吞吐、通道分布、虚拟网卡 / 本机代理）、自适应多列 VPN 卡片矩阵、`⌘K / Ctrl+K` 命令面板，以及 macOS/Windows GPU 绘制托盘控制面板（Linux 提供精简 D-Bus 菜单）。
- **平台原生入口与防回环**：macOS 通过手动安装的按需 `utun` 接管流量（默认「仅 VPN 流量」，可选「全部流量」），外层网关与节点连接始终走原网络出口；Windows / Linux 提供默认关闭的回环统一 SOCKS5h 入口。
- **安全与独立插件更新**：登录仅走 HTTPS，网关证书与节点证书独立核对；凭据经 macOS 钥匙串 / Windows 凭据库 / Linux Secret Service 加密分项存储。6 种 VPN 插件支持按类型独立更新（当前 IPC 20–24）。

> VPN 业务通道当前支持 **IPv4 和域名 TCP**（隧道内 DNS 可用 UDP）。虚拟网卡可接收其他流量，但不表示业务 VPN 支持通用 UDP、IPv6 或 ICMP。

## 界面预览

| 托盘控制面板（macOS / Windows） | 统一路由与冲突管理 | 命令面板（⌘K / Ctrl+K） |
| :---: | :---: | :---: |
| ![托盘控制面板](docs/images/tray-popover.png) | ![统一路由](docs/images/routes.png) | ![命令面板](docs/images/command-palette.png) |

## 下载与安装

**[PagaLink v0.1.3](https://github.com/mingdraw/PagaLink/releases/tag/v0.1.3)** 提供以下原生安装包，用 [checksums.txt](https://github.com/mingdraw/PagaLink/releases/download/v0.1.3/checksums.txt) 核对 SHA-256，源码压缩包可下载 [v0.1.3 源码](https://github.com/mingdraw/PagaLink/archive/refs/tags/v0.1.3.zip)。

| 平台 | Intel / AMD 64 位 | ARM 64 位 | 使用方法 |
| --- | --- | --- | --- |
| Linux | [amd64](https://github.com/mingdraw/PagaLink/releases/download/v0.1.3/pagalink_v0.1.3_linux_amd64.tar.gz) | [arm64](https://github.com/mingdraw/PagaLink/releases/download/v0.1.3/pagalink_v0.1.3_linux_arm64.tar.gz) | 解压 tar.gz，进入目录执行 `./PagaLink` |
| macOS | [Intel](https://github.com/mingdraw/PagaLink/releases/download/v0.1.3/pagalink_v0.1.3_macos_amd64.dmg) | [Apple 芯片](https://github.com/mingdraw/PagaLink/releases/download/v0.1.3/pagalink_v0.1.3_macos_arm64.dmg) | 打开 DMG，拖入「应用程序」 |
| Windows | [x64](https://github.com/mingdraw/PagaLink/releases/download/v0.1.3/pagalink_v0.1.3_windows_amd64.zip) | [ARM64](https://github.com/mingdraw/PagaLink/releases/download/v0.1.3/pagalink_v0.1.3_windows_arm64.zip) | 完整解压 ZIP，运行 `PagaLink.exe` |

Linux 版在 Ubuntu 22.04 构建，需带图形驱动的 X11 / Wayland 桌面、D-Bus、XKB 和中文字体；保存凭据需启用 Secret Service（如 GNOME Keyring）。macOS 试用包使用临时签名（未经公证），Windows 便携包未签名。

## 支持的协议

各协议详细字段、认证域、终端授信、证书例外与空闲保活说明见[协议配置与连接指南](docs/protocols.md)。

| 协议 | 已接入路径 | 主要限制 |
| --- | --- | --- |
| [aTrust](docs/protocols.md#atrust) | 密码、短信确认、图形点选/文字码、会话恢复、直接上线、自动申请终端授信、原生授权 TCP 与网关 DNS | 无浏览器 SSO、设备合规或 L3-only 资源；退出即结束进程 |
| [EasyConnect](docs/protocols.md#easyconnect) | 密码与交互挑战、HTTPS 状态检查、用户态 L3、隧道 IPv4 DNS/TCP、注销、有界断线重连 | 未启用旧式 TIMQ 续期；数据通道含旧协议兼容风险 |
| [FortiClient](docs/protocols.md#forticlient) | SSL VPN、Realm、密码、动态码、PPP 与隧道 DNS（直接填主机或 `主机:端口`） | 不支持 IPsec、浏览器 SSO、客户端证书 |
| [AnyConnect](docs/protocols.md#anyconnect) | 用户组、XML 表单、密码、动态码、TLS CSTP 与分域 DNS | 不支持浏览器 SSO、客户端证书、DTLS 或强制终端检查 |
| [Tailscale / Headscale](docs/protocols.md#tailscale-和-headscale) | 官方与自建、自动加密保存设备身份、节点 IPv4、MagicDNS、可选子网与局域网重叠直连保护 | 实验性；使用预授权密钥注册，无浏览器登录、出口节点和入站服务 |
| [PagaGateway](docs/protocols.md#pagagateway) | TLS 1.3 中转、指定 Client ID、访问令牌、远端域名解析与 TCP | 无自动资源发现，需指定验证目标及手动维护规则 |

## 快速开始

1. **添加连接**：点击顶栏右侧 `+` 或概览页「添加 VPN」，填写名称、选择协议并保存。支持混合使用六种类型，同一类型也可并行添加多个配置。
2. **登录与证书核对**：点击「连接」按提示完成认证（敏感信息仅在登录时输入）。遇自签名或名称不匹配的网关证书时，通过独立渠道核对完整 SHA-256 指纹后确认信任。详见[网关证书信任](docs/protocols.md#信任指定-vpn-的网关证书)。
3. **启用网络入口**：
   - **macOS**：在「连接概览」的「虚拟网卡」卡片首次点击「安装组件」并完成授权，后续选择「仅 VPN 流量」（默认）或「全部流量」直接启停，无需再次授权。应用不监听 SOCKS5 端口，请取消指向旧端口的系统/浏览器代理。
   - **Windows / Linux**：在「连接概览」按需启用回环统一 SOCKS5 入口（默认从 `28080` 起避让占用，用户名 `pagalink`，随机密码每次重建轮换），按域名分流请使用远程解析（SOCKS5h）。
   - **固定 TCP 映射**：适用于不支持代理的数据库或 SSH 工具（仅监听 `127.0.0.1`，无额外认证，注意保留服务端证书/主机密钥校验）。
4. **日常操作与快捷键**：
   - 在「统一路由」查看在线路由、解决冲突并管理已存首选；在「路由诊断」使用「检查路径」（仅读本机）或「验证目标 TCP」（建连即关闭）。
   - 按 `⌘K`（Windows/Linux 为 `Ctrl+K`）打开命令面板，支持快速启停 VPN、跳转页面与实时查询路由归属。
   - 在「VPN 连接矩阵」拖动卡片或六点手柄可调整顺序（与托盘同步）；macOS 双击标题栏空白处可按系统设置放大/还原并支持拖动。
   - 托盘图标绿点表示 macOS 虚拟网卡运行中，黄点表示有 VPN 在线而网卡未启用；托盘可用时关窗保留连接，按 `⌘Q` 或在托盘选择「退出 PagaLink」会清理全部连接和临时网络状态。
   - 电脑唤醒后自动分别复核在线 VPN 与已启用的虚拟网卡，保留健康连接。

## 从源码构建

工具链要求：**Rust 1.100.1**、**GPUI Kit 1.1.0**、**Python 3.11+**。macOS 建议 15+ 并安装 Xcode 命令行工具；Windows 需对应架构 MSVC、C++ 桌面工具、含 `fxc.exe` 的 Windows SDK 和 CMake；Linux 依赖清单见[验证工作流](.github/workflows/verify.yml)。运行应用无需 Python。

```sh
cargo build --locked --workspace
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

离线构建可从发布标签源码解压后依次执行 `cargo fetch --locked`、`python3 scripts/package-source.py` 和 `python3 scripts/verify-package.py --source-only`。直接运行 `target/debug/pagalink-desktop`（Windows 为 `.exe`），主程序须与 `pagalink-session-<类型>` 插件位于同一目录；执行 `--check-plugins` 可离线核对插件版本与 IPC 兼容性。

### 常用开发、打包与验证命令

| 操作 | 命令 |
| --- | --- |
| 桌面界面渲染自检（需 macOS 调试构建） | `cargo build --locked -p pagalink-desktop -p pagalink-session --features pagalink-desktop/visual-check && target/debug/pagalink-desktop --render-check && target/debug/pagalink-desktop --render-check --small` |
| macOS 打包临时签名 `.app`（保留按构建号目录） | `build=$(plutil -extract CFBundleVersion raw -o - packaging/macos/Info.plist) && PAGALINK_APP_BUILD="$build" bash scripts/package-macos.sh release` |
| macOS 校包并运行冒烟测试 | `PAGALINK_APP_BUILD="$build" python3 scripts/verify-package.py --app-only --smoke` |
| Windows / Linux 打包 | `./scripts/package-windows.ps1` / `bash scripts/package-linux.sh` |
| 校验当前包并制作发布压缩包 | `python3 scripts/verify-package.py --app-only --pack` |
| 单独构建或热替换兼容插件（如 `easyconnect`） | `python3 scripts/build-release.py --plugin easyconnect` 或 `python3 scripts/update-plugin.py easyconnect --from-dir dist/build-38 --out-dir dist/trial-ec` |
| 跨进程隔离 / 登录 / 插件 / 协议回归 | `cargo test --locked -p pagalink-session --test isolation --test gateway_login --test plugins --test protocols` |
| macOS 网卡安装脚本检查（不装组件） | `python3 scripts/check-macos-service.py` |
| 跨版本 IPC 混装检查 | `python3 scripts/test-ipc-compat.py --baseline dist/build-38 --current dist/build-39 --smoke` |

应用图标由 [scripts/brand.swift](scripts/brand.swift) 绘制（在 Mac 运行 `bash scripts/brand.sh` 重新生成资源），托盘图标为 [packaging/PagaLink-tray.svg](packaging/PagaLink-tray.svg)。各 VPN 使用独立的 [SVG 图标](apps/desktop/assets/vpn)，`currentColor` 为主色，继承的 `fill` 为辅助色。调整浅色、深色主题的配色只需修改 [vpn_icons.rs](apps/desktop/src/ui/vpn_icons.rs) 中对应的两组颜色。

更多单插件兼容细节与独立发布说明见[插件架构与接入](docs/plugins.md)和[自动更新与发布](docs/releases.md)。

## 本机数据与回滚

| 平台 | 数据目录 |
| --- | --- |
| macOS | `~/Library/Application Support/app.PagaLink.PagaLink/` |
| Windows | `%LOCALAPPDATA%\PagaLink\PagaLink\data\` |
| Linux | `$XDG_DATA_HOME/pagalink/`（默认 `~/.local/share/pagalink/`） |

- 配置保存在 `config.sqlite`（含新增协议后为版本 9，未做全库加密）；密码、访问令牌、设备身份和可恢复会话分项加密存放于系统凭据库。验证码、点选位置和预授权密钥不保存。
- 日志按 VPN 分目录写入 `logs/vpn-<编号>/YYYY-MM-DD.log`（UTC 日滚动，保留 7 天），不含账号、密码、验证码、令牌或业务目标；「设置」中的「登录凭据」和「日志目录」在 VPN 较多时默认折叠。反馈问题时使用「复制脱敏报告」。
- 升级前先明确退出应用并备份整个配置目录；旧版本拒绝打开更高版本的数据库。应用更新支持在「设置 → 应用更新」中检查、下载并校验重启安装，详见[自动更新与发布](docs/releases.md)。

## 文档索引

| 文档 | 内容 |
| --- | --- |
| [docs/architecture.md](docs/architecture.md) | 架构边界、进程生命周期、IPC、路由/DNS、macOS `utun` 与适配器决策 |
| [docs/protocols.md](docs/protocols.md) | 六种 VPN 协议配置、认证域、终端授信、证书例外、空闲保活与排查 |
| [docs/plugins.md](docs/plugins.md) | 插件注册表、IPC 20–24 兼容性、单插件构建与新增协议步骤 |
| [docs/releases.md](docs/releases.md) | 自动更新校验、资源清单、提交约定、升级日志检索与六平台发布 |
| [docs/gateway-checklist.md](docs/gateway-checklist.md) | 真实网关验收步骤与可重复本机回环联调 |
| [docs/verification-log.md](docs/verification-log.md) | 各构建实测记录、性能对照、模拟验证与未测范围 |

## 工程与许可

自有代码遵循 [AGPL-3.0-only](LICENSE)。整包还包含 GPLv3 与 AGPLv3 组合条款的第三方组件，详见[第三方声明](THIRD_PARTY_NOTICES.md)、[更新记录](CHANGELOG.md)以及各派生库修改记录：

- [libreatrust-core（aTrust）](third_party/libreatrust-core/PAGALINK.md)
- [ec-compat（EasyConnect）](third_party/ec-compat/PAGALINK.md)
- [tailscale-rs（Tailscale / Headscale）](third_party/tailscale-rs/PAGALINK.md)
- [netstack-smoltcp（macOS utun TCP 栈）](third_party/netstack-smoltcp/PAGALINK.md)
