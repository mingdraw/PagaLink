# PagaLink 阶段 2 + 2.5 合并设计方案：无头 Rust 内核解耦与全平台透明虚拟网卡

> **文档状态**：架构演进设计方案（未实现）。当前已发布能力与验收边界仍以[实现说明](architecture.md)和[本机验收记录](verification-log.md)为准。本文不改动既有实现，也不宣称未完成平台的透明代理、UDP、IPv6 或 ICMP 能力。

## 1. 文档定位与合并背景

按既定路线（**方案 3：分离 Rust 无头内核 + 原生移动端**），原计划将「阶段 2：解耦无头 Rust 内核与移动端底座」和「阶段 2.5：Windows / Linux 桌面透明虚拟网卡」拆成两段。结合当前代码结构（PagaLink `0.1.4`），这两阶段存在高度重叠的底层依赖：

- **同一套纯 Rust 数据面**：`crates/tun` 中的 [dns.rs](../crates/tun/src/dns.rs)、[split.rs](../crates/tun/src/split.rs) 和 [forward.rs](../crates/tun/src/forward.rs) 主体已是跨平台纯 Rust 逻辑，移动端与 Windows/Linux 桌面端都需要将其抽离为 `crates/tun-core`。
- **同一套全平台防回环出口层**：一旦 Windows 和 Linux 桌面端启用透明虚拟网卡，外层网关认证、刷新、节点与数据通道必须与 macOS / Android / iOS 一样严格绑定原物理出口。
- **同一套能力驱动控制面**：`apps/desktop` 中现存多处 `cfg!(target_os = "macos")` 判断，需要统一收敛为 `app-core` 输出的能力字段（`View.capabilities`），供桌面三端和移动端共同消费。

将阶段 2 与 2.5 合并设计，可以一次性定稳模块边界与接口契约，避免 `crates/tun`、`crates/transport` 与 `apps/desktop` 发生二次重构。

### 不可退化的核心红线

1. **先选 VPN，再由该 VPN 解析和连接**：同址双 VPN 隔离语义完全以 [route.rs](../crates/core/src/route.rs) 的 `decide_live` 和 [manager.rs](../crates/core/src/manager.rs) 为准，不得因同进程模式或虚拟网卡平台化而改变。
2. **受管域名临时地址仅运行期有效**：`198.19.0.0/16` 合成 IPv4 只用于还原域名与端口重新选路，禁止持久化或直接当成真实业务 IP 直连。
3. **防回环失败即停**：外层连接无法绑定原物理出口时必须失败停止，禁止回落为未绑定重试、公共 DNS 或改投其他 VPN。
4. **特权组件最小化**：所有特权服务/helper 仅执行受控系统网络操作（建虚拟口、路由表、分域 DNS），不接触 VPN 登录材料，不参与业务选路，并保留调用方身份与签名校验。
5. **桌面进程隔离与插件独立升级**：桌面端继续默认使用 `pagalink-session-<插件标识>` 独立子进程和版本化 IPC 协商，不因移动端引入同进程模式而退化。
6. **UI 层零 `unsafe`**：[apps/desktop/src/main.rs](../apps/desktop/src/main.rs) 保持 `#![forbid(unsafe_code)]`，所有平台系统调用严格隔离在底层 `crates/tun-*`、`crates/underlay` 等 crate 中。
7. **协议业务边界不变**：VPN 业务通道支持边界与[开发约定](../AGENTS.md)保持一致，不得因虚拟网卡可接收其他系统流量而对外宣称通用 UDP、IPv6 或 ICMP 业务支持。

> **前置条件**：开始实施前，建议先将当前工作区并行的协议/日志在途变更（如 `adapters/mihomo`、连接日志与 `0.1.4` 更新）合入稳定基线，避免跨 crate 拆分时产生大面积合并冲突。

---

## 2. 目标架构总览

```text
                ┌──────────────────────────┐        ┌──────────────────────────┐
                │      apps/desktop        │        │  apps/android | apps/ios │
                │ GPUI 界面 / 托盘 / 自动更新 │        │ Kotlin/Compose | SwiftUI │
                └────────────┬─────────────┘        └────────────┬─────────────┘
                             │                                   │
                             │ Rust 直接调用                      │ UniFFI (crates/mobile-ffi)
                             ▼                                   ▼
                ┌──────────────────────────────────────────────────────────────┐
                │                   crates/app-core (无头控制面)                │
                │   Action/View 状态机 · 配置持久化 · 7天脱敏日志 · 遥测 · 冲突调度  │
                └──────────────────────────────┬───────────────────────────────┘
                                               │
            ┌──────────────────────────────────┴──────────────────────────────────┐
            ▼                                                                     ▼
┌───────────────────────────────────────────┐   ┌───────────────────────────────────────────────┐
│        crates/core + SessionLauncher      │   │      crates/tun-core (纯 Rust 数据面内核)       │
│  选路(decide_live) / 诊断 / 连接日志 / 会话 │   │  L3→L4(smoltcp) / 分域DNS / 198.19/16 / 档位   │
│  ├─ ProcessLauncher (桌面独立子进程, 默认)  │   │  MemoryProfile::{Desktop, MobileLowMem}       │
│  └─ InProcessLauncher (移动端同进程协程)    │   └───────────────────────┬───────────────────────┘
└────────────────────┬──────────────────────┘                           │
                     │                                                  │ PacketDevice + RoutePlan
                     ▼                                                  ▼
┌───────────────────────────────────────────┐   ┌───────────────────────────────────────────────┐
│   crates/transport + crates/underlay      │   │              平台薄适配层 (5 端)                │
│  全平台 Egress 防回环 · 会话内 DNS · Mux    │   │  ├─ crates/tun-macos   (utun + launchd helper)│
│  + crates/platform (Vault/Store/Network)  │   │  ├─ crates/tun-windows (Wintun + Win Service) │
└───────────────────────────────────────────┘   │  ├─ crates/tun-linux   (/dev/net/tun + helper)│
                                                │  └─ crates/tun-mobile  (Android fd / iOS Flow)│
                                                └───────────────────────────────────────────────┘
```

### Crate 职责与变更对照

| 模块路径 | 状态 | 职责与边界 |
| --- | --- | --- |
| `crates/app-core` | 新增 | 无头控制面：承接 `Action`/`View` 状态机、配置保存、路由冲突与诊断调度、按 VPN 7 天脱敏日志、终端回执、实时吞吐遥测及平台能力声明。 |
| `apps/desktop` | 瘦身 | 仅保留 GPUI 窗口、系统托盘、视觉检查与[自动更新](../apps/desktop/src/update)。通过 `app-core` 的命令队列与不可变快照驱动界面。 |
| [crates/core](../crates/core/src/manager.rs) | 演进 | 保留候选路由、冲突计算、授权预检、连接日志与诊断；引入 `SessionLauncher` trait 统一会话生命周期。 |
| [apps/session](../apps/session/src/lib.rs) | 演进 | 将 `serve(adapter)` 拆出纯 IO 入口 `serve_io(adapter, reader, writer, negotiate)`，供桌面独立子进程与移动端同进程模式复用同一套帧协议与撤权逻辑。 |
| `crates/tun-core` | 从 `crates/tun` 拆出 | 跨平台纯 Rust L3→L4 包转发、分域 DNS、`198.19.0.0/16` 映射、路由差集与健康降级策略，提供 `PacketDevice` 和 `MemoryProfile`。 |
| `crates/tun-macos` | 从 `crates/tun` 拆出 | 封装现有 macOS `utun`、[tunnel.c](../packaging/macos/tunnel.c) 与 `launchd` 组件安装/通信。 |
| `crates/tun-windows` | 新增 | 封装 Windows Wintun 虚拟口、受控 Windows Service（Named Pipe 控制）、IP Helper 分流路由与 NRPT 分域 DNS。 |
| `crates/tun-linux` | 新增 | 封装 `/dev/net/tun`、受控 systemd/polkit helper（`SCM_RIGHTS` 传 fd + Netlink 策略路由）与 `systemd-resolved` D-Bus 分域 DNS。 |
| `crates/tun-mobile` | 新增 | 桥接 Android `VpnService` TUN fd 与 iOS `NEPacketTunnelFlow` 批量包读写，向宿主输出 `RoutePlan`。 |
| [crates/transport](../crates/transport/src/egress.rs) | 演进 | 补齐 Windows 与 Linux 物理出口绑定及防污染域名解析，新增移动端 `SocketProtector` 回调槽位。 |
| [crates/underlay](../crates/underlay/src/lib.rs) | 演进 | 扩展 Windows（基于现有 [windows.rs](../crates/underlay/src/windows.rs)）和 Linux 的物理默认路由识别与原接口索引查询。 |
| [crates/platform](../crates/platform/src/lib.rs) | 演进 | 支持注入外部 `Arc<dyn Vault>`、外部数据目录与外部网络切换通知，统一桌面与移动端加密存储。 |
| `crates/mobile-ffi` | 新增 | UniFFI 强类型绑定层，自动生成 Kotlin 与 Swift API，供阶段 3（Android）和阶段 4（iOS）调用。 |
| [crates/contracts](../crates/contracts/src) | 保持轻量 | 继续保持独立于 UI、厂商协议实现与系统网络 API；仅按需新增与 IPC 版本解耦的共享能力结构体。 |

---

## 3. 五大核心模块详细设计

### 3.1 无头控制面：`crates/app-core`

将 [apps/desktop/src/backend.rs](../apps/desktop/src/backend.rs) 中与 GPUI 无关的编排逻辑整体迁出：

1. **迁出清单**：
   - [backend.rs](../apps/desktop/src/backend.rs)：`Action` 命令、不可变快照 `View`、多会话并发调度、自动连接、证书指纹与节点例外确认、路由冲突与诊断流程。
   - [backend/logs.rs](../apps/desktop/src/backend/logs.rs)：按 VPN 分目录、按 UTC 日滚动保留 7 天的脱敏日志。
   - [backend/terminal.rs](../apps/desktop/src/backend/terminal.rs) 与 [backend/clash.rs](../apps/desktop/src/backend/clash.rs)：终端回执与 Mihomo/Clash 策略状态同步。
   - [ui/telemetry.rs](../apps/desktop/src/ui/telemetry.rs)：纯数据实时上下行速率与曲线采样。
2. **保留在 `apps/desktop`**：
   - GPUI 视图、窗口生命周期、多显示器托盘与动态高度弹窗、以及桌面专属的 [update](../apps/desktop/src/update) 自动更新器。
3. **能力声明下沉（`View.capabilities`）**：
   - 将桌面 UI 与托盘中硬编码的 `cfg!(target_os = "macos")` 替换为 `View.capabilities`：
     - `supports_tunnel`：当前平台是否提供虚拟网卡实现（macOS / Windows / Linux / 移动端按组件状态启用）。
     - `supports_service_install`：是否需要手动安装/更新/卸载特权组件（桌面三端为 `true`，移动端为 `false`）。
     - `supports_socks`：是否提供回环统一 SOCKS5 CONNECT 入口（Windows / Linux 桌面保留为兼容选项，macOS 与移动端为 `false`）。
     - `supports_plugin_upgrade`：是否支持独立会话插件升级（桌面端 `true`，移动端 `false`）。
4. **事件驱动契约**：
   - 以「递增版本号 + 不可变 `View` 快照 + 有界增量事件（挑战、证书确认、状态变化、吞吐采样）」对外提供接口。桌面端维持现有局部重绘机制，移动端直接映射为 Kotlin `StateFlow` / Swift `AsyncStream`。

---

### 3.2 双模式会话启动器：`SessionLauncher`

避免维护桌面与移动端两套认证、刷新、撤权和流控状态机，直接复用 [apps/session/src/lib.rs](../apps/session/src/lib.rs)：

1. **抽象纯 IO 会话入口**：
   - 将 `apps/session/src/lib.rs` 中绑定真实 `stdin`/`stdout` 的 `serve(adapter)` 拆分为 `serve_io(adapter, reader, writer, negotiate)`，仅依赖 `AsyncRead + AsyncWrite + Unpin`。
   - 原 `serve` 退化为平台管道包装函数，保留现有 `NEGOTIATION_ENV` 与 [wire.rs](../crates/contracts/src/wire.rs) IPC 版本协商行为不变。
2. **在 [manager.rs](../crates/core/src/manager.rs) 定义 `SessionLauncher`**：
   - **`ProcessLauncher`（macOS / Windows / Linux 桌面默认）**：
     - 保持启动同目录 `pagalink-session-<插件标识>` 独立子进程的行为，保留进程崩溃隔离与独立插件升级能力。
   - **`InProcessLauncher`（Android / iOS 移动端使用）**：
     - 针对移动端沙盒禁止随意 `fork/exec` 的限制，使用 `tokio::io::duplex` 内存双工管道在同进程内启动独立 `JoinHandle` 运行 `serve_io(adapter, ...)`。
     - 严格保留相同的 `SessionId { profile, generation, boot }` 换代、`refresh_epoch` 丢弃迟到响应、取消回收与撤权停流语义。
     - 支持按协议 Cargo feature 裁剪编译（移动端可按发布策略或内存评估控制接入协议集合）。

> **说明**：同进程模式不提供操作系统级进程崩溃隔离，但通过独立的 `JoinHandle`、会话 ID 隔离与通道取消回收，保证逻辑层会话互不串台；同时仍不得将子进程或协程当作安全沙盒替代协议审计。

---

### 3.3 纯 Rust 数据面：`crates/tun-core` 与 5 端薄驱动层

当前 [crates/tun/src](../crates/tun/src) 中与系统绑定的代码主要集中在 `macos.rs` 与 `service.rs`，而 [dns.rs](../crates/tun/src/dns.rs)（605 行）、[split.rs](../crates/tun/src/split.rs)（570 行）和 [forward.rs](../crates/tun/src/forward.rs)（1053 行）主体已是纯 Rust。拆分后保持核心逻辑单一来源。

#### A. `crates/tun-core` 核心接口

1. **`PacketDevice`（L3 裸 IP 包读写抽象）**：
   - 收发无平台头的裸 IPv4 / IPv6 数据包；平台头封装由驱动层负责（如 macOS `utun` 4 字节地址族头）。
   - 设计批量读写 API（`read_batch` / `write_batch`），降低高吞吐场景下的上下文切换与 iOS `NEPacketTunnelFlow` 跨 FFI 调用开销。
2. **`MemoryProfile`（并发与内存档位）**：
   - 将 [forward.rs](../crates/tun/src/forward.rs) 中硬编码的 `MAX_TCP = 512`、`MAX_UDP = 512` 及 `netstack_smoltcp` 缓冲尺寸参数化为档位配置：

   | 参数 | `MemoryProfile::Desktop` | `MemoryProfile::MobileLowMem`（面向 iOS 50 MB 红线） |
   | --- | --- | --- |
   | `max_tcp_flows` | 512 | 96–128 |
   | `max_udp_flows` | 512 | 64–96 |
   | `smoltcp` TCP 收发缓冲 / 窗口 | 沿用现有配置 | 64–128 KiB |
   | 虚拟域名映射表 / DNS 缓存 | 沿用现有上限 | 严格有界 + LRU 淘汰 |
   | 并发日志 / 挑战图片缓存 | 常规上限 | 严格限长并及时释放 |
   | 目标峰值 RSS（2 路 VPN 并发） | 桌面常规 | **< 35 MB**（为 iOS 50 MB 留足余量） |

3. **统一 `RoutePlan` 与健康降级策略**：
   - 复用 [split.rs](../crates/tun/src/split.rs) 的半开区间差集算法，自动扣除 `0.0.0.0/8`、`127.0.0.0/8`、`169.254.0.0/16`、`198.19.0.0/16`、组播保留段、物理网关、原始上游 DNS 及必要的物理局域网前缀。
   - 所有平台共享一致的接管与降级行为：
     - 默认 **「仅 VPN 流量」**；仅在用户显式启用时切换 **「全部流量」**。
     - 「全部流量」健康检查失败时自动回退至「仅 VPN 流量」；基础分流或分域 DNS 检查失败时立即停止接管并清理临时配置。

#### B. 5 端薄系统驱动层对照

| 平台 crate | 虚拟网卡机制 | 系统路由与分域 DNS | 权限最小化与校验 |
| --- | --- | --- | --- |
| **`crates/tun-macos`**（已有迁移） | `utun`（经 Unix socket 传 fd） | `launchd` 组件 [tunnel.c](../packaging/macos/tunnel.c) 配路由 + `/etc/resolver` / SystemConfiguration 分域 DNS | 保留现有 CodeDirectory 哈希与调用方 PID/UID 校验，用户手动安装/更新/卸载 |
| **`crates/tun-windows`**（新增） | **Wintun** 用户态 L3 Ring Buffer | 受控 Windows Service（仅经 Named Pipe 接收最小指令集）：创建/销毁 Wintun 适配器、IP Helper API（`CreateIpForwardEntry2` / `DeleteIpForwardEntry2`）写分流路由、注册表 **NRPT** 写分域 DNS（`.corp.test → 198.19.0.2`） | 命名管道校验调用方进程路径、Authenticode 签名与当前交互用户 SID；独立服务不接触凭据、不决定业务归属；支持用户手动安装/更新/卸载 |
| **`crates/tun-linux`**（新增） | `/dev/net/tun`（`IFF_TUN \| IFF_NO_PI`，经 Unix socket `SCM_RIGHTS` 传回普通权限进程） | 受控 systemd / polkit helper：Netlink 配置接口 IP 与独立策略路由表/规则；优先经 D-Bus 配置 `systemd-resolved`（`SetLinkDomains` + `~domain` 仅路由域名） | Unix socket `SO_PEERCRED` 校验 UID 与可执行文件路径；控制连接断开、停用或异常退出时自动回收 `tun`、路由规则与 DNS 设置 |
| **`crates/tun-mobile`**（Android） | `VpnService.Builder.establish()` 返回的 TUN fd | `tun-core` 输出 `RoutePlan`（`includedRoutes`、`excludedRoutes`、DNS 域名与 `198.19.0.2`），由 Kotlin 配置 `VpnService.Builder` | 无需 root；遵循系统 VPN 授权弹窗 |
| **`crates/tun-mobile`**（iOS） | `NEPacketTunnelFlow` 批量包读写 | `tun-core` 输出 `RoutePlan`，由 Swift 应用 `NEPacketTunnelNetworkSettings`（`IPv4Settings` + `NEDNSSettings.matchDomains`） | 运行在 `PacketTunnelExtension` 沙盒内，强制 `MobileLowMem` |

---

### 3.4 全平台防回环与宿主抽象

#### A. `EgressPolicy` / `SocketProtector`（[crates/transport/src/egress.rs](../crates/transport/src/egress.rs) + [crates/underlay](../crates/underlay/src/lib.rs)）

桌面端三端与移动端均启用透明虚拟网卡后，所有外层网关请求、刷新、接入节点连接和数据通道必须走原物理出口：

| 平台 | 物理默认出口识别 | 外层 Socket 绑定方式 | 避免分域 DNS 污染方式 |
| --- | --- | --- | --- |
| **macOS**（已有） | 解析默认路由并排除自身 `utun`（短 TTL 缓存） | `IP_BOUND_IF` / `IPV6_BOUND_IF` | `scutil --dns` 还原原始解析器，仅针对命中 `198.19.0.0/16` 的外层节点 |
| **Windows**（补齐） | 复用 [windows.rs](../crates/underlay/src/windows.rs) 的 `physical_index()`（`GetIfEntry2` 排除虚拟/隧道/PPP/回环），配合 `GetBestRoute2` / `GetIpForwardTable2` 排除自身 Wintun | `socket2` 的 `IP_UNICAST_IF` / `IPV6_UNICAST_IF`（**普通权限进程可用，无需管理员**） | 复用已实现的 `resolve_on()`（`DnsQueryEx` 限定物理接口索引并带 `DNS_QUERY_BYPASS_CACHE`） |
| **Linux**（补齐） | Netlink 读取排除自身 `tun` 后的物理默认路由与物理出口 IP / 接口索引 | **源 IP 绑定 + 高优先级策略路由表**：helper 配置 `ip rule add from <phys_ip> lookup <orig_table>`；普通权限会话子进程只需 `bind(<phys_ip>:0)`，**无需 `CAP_NET_ADMIN` 或 `SO_BINDTODEVICE`** | 命中 `198.19.0.0/16` 时经物理出口直连记录的原始上游 DNS 解析（禁止回落公共 DNS） |
| **Android** | 系统 `ConnectivityManager.NetworkCallback` 维护活跃物理网络与局域网前缀 | 注册 `SocketProtector` 回调执行 `VpnService.protect(fd)`，并叠加 `addDisallowedApplication(packageName)` 双重保险 | 自身包名被排除在 VPN 外，系统原生解析走物理网络 |
| **iOS** | 扩展宿主监听 `NWPathMonitor` 物理路径变化并同步 | `IP_BOUND_IF` / `IPV6_BOUND_IF` 绑定物理接口（配合 `NetworkExtension` 物理出口策略） | 外层连接与物理路径绑定，避免进入 `PacketTunnel` 路由 |

> **统一失败语义**：当虚拟网卡处于活动状态且无法定位可用物理出口时，直接返回网络不可达错误中止该次外层连接；网络切换或休眠唤醒后先清理旧路由缓存并复核会话，再恢复放行。

#### B. `PlatformHost`（[crates/platform](../crates/platform/src/lib.rs)）

- [vault.rs](../crates/platform/src/vault.rs) 已定义 `pub trait Vault: Send + Sync`。本阶段扩展 [store.rs](../crates/platform/src/store.rs) 的初始化入口，支持注入：
  1. 外部 `Arc<dyn Vault>`：桌面继续使用 `SystemVault`（macOS 钥匙串主密钥加密 / Windows 凭据管理器 / Linux Secret Service）；Android 注入 `AndroidKeyStore`；iOS 注入共享 `Keychain Access Group`。
  2. 外部 `data_dir`：支持 Android `filesDir` 与 iOS **App Group** 共享容器（SQLite WAL 模式，写操作单点序列化）。
  3. 外部 `NetworkEvent` 通道：接收宿主网络切换、休眠/唤醒与物理局域网前缀变化事件。
- 各端共享同一套 AES-256-GCM 分项密文格式与凭据引用撤销保护（更换身份、删除项目或清除凭据时阻止迟到刷新写回）。

---

### 3.5 移动端桥接层：`crates/mobile-ffi`（UniFFI）

基于 `crates/app-core` + `InProcessLauncher` + `crates/tun-core(MobileLowMem)` + `crates/tun-mobile` 暴露强类型 UniFFI 接口，生成 Kotlin 与 Swift 绑定：

- **生命周期与宿主回调**：初始化（注入 `data_dir`、`Vault`、`SocketProtector`、`TunCallbacks`）、启停虚拟网卡、切换「仅 VPN / 全部流量」、推送网络变化与休眠/唤醒信号。
- **配置与认证交互**：配置 CRUD 与排序、网关证书指纹确认与节点校验策略、aTrust 认证域选择、文字/点选验证码（精确原图像素坐标）、短信发送确认、aTrust 终端绑定与名额替换。
- **路由、诊断与观测**：在线路由与冲突列表、保存/清除首选 VPN、只读路径检查、目标 TCP 验证、实时吞吐遥测与分 VPN 脱敏报告导出。
- **隐私红线**：账号密码、一次性验证码、Cookie 与令牌仅作为单次命令入参传递，严禁出现在状态快照、事件流或日志回调中。

---

## 4. Windows / Linux 桌面透明虚拟网卡交互与兼容策略

复用 [service.rs](../crates/tun/src/service.rs) 中现有的 `ServiceState` / `ServiceAction` 状态机和桌面端现有视觉组件：

1. **手动组件生命周期**：Windows 与 Linux 的虚拟网卡组件均由用户手动点击「安装组件 / 更新组件 / 卸载组件」，禁止在连接失败或启动时静默弹提权框。
2. **默认安全与兼容保留**：
   - 虚拟网卡未安装或停用时，Windows 与 Linux 桌面端完全保留现有默认关闭、仅回环、随机密码认证的统一 SOCKS5 CONNECT 入口（`28080` 起避让占用）和手动固定 TCP 映射。
   - 组件就绪并启用虚拟网卡后，顶部右卡直接复用现有 `tunnel_card()`（「仅 VPN 流量 / 全部流量」切换 + 停用开关），托盘弹窗同步展示虚拟网卡控制条；SOCKS5 入口保留为兼容可选项。
3. **跨平台打包与分发**：
   - Windows 将受控服务程序与签名驱动纳入安装与校验流程，保持无管理员启动主程序；
   - Linux 打包 helper、polkit 策略及 systemd unit 文件，支持标准发行版按需安装与干净卸载。

---

## 5. 工程风险、安全与合规清单

| 风险项 | 应对策略 |
| --- | --- |
| **Wintun 许可证与 `AGPL-3.0-only` 兼容性** | 引入预编译签名 `wintun.dll` 及任何 Rust 绑定库前，按 [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md) 逐项核对许可证条款、源码提供义务与签名驱动分发条件；确认合规后再合并依赖。 |
| **Windows NRPT 注册表残留导致断网** | 所有 PagaLink 写入的 NRPT 规则均带唯一 GUID 前缀标记。Windows Service 在控制管道断开、正常停机、以及**下次启动时**自动扫描并清理孤立的同前缀规则，同时调用 `DnsFlushResolverCache`。 |
| **Linux 发行版 DNS 体系碎片化** | 首版完整支持 **`systemd-resolved`（D-Bus 分域 DNS）**；检测到非 `systemd-resolved` 环境（如纯 `resolv.conf` 或不支持按域路由的配置）时，明确提示原因并回退至本机 SOCKS5，**绝不覆写全局 `/etc/resolv.conf`**。 |
| **Linux 策略路由与双栈 IPv6 泄漏** | 源 IP 策略路由规则同时检查 IPv4 与 IPv6 出口状态；若存在 IPv6 但当前无法建立安全分流或防回环保护，按「仅 VPN / 全部流量」健康检查策略降级或停用，并明确提示用户。 |
| **iOS 50 MB 扩展内存硬红线** | 通过 `MemoryProfile::MobileLowMem` 限制并发流、收发窗口与缓存；必要时针对高内存协议适配器（如用户态 mesh 协议）提供独立 feature 裁剪或惰性初始化方案，并在 `2C` 阶段先用本地压测验证峰值 RSS `< 35 MB`。 |
| **桌面 `apps/desktop` 零 `unsafe`** | 新增的 Windows / Linux 系统调用全部沉入 `crates/tun-windows`、`crates/tun-linux`、`crates/underlay`，CI 维持 `apps/desktop` `#![forbid(unsafe_code)]` 检查。 |
| **IPC 协议与插件独立升级兼容** | `ProcessLauncher` 与 `InProcessLauncher` 共享同一套 `serve_io` 与 [wire.rs](../crates/contracts/src/wire.rs) 协商逻辑；若演进过程中涉及不兼容帧变更，同步递增 `VERSION` 并更新兼容性测试。 |

---

## 6. 分步实施路线图与验收门槛

建议将合并后的阶段 2 拆分为 **6 个可独立合入与验证的子里程碑**，每一步都保持桌面端零退化：

| 子步骤 | 核心工作 | 依赖 | 验收门槛 |
| --- | --- | --- | --- |
| **2A** | 抽离 `crates/app-core` + 完善 `PlatformHost`（可注入 `Vault` / `data_dir` / 网络事件）+ 增加 `View.capabilities` | 基线合入 | `cargo fmt --all -- --check`、`cargo clippy --locked --workspace --all-targets -- -D warnings`、`cargo test --locked --workspace` 全绿；桌面端启用 `visual-check` 检查 `--render-check` 与 `--render-check --small` 画面无回归。 |
| **2B** | 拆分 `apps/session` 的 `serve_io`；在 `crates/core` 抽象 `SessionLauncher`（`ProcessLauncher` + `InProcessLauncher`） | 2A | `cargo test --locked -p pagalink-session --test isolation`（含 T04 双轮 400 次同址回显）、`gateway_login`、`plugins`、`protocols` 全过；新增 `InProcessLauncher` 回环双 VPN 同址隔离与撤权回归测试通过。 |
| **2C** | 拆分 `crates/tun-core`（含 `PacketDevice`、`MemoryProfile::{Desktop, MobileLowMem}`）与 `crates/tun-macos` | 2B | macOS `utun` 现有全部单测与 `python3 scripts/check-macos-service.py` 通过；`MobileLowMem` 档位回环并发压测峰值 RSS `< 35 MB`。 |
| **2D** | 补齐全平台防回环：`egress` 接入 Windows（`IP_UNICAST_IF` + `DnsQueryEx`）、Linux（源 IP 策略路由）及移动端 `SocketProtector` 槽位 | 2C | 三端单测与物理出口筛选回归全过；验证无物理出口时直接失败不回落、不误绑虚拟网卡。 |
| **2E** | 落地 `crates/tun-windows`（Wintun + Service + NRPT）与 `crates/tun-linux`（`/dev/net/tun` + helper + `systemd-resolved`），桌面 UI 接入能力开关（建议**先 Windows 后 Linux** 两个 PR 独立落地） | 2D | 六平台 CI 全绿；Windows 与 Linux 实机分别完成组件安装/更新/卸载、「仅 VPN / 全部流量」接管、全流量失败回退、同址双 VPN 分流、防回环、断连与异常退出后路由/DNS 自动恢复验收。 |
| **2F** | 构建 `crates/tun-mobile` + `crates/mobile-ffi`（UniFFI），产出 Kotlin 与 Swift 绑定及示例冒烟工程 | 2C、2D（可与 2E 并行） | `cargo-ndk`（`aarch64-linux-android`）与 `aarch64-apple-ios` / `aarch64-apple-ios-sim` 交叉编译通过；UniFFI 集成测试跑通配置、认证挑战、路由冲突与脱敏报告导出。 |

> **并行度提示**：完成 `2D` 后，桌面透明虚拟网卡（`2E`）与移动端桥接层（`2F`）彼此解耦，可以串行优先或并行推进。若移动端上线更紧迫，也可以在 `2D` 后先完成 `2F` 进入阶段 3（Android），同时或稍后推进 `2E`。

---

## 7. 与后续阶段的衔接

- **阶段 3：Android 原生客户端（`apps/android`）**
  - 直接消费 `2F` 产出的 `crates/mobile-ffi` Kotlin 绑定与 `cargo-ndk` 动态库。
  - 在 `PagaVpnService : VpnService` 中注入 `AndroidKeyStore` 版 `Vault`、`filesDir`、`SocketProtector -> protect(fd)` 及 `TunCallbacks`（应用 `RoutePlan` 到 `VpnService.Builder`）。
- **阶段 4：iOS 原生客户端（`apps/ios`）**
  - 直接消费 `2F` 产出的 `PagaLinkCore.xcframework` 与 Swift 绑定。
  - 在 `PacketTunnelExtension`（`NEPacketTunnelProvider`）中以 `MemoryProfile::MobileLowMem` 启动 `AppCore`，注入共享 **Keychain Access Group** `Vault`、**App Group** `data_dir` 与 `NEPacketTunnelFlow` 批量包桥接，并在真机 Instruments 持续监控 50 MB 内存红线。
