# PagaLink 流量出口重构与 Clash 内核 Rust 化落地方案

> **文档状态**：设计方案（未实现）。仅面向桌面端（macOS / Windows / Linux），不包含移动端接入。当前已发布能力与验收边界仍以[实现说明](architecture.md)、[Clash(Mihomo) 订阅与分流](mihomo.md)、[插件架构与接入](plugins.md)和[本机验收记录](verification-log.md)为准。本文不改动既有实现，也不宣称未完成的 Rust 内核替换能力。

---

## 1. 背景、产品定位、范围边界与核心红线

### 1.1 为什么要把 Clash 从 VPN 连接矩阵剥离

当前实现把 `Protocol::Mihomo` 与企业 VPN（aTrust、EasyConnect、FortiClient、AnyConnect、Tailscale、PagaGateway）并列放在「VPN 连接矩阵」中，带来了五个结构性问题：

1. **伪网关路由与冲突噪音**：为了在「仅 VPN 流量」模式下让部分流量进入 Mihomo，[adapters/mihomo/src/lib.rs](../adapters/mihomo/src/lib.rs) 与 [capture.go](../adapters/mihomo/core/capture.go) 必须从订阅中拆出最多 8,192 条域名/网段上报为主程序路由；但 `GEOIP`、`DOMAIN-KEYWORD`、`SUB-RULE`、`MATCH` 仍无法表达，同时这些提示路由会与企业 VPN 在 [backend.rs](../crates/app-core/src/backend.rs) 的冲突表中产生大量无意义重叠。
2. **多开冲突**：同时启用多个带 `MATCH` 的订阅时，剩余流量会触发 `RouteAmbiguous`，而实际诉求是「保存多个订阅，同一时刻只激活一个」。
3. **规则随订阅绑定**：旧的 `RuleKind::ClashGroup` 强绑定特定订阅的 `source` UUID，切换订阅后个人分流规则难以复用。
4. **矩阵语义与批量操作失真**：`连接全部 / 全部断开`、拖拽排序、`在线 VPN` 计数以及「添加 VPN」均将多个 Clash 订阅与企业 VPN 混在一起。
5. **虚拟网卡模式心智割裂**：开启 Clash 后若忘记去虚拟网卡卡片切到「全部流量」，大量规则不会生效。

将 Clash 升级为独立的 **「流量出口」**（多订阅单活、放在概览顶部与虚拟网卡并排、带跨订阅持久化的出口路由规则），并在此基础上规划桌面端 **Clash 内核 Rust 化**，可以彻底理顺上述职责边界。

### 1.2 范围与非目标

- **目标平台**：macOS（Apple Silicon）、Windows（x64）、Linux（x64）桌面端。
- **不接入移动端**：Android / iOS 以及 `crates/mobile-ffi` 保持现状，不引入流量出口插件或 Rust Clash 内核。P0 阶段改动共享 crate（`crates/contracts`、`crates/core`、`crates/tun-core`、`crates/app-core`）时，仅需保证移动端工作区与既有测试编译通过、行为不退化。
- **PagaShell 维持默认**：[crates/pagashell/src/lib.rs](../crates/pagashell/src/lib.rs) 继续复用统一选路，不做额外特殊逻辑处理。

### 1.3 不可退化的核心红线

1. **企业 VPN 绝对优先**：只要目标归属任何企业 VPN（含在线授权、显式绑定、固定 TCP 映射、刷新中保护 `reserved`、离线显式/已确认归属、单协议 ACL 拦截以及 Tailscale 物理局域网例外），无论该 VPN 离线、拒绝或拨号失败，**绝不兜底改投流量出口**。
2. **选定出口后失败即停**：流量落入流量出口后，策略拒绝（`REJECT` / `REJECT-DROP`）、自定义分组缺映射（`ClashGroupMissing`）、节点不可用或解析失败时直接终止，绝不回退到公网直连或其他 VPN。
3. **虚拟网卡开关完全归用户掌控**：组件安装、更新、卸载与网卡启停均由用户手动操作；流量出口**绝不自动开启/关闭网卡，绝不自动申请提权安装**。出口活跃期间仅将运行态有效范围提升为「全部流量」，停用后自动恢复用户原偏好。
4. **进程隔离与物理出口防回环**：桌面端继续让出口运行在普通权限的独立插件进程 `pagalink-session-mihomo` 中；外层订阅拉取、节点连接、QUIC/UDP、DNS 解析和远程资源下载全部走 `pagalink_transport::egress` 物理原出口（保留 `PHYSICAL_EGRESS` 校验与旧插件互斥规则）。
5. **跨订阅出口规则持久不变**：用户的出口路由规则与自定义出口分组不绑定订阅 UUID，切换不同订阅时规则表保持不变；未映射的自定义分组按安全红线明确拒绝并标黄提示。
6. **内核无关薄契约**：第一部分（P0）即把出口路由规则匹配收口在 Rust 主进程，使第二部分（P1）替换 Rust 内核时无需重写主程序、数据库、UI 或出口规则。

---

## 2. 总体流量分层模型与双轨分期路线图

### 2.1 流量分层模型

```text
系统流量（虚拟网卡全流量 / Win·Linux 回环 SOCKS5h / PagaShell）
  │
  ├─ 1. 企业 VPN 矩阵（第一优先级 · 多线并发）
  │     aTrust / EasyConnect / FortiClient / AnyConnect / Tailscale / PagaGateway
  │     在线授权 / 显式绑定 / 固定 TCP 映射 / 刷新中保护 / 离线归属 / 单协议 ACL / LAN 例外
  │     ※ 只要归属企业 VPN，离线、拒绝或失败绝不兜底落入流量出口
  │
  ├─ 2. 流量出口（第二优先级 · 多订阅单活 · 置于顶部控制区虚拟网卡旁）
  │     ├─ 规则模式（Rule）：
  │     │    ├─ 2a. 本地出口路由规则（跨订阅持久化，从上到下优先，Rust 主进程匹配）
  │     │    └─ 2b. 当前订阅内置规则（rules / sub-rules / rule-providers / MATCH）
  │     ├─ 全局模式（Global）：走当前订阅 GLOBAL
  │     └─ 直连模式（Direct）：走物理原出口
  │
  └─ 3. 物理原出口（流量出口未开启时）
```

> **关键收益**：取消 Mihomo 上报 8,192 条 `capture` 伪网关路由后，路由诊断（离线预判 + `recent_clash`）与「日志」页仍完整保留每条连接的去向、命中规则、策略组路径及最终出口节点（基于主进程 `EgressHit` 与实际拨号返回的 `ClashTrace`）。

### 2.2 双轨分期总览

| 阶段 | 范围 | 核心交付物 | 依赖关系 |
| --- | --- | --- | --- |
| **Stage 1** | `crates/contracts` | 协议角色分离、跨订阅出口分组与有序规则模型、IPC 32 覆写指令 | 无 |
| **Stage 2** | `crates/platform` | SQLite Schema v17 迁移（迁移旧 `ClashGroup`、清理旧首选、直接移除旧 Mihomo 固定映射） | Stage 1 |
| **Stage 3** | `crates/core` / `tun-core` / `app-core` / `adapters/mihomo` | 两阶段选路、取消 8,192 条 `capture` 上报、单活互斥、网卡范围解耦、诊断与日志增强 | Stage 1–2 |
| **Stage 4** | `apps/desktop` | 顶部三卡控制区（实时吞吐 / 虚拟网卡 / 流量出口）、精简矩阵标题行、二级管理页、统一路由第 4 标签「出口规则」、托盘快捷条 | Stage 3 |
| **Stage 5** | 测试与文档（P0 收口） | 跨进程隔离/协议回归、UI 窄窗渲染自检、文档同步 | Stage 4 |
| **Stage 6** | 桌面端 Rust 内核 PoC 与选型闸门 | 纯 Rust `ClashCore` Trait 抽象；对 `clash-rs` / `meow-rs` 执行 6 项桌面硬指标 PoC | 可与 Stage 4–5 并行 |
| **Stage 7** | Rust 引擎适配与双后端对拍 | `adapters/mihomo` 实现 `backend-rust`，与 Go 后端同题回归与真实订阅实机验收 | Stage 3 + Stage 6 |
| **Stage 8** | 去 Go 化与桌面打包清理 | 默认切至 Rust 引擎、移除 Go/CGO/MinGW 构建链、更新 CI 与许可清单、校验桌面包 | Stage 7 |

---

## 3. 第一部分（P0）：流量出口与跨订阅出口路由规则

### Stage 1：共享契约、数据模型与 IPC 32（`crates/contracts`）

#### 1.1 协议角色分离

涉及文件：[model.rs](../crates/contracts/src/model.rs)、[plugin.rs](../crates/contracts/src/plugin.rs)。

- 保留 `Protocol::Mihomo` 原有序列化值不变，零破坏兼容既有数据。
- 新增角色辅助方法与常量：
  - `Protocol::is_egress(self) -> bool`（当前匹配 `Protocol::Mihomo`）；
  - `Protocol::is_matrix_vpn(self) -> bool`（`!self.is_demo() && !self.is_egress()`）；
  - `Protocol::MATRIX_SUPPORTED`：仅含 6 种企业 VPN（供「添加 VPN」、概览矩阵和 KPI 统计使用）；
  - `Protocol::SUPPORTED`：仍保留全部 7 种生产插件（供「插件管理」读取本机版本与 IPC 协商范围）。
- 调整 `PluginSpec::accepts_route`：出口插件不再接收传统企业手动路由或固定 TCP 映射路由。

#### 1.2 跨订阅出口路由模型

在 [model.rs](../crates/contracts/src/model.rs) 的 `Settings` 中新增跨订阅持久化的 `EgressConfig`：

```rust
pub struct EgressConfig {
    /// 当前选中 / 上次启用的出口订阅 ID（须在 profiles 中存在且为出口协议）
    pub selected: Option<Uuid>,
    /// 用户自定义抽象出口分组（如 "AI"、"海外开发"、"流媒体"），上限建议 64 个
    pub groups: Vec<EgressGroup>,
    /// 有序出口路由规则表（从上到下优先匹配），上限建议 2048 条
    pub rules: Vec<EgressRule>,
    /// 各出口订阅独立保存的策略组映射（key 为订阅 profile UUID）
    pub subscriptions: HashMap<Uuid, EgressSubscriptionPolicy>,
}

pub struct EgressGroup {
    pub id: Uuid,
    pub name: String, // 非空、唯一、有长度上限、无控制字符
}

pub enum EgressMatcher {
    Exact(String),        // 精确域名
    Subdomains(String),   // *.example.com（仅子域）
    Keyword(String),      // 域名关键词（规范化小写、无空白/控制字符）
    Network(Ipv4Net),     // IPv4 单地址或 CIDR
    Network6(Ipv6Net),    // IPv6 单地址或 CIDR
}

pub enum EgressAction {
    Direct,               // 直连（物理原出口）
    Reject,               // 拒绝
    RejectDrop,           // 静默丢弃
    DefaultProxy,         // 当前订阅的「默认代理组」
    Group(Uuid),          // 自定义出口分组（由当前订阅映射到实际策略组名）
}

pub struct EgressRule {
    pub id: Uuid,
    pub enabled: bool,
    pub matcher: EgressMatcher,
    pub port: Option<u16>,
    pub transport: Option<Transport>, // None 表示 TCP 与 UDP 均匹配
    pub action: EgressAction,
}

pub struct EgressSubscriptionPolicy {
    /// 默认代理组名（None 时自动选择订阅首个 select 组或 GLOBAL）
    pub default_proxy_group: Option<String>,
    /// 自定义出口分组 ID -> 当前订阅的实际策略组名（支持手选组与自动组）
    pub group_map: BTreeMap<Uuid, String>,
}
```

#### 1.3 IPC 32 轻量化扩展

涉及文件：[wire.rs](../crates/contracts/src/wire.rs)、[negotiation.rs](../crates/contracts/src/wire/negotiation.rs)、[clash.rs](../crates/contracts/src/wire/clash.rs)。

- 将 `wire::VERSION` 从 `31` 升至 `32`，全部 6 种企业 VPN 插件保持 IPC 20–31 向后兼容。
- 仅在 `IpcOffer::MIHOMO` 上新增可选能力位 `CLASH_EGRESS = 1 << 7`。
- 新增拨号覆写结构 `ClashOverride`（承载单次连接经主进程出口规则计算出的明确动作，不含敏感目标信息或凭据）：
  - `Direct`
  - `Reject`
  - `RejectDrop`
  - `Group(String)`（目标策略组名，支持 `GLOBAL`、手选 `select` 组与自动组）
  - 附带规则展示序号 `rule_index: u32` 与简洁标签，便于插件直接写入 `ClashTrace`。
- **降级保护**：若主程序连接的是仅支持 IPC ≤ 31 的旧 `pagalink-session-mihomo` 插件，且新连接命中了需要 `CLASH_EGRESS` 的出口规则覆写，直接返回 `Fault::PluginVersion` 并提示升级插件，严禁静默忽略规则放行。

---

### Stage 2：SQLite 持久化与 Schema v17 迁移（`crates/platform`）

涉及文件：[store.rs](../crates/platform/src/store.rs)、[store/clash.rs](../crates/platform/src/store/clash.rs)。

#### 2.1 Schema 版本与存储表

- 新增 `const EGRESS_VERSION: i64 = 17;`（当前最高为 `WRAPPED_VERSION = 16`），继续保留旧版主程序拒开高版本数据库的守卫。
- 新增独立出口配置表/字段保存 `egress.selected`、`egress_groups`、`egress_rules` 和 `egress_mappings`，与 `profiles`、`entries`、`rules` 处于同一 SQLite 事务内原子提交。
- **原样保留** `clash_policies`、`clash_runtime` 加密缓存表与系统凭据库中的订阅链接引用，不改动现有加密信封格式。

#### 2.2 v16 → v17 原子迁移步骤

升级首次打开旧库时在单个事务内完成：

1. **保留存量订阅**：保留所有 `Protocol::Mihomo` 的 `Profile`、凭据引用与加密缓存；若存在订阅且 `egress.selected` 为空，默认初始化为列表中首个订阅。
2. **直接移除旧 Mihomo 固定 TCP 映射**：删除 `entries` 中所有 `EntryKind::Forward { profile, .. }` 且 `profile` 属于 `Protocol::Mihomo` 的记录。
3. **清理旧 Mihomo 冲突首选**：删除 `rules` 中所有 `RuleKind::Preferred` 且 `profile` 属于 `Protocol::Mihomo` 的记录（企业 VPN 永远优先，不再与出口产生首选冲突）。
4. **迁移旧 `RuleKind::ClashGroup` 绑定**：
   - 将旧的 `RuleKind::ClashGroup(group_key)` 按原有顺序转换为新的全局 `EgressRule`（动作指向新建的对应 `EgressGroup`）；
   - 若对应订阅的 `clash_policies` 缓存可读，按 `ClashGroupKey` 反查原组名并自动写入该订阅的 `group_map`；
   - 若本地缓存缺失或无法反查，仍保留迁移出的规则与占位分组名（如「已迁移分组 #N」），不填入猜测映射，由界面标黄提示用户补映射；
   - 迁移完成后移除原 `rules` 表中的 `RuleKind::ClashGroup` 行。
5. **级联清理校验**：删除出口订阅时同步删除其 `egress.subscriptions[id]` 并重新收敛 `egress.selected`；删除自定义 `EgressGroup` 时要求一并处理引用该分组的规则，杜绝悬空引用。

#### 2.3 存储测试要求

- 覆盖 v16 → v17 全量迁移（含多订阅、旧固定映射、旧 `Preferred`、可读与缺失缓存的旧 `ClashGroup`）。
- 覆盖迁移失败事务回滚、v17 库被旧逻辑拒绝打开、空配置平滑升级以及删除订阅/分组的联动清理。

---

### Stage 3：核心选路、TUN 解耦、控制面单活与插件薄桥接

#### 3.1 核心路由、诊断与日志（`crates/core`）

涉及文件：[route.rs](../crates/core/src/route.rs)、[manager.rs](../crates/core/src/manager.rs)、[manager/index.rs](../crates/core/src/manager/index.rs)、[connections.rs](../crates/core/src/connections.rs)。

- **校验收敛（`route.rs`）**：
  - `check_settings` 拒绝为出口协议配置 `EntryKind::Forward` 或企业侧 `Rule`；
  - 校验 `EgressConfig`（分组名非空唯一、匹配模式合法、规则引用分组存在、订阅映射仅指向存在的出口订阅）。
- **有序出口规则匹配器（`route.rs`）**：
  - 新增 `Router::match_egress(&self, subscription: Uuid, target: &Target, transport: Transport) -> Result<Option<EgressHit>>`；
  - 仅在 `enabled == true` 的规则中**严格从上到下遍历，首条命中即返回**；
  - `DefaultProxy` 解析当前订阅的 `default_proxy_group`（未指定时回退首个 `select` 组或 `GLOBAL`）；
  - `Group(group_id)` 查询当前订阅的 `group_map`；**若未映射，直接返回 `Err(Fault::ClashGroupMissing)`**，绝不静默直连。
- **两阶段选路简化（`manager.rs` & `manager/index.rs`）**：
  - `State::candidates()` 第一阶段仅遍历企业 VPN，跨会话索引 `index.rs` 不再承载动态 Clash 掩码；
  - 企业侧只要命中在线候选、处于刷新保护（`reserved`）、存在离线显式/已确认归属、单协议 ACL 拦截或 Tailscale 物理局域网例外（`skipped`），**立即返回，绝不落入流量出口**；
  - 仅当企业侧完全无归属且 `target.clash_destination()` 时，选中唯一处于 `Ready` 的出口会话。
- **规则热更新**：仅编辑 `egress.rules` 或 `egress.subscriptions` 映射时，不重启或重连出口进程，仅对出口会话既有流执行 `mux.retain(...)`，关闭命中动作发生变化的流。
- **无 `capture` 路由下完整保留诊断与日志**：
  - `Diagnosis` 新增 `egress_match`：离线「检查路径」明确给出「未命中企业 VPN → 流量出口（<订阅名>）」以及命中的手动出口规则编号、映射组名或未映射告警；同时继续返回 `recent_clash`（最近一次真实业务的完整 `ClashTrace`）；
  - `verify_path_for` 真实拨号验证完整返回 `ClashTrace`（含手动出口规则或订阅内置规则、子表、策略组链、最终节点/直连/拒绝）；
  - [connections.rs](../crates/core/src/connections.rs) 中的 `ConnectionRoute` 明确区分 `Egress { alias, rule_index }`，保证「日志」页清晰展示每条剩余流量跑向哪个订阅、规则、策略组和出口。

#### 3.2 虚拟网卡解耦（`crates/tun-core`）

涉及文件：[dns.rs](../crates/tun-core/src/dns.rs)、[driver.rs](../crates/tun-core/src/driver.rs)、[split.rs](../crates/tun-core/src/split.rs)、[forward.rs](../crates/tun-core/src/forward.rs)。

- `Policy` 明确区分用户持久化偏好 `user_all = settings.tunnel_all` 与运行态出口活跃标记 `clash`；实际全流量意图为 `effective_all = user_all || clash`。
- `Policy::new()` 跳过出口订阅的 `grants`，不再把 8,192 条提示路由写入系统分流表。
- 状态联动表：

| 当前网卡状态 | 开启流量出口时 | 关闭流量出口时 | 备注 |
| --- | --- | --- | --- |
| 组件未安装 / 需更新 | 不动网卡、不弹窗提权 | 恢复 `user_all` | 出口页提示需手动安装组件；Win/Linux 开 SOCKS5h 时仍可经本机代理分流 |
| 组件就绪，网卡「已停用」 | **不自动开网卡**，仅置运行态全流量意图 | 恢复 `user_all` | 轻提示「启用虚拟网卡后即可接管系统剩余流量」 |
| 网卡「已启用 · 仅 VPN」 | 平滑切为「全部流量」并安装根 DNS `.` | **不关闭网卡**，自动退回「仅 VPN」并撤回根 DNS `.` | 保留企业 VPN 分流路由与既有连接 |
| 网卡「已启用 · 全部流量」 | 保持全流量，追加根 DNS `.` 接管剩余流量 | **不关闭网卡**，保持全流量并将剩余流量还原为原出口直连 | 不篡改用户原本偏好 |
| 切全流量失败回退（`Status::Fallback`） | 保留既有保护回退，**绝不死循环重试** | 清除回退态并按 `user_all` 恢复 | 网卡卡片与出口区同步标黄告警，提供「重试全部流量」 |

#### 3.3 控制面单活互斥与冲突表净化（`crates/app-core`）

涉及文件：[backend.rs](../crates/app-core/src/backend.rs)。

- **严格单活互斥**：启动某出口订阅 B 时，若当前存在另一活跃出口订阅 A，先等待断开 A，同步更新 `egress.selected = Some(B)`，再启动 B（若 B 失败则停在离线态并报错，绝不双开）。
- **不碰网卡开关**：启停出口或切换订阅绝不改写 `settings.tunnel_enabled` 或 `settings.tunnel_all`。
- **净化冲突计算**：`View::update_conflicts` 仅收集企业 VPN 的 `live_policies`，彻底消除 Clash 带来的伪重叠。
- **View 辅助接口**：暴露 `matrix_profiles()`、`egress_profiles()`、`active_egress()`、`egress_locks_tunnel_mode()`，供 UI 与托盘一致消费。

#### 3.4 当前 Go Mihomo 插件薄桥接（`adapters/mihomo`）

涉及文件：[adapters/mihomo/src/lib.rs](../adapters/mihomo/src/lib.rs)、[adapters/mihomo/src/bridge.rs](../adapters/mihomo/src/bridge.rs)、[adapters/mihomo/core/policy.go](../adapters/mihomo/core/policy.go)、[adapters/mihomo/core/trace.go](../adapters/mihomo/core/trace.go)。

- `Policy::grants()` 返回空 `Grants`，停止上报 8,192 条 `capture` 路由。
- 实现 IPC 32 的 `ClashOverride` 传递。
- 扩展 `policy.go` 的 `routeBound`：除了现有的 `p.groups[*bound]` 外，支持显式覆写 `DIRECT`、`REJECT`、`REJECT-DROP`、`GLOBAL` 以及订阅内的自动策略组（`p.proxies[*bound]` 且类型为组）；同步修正 `ClashTrace` 生成逻辑，保证不二次 `Unwrap` 负载均衡器。
- 将 `adapters/mihomo/Cargo.toml` 插件版本升至 `0.2.0`（支持单独构建与混装验证）。

---

### Stage 4：桌面 UI 与托盘重构（`apps/desktop`）

#### 4.1 顶栏保持 6 项不变

涉及文件：[apps/desktop/src/ui/mod.rs](../apps/desktop/src/ui/mod.rs)。

- 顶栏胶囊导航维持原 6 项：`连接概览` | `统一路由` | `路由诊断` | `日志` | `插件管理` | `设置`。
- 新增二级管理页 `Page::Egress`（归属 `连接概览`，左上角 `← 返回连接概览`）以及出口规则编辑页 `Page::EgressRule(Option<Uuid>)`。
- 顶部 `+` 打开的「添加 VPN」页（[profiles.rs](../apps/desktop/src/ui/profiles.rs)）仅列出 6 种企业 VPN；新建固定 TCP 映射页仅允许选择企业 VPN。

#### 4.2 「连接概览」布局重排（`overview.rs` & `routes.rs`）

涉及文件：[overview.rs](../apps/desktop/src/ui/overview.rs)、[routes.rs](../apps/desktop/src/ui/routes.rs)。

```text
顶栏（保持 6 项不变）：[连接概览] [统一路由] [路由诊断] [日志] [插件管理] [设置]   [+]

── 连接概览 ──────────────────────────────────────────────────────────
┌──────────────┐ ┌───────────────────────────┐ ┌──────────────────────────┐
│   实时吞吐   │ │ 虚拟网卡（用户掌控启停）  │ │ 流量出口  ●已接管    │
│ （含出口流量）│ │ [仅VPN流量(锁定)|全部流量]│ │ [订阅 ▾] [+]  [启用/停用]│
└──────────────┘ └───────────────────────────┘ │ [规则|全局|直连]  管理 → │
                                               └──────────────────────────┘
┌──────────────────┐ ┌──────────────────┐ ┌──────────────┐ ┌──────────────┐
│  在线企业 VPN    │ │    企业路由      │ │   活动连接   │ │   累计流量   │
└──────────────────┘ └──────────────────┘ └──────────────┘ └──────────────┘
VPN 连接矩阵  0/6   查看路由                   [+ 添加 VPN]  [▷ 连接全部]
┌───────────────┐ ┌───────────────┐ ┌───────────────┐
│ [aTrust]      │ │ [EasyConnect] │ │ [Tailscale]   │   （固定 3 列）
└───────────────┘ └───────────────┘ └───────────────┘
```

- **顶部因果紧邻**：将原「通道分布」替换为「流量出口」卡片，紧挨「虚拟网卡」放置，移除底部通栏卡。启用出口时左侧虚拟网卡联动锁定为「全部流量」，视觉反馈集中且避免通栏空白。
- **保留四张关键指标卡**：在三卡控制区与 VPN 矩阵之间保留「在线企业 VPN」「企业路由」「活动连接」「累计流量」四张指标卡，矩阵标题行精简为在线数与「查看路由」入口，矩阵采用固定 3 列布局。
- **多订阅直接切换**：卡片内提供 `+` 添加订阅与切换器（订阅 ≤ 2 时胶囊直选，≥ 3 时折叠为下拉菜单且向下展开）；点击其他订阅自动触发单活切换。
- **未配置订阅时**：卡片保持与邻卡等高，展示「未配置」徽标、简短说明、`添加订阅` 与 `出口规则` 入口。
- **0 企业 VPN 空态兼容**：未添加企业 VPN 时，即使已添加出口订阅仍显示欢迎卡片（协议区不包含「添加出口订阅」按钮），顶部三卡片正常渲染。
- **隐藏出口卡片与 2:1 布局**：在「设置」中提供「显示流量出口」开关（默认开启，持久化于 `preferences.show_egress`）。关闭仅隐藏概览顶部卡片，不影响已启用的出口；隐藏后顶部仅展示「实时吞吐」与「虚拟网卡」，宽度比例为 **2:1**。
- **虚拟网卡卡片锁定提示**：当流量出口活跃时，「仅 VPN 流量」分段按钮置为锁定态，并附提示「关闭流量出口后自动恢复」。
- **矩阵语义纯粹**：`在线企业 VPN` 计数、拖拽排序和 `连接全部 / 全部断开` 仅统计与操作企业 VPN，`实时吞吐` 仍统计含活跃出口在内的总流量。

#### 4.3 二级管理页 `Page::Egress`（重构 [ui/clash.rs](../apps/desktop/src/ui/clash.rs)）

- **顶部常驻控制条**：当前订阅切换、启停开关、模式切换（`规则 / 全局 / 直连`）、手动更新订阅、网卡接管状态/回退提示。
- **3 个子页签**：
  1. **`订阅与策略组`**：多订阅列表（添加、编辑链接、拉取更新、删除、一键切换启用、配置该订阅的「默认代理组」与「自定义出口分组映射」）+ 当前订阅的 `select` 策略组节点选择与自动组详情（复用 [ui/clash/groups.rs](../apps/desktop/src/ui/clash/groups.rs)）。
  2. **`出口路由规则`**：顶部管理「自定义出口分组」，下方为跨订阅有序出口规则列表（支持上移/下移调序、启用/停用、增删改、搜索；每行实时展示在当前订阅下的映射落点，缺映射高亮标黄并提供一键补映射入口）。
  3. **`订阅内置规则`**：当前订阅自带规则的只读搜索与分页预览，明确标注优先级低于「出口路由规则」。

#### 4.4 联动入口完善

- **「统一路由」（[catalog.rs](../apps/desktop/src/ui/catalog.rs)）**：`在线路由`、`路由冲突`、`已存首选` 纯展示企业 VPN；新增第 4 个标签 **`出口规则`**，复用同一套跨订阅出口路由规则视图。
- **「路由诊断」&「日志」**：诊断页清晰区分「企业 VPN 归属」与「流量出口归属」，离线展示命中的出口规则编号与映射组落点，并继续呈现 `recent_clash` 与实测 `ClashTrace`；日志页清晰展示 `流量出口` 来源及完整 `ClashTrace`。
- **托盘弹出面板（[popover.rs](../apps/desktop/src/tray/popover.rs)）**：顶部虚拟网卡状态条下方增加紧凑一行 `流量出口`（开关 + 当前订阅 + 模式 + 跳转管理页），下方列表仅保留企业 VPN。
- **`⌘K` 命令面板（[palette.rs](../apps/desktop/src/ui/palette.rs)）**：增加「打开流量出口」「管理出口路由规则」「添加出口订阅」「切换出口订阅」快捷命令。

---

### Stage 5：P0 阶段验证与文档同步

按照 [AGENTS.md](../AGENTS.md) 规范执行以下检查：

1. **基础质量门禁**：
   ```sh
   cargo fmt --all -- --check
   cargo clippy --locked --workspace --all-targets -- -D warnings
   cargo test --locked --workspace
   ```
2. **跨进程隔离与协议回归**：
   - `cargo test --locked -p pagalink-session --test isolation`（新增：双企业 VPN 同址 + 出口在线不抢企业路由；企业离线显式归属不落入出口；出口单活切换不断开双企业长连接；T04 双登录顺序各 100 次共 400 次全绿）。
   - `cargo test --locked -p pagalink-session --test protocols`（覆盖 `mihomo` TCP/UDP、有序出口规则从上到下优先、`DIRECT`/`REJECT`/`REJECT-DROP`/`DefaultProxy`/自定义分组映射、缺映射返回 `ClashGroupMissing`、IPC ≤ 31 旧插件拒接新动作）。
   - `cargo test --locked -p pagalink-session --test gateway_login`。
   - SQLite v16 → v17 迁移、失败回滚、旧版本拒绝打开专项单测。
3. **UI 视觉自检**：
   - 启用 `pagalink-desktop/visual-check`，实图检查 `--render-check` 与 `--render-check --small`（重点核验：0 企业 VPN + 有出口订阅、多企业 VPN 滚动、顶部三卡等高与下拉菜单展开、网卡锁定提示、二级页 3 子页签、统一路由第 4 标签「出口规则」、托盘弹窗行高与对齐）。
4. **文档同步**：更新 [architecture.md](architecture.md)、[mihomo.md](mihomo.md)、[plugins.md](plugins.md)、[AGENTS.md](../AGENTS.md) 与 [verification-log.md](verification-log.md)（验收记录仅写实际执行的项目）。

---

## 4. 第二部分（P1）：桌面端 Mihomo 内核 Rust 化替换

> **演进目标（仅桌面端）**：去除 Go 1.25 / CGO / Windows LLVM-MinGW 构建链复杂度，缩小 `pagalink-session-mihomo` 二进制体积与常驻内存，消除 Rust Tokio 与 Go goroutine 之间的 C FFI 异步桥接与构建期 `dialer.go` 补丁，并简化许可合规维护（由 GPLv3 Go 内核转向 Apache-2.0 / MIT Rust 内核）。

> **核心策略**：通过 **Trait 抽象 → 量化 PoC 硬闸门 → 双后端同题对拍 → 切换清理** 分步推进，避免在未验证真实机场订阅兼容性与全链路防回环前盲目硬切。

### Stage 6：内核无关抽象与 Rust 候选内核 PoC（Go / No-Go 闸门）

#### 6.1 抽出内部引擎契约（`adapters/mihomo/src/engine.rs`）

将当前直接依赖 [bridge.rs](../adapters/mihomo/src/bridge.rs)（Go CGO）的调用点收敛为内核无关 Trait，使 [adapters/mihomo/src/lib.rs](../adapters/mihomo/src/lib.rs) 中的会话生命周期、刷新调度、缓存管理与 IPC 协议完全独立于具体内核实现：

```rust
#[async_trait]
pub trait ClashCore: Send + Sync {
    async fn load_subscription(
        &self,
        raw: &[u8],
        home: &Path,
        preview: bool,
        defaults: Option<&ClashDefaults>,
        underlay: Arc<dyn UnderlayDialer>,
    ) -> Result<CorePublication>;

    async fn load_cache(
        &self,
        archive: &[u8],
        home: &Path,
        defaults: Option<&ClashDefaults>,
        underlay: Arc<dyn UnderlayDialer>,
    ) -> Result<CorePublication>;

    async fn select(&self, choice: ClashChoice) -> Result<()>;

    async fn dial_tcp(
        &self,
        target: Target,
        override_action: Option<ClashOverride>,
    ) -> (Result<BoxedTcpStream>, Option<Box<ClashTrace>>);

    async fn dial_udp(
        &self,
        target: Target,
        override_action: Option<ClashOverride>,
    ) -> (Result<BoxedUdpSocket>, Option<Box<ClashTrace>>);
}
```

其中 `UnderlayDialer` 统一封装 `pagalink_transport::egress`（`bind_underlay`、拒绝 `198.19.0.0/16` 与物理网卡外层 DNS 解析）。

#### 6.2 候选引擎评估矩阵（`Watfaq/clash-rs` vs `meow-rs/meow-rs`）

在独立实验分支开展小范围 PoC，逐项验证以下 **6 项桌面硬门槛**：

| 序号 | 验收维度 | 硬性通过标准（Go / No-Go） | 评估重点 |
| --- | --- | --- | --- |
| **G1** | **纯出站库化与可裁剪性** | 可作为 Rust crate 静态编译进 `pagalink-session-mihomo`，彻底裁掉入站监听、TUN、Web API、`lwip`、本地脚本与文件路径读取 | 禁止订阅触发本机监听或读取任意本地文件 |
| **G2** | **全路径物理出口防回环** | TCP、UDP、QUIC（Hysteria2 / TUIC）、DNS、HTTP provider / geo 下载 **100% 经 `UnderlayDialer` 绑定物理出口** | **一票否决项**；在 macOS / Windows / Linux 全流量 TUN 下实测零回环 |
| **G3** | **桌面三端工具链净度** | 验证 macOS（arm64）、Windows（x64 MSVC）、Linux（x64）纯 Cargo 构建可行性与耗时 | 重点评估是否强依赖 `boring`（BoringSSL 的 C++ / CMake / libclang / Perl 工具链），能否使用 `rustls` / `aws-lc-rs` 控制复杂度 |
| **G4** | **真实机场订阅兼容率** | 覆盖主流节点（`ss` / `vmess` / `vless+vision+reality` / `trojan` / `hysteria2` / `tuic` / `anytls` / `socks5` / `http`）、YAML / Base64 / V2Ray URI、`rule-providers`（含 `.mrs`）、`proxy-providers`、`sub-rules`、`GEOIP,CN`、`GEOSITE` | 对不支持的老旧协议（如 `ssr` / `snell`）须返回清晰的结构化错误，不得静默跳过或崩溃 |
| **G5** | **追踪与离线缓存语义** | 可精确产出不二次 `Unwrap` 负载均衡器的 `ClashTrace`；支持将订阅 + 远程 provider + 地理库打包为离线可重放归档 | 复用内置 [china46.txt](../adapters/mihomo/core/geoip/china46.txt) 提供双栈 `GEOIP,CN` 离线查询 |
| **G6** | **桌面体积、启动与内存收益** | 单插件二进制体积、冷启动耗时与稳态 RSS 明显优于 Go 版 `pagalink-session-mihomo` | 在相同订阅和并发下载场景下与 Go 版同口径对比 |

> **选型产出**：PoC 结束输出实测对比记录，在 `Watfaq/clash-rs`（Apache-2.0）或 `meow-rs/meow-rs`（MIT）中确定主选；按 [AGENTS.md](../AGENTS.md) 要求以受控派生库形式放入 `third_party/<engine>`，保留上游原始许可、来源提交哈希与 `PAGALINK.md` 修改记录。

---

### Stage 7：Rust 引擎适配与双后端同题对拍

1. **互斥 Feature 双后端共存**：
   - 在 [adapters/mihomo/Cargo.toml](../adapters/mihomo/Cargo.toml) 提供互斥特性 `backend-go`（暂为默认）和 `backend-rust`；
   - 保持同一套 `Adapter` / `Tunnel`、插件 ID（`mihomo`）与 IPC 32 协议，桌面主程序零感知切换。
2. **核心定制能力移植清单**：
   - **订阅安全过滤**：复刻 [policy.go](../adapters/mihomo/core/policy.go) 的安全白名单（禁止 `interface-name`、`routing-mark`、`dialer-proxy` 本地覆写、自定义本地证书路径及外部监听）；
   - **离线归档回放**：复刻 [archive.go](../adapters/mihomo/core/archive.go)，保证连接、断网重连与唤醒复核均直接读取本地加密缓存；
   - **单次覆写与精准追踪**：完整实现 `ClashOverride`（`Direct` / `Reject` / `RejectDrop` / `Group`）与单次 `Unwrap` 的 `ClashTrace`（复刻 [trace.go](../adapters/mihomo/core/trace.go)，含 `disable-udp` 与节点 UDP 能力检查）；
   - **内置 `GEOIP,CN`**：直接用 Rust 解析随插件分发的 [china46.txt](../adapters/mihomo/core/geoip/china46.txt)（保留 MIT 许可声明）。
3. **双后端同题对拍与单插件试用**：
   - 分别用 `backend-go` 与 `backend-rust` 运行同一套回归测试（`mihomo.rs`、`mihomo_udp.rs`、`isolation`、`gateway_login`）；
   - 通过 [scripts/update-plugin.py](../scripts/update-plugin.py) 单独构建带 Rust 内核的桌面试验副本，在不改动主程序的前提下完成真实机场订阅实机压测（全流量 TUN 接管、TCP/QUIC 下载、休眠唤醒、网络切换）。

---

### Stage 8：桌面端正式去 Go 化、打包清理与合规更新

在 Stage 7 全部回归和实机验收通过后执行切换：

1. **切换默认后端并移除 Go 遗留**：
   - 将 `adapters/mihomo` 默认后端切换为纯 Rust；
   - 清理 [adapters/mihomo/build.rs](../adapters/mihomo/build.rs) 中的 Go CGO / Windows LLVM-MinGW 编译逻辑与 `dialer.go` 文本补丁；
   - 移除 `adapters/mihomo/core/*.go`、`go.mod`、`go.sum`、`vendor` 依赖以及 [scripts/mihomo.py](../scripts/mihomo.py) 与打包脚本中的 Go 依赖扫描逻辑（恢复纯 Cargo 依赖审计）。
2. **离线缓存版本兼容提示**：
   - 若 Rust 引擎的离线归档格式与旧 Go 缓存不兼容，提升缓存版本号：升级后首次启用检测到旧版缓存时明确提示「内核已升级，请点击更新订阅刷新本地缓存」，同时 **100% 保留订阅链接凭据、出口路由规则、自定义分组映射与策略组预选名称哈希**。
3. **CI 与许可合规更新**：
   - 精简 [.github/workflows/verify.yml](../.github/workflows/verify.yml) 与 [.github/workflows/release.yml](../.github/workflows/release.yml)（桌面三端不再安装 Go 1.25 或 Windows LLVM-MinGW）；
   - 更新 [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md)、随包 `dependencies.tsv` 与 `licenses.zip`，移除 Go 标准库与 GPLv3 `MetaCubeX/mihomo` 条目，完整收录新 Rust 引擎及其传递依赖的许可与修改说明；
   - 执行 `python3 scripts/test-release.py` 与 `python3 scripts/verify-package.py --app-only --smoke` 验证桌面完整包与依赖归属正确。

---

## 5. 风险矩阵、回退与兼容注意事项

| 风险点 | 影响 | 防护与回退措施 |
| --- | --- | --- |
| **数据库 v17 与旧主程序不兼容** | 旧版程序无法读取迁移后的配置 | 延续 `user_version` 守卫拒开高版本库；发版说明提醒升级前备份本机数据目录；迁移全程在单 SQLite 事务内完成，失败自动回滚 |
| **旧 Mihomo 固定映射与 `Preferred` 清理** | 升级后不再有指向 Mihomo 的回环端口或企业冲突首选 | 迁移时按约定直接移除旧 Mihomo 固定映射与 `Preferred`；旧 `ClashGroup` 绑定转为全局 `EgressRule` 并尽可能反查组名映射 |
| **IPC 31 / 32 插件混装** | 旧 `pagalink-session-mihomo` 无法执行新 `ClashOverride` | 仅对需要新出口覆写的请求返回 `Fault::PluginVersion` 并提示升级插件，严禁静默降级忽略规则；6 种企业插件不受影响 |
| **全流量切换失败或系统异常** | 可能导致剩余流量短暂中断或误以为已接管 | 遵守 `tun-core` split-first 与 `Status::Fallback` 保护，绝不循环重试；网卡卡片与出口区同步标黄告警，提供「重试全部流量」 |
| **自定义出口分组切换订阅后未映射** | 若静默放行将破坏用户分流/拦截意图 | 未映射或目标组消失时直接返回 `ClashGroupMissing` 拒绝连接，界面标黄引导一键补映射 |
| **Rust 内核长尾机场订阅兼容性** | 部分冷门协议或非标 YAML 可能解析失败 | Stage 6 强制通过真实订阅 PoC 闸门；Stage 7 保持双后端同题对拍与单插件独立试跑，达标前保留 Go 默认后端 |
| **Rust 内核引入 BoringSSL 交叉编译负担** | Windows / Linux 构建链可能变复杂 | Stage 6 将三端桌面纯工具链净度列为独立门槛，优先评估无重型 C++ 依赖的 TLS/QUIC 方案 |
| **窄窗或高密度场景 UI 挤压** | 多企业 VPN 或窄窗下出口卡片可能被裁切 | Stage 4 强制通过 `visual-check` 的 `--render-check` 与 `--render-check --small` 实图核验 0 企业 VPN、多企业 VPN 滚动、顶部三卡布局、锁定提示及托盘弹窗 |
