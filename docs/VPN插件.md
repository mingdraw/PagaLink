# VPN 插件架构与接入

**一种 VPN 对应一个可独立构建的插件，一个在线配置对应一个独立进程。** 组件版本随适配器发布。项目、凭据、证书、路由和会话仍按配置 ID 管理。升级插件不需要重建已有项目。

```text
桌面 / Core
  ├─ 配置 A ── 独立管道 ── pagalink-session-atrust       进程 1 ── 网关 A
  ├─ 配置 B ── 独立管道 ── pagalink-session-atrust       进程 2 ── 网关 B
  └─ 配置 C ── 独立管道 ── pagalink-session-easyconnect  进程 3 ── 网关 C
```

例如 A、B 均发布同一地址和端口时，先在「统一路由」选择首选配置，也可以用两个不同的本地 TCP 端口分别绑定 A、B。若两个项目都匹配且未指定归属，统一入口会提示冲突。断开 A 后，指定 A 的映射会拒绝新连接，B 的已有流保持不变。全局并发上限仍为 16 条活动会话，同一个配置不会重复启动。厂商对单账号的并发限制仍然生效。

## 各层职责

| 位置 | 职责 |
| --- | --- |
| [协议与插件注册表](../crates/contracts/src/plugin.rs) | `Protocol` 保留既有配置序列化值。`SUPPORTED` 提供可选 VPN 列表。`plugin()` 给出固定标识、数据通道、网关预检、会话恢复、节点核对和手动 IP 路由能力。 |
| [插件启动](../crates/core/src/manager/plugin.rs)与[会话管理](../crates/core/src/manager.rs) | 只从主程序同目录按固定名称启动，拒绝符号链接。每次检查网关、开始连接或断线重连都重新握手。按配置 UUID 保存状态，按 `SessionId { profile, generation, boot }` 丢弃迟到事件。 |
| [插件入口](../apps/session/src/bin)和[会话运行库](../apps/session/src/lib.rs) | 每个入口注入一个适配器。运行库处理管道、认证交互、资源版本、拨号和退出。只读网关检查完成即退出。 |
| [Adapter 与 Tunnel](../crates/transport/src/lib.rs) | `Adapter` 报告插件信息、检查网关、处理登录。`Tunnel` 在本次会话内复核目标、刷新资源、解析、拨号和关闭。不可用的能力明确报错。 |
| [aTrust](../adapters/atrust) / [EasyConnect](../adapters/easyconnect) | 各自封装第三方库。aTrust 使用授权的托管 TCP，EasyConnect 使用独立用户态网络栈。测试服务由 [Demo](../tests/fixtures) 单独提供。 |
| [FortiClient](../adapters/forticlient) / [AnyConnect](../adapters/anyconnect) | 插件 ID 分别为 `forticlient`、`anyconnect`。认证、PPP 或 CSTP 各自维护。[公共网络库](../crates/vpn-net)提供 HTTPS、会话内 IPv4 栈、DNS 和分流策略。 |
| [Tailscale](../adapters/tailscale) | 插件 ID 为 `tailscale`。官方和自建 Headscale 是同一类型的两种控制服务。每个项目独占用户态节点。详见[外层连接和证书适配](../third_party/tailscale-rs/PAGALINK.md)。 |
| [PagaGateway](../adapters/pagagateway) | 插件 ID 为 `pagagateway`。直接实现 Page v1 的 TLS 中转访问端，按目标建立 TCP 连接。 |

手动 IP 路由和域名绑定分别由 `manual_ip` 与 `manual_domain` 控制。Tailscale 的路由只来自当前网络映射。网关只读检查根据配置的 `gateway_probe()` 开放，Tailscale 只有自建 Headscale 支持此检查。四种类型的字段和维护方式见[新增连接](新增连接.md)。

## 插件通信兼容性

**以构建 38 的 IPC 20 为兼容基线。** 主程序和插件各自声明实现的协议范围。每次启动单独协商，同一主程序可同时运行不同 IPC 的插件。已有进程继续使用自己的版本，重连或新建连接时重新选择。

| 主程序 | 插件 | 本次会话 |
| --- | --- | --- |
| 构建 38 | 构建 38 或 39 | IPC 20 |
| 构建 39 | 构建 38 | IPC 20 |
| 构建 39 | 构建 39 | IPC 21，可协商诊断通知 |
| 没有共同版本，或任一端缺少对方的必要能力 | 对应插件 | 在发送凭据前停止，只影响该插件的本次请求 |

1. [启动器](../crates/core/src/manager/plugin.rs)清空环境。新主程序显式设置 `PAGALINK_IPC_NEGOTIATE=1` 表示能识别扩展握手。首帧始终使用 IPC 20 的 `Identify` 和新的会话标识。旧插件照常回复 `Hello(PluginInfo)`。新插件遇到旧主程序时先确认能完整使用 IPC 20，才能回复旧式 `Hello`。
2. 双方支持协商时，在同一管道上依次交换 `Offer`、`Negotiate` 和 `Agreement`。这些帧仍使用基线编码。主程序按类型取 `PluginSpec.ipc`，插件使用 `Adapter::ipc_offer()`。双方独立选择最高共同版本和该版本支持的能力交集，核对必要能力和结果。协商失败不重试旧握手，不改投其他插件或公网直连。
3. 核对插件 ID、语义版本格式、完整基础能力、配置 ID、代次和启动标识后，才发检查请求或配置。IPC 21 还要求插件验证配置与手动路由并回复 `Initialized`，主程序收到确认后才发登录材料。IPC 20 维持原来的顺序，没有初始化确认帧。每次收发、心跳、复用流和退出都固定使用本次协商结果。
4. [帧定义](../crates/contracts/src/wire.rs)保留 IPC 20 的字段顺序、类型和枚举编号。[能力协商](../crates/contracts/src/wire/negotiation.rs)将可选诊断与认证、授权分开。IPC 21 仅在双方启用 `NOTICES` 后接收 `Notice`，主题编号非零，载荷最多 1024 字节。未知主题跳过，不计作心跳。已知主题的损坏内容、未协商的消息或版本切换会终止本次会话。新增可选提示使用独立主题和受限结构，不得承载凭据、路由授权或控制命令。IPC 20 保留原有的 `DerpRetry` 消息。

主程序不会扫描下载目录、用户配置目录或 PATH，也不接受网关或配置提供的可执行路径。握手用于兼容性检查，无法证明文件来自可信发布者。插件与桌面拥有相同的普通用户权限，并能处理本配置的认证材料。请只从可信源码构建并使用可信安装包。

## 查看本机版本

[插件管理](插件管理.png)按 `Protocol::SUPPORTED` 列出六种插件。Tailscale 官方和 Headscale 共用一行，测试用的 Demo 不展示。版本来自本机插件握手时返回的 `PluginInfo.version`。桌面构建号、厂商客户端版本、网关服务端版本和 IPC 版本与它各自独立。

首次打开页面和点击「重新读取」时，桌面后端为每种类型启动一个临时进程，只执行本机握手和退出。IPC 列给出本次探测实际选中的协议，页脚显示主程序支持的范围。某个插件无法启动、握手不兼容或超时，其他行仍会显示各自的结果。页面不连接更新源，不下载、安装或替换程序。在线会话继续使用原有进程。若其插件版本或 IPC 与本机读取结果不同，会在该行下方单独标注。

## 更新已有类型

**从构建 37 或更早版本升级时请完整更换应用。** IPC 19 不在支持范围内。配置数据库仍使用原有迁移规则，首次保存新增类型后升为版本 9，回退到构建 34 或更早版本需要对应的旧配置备份。

构建 38 和 39 中，FortiClient 和 Tailscale 插件均为 0.1.1。Tailscale 的外层连接、TLS、中继和探测使用[仓库内的固定版本](../third_party/tailscale-rs/PAGALINK.md)。单独调整协议实现时应以插件管理页读取的本机版本及会话实际版本为准。

| 改动 | 交付范围 |
| --- | --- |
| 升级某个第三方库或修正协议实现，IPC 和声明的能力保持兼容 | 更新对应 `adapters/<id>/Cargo.toml` 的包版本和锁文件，单独构建该插件。保留该插件对旧会话材料的读取兼容性，无法恢复时要求重新登录。 |
| 共享运行库修复且帧兼容 | 重新构建受影响的插件，逐一验证。 |
| 增加可选诊断 | 为新格式分配未使用的主题，按协商结果发送。旧主程序可跳过或不接收该提示，现有协议号保持不变。 |
| 新增 VPN 类型、变更主程序授权能力或引入必要的新交互 | 更新主程序及相关插件。涉及不兼容帧或语义时新增协议版本和对应编解码，保留旧版本路径。无法安全降级时仅提高受影响类型的最低版本或必要能力，并覆盖拒绝测试。 |

以下命令在仓库根目录运行。选择一种类型即可。第一条用于独立构建，第二条用于从源码构建并生成可运行的应用副本，无需先运行第一条。

```sh
python3 scripts/build-release.py --plugin easyconnect
python3 scripts/update-plugin.py easyconnect --from-dir dist/build-38 --out-dir dist/trial-ec
```

Windows 上可使用 `python scripts/update-plugin.py easyconnect --from-dir dist --out-dir dist/trial-ec`。底包须已使用插件架构，输出目录须未占用。[构建脚本](../scripts/build-release.py)禁用默认功能，只选择对应的 feature 与二进制。构建图可用下面的命令核对。

```sh
cargo tree --locked -p pagalink-session --no-default-features --features easyconnect --edges normal,build
```

[更新脚本](../scripts/update-plugin.py)在临时目录复制底包，只替换所选插件，按 `dependencies.tsv` 的 `components` 列合并该插件的依赖与许可文件。只要另一个组件仍使用旧版依赖，旧版的声明和许可文件就会保留。使用与底包匹配的源码分支，仅迭代目标组件，保留对应的派生库修改记录。若其他厂商的声明已变更，脚本会停止。缺少组件归属列的旧包需要先完整升级一次。

完整构建时核对各组件的锁定依赖图。单独更新时以底包中未更新的组件与本次新编译插件的依赖图为准，缺项、多项或归属错误都会停止。macOS 脚本仅支持本地临时签名包，会重新签名并验证整个副本。原桌面程序通过 `--check-plugins` 验证六个生产插件后才输出。底包的主程序构建号不变，可在「插件管理」核对插件版本。

生成副本时旧应用仍可运行。切换运行包前先退出旧应用，重新打开新副本后再连接。macOS 提示网卡组件身份变化时，由用户在「连接概览」更新授权。需要回退时退出新副本并打开保留的底包。当前没有在线下载或替换运行中插件的界面。

## 验证混装与会话隔离

保留两个可信的本地构建。在 macOS 上可用下面的命令复查[新旧主程序交叉组合](../scripts/test-ipc-compat.py)和[单插件替换](../apps/session/tests/protocols/ssl.rs)。

```sh
python3 scripts/test-ipc-compat.py --baseline dist/build-38 --current dist/build-39 --smoke
PAGALINK_APP_BUILD=39 PAGALINK_TEST_APP=1 cargo test --locked -p pagalink-session --test protocols \
  ssl::upgrading_only_forticlient_from_build_38_keeps_live_ipc20_streams -- --ignored --exact
```

第一项在临时副本中交叉检查六种生产插件的 `--check-plugins` 结果，双向整组混装另用 Demo 验证窗口和会话。第二项在临时插件目录连接回环 AnyConnect、FortiClient，两条 IPC 20 长连接在线时先放入错误类型，再只换入 IPC 21 的 FortiClient。核对两个原进程、会话标识和三条流的独立回显。测试不会修改原应用，也不会在用户正在运行的应用里替换文件。

若还保留 IPC 19 的构建 37，可为第一条命令追加 `--incompatible dist/build-37`。脚本在两个方向各混入一个不兼容的插件，要求其他五种类型都完成握手，并确认主程序在检查该插件时明确退出并报错。

## 新增 VPN 类型

1. 在 [model.rs](../crates/contracts/src/model.rs) 追加稳定的 `Protocol` 值和名称，在注册表添加独立小写字母及数字标识、支持列表和实际能力。新旧配置要覆盖读写和身份变更测试。新增凭据或信任语义时同步处理存储迁移、撤销和界面确认。
2. 在 `adapters/<id>` 实现 `Adapter` 和 `Tunnel`，以适配器自己的 `env!("CARGO_PKG_VERSION")` 生成插件信息。登录、网关检查、资源刷新和最终授权都在插件进程内完成。新协议不应复用其他厂商的认证、持久会话或证书例外。
3. 在 [apps/session/Cargo.toml](../apps/session/Cargo.toml) 声明可选适配器依赖、同名 feature、默认功能及 `pagalink-session-<id>` 二进制。入口可参考 [atrust.rs](../apps/session/src/bin/atrust.rs)。[打包脚本](../scripts/plugins.py)从显式二进制目标生成文件清单。核对单插件依赖树、声明和目标平台签名。
4. 复用现有登录表单和网关预检时按能力选择流程。若需新输入或挑战，补充受限的结构化消息、界面及取消逻辑。复核针对厂商的终端标识、认证域、节点策略、重试错误和提示文案。
5. 运行下列短测，补充新协议的回环网关、同类型双配置同址访问、单侧失败和另一侧长连接用例。再按[真实网关验收清单](网关验收.md)记录获准的实测结果。

```sh
cargo test --locked -p pagalink-session --test plugins --test gateway_login --test isolation --test protocols
python3 scripts/test-plugin-update.py
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```
