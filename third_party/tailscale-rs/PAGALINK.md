# PagaLink 的 Tailscale 外层连接、证书和中继适配

本目录来自 [GeiserX/tailscale-rs 提交 8bfc64f](https://github.com/GeiserX/tailscale-rs/tree/8bfc64fb5aef18f6ca41de2d7dbad0c32e5940cb)。保留[上游 BSD-3-Clause 许可](LICENSE)。工作区通过 Cargo 补丁选中下列四个 0.70.0 库。其余库按 Cargo.lock 引入。

| 组件 | 本地修改 |
| --- | --- |
| [geiserx_ts_netns](ts_netns/src) | macOS 使用 PagaLink 的 [egress](../../crates/transport/src/egress.rs)，Windows 通过 IP Helper 选择物理出口。Linux 在 TCP 建连前绑定物理源地址，接管期间另核对源地址策略路由。UDP 监听通过单播出口选项和对应的 oif 策略规则保留原绑定端口，netcheck 也只绑定一次。物理出口不可用时停止。控制和中继连接排除虚拟池。 |
| [geiserx_ts_tls_util](ts_tls_util/src) | 不从环境变量引入额外根证书。每个 Headscale 会话完成预检后注册一次限于该 HTTPS 主机及端口的校验器，用于控制密钥获取、升级及重连。官方服务和 DERP 不继承例外。DERP 的 HostName 控制 TLS SNI。独立 CertName 交给 WebPKI 验证证书链、名称和有效期，TLS 签名仍由标准验证器核验。原有独立指纹模式要求匹配 DERP map 中的叶证书指纹并验证握手签名。 |
| [geiserx_ts_derp](ts_derp/src) | 保留选中节点的主机名和 HTTPS 端口，拨号 IP 只用于建连。HTTP 升级使用实际中继的 Host，非 443 端口保留，IPv6 字面量加方括号。连接超时包含 ServerInfo。新增[中继重试限制](ts_derp/src/reconnect.rs)，保留握手、帧及原有数据限速逻辑。 |
| [geiserx_ts_netcheck](ts_netcheck/src) | HTTPS 测速复用同一个主机名和端口，默认只发一次。预热遇错即停，测速失败后该端点 60 秒内不重复探测。中继退避期间跳过相应探测。可用的 80 端口网络检测也使用经验证的节点主机名。 |

## 出口与重试边界

每个配置运行于独立的会话进程。Headscale 的域名解析限定到配置的控制端点。macOS、Linux 和 Windows 均优先使用本机静态主机表，其余 A 和 AAAA 请求绑定物理网卡直接发往物理接口 DNS 并校验应答，绕开系统分域规则或 NRPT。无法确定控制出口或绑定失败时停止本次连接。业务目标继续按当前节点的网络映射解析。

在区域任务实际拨号前，按设备和标准化中继主机、端口串行限制尝试。相同节点换 IP、唤醒发送队列或重建区域任务都不能缩短等待。非 101 的升级响应不跟随跳转，首次暂停 30 秒，再次暂停 120 秒，后续暂停 300 秒。有效的 Retry-After 可以延长等待，上限为一天。建连失败、空响应、升级后或建连后 30 秒内断流，按 3、6、12、24、48、60 秒退避，之后保持 60 秒。稳定满 30 秒再断开时清除连续失败计数。冷却只保存在会话进程内，结束进程后清空。

上报内容限于状态码或阶段、失败次数及等待秒数，不保存响应原文、IP、密钥或节点名。中继不可用时仍可使用已获授权且可达的直连节点。即使控制服务和中继部署在同一主机，也不能用控制服务地址替换中继域名。

## 维护与验证

本目录使用发布版的库源码及清单，省略依赖上游工作区的命令行示例和公网探测测试。升级组件时核对实际调用点、跨平台出口、签名校验、重试节奏和许可。运行 `cargo test --locked -p pagalink-session --test protocols` 和[本机 Headscale 联调](../../docs/gateway-checklist.md#可重复的本机联调)。打包会核验补丁目录、版本、许可和依赖归属。
