# PagaLink 对 libreatrust-core 的修改

2026-12-31，PagaLink contributors 在构建 93 调整了原生域名短隧道。

- `src/transport.rs` 从实际编码的目标类型选择建连流程。初始化和目标仍合并写入。节点授权后，域名目标直接读取建连状态，IPv4 目标保留一次空数据帧。业务数据等待两项检查都通过后才转发。分段、失败和超时均不会触发重发或切换目标。
- `src/framed.rs` 和 `src/transport/io.rs` 保留完整回执的复用标志，在进入异步收发循环前处理已解密的回执尾部和可能同批到达的首帧。回执明确不复用时，本地释放使用 TLS 关闭通知。带复用标志和旧短回执仍用隧道关闭帧。每条连接独立使用。与 IPv4 绑定地址前缀重叠时，已有完整地址优先。单独的旧式 ASCII 关闭标记仍可立即结束，四字节零长度关闭标记在等待绑定地址的阶段须有干净的 TLS 结束才能消除歧义。
- `src/transport/stream.rs` 区分建连前空帧、首次非空收发、收到空帧、对端隧道关闭帧和外层 TLS 正常关闭。上传结束不影响继续下载。回调不含目标、业务内容或节点响应原文。
- 参考公开兼容实现的[初始写入及两次回执](https://github.com/Mythologyli/zju-connect/blob/03784de283555cb210d6a696860ee67ddd4b1a1e/client/atrust/tcptunnel.go#L585-L617)、[授权及建连顺序](https://github.com/Mythologyli/zju-connect/blob/03784de283555cb210d6a696860ee67ddd4b1a1e/client/atrust/tcptunnel.go#L228-L266)、[数据帧和关闭方式](https://github.com/Mythologyli/zju-connect/blob/03784de283555cb210d6a696860ee67ddd4b1a1e/client/atrust/tcptunnel.go#L314-L420)。这些代码只能作为互操作参考，官方诊断中的 0-RTT 和连接复用统计不足以确认官方客户端的逐帧顺序。

2026-12-31，PagaLink contributors 在构建 92 调整了构建 91 的域名处理。

- `src/resource.rs`、`src/types.rs` 和 `src/client.rs` 保留每个应用的 `addrPretend`，按协议、域名与端口取值。未明确关闭时，原生 TCP 应用以域名请求节点连接。明确关闭时，允许使用当前应用的精确静态地址或会话 DNS 给出的地址，再核对节点组与 TCP 服务。静态地址随应用匹配，仅用于本地校验，不写入序列化的路由命中结果。
- `src/transport.rs` 转义并签名初始化字段，合并发送初始化和目标帧。以原域名请求时省略 `destIP`。显式解析时保留域名和端口，另带 `destIP`，目标帧携带 IPv4。节点授权成功与目标连接成功分开校验。`src/framed.rs` 兼容带复用标志的完整回执，保留原有短回执和关闭帧，不复用连接。
- `src/lib.rs`、`src/transport/io.rs`、`src/transport/stream.rs` 增加可选事件回调，仅上报握手阶段、回执类型、首次收发及结束状态。保留原有流接口。协议处理对照了公开兼容实现的[应用字段](https://github.com/Mythologyli/zju-connect/blob/03784de283555cb210d6a696860ee67ddd4b1a1e/client/atrust/parse.go#L66-L87)、[目标选择](https://github.com/Mythologyli/zju-connect/blob/03784de283555cb210d6a696860ee67ddd4b1a1e/client/atrust/tcptunnel.go#L469-L483)和[回执标志](https://github.com/Mythologyli/zju-connect/blob/03784de283555cb210d6a696860ee67ddd4b1a1e/client/atrust/tcptunnel.go#L178-L201)。没有引入该客户端的运行时依赖。这些参考不能证明实际网关采用某一种回执。

2026-12-31，PagaLink contributors 在构建 91 的 `src/transport.rs` 和 `src/transport/stream.rs` 中支持为原生 TCP 应用指定经会话 DNS 解析的 IPv4。原域名决定应用 ID 和节点组，地址须有同组同端口的 TCP 授权。当时节点初始化和目标帧均使用该地址。`src/framed.rs` 在短建连状态后按类型识别可选的 IPv4、域名和 IPv6 绑定地址及端口，保留后续首个业务帧。此处读取节点的绑定地址不增加 IPv6 目标支持。

2026-12-31，PagaLink contributors 在 `src/resource.rs` 中读取 `dnsOptionV2` 或 `dnsOption` 下启用的 `autoGenerateTunnelApp.dnsFilterConf` 黑白名单，兼容旧式列表，交给适配器按会话应用排除项。应用规则保留完整域名与通配子域的区别。线性查找和索引查找均按相同的名称范围、协议和端口选择应用，避免根域与子域互用节点组。

2026-12-29，PagaLink contributors 将登录、资源刷新和托管节点连接统一接入跨平台物理出口与解析策略。认证请求关闭库级自动重试，下载图形挑战时最多读取 512 KiB 加一个检测字节。TLS 名称和证书策略保持独立。

上游为 [jsjtsty/libreatrust](https://github.com/jsjtsty/libreatrust/tree/9719ec7622b8eefb39a89795cc93a79ebde525e1/crates/libreatrust-core) 的 `crates/libreatrust-core`，提交 `9719ec7622b8eefb39a89795cc93a79ebde525e1`，版本 0.3.6。保留上游仓库的 [AGPLv3 许可](LICENSE.txt) 和原作者权利。此版本由 PagaLink contributors 于 2026-12-26 修改，版本标记为 0.3.6-pagalink.1，不代表上游或网关厂商。

- 将密码登录拆为读取配置和提交密码，沿用同一份会话、Cookie 和认证参数。适配器可以在提交前按网关返回的密码登录选项确定认证域。未选定域时保留原账号，选定后只追加一次相同的域后缀。登录选项的展示名称和跳转链接允许缺省。
- 增加独立的登录方式查询，仅解析登录选项列表，不依赖密码登录参数。认证配置限制为 1 MiB。允许其他登录方式省略认证域，密码入口仍需明确提供域字段，空字符串表示不加后缀。
- 2026-12-24，PagaLink contributors 调整认证及托管 TCP 的 TLS 配置，移除无条件放行证书的选项。默认使用系统受信任根和 WebPKI 根。通过 `pagalink-gateway-tls` 在登录方式查询时返回可核对的证书摘要，并在该项目明确确认后校验指定 HTTPS 网关的叶证书 SHA-256、有效期及握手签名。独立接入节点不能继承该例外，目标地址或端口不符时使用默认验证。
- 在 `src/types.rs` 中将 macOS 认证请求的平台参数统一为区分大小写的 `Mac`，登录方式查询和正式登录使用同一设置，其他平台保持不变。
- 传输错误按类型映射，区分证书链、名称和有效期错误。认证配置和密码响应分别检查 HTTP 状态与响应格式。HTTP 422 最多解析 64 KiB 错误正文，区分请求阶段，明确要求图形验证时转交用户处理。错误报告仅包含固定类别、HTTP 状态码和可识别的八位数字业务码。
- 2026-12-24，PagaLink contributors 在 `src/auth.rs` 调整资源响应检查，先处理网关失败状态，再识别空发布。`src/resource.rs` 保留同一域名的多个应用和端口，按具体域名、端口范围匹配。手动 DNS 绑定仅使用网关授权的解析通道与目标。
- 2026-12-24，PagaLink contributors 在 `src/resource.rs` 读取 `dnsOptionV2` 和 `dnsOption` 中启用的主备 DNS 及域名白名单，供项目内解析和刷新使用。
- 2026-12-24，PagaLink contributors 在 `Cargo.toml`、`src/auth.rs` 和 `src/transport.rs` 接入 macOS 原网络出口选择。PagaLink 虚拟网卡运行时，网关 HTTPS 与外层节点连接绑定原出口。节点名称命中虚拟地址时通过原解析器重新查询，TLS 主机名和证书策略保持不变。
- 2026-12-24，PagaLink contributors 在 `src/auth.rs` 保留同一次在线资源刷新所需的连接身份，资源响应更新会话 Cookie 后同步到后续节点连接。从已保存会话重新登录时仍生成新的连接身份。
- 2026-12-24，PagaLink contributors 在 `src/resource.rs` 处理网关占位符和显式节点端口，在 `src/transport.rs` 独立校验节点 TLS、授权回复和目标建连状态，经 `src/error.rs` 与 `src/lib.rs` 返回分阶段错误，不展示节点响应原文。
- 2026-12-24，PagaLink contributors 在 `src/transport/nodes.rs` 处理同一授权组内的候选节点及每个节点解析出的地址。解析、TCP 建连失败、TLS 握手超时或证书有效期异常时，在发送会话信息前尝试下一个地址。每个地址独立校验证书。`src/client.rs` 记录本次资源快照中成功建连的地址，`src/error.rs` 区分过期与尚未生效并保留可用的日期、端口和尝试次数。
- 2026-12-24，PagaLink contributors 在 `src/framed.rs` 兼容两字节状态和附带 IPv4 地址的完整建连回复，防止把分段到达的地址和端口误传给应用。
- 2026-12-24，PagaLink contributors 在 `src/client.rs` 和 `src/lib.rs` 为单次托管 TCP 拨号提供节点证书确认接口。`src/transport.rs` 和 `src/transport/nodes.rs` 在同组没有可用地址时，允许向桌面端报告过期证书摘要。用户确认后重新握手，按节点地址、端口、叶证书和证书链核验。登录网关不使用此确认记录。
- 本地路径引用，保留上游 Rust 源码和测试，测试依赖 rcgen 与应用工作区使用相同的次版本。源码中保留的通用代理、PAC 和直连功能未在 PagaLink 中启用。
- 2026-12-24，PagaLink contributors 在 `src/auth.rs`、`src/error.rs`、`src/types.rs` 和 `Cargo.toml` 中将短信验证的授信意愿改为显式参数，处理已知终端审批状态，使用 cookie_store 保留网关给出的 Cookie 作用域和绝对过期时间。密码重新登录时仅按意愿保留申请响应中的有效 Secure 持久 Cookie，排除旧会话 sid。
- 2026-12-24，PagaLink contributors 在 `src/auth/sms.rs`、`src/auth.rs`、`src/lib.rs`、`src/error.rs` 和 `src/types.rs` 中统一处理密码登录后的普通和自定义短信发送响应。区分受理、上次验证码有效、请求受限、图形验证要求和未确认结果，移除自定义短信响应提示原文日志。
- 2026-12-25，PagaLink contributors 在 `src/types.rs` 和 `src/transport.rs` 增加仅由本地项目设置的数据节点证书策略，默认仍校验证书。仅在用户启用时，TCP 和承载 VPN DNS 的数据通道跳过节点身份检查，保留 TLS 握手签名校验。登录网关的 HTTPS 校验独立生效。PagaLink 适配器在提交短信答案时默认请求网关授信。
- 2026-12-25，PagaLink contributors 在 `src/types.rs` 和 `src/auth.rs` 中统一授信请求参数。PagaLink 在密码、图形验证和短信答案中提出同一申请，保留后续挑战、审批和拒绝处理。明确指定下一验证类型时避免借用其他类型的认证 ID。授信字段沿用现有短信协议，密码和图形验证阶段的受理情况取决于网关。
- 2026-12-25，PagaLink contributors 在 `src/auth.rs`、`src/auth/sms.rs` 和 `src/types.rs` 中统一处理数字与八位数字字符串的终端回执。密码登录遇到普通或自定义短信二验时先返回发送确认挑战，消费确认后才发起本轮取码。
- 2026-12-25，PagaLink contributors 在 `src/auth.rs` 和 `src/types.rs` 中分开处理在线状态与登录表单，支持重新核对终端、账号和新会话，在首次读取授权时复用刚确认的在线状态。区分会话失效与拒绝访问，保留符合原始作用域和有效期的终端识别 Cookie，尊重网关更新和删除。
- 2026-12-25，PagaLink contributors 修正 `src/proxy_service.rs` 的不支持协议测试，收到异步错误通知后再核对统计，未改动代理运行逻辑。
- 2026-12-25，PagaLink contributors 在构建 28 的 `src/auth.rs` 和 `src/types.rs` 中取消密码、图形验证及短信流程的自动授信申请。短信提交明确使用 `skipSecondaryAuth=0`。将自动连接的 Cookie 保留条件与授信申请解耦，继续遵守网关的作用域、更新、删除与有效期限制。
- 2026-12-25，PagaLink contributors 在 `src/resource.rs` 中直接比较已解析域名的后缀和标签边界，减少逐条构造临时字符串。保留协议、端口、大小写、尾点及同域多应用的优先顺序。
- 2026-12-26，PagaLink contributors 在 `src/framed.rs` 复用接收缓冲区，按有效区间处理分段和粘包。在 `src/transport.rs` 从完整 TCP 帧提取应用数据，保留数据长度、授权回执、状态尾部、关闭标记和半帧超时校验，去除重复的流式读取及未知控制帧内容日志。
- 2026-12-26，PagaLink contributors 在 `src/transport.rs` 和 `src/lib.rs` 为托管 TCP 增加指定运行时和独立的异步收发接口。该接口只允许一个读取端，避免同步关闭等待自己的运行时。原同步接口和接收队列上限保持不变。macOS 只对极低延迟且接收缓冲较小的连接尝试扩大缓冲。在 `src/transport/io.rs` 对已就绪的 TLS 套接字直接读写，支持向量写入，阻塞时等待就绪。在 `src/framed.rs` 和读取端区分正常关闭、帧中断和底层连接异常。
- 2026-12-26，PagaLink contributors 在 `Cargo.toml`、`src/transport.rs` 和 `src/transport/io.rs` 中用 `tokio-util` 的独立取消信号终止撤销连接时排队或阻塞中的发送。上传受阻时继续在原窗口和超时限制内接收 TCP 帧。发送端释放后允许继续下载，读端释放后停止该通道。
- 2026-12-26，PagaLink contributors 在 `src/resource.rs` 复用解析出的主机名，应用资源按域名一次查表写入。DNS 保留原始名称，同域多应用仍按原顺序保留独立端口与节点组。`src/auth.rs` 简化认证方式的单项回退及资源返回码判断，沿用原有选择和拒绝条件。
- 2026-12-26，PagaLink contributors 在 `src/transport.rs` 撤回依据握手耗时设置 macOS `SO_RCVBUF` 的改动。并发传输时保留系统的自动窗口调节，插件内部队列的字节上限和背压规则保持不变。下载期间复用等待上传命令的异步任务，收到命令后才重新注册。
- 2026-12-26，PagaLink contributors 在 `src/types.rs` 和 `src/auth.rs` 恢复登录时申请终端授信的参数。库默认关闭，由 aTrust 插件在提交密码、图形或短信答案时启用。申请与本地 Cookie 留存独立，不改变取码、验证和终端审批流程。
- 2026-12-26，PagaLink contributors 在 `src/transport/stream.rs`、`src/transport.rs`、`src/transport/io.rs` 和 `src/lib.rs` 增加托管 TCP 字节流接口。该接口复用原握手和帧校验，用一个任务处理双向 TLS，按帧计入有界接收队列，在连续收发和写入受阻时限制每轮处理量。保留原有分帧接口。
- 2026-12-26，PagaLink contributors 在 `src/resource.rs` 和 `src/client.rs` 将应用域名及静态 DNS 索引绑定到不可变资源快照。域名候选仍按原规则匹配协议、端口和应用优先级，静态记录按完整名称查询。
- 2026-12-28，PagaLink contributors 在 `Cargo.toml`、`src/{auth,error,lib,types}.rs`、`src/auth/terminal.rs` 及其测试中实现终端上报签名、一次性确认和授信绑定。早期版本仅在确认后补充出口网卡地址。不代替管理员审批，首次申请不解绑其他终端。协议互操作参考[深信服终端认证回执](https://bbs.sangfor.com.cn/atrustdeveloper/appsdk/android/android_sdk_primary_trust_device_auth.html)与[公开的绑定流程说明](https://github.com/Mythologyli/zju-connect/pull/166)。
- 2026-12-28，PagaLink contributors 在 `src/{auth,types}.rs`、`src/auth/terminal.rs` 及其测试中增加仅供本地登录使用的 `report_terminal_mac`。构建 55 的配套主程序和插件默认启用，密码登录取得票据后在首次终端报告中携带当前连接对应的物理网卡地址。无法定位则省略该字段。保留旧主程序的单次选择及绑定、替换、取短信的独立确认。
- 2026-12-28，PagaLink contributors 在 `src/{auth,lib,types}.rs`、`src/auth/terminal.rs` 和对应测试中增加授信终端上限回执解析及手动替换。会话仅接受本次列表中数量正确且互不重复的行号，按用户确认提交选中设备的 ID，失败不重放。[互操作参考](https://github.com/Mythologyli/zju-connect/pull/166)。
- 2026-12-28，PagaLink contributors 在 `src/auth.rs`、`src/auth/terminal.rs` 和 `src/error.rs` 区分绑定指令和单纯未识别终端的回执。沿用主认证、终端上报或登录检查指定的绑定步骤。若网关已给出有效上限和可移除列表，在用户确认绑定后直接展示。增加本轮图形验证明确授权后首次上报出口网卡信息的入口，保留独立的绑定、移除决定及分阶段错误。参考[公开的登录检查回执](https://github.com/Mythologyli/zju-connect/issues/96)和[主认证后续步骤](https://github.com/Mythologyli/zju-connect/blob/03784de283555cb210d6a696860ee67ddd4b1a1e/client/atrust/auth/auth.go)。
- 2026-12-28，PagaLink contributors 在 `src/auth.rs`、`src/auth/logout.rs`、`src/lib.rs` 和 `src/error.rs` 按[注销事件类别](https://bbs.sangfor.com.cn/atrustdeveloper/syslog/%E6%96%87%E6%A1%A3/1%20%E7%94%A8%E6%88%B7%E6%97%A5%E5%BF%97/1.3%20%E6%97%A5%E5%BF%97%E7%B1%BB%E5%9E%8B/1.3.4%20%E6%B3%A8%E9%94%80.html)区分明确的下线原因。资源响应中的普通业务错误单独处理，不将网关原文放入错误信息。
