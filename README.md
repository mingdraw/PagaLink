# PagaLink

PagaLink 是一款桌面 VPN 聚合客户端。多个 VPN 独立登录，macOS 通过一张虚拟网卡接收流量。应用按域名、IP 和端口选择在线 VPN，再用该 VPN 的解析规则和隧道访问目标。多个 VPN 同时使用 `db.corp.test:5432` 或相同私网网段时，可以指定首选 VPN。

**[PagaLink 0.1.2](https://github.com/mingdraw/PagaLink/releases/tag/v0.1.2)** 支持 aTrust、EasyConnect、FortiClient、AnyConnect、Tailscale（官方或自建 Headscale）和 PagaGateway 中转。六种类型都可独立更新，同一类型能同时连接不同服务。各项回环测试和未验证范围见[验收记录](docs/验收记录.md)。

| 平台 | Intel / AMD 64 位 | ARM 64 位 | 使用方法 |
| --- | --- | --- | --- |
| Linux | [amd64](https://github.com/mingdraw/PagaLink/releases/download/v0.1.2/pagalink_v0.1.2_linux_amd64.tar.gz) | [arm64](https://github.com/mingdraw/PagaLink/releases/download/v0.1.2/pagalink_v0.1.2_linux_arm64.tar.gz) | 解压 tar.gz，进入目录执行 `./PagaLink` |
| macOS | [Intel](https://github.com/mingdraw/PagaLink/releases/download/v0.1.2/pagalink_v0.1.2_macos_amd64.dmg) | [Apple 芯片](https://github.com/mingdraw/PagaLink/releases/download/v0.1.2/pagalink_v0.1.2_macos_arm64.dmg) | 打开 DMG，把 PagaLink 拖到「应用程序」 |
| Windows | [x64](https://github.com/mingdraw/PagaLink/releases/download/v0.1.2/pagalink_v0.1.2_windows_amd64.zip) | [ARM64](https://github.com/mingdraw/PagaLink/releases/download/v0.1.2/pagalink_v0.1.2_windows_arm64.zip) | 完整解压 ZIP，运行 `PagaLink.exe` |

用 [checksums.txt](https://github.com/mingdraw/PagaLink/releases/download/v0.1.2/checksums.txt) 核对上表六个安装包的 SHA-256。需要[从源码构建](#从源码构建)时，可下载 GitHub 提供的 [v0.1.2 源码](https://github.com/mingdraw/PagaLink/archive/refs/tags/v0.1.2.zip)。

Linux 版在 Ubuntu 22.04 上构建，需要带图形驱动的 X11 或 Wayland 桌面、D-Bus、XKB 和中文字体。若要保存凭据，请启用 Secret Service（如 GNOME Keyring）。

![PagaLink 连接概览](docs/连接概览.png)

## 添加连接

1. 在 Mac 上打开 `PagaLink.app`，选择「添加第一个连接」或「添加 VPN」。默认构建路径为 `dist/PagaLink.app`，按构建号单独生成的测试版位于 `dist/build-<构建号>/PagaLink.app`。
2. 在[添加连接页面](docs/添加连接.png)填写 VPN 名称，在下方选择 VPN 类型。窗口较窄时六种类型会自动排成两行。aTrust 的认证域可留空。新协议的字段、证书与接入步骤见[四种连接的配置说明](docs/新增连接.md)。
3. 保存后点「连接」。aTrust 有多个密码入口时先[选择认证域](docs/选择认证域.png)。使用[账号密码登录](docs/登录与自动连接.png)的网关按提示完成验证。Tailscale 首次注册使用预授权密钥，PagaGateway 使用所选 Client ID 的访问令牌。敏感信息只在登录时输入。
4. 在[连接概览](docs/连接概览.png)顶部启用虚拟网卡。首次使用时点「安装组件」并完成 macOS 授权。选择「仅 VPN 流量」或「全部流量」，点「启用」。后续启停无需再次授权。在下方可以连接或断开各个 VPN，点「查看路由」核对分流结果。

| 网关地址示例 | 入口端口 |
| --- | --- |
| `https://vpn.example.com` | 443 |
| `http://vpn.example.com` | 80 |
| `https://vpn.example.com:8443` | 8443 |
| `http://vpn.example.com:8080` | 8080 |

**FortiClient** 直接填域名或 IPv4，端口可选。例如 `vpn.example.com:10443`，省略端口时使用 443。无需填写 `http://` 或 `https://`，登录仍使用 HTTPS。已有 HTTPS 地址可继续使用。

网关地址不带账号、登录路径、参数或令牌。上表的 HTTP 入口只适用于四种账号密码协议，必须一次跳转至同一主机的 HTTPS 地址。Tailscale 和 Headscale 只使用 HTTPS。PagaGateway 填中转监听地址和端口，使用 TLS 1.3。

### 查看插件版本

打开左侧的[插件管理](docs/插件管理.png)，无需先添加 VPN 或登录。每一行显示本机插件版本、IPC、在线 VPN 数、已配置 VPN 数及可用状态。IPC 是主程序与该插件协商使用的通信版本，各行可以不同。Tailscale 官方服务和自建 Headscale 共用同一插件。在线会话的插件版本或 IPC 与本机检查结果不同时，页面会列出实际运行的版本。

首次打开会自动读取。点「重新读取」可再次核对本机插件，操作不联网、不安装更新，也不会重启正在运行的 VPN。「可用」表示插件通过本机启动和接口检查，实际网关连接需在 VPN 中验证。

### 下次点击连接

- 「记住密码」默认关闭。勾选并连接成功后，下次点「连接」可直接登录。在 Mac 上，同一次运行期间各 VPN 共用一次钥匙串解锁。旧版单独存放的条目首次迁移时，系统可能分别要求授权。
- aTrust 可单独勾选「自动连接」。下次点「连接」时，先尝试恢复上次会话。如果原会话已过期，仍有网关允许保存的终端识别信息时，会先确认能否[直接上线](docs/直接上线.png)。这两条路径都不提交密码，未勾选「记住密码」也能使用。网关明确要求重新登录时才使用已保存的密码或打开登录页。仅本次信任的网关不保存这次登录信息。
- EasyConnect、FortiClient 和 AnyConnect 的「自动连接」会一并勾选记住密码，PagaGateway 则记住访问令牌。仍需完成网关新要求的验证。应用启动时不会自行发起 VPN 登录。
- Tailscale 和 Headscale 在[登录成功](docs/Tailscale登录.png)后自动加密保存设备身份，无需勾选。再次点击「连接」可复用有效身份。注册用的预授权密钥不会保存。临时模式和仅本次信任的 Headscale 证书不写入持久身份。
- 要更换账号或清除凭据，可在详情页改用手动登录，或在「设置与日志」里点「移除登录凭据」。

### Tailscale 与 Headscale 的本地网络保护

- 默认只连接节点，不发布子网，不提供或使用出口节点。需要访问远程子网时，勾选「接收获准的 IPv4 子网路由」。该选项只控制接收。
- [网段重叠](docs/局域网重叠.png)时，当前物理局域网内的重叠部分默认直连，较大远程网段的其余部分仍可走 VPN。要访问远端同址服务，可配置指定该 VPN 的 TCP 映射。已明确指派的路由和其他 VPN 的授权继续生效。
- Headscale 的证书预检、注册、同步和重连都绑定物理网络。无法确定所需出口时停止本次连接。中继被拒时显示[DERP 提示](docs/中继退避.png)，该中继会暂停重试。中继告警不会注销已登录的设备。

### aTrust 终端身份与授信

同一 VPN 的「固定终端标识」保存在本机配置中。重启、更新主程序或插件、改名和清除密码都会沿用原值。请直接使用原配置，删除重建或改到其他网关会更换标识。可在详情页复制标识供管理员核对。网关撤销授信或改变策略后，仍可能要求重新绑定。

从 aTrust 插件 0.1.6 起，提交账号密码、图形验证码或短信验证码时，PagaLink 会一并请求网关信任本机，无需另行勾选。申请不会额外发送短信。若网关要求短信验证，仍需点击「发送验证码」并输入收到的验证码。

从构建 55 和 aTrust 0.1.11 起，密码登录取得票据后，PagaLink 默认在首次终端上报中向当前 VPN 的登录网关提交本次连接所用物理网卡的 MAC 地址。无论是否需要图形验证码，都无需勾选。无法唯一确定物理网卡时不附带地址。恢复有效会话和刷新资源时不会重新上报。

如果已在官方客户端绑定本机，请保留原 VPN 配置，直接连接。能否复用已有授信取决于网关的识别规则。PagaLink 保留原固定终端标识，不读取官方客户端的数据。

若网关仍要求绑定，请核对当前 VPN 和账号后点击「立即绑定」。若提示需要补充终端信息，确认后会尝试补报本次连接所用网卡的 MAC 地址。确认前取消连接或等待超时，都不会提交绑定申请。失败时可核对提示中的步骤和网关错误码。

从构建 53 和 aTrust 0.1.9 起，若绑定时名额已满，连接详情会显示网关给出的上限和可移除的终端。即使上限只有一台，也请先核对设备名称、系统和绑定时间，再勾选要移除的设备，点击「确认移除并绑定」。网关受理后，所选终端将失去当前账号的授信。取消或超时不会提交移除请求。若网关没有提供可安全区分的设备列表，请联系管理员核对。

文字形式的图形验证码会直接显示输入内容，方便核对大小写。密码、短信验证码和动态口令仍然遮挡。aTrust 图片点选方式保持可用。

是否接受申请、是否需要管理员审批，以及以后能否免短信验证，都由网关决定。未出现图形验证码、短信验证成功或登录成功，都不能证明终端已获授信。

在 [aTrust 连接详情](docs/资源与路由.png)查看「最近一次登录」，可区分恢复会话和重新登录。终端授信回执和二次验证记录仅写入该 VPN 的脱敏登录日志，可从「设置与日志」打开目录。

如果一直要求短信，请管理员按账号、认证域和终端标识核对绑定与审批记录，再检查认证策略中的免二次认证规则及增强认证要求。可参考深信服的[授信回执说明](https://bbs.sangfor.com.cn/atrustdeveloper/appsdk/android/android_sdk_primary_trust_device_auth.html)和[免二次认证策略](https://download.sangfor.com.cn/860aa3df668a4f4ca1d5d44df5b67f7a.pdf#page=166)。

请只在个人设备上开启「自动连接」。服务器如要求新验证，仍需按提示完成。应用不保存验证码，不延长网关规定的有效期，也无法代替官方客户端完成专用终端注册或设备合规检查。参考[深信服授信终端说明](https://download.sangfor.com.cn/860aa3df668a4f4ca1d5d44df5b67f7a.pdf#page=168)。

### 空闲保活

每个连接可以单独设置，默认关闭。打开[编辑连接](docs/空闲保活.png)，勾选「空闲保活」，填写获准检查的目标，例如 `portal.example.com:443`。在「保活间隔（分钟）」中填写正整数，默认 2 分钟，可填 1 至 65535。保存后该 VPN 重新计时，无需断开，其他 VPN 的计时不受影响。

VPN 详情页的[保活倒计时](docs/保活倒计时.png)每秒更新，同时保留上次检查的时间和结果。只要该 VPN 还有活动 TCP 连接，就会[暂停计时](docs/保活暂停.png)。最后一条连接关闭后，按完整间隔重新倒计时。例如间隔为 2 分钟，关闭最后一条连接后从 `02:00` 重新开始。

空闲达到设定间隔后，PagaLink 通过该 VPN 尝试连接指定端口，建连后立即关闭，不发送业务数据。持续空闲时按相同间隔检查。目标失去授权时暂停，断开 VPN 或取消勾选并保存后停止。

模拟活动连接不一定能阻止网关结束会话。长时间保活会占用服务资源，管理员可能看到连接记录。请仅在获得许可后启用。

### 识别 VPN 下线原因

已上线的 VPN 收到明确下线通知后，列表和详情会区分「会话超时」「被强制下线」和「会话已结束」。详情会显示网关提供的具体原因，例如管理员断开或其他设备登录。只有下线事实、没有具体原因时显示「会话已结束」。手动断开仍显示「未连接」。

### EasyConnect 断线重连

已连接的 EasyConnect 会定期复核会话和授权，即使有活动连接也会执行。短暂网络故障会先重试一次只读请求。如果仍然超时或网络中断，已保存密码的 VPN 会自动重连，无需另开「空闲保活」或「自动连接」。每次手动连接后最多重连 5 次，等待约 1、2、4、8、16 秒。点「取消连接」可停止。

首次登录失败、手动断开、管理员踢下线、异地登录、会话到期或网关明确拒绝时均不会自动重连。若网关只断开网络且无法查询下线原因，客户端可能按网络中断处理。未保存密码或网关要求新验证码时，需要手动完成登录。密码提交后若未收到结果，客户端不会再次提交。

重连成功后会重新同步路由。旧的 SSH 会话需要重新打开，网页可手动刷新。单个网站、SSH 或保活目标连接失败不会触发整个 VPN 重连。可在「设置与日志」中查看该 VPN 的断开原因和重连次数。

### aTrust 企业账号登录

详情页显示当前 VPN 的登录账号。填写 `alex.z` 时，无域后缀的入口使用 `alex.z`，选择 `dept` 域后使用 `alex.z@dept`。账号已有相同后缀时只保留一次。

初次添加 VPN 时，建议将「认证域」留空，保存后直接点「连接」。如需确认登录入口，可在未连接 VPN 的详情页点[查看登录方式](docs/查看登录方式.png)。此操作只向网关读取登录配置，不提交账号或密码。入口名称和认证域可能不同，例如「员工统一认证」的域可以是 `Staff`。请勿根据公司名称、网址或列表顺序推断认证域。外部账号的域后缀可参阅[深信服账号密码认证说明](https://bbs.sangfor.com.cn/atrustdeveloper/pcsdk/docs/3.Windows%E9%9B%86%E6%88%90%E6%8C%87%E5%8D%97/3.4.1%E7%94%A8%E6%88%B7%E5%90%8D%E5%AF%86%E7%A0%81%E8%AE%A4%E8%AF%81.html)。

- 交互登录时先读取密码入口。只有一个匹配的入口时自动选用，有多个时先选择账号所属的认证域，再输入账号和密码。「无域后缀」也可单独选择。切换入口会清空密码。提交后 VPN 会记住选定的域。已保存的密码或有效会话可用于下次连接。
- 若平时的入口只列在「其他方式」下，或不确定该选哪项，请先向管理员确认。这一版无法完成浏览器单点登录。收到拒绝后不会切换到另一个域自动重试。
- 遇到[点选验证码](docs/点选验证码.png)，按图片提示依次点击，核对圆点编号后点「提交验证」。可点「撤销」去掉最后一点，或「重选」清空本次选择。文字图片请切换到「输入文字」。切换方式会清空之前的输入。

### aTrust 没收到短信

当网关要求短信二验时，先显示[发送确认](docs/短信确认.png)。只有点「发送验证码」才会发起本轮取码请求。在点击之前取消连接或等待超时，PagaLink 不会主动取码。确认后每轮只申请一次，切换页面和倒计时结束都不会重发。

「输入剩余」是 PagaLink 等待输入的时间。网关受理请求后，运营商仍可能延迟或未送达。若网关明确提示上一条验证码仍有效，按提示使用上一条。

如提示次数已达上限、请求过于频繁或发送失败，请先停止重试。可在「设置与日志」查看对应 VPN 的日志和脱敏报告，按时间请管理员核对网关、短信平台的发送及投递记录。aTrust 的[用户日志](https://bbs.sangfor.com.cn/atrustdeveloper/syslog/%E6%96%87%E6%A1%A3/1%20%E7%94%A8%E6%88%B7%E6%97%A5%E5%BF%97/1.3%20%E6%97%A5%E5%BF%97%E7%B1%BB%E5%9E%8B/1.3.13%20%E5%85%B6%E4%BB%96.html)中，`user.sms_send_over_limit` 表示验证码发送次数已达上限。实际限制以企业配置为准。

### EasyConnect 登录

保存配置后直接点「连接」。如需单独排查登录入口，可在未连接的 VPN 详情页点[检查网关](docs/检查网关.png)。这项检查会校验证书并读取登录入口和密码配置，不会取用已保存的密码或提交账号。

如果刚连上就断开，重新连接后在「资源与路由」点「刷新」，可立即执行与约每 30 秒一次的自动检查相同的操作。收到有效资源后，「最近同步」更新为本机时间。若网关的会话状态响应无法识别，客户端会用当前会话重新读取三层隧道配置和资源，确认有效后继续。明确过期、被替换、被拒绝或无法确认时会停止连接并提示原因。

使用 IP 和自定义端口时，请保留管理员提供的端口。若网关有对应的证书域名，优先使用管理员确认的域名。

### 信任指定 VPN 的网关证书

以下流程适用于 aTrust、EasyConnect、FortiClient、AnyConnect 和自建 Headscale。默认检查证书链、域名或 IP 和有效期。如果网关使用自签名证书、内部签发的证书，或按 IP 访问时名称不匹配，可按以下步骤仅信任当前网关的这张证书。官方 Tailscale 不提供证书例外。PagaGateway 在编辑页单独绑定完整证书指纹。

1. 点「连接」。遇到上述情况，PagaLink 会在向网关提交账号和密码前弹出[证书确认框](docs/连接时确认证书.png)。aTrust 读取认证域时也可能需要确认。
2. **请通过独立渠道向管理员核对地址、端口和完整 SHA-256 指纹。** 可点「复制指纹」取得全部 32 字节。无法核实时点「取消连接」或按 Esc。
3. 核对一致后点「信任并继续连接」，无需再输一次密码。默认仅信任本次连接。勾选「记住此 VPN 的证书，下次连接不再提示」后，同一 VPN 连接相同地址、端口和证书时免确认。HTTP 入口会保存弹窗显示的同主机 HTTPS 地址及端口。

同一网关的其他 VPN 仍需独立确认。应用不会安装系统根证书。也可在连接前通过只读检查进入[证书核对页](docs/网关证书不匹配.png)，勾选「我已核对完整指纹」并点[信任此证书](docs/信任网关证书.png)。

已记住的登录网关证书发生变化时连接会被拦截。向管理员确认换证后，断开 VPN，点「查看证书」→「撤销信任」，重新连接并核对新指纹。登录网关的过期或尚未生效证书不能确认。登录中确认当前证书可保留同一身份的已存密码。通过单独检查保存证书或撤销信任会移除旧凭据。更换协议、主机或端口会移除原证书信任。

### aTrust 接入节点证书

登录网关和传输业务流量的接入节点可能使用不同证书。默认情况下，访问内网页面或点击「路由诊断」里的「验证目标 TCP」时，PagaLink 会优先尝试同组可通过校验的地址。若没有可用地址且检测到可核对的过期证书，会自动弹窗，无需先检查网关。「检查路径」本身只查询本机规则。

- 先核对本机时间，并通过独立渠道向管理员核对节点地址、端口和完整 SHA-256 指纹。无法核实时点「取消访问」或按 Esc，VPN 保持在线。请管理员尽快更新证书链。
- 核对一致后点「信任并继续连接」。默认只在本次 VPN 连接期间有效，断开后清除。若浏览器已超时，可刷新页面。
- 勾选「记住此 VPN 的节点证书，下次不再提示」后，重启仍可使用。仅对该 VPN、网关、节点地址与端口、证书及证书链生效。遇到其他过期节点或已更换的过期证书时需重新核对。尚未生效的证书无法确认。
- 断开 VPN 后在详情页点「查看节点证书」→「撤销节点信任」。此操作保留已保存的登录密码。

如果确实需要自动接受该 VPN 的所有接入节点证书，在[编辑连接](docs/接入节点校验.png)中勾选「跳过接入节点证书校验」，保存后重新连接。新节点、换证、证书过期、尚未生效、签发者不受信任或名称不匹配时都不会再请求确认。**开启后无法核实节点身份，冒充节点可能获取会话信息和业务数据。** 建议优先更新证书。该选项默认关闭，只影响当前 aTrust 连接的数据节点，登录网关仍会校验，短信验证策略不变。取消勾选后恢复原有的证书校验和已记住的单节点例外。

各协议的失败提示及排查方法见[网关验收清单](docs/网关验收.md)。反馈问题时可在「设置与日志」核对构建号，提供错误类别即可，无需发送账号或密码。

## 使用 VPN 连接

| 协议 | 已接入路径 | 限制 |
| --- | --- | --- |
| aTrust | 密码、短信和图形挑战，恢复有效会话，网关确认后直接上线，原生域名服务和授权 TCP，网关指定 DNS | 未提供浏览器 SSO、设备合规或 L3-only 资源。上游没有独立注销接口，退出即结束会话进程。勾选自动连接后在本机加密保存可恢复的会话和终端识别信息 |
| EasyConnect | 密码和交互挑战、HTTPS 会话状态、用户态 L3、VPN 内 IPv4 DNS 与 TCP、注销 | 仅处理语义明确的授权，静态记录或 A 记录的实际地址及 CNAME 也须获准。未启用旧式 TIMQ 续期，过期须重新登录。数据通道仍有旧版协议兼容风险 |
| [FortiClient](docs/新增连接.md#forticlient) | FortiGate SSL VPN、Realm、密码、动态码、PPP 和隧道 DNS | 不支持 IPsec、浏览器 SSO 或客户端证书登录 |
| [AnyConnect](docs/新增连接.md#anyconnect) | 用户组、XML 表单、密码、动态码、TLS 上的 CSTP 和分域 DNS | 不支持浏览器 SSO、客户端证书、DTLS 或强制终端检查 |
| [Tailscale](docs/新增连接.md#tailscale-和-headscale) | 官方与 Headscale、自动保存设备身份、节点 IPv4、MagicDNS、可选子网和本地直连保护 | 实验性，使用预授权密钥注册。无浏览器登录、出口节点和外部入站服务 |
| [PagaGateway](docs/新增连接.md#pagagateway) | 中转服务、指定 Client ID、访问令牌、远端域名解析与 TCP | 没有自动资源发现。需指定验证目标，其他目标需手动维护并通过远端授权 |

- **macOS** 直接从虚拟网卡收包，不监听 SOCKS5 端口。请取消浏览器、系统或其他应用中手动指向旧 PagaLink 端口的代理设置，例如 `127.0.0.1:28080`。使用系统 DNS，直接打开业务地址。
- **Windows 和 Linux** 使用统一 SOCKS5 入口，默认停用，启用时从配置端口开始避让已占用端口，初始值为 `28080`。业务应用填写 `127.0.0.1`、实际端口、用户名 `pagalink` 和该页复制的随机代理密码。按域名分流时选择远程解析（SOCKS5h）。入口只支持 CONNECT、IPv4 和域名。监听器重建时密码会轮换。
- **固定 TCP 映射**适合不支持代理的数据库或 SSH 工具。例如，将两个 VPN 的 `db.corp.test:5432` 分别映射到本机端口 `15432`、`25432`。可先用「验证目标 TCP」检查可达性，再按需启用。**映射没有额外认证，同机其他进程也能使用该端口。** 连接时仍须保留原服务端证书名称或 SSH 主机密钥校验。多用户机器可在设置里整体禁用映射。
- **多 VPN 并行**可在概览勾选 VPN 后连接。可以同时连接同一种类型的不同服务，也可混合使用六种类型。例如，为 Tailscale 官方网络和自建 Headscale 各建一个 VPN。每个 VPN 单独运行，分别管理身份、证书、路由和 DNS。网关本身的多端登录限制仍然适用。
- **更换协议、网关、账号或认证域**将清除旧密码与会话并停用该配置的固定映射。请重新核对手动路由、首选 VPN 及原有归属规则。

### 排列 VPN 和使用托盘

- 在「连接概览」点击「连接全部」或「全部断开」后，先核对弹框中的 VPN 数量，再确认操作。点击「取消」或按 Esc 可返回概览。单条操作和「连接所选」仍可直接执行。
- 在「连接概览 → VPN 连接」或左侧「我的 VPN」中，拖动名称或六点手柄到目标行。两个列表和托盘使用同一顺序，重启后保留。排序不会改变首选 VPN 或切换已建立的连接。
- 托盘菜单显示网络入口状态和在线数量。展开某个 VPN 可以查看详情、连接、去验证、取消连接或断开。也可以直接打开「统一路由」「路由诊断」和「设置与日志」。
- 托盘图标右下角的**绿点**表示虚拟网卡正在接管流量，包括已回退到「仅 VPN 流量」的情况。**黄点**表示至少一个 VPN 已连接，虚拟网卡尚未运行。两者都未就绪时不显示圆点。各 VPN 的具体状态请展开托盘菜单查看。
- 托盘可用时，关闭窗口会保留连接。macOS 上点击红色关闭按钮或按 ⌘W 会收进菜单栏并隐藏程序坞图标。点击黄色最小化按钮仍保留图标。从菜单栏选择「显示 PagaLink」可恢复窗口和图标。
- 电脑唤醒后，即使 IP 没变，也会分别复核各 VPN 和原先启用的虚拟网卡。健康的连接会尽量保留。只有发生可重试网络故障的会话才尝试重连。手动断开、网关强制下线或会话过期不会自动重新登录。数据库连接若已中断，请先确认事务状态，PagaLink 不会自动重放 SQL。
- Linux 使用 StatusNotifierItem 托盘。若桌面没有提供托盘，关闭最后一个窗口会断开连接并退出。需要保留连接时可最小化窗口。
- 在托盘或「设置与日志」选择「退出 PagaLink」，或在 macOS 按 ⌘Q，会断开全部 VPN，关闭本地入口并停用虚拟网卡。更换应用时请等旧版完全退出，再打开新版并核对「设置与日志」中的构建号。

### 应用更新

在「设置与日志 → 应用更新」查看当前版本、检查新版本或打开 [GitHub 发布页](https://github.com/mingdraw/PagaLink/releases)。默认每次启动检查一次正式版，可随时关闭，关闭后仍能手动检查。检查只请求公开的发布信息，不上传 VPN 配置、凭据或日志。

发现新版本时可以先查看更新说明，选「稍后」继续使用。点击「下载更新」后可查看进度或取消。下载和检查不会断开 VPN。完成工作并断开全部 VPN 后，点击「重启并安装」。客户端会先验证安装包和插件，再关闭入口、替换应用并重新打开。macOS 网卡组件仍需按提示手动更新。

自动安装需要保留原应用目录的名称和完整内容，并确保上级目录可写。请把个人文件放在应用目录外。若提示额外文件、签名异常或插件将降级，自动安装会停止。版本选择、回退和发布方法见[自动更新与发布](docs/自动更新.md)。

## 统一路由和域名解析

在[统一路由](docs/统一路由.png)切换「在线路由」「路由冲突」「已存首选」，每页显示 10 条。可按「全部」「IP」「域名」筛选，搜索 VPN 名称、协议、地址、网段、域名、端口或 `主机:端口`。输入具体 IP 也会匹配覆盖它的网段。用空格组合条件，例如 `研发 10.16.8.20:5432`。点击有冲突或首选的路由可查看对应范围，点击自动选路的行可打开所属 VPN。

1. VPN 就绪后自动注册在线路由，断开时移除。在[路由冲突](docs/路由冲突.png)中点击 VPN 名称即可保存或切换首选，只影响重叠的地址或域名与端口。可在[已存首选](docs/已存首选.png)查看状态或取消。首选 VPN 断开或撤回路由后，新请求按剩余路由选择，只有一个可用 VPN 时自动使用。多个候选仍有冲突时需重新选择。首选恢复可用后自动生效，已有 TCP 连接不会迁移。
2. 连接和刷新时自动读取网关发布的域名、静态记录和 DNS 规则。EasyConnect 使用该 VPN 的静态记录和隧道内 DNS。aTrust 优先由获准节点处理已发布的域名，其他绑定域名需要静态记录或可通过该 VPN 访问的网关 DNS。解析出的 IP、端口和别名链仍需满足 VPN 策略。解析失败时不会把该查询改发给公共 DNS。
3. 在对应 VPN 的[资源与路由](docs/资源与路由.png)查看网关条数和最近同步时间。需要补充规则时点[添加路由](docs/添加路由.png)，选择「域名或 IP 绑定」。填 `db.corp.test` 或 `*.corp.test`，端口留空匹配全部已授权 TCP 端口。通配符只匹配子域名，根域 `corp.test` 需要单独添加。可用「路由诊断」预览归属。手动规则和 TCP 映射置顶显示，[离线时](docs/离线路由.png)也可查看和移除。
4. 网关认证和通道正常但[没有发布 TCP 路由](docs/空路由.png)时，连接保持在线。EasyConnect 会读取下发的 L3 网段，仍为空时可按管理员提供的 IPv4、网段和端口添加「手动 IP 路由」，也可添加指向指定 IP 的「TCP 映射」。aTrust 依赖网关的应用和服务节点。空路由不会自动获得任意地址的访问权。

### macOS 虚拟网卡

请运行完整的 `PagaLink.app`，在「连接概览」手动[安装组件](docs/安装网卡组件.png)。组件按需运行。停用虚拟网卡或退出应用会撤下虚拟网卡、临时路由和分域 DNS。退出后保留已安装组件和所选接管范围，下次启动需要手动启用虚拟网卡。仅停用网卡时，手动启用的固定 TCP 映射仍独立工作。

应用按本次签名和当前 Mac 用户核对组件。更换构建或用户后，若提示不匹配，请点「更新组件」。要卸载，先停用虚拟网卡，再点「卸载组件」。安装、更新和卸载需要管理员授权。

| 接管范围 | 流量处理 |
| --- | --- |
| 仅 VPN 流量（默认） | 只接管 VPN 关联的 IPv4 网段和指定域名，普通外网沿用系统路由和 DNS。 |
| 全部流量 | 虚拟网卡接收可用网络上的 IPv4 和 IPv6 单播 TCP、UDP 流量。命中 VPN 规则的 TCP 连接交给对应 VPN，未命中规则的连接绑定原网络出口。VPN 拒绝或解析失败时不会改为直连。 |

两种模式都保留回环、链路本地、默认网关、系统 DNS 和已识别网关地址的原有路径。遇到普通网页无法打开时，选择「仅 VPN 流量」或停用虚拟网卡。全流量出口或路由检查不通过，或者 30 秒内连续连接至少三个不同的普通目标 IP 均失败时，应用会尝试回退到「仅 VPN 流量」。回退后可点「重试全部流量」，也可以点「仅 VPN 流量」保存该选择。若基础路由或分域 DNS 也未通过检查，应用会停止虚拟网卡并显示原因。

虚拟网卡运行期间，网关认证、授权刷新和接入节点连接使用原网络出口，避免再次进入 VPN 分流。若登录后出现超时，可在「资源与路由」点击「刷新」，查看「最近同步」时间是否更新。

如果 VPN 已连接但页面没有响应，在「路由诊断」保留「统一路由」，输入实际的 `主机:端口`，点击「检查路径」。这里显示本机选路、授权和本次会话里该目标最近的连接结果，不发起网络请求。「已授权」只表示匹配了已加载的资源。需要单独确认端口时，点击「验证目标 TCP」，客户端会通过所选 VPN 连接该端口并立即关闭，不请求网页，也不会改走其他 VPN 或直连。手动验证的结果单独显示。

受管域名的 A 查询先返回 `198.19.0.0/16` 内的临时地址，TCP 建连时按原域名和端口选择 VPN 并在其内部解析。临时地址只供本次运行使用，请勿保存为服务 IP。遇到地址池冲突或无法授权时，请先停用虚拟网卡。可用指定 VPN 的固定 TCP 映射访问获准服务。

虚拟网卡为实验功能。更具体的系统路由仍可能优先，例如局域网直连网段。应用自行使用 DoH、DoT 或缓存的外部 IP 时可能无法按域名分流。虚拟网卡只处理未分片的 TCP、UDP，不转发 ICMP。业务 VPN 目前仅支持 IPv4 和域名 TCP，不能承载通用 UDP 或 IPv6 业务。

## 从源码构建

开发环境使用 Rust 1.100.1、GPUI Kit 1.1.0 和 Python 3.11 或更新版。macOS 建议 15 或更高版本并配备 Xcode 命令行工具。Windows 需要对应架构的 MSVC、Visual Studio C++ 桌面工具、含 fxc.exe 的 Windows SDK 和 CMake。Linux 需要 Clang、CMake、pkg-config、字体、XKB、X11、Wayland 和 D-Bus 开发库，Ubuntu 安装命令见[验证工作流](.github/workflows/verify.yml)。运行应用无需 Python。

发布页的 `Source code (zip)` 和 `Source code (tar.gz)` 包含对应标签的源码、构建脚本和 `Cargo.lock`。解压后，在项目根目录运行 `cargo fetch --locked` 获取依赖源码。需要离线构建时，可再运行 `python3 scripts/package-source.py` 生成包含依赖的本地归档，用 `python3 scripts/verify-package.py --source-only` 校验。

```sh
cargo build --locked --workspace
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

直接运行 `target/debug/pagalink-desktop` 或 Windows 对应的 .exe 即可。主程序和各个 `pagalink-session-<类型>` 插件放在同一目录，Windows 文件名带 `.exe`。运行 `target/debug/pagalink-desktop --check-plugins` 可离线核对真实 VPN 插件版本和通信兼容性。此命令不打开配置库或连接网关。

### 单独更新 VPN 插件

维护者可以用独立的 Git 标签生成[单插件更新副本](docs/自动更新.md#单独发布一个插件)。使用者无需安装 Git，退出原应用后打开副本即可。插件管理页的「重新读取」只核对本机文件。

每种类型有独立的可执行程序和版本。可选 `atrust`、`easyconnect`、`forticlient`、`anyconnect`、`tailscale`、`pagagateway`。Headscale 属于 `tailscale`。协议库升级且接口兼容时，只需构建相应插件。模拟测试使用独立的 `pagalink-session-demo`。

**从构建 38 起可按插件混用兼容版本。** 当前主程序和插件支持 IPC 20 至 24，每次连接选择双方支持的最高版本。aTrust 的「立即绑定」至少需要 IPC 22，「确认移除并绑定」至少需要 IPC 23，分步拒绝提示需要 IPC 24。密码登录默认上报网卡地址需主程序和插件均支持构建 55 新增的可选能力。没有共同版本或缺少必要能力时，仅该插件的连接会在发出凭据前停止。构建 37 及更早的 IPC 19 仍需完整更换应用。[兼容范围和验收方法](docs/VPN插件.md#插件通信兼容性)。

```sh
python3 scripts/build-release.py --plugin tailscale
python3 scripts/build-release.py --plugin pagagateway
```

每条命令只构建所选插件。macOS 和 Linux 默认输出到 `target/release/`，Windows 静态链接 C 运行库，输出到 `target/<架构>-pc-windows-msvc/release/`。执行 `python3 scripts/targets.py --release-dir` 可查看本机路径。已有本地运行包时，可以直接用下面的命令完成单插件构建、组装和校验。示例针对构建 38，换成实际底包目录和未使用的输出目录即可。

```sh
python3 scripts/update-plugin.py atrust --from-dir dist/build-38 --out-dir dist/trial-atrust
```

脚本保留原包，在副本中更新插件和许可清单，macOS 重新临时签名。校验通过后生成 `dist/trial-atrust/PagaLink.app`。在 Windows 或 Linux 上，`--from-dir` 指向解压后的应用目录的上一级，目录名见[更新说明](docs/自动更新.md#使用者如何更新)。请使用可信源码和本地底包，勿直接覆盖已签名应用内的文件。可在旧版继续连接时准备新包，切换应用前需完全退出，连接会随退出关闭。回退时重新打开原包。打开「插件管理」可核对本机版本。详见[插件架构与接入](docs/VPN插件.md)。

### 界面检查和打包

修改[应用图标绘制脚本](scripts/brand.swift)后，在 Mac 上运行 `bash scripts/brand.sh`，重新生成 macOS 的 ICNS、Windows 的 ICO 和窗口内的 PNG。[托盘图标](packaging/PagaLink-tray.svg)单独使用 SVG，修改后重新编译桌面程序即可。macOS 由系统根据菜单栏背景调整图标颜色，Windows 沿用蓝色。

在 Mac 上可用以下调试命令复核常规窗口和最小窗口的布局。自动检查使用独立临时配置，不启用系统虚拟网卡，将应用自身绘制的窗口画面和托盘预览 `tray.png`、`tray-vpn.png`、`tray-tunnel.png` 保存到 `target/visual-check/` 下的 `normal` 和 `small` 目录。

```sh
cargo build --locked -p pagalink-desktop -p pagalink-session --features pagalink-desktop/visual-check
target/debug/pagalink-desktop --render-check
target/debug/pagalink-desktop --render-check --small
```

| 操作 | 命令 |
| --- | --- |
| macOS 生成临时签名的 `dist/PagaLink.app` | `bash scripts/package-macos.sh` |
| macOS 按当前构建号单独生成运行包，保留默认目录中的应用 | `PAGALINK_APP_BUILD=$(plutil -extract CFBundleVersion raw -o - packaging/macos/Info.plist) bash scripts/package-macos.sh` |
| Windows 生成 `dist/PagaLink-Windows-x64` 或 `dist/PagaLink-Windows-arm64` | `./scripts/package-windows.ps1` |
| Linux 生成 `dist/PagaLink-Linux-amd64` 或 `dist/PagaLink-Linux-arm64` | `bash scripts/package-linux.sh` |
| 校验当前运行目录、制作发布包并逐文件复核 | `python3 scripts/verify-package.py --app-only --pack` |
| macOS 普通用户模拟采样 | `python3 scripts/measure-macos.py` |
| macOS 核对应用签名并直接运行自动检查 | `python3 scripts/verify-package.py --app-only --smoke` |
| macOS 校验安装脚本与临时套接字，不安装组件 | `python3 scripts/check-macos-service.py` |
| aTrust 和 EasyConnect 本机 HTTPS 登录与错误分类 | `cargo test --locked --release -p pagalink-session --test gateway_login` |
| 插件身份、缺失、替换和旧帧拒绝 | `cargo test --locked -p pagalink-session --test plugins` |
| 四种新增连接的跨进程回环验证 | `cargo test --locked -p pagalink-session --test protocols` |
| macOS 直接检验构建 39 内的六种协议、插件握手和隔离 | `PAGALINK_APP_BUILD=39 PAGALINK_TEST_APP=1 cargo test --locked -p pagalink-session --test plugins --test gateway_login --test isolation --test protocols` |
| 用保留的构建 38 和 39 交叉检查主程序、插件与双模拟会话 | `python3 scripts/test-ipc-compat.py --baseline dist/build-38 --current dist/build-39 --smoke` |
| 本机独立 Headscale、PagaGateway 服务联调 | 按[回环联调说明](docs/网关验收.md#可重复的本机联调)分别运行四个可选用例 |
| 进程隔离、回环 TLS 与压力测试 | `cargo test --locked --release -p pagalink-session --test isolation -- --nocapture` |
| 八小时双会话模拟 | `cargo test --locked --release -p pagalink-session --test soak -- --ignored --nocapture` |
| 长测期间采样进程资源（macOS） | `python3 scripts/measure-macos.py --soak-sample` |
| 等待 120 秒验证挑战过期 | `cargo test --locked --release -p pagalink-session --test isolation t08_expired_code -- --ignored` |

在 `isolation` 和 `soak` 命令前设置 `PAGALINK_TEST_APP=1` 可直接测试运行包内的会话进程。此时长测采样使用 `python3 scripts/measure-macos.py --soak-app-sample`。在长测命令前加 `PAGALINK_SOAK_CHANGES=1` 可模拟连续的网络变化通知。

本机默认只生成应用和随附许可，制作安装包时需额外运行上表的 `--pack`。macOS 使用本地临时签名，尚未进行 Developer ID 签名和公证。Windows 便携包未签名。推送版本标签后，[发布工作流](.github/workflows/release.yml)验证并上传三个系统的六个原生安装包和 `checksums.txt`。

## 本机数据与回滚

| 平台 | 数据目录 |
| --- | --- |
| macOS | `~/Library/Application Support/app.PagaLink.PagaLink/` |
| Windows | `%LOCALAPPDATA%\PagaLink\PagaLink\data\` |
| Linux | `$XDG_DATA_HOME/pagalink/`，默认 `~/.local/share/pagalink/` |

配置保存在 `config.sqlite`，包含 VPN 名称、网关、账号、终端标识、已确认的证书指纹、映射、规则和偏好。首次保存四种新增类型时数据库使用版本 9。配置文件未做全库加密，请按内部资料保护。macOS 使用钥匙串保存随机主密钥，数据库分项加密保存用户选择记住的密码、访问令牌、设备身份和会话。Windows 使用系统凭据库，Linux 使用 Secret Service。验证码、点选位置和预授权密钥不保存。移除登录凭据或删除 VPN 会撤销引用。若系统暂时拒绝删除原凭据，客户端会提示，并在下次启动或保存时重试清理。

「设置与日志」中的「诊断预览」显示本机配置的 VPN 名称。反馈时请使用「复制脱敏报告」，复制内容会将名称替换为 VPN 1、VPN 2 等编号。

在「设置与日志」的[日志目录](docs/日志目录.png)找到对应 VPN，点「打开目录」。如需反馈，请先核对内容，只分享故障发生日期的日志。记录按 UTC 日期写入数据目录下的 `logs/vpn-<编号>/YYYY-MM-DD.log`，保留当天和前 6 天。改名沿用原目录，更换网关或协议后使用独立目录。点「打开 logs」可查看所有目录，包括尚在保留期的旧记录。

日志包含构建号、连接阶段、错误类别、路由版本、流量统计、短信请求回执及检查结果。日志不含账号、密码、验证码、会话令牌、网关地址或业务目标。应用不会自动上传。

升级前先明确退出应用，备份整个配置目录和现用程序。回退时先退出，再恢复相互匹配的程序和配置快照。旧版本拒绝打开比自身更新的数据库。已被移除的系统密码不能靠恢复 SQLite 取回。卸载前可在设置中移除已保存的密码，并在「连接概览」停用和卸载组件。退出后按保留需要处理应用和配置目录。

## 工程和许可

参见[实现说明](docs/实现说明.md)、[验收记录](docs/验收记录.md)和[真实网关验收清单](docs/网关验收.md)。本项目自有实现采用 [AGPL-3.0-only](LICENSE)。整包还包含 GPLv3 与 AGPLv3 组合条款的第三方组件，详见[第三方声明](THIRD_PARTY_NOTICES.md)、[aTrust 修改记录](third_party/libreatrust-core/PAGALINK.md)、[EasyConnect 修改记录](third_party/ec-compat/PAGALINK.md)和[Tailscale 修改记录](third_party/tailscale-rs/PAGALINK.md)。
