# 自动更新与发布

## 使用者如何更新

**从 v0.1.x 升级前，请退出应用并[备份配置目录](../README.md#本机数据与回滚)。** 桌面端迁移到版本 17 的数据库后，旧版无法打开。Windows 和 Linux 从 v0.1.5 起、macOS 从 v0.1.4 起，可在「设置 → 应用更新」中升级。从 v0.1.x 升级需要完整包，v0.2.0 起支持增量更新。

Windows 和 Linux 的 v0.1.4 及更早版本会拒绝新增的 `pagalink-network-service`，macOS 的 v0.1.3 及更早版本会拒绝新增的 Mihomo 插件。请保留旧副本，按[安装说明](../README.md#下载与安装)手动更换完整应用。恢复旧配置后可能需要重新登录。Windows 和 Linux 的网卡服务首次升级到通信协议 2 时需手动更新组件并授权。

首次安装需要从 [PagaLink Releases](https://github.com/mingdraw/PagaLink/releases) 取得对应平台的完整应用。从构建 51 起，程序按系统和处理器架构选取安装包。使用构建 50 的用户请手动更换同版本的新包。在「设置 → 应用更新」查看当前版本和发布说明。每次正常启动默认检查一次。关闭「启动时检查新版本」后仍可手动检查。

1. 发现新版后点横幅「查看更新」、顶栏版本角标或命令面板中的「应用更新」，直接在当前页面打开更新弹窗。选「稍后」会收起本次横幅提示，仍可从顶栏角标或设置页继续操作。
2. 点「下载更新」。下载可取消，期间可以继续用 VPN，退出应用后需要重新下载。更新请求不读取系统代理，始终按系统路由直连（启用「全部流量」虚拟网卡与「流量出口」时随系统流量走出口），强制 HTTPS 并核对受信任跳转域名。
3. 下载并完成 SHA-256 校验后，若仍有在线 VPN，可在弹窗或设置页直接点「断开全部 VPN」（需二次确认），断开后原地点击「重启并安装」。程序先验证新版本，通过后关闭本机入口并重启。不要自行结束进程。
4. 核对设置页版本和「插件管理」中的本机版本。macOS 若提示网卡组件授权身份变化，请在「连接概览」手动更新组件。应用更新不请求管理员权限。

| 平台 | 正式版附件示例 | 安装包内的目录名 |
| --- | --- | --- |
| Linux x86-64 | `pagalink_v0.2.1_linux_amd64.tar.gz` | `PagaLink-Linux-amd64` |
| Linux ARM64 | `pagalink_v0.2.1_linux_arm64.tar.gz` | `PagaLink-Linux-arm64` |
| macOS Intel | `pagalink_v0.2.1_macos_amd64.dmg` | `PagaLink.app` |
| macOS Apple 芯片 | `pagalink_v0.2.1_macos_arm64.dmg` | `PagaLink.app` |
| Windows x64 | `pagalink_v0.2.1_windows_amd64.zip` | `PagaLink-Windows-x64` |
| Windows ARM64 | `pagalink_v0.2.1_windows_arm64.zip` | `PagaLink-Windows-arm64` |

Windows 新版更新器允许自定义安装文件夹名，例如 `D:\工具\我的 VPN\PagaLink.exe`。保留主程序文件名和内部目录结构。安装、重启和失败回滚都使用当前文件夹名。移动或改名后，已安装的虚拟网卡服务可能要求在「连接概览」重新授权新路径。macOS 和 Linux 仍需保留表中的原始目录名。

**Windows v0.2.1 及更早版本内置的更新器仍要求原目录名。** 如果已改名，请先从托盘退出，恢复表中的原目录名并重新打开，或手动下载新版完整 ZIP 到新目录，完整解压后再启动。仅关闭窗口通常会保留托盘和 VPN。

下载前会检查应用文件清单，并在应用的上级目录试建和清理临时目录。安装时再次检查。请将个人文件另存，不要在应用目录中添加链接。如果提示缺少插件或资源，请检查安全软件隔离记录，并从发布页重新解压完整安装包。如果上级目录不可写，请把整个应用放到当前用户有写入权限的位置。

## 版本和安装校验

- [检查请求](../apps/desktop/src/update/release.rs)只读取 [GitHub 最新正式版接口](https://docs.github.com/en/rest/releases/releases#get-the-latest-release)。仅接受高于当前版本的 `v主版本.次版本.补丁版本`，例如 `v0.1.1`。同为 0.1.0 的不同本机构建号不会互相触发更新。尚无正式版、请求受限和检查失败会分别提示。
- 客户端使用 HTTPS，无需登录 GitHub，不带 VPN 材料，不使用网关证书例外，也不读取系统代理（`no_proxy()`；启用「全部流量」虚拟网卡与「流量出口」时随系统路由经过出口），同样强制 HTTPS 并限制跳转域名。发布正文以安全受限的 Markdown 渲染（支持标题、加粗、斜体、删除线、行内代码、嵌套列表、引用/提示框、代码块和分隔线），不加载远程图片或执行正文链接，最多展示 80 行非空内容，可打开固定的 GitHub 发布页看全文。安装包必须是指定仓库、标签和平台下唯一的已上传附件。下载只跟随 GitHub 发布资源域名的 HTTPS 跳转。
- 安装包上限 512 MiB，下载时核对字节数与 GitHub 返回的 SHA-256。[解压](../apps/desktop/src/update/package.rs)只写入同卷临时目录，展开总量上限 1 GiB。检查文件清单、程序架构、内置版本和插件实际握手，macOS 还检查应用标识、签名及已有开发团队身份。新版中任何生产插件较旧时，停止自动安装。
- 当前信任发布仓库及其 GitHub 元数据。摘要和安装包来自同一发布渠道，摘要只用于完整性核对。macOS 包使用临时签名，未经 Developer ID 签名或公证。Windows 便携包未添加发布者签名。维护者应保护发布标签和工作流写入权限。
- [macOS 和 Linux](../apps/desktop/src/update/install.sh) 以及 [Windows](../apps/desktop/src/update/install.ps1) 的替换脚本编译进当前应用。安装包验证通过后，Windows 最多等待 30 秒让 PowerShell 更新程序就绪，macOS 和 Linux 最多等待 5 秒。更新程序未能启动、提前退出或就绪超时，都会停止安装并保留原应用。
- 原进程正常交接并退出后，脚本将旧目录移入临时目录的 `previous`，再移入新版。新程序在主窗口打开前退出时尝试恢复原版本。收到启动回执才清理备份。若进程存活但 60 秒内没有回执，脚本保留同级 `.pagalink-update-*.noindex/previous`，不强行终止应用。
- 替换只处理程序目录。回退不恢复配置、凭据或系统组件。重要升级前应备份[本机数据](../README.md#本机数据与回滚)。如果替换期间系统断电或文件被占用，请先退出全部实例，核对原目录和备份，再手动还原完整程序。

### 组件版本和增量更新

生产插件各自使用 `adapters/<id>/Cargo.toml` 的版本，演示插件使用 `tests/fixtures/Cargo.toml` 的版本。网卡助手使用独立的 [network-version.txt](../packaging/network-version.txt)，初始版本为 `1.0.0`。修改某个组件的对外行为时递增对应版本。网络服务的通信协议另用 `pagalink_tun_protocol::VERSION` 标记。仅桌面版本递增时无需连带修改组件版本。

[构建脚本](../scripts/components.py)按平台记录组件版本、源码、依赖和构建输入的摘要。正式桌面构建先检查上一份较低版本的 Latest 正式包，核对 GitHub 文件摘要、清单与解包后的组件。只有输入和产物校验均通过才原样复用。缺少可用基线时从源码编译。共享代码或依赖变化可导致同版本插件重编译。新包仍检查每个正式插件的握手版本和网卡助手版本。

每个完整安装包另有同名加 `.json` 的清单和加 `.parts` 的分段文件。清单绑定完整包和分段文件的 SHA-256，每条记录包含相对路径、原始大小、SHA-256、压缩偏移和长度。分段文件由逐文件独立的 gzip 数据流组成。两份附件与完整包共用 GitHub 正式发布的信任边界。只需手工安装时仍下载完整安装包。

首次从旧版升级使用完整包。支持增量下载的客户端核对清单后按摘要复制本地匹配文件到匿名临时文件，仅通过 HTTP Range 获取变化部分，合并相邻区间。缺少增量附件、清单不匹配、服务器不支持分段、数据损坏或下载量不小于整包时改用完整包。若安装阶段未通过预检，下次点击下载会改用完整包。两种方式都要检查目录、架构、插件握手和版本，macOS 还检查签名。旧目录只在交接后整体替换，运行中的插件不被覆盖。

### 新增随包资源

Windows / Linux 的服务程序按独立 Cargo 构建生成，与主程序同目录分发。Linux 包另带 systemd unit 和 polkit 策略。完整清单由[打包脚本](../scripts/archives.py)和[客户端](../apps/desktop/src/update/package.rs)逐项核对。服务及策略归入桌面组件，不能通过单插件更新替换。请从已包含这些文件的兼容底包制作单插件升级。

Windows / Linux 正式桌面包内包含 `Resources/packaging/assets/network-release.json`。[发布工作流](../.github/workflows/release.yml)调用[验证工作流](../.github/workflows/verify.yml)，用 [GitHub Actions 的构建证明](https://github.com/actions/attest)签署[两份程序的有序摘要清单](../scripts/network_release.py)。清单还包含仓库、桌面版本、网卡组件版本、系统和架构。每个正式桌面版本都生成新证明，即使网卡服务字节完全相同。无需另存签名私钥。手动验证和单插件构建不签发新证明。单插件构建保留原桌面底包的证明，不能为没有证明的旧版本补签。

[离线校验器](../crates/tun-protocol/src/release.rs)仅信任内置的 Sigstore 生产信任根，核对证书链、时间戳、透明日志、GitHub Actions 身份、仓库和所有者 ID、标签、工作流和 GitHub 托管运行环境。正式包在归档前和解压后均执行 `pagalink-network-service --verify-release`（Windows 加 `.exe`），另在临时副本中检查文件改动被拒绝。核验失败时停止打包，不安装服务。更新器允许没有证明的老目录升级，缺少证明的无签名包不能安装网卡。

Windows 签名构建仍可用 `PAGALINK_WINDOWS_SIGNER` 指定 `CurrentUser\My` 中代码签名证书的指纹，[打包脚本](../scripts/package-windows.ps1)用同一证书签署并校验主程序和服务。安装时才下载官方签名的 Wintun，桌面更新不会下载驱动或申请管理员权限。见[平台限制](headless-and-tun.md)和[第三方声明](../THIRD_PARTY_NOTICES.md)。

Mihomo 新增了生产插件可执行文件。首次从仅支持六种插件的客户端升级时需要手动更换完整应用，旧版更新器会拒绝多出的程序。正式发布兼容主程序后才可使用 `plugin-mihomo-vX.Y.Z` 发布独立插件。编译时使用 Go 和 cgo，Windows 工作流为该插件单独安装校验过摘要的 LLVM-MinGW UCRT。依赖声明仍进入现有的 `dependencies.tsv` 和 `licenses.zip`。

版本 `v0.1.1` 和 `v0.1.2` 的更新器都要求安装包逐项匹配原有文件清单。`v0.1.2` 把新增的 netstack-smoltcp 许可和修改记录收进已有的 `licenses.zip`，所以从 `v0.1.1` 更新时没有增加外部文件。旧客户端会直接获取最新正式版，也可能跳过中间版本。需要照顾这些客户端时，保持[固定清单](../packaging/notices.txt)和应用目录结构不变，新增许可放进 `licenses.zip`，界面素材使用 `include_bytes!` 内嵌。

支持[扩展资源清单](../packaging/resources.txt)的更新器会先检查当前安装目录，再将下载包解到临时目录。主程序、插件、网卡组件和固定文件仍按原路径逐项检查。仅候选包的 `Resources` 目录可增加普通数据文件。候选主程序执行 `--check-update` 时，按自己编译时的完整清单验证目录。当前或候选目录中有未声明文件、缺失文件或链接，均停止更新。

仅在最低受支持的更新器已具备上述能力后，才可新增独立资源文件。每行在 `packaging/resources.txt` 中登记一个仓库相对路径，例如 `docs/使用说明.md`。打包时保留相对路径，macOS 放入 `Contents/Resources/`，其余平台放入 `Resources/`。来源限于 `docs/`、`third_party/` 和 `packaging/assets/`，允许文档、许可、图片、字体和结构化数据，禁止脚本、动态库和可执行文件。最多 512 项，每项不超过 64 MiB，仍受安装包展开总量限制。新增、删除或改名后重新构建主程序和完整应用，单插件升级保留底包的桌面资源。

## 从提交生成更新说明

### 英文提交约定

标题遵循 Conventional Commits，写成 `type(scope): imperative summary`。用英文动词原形开头描述改动，技术正文也用英文。用户可见的变化另写一行中文 `Release-note`，供 GitHub 和客户端展示。例如下面的提交同时能按 `fix`、`atrust`、`reconnect` 或「重连」检索。

```text
fix(atrust): restore preferred routes after reconnect

Keep existing TCP streams on their original session.

Release-note: aTrust 重连后会恢复已保存的首选路由。
```

| 类型 | 用途 | 英文标题示例 |
| --- | --- | --- |
| `feat` | 新增功能 | `feat(tray): show active VPN connections` |
| `fix`、`revert` | 问题修复或回退 | `fix(dns): discard stale answers after sign-out` |
| `perf` | 体验与性能优化 | `perf(transport): reuse receive buffers` |
| `docs`、`test`、`ci`、`build`、`style`、`refactor`、`chore` | 内部维护，默认跳过 | `chore(release): prepare v0.1.1` |

- 同一模块沿用固定的小写 scope，例如 `desktop`、`tray`、`update`、`route`、`dns`、`session`、`transport`、`tun`。单个 VPN 用 `atrust`、`easyconnect`、`forticlient`、`anyconnect`、`tailscale` 或 `pagagateway`。跨模块可省略 scope。
- 有多项用户可见变化时，每项单独写一行 `Release-note: ...`。说明默认按标题类型分组，单行可用 `Release-note: fix: ...` 指定不同类型。没有说明时，脚本会使用去掉类型与作用域的标题，不自动翻译。只做内部调整时可用 `Release-note: skip`。不要写入客户地址、账号或其他敏感信息。
- 历史提交的 `更新说明：...`、中文标题和构建号仍可识别。合并提交不参与生成。

### 检索升级日志

在仓库根目录用 Python 3.11 或更新版本运行。以下查询只读本地 Git 历史，无需修改版本号。

```sh
# 查找 v0.1.0 之后待发布的改动
python3 scripts/release_notes.py --log v0.1.0..HEAD

# 只看 aTrust 修复，按标题或更新说明中的关键词进一步筛选
python3 scripts/release_notes.py --log --type fix --scope atrust --search 重连

# 在首版历史中查找 Linux 相关记录
python3 scripts/release_notes.py --log v0.1.0 --search Linux

# 单独查找版本准备提交
git log --oneline --no-merges --fixed-strings --grep='chore(release): prepare '
```

`--log` 默认查询 HEAD 的全部历史。用 `旧标签..新标签` 限定两个版本之间的记录，也可传插件标签。结果按提交显示短哈希、原始标题和更新说明，保留重复提交，方便用 `git show <哈希>` 追溯。查询跳过内部维护和明确排除的记录。`--type` 和 `--scope` 精确匹配标题字段，`--search` 做不区分大小写的文本匹配。没有 scope 的旧提交可用关键词查找。

### 预览发布说明

传入与当前源码版本一致的标签，可预览 GitHub 发布正文。

```sh
python3 scripts/release_notes.py v0.2.1
```

[生成脚本](../scripts/release_notes.py)选择当前提交可达、版本低于目标且与本次同类型的最高稳定标签。主程序忽略插件标签，插件按标识独立计算，只读取对应适配器、会话和相关共享库的变更。首次发布从已有历史开始。独立插件从对应主程序基线或该基线之后的同插件标签开始。

- 自动生成的说明合并重复条目，每类最多列出 24 条，超出时附剩余数量和提交记录链接。检索用的筛选参数只对 `--log` 生效。
- 需要人工整理时，在 [CHANGELOG.md](../CHANGELOG.md) 增加 `## vX.Y.Z` 或插件完整标签标题，下一行用 `<!-- through: 完整提交哈希 -->` 标记已整理的最后一次提交。工作流仍会追加标记之后的变化。首版示例覆盖从初始化至构建 49 的提交。

## 发布主程序

1. 在 [Cargo.toml](../Cargo.toml) 与 [Info.plist](../packaging/macos/Info.plist) 同步正式版号，分配未占用的构建号，更新锁文件，核对本机验证和[第三方声明](../THIRD_PARTY_NOTICES.md)。
2. 在有完整提交历史和标签的检出目录，传入目标版本预览更新说明。确认源码、依赖及发布授权后，向 `mingdraw/PagaLink` 推送对应的 `vX.Y.Z` 标签。普通分支推送不触发发布。
3. 推送标签直接触发[发布工作流](../.github/workflows/release.yml)。[六个平台](../.github/workflows/verify.yml)并行校验标签、构建并检查安装包。每个平台在上传前使用本机生成的实际安装包执行更新预检。无需提前运行 `Desktop verification`。
4. 六个平台全部成功后，`publish` 根据完整提交历史生成更新说明，只下载本轮的六个 `bundle-*` 产物。[发布脚本](../scripts/release_assets.py)使用已推送的标签创建草稿，核对 GitHub 上的附件数量、文件名、大小和摘要后才发布。创建或接续草稿前、正式发布前，脚本都会确认远端标签仍指向构建提交。标签缺失或指向其他提交时停止发布。创建草稿时省略 `target_commitish`，避免打包期间默认分支的工作流变更触发 [GitHub 的额外权限检查](https://docs.github.com/en/rest/releases/releases#create-a-release)。
5. 较旧的补发版本不设为 Latest。未通过检查的草稿不会推送给客户端。可以重跑同一提交的工作流，脚本只接续符合本次标记、标题、说明和附件范围的 Actions 草稿。已经发布的版本和其他草稿不会被接管。

主程序正式版上传六个安装包及每包两份增量附件，独立插件预发布保留六个完整副本。两种发布都用 `checksums.txt` 列出所有上传产物的 SHA-256。GitHub 根据标签自动提供 `Source code (zip)` 和 `Source code (tar.gz)`。获取锁定版本的依赖源码和制作离线归档见[从源码构建](../README.md#从源码构建)。从旧标签创建维护分支时，打标签前请同步当前发布工作流和脚本。

### macOS Intel 构建

主程序发版时，`macos_amd64` 在同一台 Intel 运行器上生成并校验 DMG，运行桌面更新预检，确认可以暂存更新并取消安装。其余五个平台执行格式检查、Clippy 和完整工作区测试。需要在 Intel 上运行完整工作区检查时，可手动运行 `Desktop verification`。手动验证的产物不会用于后续发布。

## 单独发布一个插件

例如主程序 `v0.1.0` 已正式发布且支持 `--check-update`，只修复 aTrust，就在该主程序版本的维护分支上更新 `adapters/atrust/Cargo.toml` 和锁文件。假设新插件版本为 0.1.8，用 `python3 scripts/release_notes.py plugin-atrust-v0.1.8` 预览，经核对后推送同名 Git 标签。插件版本必须高于底包中该插件的实际版本。

工作流分别取得并校验各系统和架构的 `v0.1.0` 正式版底包。只编译 aTrust，在副本中替换这个插件、合并依赖与许可，macOS 重新签名。原主程序验证所有生产插件，目标必须为 0.1.8，其余插件版本保持不变。产物示例为 `pagalink_v0.1.0_atrust_v0.1.8_macos_arm64.dmg`。插件版本独立列为预发布，关闭 Latest。发布页的 Source code 对应插件标签，发布说明另附原主程序标签的源码链接。

用户下载的是可直接启动的完整副本，无需 Git 或编译工具。退出旧应用后再打开新副本，原应用可用于回退。每个独立副本都以指定正式版为基础，不会继承其他试用副本里的插件。需要组合多个独立升级时，按[本地单插件流程](plugins.md#更新已有类型)依次将上一步的副本作为下一步底包，或合并到下一次主程序正式版。当前不在线替换运行中的插件，不从用户目录加载可执行文件。新增 VPN 类型或不兼容的主程序接口变更应随完整应用发布。

## 验证

```sh
python3 scripts/test-release.py
python3 scripts/test-plugin-update.py
python3 scripts/test-update-watcher.py
cargo test --locked -p pagalink-desktop update
```

前两项使用临时仓库、模拟的发布接口和依赖清单。第三项用临时替身应用演练正常替换、未授权退出、延迟启动失败回退，macOS 另测签名损坏，Windows 另测自定义安装目录和非法路径。桌面默认测试不访问 GitHub。工作流还针对实际 DMG、tar.gz 或 ZIP 运行 `packaged_update_preflight`，完成解包和实际插件检查后取消交接，不覆盖应用。Windows 使用改名后的临时副本验证更新。Linux 在隔离的 D-Bus 会话和 Xvfb 中检查凭据存取、托盘注册、关窗恢复和双会话隔离。
