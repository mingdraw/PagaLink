# PagaLink 开源许可与第三方组件

PagaLink contributors 于 2026 年编写的主程序、会话运行器、适配器、构建脚本和测试，采用 [GNU Affero General Public License v3.0 only](LICENSE)（AGPL-3.0-only），不提供担保。第三方代码、字体及图标保留各自版权和许可。

| 组件 | 固定来源 | 条款与用途 |
| --- | --- | --- |
| libreatrust-core 0.3.6-pagalink.1 | [jsjtsty/libreatrust @ 9719ec7](https://github.com/jsjtsty/libreatrust/tree/9719ec7622b8eefb39a89795cc93a79ebde525e1) | [AGPLv3](third_party/libreatrust-core/LICENSE.txt)，用于 aTrust 认证、资源和托管 TCP。见[来源与修改记录](third_party/libreatrust-core/PAGALINK.md)。 |
| ec-compat 1.4.1 派生版 | [class-undefined/easy-connect @ fa6e744](https://github.com/class-undefined/easy-connect/tree/fa6e74409ea9597bb32185a504b2b7c6a5d0a9ed/vendor/ec-compat) | GPL-3.0-only **AND** AGPL-3.0-only。见 [上游声明](third_party/ec-compat/LICENSE)、[修改记录](third_party/ec-compat/PAGALINK.md)、[来源](third_party/ec-compat/PROVENANCE.md)。 |
| geiserx_ts_netstack_smoltcp 0.43.0 | [上游版权与免责条款](third_party/ec-compat/LICENSES/BSD-3-Clause-GeiserX-tailscale-rs.txt) | BSD-3-Clause，EasyConnect、FortiClient 和 AnyConnect 的用户态网络栈。 |
| geiserx_tailscale 0.70.0 及相关组件 | [GeiserX/tailscale-rs @ 8bfc64f](https://github.com/GeiserX/tailscale-rs/tree/8bfc64fb5aef18f6ca41de2d7dbad0c32e5940cb) | [BSD-3-Clause](third_party/tailscale-rs/LICENSE)，用于 Tailscale 与 Headscale 控制通道、节点通信及用户态 TCP。四个本地派生库见[修改记录](third_party/tailscale-rs/PAGALINK.md)。 |
| netstack-smoltcp 0.2.5 派生版 | [cavivie/netstack-smoltcp @ 0dd8eac](https://github.com/cavivie/netstack-smoltcp/tree/0dd8eac384b3751b651c34eed5a6d74f14e26cea) | [MIT](third_party/netstack-smoltcp/LICENSE-MIT) OR [Apache-2.0](third_party/netstack-smoltcp/LICENSE-APACHE)，用于各端虚拟网卡的 TCP 和 UDP 处理。见[修改记录](third_party/netstack-smoltcp/PAGALINK.md)。 |
| hyper-util 0.1.22 派生版 | [crates.io 源包](https://crates.io/crates/hyper-util/0.1.22) | [MIT](third_party/hyper-util/LICENSE)，在外层 HTTP 建连前调用物理出口保护。见[修改记录](third_party/hyper-util/PAGALINK.md)。 |
| Mihomo v1.19.36 | [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo/tree/v1.19.36) | [GPLv3](https://github.com/MetaCubeX/mihomo/blob/v1.19.36/LICENSE)，仅静态链接到 `pagalink-session-mihomo`。版本和替换依赖见 [go.mod](adapters/mihomo/core/go.mod) 和 [go.sum](adapters/mihomo/core/go.sum)。 |
| china-operator-ip 2026-12-28 | [gaoyifan/china-operator-ip @ aacde8b](https://github.com/gaoyifan/china-operator-ip/blob/aacde8b11d4b545105e5257817d3e5be64f07b23/china46.txt) | [MIT](adapters/mihomo/core/geoip/LICENSE-MIT)，仅 Mihomo 插件内置 `GEOIP,CN` 双栈网段表。见[来源与校验信息](adapters/mihomo/core/geoip/README.md)。 |
| sigstore-verify 0.18.0 | [sigstore/sigstore-rust](https://github.com/sigstore/sigstore-rust) | Apache-2.0，用于 Windows 和 Linux 网卡组件的离线构建证明验证。随包依赖清单和许可包含实际使用的 Sigstore 与 AWS-LC 组件。 |
| GPUI Kit、GPUI 与其他依赖 | [Cargo.lock](Cargo.lock) | 依赖版本以锁文件为准。打包时按目标平台生成组件清单与随包许可文件，部分为构建或测试依赖。 |

[Mihomo 构建脚本](adapters/mihomo/build.rs)在临时副本中修改 v1.19.36 的 `component/dialer/dialer.go`，为回环 UDP 对端选择同地址族的本地回环地址。在线构建和离线源码包使用相同修改，保留上游许可和原始模块。

## 分发

[Go 依赖清单脚本](scripts/mihomo.py)按目标架构收集内核、Go 标准库、实际链接的 Go 模块和内置 CN 网段表。许可与版权说明随 `licenses.zip` 提供，依赖归属为 Mihomo 插件。离线源码包包含 `adapters/mihomo/core/vendor` 下的对应模块源码和 `geoip` 目录的网段表。运行时按需下载的[其他地理库](https://github.com/MetaCubeX/meta-rules-dat)不随应用分发。

桌面安装包的 `Resources/licenses.zip` 在 `netstack-smoltcp-0.2.5/` 和 `hyper-util-0.1.22/` 中分别保留原许可和修改记录 `PAGALINK.md`。Windows 和 Linux 网卡服务的依赖归入 `desktop`。移动端示例供开发验证，分发移动应用前须按实际 Rust 特性和原生依赖另行整理许可及对应源码。

Windows 桌面包不附带 Wintun 二进制文件或第三方 Rust 绑定。用户手动授权[网卡安装](packaging/windows/network.ps1)后，先核对已安装 DLL 的架构、摘要、签名和许可文件摘要，全部符合时直接复用。缺失或校验失败时从 [Wintun 官方站点](https://www.wintun.net/)取得 [0.14.1 原包](https://www.wintun.net/builds/wintun-0.14.1.zip)，校验压缩包、对应架构的 DLL 和签名，将包内 `LICENSE.txt` 与 DLL 一起安装。上游源码和预编译签名文件有各自的使用条件。更改获取方式、镜像或随包再分发前需按实际文件核对原包许可、版权声明、签名及源码提供要求。

整包包含上述强互惠组件，需保留 [GPLv3](third_party/ec-compat/LICENSES/GPL-3.0-only.txt) 与 [AGPLv3](third_party/ec-compat/LICENSES/AGPL-3.0-only.txt) 各自对对应部分的要求，并按二者第 13 条处理组合。不能把整包标为 MIT 或只标 GPL。保留 ec-compat 的 LICENSE、LICENSES 目录、NOTICE.md、PROVENANCE.md、THIRD_PARTY_NOTICES.md 及本项目的修改声明。可对照 [OSI 收录的 GPLv3](https://opensource.org/license/gpl-3-0) 和 [AGPLv3](https://opensource.org/license/agpl-3-0)。

应用的 Resources 目录随附 dependencies.tsv、licenses.zip、ec-compat 原声明和[补充文本的来源](third_party/notices/README.md)。清单统计桌面与会话进程的目标平台正常依赖及构建依赖，排除仅供测试的组件。SeaHash 4.1.0 只有作者和许可元数据，附标准 MIT 模板供核对。对外发布前还应复核该项及 objc2 上游对 Apple SDK 衍生内容的说明。清单检查只能核对归档文件，不能代替许可审查。

发布二进制时，向接收者同时提供对应版本的完整可构建源码、修改记录、构建脚本和适用许可。如修改版本支持用户通过网络远程交互，应在交互界面显著提供免费获取对应源码的方式。正式发布需按实际分发方式复核源码完整性、全部依赖的版权声明、更新路径和签名。本地开发包未发布到外部。

FortiClient、AnyConnect 与 PagaGateway 插件由本项目编写。本机联调用的 Headscale 和 PagaGateway 服务端及中转 Client 不随应用分发。aTrust、EasyConnect、FortiClient、AnyConnect、Tailscale 等商标归其权利人所有，使用名称仅指明兼容对象，不代表官方认可或支持。
