# 额外的第三方声明

部分 crate 未把仓库根许可证放入 crates.io 发布包。归档中的补充文本和来源如下。锁文件和各 crate 的 Cargo 元数据保留原许可选择。

| 文件 | 来源 |
| --- | --- |
| taffy-MIT.txt | [DioxusLabs/taffy d0ab9cf](https://github.com/DioxusLabs/taffy/blob/d0ab9cf7344d702d2d24774d31e5237bde989c14/LICENSE) |
| harfrust-MIT.txt | [harfbuzz/harfrust 0.5.2](https://github.com/harfbuzz/harfrust/blob/efdae3142ab76a2f1524d72cff9e3dfdc5afd7ca/LICENSE) |
| objc2-MIT.txt | [madsmtm/objc2 5237cbf](https://github.com/madsmtm/objc2/blob/5237cbf081d04ef75a1f6a207b4018e7c1ae7438/LICENSE.txt) |
| objc2-MIT.txt | [madsmtm/objc2 4fc083f](https://github.com/madsmtm/objc2/blob/4fc083f1c6d6784577e38b0ee8dbd344481e2fd2/LICENSE.txt) |
| objc2-MIT.txt | [madsmtm/objc2 e282618](https://github.com/madsmtm/objc2/blob/e282618be4c3a3b9542957e0c8540e9588472ce8/LICENSE.txt) |
| objc2-current.md | [madsmtm/objc2 d7d2fa2](https://github.com/madsmtm/objc2/blob/d7d2fa23ceaa5e6096c923b081040e5d81b3b9df/LICENSE.md) |
| objc2-current.md | [madsmtm/objc2 b4167b5](https://github.com/madsmtm/objc2/blob/b4167b582b2f75f9a1be75495c41b765344fd03c/LICENSE.md) |
| objc2-current.md | [madsmtm/objc2 7b1abfd](https://github.com/madsmtm/objc2/blob/7b1abfd750a2cacaea71d6a56ecfb83cb7de560b/LICENSE.md) |
| objc2-current.md | [madsmtm/objc2 8d214f5](https://github.com/madsmtm/objc2/blob/8d214f5477365ffcbcbb7de058c86ed9a518efb7/LICENSE.md) |
| Apache-2.0.txt | [SPDX Apache-2.0](https://github.com/spdx/license-list-data/blob/main/text/Apache-2.0.txt)，Git blob `137069b823873b8bcf42979bcf8e9371052d26a2` |
| MIT-template.txt | [SPDX MIT](https://github.com/spdx/license-list-data/blob/main/text/MIT.txt)，Git blob `d817195dad53ec992418c28ffca5fbd1cd86502a` |
| noise-rust-Unlicense.txt | [noise-protocol 0.2.1](https://github.com/sopium/noise-rust/blob/050ec78f8341849b4884d326f74e7933cb4a446c/LICENSE) 与 [noise-rust-crypto 0.6.2](https://github.com/sopium/noise-rust/blob/36bc85bd05db04b0d469843275ccafd848cddb99/LICENSE) 的仓库根许可证相同 |

- objc2 系列旧提交的正文相同。新提交改用仓库许可说明，随包保留该说明和历史正文。
- [SeaHash 4.1.0 的清单](https://gitlab.redox-os.org/redox-os/seahash/-/blob/94b632aeac099031c373599313d5b5f0acbbaec0/Cargo.toml) 列出 MIT 和作者，仓库该提交根目录未附许可证。附带的 MIT 模板说明条款，作者来自清单，未补造版权行。对外发布前应复核该组件。
- rust-i18n 的子包使用同版本仓库主包附带的 MIT 正文。geiserx_ts_netstack_smoltcp 0.43.0 和子包 0.43.3 的声明见 ec-compat 的 LICENSES。
- Linux 的 zed-xim-ctext 与 zed-xim-parser 0.3.0 使用同一提交 `79288e8e39c58620da46eb2be632b304e81b05bb` 的 zed-xim 主包附带的 MIT 正文。
- GeiserX/tailscale-rs 0.70.0 系列采用[该版本的 BSD-3-Clause 正文](https://github.com/GeiserX/tailscale-rs/blob/8bfc64fb5aef18f6ca41de2d7dbad0c32e5940cb/LICENSE)，随包保存在 `third_party/tailscale-rs/LICENSE`。本地修改见 [Tailscale 适配说明](../tailscale-rs/PAGALINK.md)。
- 仅对未附正文且可选 Apache-2.0 的组件选用 Apache-2.0，并附上标准文本。打包时在各组件目录的 PACKAGE.txt 记录包名、版本、许可、来源和上游列出的作者。
