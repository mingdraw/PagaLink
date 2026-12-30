# hyper-util 0.1.22

来源为 [crates.io 的 0.1.22 源包](https://crates.io/crates/hyper-util/0.1.22)，保留原始 Cargo.toml、src、examples、README 和 [MIT 许可](LICENSE)。仅修改 client/legacy/connect 的 http.rs 和 mod.rs。

reqwest 的连接层没有公开建连前的原始套接字。新增 with_socket_setup 为当前连接 future 的每个候选套接字调用一次可失败的设置函数。没有进程级默认回调，未指定此层的客户端行为不变。设置失败在 TCP connect 前返回错误。PagaLink 在 transport 中给外层 HTTP 客户端注册该层，继续由 reqwest 处理 TLS 和 Cookie。
