# PagaLink 对 netstack-smoltcp 的修改

基于 crates.io 的 netstack-smoltcp 0.2.5，对应 [cavivie/netstack-smoltcp 的 0dd8eac](https://github.com/cavivie/netstack-smoltcp/tree/0dd8eac384b3751b651c34eed5a6d74f14e26cea)。原始发布包的 SHA-256 为 `f5abcddf2ae2d1642c492c1043041548200a176a3b5c3db6e5169ab1ed8d62b8`。保留原作者和 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE) 许可。

- 保留库源码和回归测试。清单基于上游 Cargo.toml.orig，关闭发布，去掉示例、基准和未用的开发依赖。
- 上游构建器没有暴露单个 TCP 套接字的延迟确认和 Nagle 设置。PagaLink 在 `src/tcp.rs` 创建本机应用侧 TCP 套接字时设置两项默认值。将延迟确认窗口从 10 毫秒缩短至 250 微秒，保留立即回包时捎带确认的机会。定时器的实际唤醒精度由运行时决定。关闭 Nagle，使第二段短响应可以在第一段确认前发出。
- 2026-12-30，PagaLink contributors 在 `src/tcp.rs` 增加单条本机连接的 `TcpStream::disable_delayed_ack`。仅已打开的 aTrust 虚拟网卡业务流请求该设置。套接字所属任务收到通知后应用一次，后续短请求无需等待延迟确认定时器。其他连接保留 250 微秒默认值，已启动的定时器和 TCP 窗口不变。
- 五端的 `pagalink-tun-core` 使用这份副本。桌面保留原有 TCP 窗口，移动端的收发窗口各 64 KiB，异步中转缓冲各 8 KiB。虚拟设备收包、待创建套接字及待接收连接均使用有界队列，错误日志不打印 TCP 载荷。
- 新增分配前的 TCP 准入回调，按四元组去重。转发任务和底层套接字均已释放才归还名额。应用侧流被丢弃后，允许底层继续排空并关闭，最多保留 30 秒。仍有读取方的 TCP 半关闭不受该时限影响。
- `src/udp.rs` 对空载荷也构造完整 UDP 回包，避免虚拟网卡吞掉合法的零字节数据报。解析失败时不打印报文内容。用 `cargo test --locked -p pagalink-session --test protocols virtual_domain_udp_443` 验证域名映射、转发和回包。

升级时先检查上游是否已开放这两个选项。运行 `cargo test --manifest-path third_party/netstack-smoltcp/Cargo.toml`、`cargo test --locked -p pagalink-tun` 和 `cargo test --locked -p pagalink-session --test gateway_login interactive_frames_stay_ordered`。交互时延与连续收发的测量方法见[验收记录](../../docs/verification-log.md)。
