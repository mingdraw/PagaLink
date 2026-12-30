# 桌面端 Rust 分流内核验证记录

2026-12-30，macOS Apple Silicon，使用临时仓库的独立实验分支、合成配置与上游定向测试。两套候选都未通过物理出口防回环要求，**保留 Go Mihomo，暂停双后端接入与去 Go 化**。优先继续验证 meow-rs 的解析组件。当前证据不足以选定生产替代内核。

PagaLink 已把引擎调用收敛到 [ClashCore](../adapters/mihomo/src/engine.rs)。`PolicyInput` 区分首次下载与缓存回放，TCP/UDP 拨号同时返回结果和实际分流记录。会话层管理订阅、刷新、凭据和 IPC。现有 Go 桥继续经过物理出口绑定与原出口解析检查。两个候选均未写入生产依赖或安装包。

## 实验版本与方法

- [Clash-rs](https://github.com/oxi-proxy/clash-rs/tree/b83fd15ef7b4572f88c2097e317a8314973f99cd) 0.14.1，Apache-2.0。按[上游仓库迁移记录](https://github.com/oxi-proxy/clash-rs/commit/f5fadb48dcfff484d9258c40f0062254b6af0473)使用 oxi-proxy 维护的版本。
- [meow-rs](https://github.com/meow-rs/meow-rs/tree/8f0bbe69dc1865b0cce14ddbe638e19d09560775) 0.34.1，MIT。

两个库使用各自的锁文件和空构建目录，关闭默认特性，固定 6 个编译任务和 `CARGO_PROFILE_TEST_DEBUG=0`。表中的时间为这台机器首次构建库测试程序的墙钟时间，受依赖缓存和编译并发影响。包数取 `cargo tree -e normal,build --prefix none --format '{p}' --target <目标>` 的包名与版本去重结果，含根包。Windows 与 Linux 只解析了依赖树。

| 观测 | Clash-rs | meow-rs |
| --- | --- | --- |
| macOS 首次编译库测试程序 | 80.52 秒 | 53.52 秒 |
| macOS arm64 / Windows x64 MSVC / Linux x64 GNU 包数 | 435 / 457 / 431 | 251 / 254 / 249 |
| 合成 YAML 节点解析 | 8/9，HTTP 出站报未知类型 | 9/9 |
| SSR、Snell 单独输入 | 均报错 | SSR 报不支持，Snell 报需额外特性 |
| 定向上游测试 | 7 项通过 | 7 项通过 |

每次输入一个合成的 `192.0.2.8:443` 节点、一个手选组和一条 `MATCH`。九类节点为 SS、Trojan、VMess、VLESS Vision + Reality、Hysteria2、TUIC、AnyTLS、SOCKS5、HTTP。Clash-rs 使用 [Config::Str 与 try_parse_strict](https://github.com/oxi-proxy/clash-rs/blob/b83fd15ef7b4572f88c2097e317a8314973f99cd/clash-lib/src/lib.rs#L174-L200)，meow-rs 使用 [parse_raw_yaml](https://github.com/meow-rs/meow-rs/blob/8f0bbe69dc1865b0cce14ddbe638e19d09560775/crates/meow-config/src/lib.rs#L1851) 后对单个节点调用 [parse_proxy](https://github.com/meow-rs/meow-rs/blob/8f0bbe69dc1865b0cce14ddbe638e19d09560775/crates/meow-config/src/proxy_parser.rs#L387-L394)。两者入口校验深度不同。以上数字只反映这批配置能否解析，未发出节点请求，不能推算真实订阅兼容率。

## 六项评估

| 条件 | Clash-rs | meow-rs |
| --- | --- | --- |
| G1 纯出站、裁剪 | 未通过。关闭默认特性后仍编译 [控制器](https://github.com/oxi-proxy/clash-rs/blob/b83fd15ef7b4572f88c2097e317a8314973f99cd/clash-lib/src/lib.rs#L419-L444) 与 [入站管理器](https://github.com/oxi-proxy/clash-rs/blob/b83fd15ef7b4572f88c2097e317a8314973f99cd/clash-lib/src/components.rs#L502-L513)，文件 provider 可读本地路径。 | 部分可行。配置库可独立编译且所选依赖树不含监听器服务、控制面和 lwIP。仍需在 [provider 加载](https://github.com/meow-rs/meow-rs/blob/8f0bbe69dc1865b0cce14ddbe638e19d09560775/crates/meow-config/src/proxy_provider.rs#L1795-L1835) 之前完成白名单过滤和资源隔离。 |
| G2 全路径物理出口 | 未通过。[系统解析](https://github.com/oxi-proxy/clash-rs/blob/b83fd15ef7b4572f88c2097e317a8314973f99cd/clash-lib/src/app/dns/resolver/system.rs#L31-L39)、[TUIC](https://github.com/oxi-proxy/clash-rs/blob/b83fd15ef7b4572f88c2097e317a8314973f99cd/clash-lib/src/proxy/tuic/mod.rs#L241-L246) 与 [Hysteria2 跳端口](https://github.com/oxi-proxy/clash-rs/blob/b83fd15ef7b4572f88c2097e317a8314973f99cd/clash-lib/src/proxy/hysteria2/udp_hop.rs#L157-L163) 无统一宿主注入。 | 未通过。可[注入 TCP 拨号](https://github.com/meow-rs/meow-rs/blob/8f0bbe69dc1865b0cce14ddbe638e19d09560775/crates/meow-config/src/proxy_parser.rs#L678-L684)，但仍需接管[系统解析回退](https://github.com/meow-rs/meow-rs/blob/8f0bbe69dc1865b0cce14ddbe638e19d09560775/crates/meow-common/src/socket_protect.rs#L731-L744)、[QUIC 套接字](https://github.com/meow-rs/meow-rs/blob/8f0bbe69dc1865b0cce14ddbe638e19d09560775/crates/meow-proxy/src/tuic/client.rs#L539-L560) 和[地理库下载](https://github.com/meow-rs/meow-rs/blob/8f0bbe69dc1865b0cce14ddbe638e19d09560775/crates/meow-config/src/geodata.rs#L372-L395)。 |
| G3 三端构建 | macOS 通过。依赖 [rustls 和 aws-lc-rs](https://github.com/oxi-proxy/clash-rs/blob/b83fd15ef7b4572f88c2097e317a8314973f99cd/clash-lib/Cargo.toml#L50-L55)。另两端未编译。 | macOS 通过。三端依赖树均含 [BoringSSL 构建链](https://github.com/meow-rs/meow-rs/blob/8f0bbe69dc1865b0cce14ddbe638e19d09560775/crates/meow-transport/Cargo.toml#L15-L33)，另两端未编译。 |
| G4 订阅兼容 | 未通过。[出站类型](https://github.com/oxi-proxy/clash-rs/blob/b83fd15ef7b4572f88c2097e317a8314973f99cd/clash-lib/src/config/internal/proxy.rs#L51-L98) 缺普通 HTTP。主配置会报未知类型，[provider 解析](https://github.com/oxi-proxy/clash-rs/blob/b83fd15ef7b4572f88c2097e317a8314973f99cd/clash-lib/src/app/remote_content_manager/providers/proxy_provider/proxy_set_provider.rs#L129-L153) 可警告并跳过单个节点。未证明 URI/Base64 订阅及命名子规则可直接复用。 | 部分通过。具备 [Base64 与分享链接解析](https://github.com/meow-rs/meow-rs/blob/8f0bbe69dc1865b0cce14ddbe638e19d09560775/crates/meow-config/src/provider_payload.rs#L5-L87)、[子规则](https://github.com/meow-rs/meow-rs/blob/8f0bbe69dc1865b0cce14ddbe638e19d09560775/crates/meow-config/src/sub_rules_parser.rs#L18-L35) 与 [MRS](https://github.com/meow-rs/meow-rs/blob/8f0bbe69dc1865b0cce14ddbe638e19d09560775/crates/meow-rules/src/rule_set.rs#L150-L190)。定向测试证实严格刷新仍可跳过混合输入中的坏链接，需要把丢弃原因转成可见错误。 |
| G5 追踪、离线缓存 | 部分可行。可取[实际拨号返回的链](https://github.com/oxi-proxy/clash-rs/blob/b83fd15ef7b4572f88c2097e317a8314973f99cd/clash-lib/src/app/dispatcher/dispatcher_impl.rs#L245-L263)。仍需导出规则编号与子表路径，改造 [provider 缓存入口](https://github.com/oxi-proxy/clash-rs/blob/b83fd15ef7b4572f88c2097e317a8314973f99cd/clash-lib/src/app/remote_content_manager/providers/fetcher.rs#L260-L305)。 | 未通过。[连接链](https://github.com/meow-rs/meow-rs/blob/8f0bbe69dc1865b0cce14ddbe638e19d09560775/crates/meow-tunnel/src/tcp.rs#L52-L79) 在拨号前预测，并发轮询可能与实际选择不同。仍需做完整内存归档与回放。 |
| G6 插件体积、冷启动、常驻内存 | 暂无等价插件可比较 | 暂无等价插件可比较 |

## 复核命令

分别在对应固定版本的独立仓库执行。只运行下面列出的解析与格式测试。

```sh
export CARGO_BUILD_JOBS=6 CARGO_PROFILE_TEST_DEBUG=0
cargo test --locked -p clash-lib --no-default-features --features shadowsocks,tuic --lib --no-run
cargo test --locked -p clash-lib --no-default-features --features shadowsocks,tuic --lib -- \
  parse_rejects_unknown_proxy_type parse_rule_providers parse_proxy_providers_without_path \
  parse_tuic_proxy test_anytls_deserialize mrs::tests::huge_length_is_an_error \
  mrs::tests::test_range_to_cidrs_ipv4_mapped_ipv6
```

```sh
export CARGO_BUILD_JOBS=6 CARGO_PROFILE_TEST_DEBUG=0
features=ss,trojan,vless-vision,vmess,hysteria2,tuic,anytls
cargo test --locked -p meow-config --no-default-features --features "$features" --lib --no-run
cargo test --locked -p meow-config --no-default-features --features "$features" --lib -- \
  provider_payload_accepts_base64_share_links strict_refresh_skips_malformed_ss_share_link \
  strict_refresh_skips_empty_trojan_share_link parse_anytls_minimum_fields_ok parse_hysteria2_minimum_fields_ok
cargo test --locked -p meow-rules --lib -- mrs_strict_rejects_malformed_entry mrs_legacy_zstd_reports_by_name
```

<details>
<summary>复现 9 类节点及两个旧协议的合成解析测试</summary>

在两份实验仓库中分别创建示例文件，文件内容为下方同一段 `main` 加上对应的 `parse` 函数。仅在空白测试环境使用这些虚构的节点参数。示例只解析配置，不调用连接接口。

```rust
fn main() {
    let cases = [
        ("ss", "cipher: aes-128-gcm, password: sample"),
        ("trojan", "password: sample, sni: node.example.test"),
        ("vmess", "uuid: 11111111-1111-4111-8111-111111111111, alterId: 0, cipher: auto"),
        ("vless", "uuid: 11111111-1111-4111-8111-111111111111, tls: true, servername: node.example.test, flow: xtls-rprx-vision, client-fingerprint: chrome, reality-opts: { public-key: BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc, short-id: 'aabbccdd' }"),
        ("hysteria2", "password: sample, sni: node.example.test"),
        ("tuic", "uuid: 11111111-1111-4111-8111-111111111111, password: sample, sni: node.example.test, alpn: [h3]"),
        ("anytls", "password: sample, sni: node.example.test"),
        ("socks5", "udp: true"),
        ("http", "tls: false"),
        ("ssr", "cipher: chacha20-ietf, password: sample, protocol: origin, obfs: plain"),
        ("snell", "psk: sample, version: 3"),
    ];
    for (kind, opts) in cases {
        let yaml = format!("proxies:\n  - {{name: sample, type: {kind}, server: 192.0.2.8, port: 443, {opts}}}\nproxy-groups:\n  - {{name: Test, type: select, proxies: [sample, DIRECT]}}\nrules:\n  - MATCH,Test\n");
        match parse(&yaml) {
            Ok(()) => println!("{kind}: ok"),
            Err(e) => println!("{kind}: {}", e.lines().next().unwrap_or_default().chars().take(160).collect::<String>()),
        }
    }
}
```

Clash-rs 使用 `clash-lib/examples/pagalink_probe.rs`。

```rust
fn parse(yaml: &str) -> Result<(), String> {
    clash_lib::Config::Str(yaml.to_string())
        .try_parse_strict()
        .map(|_| ())
        .map_err(|e| e.to_string())
}
```

meow-rs 使用 `crates/meow-config/examples/pagalink_probe.rs`。

```rust
fn parse(yaml: &str) -> Result<(), String> {
    let raw = meow_config::parse_raw_yaml(yaml).map_err(|e| e.to_string())?;
    let nodes = raw.proxies.ok_or_else(|| "missing proxy".to_owned())?;
    assert_eq!(nodes.len(), 1);
    meow_config::proxy_parser::parse_proxy(&nodes[0], true).map(|_| ())
}
```

完成前面的构建后，在对应仓库分别运行以下命令。

```sh
cargo run --locked --offline -p clash-lib --no-default-features --features shadowsocks,tuic --example pagalink_probe
cargo run --locked --offline -p meow-config --no-default-features --features ss,trojan,vless-vision,vmess,hysteria2,tuic,anytls --example pagalink_probe
```

</details>

## 进入下一阶段前还缺什么

先给候选库的 TCP、UDP、QUIC、DNS、provider 与地理库下载全部接入同一物理出口约束。用拒绝全部拨号的测试实现验证没有系统回退，再在三端全流量环境实测。用经授权的真实样本逐项对拍策略组、子规则、MRS、GEOSITE 与内置双栈 GEOIP,CN，断网重放加密归档，验证轮询组的追踪节点等于实际服务端。之后才有条件用同一订阅、同等负载比较发布版插件体积、冷启动和常驻内存。仅凭解析库编译耗时无法作出替换决定。
