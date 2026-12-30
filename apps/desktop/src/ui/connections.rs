//! Live application connections. The VPN status journal in Settings stays
//! redacted and separate from this in-memory list.
use super::*;
use pagalink_contracts::wire::{ClashExit, ClashMode};
use pagalink_core::connections::{
    Connection, ConnectionRoute as Route, MAX_CONNECTIONS, Transport,
};

const PAGE: usize = 10;

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Filter {
    #[default]
    All,
    Vpn,
    Egress,
    Direct,
    Miss,
    Failed,
}

#[derive(Default)]
pub(super) struct Listing {
    filter: Filter,
    query: String,
    page: usize,
    // Keep older pages and expanded rows stationary while new results arrive.
    anchor: Option<u64>,
    expanded: Option<u64>,
}

impl Listing {
    fn newest(&mut self) {
        self.page = 0;
        self.anchor = None;
        self.expanded = None;
    }
}

fn accepts(e: &Connection, filter: Filter, query: &str) -> bool {
    let trace = e.path.clash.as_deref();
    let matches_filter = match filter {
        Filter::All => true,
        Filter::Vpn => matches!(e.path.route, Route::Vpn { .. }),
        Filter::Egress => matches!(e.path.route, Route::Egress { .. }),
        Filter::Direct => {
            matches!(e.path.route, Route::Original | Route::Local)
                || trace.is_some_and(|t| matches!(t.exit, ClashExit::Direct))
        }
        Filter::Miss => {
            matches!(e.path.route, Route::Original | Route::Unmatched)
                || trace.is_some_and(|t| t.mode == ClashMode::Rule && t.rule.is_none())
        }
        Filter::Failed => e.result.is_err(),
    };
    matches_filter && query.split_whitespace().all(|term| {
        let has = |s: &str| s.to_lowercase().contains(term);
        has(&e.target) || has(e.transport.label())
            || matches!(&e.path.route, Route::Egress { alias, rule_index }
                if has(alias) || has("流量出口 剩余流量出口 Clash Mihomo") || rule_index.is_some_and(|i| has(&format!("#{i}"))))
            || matches!(&e.path.route, Route::Vpn { alias, protocol, pattern, .. }
                if has(alias) || has(protocol.label()) || pattern.as_ref().is_some_and(|p| pattern_contains(p,term)))
            || trace.is_some_and(|t| {
                t.groups.iter().any(|s| has(s))
                    || t.rule.iter().chain(&t.sub_rule).any(|r| has(&r.text) || has(&r.table))
                    || match &t.exit {
                        ClashExit::Node(n) => has(n),
                        ClashExit::Direct => has("DIRECT 直连"),
                        ClashExit::Reject => has("REJECT 拒绝"),
                        ClashExit::RejectDrop => has("REJECT-DROP 丢弃"),
                    }
            })
    })
}

fn route_labels(e: &Connection) -> (String, String) {
    let Route::Vpn {
        alias,
        source,
        pattern,
        protocol,
    } = &e.path.route
    else {
        let (a, b) = match &e.path.route {
            Route::Egress { alias, rule_index } => {
                let label = format!("流量出口 · {alias}");
                let detail =
                    rule_index.map_or_else(|| "订阅分流".into(), |i| format!("出口规则 #{i}"));
                return match &e.path.clash {
                    Some(t) => {
                        let (chain, rule) = trace_labels(t);
                        (format!("{label} · {chain}"), format!("{detail} · {rule}"))
                    }
                    None => (label, detail),
                };
            }
            Route::Original => ("未命中 VPN", "原出口直连"),
            Route::Local => ("局域网例外", "本地接口直连"),
            Route::Unmatched => ("未命中 VPN", "当前入口禁止回退"),
            Route::ExpiredAddress => ("域名映射失效", "禁止直连"),
            Route::Blocked if e.result == Err(Fault::RouteAmbiguous) => ("路由冲突", "未选定 VPN"),
            Route::Blocked => ("未转发", "未建立连接"),
            Route::Vpn { .. } => unreachable!(),
        };
        return (a.into(), b.into());
    };
    let route = match source {
        Source::Dedicated => "固定映射",
        Source::Explicit => "显式绑定",
        Source::Confirmed => "已确认归属",
        Source::Preferred => "首选 VPN",
        Source::Automatic => "自动选路",
        Source::LocalNetwork => "局域网例外",
    };
    let origin = format!("{alias} · {route}");
    let Some(t) = &e.path.clash else {
        let detail = match pattern {
            Some(p) => format!("{} · {p}", protocol.label()),
            None if *protocol == Protocol::Mihomo => format!("{} · 无出口详情", protocol.label()),
            None => protocol.label().into(),
        };
        return (origin, detail);
    };
    let (chain, rule) = trace_labels(t);
    (format!("{alias} · {chain}"), rule)
}

fn trace_labels(t: &pagalink_contracts::wire::ClashTrace) -> (String, String) {
    let rule = t
        .rule
        .as_ref()
        .map(clash::rule_text)
        .unwrap_or_else(|| match t.mode {
            ClashMode::Rule => "未命中规则".into(),
            ClashMode::Global => "全局模式".into(),
            ClashMode::Direct => "直连模式".into(),
        });
    let exit = match &t.exit {
        ClashExit::Direct => "直连 DIRECT",
        ClashExit::Node(n) => n,
        ClashExit::Reject => "拒绝 REJECT",
        ClashExit::RejectDrop => "丢弃 REJECT-DROP",
    };
    let chain = t
        .groups
        .iter()
        .map(String::as_str)
        .chain([exit])
        .collect::<Vec<_>>()
        .join(" → ");
    (chain, rule)
}

pub(super) fn recent_unmanaged(e: &Connection, c: Colors) -> Option<String> {
    if matches!(e.path.route, Route::Vpn { .. } | Route::Egress { .. }) {
        return None;
    }
    let (route, path) = route_labels(e);
    let (result, _) = status(e, c);
    let time = profiles::local_time(Some(e.at), "%m-%d %H:%M:%S");
    Some(format!(
        "最近 {} 记录  ·  {time}  ·  {route}  ·  {path}  ·  {result}",
        e.transport.label()
    ))
}

fn status(e: &Connection, c: Colors) -> (&'static str, u32) {
    match e.result {
        Err(Fault::ClashRejected | Fault::AccessDenied | Fault::UnsupportedAddress) => {
            ("已拒绝", c.bad)
        }
        Err(Fault::RouteAmbiguous) => ("冲突", c.warn),
        Err(Fault::NoRoute) => ("无路由", c.warn),
        Err(Fault::ProfileOffline) => ("离线", c.warn),
        Err(Fault::UdpUnsupported) => ("不支持 UDP", c.warn),
        Err(_) => ("失败", c.bad),
        Ok(()) if e.transport == Transport::Udp => ("已关联", c.good),
        Ok(()) => ("已连接", c.good),
    }
}

fn item(e: &Connection, expanded: bool, latest: u64, c: Colors, cx: &mut Ui) -> Div {
    let (route, detail) = route_labels(e);
    let (result, tint) = status(e, c);
    let id = e.id;
    let entry = row().id(SharedString::from(format!("log-{id}")));
    #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
    let entry = gpui_kit::test::TestSupportExt::test_support(entry);
    let entry = entry
        .role(Role::Button)
        .aria_label(format!(
            "{} {} {route} {detail} {result}",
            e.transport.label(),
            e.target
        ))
        .cursor_pointer()
        .rounded(px(7.))
        .px(px(8.))
        .py(px(7.))
        .when(expanded, |r| r.bg(rgb(c.tint)))
        .hover(move |r| r.bg(rgb(c.surface_alt)))
        .child(
            col()
                .gap_0()
                .w(px(76.))
                .flex_none()
                .child(
                    text(profiles::local_time(Some(e.at), "%H:%M:%S"), 12., c.ink)
                        .font_family(mono_font()),
                )
                .child(text(e.transport.label(), 11., c.sub)),
        )
        .child(
            title(e.target.clone(), 13., c.ink)
                .flex_1()
                .min_w_0()
                .truncate(),
        )
        .child(
            col()
                .gap_0()
                .flex_1()
                .flex_grow(1.25)
                .min_w_0()
                .child(title(route, 13., c.ink).truncate())
                .child(text(detail, 12., c.sub).truncate()),
        )
        .child(
            div()
                .w(px(82.))
                .flex_none()
                .flex()
                .child(state_chip(result, tint, c)),
        )
        .child(icon(
            if expanded {
                "chevron-down"
            } else {
                "chevron-right"
            },
            14.,
            c.sub,
        ))
        .on_click(cx.listener(move |s: &mut Dashboard, _, _, cx| {
            let list = &mut s.connections;
            list.expanded = (!expanded).then_some(id);
            list.anchor = (list.expanded.is_some() || list.page != 0).then_some(latest);
            cx.notify();
        }));
    let mut block = col().gap(px(5.)).child(entry);
    if expanded {
        let mut info = col().gap(px(5.)).px(px(8.)).pb(px(9.)).child(text(
            format!(
                "{}  ·  {}  ·  {}",
                profiles::local_time(Some(e.at), "%Y-%m-%d %H:%M:%S"),
                e.transport.label(),
                e.target
            ),
            13.,
            c.ink,
        ));
        if let Route::Vpn {
            alias,
            protocol,
            pattern,
            source,
        } = &e.path.route
        {
            let origin = match source {
                Source::Preferred => "首选 VPN",
                Source::Explicit => "显式绑定",
                Source::Confirmed => "已确认归属",
                Source::Dedicated => "固定映射",
                _ => "自动选路",
            };
            let pattern = pattern
                .as_ref()
                .map(|p| format!("  ·  {p}"))
                .unwrap_or_default();
            info = info.child(subtitle(
                format!("{}  ·  {alias}  ·  {origin}{pattern}", protocol.label()),
                c,
            ));
        }
        if let Route::Egress { alias, rule_index } = &e.path.route {
            let kind = rule_index.map_or_else(|| "订阅分流".into(), |i| format!("出口规则 #{i}"));
            info = info.child(subtitle(format!("流量出口  ·  {alias}  ·  {kind}"), c));
        }
        if let Err(fault) = e.result {
            info = info.child(text(fault.to_string(), 13., tint));
        }
        if let Some(trace) = &e.path.clash {
            info = info.child(clash::trace_panel(c, "本次连接", trace, e.result.is_err()));
        }
        block = block.child(info);
    }
    block
}

impl Dashboard {
    pub(super) fn connection_log(&mut self, c: Colors, cx: &mut Ui) -> Div {
        let log = self.client.engine.connections().snapshot();
        let query = self.value(0, cx).trim().to_lowercase();
        let list = &mut self.connections;
        if list.query != query
            || list
                .anchor
                .is_some_and(|id| log.last().is_none_or(|old| old.id > id))
        {
            list.newest();
            list.query = query;
        }
        let latest = list
            .anchor
            .unwrap_or_else(|| log.first().map_or(0, |e| e.id));
        let newer = log.iter().take_while(|e| e.id > latest).count();
        let matches: Vec<_> = log
            .iter()
            .skip(newer)
            .filter(|e| accepts(e, list.filter, &list.query))
            .collect();
        let pages = matches.len().div_ceil(PAGE).max(1);
        list.page = list.page.min(pages - 1);
        let page = list.page;
        let view = self.client.view();
        let note = if view.capabilities.supports_tunnel && view.capabilities.supports_socks {
            format!(
                "仅记录虚拟网卡、本机代理和固定映射的连接，最多 {MAX_CONNECTIONS} 条。重新启用网卡时清空。"
            )
        } else if view.capabilities.supports_tunnel {
            format!(
                "仅记录网卡接管的连接和固定映射，最多 {MAX_CONNECTIONS} 条。重新启用网卡时清空。"
            )
        } else {
            format!("仅记录统一代理和固定映射的连接，最多 {MAX_CONNECTIONS} 条。退出时清空。")
        };
        let mut heading = row().child(header("连接日志", note, c));
        if newer > 0 {
            heading = heading.child(btn(
                cx,
                c,
                "log-latest",
                "refresh-cw",
                format!("{newer} 条新记录"),
                Style::Normal,
                |s, _, _| s.connections.newest(),
            ));
        }
        heading = heading.child(btn(
            cx,
            c,
            "log-clear",
            "trash",
            "清空日志",
            Style::Danger,
            |s, _, _| {
                s.connections.newest();
                s.send(Action::ClearConnections);
            },
        ));
        let filters = segments(
            c,
            cx,
            list.filter,
            &[
                (Filter::All, "log-all", "全部"),
                (Filter::Vpn, "log-vpn", "经 VPN"),
                (Filter::Egress, "log-egress", "出口"),
                (Filter::Direct, "log-direct", "直连"),
                (Filter::Miss, "log-miss", "未命中"),
                (Filter::Failed, "log-failed", "异常"),
            ],
            |s, filter| {
                s.connections.filter = filter;
                s.connections.newest();
            },
        );
        let mut controls = row()
            .child(
                div().flex_1().min_w_0().child(
                    Input::new(&self.fields[0])
                        .id("log-search")
                        .prefix(icon("search", 15., c.sub))
                        .aria_label("搜索连接日志")
                        .cleanable(true),
                ),
            )
            .child(filters)
            .child(subtitle(format!("{} 条", matches.len()), c).flex_none());
        if pages > 1 {
            for (id, icon, p) in [
                ("log-prev", "chevron-left", page.saturating_sub(1)),
                ("log-next", "chevron-right", (page + 1).min(pages - 1)),
            ] {
                if id == "log-next" {
                    controls = controls.child(title(format!("{} / {pages}", page + 1), 12., c.ink));
                }
                if page == p {
                    controls = controls.child(
                        div()
                            .w(px(30.))
                            .flex_none()
                            .child(super::icon(icon, 14., c.muted)),
                    );
                } else {
                    controls =
                        controls.child(btn(cx, c, id, icon, "", Style::Normal, move |s, _, _| {
                            s.connections.page = p;
                            s.connections.expanded = None;
                            s.connections.anchor = (p != 0).then_some(latest);
                        }));
                }
            }
        }
        let mut table = card(c).p(px(14.)).gap(px(6.)).child(controls);
        if matches.is_empty() {
            let hint = if log.is_empty() {
                if view.tunnel_primary() {
                    "暂无记录。启用虚拟网卡后，请在应用中发起新连接。"
                } else {
                    "暂无记录。请通过统一代理或固定映射发起新连接。"
                }
            } else {
                "没有符合当前筛选条件的连接。"
            };
            table = table.child(subtitle(hint, c).py(px(32.)).text_center());
        } else {
            table = table.child(
                row()
                    .px(px(8.))
                    .pt(px(4.))
                    .child(subtitle("时间", c).w(px(76.)).flex_none())
                    .child(subtitle("目标地址", c).flex_1())
                    .child(subtitle("实际路由与分流规则", c).flex_1().flex_grow(1.25))
                    .child(subtitle("结果", c).w(px(82.)).flex_none())
                    .child(div().w(px(14.)).flex_none()),
            );
            for e in matches.iter().skip(page * PAGE).take(PAGE) {
                table =
                    table
                        .child(line(c))
                        .child(item(e, list.expanded == Some(e.id), latest, c, cx));
            }
        }
        col().child(heading).child(table)
    }
}

#[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
pub(super) fn seed(engine: &pagalink_core::Engine) {
    use pagalink_contracts::wire::{ClashHit, ClashTrace};
    use pagalink_core::connections::DialPath;
    let log = engine.connections();
    let add = |transport, target: &str, route, clash, result| {
        log.record(
            log.begin(),
            target.to_string(),
            transport,
            DialPath { route, clash },
            result,
        );
    };
    let proxy = || Route::Egress {
        alias: "日常网络".into(),
        rule_index: None,
    };
    let trace = |index, text: &str, groups: Vec<String>, exit| {
        Some(Arc::new(ClashTrace {
            mode: ClashMode::Rule,
            rule: Some(ClashHit {
                table: String::new(),
                index,
                text: text.into(),
            }),
            sub_rule: None,
            groups,
            exit,
        }))
    };
    add(
        Transport::Tcp,
        "assets.example.test:443",
        proxy(),
        trace(
            5,
            "DOMAIN,assets.example.test,REJECT",
            vec![],
            ClashExit::Reject,
        ),
        Err(Fault::ClashRejected),
    );
    add(
        Transport::Udp,
        "office.example.test:443",
        proxy(),
        trace(6, "RULE-SET,office,DIRECT", vec![], ClashExit::Direct),
        Ok(()),
    );
    add(
        Transport::Tcp,
        "192.0.2.8:80",
        Route::Original,
        None,
        Ok(()),
    );
    add(
        Transport::Tcp,
        "db.dev.example.test:5432",
        Route::Vpn {
            alias: "研发环境".into(),
            protocol: Protocol::EasyConnect,
            source: Source::Preferred,
            pattern: Some(Pattern::parse("*.dev.example.test").unwrap()),
        },
        None,
        Ok(()),
    );
    add(
        Transport::Udp,
        "app.example.test:443",
        proxy(),
        trace(
            12,
            "DOMAIN-SUFFIX,example.test,工作",
            vec!["工作".into(), "自动选择".into()],
            ClashExit::Node("香港 01".into()),
        ),
        Ok(()),
    );
}

#[cfg(all(feature = "visual-check", debug_assertions))]
impl Dashboard {
    pub(crate) fn preview_connections(&mut self) {
        seed(&self.client.engine);
        self.connections.expanded = self
            .client
            .engine
            .connections()
            .snapshot()
            .first()
            .map(|e| e.id);
    }
}
