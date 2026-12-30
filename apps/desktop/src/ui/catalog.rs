//! A searchable view of currently published routes. Keep indexes only, never
//! hold an old grant for forwarding or retain snapshots after leaving the page.
use super::*;
use gpui_kit::component::tooltip::Tooltip;
use pagalink_contracts::Resource;
use pagalink_core::route::Conflict;
use std::net::Ipv4Addr;

mod preferences;

const PAGE_SIZE: usize = 10;

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Listing {
    #[default]
    Online,
    Conflicts,
    Preferred,
}

#[derive(Clone, Copy)]
enum Entry {
    Online(usize, usize),
    Conflict(usize),
    Preferred(usize),
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Scope {
    #[default]
    All,
    Ip,
    Domain,
}

#[derive(Default)]
pub(super) struct Catalog {
    pub(super) show_egress: bool,
    pub(super) query: String,
    listing: Listing,
    page: usize,
    scope: Scope,
    key: Option<std::sync::Weak<pagalink_core::route::Conflicts>>,
    matches: Vec<Entry>,
}

// A saved choice is a filter over current grants, never a grant of its own.
#[derive(Clone, Copy)]
struct Span<'a> {
    pattern: &'a Pattern,
    first: u16,
    last: u16,
}

impl<'a> Span<'a> {
    fn grant(r: &'a Resource) -> Self {
        Self {
            pattern: &r.pattern,
            first: r.first,
            last: r.last,
        }
    }
    fn conflict(r: &'a Conflict) -> Self {
        Self {
            pattern: &r.pattern,
            first: r.first,
            last: r.last,
        }
    }
    fn preferred(rule: &'a Rule) -> Option<Self> {
        let RuleKind::Preferred { last } = rule.kind else {
            return None;
        };
        Some(Self {
            pattern: &rule.pattern,
            first: rule.port?,
            last,
        })
    }
    fn ports(self) -> String {
        match (self.first, self.last) {
            (1, u16::MAX) => "全部".into(),
            (a, b) if a == b => a.to_string(),
            (a, b) => format!("{a}–{b}"),
        }
    }
    fn overlaps(self, other: Self) -> bool {
        self.first <= other.last && other.first <= self.last && self.pattern.overlaps(other.pattern)
    }
    fn covers(self, other: Self) -> bool {
        self.first <= other.first && self.last >= other.last && self.pattern.covers(other.pattern)
    }
}

pub(super) fn route_header(c: Colors, source_width: f32) -> Div {
    row()
        .bg(rgb(c.surface_alt))
        .border_1()
        .border_color(rgb(c.line))
        .h(px(32.))
        .px(px(12.))
        .rounded(px(7.))
        .child(title("目标地址", 11.5, c.muted).flex_1())
        .child(title("端口", 11.5, c.muted).w(px(88.)))
        .child(title("来源", 11.5, c.muted).w(px(source_width)))
}

pub(super) fn route_row(
    c: Colors,
    id: String,
    target: String,
    ports: String,
    is_ip: bool,
    source: (&'static str, u32),
    source_width: f32,
) -> Stateful<Div> {
    let (label, tint) = source;
    row()
        .id(SharedString::from(id))
        .px(px(12.))
        .border_b_1()
        .border_color(rgb(c.line))
        .hover(move |s| s.bg(rgb(c.surface_alt)))
        .child(
            row()
                .flex_1()
                .min_w_0()
                .gap(px(7.))
                .child(icon(
                    if is_ip { "server" } else { "globe" },
                    13.5,
                    if is_ip { c.violet } else { c.cyan },
                ))
                .child(
                    text(target, 12.5, c.ink)
                        .font_family(mono_font())
                        .min_w_0()
                        .truncate(),
                ),
        )
        .child(
            text(ports, 12., c.sub)
                .font_family(mono_font())
                .w(px(88.))
                .truncate(),
        )
        .child(
            row()
                .w(px(source_width))
                .child(badge(label, tint, c.soft(tint)).py(px(1.)).px(px(7.))),
        )
}

fn source(resource: &Resource) -> &'static str {
    match resource.channel {
        Channel::ManualDns => "域名绑定",
        Channel::GatewayDns => "网关 DNS",
        Channel::Manual => "IP 绑定",
        Channel::ManualTcp => "绑定 TCP",
        Channel::NativeUdp | Channel::UserspaceUdp | Channel::GatewayUdp => "网关 UDP",
        Channel::NativeTcp | Channel::UserspaceTcp | Channel::GatewayTcp => "网关 TCP",
        _ if !resource.pattern.is_ip() => "网关域名",
        _ => "网关 IP",
    }
}

// Parse targets once per search, not once for every grant on the gateway.
enum Term<'a> {
    Endpoint(&'a str, Target),
    Address(&'a str),
    Range(&'a str, Pattern),
    Ports(u16, u16),
    Prefix(&'a str, Ipv4Addr, Ipv4Addr),
    Port(u16, &'a str),
    Text(&'a str),
}

impl<'a> Term<'a> {
    fn parse(part: &'a str) -> Self {
        if part.parse::<std::net::IpAddr>().is_ok() {
            Self::Address(part)
        } else if part.contains(':')
            && let Ok(target) = Target::diagnostic(part)
        {
            Self::Endpoint(part, target)
        } else if (part.contains('/') || part.starts_with("*."))
            && let Ok(pattern) = Pattern::parse(part)
        {
            Self::Range(part, pattern)
        } else if let Some((a, b)) = part.split_once('-')
            && let (Ok(low), Ok(high)) = (a.parse::<Ipv4Addr>(), b.parse::<Ipv4Addr>())
            && low <= high
        {
            Self::Range(part, Pattern::Range(low, high))
        } else if let Some((a, b)) = part.split_once('-')
            && let (Ok(low), Ok(high)) = (parse_port(a), parse_port(b))
            && low <= high
        {
            Self::Ports(low, high)
        } else if let Ok(port) = parse_port(part) {
            Self::Port(port, part)
        } else if let Some((low, high)) = Self::address_prefix(part) {
            Self::Prefix(part, low, high)
        } else {
            Self::Text(part)
        }
    }

    fn address_prefix(part: &str) -> Option<(Ipv4Addr, Ipv4Addr)> {
        if !part.contains('.') {
            return None;
        }
        let mut low = [0; 4];
        let mut high = [255; 4];
        for (i, octet) in part
            .strip_suffix('.')
            .unwrap_or(part)
            .split('.')
            .enumerate()
        {
            if i == 3 {
                return None;
            }
            low[i] = octet.parse::<u8>().ok()?;
            high[i] = low[i];
        }
        Some((low.into(), high.into()))
    }

    fn matches(&self, r: Span<'_>, owner: &str) -> bool {
        match *self {
            Self::Endpoint(s, ref target) => {
                owner.contains(s)
                    || ((r.first..=r.last).contains(&target.port)
                        && r.pattern.matches(&target.host))
            }
            Self::Address(ip) => owner.contains(ip) || r.pattern.matches(ip),
            Self::Range(s, ref pattern) => owner.contains(s) || r.pattern.overlaps(pattern),
            Self::Ports(low, high) => r.first <= high && low <= r.last,
            Self::Prefix(s, low, high) => {
                owner.contains(s)
                    || r.pattern
                        .interval()
                        .is_some_and(|(a, b)| a <= high && low <= b)
                    || pattern_contains(r.pattern, s)
            }
            Self::Port(port, s) => {
                (r.first..=r.last).contains(&port)
                    || owner.contains(s)
                    || pattern_contains(r.pattern, s)
                    || (r.first != 1 || r.last != u16::MAX) && r.ports().contains(s)
            }
            Self::Text(s) => {
                owner.contains(s)
                    || pattern_contains(r.pattern, s)
                    || r.pattern.matches(s)
                    || (s.contains('-') && r.ports().replace('–', "-").contains(s))
                    || (s == "*" && r.first == 1 && r.last == u16::MAX)
            }
        }
    }
}

impl Catalog {
    fn switch(&mut self, listing: Listing) {
        if self.listing != listing {
            self.listing = listing;
            self.page = 0;
            self.key = None;
        }
    }
    pub(super) fn show_conflicts(&mut self) {
        self.switch(Listing::Conflicts);
    }

    fn update(&mut self, v: &View, query: String) {
        if self.query != query {
            self.query = query;
            self.page = 0;
            self.key = None;
        }
        // Grants, owners, profile order or rules invalidate this key.
        // Unrelated settings can keep the same rows and selection.
        let key = Arc::downgrade(&v.conflicts);
        if self.key.as_ref().is_some_and(|old| old.ptr_eq(&key)) {
            return;
        }
        self.key = Some(key);
        self.matches.clear();
        let query = self.query.to_lowercase().replace('–', "-");
        let terms: Vec<_> = query.split_whitespace().map(Term::parse).collect();
        let matches = |r: Span<'_>, owner: &str, source: &str| {
            (self.scope == Scope::All || (self.scope == Scope::Ip) == r.pattern.is_ip())
                && terms.iter().all(|term| {
                    term.matches(r, owner)
                        || matches!(term, Term::Text(s) if source.to_ascii_lowercase().contains(s))
                })
        };
        let owners: Vec<_> = v
            .config
            .profiles
            .iter()
            .map(|p| {
                (
                    p.id,
                    format!("{} {}", p.alias, p.protocol.label()).to_lowercase(),
                )
            })
            .collect();
        match self.listing {
            Listing::Online => {
                for (profile, (id, owner)) in owners.iter().enumerate() {
                    if v.config.profiles[profile].protocol.is_egress() {
                        continue;
                    }
                    let Some(grants) = v.live_grants(*id) else {
                        continue;
                    };
                    for (index, r) in grants.iter().enumerate() {
                        if matches(Span::grant(r), owner, source(r)) {
                            self.matches.push(Entry::Online(profile, index));
                        }
                    }
                }
            }
            Listing::Conflicts => {
                // Adjacent intersections often have the same VPNs. Only reuse
                // the label while the owner list and this search are unchanged.
                let mut previous: &[Uuid] = &[];
                let mut owner = String::new();
                for (i, conflict) in v.conflicts.items.iter().enumerate() {
                    if !terms.is_empty() && previous != conflict.owners {
                        previous = &conflict.owners;
                        owner.clear();
                        for (id, name) in &owners {
                            if conflict.owners.contains(id) {
                                owner.push_str(name);
                                owner.push(' ');
                            }
                        }
                    }
                    let status = if conflict.selected.is_some() {
                        "已选择"
                    } else {
                        "待选择"
                    };
                    if matches(Span::conflict(conflict), &owner, status) {
                        self.matches.push(Entry::Conflict(i));
                    }
                }
            }
            Listing::Preferred => {
                for (i, rule) in v.config.rules.iter().enumerate() {
                    if let Some(span) = Span::preferred(rule)
                        && let Some((_, owner)) = owners.iter().find(|(id, _)| *id == rule.profile)
                        && matches(span, owner, "首选")
                    {
                        self.matches.push(Entry::Preferred(i));
                    }
                }
            }
        }
        self.page = self.page.min(self.pages().saturating_sub(1));
    }

    fn pages(&self) -> usize {
        self.matches.len().div_ceil(PAGE_SIZE)
    }

    fn pager(&self, c: Colors, cx: &mut Ui) -> Div {
        let size = self.matches.len();
        let start = self.page * PAGE_SIZE;
        let pages = self.pages();
        let mut controls = row().gap(px(6.)).child(
            subtitle(
                format!(
                    "第 {}–{} 条，共 {size} 条",
                    start + 1,
                    (start + PAGE_SIZE).min(size)
                ),
                c,
            )
            .flex_1(),
        );
        let last = pages.saturating_sub(1);
        let prev = self.page.saturating_sub(1);
        let next = (self.page + 1).min(last);
        for (id, name, page) in [
            ("routes-first", "chevron-first", 0),
            ("routes-prev", "chevron-left", prev),
            ("routes-next", "chevron-right", next),
            ("routes-last", "chevron-last", last),
        ] {
            if id == "routes-next" {
                controls = controls
                    .child(title(format!("{} / {pages}", self.page + 1), 13., c.ink).px(px(7.)));
            }
            if page != self.page {
                controls =
                    controls.child(btn(cx, c, id, name, "", Style::Normal, move |d, _, _| {
                        d.catalog.page = page;
                        d.scroll.set_offset(point(px(0.), px(0.)));
                    }));
            } else {
                controls = controls.child(
                    row()
                        .justify_center()
                        .size(px(30.))
                        .rounded(px(7.))
                        .opacity(0.48)
                        .child(icon(name, 14., c.sub)),
                );
            }
        }
        controls
    }
}

impl Dashboard {
    #[cfg(all(feature = "visual-check", debug_assertions))]
    pub(crate) fn preview_routes(&mut self, preferred: bool) {
        self.catalog.switch(if preferred {
            Listing::Preferred
        } else {
            Listing::Conflicts
        });
    }

    pub(super) fn rules(&mut self, v: &View, unresolved: usize, c: Colors, cx: &mut Ui) -> Div {
        let total = v.live_route_count();
        let saved = v
            .config
            .rules
            .iter()
            .filter(|r| matches!(r.kind, RuleKind::Preferred { .. }))
            .count();
        let listing = self.catalog.listing;
        let top = row().child(header("统一路由", v.unified_status(), c));
        if !self.catalog.show_egress {
            self.catalog.update(v, self.value(0, cx));
        }
        let mut tabs = row().gap(px(6.)).flex_wrap();
        for (id, name, count, tab) in [
            ("show-online", "在线路由", total, Listing::Online),
            (
                "show-conflicts",
                "路由冲突",
                v.conflicts.items.len(),
                Listing::Conflicts,
            ),
            ("show-preferences", "已存首选", saved, Listing::Preferred),
        ] {
            tabs = tabs.child(btn(
                cx,
                c,
                id,
                if tab == Listing::Conflicts && unresolved > 0 {
                    "circle-alert"
                } else {
                    ""
                },
                format!("{name}  {count}"),
                if listing == tab && !self.catalog.show_egress {
                    Style::On
                } else {
                    Style::Normal
                },
                move |d, _, _| {
                    d.catalog.show_egress = false;
                    d.catalog.switch(tab);
                    d.scroll.set_offset(point(px(0.), px(0.)));
                },
            ));
        }
        tabs = tabs.child(btn(
            cx,
            c,
            "show-egress",
            "",
            format!("出口规则  {}", v.config.egress.rules.len()),
            if self.catalog.show_egress {
                Style::On
            } else {
                Style::Normal
            },
            |s, _, _| {
                s.catalog.show_egress = true;
                s.scroll.set_offset(point(px(0.), px(0.)));
            },
        ));
        let panel = col().child(top.flex_wrap().child(tabs));
        if self.catalog.show_egress {
            return panel.child(self.egress_rules(v, c, cx));
        }
        let filters = segments(
            c,
            cx,
            self.catalog.scope,
            &[
                (Scope::All, "routes-all", "全部"),
                (Scope::Ip, "routes-ip", "IP"),
                (Scope::Domain, "routes-domains", "域名"),
            ],
            |s, scope| {
                if s.catalog.scope != scope {
                    s.catalog.scope = scope;
                    s.catalog.page = 0;
                    s.catalog.key = None;
                }
            },
        )
        .gap(px(2.));
        let mut table = card(c).gap(px(8.)).p(px(14.)).child(
            row()
                .child(
                    div().min_w_0().flex_1().child(
                        Input::new(&self.fields[0])
                            .id("filter-routes")
                            .prefix(icon("search", 15., c.sub))
                            .aria_label("搜索路由或 VPN")
                            .cleanable(true),
                    ),
                )
                .child(filters),
        );
        if v.conflicts.truncated && listing != Listing::Preferred {
            table = table.child(text(
                "仅列出部分冲突。请在「路由诊断」中核对具体目标。",
                13.,
                c.warn,
            ));
        }
        let count = self.catalog.matches.len();
        if count == 0 {
            let (empty, label, hint) = match listing {
                Listing::Online => (
                    total == 0,
                    "暂无在线路由",
                    "VPN 连接后，已生效的网关路由和手动路由会自动显示在这里。",
                ),
                Listing::Conflicts => (
                    v.conflicts.items.is_empty(),
                    "暂无路由冲突",
                    "多个在线 VPN 的地址、域名和端口重叠时，可在这里选择首选 VPN。",
                ),
                Listing::Preferred => (
                    saved == 0,
                    "暂无已存首选",
                    "在「路由冲突」中选择 VPN 后，选择会自动保存在这里。",
                ),
            };
            table = table.child(
                col()
                    .items_center()
                    .py(px(44.))
                    .gap(px(8.))
                    .child(mark(if empty { "route" } else { "search" }, c.blue, c.tint))
                    .child(title(
                        if empty {
                            label
                        } else {
                            "没有匹配的路由"
                        },
                        15.,
                        c.ink,
                    ))
                    .child(subtitle(
                        if empty {
                            hint
                        } else {
                            "请检查关键词或切换筛选范围。"
                        },
                        c,
                    )),
            );
            return panel.child(table);
        }
        let entries = self
            .catalog
            .matches
            .iter()
            .skip(self.catalog.page * PAGE_SIZE)
            .take(PAGE_SIZE);
        if listing != Listing::Online {
            let hint = if listing == Listing::Conflicts {
                "点击 VPN 即可保存首选，仅对重叠范围生效。"
            } else {
                "首选 VPN 在线且有对应路由时优先使用。断开或路由撤回后，按其余在线路由选择。"
            };
            table = table.child(
                row()
                    .child(subtitle(hint, c).flex_1())
                    .when(listing == Listing::Conflicts && unresolved > 0, |r| {
                        r.child(state_chip(format!("{unresolved} 项待选择"), c.warn, c))
                    }),
            );
            if self.catalog.pages() > 1 {
                table = table.child(self.catalog.pager(c, cx));
            }
            for entry in entries {
                let item = match *entry {
                    Entry::Conflict(i) => preferences::conflict_row(i, v, c, cx),
                    Entry::Preferred(i) => preferences::saved_row(&v.config.rules[i], v, c, cx),
                    Entry::Online(..) => continue,
                };
                table = table.child(item);
            }
            return panel.child(table);
        }
        let mut body = col().gap_0().child(
            route_header(c, 76.)
                .child(title("所属 VPN", 12., c.sub).w(px(114.)))
                .child(title("选路", 12., c.sub).w(px(76.))),
        );
        for &entry in entries {
            let Entry::Online(p, i) = entry else { continue };
            let profile = &v.config.profiles[p];
            let id = profile.id;
            let Some(r) = v.live_grants(id).and_then(|grants| grants.get(i)) else {
                continue;
            };
            let is_ip = r.pattern.is_ip();
            let tint = if r.manual() { c.good } else { c.blue };
            let target = r.pattern.to_string();
            let grant = Span::grant(r);
            let ports = grant.ports();
            let (status, color, link) = preferences::status(v, id, grant, c);
            // A source label such as "IP 绑定" is meaningful only on the
            // online list. Drill into the address and ports of the clicked row.
            let link = link.map(|tab| {
                let query = match (r.first, r.last) {
                    (1, u16::MAX) => target.clone(),
                    (a, b) if a == b && matches!(r.pattern, Pattern::Exact(_)) => {
                        format!("{target}:{a}")
                    }
                    _ => format!("{target} {ports}"),
                };
                (tab, query)
            });
            let description = format!(
                "{target}  ·  {ports}  ·  {}  ·  {}  ·  {status}",
                source(r),
                profile.alias
            );
            let item = route_row(
                c,
                format!("route-{p}-{i}"),
                target,
                ports,
                is_ip,
                (source(r), tint),
                76.,
            );
            #[cfg(test)]
            let item = gpui_kit::test::TestSupportExt::test_support(item);
            let item = item
                .h(px(35.))
                .role(Role::Button)
                .aria_label(description.clone())
                .tooltip(move |w, cx| Tooltip::new(description.clone()).build(w, cx))
                .cursor_pointer()
                .child(
                    row().w(px(114.)).gap(px(5.)).child(
                        text(profile.alias.clone(), 13., c.ink)
                            .flex_1()
                            .min_w_0()
                            .truncate(),
                    ),
                )
                .child(
                    row()
                        .w(px(76.))
                        .gap(px(2.))
                        .child(text(status, 12., color).flex_1())
                        .child(icon("chevron-right", 13., c.sub)),
                )
                .on_click(cx.listener(move |d, _, w, cx| {
                    if let Some((tab, query)) = &link {
                        d.catalog.switch(*tab);
                        d.fields[0].update(cx, |t, cx| t.set_value(query.clone(), w, cx));
                        d.scroll.set_offset(point(px(0.), px(0.)));
                    } else {
                        d.go(Page::Details(id), w, cx);
                    }
                    cx.notify();
                }));
            body = body.child(item);
        }
        table = table.child(body).child(self.catalog.pager(c, cx));
        panel.child(table)
    }
}

#[cfg(test)]
mod tests {
    use super::{Arc, Catalog, Channel, Conflict, Entry, Pattern, Resource, Span, Term, View};
    use pagalink_contracts::Profile;

    #[test]
    fn conflict_filter_keeps_names_with_their_owners_and_checks_each_row() {
        let mut view = View::default();
        let [a, b, c] = ["North", "East", "West"].map(|name| {
            let mut p = Profile::demo(false);
            p.alias = name.into();
            let id = p.id;
            Arc::make_mut(&mut view.config).profiles.push(p);
            id
        });
        let row = |owners, selected| Conflict {
            pattern: Pattern::parse("db.lab.test").unwrap(),
            first: 443,
            last: 443,
            owners,
            selected,
        };
        Arc::make_mut(&mut view.conflicts).items = vec![
            row(vec![a, b], None),
            row(vec![a, b], Some(a)),
            row(vec![b, c], None),
            row(vec![a, c], Some(c)),
            row(vec![a, b], Some(b)),
        ];
        let mut catalog = Catalog::default();
        catalog.show_conflicts();
        let mut search = |view: &View, query: &str| {
            catalog.update(view, query.into());
            catalog
                .matches
                .iter()
                .map(|entry| match *entry {
                    Entry::Conflict(i) => i,
                    _ => panic!("expected conflicts"),
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(search(&view, "NORTH east"), [0, 1, 4]);
        assert_eq!(search(&view, "north 已选择"), [1, 3, 4]);
        assert_eq!(search(&view, "east west"), [2]);
        assert_eq!(search(&view, ""), [0, 1, 2, 3, 4]);
        assert_eq!(search(&view, "north"), [0, 1, 3, 4]);
        Arc::make_mut(&mut view.config).profiles[0].alias = "South".into();
        view.conflicts = Arc::new((*view.conflicts).clone());
        assert!(search(&view, "north").is_empty());
        assert_eq!(search(&view, "south east 待选择"), [0]);
    }

    #[test]
    fn search_combines_partial_text_with_route_semantics() {
        let mut r = Resource {
            pattern: Pattern::parse("10.6.0.0/16").unwrap(),
            first: 5432,
            last: 5432,
            channel: Channel::Manual,
        };
        for query in [
            "10",
            "10.6.9",
            "10.6.",
            "10.6.9.3",
            "543",
            "10.6.9.3:5432",
            "10.6.9.0/24",
            "10.6.0.8-10.6.0.100",
            "5400-5500",
        ] {
            assert!(Term::parse(query).matches(Span::grant(&r), "north"));
        }
        for query in [
            "10.7.9",
            "10.6.9.3:5433",
            "5431",
            "10.7.9.1",
            "10.7.0.0/16",
            "5440-5500",
        ] {
            assert!(!Term::parse(query).matches(Span::grant(&r), "north"));
        }
        r.pattern = Pattern::parse("db543.example").unwrap();
        r.first = 443;
        r.last = 443;
        assert!(Term::parse("*.example").matches(Span::grant(&r), "north"));
        assert!(Term::parse("543").matches(Span::grant(&r), "north"));
        assert!(Term::parse("10.0.0.1").matches(Span::grant(&r), "10.0.0.1 atrust"));
    }
}
