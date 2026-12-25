//! A searchable view of currently published routes. Keep indexes only, never
//! hold an old grant for forwarding or retain snapshots after leaving the page.
use super::*;
use gpui_kit::component::{input::InputEvent, tooltip::Tooltip};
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
    pub(super) query: String,
    listing: Listing,
    page: usize,
    scope: Scope,
    changes: Option<Subscription>,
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

fn source(resource: &Resource) -> &'static str {
    match resource.channel {
        Channel::ManualDns => "手动 DNS",
        Channel::GatewayDns => "网关 DNS",
        Channel::Manual => "手动 IP",
        _ if resource.pattern.interval().is_none() => "网关域名",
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
        if part.contains(':')
            && let Ok(target) = Target::parse(part, None)
        {
            Self::Endpoint(part, target)
        } else if part.parse::<Ipv4Addr>().is_ok() {
            Self::Address(part)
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

    fn pattern_contains(pattern: &Pattern, s: &str) -> bool {
        match pattern {
            Pattern::Exact(host) => host.contains(s),
            Pattern::Subdomains(suffix) if !s.contains('*') => suffix.contains(s),
            _ => pattern.to_string().contains(s),
        }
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
                    || Self::pattern_contains(r.pattern, s)
            }
            Self::Port(port, s) => {
                (r.first..=r.last).contains(&port)
                    || owner.contains(s)
                    || Self::pattern_contains(r.pattern, s)
                    || (r.first != 1 || r.last != u16::MAX) && r.ports().contains(s)
            }
            Self::Text(s) => {
                owner.contains(s)
                    || Self::pattern_contains(r.pattern, s)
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

    pub(super) fn listen(&mut self, input: &Entity<InputState>, cx: &mut Ui) {
        self.changes = Some(cx.subscribe(input, |_, _, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                cx.notify();
            }
        }));
    }

    fn update(&mut self, v: &View, query: String) {
        if self.query != query {
            self.query = query;
            self.page = 0;
            self.key = None;
        }
        // The backend rebuilds this index whenever grants, owners or settings
        // change. Do not reuse row indexes across two different publications.
        let key = Arc::downgrade(&v.conflicts);
        if self.key.as_ref().is_some_and(|old| old.ptr_eq(&key)) {
            return;
        }
        self.key = Some(key);
        self.matches.clear();
        let query = self.query.to_lowercase().replace('–', "-");
        let terms: Vec<_> = query.split_whitespace().map(Term::parse).collect();
        let matches =
            |r: Span<'_>, owner: &str, source: &str| {
                (self.scope == Scope::All
                || (self.scope == Scope::Ip) == r.pattern.interval().is_some())
                && terms.iter().all(|term| term.matches(r, owner)
                    || matches!(term, Term::Text(s) if source.to_ascii_lowercase().contains(s)))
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
                    let Some(snapshot) = v
                        .sessions
                        .get(id)
                        .filter(|s| s.phase == Phase::Ready)
                        .and_then(|s| s.snapshot.as_ref())
                    else {
                        continue;
                    };
                    for (index, r) in snapshot.resources.iter().enumerate() {
                        if matches(Span::grant(r), owner, source(r)) {
                            self.matches.push(Entry::Online(profile, index));
                        }
                    }
                }
            }
            Listing::Conflicts => {
                for (i, conflict) in v.conflicts.items.iter().enumerate() {
                    let mut owner = String::new();
                    if !terms.is_empty() {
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
        for (id, name, page, enabled) in [
            ("routes-first", "chevron-first", 0, self.page > 0),
            (
                "routes-prev",
                "chevron-left",
                self.page.saturating_sub(1),
                self.page > 0,
            ),
            (
                "routes-next",
                "chevron-right",
                self.page + 1,
                self.page + 1 < pages,
            ),
            (
                "routes-last",
                "chevron-last",
                pages.saturating_sub(1),
                self.page + 1 < pages,
            ),
        ] {
            if id == "routes-next" {
                controls = controls
                    .child(title(format!("{} / {pages}", self.page + 1), 13., c.ink).px(px(7.)));
            }
            if enabled {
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

    pub(super) fn rules(&mut self, v: &View, c: Colors, cx: &mut Ui) -> Div {
        let total = v.live_route_count();
        let unresolved = v
            .conflicts
            .items
            .iter()
            .filter(|r| r.selected.is_none())
            .count();
        let saved = v
            .config
            .rules
            .iter()
            .filter(|r| matches!(r.kind, RuleKind::Preferred { .. }))
            .count();
        let listing = self.catalog.listing;
        let top = row().child(header("统一路由", v.unified_status(), c));
        self.catalog.update(v, self.value(0, cx));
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
                if listing == tab {
                    Style::On
                } else {
                    Style::Normal
                },
                move |d, _, _| {
                    d.catalog.switch(tab);
                    d.scroll.set_offset(point(px(0.), px(0.)));
                },
            ));
        }
        let panel = col().child(top.child(tabs));
        let mut filters = row().gap(px(2.)).p(px(3.)).rounded(px(9.)).bg(rgb(c.base));
        for (id, label, scope) in [
            ("routes-all", "全部", Scope::All),
            ("routes-ip", "IP", Scope::Ip),
            ("routes-domains", "域名", Scope::Domain),
        ] {
            filters = filters.child(btn(
                cx,
                c,
                id,
                "",
                label,
                Style::Segment(scope == self.catalog.scope),
                move |s, _, _| {
                    if s.catalog.scope != scope {
                        s.catalog.scope = scope;
                        s.catalog.page = 0;
                        s.catalog.key = None;
                    }
                },
            ));
        }
        let mut table = card(c).gap(px(12.)).child(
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
                table = table.child(line(c)).child(item);
            }
            return panel.child(table);
        }
        let mut body = col().gap_0().child(
            row()
                .bg(rgb(c.base))
                .h(px(30.))
                .px(px(10.))
                .rounded(px(6.))
                .child(title("目标地址", 12., c.sub).flex_1())
                .child(title("端口", 12., c.sub).w(px(84.)))
                .child(title("来源", 12., c.sub).w(px(76.)))
                .child(title("所属 VPN", 12., c.sub).w(px(114.)))
                .child(title("选路", 12., c.sub).w(px(76.))),
        );
        for &entry in entries {
            let Entry::Online(p, i) = entry else { continue };
            let profile = &v.config.profiles[p];
            let id = profile.id;
            let Some(r) = v
                .sessions
                .get(&id)
                .and_then(|s| s.snapshot.as_ref())
                .and_then(|s| s.resources.get(i))
            else {
                continue;
            };
            let is_ip = r.pattern.interval().is_some();
            let tint = if r.manual() { c.good } else { c.blue };
            let target = r.pattern.to_string();
            let ports = Span::grant(r).ports();
            let (status, color, link) = preferences::status(v, id, Span::grant(r), c);
            // A source label such as "手动 IP" is meaningful only on the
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
            let item = row().id(SharedString::from(format!("route-{p}-{i}")));
            #[cfg(test)]
            let item = gpui_kit::test::TestSupportExt::test_support(item);
            let item = item
                .h(px(35.))
                .px(px(10.))
                .border_b_1()
                .border_color(rgb(c.line))
                .role(Role::Button)
                .aria_label(description.clone())
                .tooltip(move |w, cx| Tooltip::new(description.clone()).build(w, cx))
                .cursor_pointer()
                .hover(move |style| style.bg(rgb(c.base)))
                .child(
                    row()
                        .flex_1()
                        .min_w_0()
                        .gap(px(7.))
                        .child(icon(if is_ip { "server" } else { "globe" }, 14., c.sub))
                        .child(text(target, 13., c.ink).min_w_0().truncate()),
                )
                .child(text(ports, 13., c.ink).w(px(84.)).truncate())
                .child(
                    row()
                        .w(px(76.))
                        .child(badge(source(r), tint, c.soft(tint)).py(px(1.)).px(px(6.))),
                )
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
    use super::{Channel, Pattern, Resource, Span, Term};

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
