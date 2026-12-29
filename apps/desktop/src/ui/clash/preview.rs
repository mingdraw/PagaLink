use super::*;
use crate::backend::clash::{ClashDraft, DraftEvent, DraftReply, choice_key};
use pagalink_contracts::wire::ClashDefaults;
use sha2::{Digest, Sha256};

// The saved source is distinct from every typed URL, including a cleared field.
fn saved_stamp() -> [u8; 32] {
    Sha256::digest([0xff]).into()
}

#[derive(Default)]
pub(crate) struct EditorLink {
    pub(crate) pending: Option<Receiver<Reply<Secret>>>,
    pub(crate) original: Option<Secret>,
    pub(crate) edited: bool,
    pub(crate) failed: bool,
    version: Option<u64>,
}

struct Review {
    cert: GatewayCertificate,
    accept: Sender<()>,
    checked: bool,
}

pub(crate) struct Preview {
    pub(crate) version: u64,
    source: [u8; 32],
    pending: Option<Receiver<DraftReply>>,
    review: Option<Review>,
    restoring: bool,
    error: Option<Fault>,
    // Keep the original immutable policy for reset and for the encrypted
    // editor snapshot. Only the editable copy ever receives draft choices.
    pub(crate) draft: Option<Arc<ClashDraft>>,
    policy: Option<ClashState>,
    pub(crate) defaults: ClashDefaults,
    stale: bool,
}

impl Preview {
    fn new(version: u64, source: [u8; 32], defaults: ClashDefaults) -> Self {
        Self {
            version,
            source,
            defaults,
            pending: None,
            review: None,
            restoring: false,
            error: None,
            draft: None,
            policy: None,
            stale: false,
        }
    }
    pub(crate) fn is_pending(&self) -> bool {
        self.pending.is_some()
    }
    pub(super) fn load_error(&self) -> Option<Fault> {
        self.error
    }
    pub(crate) fn reusable(&self, version: u64) -> bool {
        self.restoring && self.version == version && self.error.is_none()
    }
    pub(crate) fn ready(&self) -> bool {
        self.draft.is_some() && !self.is_pending() && self.error.is_none()
    }
    fn cancel(&mut self) {
        self.pending = None;
        self.review = None;
    }
    fn poll(&mut self) {
        if let Some(reply) = self.pending.as_ref().and_then(poll_reply) {
            self.receive(reply);
        }
    }
    fn receive(&mut self, reply: DraftReply) {
        match reply {
            Ok(DraftEvent::Review(cert, accept)) => {
                self.review = Some(Review {
                    cert,
                    accept,
                    checked: false,
                });
                return;
            }
            Ok(DraftEvent::Loaded(draft)) => {
                let (policy, stale) = draft.selections(&self.defaults);
                self.policy = Some(policy);
                self.stale = stale;
                self.draft = Some(draft);
                self.error = None;
            }
            Ok(DraftEvent::NeedsPull) => (),
            Err(error) => self.error = Some(error),
        }
        self.cancel();
    }
    fn reset(&mut self) {
        if let Some(draft) = &self.draft {
            self.policy = Some(draft.state().clone());
            self.stale = false;
            self.defaults = ClashDefaults::default();
        }
    }
    pub(super) fn choose(&mut self, choice: ClashChoice) {
        let Some(policy) = &mut self.policy else {
            return;
        };
        if !policy.accepts(choice) {
            return;
        }
        match choice {
            ClashChoice::Mode(m) => {
                policy.mode = m;
                self.defaults.mode = Some(m);
            }
            ClashChoice::Select { group, member } => {
                let g = &mut policy.groups[usize::from(group)];
                self.defaults.choices.insert(
                    choice_key(&g.name),
                    choice_key(&g.members[usize::from(member)]),
                );
                g.selected = Some(member);
                if self.stale {
                    self.stale = policy
                        .groups
                        .iter()
                        .filter(|g| {
                            g.selected.is_some()
                                && self.defaults.choices.contains_key(&choice_key(&g.name))
                        })
                        .count()
                        != self.defaults.choices.len();
                }
            }
        }
    }
    pub(crate) fn missing(&self) -> bool {
        self.stale
    }
}

impl Dashboard {
    #[cfg(all(feature = "visual-check", debug_assertions))]
    pub(crate) fn preview_saved_link(&mut self, w: &mut Window, cx: &mut Ui) {
        self.clash_link = EditorLink {
            original: Some(Secret::new(
                "https://subscription.example.test/clash.yaml?key=demo",
            )),
            version: Some(self.client.view().version),
            ..Default::default()
        };
        self.restore_clash_link(w, cx);
    }

    #[cfg(all(feature = "visual-check", debug_assertions))]
    pub(crate) fn preview_clash_draft(&mut self, id: Uuid, offline: Option<ClashState>, cx: &App) {
        let view = self.client.view();
        let stamp = if offline.is_some() {
            saved_stamp()
        } else {
            self.clash_input_stamp(cx)
        };
        let policy =
            offline.unwrap_or_else(|| view.sessions[&id].clash.as_deref().unwrap().clone());
        let mut preview = Preview::new(view.version, stamp, Default::default());
        let saved = !matches!(self.page, Page::Edit(None));
        preview.restoring = saved;
        let draft =
            ClashDraft::sample(view.version, view.profile(id).unwrap(), None, saved, policy);
        preview.receive(Ok(DraftEvent::Loaded(draft)));
        self.clash.all_rules = true;
        self.clash_preview = Some(preview);
    }

    #[cfg(all(feature = "visual-check", debug_assertions))]
    pub(crate) fn preview_clash_failure(&mut self, cx: &App) {
        let mut preview = Preview::new(
            self.client.view().version,
            self.clash_input_stamp(cx),
            Default::default(),
        );
        preview.receive(Err(
            pagalink_contracts::SubscriptionFailure::Http(429).into()
        ));
        self.clash_preview = Some(preview);
    }

    pub(crate) fn poll_clash_link(&mut self, view: &View, w: &mut Window, cx: &mut Ui) {
        let Page::Edit(Some(id)) = self.page else {
            return;
        };
        if self.protocol != Protocol::Mihomo
            || !view.saved.contains(&id)
            || view
                .profile(id)
                .is_none_or(|p| p.protocol != Protocol::Mihomo)
        {
            self.clash_link = Default::default();
            return;
        }
        if self.clash_link.version.is_none() {
            let (pending, error) = self.request(|reply| Action::ReadClashLink {
                version: view.version,
                id,
                reply,
            });
            self.clash_link.version = Some(view.version);
            self.clash_link.failed = error.is_some();
            self.clash_link.pending = error.is_none().then_some(pending);
        }
        if self.clash_link.version != Some(view.version) {
            self.clash_link.pending = None;
            self.clash_link.failed = true;
            return;
        }
        let Some(result) = self.clash_link.pending.as_ref().and_then(poll_reply) else {
            return;
        };
        self.clash_link.pending = None;
        match result {
            Ok(link) => {
                let fill = !self.clash_link.edited && self.fields[8].read(cx).value().is_empty();
                self.clash_link.original = Some(link);
                if fill {
                    self.restore_clash_link(w, cx);
                }
            }
            Err(_) => self.clash_link.failed = true,
        }
    }

    pub(crate) fn restore_clash_link(&mut self, w: &mut Window, cx: &mut Ui) {
        if let Some(link) = &self.clash_link.original {
            self.fields[8].update(cx, |input, cx| {
                input.set_value(link.expose().to_owned(), w, cx)
            });
        }
    }

    pub(crate) fn uses_saved_link(&self, cx: &App) -> bool {
        let input = self.fields[8].read(cx).value();
        self.clash_link.original.as_ref().map_or_else(
            || input.trim().is_empty() && !self.clash_link.edited,
            |link| link.matches(input.trim().as_bytes()),
        )
    }

    fn clash_input_stamp(&self, cx: &App) -> [u8; 32] {
        if self.uses_saved_link(cx) {
            saved_stamp()
        } else {
            Sha256::digest(self.fields[8].read(cx).value().trim().as_bytes()).into()
        }
    }

    pub(crate) fn discard_changed_preview(&mut self, cx: &App) {
        if self.clash_preview.as_ref().is_some_and(|p| {
            self.protocol != Protocol::Mihomo || p.source != self.clash_input_stamp(cx)
        }) {
            self.clash_preview = None;
            self.clash = Default::default();
        }
    }

    /// The validated draft supplies the subscription identity on final save.
    fn clash_source(
        &mut self,
        id: Uuid,
        view: &View,
        w: &mut Window,
        cx: &mut Ui,
    ) -> Option<(String, ConnectionOptions, Option<Secret>)> {
        let typed = self.value(8, cx);
        let value = typed.trim();
        if self.uses_saved_link(cx)
            && view.saved.contains(&id)
            && let Some(saved) = view.profile(id).filter(|p| p.protocol == Protocol::Mihomo)
        {
            return Some((saved.gateway.clone(), saved.options.clone(), None));
        }
        let Ok(origin) = subscription_origin(value) else {
            self.invalid(8, "请粘贴完整的 HTTPS 订阅链接，不含账号或片段", w, cx);
            return None;
        };
        let gateway = origin.to_string();
        let options = self
            .review_identity
            .as_ref()
            .filter(|p| p.id == id && p.protocol == Protocol::Mihomo && p.gateway == gateway)
            .map(|p| p.options.clone())
            .unwrap_or_else(|| ConnectionOptions::Mihomo {
                subscription: Uuid::new_v4(),
            });
        Some((gateway, options, Some(Secret::new(value))))
    }

    fn fetch_clash(&mut self, existing: Option<Uuid>, w: &mut Window, cx: &mut Ui) {
        self.error = None;
        self.field_error = None;
        self.discard_changed_preview(cx);
        let view = self.client.view();
        let id = existing.unwrap_or_else(Uuid::new_v4);
        let Some((gateway, options, source)) = self.clash_source(id, &view, w, cx) else {
            return;
        };
        let mut draft = Profile {
            id,
            options,
            gateway,
            protocol: Protocol::Mihomo,
            alias: Protocol::Mihomo.label().into(),
            username: String::new(),
            realm: String::new(),
            realm_selected: false,
            auto_connect: false,
            certificate: None,
            node_certificates: vec![],
            device_id: None,
            demo_mfa: false,
            skip_node_certificate_check: false,
        };
        let mut defaults = ClashDefaults::default();
        if let Some(saved) = view.profile(id) {
            if source.is_none() {
                draft = saved.clone();
                defaults = view
                    .config
                    .clash_defaults
                    .get(&id)
                    .cloned()
                    .unwrap_or_default();
            } else {
                draft.certificate = saved
                    .certificate
                    .as_ref()
                    .filter(|cert| cert.applies_to(&draft))
                    .cloned();
            }
        }
        self.show_group(None, w, cx);
        self.clash.all_rules = true;
        self.begin_clash_load(view.version, draft, source, defaults, false, cx);
    }

    fn begin_clash_load(
        &mut self,
        version: u64,
        draft: Profile,
        source: Option<Secret>,
        defaults: ClashDefaults,
        saved: bool,
        cx: &App,
    ) {
        // The same local read can be used for Details and the unchanged URL.
        let stamp = if saved {
            saved_stamp()
        } else {
            self.clash_input_stamp(cx)
        };
        let (pending, result) = self.request(|reply| Action::PreviewClash {
            version,
            draft: Box::new(draft),
            source,
            saved,
            reply,
        });
        // Refresh in place. A cancelled or failed request must not consume a
        // previously loaded policy or any choices made since opening it.
        let mut preview = self
            .clash_preview
            .take()
            .filter(|p| p.source == stamp && p.version == version)
            .unwrap_or_else(|| Preview::new(version, stamp, defaults));
        preview.restoring = saved;
        preview.error = None;
        preview.pending = Some(pending);
        if let Some(result) = result {
            preview.receive(result);
        }
        self.clash_preview = Some(preview);
    }

    fn restore_clash(&mut self, view: &View, p: &Profile, cx: &App) {
        let defaults = view
            .config
            .clash_defaults
            .get(&p.id)
            .cloned()
            .unwrap_or_default();
        self.clash.all_rules = true;
        self.begin_clash_load(view.version, p.clone(), None, defaults, true, cx);
    }

    pub(crate) fn poll_saved_policy(&mut self, view: &View, p: &Profile, cx: &App) {
        if self
            .clash_preview
            .as_ref()
            .is_none_or(|preview| preview.version != view.version)
        {
            self.restore_clash(view, p, cx);
        }
        if let Some(preview) = &mut self.clash_preview {
            preview.poll();
        }
    }

    pub(crate) fn binding_policy<'a>(&'a self, view: &'a View, id: Uuid) -> Option<&'a ClashState> {
        if view.phase(id).active() {
            let status = view.sessions.get(&id)?;
            return status
                .clash
                .as_deref()
                .filter(|_| status.phase == Phase::Ready);
        }
        let preview = self.clash_preview.as_ref()?;
        if !view.saved.contains(&id)
            || !preview.reusable(view.version)
            || !preview.ready()
            || preview.draft.as_ref()?.profile().id != id
        {
            return None;
        }
        preview.policy.as_ref()
    }

    pub(crate) fn saved_clash_panel(
        &mut self,
        view: &View,
        p: &Profile,
        c: Colors,
        cx: &mut Ui,
    ) -> Div {
        self.poll_saved_policy(view, p, cx);
        let Some(preview) = &self.clash_preview else {
            return card(c).child(subtitle("无法读取已保存的分流配置。", c));
        };
        let message = if preview.is_pending() {
            subtitle("正在读取已保存的分流配置…", c)
        } else if let Some(error) = preview.error {
            text(error.to_string(), 13., c.warn)
        } else if let Some(policy) = &preview.policy {
            return self.clash_panel(None, policy, c, cx);
        } else {
            subtitle(
                "还没有可用的节点缓存。请在「编辑分流」中拉取订阅并保存一次。",
                c,
            )
        };
        card(c)
            .child(title("已保存分流", 16., c.ink))
            .child(message)
    }

    pub(crate) fn poll_clash_preview(&mut self, view: &View, cx: &App) {
        self.discard_changed_preview(cx);
        let version = view.version;
        if self.clash_preview.is_none()
            && self.protocol == Protocol::Mihomo
            && let Page::Edit(Some(id)) = self.page
            && view.saved.contains(&id)
            && let Some(p) = view.profile(id).filter(|p| p.protocol == Protocol::Mihomo)
            && self.clash_input_stamp(cx) == saved_stamp()
        {
            self.restore_clash(view, p, cx);
        }
        if let Some(preview) = &mut self.clash_preview {
            if preview.version != version && self.pending.is_none() {
                self.clash_preview = None;
                self.error = Some(Fault::Stale.to_string());
            } else {
                preview.poll();
            }
        }
    }

    pub(crate) fn clash_preview_panel(&self, id: Option<Uuid>, c: Colors, cx: &mut Ui) -> Div {
        let preview = self.clash_preview.as_ref();
        let waiting = preview.is_some_and(Preview::is_pending);
        let loaded = preview.is_some_and(|p| p.draft.is_some());
        if waiting && preview.is_some_and(|p| p.restoring) {
            return col().child(subtitle("正在读取已保存的分流配置…", c));
        }
        let label = match (waiting, loaded) {
            (true, _) => "取消拉取",
            (false, true) => "重新拉取订阅",
            (false, false) => "拉取订阅",
        };
        let mut actions = row().flex_wrap().child(btn(
            cx,
            c,
            "clash-preview",
            if loaded && !waiting { "refresh-cw" } else { "" },
            label,
            if !loaded && !waiting {
                Style::Primary
            } else {
                Style::Normal
            },
            move |s, w, cx| {
                if waiting {
                    if let Some(p) = &mut s.clash_preview {
                        p.cancel();
                    }
                } else {
                    s.fetch_clash(id, w, cx);
                }
            },
        ));
        if let Some(review) = preview.and_then(|p| p.review.as_ref()) {
            return col()
                .child(actions)
                .child(Self::review_subscription(review, c, cx));
        } else if waiting {
            actions = actions.child(subtitle("正在加载节点、策略组和分流规则…", c));
        } else if let Some(error) = preview.and_then(|p| p.error) {
            actions = actions.child(text(error.to_string(), 13., c.bad).min_w_0().flex_1());
            if loaded {
                actions = actions.child(btn(
                    cx,
                    c,
                    "clash-keep",
                    "",
                    "沿用上次结果",
                    Style::Link,
                    |s, _, _| {
                        if let Some(p) = &mut s.clash_preview {
                            p.error = None;
                        }
                    },
                ));
            }
        } else if !loaded {
            let hint = if preview.is_some_and(|p| p.restoring) {
                "还没有节点缓存。请拉取并保存一次，之后连接时直接使用缓存。"
            } else {
                "拉取成功后即可选择分流策略和节点并保存。"
            };
            actions = actions.child(subtitle(hint, c));
        }
        let Some(preview) = preview else {
            return col().child(actions);
        };
        let Some(policy) = preview.policy.as_ref().filter(|_| preview.ready()) else {
            return col().child(actions);
        };
        let hint = if preview.draft.as_ref().is_some_and(|d| d.saved()) {
            "已载入缓存的分流规则和节点。保存后，下次连接使用新选择。"
        } else {
            "拉取成功。保存后会加密缓存节点和分流规则。"
        };
        actions = actions.child(subtitle(hint, c));
        if !preview.defaults.is_empty() {
            actions = actions.child(btn(
                cx,
                c,
                "clash-reset",
                "",
                "恢复配置默认",
                Style::Link,
                |s, w, cx| {
                    if let Some(preview) = &mut s.clash_preview {
                        preview.reset();
                    }
                    s.show_group(None, w, cx);
                },
            ));
        }
        col()
            .gap(px(10.))
            .child(actions)
            .when(preview.missing(), |d| {
                d.child(text(
                    "有已选策略组或节点已移除，请重新选择或恢复配置默认。",
                    13.,
                    c.warn,
                ))
            })
            .child(self.clash_panel(None, policy, c, cx))
    }

    fn review_subscription(review: &Review, c: Colors, cx: &mut Ui) -> Div {
        let cert = &review.cert;
        if cert.not_after <= now() {
            return col().child(text(Fault::CertificateTime.to_string(), 14., c.bad));
        }
        let warning = if cert.name_matches {
            "订阅站点的证书链不受信任。"
        } else {
            "证书与订阅站点地址不匹配。"
        };
        let checked = review.checked;
        let accept = review.accept.clone();
        let mut actions = row().flex_wrap().child(btn(
            cx,
            c,
            "clash-cert-ack",
            if checked { "square-check" } else { "square" },
            "我已核对完整指纹",
            if checked { Style::On } else { Style::Normal },
            move |s, _, cx| {
                s.discard_changed_preview(cx);
                if let Some(current) = s.clash_preview.as_mut().and_then(|p| p.review.as_mut())
                    && current.accept.same_channel(&accept)
                {
                    current.checked = !checked;
                }
            },
        ));
        if checked {
            let accept = review.accept.clone();
            actions = actions.child(btn(
                cx,
                c,
                "clash-cert-trust",
                "shield-check",
                "仅本次信任并拉取",
                Style::Primary,
                move |s, _, cx| {
                    s.discard_changed_preview(cx);
                    if let Some(p) = &mut s.clash_preview
                        && p.version == s.client.view().version
                        && let Some(current) = &p.review
                        && current.checked
                        && current.cert.not_after > now()
                        && current.accept.same_channel(&accept)
                        && accept.try_send(()).is_ok()
                    {
                        p.review = None;
                    }
                },
            ));
        }
        col()
            .gap(px(9.))
            .child(text(warning, 14., c.bad))
            .child(subtitle(
                "请向订阅提供方核对地址、端口和完整指纹。不一致时请取消拉取。",
                c,
            ))
            .child(certificate::details(cert, c, cx))
            .child(actions)
    }
}
