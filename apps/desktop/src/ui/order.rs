use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct DragState {
    pub(super) profile: Uuid,
    pub(super) version: u64,
    pub(super) from: usize,
    pub(super) target: usize,
    pub(super) inside_grid: bool,
}

pub(super) struct PendingDrop {
    pub(super) config: Arc<Settings>,
    pub(super) from: usize,
    pub(super) target: usize,
    pub(super) at: Instant,
}

#[derive(Clone)]
pub(super) struct CardPreviewInfo {
    pub(super) alias: SharedString,
    pub(super) protocol: Protocol,
    pub(super) phase_label: SharedString,
    pub(super) phase_color: u32,
    pub(super) meta: SharedString,
    pub(super) card_w: f32,
    pub(super) card_h: f32,
}

// Commands always use IDs, including when two VPNs have the same name or sessions refresh mid-drag.
struct VpnDrag {
    profile: Uuid,
    version: u64,
    from: usize,
}

struct Preview {
    info: CardPreviewInfo,
    colors: Colors,
    dashboard: WeakEntity<Dashboard>,
}

/// Mirror `Action::MoveProfile`'s remove/insert permutation so live reflow and
/// optimistic post-drop ordering always match the persisted order.
pub(super) fn preview_order(
    count: usize,
    drag: Option<DragState>,
    pending: Option<&PendingDrop>,
) -> Vec<usize> {
    let mut order: Vec<usize> = (0..count).collect();
    let shift = match drag {
        Some(d) if d.inside_grid && d.from < count && d.target < count && d.from != d.target => {
            Some((d.from, d.target))
        }
        None => pending
            .filter(|p| p.from < count && p.target < count && p.from != p.target)
            .map(|p| (p.from, p.target)),
        _ => None,
    };
    if let Some((from, target)) = shift {
        let moved = order.remove(from);
        order.insert(target, moved);
    }
    order
}

// Limit auto-scroll to the overview card grid while dragging.
// Top and bottom curves are strictly symmetric so equal edge distances cancel out.
pub(super) fn scroll_edge(list: &ScrollHandle, pointer: Point<Pixels>) -> bool {
    let bounds = list.bounds();
    if !bounds.contains(&pointer) {
        return false;
    }
    let zone = px((f32::from(bounds.size.height) * 0.28).clamp(16., 44.));
    let top_dist = pointer.y - bounds.top();
    let bottom_dist = bounds.bottom() - pointer.y;
    let offset = list.offset();
    let step_for = |dist: Pixels| {
        let t = (1.0 - f32::from(dist) / f32::from(zone)).clamp(0.0, 1.0);
        px(3.0 + 9.0 * t * t)
    };
    let y = if top_dist < zone {
        (offset.y + step_for(top_dist)).min(px(0.))
    } else if bottom_dist < zone {
        (offset.y - step_for(bottom_dist)).max(-list.max_offset().y)
    } else {
        return false;
    };
    if y == offset.y {
        return false;
    }
    list.set_offset(point(offset.x, y));
    true
}

impl Render for Preview {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mut inside_grid = true;
        let mut from = 0usize;
        let mut target = 0usize;
        if let Some(dashboard) = self.dashboard.upgrade() {
            let d = dashboard.read(cx);
            let pointer = window.mouse_position();
            if d.page == Page::Home && scroll_edge(&d.scroll, pointer) {
                window.on_next_frame(|w, cx| {
                    if cx.has_active_drag() {
                        w.refresh();
                    }
                });
            }
            if let Some(state) = d.drag {
                inside_grid = state.inside_grid;
                from = state.from;
                target = state.target;
            }
        }
        let c = self.colors;
        let accent = if inside_grid { c.cyan } else { c.warn };
        let (pill_label, pill_fg, pill_bg) = if !inside_grid {
            ("释放取消".to_owned(), c.warn, c.soft(c.warn))
        } else if target == from {
            ("拖动排序".to_owned(), c.sub, c.surface_alt)
        } else {
            (format!("移至第 {} 位", target + 1), c.cyan, c.tint)
        };
        let mut shadows = vec![BoxShadow {
            inset: false,
            color: rgba(if c.dark { 0x020612b0 } else { 0x0f172a2e }).into(),
            offset: point(px(0.), px(14.)),
            blur_radius: px(28.),
            spread_radius: px(-4.),
        }];
        shadows.extend(c.glow_shadow(accent));
        let cursor_paint = canvas(
            |_, _, _| {},
            |_, _, window, _| window.set_window_cursor_style(CursorStyle::ClosedHand),
        )
        .absolute()
        .size_0();
        let top_tier = row()
            .w_full()
            .flex_1()
            .min_w_0()
            .px(px(13.))
            .pt(px(11.))
            .pb(px(8.))
            .gap(px(8.))
            .child(
                row()
                    .flex_1()
                    .min_w_0()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex_none()
                            .w(px(20.))
                            .h(px(28.))
                            .ml(px(-4.))
                            .rounded(px(6.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .bg(rgb(c.surface_alt))
                            .child(icon("grip-vertical", 14., accent)),
                    )
                    .child(protocol_mark(self.info.protocol, c))
                    .child(
                        col()
                            .flex_1()
                            .min_w_0()
                            .gap_0()
                            .child(title(self.info.alias.clone(), 14., c.ink).truncate())
                            .child(
                                text(self.info.protocol.label(), 11., c.muted)
                                    .font_family(mono_font())
                                    .truncate(),
                            ),
                    ),
            )
            .child(state_chip(
                self.info.phase_label.clone(),
                self.info.phase_color,
                c,
            ));
        let bottom_tier = row()
            .w_full()
            .h(px(42.))
            .flex_none()
            .px(px(12.))
            .gap(px(8.))
            .justify_between()
            .child(
                text(self.info.meta.clone(), 11., c.sub)
                    .flex_1()
                    .min_w_0()
                    .font_family(mono_font())
                    .truncate(),
            )
            .child(
                badge(pill_label, pill_fg, pill_bg)
                    .font_family(mono_font())
                    .font_weight(FontWeight::SEMIBOLD)
                    .border_1()
                    .border_color(rgb(c.edge(pill_fg))),
            );
        col()
            .relative()
            .w(px(self.info.card_w))
            .h(px(self.info.card_h))
            .gap_0()
            .rounded(px(12.))
            .bg(theme::rgba_hex(
                c.elevated,
                if c.dark { 0xf2 } else { 0xf8 },
            ))
            .border_1()
            .border_color(rgb(accent))
            .shadow(shadows)
            .child(cursor_paint)
            .child(top_tier)
            .child(
                div()
                    .flex_none()
                    .mx(px(12.))
                    .h(px(1.))
                    .bg(theme::rgba_hex(c.line, if c.dark { 0x70 } else { 0x99 })),
            )
            .child(bottom_tier)
    }
}

pub(super) fn grip(group: SharedString, id: Uuid, c: Colors) -> Stateful<Div> {
    let grip_id = SharedString::from(format!("grip-{id}"));
    div()
        .id(grip_id.clone())
        .group(grip_id.clone())
        .flex_none()
        .w(px(20.))
        .h(px(28.))
        .ml(px(-4.))
        .rounded(px(6.))
        .flex()
        .items_center()
        .justify_center()
        .cursor(CursorStyle::OpenHand)
        .group_hover(group.clone(), move |s| {
            s.bg(theme::rgba_hex(
                c.surface_alt,
                if c.dark { 0x80 } else { 0xb0 },
            ))
        })
        .hover(move |s| s.bg(rgb(c.surface_alt)))
        .child(
            svg()
                .path("icons/grip-vertical.svg")
                .size(px(14.))
                .flex_none()
                .text_color(rgb(c.muted))
                .group_hover(group, move |s| s.text_color(rgb(c.sub)))
                .group_hover(grip_id, move |s| s.text_color(rgb(c.cyan))),
        )
}

/// Prevent left mouse-down on interactive card buttons from initiating a card drag.
/// Children handle the press first in GPUI's bubble phase, so button clicks keep working.
pub(super) fn stop_drag_press(child: impl IntoElement) -> Div {
    div()
        .flex_none()
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .child(child)
}

pub(super) fn card_source(
    node: Stateful<Div>,
    view: &View,
    index: usize,
    info: CardPreviewInfo,
    c: Colors,
    cx: &mut Ui,
) -> Stateful<Div> {
    if view.matrix_profiles().nth(1).is_none() {
        return node;
    }
    let profile = view
        .matrix_profiles()
        .nth(index)
        .expect("matrix row in frame")
        .id;
    let version = view.version;
    let drag = VpnDrag {
        profile,
        version,
        from: index,
    };
    let dashboard = cx.weak_entity();
    node.on_drag(drag, move |d, _, _, cx| {
        let mut preview_info = info.clone();
        let _ = dashboard.update(cx, |s, cx| {
            if let Some(parts) = &s.overview {
                preview_info.card_w = parts.card_w;
            }
            s.pending_drop = None;
            s.drag = Some(DragState {
                profile: d.profile,
                version: d.version,
                from: d.from,
                target: d.from,
                inside_grid: true,
            });
            cx.notify();
        });
        let dashboard = dashboard.clone();
        cx.new(|_| Preview {
            info: preview_info,
            colors: c,
            dashboard,
        })
    })
}

pub(super) fn drop_slot(v: &View, drag: DragState, slot_idx: usize, c: Colors) -> impl IntoElement {
    let moving = drag.inside_grid && drag.target != drag.from;
    let dragged = v.matrix_profiles().nth(drag.from);
    let alias = dragged.map_or("VPN", |p| p.alias.as_str()).to_owned();
    let label = if moving {
        format!("松开放置到第 {} 位", slot_idx + 1)
    } else if drag.inside_grid {
        "原位置 · 拖至目标槽位".to_owned()
    } else {
        "拖回矩阵内放置 · Esc 取消".to_owned()
    };
    let accent = if moving { c.cyan } else { c.border_glow };
    let node = div().id("overview-drop-slot");
    #[cfg(test)]
    let node = gpui_kit::test::TestSupportExt::test_support(node);
    let mut well = node
        .w_full()
        .h_full()
        .rounded(px(12.))
        .border_2()
        .border_dashed()
        .border_color(theme::rgba_hex(
            accent,
            if moving {
                if c.dark { 0xc8 } else { 0xa8 }
            } else {
                0xc0
            },
        ))
        .bg(if moving {
            theme::rgba_hex(c.cyan, if c.dark { 0x16 } else { 0x10 })
        } else {
            theme::rgba_hex(c.surface_alt, if c.dark { 0x80 } else { 0xb0 })
        })
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap(px(4.))
        .px(px(14.));
    if moving {
        well = well.shadow(c.glow_shadow(c.cyan));
    }
    let title_row = row()
        .gap(px(6.))
        .justify_center()
        .when(moving, |r| {
            r.when_some(dragged, |r, p| r.child(protocol_icon(p.protocol, 15., c)))
        })
        .child(title(label, 12.5, if moving { c.cyan } else { c.sub }).truncate());
    well.child(title_row).when(moving, |d| {
        d.child(text(alias, 11., c.sub).font_family(mono_font()).truncate())
    })
}

fn commit_drop(s: &mut Dashboard, drag: &VpnDrag, target_index: usize, cx: &mut Ui) {
    s.drag = None;
    let v = s.client.view();
    if s.pending.is_none()
        && drag.version == v.version
        && let Some(target_profile) = v.matrix_profiles().nth(target_index)
        && target_profile.id != drag.profile
        && let Some(from) = v.matrix_profiles().position(|p| p.id == drag.profile)
        && from != target_index
    {
        s.pending_drop = Some(PendingDrop {
            config: v.config.clone(),
            from,
            target: target_index,
            at: Instant::now(),
        });
        s.send(Action::MoveProfile {
            version: drag.version,
            profile: drag.profile,
            target: target_profile.id,
        });
    }
    cx.notify();
}

pub(super) fn matrix_surface<R: InteractiveElement>(node: R, cx: &mut Ui) -> R {
    node.on_drag_move(cx.listener(|s, event: &DragMoveEvent<VpnDrag>, _, cx| {
        let inside = event.bounds.contains(&event.event.position);
        if let Some(state) = &mut s.drag
            && state.profile == event.drag(cx).profile
            && state.inside_grid != inside
        {
            state.inside_grid = inside;
            cx.notify();
        }
    }))
    .on_drop(cx.listener(|s, drag: &VpnDrag, _, cx| {
        if let Some(state) = s.drag
            && state.profile == drag.profile
            && state.inside_grid
        {
            commit_drop(s, drag, state.target, cx);
        } else {
            s.drag = None;
            cx.notify();
        }
    }))
}

pub(super) fn slot_target<R: InteractiveElement>(node: R, slot_idx: usize, cx: &mut Ui) -> R {
    node.on_drag_move(
        cx.listener(move |s, event: &DragMoveEvent<VpnDrag>, _, cx| {
            if !event.bounds.contains(&event.event.position) {
                return;
            }
            if let Some(state) = &mut s.drag
                && state.profile == event.drag(cx).profile
                && state.inside_grid
                && state.target != slot_idx
            {
                state.target = slot_idx;
                cx.notify();
            }
        }),
    )
    .on_drop(cx.listener(move |s, drag: &VpnDrag, _, cx| {
        commit_drop(s, drag, slot_idx, cx);
    }))
}

pub(super) fn tail_target<R: InteractiveElement>(node: R, last_slot_idx: usize, cx: &mut Ui) -> R {
    slot_target(node, last_slot_idx, cx)
}
