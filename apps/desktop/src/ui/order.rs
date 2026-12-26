use super::*;

// The index is only for drawing the insertion line. Commands always use IDs,
// including when two VPNs have the same name or sessions refresh mid-drag.
struct VpnDrag {
    profile: Uuid,
    version: u64,
    index: usize,
}

struct Preview {
    name: SharedString,
    offset: Point<Pixels>,
    colors: Colors,
    dashboard: WeakEntity<Dashboard>,
}

// Limit auto-scroll to the list under the pointer. The sidebar may also be
// used while editing a VPN, in which case the form must stay put.
pub(super) fn scroll_edge(list: &ScrollHandle, pointer: Point<Pixels>) -> bool {
    let bounds = list.bounds();
    if !bounds.contains(&pointer) {
        return false;
    }
    let offset = list.offset();
    let y = if pointer.y < bounds.top() + px(24.) {
        (offset.y + px(4.)).min(px(0.))
    } else if pointer.y > bounds.bottom() - px(24.) {
        (offset.y - px(4.)).max(-list.max_offset().y)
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
        if let Some(dashboard) = self.dashboard.upgrade() {
            let d = dashboard.read(cx);
            let pointer = window.mouse_position();
            if scroll_edge(&d.nav_scroll, pointer)
                || (d.page == Page::Home && scroll_edge(&d.scroll, pointer))
            {
                window.on_next_frame(|w, cx| {
                    if cx.has_active_drag() {
                        w.refresh();
                    }
                });
            }
        }
        let c = self.colors;
        div()
            .pl(self.offset.x + px(10.))
            .pt(self.offset.y + px(8.))
            .child(
                row()
                    .rounded(px(8.))
                    .shadow_md()
                    .px(px(10.))
                    .py(px(6.))
                    .gap(px(6.))
                    .max_w(px(220.))
                    .bg(rgb(c.card))
                    .border_1()
                    .border_color(rgb(c.blue))
                    .child(icon("grip-vertical", 14., c.blue))
                    .child(title(self.name.clone(), 13., c.ink).min_w_0().truncate()),
            )
    }
}

pub(super) fn grip(c: Colors) -> Div {
    div()
        .flex_none()
        .cursor(CursorStyle::OpenHand)
        .child(icon("grip-vertical", 14., c.sub))
}

pub(super) fn source(
    node: Stateful<Div>,
    view: &View,
    index: usize,
    c: Colors,
    cx: &mut Ui,
) -> impl InteractiveElement + IntoElement + use<> {
    let p = &view.config.profiles[index];
    let profile = p.id;
    #[cfg(test)]
    let node = gpui_kit::test::TestSupportExt::test_support(node);
    let node = node
        .role(Role::Button)
        .aria_label(p.alias.clone())
        .on_click(cx.listener(move |s, _, w, cx| {
            s.go(Page::Details(profile), w, cx);
            cx.notify();
        }));
    if view.config.profiles.len() < 2 {
        return node;
    }
    let name = SharedString::from(p.alias.clone());
    let drag = VpnDrag {
        profile,
        version: view.version,
        index,
    };
    let dashboard = cx.weak_entity();
    node.on_drag(drag, move |_, offset, _, cx| {
        cx.new(|_| Preview {
            name: name.clone(),
            offset,
            colors: c,
            dashboard: dashboard.clone(),
        })
    })
}

pub(super) fn target<R: InteractiveElement>(
    row: R,
    target: Uuid,
    index: usize,
    c: Colors,
    cx: &mut Ui,
) -> R {
    row.drag_over::<VpnDrag>(move |style, drag, _, _| {
        if drag.profile == target {
            return style;
        }
        let style = style.bg(rgb(c.tint)).border_color(rgb(c.blue));
        if drag.index < index {
            style.border_b_2()
        } else {
            style.border_t_2()
        }
    })
    .on_drop(cx.listener(move |s, drag: &VpnDrag, _, cx| {
        if drag.profile != target && s.pending.is_none() {
            s.send(Action::MoveProfile {
                version: drag.version,
                profile: drag.profile,
                target,
            });
            cx.notify();
        }
    }))
}
