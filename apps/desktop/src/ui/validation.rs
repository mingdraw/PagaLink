use super::*;
use gpui_kit::{
    base::input::{InputBaseState, InputModeKind},
    component::input::InputEvent,
};
use std::cell::Cell;

pub(super) struct FieldError {
    field: EntityId,
    message: &'static str,
    reveal: Cell<bool>,
    _change: Subscription,
}

impl Dashboard {
    pub(super) fn invalid(
        &mut self,
        index: usize,
        message: &'static str,
        w: &mut Window,
        cx: &mut Ui,
    ) {
        self.invalid_input(self.fields[index].clone(), message, w, cx);
    }

    pub(super) fn invalid_input<M: InputModeKind>(
        &mut self,
        state: Entity<InputBaseState<M>>,
        message: &'static str,
        w: &mut Window,
        cx: &mut Ui,
    ) {
        self.error = None;
        self.toast = None;
        self.field_error = Some(FieldError {
            field: state.entity_id(),
            message,
            reveal: Cell::new(true),
            _change: cx.subscribe(&state, |this, input, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change)
                    && this
                        .field_error
                        .as_ref()
                        .is_some_and(|err| err.field == input.entity_id())
                {
                    this.field_error = None;
                    cx.notify();
                }
            }),
        });
        state.update(cx, |s, cx| s.focus(w, cx));
        cx.notify();
    }

    pub(super) fn input(&self, label: &str, state: &Entity<InputState>, c: Colors) -> Div {
        self.labeled_input(
            label,
            state,
            Input::new(state).id(SharedString::from(label.to_owned())),
            c,
        )
    }

    pub(super) fn labeled_input(
        &self,
        label: &str,
        state: &Entity<InputState>,
        input: Input,
        c: Colors,
    ) -> Div {
        self.labeled_field(label, state.entity_id(), c, |aria, invalid| {
            input
                .aria_label(aria)
                .when(invalid, |i| i.focus_bordered(false))
        })
    }

    pub(super) fn labeled_field<E: IntoElement + Styled>(
        &self,
        label: &str,
        id: EntityId,
        c: Colors,
        editor: impl FnOnce(String, bool) -> E,
    ) -> Div {
        let error = self.field_error.as_ref().filter(|e| e.field == id);
        let field = col().gap(px(6.)).flex_auto().min_h(px(60.)).min_w_0();
        let Some(error) = error else {
            return field
                .child(title(label.to_owned(), 13., c.ink))
                .child(editor(label.to_owned(), false));
        };
        let message = error.message;
        let alert = row().id("field-error").gap(px(4.)).min_w_0();
        #[cfg(test)]
        let alert = gpui_kit::test::TestSupportExt::test_support(alert);
        let alert = alert
            .role(Role::Alert)
            .aria_label(message)
            .child(icon("circle-alert", 14., c.bad))
            .child(text(message, 12., c.bad));
        let field = field
            .child(
                row()
                    .flex_wrap()
                    .gap_x(px(10.))
                    .gap_y(px(2.))
                    .child(title(label.to_owned(), 13., c.bad).flex_none())
                    .child(alert),
            )
            .child(
                editor(format!("{label}，{message}"), true)
                    .border_1()
                    .border_color(rgb(c.bad))
                    .shadow(vec![BoxShadow {
                        inset: false,
                        color: rgba((c.bad << 8) | 0x26).into(),
                        offset: point(px(0.), px(0.)),
                        blur_radius: px(0.),
                        spread_radius: px(2.),
                    }]),
            );
        if !error.reveal.replace(false) {
            return field;
        }
        // Measure the label and editor together after wrapping. Scroll once,
        // only if needed, so users can freely move the page after submission.
        let scroll = self.scroll.clone();
        field.on_children_prepainted(move |bounds, w, _| {
            let (Some(label), Some(editor)) = (bounds.first(), bounds.last()) else {
                return;
            };
            let viewport = scroll.bounds();
            let above = viewport.top() + px(18.) - label.top();
            let below = viewport.bottom() - px(18.) - editor.bottom();
            let delta = if above > px(0.) {
                above
            } else if below < px(0.) {
                below
            } else {
                return;
            };
            let handle = scroll.clone();
            w.on_next_frame(move |w, _| {
                let offset = handle.offset();
                handle.set_offset(point(offset.x, offset.y + delta));
                w.refresh();
            });
        })
    }

    pub(super) fn listen_port(
        &mut self,
        index: usize,
        edit: Option<Uuid>,
        w: &mut Window,
        cx: &mut Ui,
    ) -> Option<u16> {
        let value = self.value(index, cx);
        let Ok(port) = parse_port(value.trim()) else {
            self.invalid(index, "请输入 1–65535 之间的整数端口", w, cx);
            return None;
        };
        if matches!(self.page, Page::Mapping(None, _)) {
            return match pagalink_core::suggest_unified_port(&self.client.view().config, port, edit)
            {
                Ok(available) => Some(available),
                Err(_) => {
                    self.invalid(
                        index,
                        "从此端口起没有可用的本机端口，请换一个起始端口",
                        w,
                        cx,
                    );
                    None
                }
            };
        }
        if self
            .client
            .view()
            .config
            .entries
            .iter()
            .any(|entry| Some(entry.id) != edit && entry.port == port)
        {
            self.invalid(index, "其他本机入口已使用此端口，请更换端口", w, cx);
            return None;
        }
        Some(port)
    }
}
