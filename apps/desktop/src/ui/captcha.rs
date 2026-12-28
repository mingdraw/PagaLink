//! User-entered challenge answers. Only an explicit submit leaves this page.
use super::*;
use image_codec::{Frame, ImageFormat, ImageReader, Limits};
use pagalink_contracts::wire::Challenge;
use std::{cell::Cell, io::Cursor, rc::Rc};
use zeroize::{Zeroize, Zeroizing};

#[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
pub(crate) fn test_image() -> Vec<u8> {
    use image_codec::{Rgb, RgbImage};
    let mut image = RgbImage::from_pixel(320, 250, Rgb([232, 240, 251]));
    for (i, j, color) in [
        (55_i32, 76_i32, [49, 124, 201]),
        (255, 130, [219, 123, 69]),
        (145, 178, [47, 153, 127]),
        (174, 61, [106, 102, 181]),
    ] {
        for (x, y, pixel) in image.enumerate_pixels_mut() {
            if (x as i32 - i).pow(2) + (y as i32 - j).pow(2) < 28 * 28 {
                *pixel = Rgb(color);
            }
        }
    }
    let mut output = Cursor::new(Vec::new());
    image.write_to(&mut output, ImageFormat::Png).unwrap();
    output.into_inner()
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Prompt(SessionId, Uuid);

pub(super) struct ChallengeInput {
    prompt: Prompt,
    entry: Entity<InputState>,
    _enter: Subscription,
    picture: Option<Picture>,
    clicking: bool,
    legacy_link_reply: bool,
    sent: bool,
    warning: Option<&'static str>,
}

struct Picture {
    image: Arc<RenderImage>,
    width: u32,
    height: u32,
    points: Zeroizing<Vec<[u32; 2]>>,
}

#[derive(serde::Serialize)]
struct ClickAnswer<'a> {
    coordinates: &'a [[u32; 2]],
    width: u32,
    height: u32,
}

impl Picture {
    fn decode(bytes: &[u8]) -> Option<Self> {
        let mut reader = ImageReader::new(Cursor::new(bytes))
            .with_guessed_format()
            .ok()?;
        if !matches!(
            reader.format()?,
            ImageFormat::Png
                | ImageFormat::Jpeg
                | ImageFormat::Gif
                | ImageFormat::Bmp
                | ImageFormat::WebP
        ) {
            return None;
        }
        let mut limits = Limits::default();
        limits.max_image_width = Some(2048);
        limits.max_image_height = Some(2048);
        limits.max_alloc = Some(32 * 1024 * 1024);
        reader.limits(limits);
        let mut rgba = reader.decode().ok()?.into_rgba8();
        let (width, height) = rgba.dimensions();
        if width == 0 || height == 0 {
            return None;
        }
        // RenderImage expects BGRA. Decode once per challenge, without
        // registering the image with a URL loader or a shared image cache.
        for pixel in rgba.pixels_mut() {
            pixel.0.swap(0, 2);
        }
        Some(Self {
            image: Arc::new(RenderImage::new([Frame::new(rgba)])),
            width,
            height,
            points: Zeroizing::new(Vec::new()),
        })
    }

    fn display_size(&self, clicking: bool) -> Size<Pixels> {
        let max_height = if clicking { 248. } else { 130. };
        let scale = (324. / self.width as f32).min(max_height / self.height as f32);
        size(
            px((self.width as f32 * scale).max(1.)),
            px((self.height as f32 * scale).max(1.)),
        )
    }

    fn position(&self, bounds: Bounds<Pixels>, click: Point<Pixels>) -> Option<[u32; 2]> {
        // Both inputs are window-relative logical pixels, even on Retina.
        let x = (click.x - bounds.left()) / bounds.size.width;
        let y = (click.y - bounds.top()) / bounds.size.height;
        if !(0. ..1.).contains(&x) || !(0. ..1.).contains(&y) {
            return None;
        }
        let pixel = |n: f32, dim: u32| ((n * dim as f32).round() as u32).min(dim - 1);
        Some([pixel(x, self.width), pixel(y, self.height)])
    }

    fn answer(&self) -> Option<Secret> {
        if self.points.is_empty() {
            return None;
        }
        let encoded = serde_json::to_string(&ClickAnswer {
            coordinates: &self.points,
            width: self.width,
            height: self.height,
        })
        .ok()?;
        (encoded.len() <= 512).then(|| Secret::new(encoded))
    }

    fn target(&self, prompt: Prompt, cx: &mut Ui) -> AnyElement {
        let dimensions = self.display_size(true);
        let bounds = Rc::new(Cell::new(None));
        let measured = bounds.clone();
        let picture = div().id("captcha-image");
        #[cfg(test)]
        let picture = gpui_kit::test::TestSupportExt::test_support(picture);
        let mut picture = picture
            .relative()
            .w(dimensions.width)
            .h(dimensions.height)
            .flex_none()
            .cursor_pointer()
            .child(
                img(self.image.clone())
                    .size_full()
                    .object_fit(ObjectFit::Fill),
            )
            .child(
                canvas(move |area, _, _| measured.set(Some(area)), |_, _, _, _| {})
                    .absolute()
                    .inset_0(),
            )
            .on_click(cx.listener(move |s, event: &ClickEvent, _, cx| {
                if matches!(event, ClickEvent::Keyboard(_)) || event.is_right_click() {
                    return;
                }
                let Some(input) = s.pending_prompt(prompt) else {
                    return;
                };
                let Some(image) = input.picture.as_mut().filter(|_| input.clicking) else {
                    return;
                };
                let Some(point) = bounds
                    .get()
                    .and_then(|b| image.position(b, event.position()))
                else {
                    return;
                };
                image.points.push(point);
                input.warning = if image.answer().is_none() {
                    image.points.pop();
                    Some("点选数量已达上限，请撤销或重新点选")
                } else {
                    None
                };
                cx.notify();
            }));
        for (i, [x, y]) in self.points.iter().enumerate() {
            let dx = *x as f32 / self.width as f32;
            let dy = *y as f32 / self.height as f32;
            picture = picture.child(
                div()
                    .absolute()
                    .left(relative(dx))
                    .top(relative(dy))
                    .ml(px(-11.))
                    .mt(px(-11.))
                    .size(px(22.))
                    .rounded_full()
                    .bg(rgb(BLUE))
                    .border_2()
                    .border_color(rgb(WHITE))
                    .flex()
                    .justify_center()
                    .items_center()
                    .child(title((i + 1).to_string(), 11., WHITE)),
            );
        }
        picture.into_any_element()
    }
}

impl Dashboard {
    fn pending_prompt(&mut self, prompt: Prompt) -> Option<&mut ChallengeInput> {
        self.challenge
            .as_mut()
            .filter(|q| q.prompt == prompt && !q.sent)
    }

    fn submit_code(&mut self, prompt: Prompt, expires: u64, w: &mut Window, cx: &mut Ui) {
        let Some(input) = self.pending_prompt(prompt) else {
            return;
        };
        if now() >= expires {
            self.challenge = None;
            return;
        }
        let value = if input.clicking {
            let Some(answer) = input.picture.as_ref().and_then(Picture::answer) else {
                input.warning = Some("请先在图中按顺序点选");
                return;
            };
            answer
        } else {
            let entry = input.entry.clone();
            let value = entry.read(cx).value();
            if value.is_empty() {
                self.invalid_input(entry, "请输入验证码", w, cx);
                return;
            }
            Secret::new(value.to_string())
        };
        let action = if input.legacy_link_reply {
            Action::ATrustCaptchaWithLink(prompt.0, prompt.1, value)
        } else {
            Action::Answer(prompt.0, prompt.1, value)
        };
        if let Err(e) = self.client.send(action) {
            self.error = Some(e.to_string());
        } else if let Some(input) = self.pending_prompt(prompt) {
            input.sent = true;
            input.picture = None;
            input.entry.update(cx, |t, cx| t.set_value("", w, cx));
        }
    }

    #[cfg(all(feature = "visual-check", debug_assertions))]
    pub(crate) fn preview_text_captcha(&mut self, w: &mut Window, cx: &mut Ui) {
        let input = self.challenge.as_mut().expect("synthetic image challenge");
        input.clicking = false;
        input.entry.update(cx, |entry, cx| {
            entry.set_value("aB7x", w, cx);
            entry.focus(w, cx);
        });
        cx.notify();
    }

    pub(super) fn challenge_form(
        &mut self,
        session: SessionId,
        q: &Challenge,
        protocol: Protocol,
        c: Colors,
        w: &mut Window,
        cx: &mut Ui,
    ) -> Div {
        let prompt = Prompt(session, q.id);
        let expires = q.expires_at;
        let seconds = expires.saturating_sub(now());
        if seconds == 0 {
            self.challenge = None;
            return col().child(text("验证已过期，请重新连接", 14., c.bad));
        }
        let graphic = matches!(
            q.kind,
            ChallengeKind::Captcha | ChallengeKind::ATrustCaptcha
        );
        let selectable = graphic && protocol == Protocol::ATrust;
        if self
            .challenge
            .as_ref()
            .is_none_or(|input| input.prompt != prompt)
        {
            let entry = field(w, cx, "输入验证码", "", !graphic);
            if !selectable {
                entry.update(cx, |s, cx| s.focus(w, cx));
            }
            let enter = on_enter(&entry, w, cx, move |s, w, cx| {
                s.submit_code(prompt, expires, w, cx)
            });
            self.challenge = Some(ChallengeInput {
                prompt,
                entry,
                _enter: enter,
                picture: if graphic {
                    Picture::decode(&q.image)
                } else {
                    None
                },
                clicking: selectable,
                // Build 54 needs a typed reply. New plugins handle the initial
                // terminal report even when there is no captcha.
                legacy_link_reply: selectable && q.kind == ChallengeKind::ATrustCaptcha,
                warning: None,
                sent: false,
            });
        }
        let input = self.challenge.as_ref().unwrap();
        if input.sent {
            return col().child(subtitle("正在提交验证…", c));
        }
        let submit = btn(
            cx,
            c,
            "answer",
            "check",
            "提交验证",
            Style::Primary,
            move |s, w, cx| s.submit_code(prompt, expires, w, cx),
        );
        let clock = if matches!(q.kind, ChallengeKind::ATrustSms { .. }) {
            format!("输入剩余 {seconds} 秒")
        } else {
            format!("剩余 {seconds} 秒")
        };
        let countdown = text(clock, 13., c.sub).flex_none();
        let mut form = col().w_full().gap(px(10.));
        if let ChallengeKind::ATrustSms { previous: true, .. } = q.kind {
            form = form.child(subtitle(
                "上次验证码仍有效，请输入上一条短信中的验证码。",
                c,
            ));
        }
        if graphic {
            let Some(image) = &input.picture else {
                return form.child(text("无法显示图形验证码，请取消连接后重试", 14., c.bad));
            };
            if selectable {
                let toggle = if input.clicking {
                    "输入文字"
                } else {
                    "点选图片"
                };
                form = form.child(line(c)).child(
                    row()
                        .flex_wrap()
                        .child(title("图形验证码", 15., c.ink))
                        .child(div().flex_1())
                        .child(btn(
                            cx,
                            c,
                            "captcha-mode",
                            "",
                            toggle,
                            Style::Link,
                            move |s, w, cx| {
                                if let Some(input) = s.pending_prompt(prompt) {
                                    input.clicking = !input.clicking;
                                    input.warning = None;
                                    if let Some(image) = &mut input.picture {
                                        image.points.zeroize();
                                    }
                                    input.entry.update(cx, |entry, cx| {
                                        entry.set_value("", w, cx);
                                        if !input.clicking {
                                            entry.focus(w, cx)
                                        }
                                    });
                                    s.field_error = None;
                                }
                            },
                        )),
                );
            }
            if input.clicking {
                let n = image.points.len();
                let mut actions = col()
                    .flex_1()
                    .min_w_0()
                    .gap(px(10.))
                    .child(title("按图中提示依次点击", 14., c.ink))
                    .child(
                        row()
                            .child(badge(format!("已选 {n} 处"), c.blue, c.tint))
                            .child(countdown),
                    )
                    .child(
                        row()
                            .gap(px(6.))
                            .child(btn(
                                cx,
                                c,
                                "captcha-undo",
                                "",
                                "撤销",
                                Style::Normal,
                                move |s, _, _| {
                                    if let Some(input) = s.pending_prompt(prompt)
                                        && let Some(image) = &mut input.picture
                                    {
                                        image.points.pop();
                                        input.warning = None;
                                    }
                                },
                            ))
                            .child(btn(
                                cx,
                                c,
                                "captcha-clear",
                                "",
                                "重选",
                                Style::Normal,
                                move |s, _, _| {
                                    if let Some(input) = s.pending_prompt(prompt)
                                        && let Some(image) = &mut input.picture
                                    {
                                        image.points.zeroize();
                                        input.warning = None;
                                    }
                                },
                            )),
                    );
                if let Some(warning) = input.warning {
                    actions = actions.child(text(warning, 13., c.bad));
                }
                return form.child(
                    row()
                        .gap(px(22.))
                        .child(image.target(prompt, cx))
                        .child(actions.child(submit)),
                );
            }
            let size = image.display_size(false);
            form = form.child(
                img(image.image.clone())
                    .w(size.width)
                    .h(size.height)
                    .flex_none()
                    .object_fit(ObjectFit::Fill),
            );
        }
        form.child(
            row()
                .items_end()
                .child(self.input(q.kind.label(), &input.entry, c))
                .child(countdown)
                .child(submit),
        )
    }
}
