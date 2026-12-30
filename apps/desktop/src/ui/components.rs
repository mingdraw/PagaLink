//! Reusable GPU-accelerated telemetry and elevated precision dashboard components.
use super::theme::{Colors, mono_font, rgba_hex};
use gpui_kit::{prelude::FluentBuilder as _, *};

/// Dual-series area & line throughput sparkline painted via GPUI paths.
/// Series points are `(download_bps, upload_bps)`.
pub(crate) fn sparkline(series: Vec<(f64, f64)>, height: f32, c: Colors) -> AnyElement {
    let grid_color = rgba_hex(c.line, if c.dark { 0x9c } else { 0xa8 });
    let rx_stroke = rgb(c.cyan);
    let rx_fill = rgba_hex(c.cyan, if c.dark { 0x26 } else { 0x1a });
    let tx_stroke = rgb(c.violet);
    let tx_fill = rgba_hex(c.violet, if c.dark { 0x1d } else { 0x14 });
    let dot_rx = rgb(c.cyan);
    let dot_tx = rgb(c.violet);
    let dot_rx_halo = rgba_hex(c.cyan, 0x38);
    let dot_tx_halo = rgba_hex(c.violet, 0x34);

    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            let w = bounds.size.width;
            let h = bounds.size.height;
            if w <= px(8.) || h <= px(8.) {
                return;
            }
            let top_pad = px(4.);
            let bottom_pad = px(2.);
            let plot_h = (h - top_pad - bottom_pad).max(px(4.));
            let baseline = bounds.bottom() - bottom_pad;

            // Quiet horizontal telemetry reference lines painted as quads (no tessellation).
            for frac in [0.0_f32, 0.5, 1.0] {
                let y = bounds.top() + top_pad + plot_h * frac;
                window.paint_quad(quad(
                    Bounds::new(point(bounds.left(), y), size(w, px(1.))),
                    Corners::all(px(0.)),
                    grid_color,
                    Edges::all(px(0.)),
                    transparent_black(),
                    BorderStyle::Solid,
                ));
            }

            let samples: Vec<(f64, f64)> = if series.len() >= 2 {
                series.clone()
            } else if let Some(&only) = series.first() {
                vec![(0.0, 0.0), only]
            } else {
                vec![(0.0, 0.0), (0.0, 0.0)]
            };

            let peak = samples
                .iter()
                .fold(0.0_f64, |acc, &(rx, tx)| acc.max(rx).max(tx));
            // Fast path when all samples are flat zero: avoid building Bezier paths.
            if peak <= 1.0 {
                window.paint_quad(quad(
                    Bounds::new(point(bounds.left(), baseline - px(0.8)), size(w, px(1.65))),
                    Corners::all(px(0.)),
                    rx_stroke,
                    Edges::all(px(0.)),
                    transparent_black(),
                    BorderStyle::Solid,
                ));
                return;
            }
            let ceiling = (peak * 1.15).max(1024.0);
            let denom = (samples.len().saturating_sub(1)).max(1) as f32;

            let coords = |is_rx: bool| -> Vec<Point<Pixels>> {
                samples
                    .iter()
                    .enumerate()
                    .map(|(i, &(rx, tx))| {
                        let v = if is_rx { rx } else { tx };
                        let norm = (v / ceiling).clamp(0.0, 1.0) as f32;
                        let x = bounds.left() + w * (i as f32 / denom);
                        let y = baseline - plot_h * norm;
                        point(x, y)
                    })
                    .collect()
            };

            let draw_series = |pts: &[Point<Pixels>],
                               stroke: Rgba,
                               fill: Rgba,
                               halo: Rgba,
                               dot: Rgba,
                               window: &mut Window| {
                let (Some(first), Some(last)) = (pts.first(), pts.last()) else {
                    return;
                };
                // Fill area underneath.
                let mut area = PathBuilder::fill();
                area.move_to(point(first.x, baseline));
                area.line_to(*first);
                for win in pts.windows(2) {
                    if (win[0].y - win[1].y).abs() < px(0.25) {
                        area.line_to(win[1]);
                    } else {
                        let mid_x = (win[0].x + win[1].x) * 0.5;
                        area.cubic_bezier_to(
                            win[1],
                            point(mid_x, win[0].y),
                            point(mid_x, win[1].y),
                        );
                    }
                }
                area.line_to(point(last.x, baseline));
                area.close();
                if let Ok(path) = area.build() {
                    window.paint_path(path, fill);
                }

                // Crisp stroke.
                let mut line = PathBuilder::stroke(px(1.65));
                line.move_to(*first);
                for win in pts.windows(2) {
                    if (win[0].y - win[1].y).abs() < px(0.25) {
                        line.line_to(win[1]);
                    } else {
                        let mid_x = (win[0].x + win[1].x) * 0.5;
                        line.cubic_bezier_to(
                            win[1],
                            point(mid_x, win[0].y),
                            point(mid_x, win[1].y),
                        );
                    }
                }
                if let Ok(path) = line.build() {
                    window.paint_path(path, stroke);
                }

                // Glowing terminal sample marker when traffic is active.
                if peak > 1.0 {
                    window.paint_quad(quad(
                        Bounds::centered_at(*last, size(px(8.), px(8.))),
                        Corners::all(px(4.)),
                        halo,
                        Edges::all(px(0.)),
                        transparent_black(),
                        BorderStyle::Solid,
                    ));
                    window.paint_quad(quad(
                        Bounds::centered_at(*last, size(px(4.), px(4.))),
                        Corners::all(px(2.)),
                        dot,
                        Edges::all(px(0.)),
                        transparent_black(),
                        BorderStyle::Solid,
                    ));
                }
            };

            let tx_pts = coords(false);
            let rx_pts = coords(true);
            draw_series(&tx_pts, tx_stroke, tx_fill, dot_tx_halo, dot_tx, window);
            draw_series(&rx_pts, rx_stroke, rx_fill, dot_rx_halo, dot_rx, window);
        },
    )
    .w_full()
    .h(px(height))
    .into_any_element()
}

/// Haloed status indicator dot for live VPN and tunnel states.
pub(crate) fn glow_dot(color: u32, active: bool) -> Div {
    div()
        .flex_none()
        .flex()
        .items_center()
        .justify_center()
        .size(px(12.))
        .rounded_full()
        .bg(if active {
            rgba_hex(color, 0x2e)
        } else {
            rgba(0x00000000)
        })
        .child(div().size(px(6.)).rounded_full().bg(rgb(color)))
}

/// Normalized 1- or 2-segment progress micro-bar shown at the bottom of KPI tiles.
#[derive(Clone, Copy)]
pub(crate) struct GaugeBar {
    pub(crate) primary: f32,
    pub(crate) primary_color: u32,
    pub(crate) secondary: f32,
    pub(crate) secondary_color: u32,
}

impl GaugeBar {
    pub(crate) fn single(ratio: f32, color: u32) -> Self {
        Self {
            primary: ratio,
            primary_color: color,
            secondary: 0.0,
            secondary_color: color,
        }
    }

    pub(crate) fn split(
        primary: f32,
        primary_color: u32,
        secondary: f32,
        secondary_color: u32,
    ) -> Self {
        Self {
            primary,
            primary_color,
            secondary,
            secondary_color,
        }
    }
}

/// Compact monospace KPI instrument cell with a bottom precision micro-bar.
pub(crate) fn metric_tile(
    icon_name: &'static str,
    label: impl Into<SharedString>,
    value: impl Into<SharedString>,
    accent: u32,
    bar: GaugeBar,
    c: Colors,
) -> Div {
    let p = bar.primary.clamp(0.0, 1.0);
    let s = bar.secondary.clamp(0.0, (1.0 - p).max(0.0));
    div()
        .flex()
        .flex_col()
        .flex_1()
        .min_w_0()
        .h(px(74.))
        .px(px(12.))
        .py(px(9.))
        .justify_between()
        .rounded(px(10.))
        .bg(rgb(c.card))
        .border_1()
        .border_color(rgb(c.line))
        .shadow(c.card_shadow())
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(6.))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_center()
                        .size(px(20.))
                        .rounded(px(6.))
                        .bg(rgb(c.soft(accent)))
                        .child(
                            svg()
                                .path(format!("icons/{icon_name}.svg"))
                                .size(px(12.))
                                .text_color(rgb(accent)),
                        ),
                )
                .child(
                    div()
                        .text_size(px(11.5))
                        .line_height(px(16.))
                        .text_color(rgb(c.sub))
                        .truncate()
                        .child(label.into()),
                ),
        )
        .child(
            div()
                .text_size(px(17.5))
                .line_height(px(22.))
                .font_weight(FontWeight::BOLD)
                .font_family(mono_font())
                .text_color(rgb(c.ink))
                .truncate()
                .child(value.into()),
        )
        .child(
            div()
                .w_full()
                .h(px(3.))
                .rounded_full()
                .bg(rgb(c.surface_alt))
                .flex()
                .flex_row()
                .gap_0()
                .when(p > 0.001, |d| {
                    d.child(
                        div()
                            .h_full()
                            .w(relative(p))
                            .rounded_l_full()
                            .when(s <= 0.001, |seg| seg.rounded_r_full())
                            .bg(rgb(bar.primary_color)),
                    )
                })
                .when(s > 0.001, |d| {
                    d.child(
                        div()
                            .h_full()
                            .w(relative(s))
                            .rounded_r_full()
                            .when(p <= 0.001, |seg| seg.rounded_l_full())
                            .bg(rgb(bar.secondary_color)),
                    )
                }),
        )
}

/// Compact GPU-painted donut ring chart with centered metric readout.
pub(crate) fn donut_ring(
    slices: Vec<(f32, u32)>,
    diameter: f32,
    center_value: impl Into<SharedString>,
    center_label: impl Into<SharedString>,
    c: Colors,
) -> AnyElement {
    let track_color = rgba_hex(c.line, if c.dark { 0x80 } else { 0xb0 });
    let active: Vec<(f32, u32)> = slices.into_iter().filter(|&(f, _)| f > 0.001).collect();
    let total: f32 = active.iter().map(|&(f, _)| f).sum();
    let center_value: SharedString = center_value.into();
    let center_label: SharedString = center_label.into();

    div()
        .relative()
        .flex_none()
        .size(px(diameter))
        .child(
            canvas(
                |_, _, _| (),
                move |bounds, _, window, _| {
                    let radius = (bounds.size.width.min(bounds.size.height) * 0.5) - px(3.5);
                    if radius <= px(4.) {
                        return;
                    }
                    let center = bounds.center();
                    let stroke_w = px(5.5);

                    let draw_arc =
                        |start: f32, sweep: f32, closed: bool, color: Rgba, window: &mut Window| {
                            let steps = ((sweep / 0.1).ceil() as usize).max(2);
                            let mut path = PathBuilder::stroke(stroke_w);
                            for i in 0..=steps {
                                let theta = start + sweep * (i as f32 / steps as f32);
                                let pt = point(
                                    center.x + radius * theta.cos(),
                                    center.y + radius * theta.sin(),
                                );
                                if i == 0 {
                                    path.move_to(pt);
                                } else {
                                    path.line_to(pt);
                                }
                            }
                            if closed {
                                path.close();
                            }
                            if let Ok(built) = path.build() {
                                window.paint_path(built, color);
                            }
                        };

                    draw_arc(0.0, std::f32::consts::TAU, true, track_color, window);
                    if active.is_empty() || total <= 0.001 {
                        return;
                    }
                    let norm = if total > 1.0 { 1.0 / total } else { 1.0 };
                    let gap = if active.len() > 1 { 0.09_f32 } else { 0.0 };
                    let mut angle = -std::f32::consts::FRAC_PI_2;
                    for &(raw_frac, color) in &active {
                        let frac = raw_frac * norm;
                        let span = frac * std::f32::consts::TAU;
                        let full = active.len() == 1 && frac >= 0.995;
                        let sweep = if full {
                            std::f32::consts::TAU
                        } else {
                            (span - gap).max(0.04)
                        };
                        draw_arc(angle + gap * 0.5, sweep, full, rgb(color), window);
                        angle += span;
                    }
                },
            )
            .size_full(),
        )
        .child(
            div()
                .absolute()
                .inset_0()
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .gap_0()
                .child(
                    div()
                        .text_size(px(12.5))
                        .line_height(px(15.))
                        .font_weight(FontWeight::BOLD)
                        .font_family(mono_font())
                        .text_color(rgb(c.ink))
                        .child(center_value),
                )
                .child(
                    div()
                        .text_size(px(9.5))
                        .line_height(px(12.))
                        .text_color(rgb(c.muted))
                        .child(center_label),
                ),
        )
        .into_any_element()
}

/// Cyber pill toggle / action button for VPN cards and rows.
pub(crate) fn toggle_pill<T: 'static>(
    cx: &mut Context<'_, T>,
    c: Colors,
    id: impl Into<SharedString>,
    connected: bool,
    waiting: bool,
    label: impl Into<SharedString>,
    on_click: impl Fn(&mut T, &mut Window, &mut Context<'_, T>) + 'static,
) -> AnyElement {
    let label: SharedString = label.into();
    let id: SharedString = id.into();
    let (fg, bg, border, hover_bg, hover_border, dot_color) = if waiting {
        (
            c.warn,
            c.soft(c.warn),
            c.edge(c.warn),
            c.elevated,
            c.warn,
            c.warn,
        )
    } else if connected {
        (
            c.good,
            c.soft(c.good),
            c.edge(c.good),
            c.elevated,
            c.good,
            c.good,
        )
    } else {
        let fg = if c.dark { c.cyan } else { c.blue };
        (fg, c.tint, c.edge(c.blue), c.elevated, c.blue, fg)
    };
    let node = div().id(id);
    #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
    let node = gpui_kit::test::TestSupportExt::test_support(node);
    node.role(Role::Button)
        .aria_label(label.clone())
        .cursor_pointer()
        .flex_none()
        .flex()
        .flex_row()
        .items_center()
        .justify_center()
        .gap(px(5.))
        .h(px(26.))
        .min_w(px(62.))
        .px(px(10.))
        .rounded_full()
        .border_1()
        .border_color(rgb(border))
        .bg(rgb(bg))
        .when(connected, |d| d.shadow(c.glow_shadow(c.good)))
        .hover(move |s| s.bg(rgb(hover_bg)).border_color(rgb(hover_border)))
        .when(connected || waiting, |d| {
            d.child(div().size(px(5.)).rounded_full().bg(rgb(dot_color)))
        })
        .child(
            div()
                .text_size(px(12.))
                .line_height(px(16.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgb(fg))
                .child(label),
        )
        .on_click(cx.listener(move |this, _, w, cx| {
            on_click(this, w, cx);
            cx.notify();
        }))
        .into_any_element()
}

/// Compact tactile switch visual shared by live controls and `--render-check` previews.
#[cfg(any(
    not(target_os = "linux"),
    test,
    all(feature = "visual-check", debug_assertions)
))]
pub(crate) fn compact_switch_visual(
    c: Colors,
    active: bool,
    accent: u32,
    waiting: bool,
    stopping: bool,
) -> Div {
    if waiting {
        return div()
            .flex_none()
            .flex()
            .flex_row()
            .items_center()
            .justify_center()
            .h(px(22.))
            .px(px(8.))
            .rounded_full()
            .bg(rgb(c.soft(c.warn)))
            .border_1()
            .border_color(rgb(c.edge(c.warn)))
            .text_size(px(11.))
            .line_height(px(14.))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(rgb(c.warn))
            .child("去验证");
    }
    if stopping {
        return div()
            .flex_none()
            .flex()
            .flex_row()
            .items_center()
            .justify_center()
            .h(px(22.))
            .px(px(8.))
            .rounded_full()
            .bg(rgb(c.elevated))
            .border_1()
            .border_color(rgb(c.line))
            .text_size(px(11.))
            .line_height(px(14.))
            .text_color(rgb(c.muted))
            .child("停止中");
    }
    let track_bg = if active {
        accent
    } else if c.dark {
        0x1d293f
    } else {
        0xd1dce9
    };
    let track_border = if active { accent } else { c.border_glow };
    let thumb_bg = if active || !c.dark {
        super::theme::WHITE
    } else {
        0x94a3b8
    };
    div()
        .flex_none()
        .flex()
        .flex_row()
        .items_center()
        .w(px(34.))
        .h(px(20.))
        .px(px(2.))
        .rounded_full()
        .border_1()
        .border_color(rgb(track_border))
        .bg(rgb(track_bg))
        .when(active, |d| {
            d.justify_end()
                .when(accent == c.good, |d| d.shadow(c.glow_shadow(c.good)))
        })
        .when(!active, |d| d.justify_start())
        .child(div().size(px(14.)).rounded_full().bg(rgb(thumb_bg)))
}

/// Interactive compact macOS/iOS-style capsule switch for high-density rows.
#[cfg(any(
    not(target_os = "linux"),
    test,
    all(feature = "visual-check", debug_assertions)
))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn compact_switch<T: 'static>(
    cx: &mut Context<'_, T>,
    c: Colors,
    id: impl Into<SharedString>,
    active: bool,
    accent: u32,
    waiting: bool,
    stopping: bool,
    aria_label: impl Into<SharedString>,
    on_click: impl Fn(&mut T, &mut Window, &mut Context<'_, T>) + 'static,
) -> AnyElement {
    let id: SharedString = id.into();
    let aria_label: SharedString = aria_label.into();
    let node = compact_switch_visual(c, active, accent, waiting, stopping).id(id);
    #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
    let node = gpui_kit::test::TestSupportExt::test_support(node);
    node.role(Role::Button)
        .aria_label(aria_label)
        .cursor_pointer()
        .when(!active && !waiting && !stopping, |d| {
            d.hover(move |s| s.bg(rgb(c.elevated)).border_color(rgb(c.blue)))
        })
        .on_click(cx.listener(move |this, _, w, cx| {
            on_click(this, w, cx);
            cx.notify();
        }))
        .into_any_element()
}

/// Elevated centered sheet frame used by Login, Rule, Mapping, and Delete views.
pub(crate) fn sheet_frame(
    heading: impl Into<SharedString>,
    sub: impl Into<SharedString>,
    accent: u32,
    c: Colors,
    body: Div,
) -> Div {
    div()
        .flex()
        .flex_col()
        .w_full()
        .max_w(px(720.))
        .mx_auto()
        .gap(px(14.))
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(3.))
                .child(
                    div()
                        .text_size(px(22.))
                        .line_height(px(30.))
                        .font_weight(FontWeight::BOLD)
                        .text_color(rgb(c.ink))
                        .child(heading.into()),
                )
                .child(
                    div()
                        .text_size(px(13.))
                        .line_height(px(20.))
                        .text_color(rgb(c.sub))
                        .child(sub.into()),
                ),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .w_full()
                .rounded(px(14.))
                .bg(rgb(c.card))
                .border_1()
                .border_color(rgb(c.edge(accent)))
                .shadow(c.card_shadow())
                .child(body.p(px(20.))),
        )
}

/// Small monospace keyboard shortcut chip (e.g. `⌘K` / `Ctrl+K`).
pub(crate) fn kbd_chip(label: impl Into<SharedString>, c: Colors) -> Div {
    div()
        .flex_none()
        .px(px(5.))
        .py(px(1.))
        .rounded(px(4.))
        .bg(rgb(c.surface_alt))
        .border_1()
        .border_color(rgb(c.line))
        .font_family(mono_font())
        .text_size(px(10.5))
        .line_height(px(15.))
        .text_color(rgb(c.muted))
        .child(label.into())
}
