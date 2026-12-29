use super::{Badge, DisplayTarget, PopoverAnchor};
use gpui_kit::{Bounds, point, px, size};
use objc2::{MainThreadMarker, rc::Retained};
use objc2_app_kit::{NSApplication, NSColor, NSEvent, NSScreen, NSWindow};
use objc2_quartz_core::{CAAutoresizingMask as Mask, CALayer};
use tray_icon::{TrayIcon, TrayIconEvent};

#[derive(Clone, Copy, Debug, PartialEq)]
struct RectF64 {
    x: f64,
    y: f64,
    w: f64,
    h: f64,
}

impl RectF64 {
    fn center(self) -> (f64, f64) {
        (self.x + self.w * 0.5, self.y + self.h * 0.5)
    }

    fn contains(self, (px, py): (f64, f64)) -> bool {
        px >= self.x && px < self.x + self.w && py >= self.y && py < self.y + self.h
    }

    fn distance_sq(self, (px, py): (f64, f64)) -> f64 {
        let dx = px - px.clamp(self.x, self.x + self.w);
        let dy = py - py.clamp(self.y, self.y + self.h);
        dx * dx + dy * dy
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct ScreenSpec {
    index: usize,
    cg_bounds: RectF64,
    local_visible: RectF64,
    scale: f64,
}

/// Capture the current cursor position in AppKit global logical points
/// (origin at primary screen bottom-left, +Y upward).
pub(super) fn mouse_location() -> Option<(f64, f64)> {
    let _mtm = MainThreadMarker::new()?;
    let pt = NSEvent::mouseLocation();
    Some((pt.x, pt.y))
}

fn appkit_rect_to_cg(rect: RectF64, primary_height: f64) -> RectF64 {
    RectF64 {
        x: rect.x,
        y: primary_height - rect.y - rect.h,
        w: rect.w,
        h: rect.h,
    }
}

fn find_screen(screens: &[ScreenSpec], pt: (f64, f64)) -> Option<ScreenSpec> {
    if let Some(exact) = screens.iter().copied().find(|s| s.cg_bounds.contains(pt)) {
        return Some(exact);
    }
    screens.iter().copied().min_by(|a, b| {
        a.cg_bounds
            .distance_sq(pt)
            .total_cmp(&b.cg_bounds.distance_sq(pt))
    })
}

fn active_screens(mtm: MainThreadMarker) -> Option<(f64, Vec<ScreenSpec>)> {
    let ns_screens = NSScreen::screens(mtm);
    let primary_height = ns_screens.firstObject()?.frame().size.height;
    let specs = ns_screens
        .iter()
        .enumerate()
        .map(|(index, screen)| {
            let f = screen.frame();
            let v = screen.visibleFrame();
            let cg_bounds = appkit_rect_to_cg(
                RectF64 {
                    x: f.origin.x,
                    y: f.origin.y,
                    w: f.size.width,
                    h: f.size.height,
                },
                primary_height,
            );
            // Match `gpui_platform_macos::MacDisplay::visible_bounds()` exactly.
            let local_visible = RectF64 {
                x: v.origin.x - f.origin.x,
                y: f.size.height - v.origin.y - v.size.height + f.origin.y,
                w: v.size.width,
                h: v.size.height,
            };
            ScreenSpec {
                index,
                cg_bounds,
                local_visible,
                scale: screen.backingScaleFactor().max(1.0),
            }
        })
        .collect();
    Some((primary_height, specs))
}

fn resolve_anchor(
    screens: &[ScreenSpec],
    primary_height: f64,
    click_mouse_appkit: Option<(f64, f64)>,
    button_frame_appkit: Option<RectF64>,
    event_rect_physical: Option<RectF64>,
) -> Option<PopoverAnchor> {
    let mouse_cg = click_mouse_appkit.map(|(mx, my)| (mx, primary_height - my));
    let btn_cg = button_frame_appkit.map(|frame| appkit_rect_to_cg(frame, primary_height));
    let target = if let Some(mp) = mouse_cg {
        find_screen(screens, mp)?
    } else if let Some(rect) = btn_cg {
        find_screen(screens, rect.center())?
    } else {
        screens.first().copied()?
    };

    let icon_cg = if let Some(rect) = btn_cg
        && target.cg_bounds.contains(rect.center())
    {
        rect
    } else if let Some(phys) = event_rect_physical {
        let scale = target.scale.max(1.0);
        let scaled = RectF64 {
            x: phys.x / scale,
            y: phys.y / scale,
            w: phys.w / scale,
            h: phys.h / scale,
        };
        if target.cg_bounds.contains(scaled.center()) {
            scaled
        } else if let Some((mx, _)) = mouse_cg {
            RectF64 {
                x: mx - 12.0,
                y: target.cg_bounds.y,
                w: 24.0,
                h: 24.0,
            }
        } else {
            return None;
        }
    } else if let Some((mx, _)) = mouse_cg {
        RectF64 {
            x: mx - 12.0,
            y: target.cg_bounds.y,
            w: 24.0,
            h: 24.0,
        }
    } else {
        return None;
    };

    let x = (icon_cg.x - target.cg_bounds.x) as f32;
    let y = (icon_cg.y - target.cg_bounds.y) as f32;
    Some(PopoverAnchor {
        target: DisplayTarget::LocalScreen {
            index: target.index,
            size: size(px(target.cg_bounds.w as f32), px(target.cg_bounds.h as f32)),
            visible: Bounds::new(
                point(
                    px(target.local_visible.x as f32),
                    px(target.local_visible.y as f32),
                ),
                size(
                    px(target.local_visible.w as f32),
                    px(target.local_visible.h as f32),
                ),
            ),
        },
        rect: Bounds::new(
            point(px(x), px(y)),
            size(px(icon_cg.w as f32), px(icon_cg.h as f32)),
        ),
    })
}

/// Resolve the clicked status item's anchor in target display-local top-left logical pixels.
pub(super) fn anchor_rect(
    icon: &TrayIcon,
    event: &TrayIconEvent,
    click_mouse: Option<(f64, f64)>,
) -> Option<PopoverAnchor> {
    let mtm = MainThreadMarker::new()?;
    let (primary_height, screens) = active_screens(mtm)?;
    let button_frame_appkit = icon
        .ns_status_item()
        .and_then(|item| item.button(mtm))
        .and_then(|button| button.window())
        .map(|window| {
            let f = window.frame();
            RectF64 {
                x: f.origin.x,
                y: f.origin.y,
                w: f.size.width,
                h: f.size.height,
            }
        });
    let event_rect_physical = match event {
        TrayIconEvent::Click { rect, .. } => Some(RectF64 {
            x: rect.position.x,
            y: rect.position.y,
            w: f64::from(rect.size.width),
            h: f64::from(rect.size.height),
        }),
        _ => None,
    };
    resolve_anchor(
        &screens,
        primary_height,
        click_mouse,
        button_frame_appkit,
        event_rect_physical,
    )
}

/// Resize the visible tray popover `NSWindow` while keeping its top edge pinned
/// below the menu bar (AppKit's `setContentSize:` anchors the bottom edge).
/// Returns `false` when no matching AppKit popover window exists (e.g. headless tests).
pub(super) fn resize_popover_top_pinned(width: f32, height: f32) -> bool {
    let Some(mtm) = MainThreadMarker::new() else {
        return false;
    };
    let app = NSApplication::sharedApplication(mtm);
    let target_w = f64::from(width);
    let target_h = f64::from(height);
    let matches =
        |win: &NSWindow| win.isVisible() && (win.frame().size.width - target_w).abs() < 1.5;
    let win = app
        .keyWindow()
        .filter(|w| matches(w))
        .or_else(|| app.windows().iter().find(|w| matches(w)));
    let Some(win) = win else {
        return false;
    };
    let mut frame = win.frame();
    let top = frame.origin.y + frame.size.height;
    frame.size.width = target_w;
    frame.size.height = target_h;
    frame.origin.y = top - target_h;
    if let Some(screen) = win.screen() {
        let min_y = screen.visibleFrame().origin.y + 8.0;
        if frame.origin.y < min_y {
            frame.origin.y = min_y;
        }
    }
    win.setFrame_display(frame, true);
    win.invalidateShadow();
    true
}

/// Leave the status item's template tint and mouse handling to AppKit.
pub(super) struct Dot(Retained<CALayer>);

impl Dot {
    pub fn attach(icon: &TrayIcon, badge: Badge) -> Option<Self> {
        let button = icon.ns_status_item()?.button(MainThreadMarker::new()?)?;
        button.setWantsLayer(true);
        let host = button.layer()?;
        let mut frame = host.bounds();
        let dy = if button.isFlipped() { 5.75 } else { -5.75 };
        frame.origin.x += frame.size.width / 2. + 5.75 - 2.75;
        frame.origin.y += frame.size.height / 2. + dy - 2.75;
        frame.size.width = 5.5;
        frame.size.height = 5.5;
        let layer = CALayer::layer();
        layer.setFrame(frame);
        layer.setAutoresizingMask(
            Mask::LayerMinXMargin
                | Mask::LayerMaxXMargin
                | Mask::LayerMinYMargin
                | Mask::LayerMaxYMargin,
        );
        layer.setCornerRadius(2.75);
        layer.setBorderWidth(0.6);
        let dot = Self(layer);
        dot.set(badge);
        host.addSublayer(&dot.0);
        Some(dot)
    }

    pub fn set(&self, badge: Badge) {
        if let Some((fill, border)) = badge.colors() {
            let color = |[r, g, b]: [u8; 3]| {
                NSColor::colorWithSRGBRed_green_blue_alpha(
                    r as f64 / 255.,
                    g as f64 / 255.,
                    b as f64 / 255.,
                    1.,
                )
                .CGColor()
            };
            self.0.setBackgroundColor(Some(&color(fill)));
            self.0.setBorderColor(Some(&color(border)));
        }
        self.0.setHidden(badge == Badge::Off);
    }

    pub fn visible(&self) -> bool {
        let Some(parent) = self.0.superlayer() else {
            return false;
        };
        let bounds = parent.bounds();
        let frame = self.0.frame();
        !self.0.isHidden()
            && self.0.backgroundColor().is_some()
            && frame.origin.x > bounds.origin.x + bounds.size.width / 2.
            && frame.origin.x + frame.size.width <= bounds.origin.x + bounds.size.width
            && frame.origin.y >= bounds.origin.y
            && frame.origin.y + frame.size.height <= bounds.origin.y + bounds.size.height
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rect(x: f64, y: f64, w: f64, h: f64) -> RectF64 {
        RectF64 { x, y, w, h }
    }

    fn screen(index: usize, cg_bounds: RectF64, menu_h: f64, scale: f64) -> ScreenSpec {
        ScreenSpec {
            index,
            cg_bounds,
            local_visible: rect(0.0, menu_h, cg_bounds.w, cg_bounds.h - menu_h),
            scale,
        }
    }

    #[test]
    fn secondary_display_to_right_and_taller_uses_local_coordinates() {
        let primary_height = 982.0;
        let screens = [
            screen(0, rect(0.0, 0.0, 1512.0, 982.0), 37.0, 2.0),
            screen(1, rect(1512.0, -458.0, 2560.0, 1440.0), 25.0, 2.0),
        ];
        // Display 2 top menu bar in CG is y = -458; AppKit origin.y = 982 - (-458) - 24 = 1416.
        let btn_appkit = rect(3900.0, 1416.0, 28.0, 24.0);
        // CG mouse (3914, -446) -> AppKit mouse (3914, 982 - (-446)) = (3914, 1428).
        let mouse_appkit = (3914.0, 1428.0);
        let anchor = resolve_anchor(
            &screens,
            primary_height,
            Some(mouse_appkit),
            Some(btn_appkit),
            None,
        )
        .unwrap();
        assert!(matches!(
            anchor.target,
            DisplayTarget::LocalScreen { index: 1, .. }
        ));
        assert_eq!(anchor.rect.origin, point(px(2388.0), px(0.0)));
        assert_eq!(anchor.rect.size, size(px(28.0), px(24.0)));
    }

    #[test]
    fn secondary_displays_left_above_and_below_map_to_target_display() {
        let primary_height = 982.0;
        let primary = screen(0, rect(0.0, 0.0, 1512.0, 982.0), 37.0, 2.0);
        for (secondary_bounds, cg_x, cg_y, expected_x) in [
            (rect(-1920.0, 102.0, 1920.0, 1080.0), -200.0, 102.0, 1720.0),
            (rect(0.0, -1440.0, 2560.0, 1440.0), 2300.0, -1440.0, 2300.0),
            (rect(-500.0, 982.0, 1920.0, 1080.0), 1200.0, 982.0, 1700.0),
        ] {
            let screens = [primary, screen(1, secondary_bounds, 25.0, 1.0)];
            let btn_appkit = rect(cg_x, primary_height - cg_y - 24.0, 28.0, 24.0);
            let mouse_appkit = (cg_x + 14.0, primary_height - (cg_y + 12.0));
            let anchor = resolve_anchor(
                &screens,
                primary_height,
                Some(mouse_appkit),
                Some(btn_appkit),
                None,
            )
            .unwrap();
            assert!(matches!(
                anchor.target,
                DisplayTarget::LocalScreen { index: 1, .. }
            ));
            assert_eq!(anchor.rect.origin, point(px(expected_x), px(0.0)));
        }
    }

    #[test]
    fn stale_button_window_on_primary_uses_scaled_event_rect_on_secondary() {
        let primary_height = 982.0;
        let screens = [
            screen(0, rect(0.0, 0.0, 1512.0, 982.0), 37.0, 2.0),
            screen(1, rect(1512.0, 0.0, 1920.0, 1080.0), 25.0, 1.0),
        ];
        // `button.window().frame()` is still reported on Display 1.
        let stale_btn_appkit = rect(1300.0, 958.0, 28.0, 24.0);
        // Click event arrived on Display 2 (1x scale) at x = 3200, y = 0.
        let event_rect_phys = rect(3200.0, 0.0, 28.0, 24.0);
        let mouse_appkit = (3214.0, primary_height - 12.0);
        let anchor = resolve_anchor(
            &screens,
            primary_height,
            Some(mouse_appkit),
            Some(stale_btn_appkit),
            Some(event_rect_phys),
        )
        .unwrap();
        assert!(matches!(
            anchor.target,
            DisplayTarget::LocalScreen { index: 1, .. }
        ));
        assert_eq!(anchor.rect.origin, point(px(1688.0), px(0.0)));
        assert_eq!(anchor.rect.size, size(px(28.0), px(24.0)));
    }

    #[test]
    fn falls_back_to_click_mouse_when_both_rects_stay_on_primary() {
        let primary_height = 982.0;
        let screens = [
            screen(0, rect(0.0, 0.0, 1512.0, 982.0), 37.0, 2.0),
            screen(1, rect(1512.0, 0.0, 1920.0, 1080.0), 25.0, 2.0),
        ];
        let stale_btn_appkit = rect(1300.0, 958.0, 28.0, 24.0);
        let stale_event_phys = rect(2600.0, 0.0, 56.0, 48.0);
        let mouse_appkit = (3200.0, primary_height - 12.0);
        let anchor = resolve_anchor(
            &screens,
            primary_height,
            Some(mouse_appkit),
            Some(stale_btn_appkit),
            Some(stale_event_phys),
        )
        .unwrap();
        assert!(matches!(
            anchor.target,
            DisplayTarget::LocalScreen { index: 1, .. }
        ));
        assert_eq!(anchor.rect.origin, point(px(1676.0), px(0.0)));
        assert_eq!(anchor.rect.size, size(px(24.0), px(24.0)));
    }
}
