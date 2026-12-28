use super::Badge;
use gpui_kit::{Bounds, Pixels, point, px, size};
use objc2::{MainThreadMarker, rc::Retained};
use objc2_app_kit::{NSColor, NSScreen};
use objc2_quartz_core::{CAAutoresizingMask as Mask, CALayer};
use tray_icon::TrayIcon;

/// Convert the status item's Cocoa bottom-left frame into GPUI top-left logical pixels.
pub(super) fn anchor_rect(icon: &TrayIcon) -> Option<Bounds<Pixels>> {
    let mtm = MainThreadMarker::new()?;
    let window = icon.ns_status_item()?.button(mtm)?.window()?;
    let frame = window.frame();
    let screen_height = NSScreen::screens(mtm).firstObject()?.frame().size.height;
    let y = screen_height - frame.origin.y - frame.size.height;
    Some(Bounds::new(
        point(px(frame.origin.x as f32), px(y as f32)),
        size(px(frame.size.width as f32), px(frame.size.height as f32)),
    ))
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
