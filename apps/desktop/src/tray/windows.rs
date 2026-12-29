//! Pass Windows physical tray icon bounds to `desktop.rs` for safe DPI resolution against GPUI displays.
use super::{DisplayTarget, PopoverAnchor};
use gpui_kit::{Bounds, point, px, size};

pub(super) fn anchor_rect(rect: tray_icon::Rect) -> PopoverAnchor {
    PopoverAnchor {
        target: DisplayTarget::PhysicalRect,
        rect: Bounds::new(
            point(px(rect.position.x as f32), px(rect.position.y as f32)),
            size(px(rect.size.width as f32), px(rect.size.height as f32)),
        ),
    }
}
