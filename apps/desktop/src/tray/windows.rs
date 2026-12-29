//! Convert Windows physical tray icon bounds to GPUI logical pixels on the clicked monitor.
use gpui_kit::{Bounds, Pixels, point, px, size};

const MONITOR_DEFAULTTONEAREST: u32 = 2;
const MDT_EFFECTIVE_DPI: i32 = 0;

#[repr(C)]
#[derive(Clone, Copy)]
struct Point {
    x: i32,
    y: i32,
}

#[link(name = "user32")]
unsafe extern "system" {
    fn MonitorFromPoint(pt: Point, flags: u32) -> isize;
}

#[link(name = "shcore")]
unsafe extern "system" {
    fn GetDpiForMonitor(monitor: isize, dpi_type: i32, dpi_x: *mut u32, dpi_y: *mut u32) -> i32;
}

/// Convert `tray-icon`'s physical screen rect into GPUI logical pixels using the
/// effective DPI of the monitor containing the tray icon's center.
pub(super) fn anchor_rect(rect: tray_icon::Rect) -> Bounds<Pixels> {
    let center = Point {
        x: (rect.position.x + f64::from(rect.size.width) * 0.5).round() as i32,
        y: (rect.position.y + f64::from(rect.size.height) * 0.5).round() as i32,
    };
    let mut dpi_x: u32 = 96;
    let mut dpi_y: u32 = 96;
    // SAFETY: `MonitorFromPoint` accepts a plain value struct and returns 0 if unavailable;
    // `GetDpiForMonitor` writes into valid stack `u32` locals when the monitor handle is valid.
    unsafe {
        let monitor = MonitorFromPoint(center, MONITOR_DEFAULTTONEAREST);
        if monitor != 0 && GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y) != 0
        {
            dpi_x = 96;
        }
    }
    let scale = (dpi_x as f32 / 96.0).max(1.0);
    Bounds::new(
        point(
            px(rect.position.x as f32 / scale),
            px(rect.position.y as f32 / scale),
        ),
        size(
            px(rect.size.width as f32 / scale),
            px(rect.size.height as f32 / scale),
        ),
    )
}
