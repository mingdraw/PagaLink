//! Windows tray icon anchor conversion and DWM popover chrome configuration.
use super::{DisplayTarget, PopoverAnchor};
use gpui_kit::{Bounds, point, px, size};
use std::ffi::c_void;

type Hwnd = *mut c_void;
type Bool = i32;
type Hresult = i32;
type Lparam = isize;
type WndEnumProc = unsafe extern "system" fn(Hwnd, Lparam) -> Bool;

const GWL_EXSTYLE: i32 = -20;
const WS_EX_TOPMOST: u32 = 0x0000_0008;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
const WS_EX_APPWINDOW: u32 = 0x0004_0000;
const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
const DWMWA_BORDER_COLOR: u32 = 34;
const DWMWCP_ROUND: u32 = 2;
const GPUI_WINDOW_CLASS: &str = "Zed::Window";

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentThreadId() -> u32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn GetActiveWindow() -> Hwnd;
    fn GetWindowLongW(hwnd: Hwnd, index: i32) -> i32;
    fn GetWindowTextLengthW(hwnd: Hwnd) -> i32;
    fn GetClassNameW(hwnd: Hwnd, class_name: *mut u16, max_count: i32) -> i32;
    fn IsWindowVisible(hwnd: Hwnd) -> Bool;
    fn EnumThreadWindows(thread_id: u32, callback: Option<WndEnumProc>, lparam: Lparam) -> Bool;
}

#[link(name = "dwmapi")]
unsafe extern "system" {
    fn DwmSetWindowAttribute(
        hwnd: Hwnd,
        attribute: u32,
        value: *const c_void,
        value_size: u32,
    ) -> Hresult;
}

fn rgb_to_colorref(rgb_hex: u32) -> u32 {
    ((rgb_hex & 0xff) << 16) | (rgb_hex & 0xff00) | ((rgb_hex >> 16) & 0xff)
}

fn is_popover_hwnd(hwnd: Hwnd) -> bool {
    if hwnd.is_null() {
        return false;
    }
    // SAFETY: `hwnd` is non-null and Win32 validates the handle for these read-only queries.
    let ex_style = unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) } as u32;
    let required = WS_EX_TOOLWINDOW | WS_EX_TOPMOST;
    if (ex_style & required) != required || (ex_style & WS_EX_APPWINDOW) != 0 {
        return false;
    }
    if unsafe { GetWindowTextLengthW(hwnd) } != 0 {
        return false;
    }
    let mut class_buf = [0u16; 64];
    let len = unsafe { GetClassNameW(hwnd, class_buf.as_mut_ptr(), class_buf.len() as i32) };
    if len <= 0 {
        return false;
    }
    class_buf[..len as usize]
        .iter()
        .copied()
        .eq(GPUI_WINDOW_CLASS.encode_utf16())
}

struct EnumState {
    visible: Option<Hwnd>,
    fallback: Option<Hwnd>,
}

unsafe extern "system" fn enum_thread_window(hwnd: Hwnd, lparam: Lparam) -> Bool {
    if !is_popover_hwnd(hwnd) {
        return 1;
    }
    // SAFETY: `lparam` points to the live stack `EnumState` inside `find_popover_hwnd`.
    let state = unsafe { &mut *(lparam as *mut EnumState) };
    // SAFETY: `hwnd` is a valid thread window handle supplied by `EnumThreadWindows`.
    if unsafe { IsWindowVisible(hwnd) } != 0 {
        state.visible = Some(hwnd);
        0
    } else {
        if state.fallback.is_none() {
            state.fallback = Some(hwnd);
        }
        1
    }
}

fn find_popover_hwnd() -> Option<Hwnd> {
    // SAFETY: `GetActiveWindow` takes no arguments and returns null or a window handle.
    let active = unsafe { GetActiveWindow() };
    if is_popover_hwnd(active) {
        return Some(active);
    }
    let mut state = EnumState {
        visible: None,
        fallback: None,
    };
    // SAFETY: `state` outlives `EnumThreadWindows`, which invokes the callback synchronously.
    unsafe {
        EnumThreadWindows(
            GetCurrentThreadId(),
            Some(enum_thread_window),
            std::ptr::from_mut(&mut state) as isize,
        );
    }
    state.visible.or(state.fallback)
}

/// Ask Windows 11 DWM to own the popover's rounded corners and 1 px outer border.
/// Returns `false` when no matching window exists or DWM rejects the Windows 11 attributes.
pub(super) fn apply_popover_chrome(border_rgb: u32, dark: bool) -> bool {
    let Some(hwnd) = find_popover_hwnd() else {
        return false;
    };
    let dark_mode: i32 = i32::from(dark);
    let corner_pref: u32 = DWMWCP_ROUND;
    let border_color: u32 = rgb_to_colorref(border_rgb);
    // SAFETY: Each attribute value is a live stack scalar whose exact byte size is passed.
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            std::ptr::from_ref(&dark_mode).cast(),
            size_of::<i32>() as u32,
        );
        let corner_hr = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            std::ptr::from_ref(&corner_pref).cast(),
            size_of::<u32>() as u32,
        );
        let border_hr = DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR,
            std::ptr::from_ref(&border_color).cast(),
            size_of::<u32>() as u32,
        );
        corner_hr >= 0 && border_hr >= 0
    }
}

pub(super) fn anchor_rect(rect: tray_icon::Rect) -> PopoverAnchor {
    PopoverAnchor {
        target: DisplayTarget::PhysicalRect,
        rect: Bounds::new(
            point(px(rect.position.x as f32), px(rect.position.y as f32)),
            size(px(rect.size.width as f32), px(rect.size.height as f32)),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::rgb_to_colorref;

    #[test]
    fn converts_rgb_hex_to_win32_colorref() {
        assert_eq!(rgb_to_colorref(0xc5d5eb), 0x00ebd5c5);
        assert_eq!(rgb_to_colorref(0x2b3e60), 0x00603e2b);
        assert_eq!(rgb_to_colorref(0xff0000), 0x000000ff);
        assert_eq!(rgb_to_colorref(0x00ff00), 0x0000ff00);
        assert_eq!(rgb_to_colorref(0x0000ff), 0x00ff0000);
    }
}
