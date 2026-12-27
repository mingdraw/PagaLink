#![forbid(unsafe_code)]
#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

#[cfg(any(target_os = "macos", target_os = "windows"))]
mod backend;
#[cfg(any(target_os = "macos", target_os = "windows"))]
mod desktop;
#[cfg(any(target_os = "macos", target_os = "windows"))]
mod tray;
#[cfg(any(target_os = "macos", target_os = "windows"))]
mod ui;
#[cfg(any(target_os = "macos", target_os = "windows"))]
mod update;

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn version_label() -> String {
    let version = env!("CARGO_PKG_VERSION");
    match option_env!("PAGALINK_BUILD_NUMBER").and_then(|value| value.parse::<u32>().ok()) {
        Some(build) => format!("{version}（构建 {build}）"),
        None => version.to_owned(),
    }
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn main() {
    if let Err(e) = desktop::run() {
        eprintln!("PagaLink · {e}");
        std::process::exit(1);
    }
}
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn main() {
    eprintln!("PagaLink 桌面端目前需要 macOS 或 Windows。");
}
