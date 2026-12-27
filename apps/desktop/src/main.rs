#![forbid(unsafe_code)]
#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod backend;
mod desktop;
mod tray;
mod ui;
mod update;

fn version_label() -> String {
    let version = env!("CARGO_PKG_VERSION");
    match option_env!("PAGALINK_BUILD_NUMBER").and_then(|value| value.parse::<u32>().ok()) {
        Some(build) => format!("{version}（构建 {build}）"),
        None => version.to_owned(),
    }
}

fn main() {
    if let Err(e) = desktop::run() {
        eprintln!("PagaLink · {e}");
        std::process::exit(1);
    }
}
