#![forbid(unsafe_code)]
#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use pagalink_app_core::{backend, version_label};
mod desktop;
mod tray;
mod ui;
mod update;

fn main() {
    if let Err(e) = desktop::run() {
        eprintln!("PagaLink · {e}");
        std::process::exit(1);
    }
}
