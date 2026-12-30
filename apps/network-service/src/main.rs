//! Runs as a system service only after explicit installation.
#![forbid(unsafe_code)]
#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() -> std::io::Result<()> {
    #[cfg(windows)]
    return pagalink_tun_windows::service_main();
    #[cfg(target_os = "linux")]
    return pagalink_tun_linux::service_main();
    #[cfg(not(any(windows, target_os = "linux")))]
    Err(std::io::ErrorKind::Unsupported.into())
}
