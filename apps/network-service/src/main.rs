//! Runs as a system service only after explicit installation.
#![forbid(unsafe_code)]
#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() -> std::io::Result<()> {
    if std::env::args_os().nth(1).as_deref()
        == Some(std::ffi::OsStr::new("--check-component-version"))
    {
        let version = include_str!("../../../packaging/network-version.txt").trim();
        if std::env::args_os()
            .skip(2)
            .eq([std::ffi::OsStr::new(version)])
        {
            return Ok(());
        }
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    #[cfg(windows)]
    return pagalink_tun_windows::service_main();
    #[cfg(target_os = "linux")]
    return pagalink_tun_linux::service_main();
    #[cfg(not(any(windows, target_os = "linux")))]
    Err(std::io::ErrorKind::Unsupported.into())
}
