//! The desktop receives one nonpersistent TUN fd over a local Unix socket.
//! The root service accepts no shell, file names or arbitrary netlink frames.
#![cfg(all(target_os = "linux", any(feature = "client", feature = "service")))]
const SOCKET: &str = "/run/pagalink/network.sock";
const EXE: &str = "pagalink-network-service";
const INTERFACE: &str = "pagalink0";

#[cfg(feature = "client")]
mod client;
mod package;
#[cfg(feature = "client")]
pub use client::{manage_service, run};

#[cfg(feature = "service")]
mod install;
#[cfg(feature = "service")]
mod netlink;
#[cfg(feature = "service")]
mod resolved;
#[cfg(feature = "service")]
mod service;
#[cfg(feature = "service")]
pub use service::service_main;
