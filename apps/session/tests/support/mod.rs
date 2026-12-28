// Exercise the staged app without replacing a Cargo executable or allowing
// an arbitrary path to choose the program used by the integration tests.
use pagalink_contracts::{
    Protocol,
    wire::{Frame, Message, SessionId},
};
use tokio::process::{ChildStdin, ChildStdout};

pub fn plugin_dir() -> std::path::PathBuf {
    test_plugin_dir("PAGALINK_APP_BUILD")
}

#[allow(dead_code, reason = "only the upgrade regression runs a previous app")]
pub fn previous_plugin_dir() -> std::path::PathBuf {
    if std::env::var_os("PAGALINK_PREVIOUS_APP_BUILD").is_some() {
        test_plugin_dir("PAGALINK_PREVIOUS_APP_BUILD")
    } else {
        plugin_dir()
    }
}

fn test_plugin_dir(build_var: &str) -> std::path::PathBuf {
    if std::env::var("PAGALINK_TEST_APP").as_deref() != Ok("1") {
        return std::path::Path::new(env!("CARGO_BIN_EXE_pagalink-session-demo"))
            .parent()
            .unwrap()
            .to_owned();
    }
    let dist = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../dist");
    let dir = match std::env::consts::OS {
        "macos" => {
            let build = std::env::var(build_var).unwrap_or_default();
            let dir = if build.is_empty() {
                dist
            } else {
                assert!(build.bytes().all(|b| b.is_ascii_digit()));
                dist.join(format!("build-{build}"))
            };
            dir.join("PagaLink.app/Contents/MacOS")
        }
        "windows" if cfg!(target_arch = "aarch64") => dist.join("PagaLink-Windows-arm64"),
        "windows" => dist.join("PagaLink-Windows-x64"),
        "linux" if cfg!(target_arch = "aarch64") => dist.join("PagaLink-Linux-arm64"),
        "linux" => dist.join("PagaLink-Linux-amd64"),
        _ => panic!("no staged desktop application for this platform"),
    };
    assert!(dir.is_dir(), "build the application first");
    dir.canonicalize().expect("locate the staged plugins")
}

#[allow(dead_code, reason = "soak uses Engine rather than raw pipes")]
pub async fn identify(
    id: SessionId,
    protocol: Protocol,
    input: &mut ChildStdin,
    output: &mut ChildStdout,
) {
    Frame::new(id, Message::Identify)
        .write(input)
        .await
        .unwrap();
    let Message::Hello(info) = Frame::read(output).await.unwrap().accept(id).unwrap() else {
        panic!("missing plugin identity")
    };
    protocol.plugin().verify(&info).unwrap();
}
