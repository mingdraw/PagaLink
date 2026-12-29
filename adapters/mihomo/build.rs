// SPDX-License-Identifier: AGPL-3.0-only
use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=core");
    for key in [
        "GOFLAGS",
        "GOTOOLCHAIN",
        "CC",
        "AR",
        "CGO_CFLAGS",
        "CGO_LDFLAGS",
        "PAGALINK_MIHOMO_LLVM",
    ] {
        println!("cargo:rerun-if-env-changed={key}");
    }
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap();
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let archive = if os == "windows" {
        "plmihomo.lib"
    } else {
        "libplmihomo.a"
    };
    let mut go = Command::new("go");
    if os == "windows" {
        // Only cgo needs LLVM-MinGW. The Rust workspace and its C dependencies
        // continue to use the native MSVC toolchain.
        if let Some(root) = env::var_os("PAGALINK_MIHOMO_LLVM") {
            let bin = PathBuf::from(root).join("bin");
            let cc = bin.join(format!("{arch}-w64-mingw32-clang.exe"));
            go.env("CC", format!("\"{}\"", cc.display()));
            go.env("AR", bin.join("llvm-ar.exe"));
        }
        // Resolve CRT functions normally, including +crt-static builds.
        let flags = env::var("CGO_CFLAGS").unwrap_or_else(|_| "-O2 -g".into());
        go.env("CGO_CFLAGS", format!("{flags} -D_ACRTIMP= -D_CRTIMP="));
    }
    let mode = if std::path::Path::new("core/vendor/modules.txt").is_file() {
        "-mod=vendor"
    } else {
        "-mod=readonly"
    };
    let status = go
        .current_dir("core")
        .env("GOWORK", "off")
        .env("GOOS", if os == "macos" { "darwin" } else { &os })
        .env(
            "GOARCH",
            match arch.as_str() {
                "aarch64" => "arm64",
                "x86_64" => "amd64",
                _ => panic!("unsupported Mihomo architecture"),
            },
        )
        .env("CGO_ENABLED", "1")
        .args([
            "build",
            mode,
            "-trimpath",
            "-buildvcs=false",
            "-buildmode=c-archive",
            "-o",
        ])
        .arg(out.join(archive))
        .arg(".")
        .status()
        .expect("Mihomo requires Go 1.25+ and a native C compiler");
    assert!(status.success(), "could not build embedded Mihomo");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=plmihomo");
    if os == "macos" {
        for framework in [
            "CoreFoundation",
            "Security",
            "SystemConfiguration",
            "CoreServices",
            "Foundation",
        ] {
            println!("cargo:rustc-link-lib=framework={framework}");
        }
        println!("cargo:rustc-link-lib=resolv");
    } else if os == "windows" {
        for lib in [
            "ws2_32", "bcrypt", "ntdll", "userenv", "iphlpapi", "winmm", "crypt32", "advapi32",
            "dnsapi",
        ] {
            println!("cargo:rustc-link-lib={lib}");
        }
    }
}
