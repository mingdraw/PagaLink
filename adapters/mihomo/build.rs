// SPDX-License-Identifier: AGPL-3.0-only
use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::Command,
};

fn copy_sources(from: &Path, to: &Path) -> io::Result<()> {
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let dest = to.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_dir() {
            fs::create_dir(&dest)?;
            copy_sources(&entry.path(), &dest)?;
        } else if kind.is_file() {
            fs::copy(entry.path(), dest)?;
        } else {
            return Err(io::Error::other("unexpected link in Mihomo sources"));
        }
    }
    Ok(())
}

// Keep the module cache, checkout and offline source bundle pristine. Both
// build paths apply the same change to the locked module in Cargo's OUT_DIR.
fn prepare_core(dir: &Path) -> io::Result<()> {
    copy_sources(Path::new("core"), dir)?;
    if !dir.join("vendor/modules.txt").is_file() {
        let status = Command::new("go")
            .current_dir(dir)
            .env("GOWORK", "off")
            .args(["mod", "vendor"])
            .status()?;
        assert!(status.success(), "could not vendor Mihomo dependencies");
        for name in ["go.mod", "go.sum"] {
            assert!(
                fs::read(dir.join(name))? == fs::read(Path::new("core").join(name))?,
                "Mihomo {name} is out of date"
            );
        }
    }
    // Go's ListenConfig.Control sees only the local bind address. Constrain
    // a loopback association before that hook runs, while Mihomo still knows
    // the actual next hop (the relay for SOCKS5, the destination for DIRECT).
    let file = dir.join("vendor/github.com/metacubex/mihomo/component/dialer/dialer.go");
    let source = fs::read_to_string(&file)?;
    let call = "return lc.ListenPacket(ctx, network, address)";
    assert_eq!(source.matches(call).count(), 1, "review Mihomo UDP patch");
    let patched = source.replace(
        call,
        r#"// PagaLink: keep local UDP peers on the matching loopback family.
	if peer := rAddrPort.Addr().Unmap(); DefaultSocketHook != nil && peer.IsLoopback() && (address == "" || address == ":0") {
		if peer.Is4() {
			address = "127.0.0.1:0"
		} else {
			address = "[::1]:0"
		}
	}
	return lc.ListenPacket(ctx, network, address)"#,
    );
    fs::write(file, patched)
}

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
    let core = tempfile::tempdir_in(&out).expect("create Mihomo build directory");
    prepare_core(core.path()).expect("prepare embedded Mihomo sources");
    let status = go
        .current_dir(core.path())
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
            "-mod=vendor",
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
