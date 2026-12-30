"""Compile the install scripts and check unprivileged, status-only IPC on macOS."""
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def run(*args, **options):
    subprocess.run(args, check=True, timeout=20, cwd=ROOT, **options)


def main():
    if sys.platform != "darwin" or os.geteuid() == 0:
        raise SystemExit("Run as the logged-in macOS user, without sudo.")
    with tempfile.TemporaryDirectory(prefix="pagalink-check-", dir="/private/tmp") as work:
        directory = Path(work)
        source = (ROOT / "crates/tun-macos/src/service.rs").read_text(encoding="utf-8")
        scripts = dict(re.findall(r'const (AUTHORIZE|STAGE): &str = r#"(.*?)"#;', source, re.S))
        # Syntax-check only. Never pass these scripts to an interpreter for execution.
        run("/bin/sh", "-n", input=scripts["STAGE"].encode())
        run("/usr/bin/osacompile", "-o", directory / "install.scpt", "-e", scripts["AUTHORIZE"])
        tool = directory / "check"
        run("/usr/bin/clang", "-Wall", "-Wextra", "-Werror", "-O2", "-mmacosx-version-min=15.0",
            "packaging/macos/service-check.c", "-framework", "SystemConfiguration",
            "-framework", "CoreFoundation", "-framework", "Security", "-o", tool)
        run("/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none",
            "--identifier", "app.pagalink.vpn", "--options", "runtime", tool)
        run(tool, directory / "probe.sock")
        print("Install script syntax, local peer identity, wrong signer rejection and status probe OK")


if __name__ == "__main__":
    main()
