"""Offline inputs and target-specific notices for the embedded Mihomo archive."""
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE = Path("adapters/mihomo/core")
VENDOR = CORE / "vendor"


def go_env(host=None):
    env = dict(os.environ, GOWORK="off", GOPROXY="off", CGO_ENABLED="1")
    if host:
        env["GOOS"] = "darwin" if "darwin" in host else "windows" if "windows" in host else "linux"
        env["GOARCH"] = {"x86_64": "amd64", "aarch64": "arm64"}[host.split("-")[0]]
    return env


def packages(host):
    env = go_env(host)

    def go(*args):
        return subprocess.check_output(["go", *args], env=env, cwd=ROOT / CORE, encoding="utf-8")

    goroot, version = go("env", "GOROOT", "GOVERSION").splitlines()
    root = Path(goroot)
    license_file = root / "LICENSE"
    if not license_file.is_file() and root.name == "libexec":
        license_file = root.parent / "LICENSE"  # Homebrew
    if not license_file.is_file() or license_file.is_symlink() or b"The Go Authors" not in license_file.read_bytes():
        raise ValueError("missing Go standard library license")
    records = {("go-stdlib", version): {
        "manifest_path": root / "VERSION", "repository": "https://go.dev/src/",
        "license": "BSD-3-Clause", "go_notices": {license_file}}}
    geo = ROOT / CORE / "geoip"
    records[("china-operator-ip", "2026.12.28")] = {
        "manifest_path": geo / "china46.txt",
        "repository": "https://github.com/gaoyifan/china-operator-ip/tree/aacde8b11d4b545105e5257817d3e5be64f07b23",
        "license": "MIT", "go_notices": {geo / "LICENSE-MIT", geo / "README.md"}}
    vendor = ROOT / VENDOR
    vendored = (vendor / "modules.txt").is_file()
    fmt = ('{{if and .Module (not .Module.Main)}}{{.Module.Path}}\t{{.Dir}}\t'
           '{{with or .Module.Replace .Module}}{{.Path}}\t{{.Version}}\t{{.Dir}}{{end}}{{end}}')
    dependencies = go("list", "-mod=vendor" if vendored else "-mod=readonly", "-deps", "-f", fmt, ".")
    visited = set()
    for row in dependencies.splitlines():
        original, folder, module, version, directory = row.split("\t")
        base = vendor / original if vendored else Path(directory)
        folder = Path(folder)
        if not version or not base.is_absolute() or not folder.is_relative_to(base):
            raise ValueError(f"unexpected module directory for {original}")
        key = "go-" + module.replace("/", "_"), version
        pkg = records.setdefault(key, {
            "manifest_path": base / "go.mod", "repository": f"https://pkg.go.dev/{module}@{version}",
            "license": "GPL-3.0" if module == "github.com/metacubex/mihomo" else "see licenses.zip",
            "go_notices": set()})
        if pkg["manifest_path"].parent != base:
            raise ValueError(f"ambiguous module ownership for {module}")
        # Some subpackages carry their own licenses, even when there is no
        # top-level file (notably metacubex/chacha).
        while folder.is_relative_to(base) and folder not in visited:
            visited.add(folder)
            for path in folder.iterdir():
                if (path.is_file() and not path.is_symlink() and path.suffix not in {".go", ".s"}
                        and path.name.upper().startswith(("LICENSE", "LICENCE", "NOTICE", "COPYING",
                                                         "COPYRIGHT", "UNLICENSE", "THIRD_PARTY"))):
                    pkg["go_notices"].add(path)
            folder = folder.parent
    if not any(name == "go-github.com_metacubex_mihomo" for name, _ in records):
        raise ValueError("missing Mihomo core in target build")
    for key, pkg in records.items():
        if not pkg["go_notices"]:
            raise ValueError(f"missing Go module license for {key}")
    return records


def vendor_sources(destination):
    """Recreate exactly the Go package inputs selected by go.mod and go.sum."""
    source = ROOT / VENDOR
    if source.is_dir():
        if source.is_symlink() or not (source / "modules.txt").is_file():
            raise ValueError("invalid Mihomo vendor directory")
        for path in source.rglob("*"):
            if path.is_symlink():
                raise ValueError("unexpected Go vendor symlink")
        shutil.copytree(source, destination)
    else:
        for args in (["verify"], ["vendor", "-o", str(destination)]):
            subprocess.run(["go", "mod", *args], env=go_env(), cwd=ROOT / CORE, check=True)
    if not (destination / "github.com/metacubex/mihomo/LICENSE").is_file():
        raise ValueError("missing vendored Mihomo license")
    for path in destination.rglob("*"):
        if path.is_symlink():
            raise ValueError("unexpected Go dependency symlink")
