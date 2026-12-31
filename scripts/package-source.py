"""Bundle reviewed project inputs plus Cargo and Go dependency trees."""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from pathlib import Path
from archives import RESOURCES, dependency_manifest, place
import mihomo

ROOT = Path(__file__).resolve().parents[1]
TOP = ("Cargo.toml", "Cargo.lock", "LICENSE", "THIRD_PARTY_NOTICES.md", ".gitignore", "README.md", "CHANGELOG.md",
       "packaging/PagaLink.png", "packaging/PagaLink-app.svg", "packaging/PagaLink-small.svg",
       "packaging/PagaLink-tray.svg",
       "docs/images/overview.png", "docs/images/tray-popover.png",
       "docs/images/routes.png", "docs/images/command-palette.png",
       "docs/images/mihomo.png", "docs/images/diagnosis.png",
       "docs/images/welcome.png", "docs/images/egress-rules.png")
TREES = ("apps", "adapters", "crates", "third_party/ec-compat", "third_party/libreatrust-core",
         "third_party/tailscale-rs", "third_party/netstack-smoltcp", "third_party/hyper-util", "third_party/notices",
         "tests", "docs", "packaging", "scripts", ".github/workflows")
TYPES = {".toml", ".rs", ".md", ".txt", ".xml", ".plist", ".icns", ".ico", ".swift",
         ".py", ".sh", ".ps1", ".yml", ".c", ".h", ".service", ".policy", ".kt", ".kts", ".properties"}


def project_files():
    extra = set(RESOURCES) - set(TOP)
    for name in TOP:
        yield ROOT / name
    for directory in TREES:
        for path in sorted((ROOT / directory).rglob("*")):
            if path.is_relative_to(ROOT / mihomo.VENDOR) or any(
                part in {"target", ".gradle", ".build", "DerivedData"}
                for part in path.relative_to(ROOT / directory).parts
            ):
                continue
            if path.is_symlink():
                raise ValueError(f"review link before packaging: {path.relative_to(ROOT)}")
            core = path.parent == ROOT / mihomo.CORE and (path.suffix == ".go" or path.name in {"go.mod", "go.sum"})
            if path.is_file() and (core or path.suffix in TYPES or path.name in {"LICENSE", "LICENSE-MIT", "LICENSE-APACHE"}):
                extra.discard(path.relative_to(ROOT).as_posix())
                yield path
    for name in sorted(extra):
        yield ROOT / name


def copy_offline_sources(root):
    # Running cargo vendor on an existing directory source can discard
    # .cargo_vcs_info.json, Cargo.toml.orig and other upstream package inputs.
    # Copy only the locked packages and their declared, verified files.
    rules = (ROOT / ".cargo/config.toml").read_text(encoding="utf-8")
    cfg = tomllib.loads(rules)
    if set(cfg) != {"source"} or any(set(value) - {"directory", "replace-with", "git", "rev"}
                                      or value.get("directory", "vendor") != "vendor"
                                      for value in cfg["source"].values()):
        raise RuntimeError("expected only portable Cargo source replacements")
    graph = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--frozen", "--format-version", "1"], cwd=ROOT))
    vendor = ROOT / "vendor"
    if vendor.is_symlink():
        raise ValueError("expected a regular vendor directory")
    for pkg in graph["packages"]:
        if pkg["source"] is None:
            continue
        src = Path(pkg["manifest_path"]).parent
        if src.parent != vendor or src.is_symlink():
            raise ValueError(f"unexpected source for {pkg['name']}")
        dest = root / "vendor" / src.name
        manifest = src / ".cargo-checksum.json"
        if manifest.is_symlink():
            raise ValueError("unexpected symlink to dependency manifest")
        _, files = dependency_manifest(manifest.read_bytes())
        dest.mkdir(parents=True)
        shutil.copy2(manifest, dest / manifest.name)
        for name, expected in files.items():
            path = src / name
            if path.resolve() != path or not path.is_file():
                raise ValueError(f"invalid input {src.name}/{name}")
            output = dest / name
            output.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, output)
            if hashlib.sha256(output.read_bytes()).hexdigest() != expected:
                raise ValueError(f"changed dependency {src.name}/{name}")
    return rules


def stage(root):
    for source in project_files():
        if source.is_symlink():
            raise ValueError(f"expected a regular project file: {source.relative_to(ROOT)}")
        dest = root / source.relative_to(ROOT)
        dest.parent.mkdir(exist_ok=True, parents=True)
        shutil.copy2(source, dest)
    mihomo.vendor_sources(root / mihomo.VENDOR)
    # Cargo emits source replacement rules relative to the staged package.
    # gpui_platform_apple locates its shader type definitions in ../gpui.
    # Keep Cargo's unversioned directory for packages with one resolved version.
    if (ROOT / "vendor").is_dir() and (ROOT / ".cargo/config.toml").is_file():
        rules = copy_offline_sources(root)
    else:
        process = subprocess.run(["cargo", "vendor", "--locked", "--offline", "vendor"],
                                 cwd=root, text=True, capture_output=True)
        if process.returncode:
            raise RuntimeError(process.stderr[-1500:])
        rules = process.stdout
    if not (root / "vendor/gpui/src/gpui.rs").is_file():
        raise RuntimeError("missing GPUI shader input directory")
    if 'directory = "vendor"' not in rules or str(ROOT) in rules:
        raise RuntimeError("source replacement rules were not portable")
    (root / ".cargo").mkdir()
    (root / ".cargo/config.toml").write_text(rules, encoding="utf-8", newline="\n")


def verify(root, check_build):
    isolated = dict(mihomo.go_env(), GOMODCACHE=str(root.parent / "empty-go-modules"),
                    CARGO_HOME=str(root.parent / "empty-cargo-home"),
                    CARGO_NET_OFFLINE="true", CARGO_TARGET_DIR=str(ROOT / "target/offline-check"))
    subprocess.run(["cargo", "metadata", "--frozen", "--format-version", "1"],
                   check=True, stdout=subprocess.DEVNULL, cwd=root, env=isolated)
    subprocess.run(["go", "list", "-mod=vendor", "-deps", "."], check=True, stdout=subprocess.DEVNULL,
                   cwd=root / mihomo.CORE, env=isolated)
    if check_build:
        subprocess.run(["cargo", "test", "--workspace", "--quiet", "--frozen"],
                       check=True, cwd=root, env=isolated)
        if sys.platform == "darwin":
            command = ["bash", "scripts/package-macos.sh", "release"]
        elif sys.platform == "win32":
            command = ["pwsh", "-NoProfile", "-File", "scripts/package-windows.ps1"]
        elif sys.platform == "linux":
            command = ["bash", "scripts/package-linux.sh"]
        else:
            command = ["cargo", "build", "--release", "--workspace", "--quiet", "--frozen"]
        subprocess.run(command, check=True, cwd=root, env=isolated)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check-build", action="store_true", help="also test and build with an empty Cargo home")
    args = parser.parse_args()
    (ROOT / "dist").mkdir(exist_ok=True)
    (ROOT / "target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        root = Path(tmp) / "PagaLink"
        stage(root)
        # Only package staged inputs. Tests, code signing and Python can all
        # create additional files in the staging directory.
        inputs = sorted(p for p in root.rglob("*") if p.is_file())
        print("Checking vendored source in a separate Cargo home", flush=True)
        verify(root, args.check_build)
        staging = Path(tmp) / "PagaLink-source.zip"
        with zipfile.ZipFile(staging, "w") as z:
            for path in inputs:
                place(z, path, path.relative_to(root.parent).as_posix())
        output = ROOT / "dist" / staging.name
        staging.replace(output)
        print(output)


if __name__ == "__main__":
    main()
