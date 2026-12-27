"""Verify local archives before sharing. No upload, no network, no privileged actions."""
import argparse
import hashlib
import os
import platform
import plistlib
import runpy
import stat
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from collections import Counter
from pathlib import Path, PurePosixPath
from archives import NOTICES, dependency_manifest, place, read_dependencies, validate_stage
from notices import TAILSCALE_PATCHES, shipping_packages
from plugins import PLUGINS

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
build = os.environ.get("PAGALINK_APP_BUILD")
if build:
    if not (sys.platform == "darwin" and build.isascii() and build.isdecimal() and not DIST.is_symlink()):
        raise ValueError("invalid app staging build")
    DIST = DIST / f"build-{build}"


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def inventory(z):
    names = set()
    for member in z.infolist():
        path = PurePosixPath(member.filename)
        require(not path.is_absolute() and ".." not in path.parts and "\\" not in member.filename
                and ":" not in member.filename and not stat.S_ISLNK(member.external_attr >> 16),
                f"unsafe archive member {path}")
        if member.is_dir():
            continue
        require(path not in names, f"duplicate member {path}")
        names.add(path)
    require(z.testzip() is None, "archive integrity check failed")
    return names


def verify_notices(resources, component_build=False):
    for name in NOTICES:
        require((resources / name).read_bytes() == (ROOT / name).read_bytes(), f"outdated notice {name}")
    rows = read_dependencies(resources)
    with zipfile.ZipFile(resources / "licenses.zip") as z:
        # PACKAGE.txt is generated provenance for supplemental licenses.
        # The manifest counts only the associated notice and license files.
        directories = Counter(p.parts[0] for p in inventory(z) if p.parts[1:] != ("PACKAGE.txt",))
    actual = {}
    components = set()
    for row in rows:
        ident = f"{row['name']}-{row['version']}"
        require(int(row["notice_files"]) == directories[ident] > 0, f"missing notice {ident}")
        owners = set(row["components"].split(","))
        actual[row["name"], row["version"]] = owners
        components.update(owners)
        expected = {"libreatrust-core": "atrust", "geiserx_tailscale": "tailscale",
                    **dict.fromkeys(TAILSCALE_PATCHES, "tailscale"),
                    "gpui": "desktop"}.get(row["name"])
        if expected:
            require(owners == {expected}, f"unexpected linkage for {ident}")
    require(len(rows) == len(directories) and components == {"desktop", *PLUGINS},
            "incomplete component inventory")
    # A staged update intentionally contains *older* dependencies of the
    # unchanged binaries. Its baseline is checked by the update script.
    if not component_build:
        _, _, expected = shipping_packages(offline=True)
        require(actual == expected, "dependency inventory differs from the locked build graph")
    print(f"Verified {len(rows)} records and component notices")


def verify_app(pack=False, bundle_only=False, dist=DIST):
    mac = sys.platform == "darwin"
    require(mac or sys.platform == "win32", "verify the app on its target OS")
    root = dist / ("PagaLink.app" if mac else "PagaLink-Windows-x64")
    validate_stage(root, mac)
    archive = dist / (f"PagaLink-macOS-{platform.machine()}.zip" if mac else f"{root.name}.zip")
    base = root / "Contents" if mac else root
    exes = (base / "MacOS") if mac else base
    binaries = ({"PagaLink", "PagaLinkTunnel", *PLUGINS.values()} if mac else
                {"PagaLink.exe", *(name + ".exe" for name in PLUGINS.values())})
    if mac:
        subprocess.run(["codesign", "--verify", "--deep", "--strict", str(root)], check=True)
        info = plistlib.loads((base / "Info.plist").read_bytes())
        if build:
            require(info["CFBundleVersion"] == build, "unexpected staging build number")
        require(info["CFBundleExecutable"] == "PagaLink" and info["CFBundleIdentifier"] == "app.pagalink.vpn",
                "unexpected app identity")
        require((base / "Resources" / "PagaLink.icns").stat().st_size > 0, "missing icon")
    verify_notices(base / "Resources", component_build=dist != DIST)
    require({p.name for p in exes.iterdir() if p.is_file()} == binaries, "unexpected executable")
    files = {}
    for path in root.rglob("*"):
        require(not path.is_symlink(), "unexpected symlink")
        if not path.is_file():
            continue
        if path.parent == exes:
            data = path.read_bytes()
            for value in (str(Path.home()), Path.home().as_posix(), str(ROOT), "pgl-test-do-not-persist-password",
                          "synthetic-never-sent-over-http", "local-only-test-password"):
                require(value.encode() not in data and value.encode("utf-16le") not in data,
                        "local build path or test-only canary found in binary")
        files[PurePosixPath(path.relative_to(dist).as_posix())] = path
    desktop = exes / ("PagaLink" if mac else "PagaLink.exe")
    subprocess.run([desktop, "--check-plugins"], check=True, timeout=30)
    if bundle_only:
        print(f"Verified {root.name}, {len(files)} files, {len(binaries)} executables")
        return root
    if pack:
        with tempfile.TemporaryDirectory(dir=dist) as tmp:
            output = Path(tmp) / archive.name
            with zipfile.ZipFile(output, "w") as z:
                for name, path in sorted(files.items()):
                    place(z, path, name.as_posix())
            output.replace(archive)
    with zipfile.ZipFile(archive) as z:
        names = inventory(z)
        require(set(files) == names, f"packaged application differs from staged directory: {sorted(set(files)^names)[:3]}")
        for name, path in files.items():
            require(z.read(name.as_posix()) == path.read_bytes(), f"archive mismatch {name}")
            if mac and path.parent == exes:
                require(z.getinfo(name.as_posix()).external_attr >> 16 & 0o111, "lost executable bit")
    print(f"Verified {archive.name}, {len(files)} files, {len(binaries)} executables")
    return archive


def verify_source():
    archive = DIST / "PagaLink-source.zip"
    inputs = runpy.run_path(str(ROOT / "scripts/package-source.py"))["project_files"]
    expected = {PurePosixPath("PagaLink") / path.relative_to(ROOT).as_posix(): path for path in inputs()}
    config = PurePosixPath("PagaLink/.cargo/config.toml")
    with zipfile.ZipFile(archive) as z:
        names = inventory(z)
        project = {n for n in names if n.parts[:2] != ("PagaLink", "vendor")}
        require(project == set(expected) | {config}, "missing or unexpected project files")
        for name, path in expected.items():
            require(z.read(name.as_posix()) == path.read_bytes(), f"source is out of date: {name}")
        rules = z.read(config.as_posix())
        require(b'directory = "vendor"' in rules and str(Path.home()).encode() not in rules,
                "unexpected Cargo replacement rules")
        for path in ("gpui/src/gpui.rs", "gpui-kit/Cargo.toml"):
            require(PurePosixPath("PagaLink/vendor") / path in names, f"missing vendored {path}")
        vendor = names - project
        locked = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))["package"]
        expected_checksums = Counter(p.get("checksum") for p in locked if p.get("source"))
        observed = Counter()
        checked = set()
        for manifest in sorted(p for p in vendor if len(p.parts) == 4 and p.name == ".cargo-checksum.json"):
            checksum, files = dependency_manifest(z.read(manifest.as_posix()))
            observed[checksum] += 1
            checked.add(manifest)
            for name, digest in files.items():
                path = manifest.parent / name
                require(path in vendor and hashlib.sha256(z.read(path.as_posix())).hexdigest() == digest,
                        f"missing or inconsistent dependency input: {path}")
                checked.add(path)
        require(checked == vendor and observed == expected_checksums, "dependency inventory differs from lockfile")
        print(f"Checked {len(vendor)} files against {observed.total()} Cargo directory manifests")
    print(f"Verified {archive.name}, {len(expected)} project files and {len(names)-len(project)} vendor files")
    return archive


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--app-only", action="store_true")
    parser.add_argument("--source-only", action="store_true")
    parser.add_argument("--stage-dir", type=Path, help="verify a separate local component build")
    parser.add_argument("--preflight", action="store_true")
    parser.add_argument("--pack", action="store_true")
    parser.add_argument("--smoke", action="store_true", help="launch the verified macOS application using a temporary profile")
    args = parser.parse_args()
    if args.source_only:
        if args.app_only or args.stage_dir or args.pack or args.preflight or args.smoke:
            parser.error("--source-only cannot be combined with app checks")
        verify_source()
        return
    if args.stage_dir:
        if not args.app_only or args.preflight:
            parser.error("--stage-dir requires --app-only without --preflight")
    if args.preflight:
        mac = sys.platform == "darwin"
        validate_stage(DIST / ("PagaLink.app" if mac else "PagaLink-Windows-x64"), mac, complete=False)
        return
    files = [verify_app(args.pack, bundle_only=args.app_only and not args.pack,
                        dist=args.stage_dir.absolute() if args.stage_dir else DIST)]
    if args.smoke:
        require(sys.platform == "darwin", "this smoke test uses macOS ditto and codesign")
        with tempfile.TemporaryDirectory(prefix="PagaLink test ") as tmp:
            app = files[0]
            if app.is_file():
                subprocess.run(["ditto", "-x", "-k", str(app), tmp], check=True)
                app = Path(tmp) / "PagaLink.app"
            validate_stage(app, True)
            subprocess.run(["codesign", "--verify", "--deep", "--strict", str(app)], check=True)
            binary = str(app / "Contents/MacOS/PagaLink")
            ordinary = dict(os.environ)
            ordinary.pop("PAGALINK_ACCEPTANCE", None)
            for option in ("--demo", "--render-demo", "--render-check", "--smoke", "--smoke=2"):
                result = subprocess.run([binary, option], env=ordinary, capture_output=True, timeout=5)
                require(result.returncode == 1 and b"PagaLink" in result.stderr,
                        f"unexpected desktop launch for {option}")
            print("Verified ordinary launches reject test and obsolete options")
            subprocess.run([binary, "--smoke"], env=dict(ordinary, PAGALINK_ACCEPTANCE="1"),
                           check=True, timeout=30)
    if not args.app_only:
        files.append(verify_source())
        checksums = []
        for path in files:
            with path.open("rb") as fh:
                digest = hashlib.file_digest(fh, "sha256").hexdigest()
            checksums.append(f"{digest}  {path.name}\n")
        (DIST / "SHA256SUMS").write_text("".join(checksums), encoding="ascii", newline="\n")
        print("Wrote SHA256SUMS")


if __name__ == "__main__":
    main()
