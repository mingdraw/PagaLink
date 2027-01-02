"""Verify local archives before sharing. No upload, no network, no privileged actions."""
import argparse
import hashlib
import os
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
from archives import NETWORK_PROOF, NOTICES, RESOURCES, dependency_manifest, read_dependencies, validate_stage
from build_paths import spellings
from bundles import pack as pack_bundle, unpack_base
from targets import desktop_tag, native
from notices import TAILSCALE_PATCHES, notice_reference, shipping_packages
from plugins import PLUGINS
import mihomo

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


def verify_notices(resources, component_build=False, *, plugin=None, baseline=None):
    for name in RESOURCES:
        require((resources / name).read_bytes() == (ROOT / name).read_bytes(), f"outdated resource {name}")
    for name in NOTICES:
        expected = notice_reference(name, plugin, baseline)
        require((resources / name).read_bytes() == expected.read_bytes(), f"outdated notice {name}")
    rows = read_dependencies(resources)
    with zipfile.ZipFile(resources / "licenses.zip") as z:
        # PACKAGE.txt is generated provenance for supplemental licenses.
        # The manifest counts only the associated notice and license files.
        directories = Counter(p.parts[0] for p in inventory(z) if p.parts[1:] != ("PACKAGE.txt",))
        if not component_build:
            for row in rows:
                if row["name"] == "china-operator-ip":
                    for name in ("LICENSE-MIT", "README.md"):
                        member = f"china-operator-ip-{row['version']}/{name}"
                        require(z.read(member) == (ROOT / "adapters/mihomo/core/geoip" / name).read_bytes(),
                                f"outdated notice {member}")
                if row["name"] == "netstack-smoltcp":
                    for name in ("LICENSE-MIT", "LICENSE-APACHE", "PAGALINK.md"):
                        member = f"netstack-smoltcp-{row['version']}/{name}"
                        require(z.read(member) == (ROOT / "third_party/netstack-smoltcp" / name).read_bytes(),
                                f"outdated notice {member}")
                if row["name"] == "hyper-util":
                    for name in ("LICENSE", "PAGALINK.md"):
                        member = f"hyper-util-{row['version']}/{name}"
                        require(z.read(member) == (ROOT / "third_party/hyper-util" / name).read_bytes(),
                                f"outdated notice {member}")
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
                    "netstack-smoltcp": "desktop", "gpui": "desktop"}.get(row["name"])
        if expected:
            require(owners == {expected}, f"unexpected linkage for {ident}")
        if row["name"] in {"go-stdlib", "china-operator-ip"} or row["name"].startswith("go-github.com_metacubex_"):
            require(owners == {"mihomo"}, f"unexpected Mihomo linkage for {ident}")
    require(len(rows) == len(directories) and components == {"desktop", *PLUGINS},
            "incomplete component inventory")
    # A staged update intentionally contains *older* dependencies of the
    # unchanged binaries. Its baseline is checked by the update script.
    if not component_build:
        _, _, expected = shipping_packages(offline=True)
        require(actual == expected, "dependency inventory differs from the locked build graph")
    print(f"Verified {len(rows)} records and component notices")


def check_network_proof(root, target, *, required=False, disposable=False):
    """Exercise the actual read-only helper. Never request elevation or start a service."""
    proof = root / NETWORK_PROOF
    if target.mac or (not required and not proof.exists()):
        return
    require(proof.is_file(), "missing network release attestation")
    command = [root / ("pagalink-network-service" + target.suffix), "--verify-release"]
    subprocess.run(command, check=True, timeout=60)
    if disposable:
        # Mutate only disposable data copies after the byte-for-byte archive check.
        # The helper is never modified and the changed desktop is never launched.
        desktop = root / target.executable
        size = desktop.stat().st_size
        with desktop.open("ab") as out:
            out.write(b"mismatch")
        # The helper returns 1 for an ordinary verification failure. A crash or
        # termination by the OS is a broken verifier and must block publication.
        require(subprocess.run(command, timeout=60).returncode == 1,
                "verifier did not reject the modified desktop normally")
        with desktop.open("r+b") as out:
            out.truncate(size)
        proof.write_bytes(b"{}")
        require(subprocess.run(command, timeout=60).returncode == 1,
                "verifier did not reject the invalid attestation normally")
    print("Verified the offline release attestation for the desktop and network service")


def check_binary_paths(path):
    data = path.read_bytes()
    markers = {
        "builder home": spellings(Path.home()),
        "workspace": spellings(ROOT),
        "test-only canary": ("pgl-test-do-not-persist-password",
                             "synthetic-never-sent-over-http", "local-only-test-password"),
    }
    for kind, values in markers.items():
        for value in values:
            for encoding in ("utf-8", "utf-16le"):
                require(value.encode(encoding) not in data,
                        f"{path.name}: {kind} found in binary ({encoding})")


def verify_app(pack=False, bundle_only=False, dist=DIST, plugin_base=None):
    target = native()
    mac = target.mac
    root = dist / target.root
    validate_stage(root, target)
    archive = dist / target.asset(desktop_tag())
    base = root / "Contents" if mac else root
    exes = (base / "MacOS") if mac else base
    binaries = {Path(exe).name for exe in target.executables}
    if mac:
        subprocess.run(["codesign", "--verify", "--deep", "--strict", str(root)], check=True)
        info = plistlib.loads((base / "Info.plist").read_bytes())
        if build:
            require(info["CFBundleVersion"] == build, "unexpected staging build number")
        require(info["CFBundleExecutable"] == "PagaLink" and info["CFBundleIdentifier"] == "app.pagalink.vpn",
                "unexpected app identity")
        require("v" + info["CFBundleShortVersionString"] == desktop_tag(), "unexpected app version")
        require((base / "Resources" / "PagaLink.icns").stat().st_size > 0, "missing icon")
    plugin = baseline = None
    if plugin_base:
        plugin, folder = plugin_base
        original = Path(folder).resolve() / target.root
        require(plugin in PLUGINS.keys() - {"demo"} and original != root.resolve(),
                "expected an independent plugin and a separate desktop baseline")
        validate_stage(original, target)
        baseline = (original / "Contents" if mac else original) / "Resources"
    verify_notices(base / "Resources", component_build=dist != DIST, plugin=plugin, baseline=baseline)
    if target.os == "linux" and dist == DIST:
        from archives import LINUX_SERVICE
        for name in LINUX_SERVICE:
            require((base / "Resources" / name).read_bytes() == (ROOT / "packaging/linux" / name).read_bytes(),
                    f"outdated network service resource {name}")
    require({p.name for p in exes.iterdir() if p.is_file()} == binaries, "unexpected executable")
    files = {}
    for path in root.rglob("*"):
        require(not path.is_symlink(), "unexpected symlink")
        if not path.is_file():
            continue
        if path.parent == exes:
            check_binary_paths(path)
        files[PurePosixPath(path.relative_to(dist).as_posix())] = path
    desktop = root / target.executable
    subprocess.run([desktop, "--check-update", desktop_tag()], check=True, timeout=60)
    required = pack and os.environ.get("PAGALINK_REQUIRE_NETWORK_PROOF") == "1"
    check_network_proof(root, target, required=required)
    if bundle_only:
        print(f"Verified {root.name}, {len(files)} files, {len(binaries)} executables")
        return root
    if pack:
        pack_bundle(root, archive, target)
    with tempfile.TemporaryDirectory(dir=dist) as tmp:
        extracted = unpack_base(archive, Path(tmp), target)
        for name, path in files.items():
            require((Path(tmp) / name).read_bytes() == path.read_bytes(), f"archive mismatch {name}")
        check_network_proof(extracted, target, required=required, disposable=True)
    print(f"Verified {archive.name}, {len(files)} files, {len(binaries)} executables")
    return archive


def verify_source():
    archive = DIST / "PagaLink-source.zip"
    inputs = runpy.run_path(str(ROOT / "scripts/package-source.py"))["project_files"]
    expected = {PurePosixPath("PagaLink") / path.relative_to(ROOT).as_posix(): path for path in inputs()}
    config = PurePosixPath("PagaLink/.cargo/config.toml")
    with zipfile.ZipFile(archive) as z:
        names = inventory(z)
        core = PurePosixPath("PagaLink") / mihomo.VENDOR.as_posix()
        go_vendor = {n for n in names if n.is_relative_to(core)}
        with tempfile.TemporaryDirectory() as tmp:
            generated = Path(tmp) / "vendor"
            mihomo.vendor_sources(generated)
            files = {core / p.relative_to(generated).as_posix(): p for p in generated.rglob("*") if p.is_file()}
            require(go_vendor == set(files), "unexpected Go module files")
            for name, path in files.items():
                require(z.read(name.as_posix()) == path.read_bytes(), f"inconsistent Go dependency: {name}")
        project = {n for n in names - go_vendor if n.parts[:2] != ("PagaLink", "vendor")}
        require(project == set(expected) | {config}, "missing or unexpected project files")
        for name, path in expected.items():
            require(z.read(name.as_posix()) == path.read_bytes(), f"source is out of date: {name}")
        rules = z.read(config.as_posix())
        require(b'directory = "vendor"' in rules and str(Path.home()).encode() not in rules,
                "unexpected Cargo replacement rules")
        for path in ("gpui/src/gpui.rs", "gpui-kit/Cargo.toml"):
            require(PurePosixPath("PagaLink/vendor") / path in names, f"missing vendored {path}")
        vendor = names - project - go_vendor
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
    parser.add_argument("--plugin-base", nargs=2, metavar=("PLUGIN", "DIR"),
                        help="compare unchanged vendor notices to a verified desktop release")
    parser.add_argument("--preflight", action="store_true")
    parser.add_argument("--pack", action="store_true")
    parser.add_argument("--smoke", action="store_true", help="launch the verified desktop with a temporary profile")
    args = parser.parse_args()
    if args.plugin_base and (not args.stage_dir or args.pack):
        parser.error("--plugin-base requires a staged plugin update")
    if args.source_only:
        if args.app_only or args.stage_dir or args.pack or args.preflight or args.smoke:
            parser.error("--source-only cannot be combined with app checks")
        verify_source()
        return
    if args.stage_dir:
        if not args.app_only or args.preflight:
            parser.error("--stage-dir requires --app-only without --preflight")
    if args.preflight:
        target = native()
        validate_stage(DIST / target.root, target, complete=False)
        return
    files = [verify_app(args.pack, bundle_only=args.app_only and not args.pack,
                        dist=args.stage_dir.absolute() if args.stage_dir else DIST, plugin_base=args.plugin_base)]
    if args.smoke:
        target = native()
        with tempfile.TemporaryDirectory(prefix="PagaLink test ") as tmp:
            app = files[0]
            if app.is_file():
                app = unpack_base(app, Path(tmp), target)
            validate_stage(app, target)
            if target.mac:
                subprocess.run(["codesign", "--verify", "--deep", "--strict", str(app)], check=True)
            binary = str(app / target.executable)
            ordinary = dict(os.environ)
            ordinary.pop("PAGALINK_ACCEPTANCE", None)
            for option in ("--demo", "--render-demo", "--render-check", "--smoke", "--smoke=2"):
                result = subprocess.run([binary, option], env=ordinary, capture_output=True, timeout=5)
                require(result.returncode == 1 and b"PagaLink" in result.stderr,
                        f"unexpected desktop launch for {option}")
            print("Verified ordinary launches reject test and obsolete options")
            subprocess.run([binary, "--smoke"], env=dict(ordinary, PAGALINK_ACCEPTANCE="1"),
                           check=True, timeout=60)
    if not args.app_only:
        files.append(verify_source())
        checksums = []
        for path in files:
            with path.open("rb") as fh:
                digest = hashlib.file_digest(fh, "sha256").hexdigest()
            checksums.append(f"{digest}  {path.name}\n")
        (DIST / "checksums.txt").write_text("".join(checksums), encoding="ascii", newline="\n")
        print("Wrote checksums.txt")


if __name__ == "__main__":
    main()
