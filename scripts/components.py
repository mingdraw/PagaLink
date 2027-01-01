"""Per-target release index. Only verified official releases can seed a build."""
import functools
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile
import zlib

from parts import (MAX_INDEX, MAX_PACK, component_paths, digest, extract_member, validate_index,
                   validate_source, write_assets)
from plugins import PLUGINS, ROOT
from release_notes import TAG, Release, numbers
from targets import desktop_tag, native

NETWORK_VERSION = (ROOT / "packaging/network-version.txt").read_text(encoding="ascii").strip()
BASELINE_ERRORS = (OSError, ValueError, TypeError, KeyError, EOFError, tarfile.TarError,
                   zipfile.BadZipFile, zlib.error, subprocess.SubprocessError)


def output(*cmd):
    return subprocess.check_output(cmd, cwd=ROOT, encoding="utf-8").strip()


def identity(target, only=None):
    """Hash each selected Cargo graph, including local source, build tools and embedded inputs."""
    rust = output("rustc", "-vV")
    host = next(line.split(": ")[1] for line in rust.splitlines() if line.startswith("host: "))
    graph = json.loads(output("cargo", "metadata", "--locked", "--format-version", "1",
                              "--filter-platform", host))
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))
    checksums = {(p["name"], p["version"], p["source"]): p.get("checksum") for p in lock["package"]
                 if p.get("source")}
    packages = {}
    for pkg in graph["packages"]:
        packages.setdefault((pkg["name"], pkg["version"]), []).append(pkg)
    workspace = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    del workspace["workspace"]["package"]["version"]
    tracked = output("git", "ls-files", "-z").split("\0")

    @functools.cache
    def file_hash(name):
        return hashlib.sha256((ROOT / name).read_bytes()).hexdigest()

    @functools.cache
    def sources(directory, plugin=None):
        prefix = directory + "/"
        selected = {}
        for name in tracked:
            if not name.startswith(prefix):
                continue
            rel = name[len(prefix):]
            if rel.startswith(("tests/", "examples/", "benches/")):
                continue
            if plugin and rel.startswith("src/bin/") and rel != f"src/bin/{plugin}.rs":
                continue
            selected[name] = file_hash(name)
        if not selected:
            raise ValueError(f"missing tracked sources for {directory}")
        return selected

    def dependencies(*args):
        tree = output("cargo", "tree", "--offline", "--locked", "--target", host, *args,
                      "--edges", "normal,build", "--prefix", "none", "--format", "{p}|{f}")
        return set(re.findall(r"^(\S+) v(\S+)[^|\n]*\|([^\n]*?)\s*(?:\(\*\))?$", tree, re.M))

    def fingerprint(key, version):
        # Changes to the index and download code do not affect compiled bytes.
        # Bump this schema when the build graph or fingerprint semantics change.
        inputs = {"schema": 2, "platform": [target.os, target.arch], "id": key, "version": version,
                  "build": {name: file_hash(name) for name in [
                      "scripts/build-release.py", "scripts/build_paths.py", "scripts/plugins.py",
                      *[p for p in tracked if p.startswith(".cargo/")]]}}
        if key == "network" and target.mac:
            inputs["helper"] = {p: file_hash(p) for p in tracked if p.startswith("packaging/macos/")
                                and p.endswith((".c", ".h"))}
            inputs["compiler"] = output("/usr/bin/clang", "--version")
            inputs["sign"] = file_hash("scripts/package-macos.sh")
        else:
            inputs.update(rust=rust, profile=workspace.get("profile"), defaults=workspace["workspace"]["package"])
            inputs["flags"] = {k: os.environ.get(k) for k in (
                "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "AWS_LC_SYS_PREBUILT_NASM",
                "AWS_LC_SYS_CC", "AWS_LC_SYS_CFLAGS", "CFLAGS", "CXXFLAGS")}
            if key == "network":
                deps = dependencies("-p", "pagalink-network-service")
                inputs["system"] = sources("packaging/" + target.os)
                if target.os == "windows":
                    inputs["signer"] = os.environ.get("PAGALINK_WINDOWS_SIGNER", "").upper()
            else:
                deps = dependencies("-p", "pagalink-session", "--no-default-features", "--features", key)
            if key == "mihomo":
                inputs["go"] = output("go", "version")
                inputs["cc"] = Path(os.environ.get("PAGALINK_MIHOMO_LLVM", "")).name
                inputs["go_flags"] = {k: os.environ.get(k) for k in (
                    "GOFLAGS", "GOTOOLCHAIN", "CC", "AR", "CGO_CFLAGS", "CGO_LDFLAGS")}
            for name, ver, features in sorted(deps):
                candidates = packages[name, ver]
                if len(candidates) != 1:
                    raise ValueError(f"ambiguous package {name} {ver}")
                pkg = candidates[0]
                if pkg["source"]:
                    source = [ver, pkg["source"], checksums[name, ver, pkg["source"]]]
                else:
                    directory = Path(pkg["manifest_path"]).parent.relative_to(ROOT).as_posix()
                    source = sources(directory, key if directory == "apps/session" else None)
                inputs[f"{name}:{features}:{ver if pkg['source'] else directory}"] = source
        return hashlib.sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest()

    result = {}
    for key, path in component_paths(target).items():
        if only and key != only:
            continue
        if key == "network":
            version = NETWORK_VERSION
        else:
            folder = ROOT / "tests/fixtures" if key == "demo" else ROOT / "adapters" / key
            version = tomllib.loads((folder / "Cargo.toml").read_text(encoding="utf-8"))["package"]["version"]
        if not TAG.fullmatch("v" + version):
            raise ValueError(f"invalid version for {key}")
        result[path] = dict(component=key, version=version, inputs=fingerprint(key, version))
    return result


def select(index, current):
    """Match byte provenance, not just a self-reported plugin version."""
    entries = {item["path"]: item for item in index["files"]}
    return {name: entries[name]["sha256"] for name, key in current.items() if name in entries
            and all(entries[name].get(field) == value for field, value in key.items())}


def get(meta, folder, name, limit):
    from release_assets import SLUG, verify_asset
    matches = [a for a in meta["assets"] if a["name"] == name]
    if len(matches) != 1 or not 0 < matches[0]["size"] <= limit:
        raise ValueError("no eligible baseline")
    subprocess.run(["gh", "release", "download", meta["tag_name"], "--repo", SLUG,
                    "--pattern", name, "--dir", folder], check=True, timeout=180)
    path = Path(folder) / name
    verify_asset(meta, path)
    return path


def baseline_index(meta, folder, spec, target):
    from release_notes import REPO
    asset = spec.asset(target)
    index = json.loads(get(meta, folder, asset + ".json", MAX_INDEX).read_bytes())
    name = asset + ".parts"
    parts = [a for a in meta["assets"] if a["name"] == name]
    if (len(parts) != 1 or parts[0]["state"] != "uploaded"
            or parts[0].get("digest") != "sha256:" + index["parts_sha256"]
            or parts[0]["browser_download_url"] != f"{REPO}/releases/download/{spec.tag}/{name}"
            or not 0 < parts[0]["size"] <= MAX_PACK):
        raise ValueError("no verified baseline payload")
    size = parts[0]["size"]
    validate_index(index, spec, target, size)
    return index, size


def reference(spec, row, size):
    source = row.get("source")
    if source is None:
        source = dict(tag=spec.tag, offset=row["offset"], length=row["length"], size=size)
        if spec.plugin:
            source["base"] = spec.base
    # Copy the original locator, never a chain of previous manifests.
    current = desktop_tag()[1:]
    validate_source(source, Release("v" + current, None, current, current), row)
    return dict(sha256=row["sha256"], source=source)


def restore_desktop(target, current, dest, spec, meta):
    from bundles import unpack_base
    with tempfile.TemporaryDirectory() as temp:
        index, size = baseline_index(meta, temp, spec, target)
        selected = select(index, current)
        if not selected:
            return {}
        archive = get(meta, temp, spec.asset(target), MAX_PACK)
        if index["archive_sha256"] != digest(archive):
            raise ValueError("baseline digest mismatch")
        folder = Path(temp) / "base"
        folder.mkdir()
        root = unpack_base(archive, folder, target)
        for name, expected in selected.items():
            if digest(root / name) != expected:
                raise ValueError("component digest mismatch")
        sources = {row["path"]: reference(spec, row, size) for row in index["files"]
                   if row["path"] in selected}
        for name in selected:
            shutil.copyfile(root / name, dest / Path(name).name)
        return sources


def restore_plugins(target, current, dest, spec, sources):
    """A separately released plugin may already be newer than the previous desktop."""
    from release_assets import API, api
    wanted = {f"plugin-{c['component']}-v{c['version']}": name for name, c in current.items()
              if name not in sources and c["component"] in PLUGINS.keys() - {"demo"}}
    if not wanted:
        return
    try:
        releases = api(f"{API}?per_page=100")
    except BASELINE_ERRORS:
        return
    for meta in releases:
        tag = meta["tag_name"]
        if tag not in wanted or meta["draft"] or not meta["prerelease"]:
            continue
        name = wanted[tag]
        key = current[name]["component"]
        plugin = Release(tag, key, current[name]["version"], spec.app)
        try:
            with tempfile.TemporaryDirectory() as temp:
                index, size = baseline_index(meta, temp, plugin, target)
                if name not in select(index, {name: current[name]}):
                    continue
                row = next(r for r in index["files"] if r["path"] == name)
                blob = get(meta, temp, plugin.asset(target) + ".parts", MAX_PACK)
                binary = Path(temp) / Path(name).name
                extract_member(blob, row, binary)
                binary.chmod(0o755)
                target.verify_binary(binary)
                source = reference(plugin, row, size)
                shutil.copyfile(binary, dest / binary.name)
                sources[name] = source
        except BASELINE_ERRORS as error:
            (dest / Path(name).name).unlink(missing_ok=True)
            print(f"Building {key} from source ({type(error).__name__})")


def restore(target, current, dest):
    from release_assets import API, api

    meta = api(f"{API}/latest")
    tag = meta["tag_name"]
    if (not tag.startswith("v") or not TAG.fullmatch(tag) or meta["draft"] or meta["prerelease"]
            or numbers(tag[1:]) >= numbers(desktop_tag()[1:])):
        return {}
    spec = Release(tag, None, tag[1:], tag[1:])
    sources = restore_desktop(target, current, dest, spec, meta)
    restore_plugins(target, current, dest, spec, sources)
    return sources


def prepare(target):
    """An empty or unavailable baseline is a cold build, never a partial release."""
    dest = Path(os.environ["PAGALINK_COMPONENTS"])
    dest.mkdir(parents=True, exist_ok=False)
    current = identity(target)
    (dest / "inputs.json").write_text(json.dumps(current), encoding="utf-8")
    try:
        sources = restore(target, current, dest)
    except BASELINE_ERRORS as error:
        print(f"Building from source (no usable baseline: {type(error).__name__})")
        for name in current:
            (dest / Path(name).name).unlink(missing_ok=True)
        sources = {}
    reused = {current[name]["component"] for name in sources}
    print("Reusing verified components:", sorted(reused))
    (dest / "sources.json").write_text(json.dumps(sources), encoding="utf-8")
    (dest / "reused.json").write_text(json.dumps(sorted(reused)), encoding="utf-8")


if __name__ == "__main__":
    target = native()
    if sys.argv[1:] == ["--prepare"]:
        prepare(target)
        sys.exit(0)
    folder = ROOT / "dist"
    cache = Path(os.environ["PAGALINK_COMPONENTS"])
    inputs = json.loads((cache / "inputs.json").read_bytes())
    sources = json.loads((cache / "sources.json").read_bytes())
    from release_assets import probe
    versions = probe(folder, desktop_tag())
    paths = component_paths(target)
    for plugin, version in versions.items():
        if version != inputs[paths[plugin]]["version"]:
            raise ValueError(f"component version mismatch: {plugin}")
    subprocess.run([folder / target.root / paths["network"], "--check-component-version", NETWORK_VERSION],
                   check=True, timeout=15)
    write_assets(folder / target.root, target, folder / target.asset(desktop_tag()), inputs, sources)
