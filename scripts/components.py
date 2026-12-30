"""Per-target release index. Only verified official releases can seed a build."""
import functools
import gzip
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

from archives import validate_stage
from plugins import PLUGINS, ROOT
from release_notes import TAG, numbers
from targets import desktop_tag, native

MAX_INDEX = 1024 * 1024
MAX_PACK = 512 * MAX_INDEX
NETWORK_VERSION = (ROOT / "packaging/network-version.txt").read_text(encoding="ascii").strip()


def component_paths(target):
    prefix = "Contents/MacOS/" if target.mac else ""
    return {**{key: prefix + binary + target.suffix for key, binary in PLUGINS.items()},
            "network": prefix + ("PagaLinkTunnel" if target.mac else "pagalink-network-service" + target.suffix)}


def output(*cmd):
    return subprocess.check_output(cmd, cwd=ROOT, encoding="utf-8").strip()


def identity(target):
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
        inputs = {"schema": 1, "platform": [target.os, target.arch], "id": key, "version": version,
                  "build": {name: file_hash(name) for name in [
                      "scripts/build-release.py", "scripts/build_paths.py", "scripts/plugins.py",
                      "scripts/components.py", *[p for p in tracked if p.startswith(".cargo/")]]}}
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
            else:
                deps = dependencies("-p", "pagalink-session", "--no-default-features", "--features", key)
            if key == "mihomo":
                inputs["go"] = output("go", "version")
                inputs["cc"] = Path(os.environ.get("PAGALINK_MIHOMO_LLVM", "")).name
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


def restore(target, current, dest):
    from release_assets import API, SLUG, api, digest, verify_asset
    from bundles import unpack_base

    meta = api(f"{API}/latest")
    tag = meta["tag_name"]
    if (not tag.startswith("v") or not TAG.fullmatch(tag) or meta["draft"] or meta["prerelease"]
            or numbers(tag[1:]) >= numbers(desktop_tag()[1:])):
        return set()
    asset = target.asset(tag)
    with tempfile.TemporaryDirectory() as temp:
        def get(name, limit):
            matches = [a for a in meta["assets"] if a["name"] == name]
            if len(matches) != 1 or not 0 < matches[0]["size"] <= limit:
                raise ValueError("no eligible baseline")
            subprocess.run(["gh", "release", "download", tag, "--repo", SLUG, "--pattern", name,
                            "--dir", temp], check=True, timeout=180)
            path = Path(temp) / name
            verify_asset(meta, path)
            return path

        index = json.loads(get(asset + ".json", MAX_INDEX).read_bytes())
        if index["format"] != 1 or index["archive"] != asset:
            return set()
        selected = select(index, current)
        if not selected:
            return set()
        archive = get(asset, MAX_PACK)
        if index["archive_sha256"] != digest(archive):
            raise ValueError("baseline digest mismatch")
        folder = Path(temp) / "base"
        folder.mkdir()
        root = unpack_base(archive, folder, target)
        for name, expected in selected.items():
            if digest(root / name) != expected:
                raise ValueError("component digest mismatch")
        for name in selected:
            shutil.copyfile(root / name, dest / Path(name).name)
        return {current[name]["component"] for name in selected}


def prepare(target):
    """An empty or unavailable baseline is a cold build, never a partial release."""
    dest = Path(os.environ["PAGALINK_COMPONENTS"])
    dest.mkdir(parents=True, exist_ok=False)
    current = identity(target)
    (dest / "inputs.json").write_text(json.dumps(current), encoding="utf-8")
    try:
        reused = restore(target, current, dest)
    except (OSError, ValueError, TypeError, KeyError, EOFError, tarfile.TarError,
            zipfile.BadZipFile, subprocess.SubprocessError) as error:
        print(f"Building from source (no usable baseline: {type(error).__name__})")
        for name in current:
            (dest / Path(name).name).unlink(missing_ok=True)
        reused = set()
    print("Reusing verified components:", sorted(reused))
    (dest / "reused.json").write_text(json.dumps(sorted(reused)), encoding="utf-8")


def write_assets(root, target, archive, inputs):
    from release_assets import digest
    names = validate_stage(root, target)
    if set(inputs) != set(component_paths(target).values()):
        raise ValueError("incomplete component inventory")
    blob = archive.with_name(archive.name + ".parts")
    entries = []
    expanded = 0
    with blob.open("xb") as out:
        for name in sorted(names):
            path = root / name
            size = path.stat().st_size
            expanded += size
            if size == 0 or expanded > 1024**3:
                raise ValueError("invalid component size")
            offset = out.tell()
            with path.open("rb") as source, gzip.GzipFile(filename="", mode="wb", fileobj=out,
                                                         mtime=0, compresslevel=6) as compressed:
                shutil.copyfileobj(source, compressed, length=1024**2)
            entries.append(dict(path=name, size=size, sha256=digest(path), offset=offset,
                                length=out.tell()-offset, **inputs.get(name, {})))
    index = dict(format=1, archive=archive.name, archive_sha256=digest(archive),
                 parts_sha256=digest(blob), files=entries)
    raw = json.dumps(index, separators=(",", ":")).encode()
    if len(raw) > MAX_INDEX or blob.stat().st_size > MAX_PACK:
        raise ValueError("oversized incremental release")
    archive.with_name(archive.name + ".json").write_bytes(raw)


if __name__ == "__main__":
    target = native()
    if sys.argv[1:] == ["--prepare"]:
        prepare(target)
        sys.exit(0)
    folder = ROOT / "dist"
    inputs = json.loads((Path(os.environ["PAGALINK_COMPONENTS"]) / "inputs.json").read_bytes())
    from release_assets import probe
    versions = probe(folder, desktop_tag())
    paths = component_paths(target)
    for plugin, version in versions.items():
        if version != inputs[paths[plugin]]["version"]:
            raise ValueError(f"component version mismatch: {plugin}")
    subprocess.run([folder / target.root / paths["network"], "--check-component-version", NETWORK_VERSION],
                   check=True, timeout=15)
    write_assets(folder / target.root, target, folder / target.asset(desktop_tag()), inputs)
