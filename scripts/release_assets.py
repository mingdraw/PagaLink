"""Assemble release assets. Only the explicit publish command writes to GitHub."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from bundles import unpack_base
from parts import (component_paths, digest, extract_member, plugin_files, plugin_notices,
                   verify_assets, write_assets)
from plugins import PLUGINS, ROOT
from release_notes import REPO, TAG, git, numbers, validate
from targets import TARGETS, native

SLUG = "mingdraw/PagaLink"
API = f"repos/{SLUG}/releases"


def api(path, method="GET", data=None):
    args = ["gh", "api", path, "--method", method, "-H", "X-GitHub-Api-Version: 2026-03-10"]
    if data is not None:
        args += ["--input", "-"]
    return json.loads(subprocess.check_output(args, input=json.dumps(data).encode() if data else None))


def verify_asset(metadata, path):
    matching = [a for a in metadata["assets"] if a["name"] == path.name]
    if len(matching) != 1:
        raise ValueError(f"expected exactly one {path.name}")
    asset = matching[0]
    url = f"{REPO}/releases/download/{metadata['tag_name']}/{path.name}"
    if (asset["state"] != "uploaded" or not 0 < asset["size"] == path.stat().st_size
            or (not metadata.get("draft") and asset["browser_download_url"] != url)
            or asset.get("digest") != "sha256:" + digest(path)):
        raise ValueError(f"unverified asset {path.name}")


def fetch_base(spec, dest):
    if not spec.plugin or dest.exists() or dest.is_symlink():
        raise ValueError("choose a new baseline directory for an independent plugin build")
    target = native()
    name = target.asset(spec.base)
    metadata = api(f"{API}/tags/{spec.base}")
    if metadata["draft"] or metadata["prerelease"] or metadata["tag_name"] != spec.base:
        raise ValueError("a published stable desktop release is required")
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["gh", "release", "download", spec.base, "--repo", SLUG,
                        "--pattern", name, "--dir", tmp], check=True)
        archive = Path(tmp) / name
        verify_asset(metadata, archive)
        if archive.stat().st_size > 512 * 1024**2:
            raise ValueError("desktop archive too large")
        dest.mkdir(parents=True)
        unpack_base(archive, dest, target)


def probe(folder, tag):
    target = native()
    binary = folder / target.root / target.executable
    result = subprocess.check_output([binary, "--check-update", tag], timeout=60, encoding="utf-8")
    versions = {}
    for line in result.splitlines():
        match = re.fullmatch(r"([a-z0-9]+) ([0-9]+\.[0-9]+\.[0-9]+) IPC ([0-9]+)", line)
        if not match or match[1] in versions:
            raise ValueError("unexpected plugin handshake")
        versions[match[1]] = match[2]
    if versions.keys() != PLUGINS.keys() - {"demo"}:
        raise ValueError("incomplete plugin handshake")
    return versions


def build_plugin(spec, base, out):
    from components import identity
    if not spec.plugin:
        raise ValueError("expected an independent plugin tag")
    if sys.platform == "darwin":
        subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", base / "PagaLink.app"],
                       check=True)
    versions = probe(base, spec.base)
    if numbers(versions[spec.plugin]) >= numbers(spec.version):
        raise ValueError("the selected plugin must be newer than the desktop baseline")
    subprocess.run([sys.executable, "scripts/update-plugin.py", spec.plugin, "--from-dir", base,
                    "--out-dir", out, "--release-base"], cwd=ROOT, check=True)
    versions[spec.plugin] = spec.version
    if probe(out, spec.base) != versions:
        raise ValueError("target plugin version or unrelated plugin changed")
    target = native()
    root = out / target.root
    key = spec.plugin
    names = plugin_files(target, key)
    for path in root.rglob("*"):
        name = path.relative_to(root).as_posix()
        if path.is_dir() or name in names or (target.mac and name in {
                target.executable, "Contents/_CodeSignature/CodeResources"}):
            continue
        if digest(path) != digest(base / target.root / name):
            raise ValueError(f"plugin update changed an unrelated file: {name}")
    write_assets(root, target, out / spec.asset(target), identity(target, only=key), plugin=key)
    # Re-read the exact artifacts we will upload, not just the build directory.
    index = verify_assets(out, spec, target)
    binary = component_paths(target)[key]
    resources = root / ("Contents/Resources" if target.mac else "Resources")
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        temp = Path(tmp)
        plugin_notices(resources, key, temp)
        for item in index["files"]:
            name = item["path"]
            extracted = temp / "member"
            extract_member(out / (spec.asset(target) + ".parts"), item, extracted)
            src = root / name
            if src.parent == resources and src.name in ("dependencies.tsv", "licenses.zip"):
                src = temp / src.name
            if digest(extracted) != digest(src):
                raise ValueError(f"plugin member mismatch: {name}")
            if name == binary:
                extracted.chmod(0o755)
                extracted.replace(src)
            else:
                extracted.unlink()
    subprocess.run([sys.executable, "scripts/verify-package.py", "--app-only", "--stage-dir", out,
                    "--plugin-base", key, base],
                   cwd=ROOT, check=True)
    if probe(out, spec.base) != versions:
        raise ValueError("packaged plugin failed its original desktop handshake")


def inventory(spec, folder):
    names = set() if spec.plugin else {spec.asset(target) for target in TARGETS}
    if spec.plugin or any(folder.glob("*.parts")) or any(folder.glob("*.json")):
        for target in TARGETS:
            name = spec.asset(target)
            names.update([name + ".json", name + ".parts"])
            verify_assets(folder, spec, target)
    if {p.name for p in folder.iterdir()} != names or any(
            p.is_symlink() or not p.is_file() or not p.stat().st_size for p in folder.iterdir()):
        raise ValueError("missing or unexpected release assets")
    files = sorted(folder.iterdir())
    checksums = folder / "checksums.txt"
    checksums.write_text("".join(f"{digest(p)}  {p.name}\n" for p in files), encoding="ascii", newline="\n")
    return files + [checksums]


def drafts_and_latest(spec, head):
    """Resume only this workflow's own draft at the exact same commit."""
    matching = []
    latest = not spec.plugin
    page = 1
    while True:
        batch = api(f"{API}?per_page=100&page={page}")
        for release in batch:
            name = release["tag_name"]
            if name == spec.tag:
                matching.append(release)
            match = TAG.fullmatch(name)
            if (match and not match[1] and not release["draft"] and not release["prerelease"]
                    and numbers(match[2]) > numbers(spec.app)):
                latest = False
        if len(batch) < 100:
            break
        page += 1
    if not matching:
        return None, latest
    if len(matching) != 1 or not matching[0]["draft"] or matching[0]["author"]["login"] != "github-actions[bot]" \
            or not (matching[0]["body"] or "").endswith(f"<!-- pagalink-ci: {head} -->"):
        raise ValueError("release already exists or is not a matching managed draft")
    return matching[0], latest


def verify_remote_tag(tag, head):
    # Resolve the commit, not the tag object: annotated tags have a separate SHA.
    if api(f"repos/{SLUG}/commits/refs/tags/{tag}")["sha"] != head:
        raise ValueError(f"remote tag {tag} does not match release checkout {head}")


def publish(spec, folder, notes):
    files = inventory(spec, folder)
    head = git("rev-parse", "HEAD")
    if git("rev-parse", f"refs/tags/{spec.tag}^{{commit}}") != head:
        raise ValueError("release checkout does not match its Git tag")
    existing, latest = drafts_and_latest(spec, head)
    # The tag already exists. Pinning target_commitish to the build SHA triggers
    # a workflows-write check if main changed its workflows during the build.
    data = {"tag_name": spec.tag, "name": spec.title,
            "body": notes.read_text(encoding="utf-8") + f"\n<!-- pagalink-ci: {head} -->",
            "draft": True, "prerelease": bool(spec.plugin)}
    if existing and ({a["name"] for a in existing["assets"]} - {p.name for p in files}
                     or existing["body"] != data["body"] or existing["name"] != data["name"]):
        raise ValueError("draft has been edited externally, inspect before retrying")
    verify_remote_tag(spec.tag, head)
    draft = existing or api(API, "POST", data)
    path = f"{API}/{draft['id']}"
    subprocess.run(["gh", "release", "upload", spec.tag, "--repo", SLUG,
                    *(["--clobber"] if existing else []), *files], check=True)
    uploaded = api(path)
    if not uploaded["draft"] or uploaded["tag_name"] != spec.tag or len(uploaded["assets"]) != len(files):
        raise ValueError("unexpected GitHub draft")
    for asset in files:
        verify_asset(uploaded, asset)
    update = {"draft": False, "prerelease": bool(spec.plugin), "make_latest": "true" if latest else "false"}
    if uploaded.get("target_commitish") == head:
        # PATCH also checks the saved target on drafts created by older scripts.
        update["target_commitish"] = api(f"repos/{SLUG}")["default_branch"]
    verify_remote_tag(spec.tag, head)
    published = api(path, "PATCH", update)
    if published["draft"] or published["prerelease"] != bool(spec.plugin):
        raise ValueError("unexpected GitHub release state")
    for asset in files:
        verify_asset(published, asset)
    print(published["html_url"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["fetch-base", "build-plugin", "publish"])
    parser.add_argument("tag")
    parser.add_argument("--base", type=Path, default=ROOT / "dist/baseline")
    parser.add_argument("--out", type=Path, default=ROOT / "dist/plugin")
    parser.add_argument("--notes", type=Path)
    args = parser.parse_args()
    release = validate(args.tag)
    if args.action == "fetch-base":
        fetch_base(release, args.base.absolute())
    elif args.action == "build-plugin":
        # The desktop rejects executable paths containing "..". Resolve the
        # staging parents but leave the output itself for the symlink check.
        build_plugin(release, args.base.resolve(), args.out.parent.resolve() / args.out.name)
    else:
        if not args.notes:
            parser.error("publish requires --notes")
        publish(release, args.out, args.notes)
