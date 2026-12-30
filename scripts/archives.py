"""Create portable ZIP records without user IDs, host metadata, or local timestamps."""
import csv
import json
import os
import re
import stat
import zipfile
from pathlib import PurePosixPath
from plugins import PLUGINS, ROOT

NOTICES = tuple((ROOT / "packaging/notices.txt").read_text(encoding="utf-8").splitlines())
VENDOR_NOTICES = {
    "atrust": "third_party/libreatrust-core/",
    "easyconnect": "third_party/ec-compat/",
    "tailscale": "third_party/tailscale-rs/",
}


def resource_list(root):
    """Read desktop-owned data only. Never resolve an arbitrary build input outside the tree."""
    names = []
    seen = {name.casefold() for name in (*NOTICES, "licenses.zip", "dependencies.tsv",
                                       "PagaLink.icns", "PagaLink.png")}
    for line in (root / "packaging/resources.txt").read_text(encoding="utf-8").splitlines():
        name = line.strip()
        if not name or name.startswith("#"):
            continue
        path = root / name
        parts = name.split("/")
        notice = path.name in {"LICENSE", "COPYING", "NOTICE", "COPYRIGHT"} or (
            path.name.startswith("LICENSE-") and "." not in path.name)
        if (not name.startswith(("packaging/assets/", "third_party/", "docs/"))
                or len(parts) > 10 or len(name.encode()) > 200 or len(names) >= 512
                or (not notice and path.suffix.lower() not in {
                    ".txt", ".md", ".json", ".csv", ".tsv", ".png", ".jpg", ".jpeg",
                    ".webp", ".gif", ".ico", ".icns", ".ttf", ".otf"})
                or any(not part or part.startswith(".") or part.endswith(".")
                       or re.fullmatch(r"CON|PRN|AUX|NUL|(?:COM|LPT)[0-9¹²³]", part.split(".")[0], re.I)
                       or any(not c.isalnum() and c not in "._-" for c in part) for part in parts)
                or name.casefold() in seen or path.resolve() != path or not path.is_file()
                or not 0 < path.stat().st_size <= 64 * 1024**2 or path.stat().st_nlink != 1
                or (os.name != "nt" and path.stat().st_mode & 0o111)):
            raise ValueError(f"invalid desktop resource: {name}")
        names.append(name)
        seen.add(name.casefold())
    return tuple(names)


RESOURCES = resource_list(ROOT)
LINUX_SERVICE = ("pagalink-network.service", "app.pagalink.network.policy")
NETWORK_PROOF = "Resources/packaging/assets/network-release.json"


def read_dependencies(resources):
    with (resources / "dependencies.tsv").open(encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh, delimiter="\t")
        if "components" not in (reader.fieldnames or []):
            raise ValueError("package lacks component ownership, create a fresh full build first")
        rows = list(reader)
    known = {"desktop", *PLUGINS}
    seen = set()
    for row in rows:
        key = row["name"], row["version"]
        if key in seen or not set((row["components"] or "").split(",")) <= known:
            raise ValueError(f"invalid dependency or component ownership for {key}")
        seen.add(key)
    if not rows:
        raise ValueError("empty dependency inventory")
    return rows


def record(z, name, data, executable=False):
    entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    entry.create_system = 3
    entry.external_attr = (stat.S_IFREG | (0o755 if executable else 0o644)) << 16
    z.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=5)


def place(z, path, name):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected a regular file: {name}")
    executable = path.suffix == ".sh" or (os.name != "nt" and bool(path.stat().st_mode & 0o111))
    record(z, name, path.read_bytes(), executable)


def dependency_manifest(data):
    manifest = json.loads(data)
    files = manifest["files"]
    if "Cargo.toml" not in files or ".cargo-checksum.json" in files:
        raise ValueError("invalid Cargo directory source manifest")
    for name in files:
        path = PurePosixPath(name)
        if (not path.parts or path.is_absolute() or ".." in path.parts or path.as_posix() != name
                or "\\" in name or ":" in name):
            raise ValueError("invalid Cargo dependency path")
    return manifest["package"], files


def expected_files(target):
    resources = {"Resources/" + path for path in (*NOTICES, *RESOURCES, "licenses.zip", "dependencies.tsv")}
    if target.mac:
        resources = {"Contents/" + name for name in resources | {
            "Resources/PagaLink.icns", "_CodeSignature/CodeResources", "Info.plist"}}
    elif target.os == "linux":
        resources.add("Resources/PagaLink.png")
        resources.update("Resources/" + name for name in LINUX_SERVICE)
    return resources | target.executables


def validate_stage(root, target, complete=True):
    """Reject even a known filename at an unexpected location, before copying."""
    allowed = expected_files(target)
    if not target.mac and (root / NETWORK_PROOF).exists():
        proof = root / NETWORK_PROOF
        if (not proof.is_file() or not 0 < proof.stat().st_size <= 128 * 1024
                or proof.stat().st_nlink != 1 or (os.name != "nt" and proof.stat().st_mode & 0o111)):
            raise ValueError("invalid network release attestation")
        allowed.add(NETWORK_PROOF)
    if root.is_symlink() or root.parent.is_symlink():
        raise ValueError("untrusted staging directory")
    found = set()
    for path in root.rglob("*"):
        name = path.relative_to(root).as_posix()
        if path.is_symlink():
            raise ValueError(f"unexpected symlink at {name}")
        if path.is_dir() and any(p.startswith(name + "/") for p in allowed):
            continue
        if not path.is_file() or name not in allowed:
            raise ValueError(f"unexpected file in staging directory: {name}")
        found.add(name)
    if complete and found != allowed:
        raise ValueError(f"missing package files: {sorted(allowed-found)}")
    if complete:
        for name in target.executables:
            target.verify_binary(root / name)
    return found
