"""Create portable ZIP records without user IDs, host metadata, or local timestamps."""
import csv
import json
import os
import stat
import zipfile
from pathlib import PurePosixPath
from plugins import PLUGINS

NOTICES = (
    "LICENSE", "THIRD_PARTY_NOTICES.md", "third_party/ec-compat/LICENSE",
    "third_party/ec-compat/PAGALINK.md", "third_party/ec-compat/NOTICE.md",
    "third_party/ec-compat/PROVENANCE.md", "third_party/ec-compat/THIRD_PARTY_NOTICES.md",
    "third_party/ec-compat/LICENSES/GPL-3.0-only.txt",
    "third_party/ec-compat/LICENSES/AGPL-3.0-only.txt",
    "third_party/ec-compat/LICENSES/BSD-3-Clause-GeiserX-tailscale-rs.txt",
    "third_party/libreatrust-core/LICENSE.txt", "third_party/libreatrust-core/PAGALINK.md",
    "third_party/tailscale-rs/LICENSE", "third_party/tailscale-rs/PAGALINK.md",
    "third_party/notices/README.md",
)
VENDOR_NOTICES = {
    "atrust": "third_party/libreatrust-core/",
    "easyconnect": "third_party/ec-compat/",
    "tailscale": "third_party/tailscale-rs/",
}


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


def expected_files(mac):
    resources = {"Resources/" + path for path in (*NOTICES, "licenses.zip", "dependencies.tsv")}
    if mac:
        return {"Contents/" + name for name in resources | {
            "Resources/PagaLink.icns", "_CodeSignature/CodeResources", "Info.plist",
            "MacOS/PagaLink", "MacOS/PagaLinkTunnel",
            *("MacOS/" + name for name in PLUGINS.values()),
        }}
    return resources | {"PagaLink.exe", *(name + ".exe" for name in PLUGINS.values())}


def validate_stage(root, mac, complete=True):
    """Reject even a known filename at an unexpected location, before copying."""
    allowed = expected_files(mac)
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
