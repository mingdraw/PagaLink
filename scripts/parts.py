"""Sparse desktop updates and single-plugin payloads share the same bounded gzip records."""
import csv
import gzip
import hashlib
import json
import re
import shutil
import tempfile
import zipfile
from pathlib import Path

from archives import (NETWORK_PROOF, NOTICES, VENDOR_NOTICES, expected_files, read_dependencies,
                      record, validate_stage)
from plugins import PLUGINS
from release_notes import TAG, numbers

MAX_INDEX = 1024 * 1024
MAX_PACK = 512 * MAX_INDEX


def digest(path):
    with path.open("rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def component_paths(target):
    prefix = "Contents/MacOS/" if target.mac else ""
    return {**{key: prefix + binary + target.suffix for key, binary in PLUGINS.items()},
            "network": prefix + ("PagaLinkTunnel" if target.mac else "pagalink-network-service" + target.suffix)}


def plugin_files(target, key):
    prefix = "Contents/Resources/" if target.mac else "Resources/"
    vendor = VENDOR_NOTICES.get(key)
    notices = [name for name in NOTICES if vendor and name.startswith(vendor)]
    return {component_paths(target)[key],
            *(prefix + name for name in ["dependencies.tsv", "licenses.zip", *notices])}


def plugin_notices(resources, key, destination):
    """Ship only this binary's ownership rows and license texts, including shared dependencies."""
    rows = [dict(row, components=key) for row in read_dependencies(resources)
            if key in row["components"].split(",")]
    if not rows:
        raise ValueError("missing plugin dependency inventory")
    with (destination / "dependencies.tsv").open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=rows[0].keys(), delimiter="\t", lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    wanted = {f"{r['name']}-{r['version']}": int(r["notice_files"]) for r in rows}
    with zipfile.ZipFile(resources / "licenses.zip") as src, \
            zipfile.ZipFile(destination / "licenses.zip", "x") as dst:
        for item in src.infolist():
            package = item.filename.partition("/")[0]
            if package in wanted:
                record(dst, item.filename, src.read(item))
                if item.filename != f"{package}/PACKAGE.txt":
                    wanted[package] -= 1
    if any(wanted.values()):
        raise ValueError("incomplete plugin license archive")


def write_assets(root, target, archive, inputs, sources=None, *, plugin=None):
    """Every file has a digest. Reused components point directly at their original member."""
    names = validate_stage(root, target)
    paths = component_paths(target)
    sources = sources or {}
    if plugin:
        names = plugin_files(target, plugin)
    if set(inputs) != ({paths[plugin]} if plugin else set(paths.values())) or sources.keys() - inputs.keys():
        raise ValueError("incomplete component inventory")
    blob = archive.with_name(archive.name + ".parts")
    entries = []
    expanded = 0
    with tempfile.TemporaryDirectory() as tmp, blob.open("xb") as out:
        if plugin:
            prefix = "Contents/Resources" if target.mac else "Resources"
            plugin_notices(root / prefix, plugin, Path(tmp))
        for name in sorted(names):
            path = root / name
            if plugin and name in (f"{prefix}/dependencies.tsv", f"{prefix}/licenses.zip"):
                path = Path(tmp) / path.name
            size = path.stat().st_size
            expanded += size
            if size == 0 or expanded > 1024**3:
                raise ValueError("invalid component size")
            item = dict(path=name, size=size, sha256=digest(path), offset=out.tell(),
                        **inputs.get(name, {}))
            if name in sources:
                if plugin or sources[name]["sha256"] != item["sha256"]:
                    raise ValueError("reused binary changed after verification")
                item["source"] = sources[name]["source"]
            else:
                with path.open("rb") as source, gzip.GzipFile(filename="", mode="wb", fileobj=out,
                                                             mtime=0, compresslevel=6) as compressed:
                    shutil.copyfileobj(source, compressed, length=MAX_INDEX)
            item["length"] = out.tell() - item["offset"]
            entries.append(item)
    # Cold builds still have a complete payload. Older desktop clients can
    # use their original incremental updater during the transition.
    index = dict(format=2 if plugin or sources else 1, archive=archive.name,
                 parts_sha256=digest(blob), files=entries)
    if plugin:
        index["plugin"] = plugin
    else:
        index["archive_sha256"] = digest(archive)
    raw = json.dumps(index, separators=(",", ":")).encode()
    if len(raw) > MAX_INDEX or not 0 < blob.stat().st_size <= MAX_PACK:
        raise ValueError("oversized incremental release")
    archive.with_name(archive.name + ".json").write_bytes(raw)
    print(f"{archive.name}: {len(entries) - len(sources)} packed, {len(sources)} reused, "
          f"{blob.stat().st_size} bytes")
    return index


def stable(tag):
    match = TAG.fullmatch(tag)
    return match and not match[1]


def valid_hash(value):
    return isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value)


def validate_source(source, spec, row):
    tag = source["tag"]
    base = source.get("base", tag)
    if (source.keys() - {"tag", "base", "offset", "length", "size"}
            or not stable(base) or numbers(base[1:]) >= numbers(spec.app)
            or ("base" in source and (row["component"] not in PLUGINS.keys() - {"demo"}
                                      or tag != f"plugin-{row['component']}-v{row['version']}"))
            or not 0 <= source["offset"] < source["offset"] + source["length"] <= source["size"] <= MAX_PACK):
        raise ValueError("invalid previous component source")


def validate_index(index, spec, target, size):
    if (index["format"] not in (1, 2) or index["archive"] != spec.asset(target)
            or spec.plugin and (index["format"] != 2 or "archive_sha256" in index)
            or index.get("plugin") != spec.plugin or not 0 < size <= MAX_PACK
            or not valid_hash(index["parts_sha256"])):
        raise ValueError("wrong component release")
    paths = {name: key for key, name in component_paths(target).items()}
    expected = plugin_files(target, spec.plugin) if spec.plugin else expected_files(target)
    if not spec.plugin and not target.mac and any(e["path"] == NETWORK_PROOF for e in index["files"]):
        expected.add(NETWORK_PROOF)
    offset = expanded = 0
    for item in index["files"]:
        name = item["path"]
        key = paths.get(name)
        if (name not in expected or item["offset"] != offset or item["length"] < 0
                or item["size"] <= 0 or not valid_hash(item["sha256"])
                or item.get("component") != key):
            raise ValueError("invalid component record")
        expected.remove(name)
        if key and (not valid_hash(item["inputs"]) or not stable("v" + item["version"])
                    or spec.plugin and item["version"] != spec.version):
            raise ValueError("invalid component identity")
        if not item["length"]:
            if index["format"] != 2 or not key or spec.plugin or "source" not in item:
                raise ValueError("missing component payload")
            validate_source(item["source"], spec, item)
        elif "source" in item:
            raise ValueError("unexpected previous component source")
        offset += item["length"]
        expanded += item["size"]
    if offset != size or expanded > 1024**3 or expected:
        raise ValueError("incomplete component release")


def verify_assets(folder, spec, target):
    name = spec.asset(target)
    manifest = folder / (name + ".json")
    blob = folder / (name + ".parts")
    required = [manifest, blob] if spec.plugin else [manifest, blob, folder / name]
    if (not all(p.is_file() and not p.is_symlink() for p in required)
            or manifest.stat().st_size > MAX_INDEX):
        raise ValueError("incomplete incremental assets")
    index = json.loads(manifest.read_bytes())
    validate_index(index, spec, target, blob.stat().st_size)
    if (index["parts_sha256"] != digest(blob)
            or not spec.plugin and index["archive_sha256"] != digest(folder / name)):
        raise ValueError("incremental assets do not match release")
    return index


def extract_member(blob, item, path):
    """Bound decompression even for an invalid or unexpectedly concatenated member."""
    import zlib
    decoder = zlib.decompressobj(wbits=31)
    with blob.open("rb") as source, path.open("xb") as dest:
        source.seek(item["offset"])
        remaining = item["length"]
        while remaining:
            data = source.read(min(64 * 1024, remaining))
            if not data:
                raise ValueError("truncated plugin payload")
            remaining -= len(data)
            while data:
                dest.write(decoder.decompress(data, MAX_INDEX))
                if dest.tell() > item["size"] or decoder.unused_data:
                    raise ValueError("invalid plugin payload length")
                data = decoder.unconsumed_tail
        if not decoder.eof or dest.tell() != item["size"]:
            raise ValueError("incomplete plugin payload")
    if digest(path) != item["sha256"]:
        raise ValueError("plugin payload digest mismatch")
