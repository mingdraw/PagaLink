"""Collect target-specific third-party declarations without leaking local paths."""
import csv
import json
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from archives import NOTICES, RESOURCES, VENDOR_NOTICES, place, read_dependencies, record
from plugins import PLUGINS
import mihomo

ROOT = Path(__file__).resolve().parents[1]
EXTRA = ROOT / "third_party/notices"
TAILSCALE_PATCHES = {
    "geiserx_ts_derp": "ts_derp",
    "geiserx_ts_netcheck": "ts_netcheck",
    "geiserx_ts_netns": "ts_netns",
    "geiserx_ts_tls_util": "ts_tls_util",
}


def supplement(pkg, packages):
    """Keep known upstream notices with crates that omit the repository root."""
    name = pkg["name"]
    if name == "libreatrust-core":
        return [ROOT / "LICENSE"]
    if name == "taffy" and pkg["version"] == "0.16.1":
        return [EXTRA / "taffy-MIT.txt"]
    if name == "harfrust" and pkg["version"] == "0.5.2":
        return [EXTRA / "harfrust-MIT.txt"]
    if name in {"zed-xim-ctext", "zed-xim-parser"} and pkg["version"] == "0.3.0":
        return [Path(packages["zed-xim", pkg["version"]]["manifest_path"]).parent / "LICENSE"]
    if name == "seahash" and pkg["version"] == "4.1.0":
        return [EXTRA / "MIT-template.txt"]
    if ((name, pkg["version"]) in {("noise-protocol", "0.2.1"), ("noise-rust-crypto", "0.6.2")}
            and pkg["repository"] == "https://github.com/sopium/noise-rust"
            and pkg["license"] == "Unlicense"):
        return [EXTRA / "noise-rust-Unlicense.txt"]
    if name in {"rust-i18n-support", "rust-i18n-macro"}:
        parent = packages["rust-i18n", pkg["version"]]
        return [Path(parent["manifest_path"]).parent / "LICENSE"]
    if (pkg["repository"] == "https://github.com/GeiserX/tailscale-rs" and
            pkg["version"] == "0.70.0" and pkg["license"] == "BSD-3-Clause"):
        return [ROOT / "third_party/tailscale-rs/LICENSE"]
    if name.startswith("geiserx_ts_netstack_smoltcp") and pkg["version"] in {"0.43.0", "0.43.3"}:
        return [ROOT / "third_party/ec-compat/LICENSES/BSD-3-Clause-GeiserX-tailscale-rs.txt"]
    if pkg["repository"] == "https://github.com/madsmtm/objc2" and pkg["license"] == "MIT":
        return [EXTRA / "objc2-MIT.txt", EXTRA / "objc2-current.md"]
    if pkg["license"] in {"MIT OR Apache-2.0", "Apache-2.0 OR MIT", "MIT/Apache-2.0", "Apache-2.0",
                          "Zlib OR Apache-2.0 OR MIT"}:
        return [EXTRA / "Apache-2.0.txt"]
    raise ValueError(f"missing license file for {name} {pkg['version']}, review before packaging")


def output(*args):
    return subprocess.check_output(args, cwd=ROOT, encoding="utf-8")


def dependencies(host, *targets):
    tree = output("cargo", "tree", "--locked", "--offline", "--target", host, *targets,
                  "--edges", "normal,build", "--prefix", "none", "--format", "{p}")
    return set(re.findall(r"^(\S+) v(\S+)", tree, flags=re.MULTILINE))


def ownership(host, plugin):
    groups = {}
    for key in ([plugin] if plugin else PLUGINS):
        packages = dependencies(host, "-p", "pagalink-session", "--no-default-features",
                                "--features", key)
        for package in packages:
            groups.setdefault(package, set()).add(key)
    if not plugin:
        for package in dependencies(host, "-p", "pagalink-desktop"):
            groups.setdefault(package, set()).add("desktop")
        if "-windows-" in host or "-linux-" in host:
            for package in dependencies(host, "-p", "pagalink-network-service"):
                groups.setdefault(package, set()).add("desktop")
        # Features may unify only in a full build. Retain those notices with the host.
        for package in dependencies(host, "-p", "pagalink-session", "-p", "pagalink-desktop"):
            groups.setdefault(package, {"desktop"})
    return groups


def shipping_packages(host=None, plugin=None, offline=False):
    host = host or next(s.split(": ")[1] for s in output("rustc", "-vV").splitlines()
                        if s.startswith("host: "))
    graph = json.loads(output("cargo", "metadata", "--format-version", "1",
                              "--locked", "--filter-platform", host, *(["--offline"] if offline else [])))
    owners = ownership(host, plugin)
    packages = {(p["name"], p["version"]): p for p in graph["packages"]}
    missing = owners.keys() - packages.keys()
    if missing:
        raise ValueError(f"missing metadata for {sorted(missing)}")
    shipping = {key: value for key, value in owners.items()
                if packages[key]["source"] or key[0] in {"libreatrust-core", "netstack-smoltcp", "hyper-util", *TAILSCALE_PATCHES}}
    if plugin in (None, "mihomo"):
        for key, pkg in mihomo.packages(host).items():
            if key in packages:
                raise ValueError(f"Go module conflicts with Cargo package {key}")
            packages[key] = pkg
            shipping[key] = {"mihomo"}
    return host, packages, shipping


def collect(dst, host=None, plugin=None):
    host, packages, owners = shipping_packages(host, plugin)
    dst.mkdir(exist_ok=True, parents=True)
    for name in (NOTICES if plugin else NOTICES + RESOURCES):
        (dst / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, dst / name)
    rows = ["name\tversion\tlicense\trepository\tnotice_files\tcomponents"]
    with zipfile.ZipFile(dst / "licenses.zip", "w", zipfile.ZIP_DEFLATED, strict_timestamps=False) as z:
        for name, version in sorted(owners):
            pkg = packages[name, version]
            base = Path(pkg["manifest_path"]).parent
            roots = [] if "go_notices" in pkg else [base]
            license_text = pkg["license"]
            if name == "libreatrust-core":
                if base.parent.name == "crates":
                    roots.append(base.parents[1])
                license_text = "AGPL-3.0-only (upstream LICENSE.txt)"
            paths = set(pkg.get("go_notices", ()))
            for folder in roots:
                for p in folder.iterdir():
                    if p.name.upper().startswith(("LICENSE", "COPYING", "NOTICE", "COPYRIGHT",
                                                  "LICENCE", "THIRD_PARTY", "UNLICENSE")):
                        if p.is_dir() and not p.is_symlink():
                            paths.update(p.rglob("*"))
                        else:
                            paths.add(p)
            if pkg.get("license_file"):
                paths.add(base / pkg["license_file"])
            # Older updaters require an exact application file list. Keep the
            # local TCP stack's change log alongside its licenses in licenses.zip.
            if name in {"netstack-smoltcp", "hyper-util"}:
                paths.add(base / "PAGALINK.md")
            supplemented = not any(p.is_file() and not p.is_symlink() for p in paths)
            if supplemented:
                paths.update(supplement(pkg, packages))
            count = 0
            for p in sorted(paths):
                if not p.is_file() or p.is_symlink():
                    continue
                suffix = p.relative_to(base) if p.is_relative_to(base) else Path("upstream") / p.name
                if ".." in suffix.parts:
                    suffix = Path("upstream") / p.name
                place(z, p, f"{name}-{version}/{suffix.as_posix()}")
                count += 1
            url = pkg["repository"] or f"https://crates.io/crates/{name}/{version}"
            if name == "libreatrust-core":
                url = "https://github.com/jsjtsty/libreatrust/tree/9719ec7622b8eefb39a89795cc93a79ebde525e1"
            if name == "hyper-util":
                if base != ROOT / "third_party/hyper-util":
                    raise ValueError("expected PagaLink's per-connection socket setup patch")
                url = f"https://crates.io/crates/hyper-util/{version}"
            if name == "netstack-smoltcp":
                if base != ROOT / "third_party/netstack-smoltcp":
                    raise ValueError("expected the PagaLink patch for the local TCP stack")
                url = "https://github.com/cavivie/netstack-smoltcp/tree/0dd8eac384b3751b651c34eed5a6d74f14e26cea"
            if name in TAILSCALE_PATCHES:
                part = TAILSCALE_PATCHES[name]
                if base != ROOT / "third_party/tailscale-rs" / part:
                    raise ValueError(f"Tailscale requires PagaLink's scoped {part} implementation")
                url = f"https://github.com/GeiserX/tailscale-rs/tree/8bfc64fb5aef18f6ca41de2d7dbad0c32e5940cb/{part}"
            if count == 0 or not license_text and not pkg.get("license_file"):
                raise ValueError(f"missing notice for {name}-{version}")
            if supplemented:
                authors = "\n".join(pkg["authors"]) or "Not listed"
                record(z, f"{name}-{version}/PACKAGE.txt",
                           f"{name} {version}\n{license_text}\n{url}\nAuthors from Cargo.toml\n"
                           f"{authors}\nSee third_party/notices/README.md for provenance.\n")
            components = ",".join(sorted(owners[name, version]))
            rows.append(f"{name}\t{version}\t{license_text or 'review'}\t{url}\t{count}\t{components}")
    (dst / "dependencies.tsv").write_text("\n".join(rows) + "\n", encoding="utf-8")
    print(f"{len(rows) - 1} dependency records for {host}")


def notice_reference(name, plugin=None, baseline=None):
    """Unchanged plugins keep the notices shipped with their verified desktop."""
    if plugin is not None and baseline is not None and any(
            owner != plugin and name.startswith(prefix) for owner, prefix in VENDOR_NOTICES.items()):
        return baseline / name
    return ROOT / name


def update_notices(dst, plugin, *, baseline=None):
    """Keep the exact dependency inventory of every unchanged executable."""
    base = read_dependencies(dst)
    unchanged = tuple(prefix for owner, prefix in VENDOR_NOTICES.items() if owner != plugin)
    for name in NOTICES:
        if name.startswith(unchanged) and (dst / name).read_bytes() != notice_reference(
                name, plugin, baseline).read_bytes():
            raise ValueError(f"unrelated vendor notice changed: {name}, use a matching checkout")
    with tempfile.TemporaryDirectory() as tmp:
        new = Path(tmp)
        collect(new, plugin=plugin)
        rows = {}
        with zipfile.ZipFile(new / "merged.zip", "w") as merged:
            for origin, entries in [(dst, base), (new, read_dependencies(new))]:
                with zipfile.ZipFile(origin / "licenses.zip") as src:
                    members = {}
                    for item in src.infolist():
                        members.setdefault(item.filename.split("/")[0], []).append(item)
                    for entry in entries:
                        owners = set(entry["components"].split(","))
                        if origin == dst:
                            owners.discard(plugin)
                        elif owners != {plugin}:
                            raise ValueError("unexpected dependencies in single-plugin build")
                        if not owners:
                            continue
                        key = entry["name"], entry["version"]
                        if key in rows:
                            if any(entry[k] != rows[key][k] for k in ("license", "repository", "notice_files")):
                                raise ValueError(f"conflicting declarations for shared dependency {key}")
                            owners.update(rows[key]["components"].split(","))
                        else:
                            for item in members["-".join(key)]:
                                record(merged, item.filename, src.read(item))
                            rows[key] = entry
                        rows[key]["components"] = ",".join(sorted(owners))
        shutil.copyfile(new / "merged.zip", dst / "licenses.zip")
        with (dst / "dependencies.tsv").open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=next(iter(rows.values())).keys(),
                                    delimiter="\t", lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows[k] for k in sorted(rows))
        for name in NOTICES:
            if not name.startswith(unchanged):
                shutil.copyfile(new / name, dst / name)


if __name__ == "__main__":
    collect(Path(sys.argv[1]), *sys.argv[2:])
