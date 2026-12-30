"""Package only explicitly declared session targets, never glob target/."""
import argparse
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def targets():
    manifest = tomllib.loads((ROOT / "apps/session/Cargo.toml").read_text(encoding="utf-8"))
    result = {}
    for binary in manifest["bin"]:
        name = binary["name"]
        match = re.fullmatch(r"pagalink-session-([a-z0-9]+)", name)
        if not match or binary.get("required-features") != [match[1]] or match[1] in result:
            raise ValueError(f"unexpected session target {name}")
        result[match[1]] = name
    if set(manifest["features"]["default"]) != result.keys():
        raise ValueError("the default build must include all registered plugins")
    return result


PLUGINS = targets()


def stage(plugin, source, destination):
    name = PLUGINS[plugin] + (".exe" if sys.platform == "win32" else "")
    src, dst = source / name, destination / name
    reused = os.environ.get("PAGALINK_COMPONENTS")
    if reused and (Path(reused) / name).is_file():
        src = Path(reused) / name
    if src.is_symlink() or not src.is_file() or dst.is_symlink():
        raise ValueError(f"expected a regular plugin file for {plugin}")
    shutil.copyfile(src, dst)
    if sys.platform != "win32":
        dst.chmod(0o755)
    if sys.platform == "darwin" and src.parent == source:
        subprocess.run(["codesign", "--force", "--sign", "-", "--timestamp=none", dst], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    for plugin in PLUGINS:
        stage(plugin, args.source, args.destination)
