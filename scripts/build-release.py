"""Build the application or just one plugin with anonymized compiler source paths."""
import argparse
import os
import subprocess
from pathlib import Path
from build_paths import configure_aws_lc
from plugins import PLUGINS
from targets import native

parser = argparse.ArgumentParser()
parser.add_argument("--plugin", choices=sorted(PLUGINS.keys() - {"demo"}))
plugin = parser.parse_args().plugin

root = Path(__file__).resolve().parents[1]
env = os.environ.copy()
separator = "\x1f"
flags = env.get("CARGO_ENCODED_RUSTFLAGS", separator.join(env.get("RUSTFLAGS","").split()))
mappings = [(Path.home(), "/builder"), (Path(env.get("CARGO_HOME", Path.home()/".cargo")), "/cargo"), (root,"/PagaLink")]
args = [f"--remap-path-prefix={src}={label}" for src, label in mappings]
targets = []
if os.name == "nt":
    args.extend(f"--remap-path-prefix={src.as_posix()}={label}" for src, label in mappings)
    if not plugin:
        configure_aws_lc(env, mappings, native().arch)
    # Keep the portable desktop and independently built plugins self-contained.
    # An explicit target keeps the static runtime flag off host proc macros.
    targets.extend(["--target", native().msvc])
    args.append("-Ctarget-feature=+crt-static")
env["CARGO_ENCODED_RUSTFLAGS"] = separator.join(([flags] if flags else []) + args)
def build(*packages):
    subprocess.run(["cargo", "build", "--release", "--locked", "--quiet", *targets, *packages],
                   cwd=root, env=env, check=True)


def session(key):
    build("-p", "pagalink-session", "--no-default-features", "--features", key,
          "--bin", PLUGINS[key])


if plugin:
    session(plugin)
else:
    cache = env.get("PAGALINK_COMPONENTS")
    if cache:
        # A fresh directory is created only by the verified baseline step.
        import json
        reused = set(json.loads((Path(cache) / "reused.json").read_bytes()))
        build("-p", "pagalink-desktop")
        for key in PLUGINS:
            if key not in reused:
                session(key)
    else:
        reused = set()
        build("-p", "pagalink-desktop", "-p", "pagalink-session")
    if not native().mac and "network" not in reused:
        build("-p", "pagalink-network-service")
