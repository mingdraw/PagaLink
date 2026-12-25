"""Build the application or just one plugin with anonymized compiler source paths."""
import argparse
import os
import subprocess
from pathlib import Path
from plugins import PLUGINS

parser = argparse.ArgumentParser()
parser.add_argument("--plugin", choices=sorted(PLUGINS.keys() - {"demo"}))
plugin = parser.parse_args().plugin

root = Path(__file__).resolve().parents[1]
env = os.environ.copy()
separator = "\x1f"
flags = env.get("CARGO_ENCODED_RUSTFLAGS", separator.join(env.get("RUSTFLAGS","").split()))
mappings = [(Path.home(), "/builder"), (Path(env.get("CARGO_HOME", Path.home()/".cargo")), "/cargo"), (root,"/PagaLink")]
args = [f"--remap-path-prefix={src}={label}" for src, label in mappings]
if os.name == "nt":
    args.extend(f"--remap-path-prefix={src.as_posix()}={label}" for src, label in mappings)
env["CARGO_ENCODED_RUSTFLAGS"] = separator.join(([flags] if flags else []) + args)
targets = ["-p", "pagalink-session"]
if plugin:
    targets.extend(["--no-default-features", "--features", plugin, "--bin", PLUGINS[plugin]])
else:
    targets.extend(["-p", "pagalink-desktop"])
subprocess.run(["cargo", "build", "--release", "--locked", "--quiet", *targets],
               cwd=root, env=env, check=True)
