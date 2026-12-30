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
targets = ["-p", "pagalink-session"]
if os.name == "nt":
    args.extend(f"--remap-path-prefix={src.as_posix()}={label}" for src, label in mappings)
    if not plugin:
        configure_aws_lc(env, mappings, native().arch)
    # Keep the portable desktop and independently built plugins self-contained.
    # An explicit target keeps the static runtime flag off host proc macros.
    targets.extend(["--target", native().msvc])
    args.append("-Ctarget-feature=+crt-static")
env["CARGO_ENCODED_RUSTFLAGS"] = separator.join(([flags] if flags else []) + args)
if plugin:
    targets.extend(["--no-default-features", "--features", plugin, "--bin", PLUGINS[plugin]])
else:
    targets.extend(["-p", "pagalink-desktop"])
subprocess.run(["cargo", "build", "--release", "--locked", "--quiet", *targets],
               cwd=root, env=env, check=True)
if not plugin and not native().mac:
    # Do not unify the service's features with those of the desktop client.
    target = ["--target", native().msvc] if os.name == "nt" else []
    subprocess.run(["cargo", "build", "--release", "--locked", "--quiet",
                    "-p", "pagalink-network-service", *target], cwd=root, env=env, check=True)
