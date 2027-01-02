"""Build one adapter from this checkout and verify a fresh copy of a local package."""
import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from archives import read_dependencies, validate_stage
from notices import shipping_packages, update_notices
from plugins import PLUGINS, ROOT, stage
from targets import native


def verify_update(base, updated, plugin):
    def inventory(resources):
        return {(r["name"], r["version"]): set(r["components"].split(","))
                for r in read_dependencies(resources)}

    expected = {key: owners - {plugin} for key, owners in inventory(base).items()
                if owners != {plugin}}
    _, _, fresh = shipping_packages(plugin=plugin, offline=True)
    for key, owners in fresh.items():
        expected.setdefault(key, set()).update(owners)
    if inventory(updated) != expected:
        raise ValueError("component inventory differs from base and selected plugin")


def move_verified_app(app, destination):
    # On Windows the handshake processes may briefly keep an executable open.
    # Retry only the final rename, never a failed package check or a copy.
    for delay in (0.1, 0.25, 0.5, 1, 2, 4, None):
        try:
            app.rename(destination)
            return
        except OSError as error:
            if (getattr(error, "winerror", None) not in (5, 32, 33) or delay is None
                    or destination.exists() or destination.is_symlink()):
                raise
            print(f"Retrying verified app rename after WinError {error.winerror} in {delay}s", flush=True)
            time.sleep(delay)


def update(plugin, base, output, *, release_base=False):
    target = native()
    mac = target.mac
    name = target.root
    source = base / name
    validate_stage(source, target)
    if output.exists() or output.is_symlink() or output.resolve().is_relative_to(source.resolve()):
        raise ValueError("choose an unused output folder outside the source application")
    if mac:
        subprocess.run(["codesign", "--verify", "--deep", "--strict", source], check=True)
        signature = subprocess.run(["codesign", "-dv", source], capture_output=True, check=True)
        if b"Signature=adhoc" not in signature.stderr.splitlines():
            raise ValueError("only local ad-hoc builds can be re-signed by this script")

    subprocess.run([sys.executable, "scripts/build-release.py", "--plugin", plugin],
                   cwd=ROOT, check=True)
    release = target.release_dir()
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".pagalink-", dir=output.parent) as tmp:
        pending = Path(tmp) / "pending"
        app = pending / name
        shutil.copytree(source, app, symlinks=True)
        validate_stage(app, target)
        contents = app / "Contents" if mac else app
        stage(plugin, release, contents / "MacOS" if mac else app)
        original = source / "Contents" if mac else source
        baseline = original / "Resources" if release_base else None
        update_notices(contents / "Resources", plugin, baseline=baseline)
        verify_update(original / "Resources", contents / "Resources", plugin)
        if mac:
            subprocess.run(["codesign", "--force", "--sign", "-", "--options", "runtime",
                            "--timestamp=none", app], check=True)
        # Exercise the original desktop's actual handshake with the new plugin,
        # including the wire version. Never publish a partial update.
        subprocess.run([sys.executable, "scripts/verify-package.py", "--app-only",
                        "--stage-dir", pending,
                        *(["--plugin-base", plugin, base] if release_base else [])], cwd=ROOT, check=True)
        output.mkdir()
        move_verified_app(app, output / name)
    print(output / name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plugin", choices=sorted(PLUGINS.keys() - {"demo"}))
    parser.add_argument("--from-dir", required=True, type=Path, help="trusted local staging folder")
    parser.add_argument("--out-dir", required=True, type=Path, help="new, unused staging folder")
    parser.add_argument("--release-base", action="store_true",
                        help="compare other vendors' notices with the verified release from fetch-base")
    args = parser.parse_args()
    update(args.plugin, args.from_dir.absolute(), args.out_dir.absolute(), release_base=args.release_base)
