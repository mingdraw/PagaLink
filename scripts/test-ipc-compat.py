"""Exercise real, trusted desktop and plugin builds in disposable directories."""
import argparse
import filecmp
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from archives import validate_stage
from plugins import PLUGINS

MAC = sys.platform == "darwin"
APP = "PagaLink.app" if MAC else "PagaLink-Windows-x64"
PRODUCTION = PLUGINS.keys() - {"demo"}


def binaries(app):
    return app / "Contents/MacOS" if MAC else app


def check_bundle(app):
    validate_stage(app, MAC)
    if MAC:
        subprocess.run(["codesign", "--verify", "--deep", "--strict", app], check=True)
        details = subprocess.run(["codesign", "-dv", app], capture_output=True, check=True)
        if b"Signature=adhoc" not in details.stderr.splitlines():
            raise ValueError("only use local ad-hoc test builds")


def inspect(app, smoke=False, reject_last=False):
    check_bundle(app)
    binary = binaries(app) / ("PagaLink" if MAC else "PagaLink.exe")
    probe = subprocess.run([binary, "--check-plugins"], capture_output=True, text=True, timeout=30)
    if reject_last:
        if probe.returncode != 1 or "PagaLink" not in probe.stderr:
            raise ValueError("incompatible plugin did not fail the compatibility check cleanly")
    else:
        probe.check_returncode()
    records = {}
    for line in probe.stdout.splitlines():
        key, version, label, number = line.split()
        if key in records or label != "IPC":
            raise ValueError("unexpected plugin check output")
        records[key] = (version, int(number))
    if not reject_last and records.keys() != PRODUCTION:
        raise ValueError("missing plugin handshake")
    if smoke:
        subprocess.run([binary, "--smoke"], check=True, timeout=30,
                       env=dict(os.environ, PAGALINK_ACCEPTANCE="1"))
    return records


def exercise(host, donor, replace, expected, smoke=False, reject_last=False):
    # Never run or stage an update in either source bundle. This temporary
    # test deliberately mixes components and is not a distribution package.
    with tempfile.TemporaryDirectory(prefix="PagaLink IPC ") as temp:
        app = Path(temp) / APP
        shutil.copytree(host, app, symlinks=True)
        validate_stage(app, MAC)
        for key in replace:
            name = PLUGINS[key] + ("" if MAC else ".exe")
            shutil.copyfile(binaries(donor) / name, binaries(app) / name)
        if MAC:
            subprocess.run(["codesign", "--force", "--sign", "-", "--options", "runtime",
                            "--timestamp=none", app], check=True)
        # Different runtime builds can report exactly the same adapter
        # version. Verify the actual files as well as the negotiated result.
        for key, name in PLUGINS.items():
            name += "" if MAC else ".exe"
            source = donor if key in replace else host
            if not filecmp.cmp(binaries(source) / name, binaries(app) / name, shallow=False):
                raise ValueError(f"wrong binary staged for {key}")
        actual = inspect(app, smoke, reject_last)
        if actual != expected:
            raise ValueError(f"unexpected plugin versions or negotiated IPC: {actual}")
        print(f"{host.parent.name} host + {donor.parent.name} {sorted(replace)}: "
              + ", ".join(f"{k} IPC {v[1]}" for k, v in sorted(actual.items()))
              + ("; incompatible plugin rejected" if reject_last else ""), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True, help="trusted IPC 20 staging folder")
    parser.add_argument("--current", type=Path, required=True, help="trusted negotiation-aware staging folder")
    parser.add_argument("--incompatible", type=Path, help="optional trusted IPC 19 staging folder")
    parser.add_argument("--smoke", action="store_true", help="also run both cross-build demo sessions")
    args = parser.parse_args()
    if not MAC and sys.platform != "win32":
        parser.error("run on the package target OS")
    old, new = (p.absolute() / APP for p in (args.baseline, args.current))
    before, after = inspect(old), inspect(new)
    if any(ipc != 20 for _, ipc in before.values()) or any(ipc < 21 for _, ipc in after.values()):
        raise ValueError("requires an IPC 20 baseline and current plugins with IPC 21 or later")
    exercise(old, new, PLUGINS, {k: (v, 20) for k, (v, _) in after.items()}, args.smoke)
    exercise(new, old, PLUGINS, before, args.smoke)
    exercise(old, new, ["forticlient"], {**before, "forticlient": (after["forticlient"][0], 20)})
    exercise(new, old, ["anyconnect"], {**after, "anyconnect": before["anyconnect"]})
    if args.incompatible:
        older = args.incompatible.absolute() / APP
        unsupported = inspect(older)
        if any(ipc != 19 for _, ipc in unsupported.values()):
            raise ValueError("negative control requires an IPC 19 build")
        # The CLI stops on the first error. Replace only its last plugin so
        # the other five must still complete all handshakes successfully.
        for host, donor, records in [(new, older, after), (older, new, unsupported)]:
            last = next(reversed(records))
            expected = {k: v for k, v in records.items() if k != last}
            exercise(host, donor, [last], expected, reject_last=True)


if __name__ == "__main__":
    main()
