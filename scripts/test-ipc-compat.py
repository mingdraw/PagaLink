"""Exercise real, trusted desktop and plugin builds in disposable directories."""
import argparse
import filecmp
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from unittest.mock import patch

from archives import validate_stage
from plugins import PLUGINS
from targets import native

TARGET = native()
MAC = TARGET.mac
APP = TARGET.root
PRODUCTION = PLUGINS.keys() - {"demo"}
LEGACY = {key: name for key, name in PLUGINS.items() if key != "mihomo"}


def binaries(app):
    return app / "Contents/MacOS" if MAC else app


def check_bundle(app, legacy):
    # Only this test uses the fixed pre-Mihomo inventory. Production staging
    # must always require all current binaries and reject unexpected files.
    with patch.dict(PLUGINS, LEGACY if legacy else PLUGINS.copy(), clear=True):
        validate_stage(app, TARGET)
    if MAC:
        subprocess.run(["codesign", "--verify", "--deep", "--strict", app], check=True)
        details = subprocess.run(["codesign", "-dv", app], capture_output=True, check=True)
        if b"Signature=adhoc" not in details.stderr.splitlines():
            raise ValueError("only use local ad-hoc test builds")


def inspect(app, smoke=False, reject_last=False, legacy=False):
    check_bundle(app, legacy)
    binary = app / TARGET.executable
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
    if not reject_last and records.keys() != (LEGACY.keys() - {"demo"} if legacy else PRODUCTION):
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
        legacy = not (binaries(host) / (PLUGINS["mihomo"] + TARGET.suffix)).is_file()
        check_bundle(app, legacy)
        for key in replace:
            name = PLUGINS[key] + TARGET.suffix
            shutil.copyfile(binaries(donor) / name, binaries(app) / name)
        if MAC:
            subprocess.run(["codesign", "--force", "--sign", "-", "--options", "runtime",
                            "--timestamp=none", app], check=True)
        # Different runtime builds can report exactly the same adapter
        # version. Verify the actual files as well as the negotiated result.
        for key, name in (LEGACY if legacy else PLUGINS).items():
            name += TARGET.suffix
            source = donor if key in replace else host
            if not filecmp.cmp(binaries(source) / name, binaries(app) / name, shallow=False):
                raise ValueError(f"wrong binary staged for {key}")
        actual = inspect(app, smoke, reject_last, legacy)
        if actual != expected:
            raise ValueError(f"unexpected plugin versions or negotiated IPC: {actual}")
        print(f"{host.parent.name} host + {donor.parent.name} {sorted(replace)}: "
              + ", ".join(f"{k} IPC {v[1]}" for k, v in sorted(actual.items()))
              + ("; incompatible plugin rejected" if reject_last else ""), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True,
                        help="trusted IPC 20 staging folder or a previous build with Mihomo")
    parser.add_argument("--current", type=Path, required=True, help="trusted negotiation-aware staging folder")
    parser.add_argument("--incompatible", type=Path, help="optional trusted IPC 19 staging folder")
    parser.add_argument("--smoke", action="store_true", help="also run both cross-build demo sessions")
    args = parser.parse_args()
    old, new = (p.absolute() / APP for p in (args.baseline, args.current))
    if (binaries(old) / (PLUGINS["mihomo"] + TARGET.suffix)).is_file():
        if args.incompatible:
            parser.error("--incompatible is only supported with the IPC 20 baseline")
        before, after = inspect(old), inspect(new)
        if not 25 <= before["mihomo"][1] < after["mihomo"][1]:
            raise ValueError("expected an earlier negotiated Mihomo IPC version")
        for key in sorted(PRODUCTION):
            old_version, old_ipc = before[key]
            new_version, new_ipc = after[key]
            negotiated = min(old_ipc, new_ipc)
            exercise(old, new, [key], {**before, key: (new_version, negotiated)}, args.smoke)
            exercise(new, old, [key], {**after, key: (old_version, negotiated)}, args.smoke)
        return
    before, after = inspect(old, legacy=True), inspect(new)
    if any(ipc != 20 for _, ipc in before.values()) or any(ipc < 21 for _, ipc in after.values()):
        raise ValueError("requires an IPC 20 baseline and current plugins with IPC 21 or later")
    exercise(old, new, LEGACY, {k: (after[k][0], 20) for k in before}, args.smoke)
    exercise(new, old, LEGACY, {**after, **before}, args.smoke)
    exercise(old, new, ["forticlient"], {**before, "forticlient": (after["forticlient"][0], 20)})
    exercise(new, old, ["anyconnect"], {**after, "anyconnect": before["anyconnect"]})
    if args.incompatible:
        older = args.incompatible.absolute() / APP
        unsupported = inspect(older, legacy=True)
        if any(ipc != 19 for _, ipc in unsupported.values()):
            raise ValueError("negative control requires an IPC 19 build")
        # The CLI stops on the first error. Replace only its last plugin so
        # the other five must still complete all handshakes successfully.
        for host, donor, records in [(new, older, after), (older, new, unsupported)]:
            last = next(k for k in reversed(records) if k in LEGACY)
            expected = {k: records[k] for k in list(records)[:list(records).index(last)]}
            exercise(host, donor, [last], expected, reject_last=True)


if __name__ == "__main__":
    main()
