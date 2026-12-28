"""Pass the workspace's desktop test binary to the native macOS DMG check."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from bundles import unpack_base
from targets import desktop_tag, native

TEST = "update::install::tests::packaged_update_preflight"


def desktop_test(messages):
    matches = []
    for line in messages:
        msg = json.loads(line)
        if (msg["reason"] == "compiler-artifact" and msg["target"]["name"] == "pagalink-desktop"
                and msg["profile"]["test"] and msg["executable"]):
            matches.append(Path(msg["executable"]))
    if len(matches) != 1:
        raise ValueError("expected one desktop test executable from cargo test --workspace")
    return matches[0]


def digest(path):
    with path.open("rb") as binary:
        return hashlib.file_digest(binary, "sha256").hexdigest()


def check(binary, expected, dist, target):
    if binary.is_symlink() or not binary.is_file() or digest(binary) != expected:
        raise ValueError("unexpected desktop test binary")
    binary.chmod(0o700)
    target.verify_binary(binary)
    args = [binary, "--ignored", "--exact", TEST]
    # libtest exits successfully even if a filter selects no tests.
    if f"{TEST}: test" not in subprocess.check_output([*args, "--list"], text=True).splitlines():
        raise ValueError("desktop update preflight test is missing")
    unpack_base(dist / target.asset(desktop_tag()), dist, target)
    subprocess.run(args, check=True, env=dict(os.environ, PAGALINK_UPDATE_TEST_DIR=str(dist)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["stage", "check"])
    target = native()
    if not target.mac:
        parser.error("requires a native macOS runner")
    binary = Path.cwd() / "target/update-test"
    if parser.parse_args().action == "stage":
        source = desktop_test(sys.stdin)
        target.verify_binary(source)
        shutil.copyfile(source, binary)
        print(f"sha256={digest(binary)}")
    else:
        check(binary, os.environ["TEST_SHA256"], Path("dist").resolve(), target)
