"""Prepare the tagged network-component subject or attach its Sigstore bundle."""
import argparse
import json
import os
from pathlib import Path

from archives import NETWORK_PROOF, validate_stage
from components import NETWORK_VERSION
from plugins import ROOT
from release_assets import digest
from release_notes import REPO
from targets import desktop_tag, native


def subject(root, target, tag):
    """The verifier reconstructs these bytes independently from both executables."""
    if target.mac:
        raise ValueError("macOS uses its own signed component")
    desktop = digest(root / target.executable)
    service = digest(root / ("pagalink-network-service" + target.suffix))
    return (f"PagaLink network release 2\n{REPO}\n{tag}\n{NETWORK_VERSION}\n{target.os}_{target.arch}\n"
            f"{desktop}\n{service}\n").encode("ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path)
    args = parser.parse_args()
    target = native()
    root = ROOT / "dist" / target.root
    tag = desktop_tag()
    if (os.environ.get("GITHUB_REF") != "refs/tags/" + tag
            or os.environ.get("GITHUB_REPOSITORY") != "mingdraw/PagaLink"
            or os.environ.get("GITHUB_EVENT_NAME") != "push"):
        raise ValueError("expected an official desktop release tag push")
    validate_stage(root, target)
    manifest = root.parent / "network-release.txt"
    data = subject(root, target, tag)
    if args.bundle is None:
        with manifest.open("xb") as stream:
            stream.write(data)
        return
    if manifest.read_bytes() != data:
        raise ValueError("network binaries changed during attestation")
    if not args.bundle.is_file() or not 0 < args.bundle.stat().st_size <= 128 * 1024:
        raise ValueError("missing or oversized network attestation")
    proof = root / NETWORK_PROOF
    proof.parent.mkdir(parents=True, exist_ok=True)
    # The tag selects a verification policy. It must also be present in the
    # signed subject, the certificate claims and the workflow identity.
    data = json.dumps({"tag": tag, "bundle": args.bundle.read_text(encoding="utf-8")},
                      separators=(",", ":")).encode()
    if len(data) > 128 * 1024:
        raise ValueError("oversized network proof")
    with proof.open("xb") as stream:
        stream.write(data)
    # verify-package.py runs the native offline verifier before packing.


if __name__ == "__main__":
    main()
