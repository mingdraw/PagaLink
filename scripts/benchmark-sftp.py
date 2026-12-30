#!/usr/bin/env python3
"""Compare PagaShell SFTP over PagaLink's synthetic macOS test transports."""

import argparse
import json
import os
from pathlib import Path
import re
import resource
import statistics
import subprocess

ROOT = Path(__file__).resolve().parents[1]
MODES = ("auto", "mapped", "tun", "staged", "direct")


def cpu_seconds():
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def run(gateway, shell, mode):
    # Include setup, both plugins, both SSH test servers and verification in
    # process CPU time. The fixture's wall clock covers only the actual copy.
    env = dict(os.environ, PAGALINK_PAGASHELL_TEST_BIN=str(shell), PAGALINK_SFTP_CASE=mode)
    env.pop("PAGALINK_TEST_APP", None)
    start = cpu_seconds()
    output = subprocess.check_output(
        [str(gateway), "pagashell_sftp_across_two_atrust_sessions",
         "--ignored", "--nocapture", "--test-threads=1"],
        cwd=ROOT, env=env, text=True, timeout=90,
    )
    cpu = cpu_seconds() - start
    # libtest may print the test name on the same line as the marker.
    lines = re.findall(r"\bPAGALINK_(?:RESULT|STOPPED) [^\r\n]+", output)
    if len(lines) != 1:
        raise RuntimeError(f"expected one {mode} result, got {len(lines)}")
    marker, case, *items = lines[0].split()
    expected = "PAGALINK_RESULT" if mode in MODES else "PAGALINK_STOPPED"
    if (marker, case) != (expected, mode):
        raise RuntimeError(f"unexpected result for {mode}")
    fields = dict(item.split("=", 1) for item in items)
    if mode not in MODES:
        return int(fields["elapsed_ms"])
    return {
        "seconds": float(fields["seconds"]),
        "MiB/s": float(fields["MiB/s"]),
        "cpu_seconds": round(cpu, 6),
        "staged_bytes": int(fields["staged_bytes"]),
        "sha256": fields["sha256"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("gateway_test", type=Path, help="PagaLink gateway_login test binary")
    parser.add_argument("shell_test", type=Path, help="PagaShell Rust lib test binary")
    parser.add_argument("--runs", type=int, default=len(MODES), choices=range(1, 11))
    args = parser.parse_args()
    binaries = [p.resolve(strict=True) for p in (args.gateway_test, args.shell_test)]
    samples = {mode: [] for mode in MODES}
    digests = set()
    for index in range(args.runs):
        first = index % len(MODES)
        for mode in MODES[first:] + MODES[:first]:
            row = run(*binaries, mode)
            if row["staged_bytes"] != (128 * 1024 * 1024 + 77 if mode == "staged" else 0):
                raise RuntimeError(f"unexpected local staging size for {mode}")
            digests.add(row.pop("sha256"))
            samples[mode].append(row)
    if len(digests) != 1 or not re.fullmatch("[0-9a-f]{64}", next(iter(digests))):
        raise RuntimeError("different content across transfer methods")
    stops = {prefix + case: run(*binaries, prefix + case)
             for prefix in ("auto-", "")
             for case in ("drop-a", "drop-b", "revoke-a", "revoke-b")}
    medians = {mode: {key: statistics.median(row[key] for row in rows)
                      for key in rows[0]} for mode, rows in samples.items()}
    print(json.dumps({"sha256": digests.pop(), "medians": medians,
                      "stopped_ms": stops, "samples": samples}, indent=2))


if __name__ == "__main__":
    main()
