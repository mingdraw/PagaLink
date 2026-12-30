"""Measure a fresh, prebuilt loopback process, excluding Cargo and the linker."""
from pathlib import Path
import resource
import subprocess
import sys

if sys.platform not in ("darwin", "linux") or len(sys.argv) != 2:
    raise SystemExit("usage on macOS/Linux: python3 scripts/check-mobile-memory.py <mobile-memory>")

binary = Path(sys.argv[1]).resolve(strict=True)
if binary.name != "mobile-memory":
    raise SystemExit("expected the prebuilt mobile-memory example")
# This script starts exactly one child. ru_maxrss uses bytes on macOS and
# KiB on Linux. Use decimal MB for the design threshold.
subprocess.run([binary], check=True, timeout=45)
usage = resource.getrusage(resource.RUSAGE_CHILDREN)
rss = usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)
print(f"Peak RSS {rss:,} bytes ({rss / 1_000_000:.2f} MB) on {sys.platform}")
if not 0 < rss < 35_000_000:
    raise SystemExit("MobileLowMem peak RSS must be below 35 MB")
