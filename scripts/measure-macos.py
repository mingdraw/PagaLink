"""Ordinary-user, local simulation only. Never print host settings or credentials."""
import argparse
from collections import Counter
import json
import os
import platform
import re
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "dist/PagaLink.app/Contents/MacOS/PagaLink"


def cmd(*args):
    return subprocess.check_output(args, text=True, timeout=5)


def network():
    # Ignore expiring host routes and counters. Retain all configured network routes.
    rows = cmd("/usr/sbin/netstat", "-rn").splitlines()
    routes = []
    for row in rows:
        fields = row.split()
        if len(fields) >= 4 and "U" in fields[2] and "W" not in fields[2]:
            routes.append(tuple(fields[:4]))
    if not routes:
        raise RuntimeError("could not read routing table")
    return {
        "routes": sorted(routes),
        "dns": cmd("/usr/sbin/scutil", "--dns"),
        "proxy": cmd("/usr/sbin/scutil", "--proxy"),
    }


def differences(before, during, after):
    # The routing table can change independently of PagaLink. Keep the strict
    # comparison and describe changes without storing any host or interface.
    def delta(left, right):
        first, second = Counter(left["routes"]), Counter(right["routes"])
        def flags(entries):
            return dict(Counter(f[2] if re.fullmatch("[A-Za-z0-9!]+", f[2])
                                else "other" for f in entries.elements()))
        return {"added_flags": flags(second-first), "removed_flags": flags(first-second)}
    return {
        "network_unchanged": {k: before[k] == during[k] == after[k] for k in before},
        "route_deltas": {"during": delta(before, during), "after": delta(before, after)},
    }


def baseline():
    before = network()
    time.sleep(1)
    during = network()
    time.sleep(2.2)
    return differences(before, during, network())


def children(pid):
    query = subprocess.run(["/usr/bin/pgrep", "-P", str(pid)],
                           capture_output=True, text=True, timeout=3)
    if query.returncode not in (0, 1):
        raise RuntimeError("pgrep failed")
    return list(map(int, query.stdout.split()))


def sample(pids):
    selector = ",".join(map(str, pids))
    stats = cmd("/bin/ps", "-o", "pid=,rss=,%cpu=", "-p", selector)
    readings = [line.split() for line in stats.splitlines()]
    if {int(row[0]) for row in readings} != set(pids):
        raise RuntimeError("process group changed")
    threads = sum(len(cmd("/bin/ps", "-M", "-o", "pid=", "-p", str(pid)).splitlines()) for pid in pids)
    fds = cmd("/usr/sbin/lsof", "-nP", "-Ff", "-p", selector)
    return {
        "rss_mib": round(sum(int(row[1]) for row in readings) / 1024, 2),
        "cpu_percent": round(sum(float(row[2]) for row in readings), 2),
        "threads": threads,
        "file_descriptors": sum(s.startswith("f") and s[1:2].isdigit() for s in fds.splitlines()),
    }


def sample_soaks(staged=False):
    """Sample only this checkout's running release tests and their two children."""
    release = ROOT / "target/release"
    worker = (APP.parent if staged else release) / "pagalink-session-demo"
    prefix = "^" + re.escape(str(release)) + "/(deps|build/pagalink-session/[0-9a-f]+/out)/soak-[0-9a-f]+ "
    query = subprocess.run(["/usr/bin/pgrep", "-f", prefix],
                           text=True, capture_output=True, timeout=3)
    if query.returncode not in (0, 1):
        raise RuntimeError("could not locate local stability tests")
    rows = []
    for pid in map(int, query.stdout.split()):
        def command(process):
            return cmd("/bin/ps", "-ww", "-o", "command=", "-p", str(process)).strip()
        invocation = command(pid)
        if not re.match(prefix, invocation) or "--ignored" not in invocation.split():
            continue
        kids = children(pid)
        if len(kids) != 2 or any(command(k) != str(worker) for k in kids):
            continue
        elapsed = cmd("/bin/ps", "-o", "etime=", "-p", str(pid)).strip()
        rows.append({"elapsed": elapsed, **sample([pid, *kids])})
    if not rows:
        raise RuntimeError("no running release soak tests with two sessions")
    return rows


def check_scope(pids, n):
    # Use only the just-launched process tree. Neither arguments nor the
    # list of network addresses are copied into the report.
    for i, pid in enumerate(pids):
        command = cmd("/bin/ps", "-ww", "-o", "command=", "-p", str(pid)).strip()
        expected = f"{APP} --smoke={n}" if i == 0 else str(APP.with_name("pagalink-session-demo"))
        if command != expected:
            raise RuntimeError("unexpected launch arguments")
    sockets = subprocess.run(["/usr/sbin/lsof", "-nP", "-a", "-p", ",".join(map(str,pids)),
                              "-iTCP", "-sTCP:LISTEN", "-Fn"],
                             capture_output=True, text=True, timeout=3)
    listeners = sorted(row[1:] for row in sockets.stdout.splitlines() if row.startswith("n"))
    if listeners or sockets.returncode != 1 or sockets.stderr.strip():
        raise RuntimeError("expected no desktop or session TCP listeners on macOS")


def measure(n):
    before = network()
    start = time.monotonic()
    with subprocess.Popen([str(APP), f"--smoke={n}"], env=dict(os.environ, PAGALINK_ACCEPTANCE="1"),
                          stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True) as app:
        try:
            while True:
                kids = children(app.pid)
                if len(kids) == n:
                    break
                if app.poll() is not None or time.monotonic() - start > 8:
                    raise RuntimeError("worker launch failed")
                time.sleep(0.05)
            time.sleep(0.8)
            during = network()
            pids = [app.pid, *kids]
            check_scope(pids, n)
            samples = [sample(pids)]
            for _ in range(2):
                time.sleep(0.35)
                samples.append(sample(pids))
            stdout, _ = app.communicate(timeout=18)
            timing = re.search(r"Local ready observation (\d+) ms", stdout)
            if app.returncode or "PagaLink smoke OK" not in stdout or timing is None:
                raise RuntimeError("window/tray/worker smoke test did not pass")
        finally:
            if app.poll() is None:
                app.terminate()
                app.wait(timeout=6)
    after = network()
    for pid in kids:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            continue
        raise RuntimeError("unreaped worker")
    return {
        "sessions": n,
        "ready_observed_ms": int(timing.group(1)),
        "expected_args_and_no_tcp_listeners": True,
        "median": {k: statistics.median(r[k] for r in samples) for k in samples[0]},
        **differences(before, during, after),
        "shutdown": True,
    }


if __name__ == "__main__":
    if sys.platform != "darwin" or os.getuid() == 0:
        sys.exit("Run this on macOS as a standard user")
    parser = argparse.ArgumentParser()
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--network-control", action="store_true",
                         help="five paired runs, with and without a two-session desktop")
    actions.add_argument("--soak-sample", action="store_true",
                         help="sample the current release soak tests without starting another app")
    actions.add_argument("--soak-app-sample", action="store_true",
                         help="sample only soak tests using the staged app's session executable")
    args = parser.parse_args()
    report = {"os": platform.mac_ver()[0], "arch": platform.machine(), "results": []}
    if args.soak_sample or args.soak_app_sample:
        report["results"] = sample_soaks(staged=args.soak_app_sample)
    elif args.network_control:
        for _ in range(5):
            report["results"].append({"control":baseline(), "desktop":measure(2)})
    else:
        for count in (0, 1, 2, 4):
            report["results"].append(measure(count))
    print(json.dumps(report, indent=2))
