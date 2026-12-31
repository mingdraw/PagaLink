"""Exercise the real replacement scripts only against disposable, offline stand-in apps."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from plugins import ROOT
from targets import native

SCRIPT = ROOT / "apps/desktop/src/update"
MAC = sys.platform == "darwin"
APP = native().root
EXE = native().executable
WORK = ".pagalink-update-abc123.noindex"


def stub(output):
    # A simulated startup that can acknowledge, exit late or confirm rollback.
    if os.name == "posix":
        source = r"""
        #include <stdio.h>
        #include <stdlib.h>
        #include <unistd.h>
        int main(void) {
            if (chdir(getenv("PAGALINK_TEST_ROOT"))) return 1;
            if (getenv("PAGALINK_ROLLED_BACK")) return !fopen("fallback", "w");
            if (getenv("PAGALINK_TEST_CRASH")) { sleep(4); return 1; }
            if (chdir(getenv("PAGALINK_UPDATE_LAUNCH"))) return 1;
            return !fopen("launched", "w");
        }
        """
        subprocess.run(["cc", "-x", "c", "-", "-o", output],
                       input=source, text=True, check=True)
    else:
        source = r"""
        using System;
        using System.IO;
        public class TestApp {
            public static int Main() {
                string root = Environment.GetEnvironmentVariable("PAGALINK_TEST_ROOT");
                if (Environment.GetEnvironmentVariable("PAGALINK_ROLLED_BACK") != null) {
                    File.WriteAllText(Path.Combine(root, "fallback"), "");
                    return 0;
                }
                if (Environment.GetEnvironmentVariable("PAGALINK_TEST_CRASH") != null) {
                    System.Threading.Thread.Sleep(4000);
                    return 1;
                }
                string work = Environment.GetEnvironmentVariable("PAGALINK_UPDATE_LAUNCH");
                File.WriteAllText(Path.Combine(root, work, "launched"), "");
                return 0;
            }
        }
        """
        output.with_suffix(".cs").write_text(source, encoding="ascii")
        subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                        "Add-Type -Path stub.cs -OutputAssembly stub.exe -OutputType ConsoleApplication"],
                       cwd=output.parent, check=True)


def create_app(path, binary, label):
    exe = path / EXE
    exe.parent.mkdir(parents=True)
    shutil.copy2(binary, exe)
    if MAC:
        shutil.copy2(ROOT / "packaging/macos/Info.plist", path / "Contents/Info.plist")
    marker = path / ("Contents/Resources/build" if MAC else "build")
    marker.parent.mkdir(exist_ok=True)
    marker.write_text(label, encoding="ascii")
    if MAC:
        subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", path], check=True)
    return marker


def wait_for(path, watcher=None):
    end = time.monotonic() + (30 if watcher is not None and os.name == "nt" else 10)
    while not path.is_file():
        if watcher is not None and watcher.poll() is not None:
            raise RuntimeError(f"watcher exited before ready with code {watcher.returncode}")
        if time.monotonic() >= end:
            raise RuntimeError(f"marker not received: {path.name}")
        time.sleep(0.05)


def remove_windows_stub(exe):
    # The stub writes its receipt just before returning. Windows can still
    # hold the executable open when TemporaryDirectory starts its cleanup.
    end = time.monotonic() + 5
    while True:
        try:
            exe.unlink()
            return
        except PermissionError:
            if time.monotonic() >= end:
                raise
            time.sleep(0.05)


class Watcher(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tools = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tools.cleanup)
        cls.binary = Path(cls.tools.name) / "stub.exe"
        stub(cls.binary)

    def exercise(self, scenario, installed=APP):
        with tempfile.TemporaryDirectory(prefix="PagaLink 本机 test ") as temp:
            root = Path(temp)
            work = root / WORK
            marker = create_app(root / installed, self.binary, "original")
            if installed != APP:
                sibling = create_app(root / APP, self.binary, "untouched")
            new = create_app(work / APP, self.binary, "replacement")
            if scenario == "tamper":
                new.write_text("changed", encoding="ascii")
            env = dict(os.environ, PAGALINK_TEST_ROOT=temp)
            for key in ("PAGALINK_ROLLED_BACK", "PAGALINK_UPDATE_LAUNCH", "PAGALINK_TEST_CRASH"):
                env.pop(key, None)
            if scenario == "crash":
                env["PAGALINK_TEST_CRASH"] = "1"
            with subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"],
                                  stdin=subprocess.PIPE) as parent:
                if os.name == "posix":
                    args = ["/bin/sh", SCRIPT / "install.sh", work, str(parent.pid), APP]
                else:
                    env.update(PAGALINK_UPDATE_WORK=str(work), PAGALINK_UPDATE_PARENT=str(parent.pid),
                               PAGALINK_UPDATE_ROOT=APP, PAGALINK_UPDATE_NAME=installed)
                    shell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
                    args = [shell, "-NoProfile", "-NonInteractive", "-Command",
                            (SCRIPT / "install.ps1").read_text(encoding="utf-8")]
                flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
                with subprocess.Popen(args, stdin=subprocess.PIPE, env=env, cwd=root,
                                      creationflags=flags) as watcher:
                    wait_for(work / "ready", watcher)
                    if scenario != "cancel":
                        watcher.stdin.write(b"install\n")
                    watcher.stdin.close()
                    time.sleep(0.25)
                    self.assertEqual(marker.read_text(encoding="ascii"), "original")
                    parent.stdin.close()
                    parent.wait(timeout=5)
                    result = watcher.wait(timeout=15)
            if scenario in {"tamper", "crash"}:
                self.assertNotEqual(result, 0)
                wait_for(root / "fallback")
            else:
                self.assertEqual(result, 0)
            self.assertEqual(marker.read_text(encoding="ascii"),
                             "replacement" if scenario == "install" else "original")
            if installed != APP:
                self.assertEqual(sibling.read_text(encoding="ascii"), "untouched")
            if scenario == "install":
                self.assertFalse(work.exists())
            if os.name == "nt" and scenario in {"install", "crash"}:
                remove_windows_stub(root / installed / EXE)

    @unittest.skipUnless(os.name == "nt", "Windows portable folders")
    def test_renamed_install_preserves_the_name_and_other_copies(self):
        for scenario in ("cancel", "install", "crash"):
            with self.subTest(scenario=scenario):
                self.exercise(scenario, "工作 VPN [1] & Bob's $app")

    @unittest.skipUnless(os.name == "nt", "Windows portable folders")
    def test_watcher_rejects_unsafe_target_names_before_ready(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp) / WORK
            work.mkdir()
            shell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
            script = (SCRIPT / "install.ps1").read_text(encoding="utf-8")
            for name in ("..", r"..\outside", "a/b", r"C:\absolute", "name:", "NUL.txt",
                         "name.", "name ", WORK.upper()):
                with self.subTest(name=name):
                    env = dict(os.environ, PAGALINK_UPDATE_WORK=str(work),
                               PAGALINK_UPDATE_PARENT=str(os.getpid()), PAGALINK_UPDATE_ROOT=APP,
                               PAGALINK_UPDATE_NAME=name)
                    result = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", script],
                                            stdin=subprocess.DEVNULL, env=env, timeout=30)
                    self.assertEqual(result.returncode, 11)
                    self.assertFalse((work / "ready").exists())

    def test_exit_without_explicit_commit_does_not_install(self):
        self.exercise("cancel")

    def test_waits_for_parent_and_receipt_before_removing_backup(self):
        self.exercise("install")

    def test_crash_before_window_after_four_seconds_restores_original(self):
        self.exercise("crash")

    @unittest.skipUnless(MAC, "macOS signature check")
    def test_tamper_before_rename_keeps_original(self):
        self.exercise("tamper")


if __name__ == "__main__":
    unittest.main()
