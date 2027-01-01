"""Offline tests. All commits are confined to a disposable repository."""
from configparser import ConfigParser
import hashlib
import io
import json
import os
from pathlib import Path, PureWindowsPath
import runpy
import shlex
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from xml.etree import ElementTree
import zipfile

import archives
import build_paths
import components
import network_release
import release_notes
from archives import expected_files, record, resource_list
from bundles import pack
import release_assets as assets
from release_notes import Release, REPO, log_entries, notes, previous, summarize, validate
from targets import TARGETS, Target


class Releases(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.app = Release("v0.10.0", None, "0.10.0", "0.10.0")
        self.plugin = Release("plugin-atrust-v0.1.8", "atrust", "0.1.8", "0.10.0")

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-c", "user.name=PagaLink test", "-c", "user.email=test@example.invalid",
             "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args],
            cwd=self.work, encoding="utf-8").strip()

    def commit(self, subject, path="main.rs", body=""):
        file = self.work / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(subject, encoding="utf-8")
        self.git("add", ".")
        self.git("commit", "-qm", subject, "-m", body)
        return self.git("rev-parse", "HEAD")

    def test_tag_names_and_manifest_versions(self):
        for bad in ["v0.1", "v1.02.3", "v9.8.7-beta", "v9.8.7+foo", "plugin-demo-v0.1.0",
                    "plugin-unknown-v0.1.0", "plugin-atrust-v9.9.9", "v999.99.99"]:
            with self.assertRaises(ValueError):
                validate(bad)
        self.assertEqual({self.app.asset(t) for t in TARGETS}, {
            f"pagalink_v0.10.0_{system}_{arch}.{ext}"
            for system, ext in [("linux", "tar.gz"), ("macos", "dmg"), ("windows", "zip")]
            for arch in ["amd64", "arm64"]})
        self.assertEqual(self.plugin.asset(Target("macos", "arm64")),
                         "pagalink_v0.10.0_atrust_v0.1.8_macos_arm64.plugin")
        tags = ["v0.9.0", "v0.2.0", "v0.11.0", "v0.10.0-beta", self.app.tag,
                "plugin-atrust-v0.1.7", "plugin-easyconnect-v0.1.8"]
        self.assertEqual(previous(self.app, tags), "v0.9.0")
        self.assertEqual(previous(self.plugin, tags), "plugin-atrust-v0.1.7")

    def test_curated_first_release_and_later_history(self):
        self.git("init", "-q")
        first = self.commit("old summary")
        changelog = self.work / "CHANGELOG.md"
        changelog.write_text(f"## v0.10.0\n\n<!-- through: {first} -->\n\n- 已整理首版内容\n",
                             encoding="utf-8")
        self.commit("构建 50：支持启动检查")
        self.commit("fix(desktop): exit", body="更新说明：修复退出后再次打开的问题")
        self.commit("docs: internal")
        self.commit("chore: cleanup")
        body = notes(self.app, self.work)
        self.assertIn("已整理首版内容", body)
        self.assertIn("支持启动检查", body)
        self.assertIn("修复退出后再次打开的问题", body)
        for text in ["checksums.txt", "Source code (zip)", "Source code (tar.gz)", "cargo fetch --locked"]:
            self.assertIn(text, body)
        for text in ["old summary", "internal", "cleanup", "构建 50", "through:", "PagaLink-source.zip"]:
            self.assertNotIn(text, body)
        self.git("tag", self.app.tag)
        self.commit("perf(core): 减少重复匹配")
        self.git("tag", "plugin-atrust-v0.1.7")
        self.commit("fix: 修复重连")
        next_version = Release("v0.11.0", None, "0.11.0", "0.11.0")
        body = notes(next_version, self.work)
        self.assertIn("完整包", body)
        self.assertIn("主程序更新", body)
        self.assertIn("插件管理", body)
        self.assertIn("减少重复匹配", body)
        self.assertIn("修复重连", body)
        self.assertNotIn("已整理首版内容", body)
        self.assertIn("/compare/v0.10.0...v0.11.0", body)

    def test_plugin_uses_its_base_and_ignores_unrelated_commits(self):
        self.git("init", "-q")
        (self.work / "CHANGELOG.md").write_text("", encoding="utf-8")
        self.commit("初始化")
        with self.assertRaises(ValueError):
            notes(self.plugin, self.work)
        self.git("tag", self.app.tag)
        self.commit("优化传输", "adapters/atrust/src/lib.rs")
        self.commit("更新界面", "apps/desktop/src/main.rs")
        self.commit("修改其他类型", "adapters/easyconnect/src/lib.rs")
        body = notes(self.plugin, self.work)
        self.assertIn("优化传输", body)
        self.assertIn("PagaLink 0.10.0", body)
        self.assertIn("插件管理", body)
        self.assertIn(".plugin.parts", body)
        self.assertNotIn("打开 DMG", body)
        self.assertIn(f"{REPO}/archive/refs/tags/{self.app.tag}.zip", body)
        self.assertNotIn("PagaLink-source.zip", body)
        self.assertNotIn("更新界面", body)
        self.assertNotIn("修改其他类型", body)
        self.git("tag", "plugin-atrust-v0.1.7")
        self.commit("修复登录", "adapters/atrust/src/lib.rs")
        body = notes(self.plugin, self.work)
        self.assertNotIn("优化传输", body)
        self.assertIn("修复登录", body)

    def test_commits_cannot_inject_markdown_images_and_can_opt_out(self):
        item = ("feat(ui): 新增 ![x](https://example.invalid) @someone", "")
        body = summarize([item, item, ("只做测试", "Release-note: skip")])
        self.assertEqual(body.count("新增 !"), 1)
        self.assertNotIn("![", body)
        self.assertNotIn("@someone", body)
        self.assertNotIn("只做测试", body)

    def test_english_types_classify_translated_notes_and_plain_subjects(self):
        body = summarize([
            ("feat(tray): show online profiles", "Release-note: 可从托盘查看在线连接。"),
            ("perf(dns): reuse cached records", "Release-note: 支持缓存命中时复用已有结果。"),
            ("fix(atrust)!: restore routes after wake", "Release-note: 唤醒后能再次访问 aTrust 资源。"),
            ("revert: restore the previous tray icon", ""),
            ("feat: add connection history", "Release-note: fix: 重连后不会丢失历史记录。"),
            ("chore(release): prepare v0.10.1", ""),
            ("fix(core): retry only once", "Release-note: skip"),
        ])
        self.assertEqual(body, "### 新增功能\n\n- 可从托盘查看在线连接。\n\n"
                         "### 体验与性能优化\n\n- 支持缓存命中时复用已有结果。\n\n"
                         "### 问题修复\n\n- 唤醒后能再次访问 aTrust 资源。\n"
                         "- restore the previous tray icon\n- 重连后不会丢失历史记录。")

    def test_log_searches_releasable_commits_by_range_type_scope_and_text(self):
        self.git("init", "-q")
        self.commit("feat(tray): show the menu")
        self.git("tag", self.app.tag)
        change = self.commit("fix(atrust): restore routes after wake", "adapters/atrust/src/lib.rs",
                             "Keep the old session alive.\n\nRelease-note: 唤醒后恢复路由。\nRelease-note: 保留原有连接。")
        self.commit("fix(easyconnect): retry after wake", "adapters/easyconnect/src/lib.rs",
                    "更新说明：唤醒后重试。")
        self.commit("perf(atrust): reuse buffers")
        self.commit("fix(atrust): skip a duplicate", body="Release-note: skip")
        self.commit("chore(release): prepare v0.10.1")
        self.git("tag", "v0.10.1")
        self.commit("feat(tray): show connection status")

        def query(**filters):
            return list(log_entries("v0.10.0..v0.10.1", root=self.work, **filters))

        self.assertEqual(len(query()), 3)
        self.assertEqual(len(query(kind="fix")), 2)
        self.assertEqual(len(query(scope="aTrust")), 2)
        self.assertEqual(query(scope="trust"), [])
        self.assertEqual(query(search="old session"), [])
        self.assertEqual(query(search="WAKE"), query(search="唤醒"))
        self.assertEqual(query(kind="fix", scope="atrust", search="连接"), [
            f"{self.git('rev-parse', '--short', change)} fix(atrust): restore routes after wake\n"
            "    唤醒后恢复路由。\n    保留原有连接。"])
        self.assertEqual(list(log_entries("v0.10.1..HEAD", root=self.work, scope="atrust")), [])

    def test_log_cli_keeps_release_outputs_separate_and_reports_bad_ranges(self):
        script = Path(__file__).with_name("release_notes.py")
        output = self.work / "untouched"
        for args in (["--log", "--out", output], ["--log", "--github-output", output],
                     [self.app.tag, "--scope", "atrust", "--out", output],
                     ["--log", "nonexistent..invalid..range"]):
            with self.subTest(args=args):
                result = subprocess.run([sys.executable, script, *args], capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(result.stderr)
                self.assertNotIn(b"Traceback", result.stderr)
                self.assertFalse(output.exists())

    @staticmethod
    def binary(target):
        data = bytearray(70)
        arm = target.arch == "arm64"
        if target.mac:
            data[:8] = bytes.fromhex("cffaedfe0c000001" if arm else "cffaedfe07000001")
        elif target.os == "linux":
            data[:6] = b"\x7fELF\x02\x01"
            data[18] = 183 if arm else 62
        else:
            data[:2] = b"MZ"
            data[60] = 64
            data[64:] = b"PE\0\0\x64\xaa" if arm else b"PE\0\0\x64\x86"
        return data

    def test_executable_architecture_matches_every_target(self):
        exe = self.work / "exe"
        for target in TARGETS:
            exe.write_bytes(self.binary(target))
            exe.chmod(0o755)
            for expected in TARGETS:
                if expected == target:
                    expected.verify_binary(exe)
                else:
                    with self.assertRaises(ValueError):
                        expected.verify_binary(exe)

    def test_windows_release_uses_the_native_static_crt_build_for_plugins_too(self):
        with patch.dict(os.environ, CARGO_TARGET_DIR=str(self.work)):
            for arch, triple in [("amd64", "x86_64-pc-windows-msvc"), ("arm64", "aarch64-pc-windows-msvc")]:
                self.assertEqual(Target("windows", arch).release_dir(), self.work / triple / "release")
                for system in ("linux", "macos"):
                    self.assertEqual(Target(system, arch).release_dir(), self.work / "release")

    def test_windows_aws_lc_maps_long_and_short_source_paths(self):
        home = PureWindowsPath(r"C:\Users\Example Builder")
        short = PureWindowsPath(r"C:\Users\EXAMPL~1")
        for arch in ("amd64", "arm64"):
            env = {"AWS_LC_SYS_CFLAGS": "-DTEST"}
            with patch.object(build_paths, "short_path", return_value=short):
                build_paths.configure_aws_lc(env, [(home, "/builder")], arch)
            self.assertNotIn("CC", env)
            self.assertEqual(env.get("AWS_LC_SYS_CC"), "clang-cl" if arch == "amd64" else None)
            self.assertEqual(env["CC_SHELL_ESCAPED_FLAGS"], "1")
            self.assertCountEqual(shlex.split(env["AWS_LC_SYS_CFLAGS"]), ["-DTEST"] + [
                f"/clang:-ffile-prefix-map={value}=/builder"
                for value in (str(home), home.as_posix(), str(short), short.as_posix())])

    def test_package_rejects_source_paths_and_canaries_without_echoing_them(self):
        check = runpy.run_path(str(Path(__file__).with_name("verify-package.py")))["check_binary_paths"]
        exe = self.work / "PagaLink.exe"
        short = PureWindowsPath(r"C:\Users\EXAMPL~1")
        with patch.object(build_paths, "short_path", return_value=short):
            for marker, kind in [(str(Path.home()), "builder home"), (str(short), "builder home"),
                                 (short.as_posix(), "builder home"), ("local-only-test-password", "test-only canary")]:
                for encoding in ("utf-8", "utf-16le"):
                    exe.write_bytes(b"MZ" + marker.encode(encoding))
                    with self.assertRaises(RuntimeError) as error:
                        check(exe)
                    self.assertEqual(str(error.exception), f"PagaLink.exe: {kind} found in binary ({encoding})")
            exe.write_bytes(b"MZ/cargo/registry/src/aws-lc/crypto/example.c")
            check(exe)

    def test_linux_network_service_and_policy_are_limited_to_the_packaged_component(self):
        resources = Path(__file__).resolve().parents[1] / "packaging/linux"
        unit = ConfigParser(interpolation=None)
        unit.optionxform = str
        unit.read(resources / "pagalink-network.service", encoding="utf-8")
        service = unit["Service"]
        self.assertEqual(service["ExecStart"], "/usr/libexec/pagalink/pagalink-network-service serve")
        self.assertEqual(service["RuntimeDirectory"], "pagalink")
        self.assertEqual(service["DevicePolicy"], "closed")
        self.assertEqual(service["DeviceAllow"], "/dev/net/tun rw")
        self.assertEqual(service["NoNewPrivileges"], "yes")
        self.assertEqual(service["Restart"], "on-failure")
        policy = ElementTree.parse(resources / "app.pagalink.network.policy")
        actions = policy.findall("action")
        self.assertEqual([a.get("id") for a in actions], ["app.pagalink.network.control"])
        self.assertEqual({e.tag: e.text for e in actions[0].findall("defaults/*")},
                         {"allow_any": "no", "allow_inactive": "no", "allow_active": "yes"})

    def test_legacy_update_inventory_and_resource_extensions(self):
        # The deployed v0.1.1 and v0.1.2 updaters embed this exact notice list.
        # New, optional resources have their own list and never replace a core file.
        legacy = "\n".join(archives.NOTICES) + "\n"
        self.assertEqual(hashlib.sha256(legacy.encode()).hexdigest(),
                         "d82729f8ab493dbedd638200e5f3bd11c29ca114c4f4213003f8d22af818146e")
        root = self.work.resolve()
        manifest = root / "packaging/resources.txt"
        manifest.parent.mkdir()
        name = "docs/guide.txt"
        (root / "docs").mkdir()
        (root / name).write_text("guide", encoding="utf-8")
        manifest.write_text("# release data\n\n" + name + "\n", encoding="utf-8")
        self.assertEqual(resource_list(root), (name,))
        for target in TARGETS:
            with patch.object(archives, "RESOURCES", ()):
                base = expected_files(target)
            self.assertEqual(len(base), {"macos": 30, "linux": 30, "windows": 27}[target.os])
            if not target.mac:
                self.assertIn("pagalink-network-service" + target.suffix, target.executables)
            if target.os == "linux":
                for resource in archives.LINUX_SERVICE:
                    self.assertIn("Resources/" + resource, base)
            self.assertIn(("Contents/MacOS/" if target.mac else "") + "pagalink-session-mihomo" + target.suffix, base)
            with patch.object(archives, "RESOURCES", (name,)):
                prefix = "Contents/Resources/" if target.mac else "Resources/"
                self.assertEqual(expected_files(target), base | {prefix + name})
        (root / "docs/bad.exe").write_bytes(b"MZ")
        for invalid in (name + "\n" + name, "docs/missing.txt", "docs/../docs/guide.txt",
                        "docs/bad.exe", "docs/CON.txt", "third_party/ec-compat/LICENSE"):
            manifest.write_text(invalid, encoding="utf-8")
            with self.assertRaises(ValueError):
                resource_list(root)

    def test_portable_baseline_is_exact_and_cannot_escape(self):
        for extra in [(), ("docs/guide.txt",)]:
            with patch.object(archives, "RESOURCES", extra):
                self.check_portable_baseline()

    def test_network_attestation_preserves_the_pair_across_plugin_updates(self):
        for target in (t for t in TARGETS if not t.mac):
            work = self.work / f"{target.os}_{target.arch}"
            root = work / target.root
            for rel in expected_files(target):
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(self.binary(target) if rel in target.executables else b"fixture")
                if rel in target.executables:
                    path.chmod(0o755)
            client = root / target.executable
            service = root / ("pagalink-network-service" + target.suffix)
            service.write_bytes(self.binary(target) + b"service")
            subject = network_release.subject(root, target, self.app.tag)
            self.assertEqual(subject, (
                f"PagaLink network release 2\nhttps://github.com/mingdraw/PagaLink\n{self.app.tag}\n"
                f"{network_release.NETWORK_VERSION}\n"
                f"{target.os}_{target.arch}\n{assets.digest(client)}\n{assets.digest(service)}\n"
            ).encode("ascii"))
            proof = root / archives.NETWORK_PROOF
            proof.parent.mkdir(parents=True, exist_ok=True)
            proof.write_bytes(b'{"test":"inventory only"}')
            archive = work / self.app.asset(target)
            pack(root, archive, target)
            updated = assets.unpack_base(archive, work / "unpacked", target)
            plugin = updated / ("pagalink-session-atrust" + target.suffix)
            plugin.write_bytes(self.binary(target) + b"new plugin")
            pack(updated, archive, target)
            final = assets.unpack_base(archive, work / "plugin", target)
            self.assertEqual((final / archives.NETWORK_PROOF).read_bytes(), proof.read_bytes())
            self.assertEqual(network_release.subject(final, target, self.app.tag), subject)
            self.assertNotEqual(network_release.subject(final, target, "v9.9.9"), subject)
            for exe in (client, service):
                original = exe.read_bytes()
                exe.write_bytes(original + b"change")
                self.assertNotEqual(network_release.subject(root, target, self.app.tag), subject)
                exe.write_bytes(original)
            for invalid in (b"", b"x" * (128 * 1024 + 1)):
                proof.write_bytes(invalid)
                with self.assertRaisesRegex(ValueError, "attestation"):
                    pack(root, archive, target)

    def test_network_release_requires_an_official_tag_and_unchanged_files(self):
        target = Target("linux", "amd64")
        root = self.work / "dist" / target.root
        for rel in expected_files(target):
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(self.binary(target) if rel in target.executables else b"fixture")
            if rel in target.executables:
                path.chmod(0o755)
        env = {"GITHUB_REF": "refs/tags/" + self.app.tag,
               "GITHUB_REPOSITORY": "mingdraw/PagaLink", "GITHUB_EVENT_NAME": "push"}
        with patch.multiple(network_release, ROOT=self.work, native=lambda: target,
                            desktop_tag=lambda: self.app.tag), \
                patch.object(sys, "argv", ["network_release.py"]), patch.dict(os.environ, env):
            for change in [{"GITHUB_REF": "refs/tags/v0.0.1"}, {"GITHUB_EVENT_NAME": "workflow_dispatch"},
                           {"GITHUB_REPOSITORY": "example/PagaLink"}]:
                with patch.dict(os.environ, change), self.assertRaisesRegex(ValueError, "official"):
                    network_release.main()
            network_release.main()
            manifest = root.parent / "network-release.txt"
            self.assertEqual(manifest.read_bytes(), network_release.subject(root, target, self.app.tag))
            bundle = self.work / "mock.json"
            bundle.write_bytes(b'{"test":"inventory only"}')
            sys.argv.extend(["--bundle", str(bundle)])
            client = root / target.executable
            client.write_bytes(self.binary(target) + b"mismatch")
            with self.assertRaisesRegex(ValueError, "changed during"):
                network_release.main()
            client.write_bytes(self.binary(target))
            network_release.main()
            self.assertEqual(json.loads((root / archives.NETWORK_PROOF).read_bytes()),
                             {"tag": self.app.tag, "bundle": bundle.read_text(encoding="utf-8")})

    def test_native_proof_gate_is_read_only_until_testing_a_disposable_copy(self):
        check = runpy.run_path(str(Path(__file__).with_name("verify-package.py")))["check_network_proof"]
        target = Target("windows", "amd64")
        desktop = self.work / target.executable
        desktop.write_bytes(b"desktop")
        proof = self.work / archives.NETWORK_PROOF
        proof.parent.mkdir(parents=True)
        with self.assertRaisesRegex(RuntimeError, "missing network"):
            check(self.work, target, required=True)
        proof.write_bytes(b"fixture")
        observed = []

        def probe(command, **kwargs):
            self.assertEqual(command, [self.work / "pagalink-network-service.exe", "--verify-release"])
            pair = desktop.read_bytes(), proof.read_bytes()
            observed.append(pair)
            return subprocess.CompletedProcess(command, int(pair != (b"desktop", b"fixture")))

        with patch.object(subprocess, "run", side_effect=probe):
            check(self.work, target, required=True)
            self.assertEqual((desktop.read_bytes(), proof.read_bytes()), (b"desktop", b"fixture"))
            check(self.work, target, required=True, disposable=True)
        self.assertEqual(observed, [(b"desktop", b"fixture")] * 2 +
                         [(b"desktopmismatch", b"fixture"), (b"desktop", b"{}")])
        for codes, failure in [([0, 0], "modified desktop"), ([0, -11], "modified desktop"),
                               ([0, 1, 0], "invalid attestation"), ([0, 1, 101], "invalid attestation")]:
            with self.subTest(codes=codes):
                desktop.write_bytes(b"desktop")
                proof.write_bytes(b"fixture")
                results = [subprocess.CompletedProcess([], code) for code in codes]
                with patch.object(subprocess, "run", side_effect=results), self.assertRaisesRegex(RuntimeError, failure):
                    check(self.work, target, required=True, disposable=True)

    def test_dmg_retries_only_busy_creation_and_publishes_only_verified_images(self):
        target = Target("macos", "amd64")
        root = self.work / target.root
        root.mkdir()
        output = self.work / self.app.asset(target)
        busy = "hdiutil: create failed - Resource busy\n"
        for errors, delays, verify, success in [
                ([busy, busy, ""], [2, 4], True, True),
                ([busy] * 4, [2, 4, 8], False, False),
                (["hdiutil: create failed - Permission denied\n"], [], False, False),
                ([""], [], True, False)]:
            with self.subTest(errors=errors, verify=verify):
                output.write_bytes(b"previous")
                steps = []
                responses = iter(errors)

                def hdiutil(command, **kwargs):
                    action, image = command[1], command[-1]
                    steps.append(action)
                    self.assertEqual(output.read_bytes(), b"previous")
                    if action == "create":
                        self.assertEqual(kwargs["env"]["LC_ALL"], "C")
                        self.assertEqual(kwargs["stderr"], subprocess.STDOUT)
                        self.assertFalse(image.exists())
                        error = next(responses)
                        image.write_bytes(b"partial" if error else b"complete")
                        result = subprocess.CompletedProcess(command, int(bool(error)), stdout=error)
                        if kwargs.get("check"):
                            result.check_returncode()
                        return result
                    self.assertEqual(action, "verify")
                    self.assertTrue(kwargs["check"])
                    self.assertEqual(image.read_bytes(), b"complete")
                    if not success:
                        raise subprocess.CalledProcessError(1, command, output=busy)
                    return subprocess.CompletedProcess(command, 0)

                with patch("bundles.validate_stage", return_value=[]), patch.object(Path, "symlink_to"), \
                        patch.object(subprocess, "run", side_effect=hdiutil), patch("bundles.time.sleep") as sleep, \
                        patch("sys.stdout", new_callable=io.StringIO):
                    if success:
                        pack(root, output, target)
                    else:
                        with self.assertRaises(subprocess.CalledProcessError):
                            pack(root, output, target)
                self.assertEqual(steps, ["create"] * len(errors) + (["verify"] if verify else []))
                self.assertEqual([call.args[0] for call in sleep.call_args_list], delays)
                self.assertEqual(output.read_bytes(), b"complete" if success else b"previous")

    def check_portable_baseline(self):
        for target in (t for t in TARGETS if not t.mac):
            work = self.work / ("extended" if archives.RESOURCES else "base")
            root = work / target.root
            archive = work / self.app.asset(target)
            for rel in expected_files(target):
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(self.binary(target) if rel in target.executables else b"fixture")
                if rel in target.executables:
                    path.chmod(0o755)
            pack(root, archive, target)
            output = assets.unpack_base(archive, work / "unpacked", target)
            self.assertEqual((output / target.executable).read_bytes(), self.binary(target))
            for resource in archives.RESOURCES:
                self.assertEqual((output / "Resources" / resource).read_bytes(), b"fixture")
            if target.os == "windows":
                with zipfile.ZipFile(archive, "a") as z:
                    record(z, f"{root.name}/../../extra", b"reject")
            else:
                with tarfile.open(archive, "w:gz") as tar:
                    item = tarfile.TarInfo(f"{root.name}/../../extra")
                    item.size = 1
                    tar.addfile(item, io.BytesIO(b"!"))
            with self.assertRaises(ValueError):
                assets.unpack_base(archive, work / "untrusted", target)
            self.assertFalse((work / "extra").exists())

    def test_inventory_requires_exactly_six_packages_and_checksums_only_those(self):
        folder = self.work / "assets"
        folder.mkdir()
        names = [self.app.asset(t) for t in TARGETS]
        for name in names:
            with self.assertRaises(ValueError):
                assets.inventory(self.app, folder)
            (folder / name).write_bytes(name.encode())
        extra = folder / "PagaLink-source.zip"
        extra.write_bytes(b"offline source")
        with self.assertRaises(ValueError):
            assets.inventory(self.app, folder)
        extra.unlink()
        files = assets.inventory(self.app, folder)
        self.assertEqual([p.name for p in files], sorted(names) + ["checksums.txt"])
        self.assertEqual((folder / "checksums.txt").read_text().splitlines(),
                         [f"{hashlib.sha256(n.encode()).hexdigest()}  {n}" for n in sorted(names)])

    def test_large_groups_link_to_remaining_commits(self):
        body = summarize([(f"fix: 修复第{i}处", "") for i in range(30)])
        self.assertIn("另有 6 项问题修复", body)

    def test_matrix_selects_desktop_or_plugin_without_release_history(self):
        self.git("init", "-q")
        self.commit("release")
        for spec in (self.app, self.plugin):
            self.git("tag", "-a", spec.tag, "-m", spec.title)
            output = self.work / spec.tag
            with patch.object(sys, "argv", ["release_notes.py", spec.tag, "--github-output", str(output)]), \
                    patch.object(release_notes, "validate", return_value=spec), \
                    patch.object(release_notes, "git", self.git), patch.object(release_notes, "notes") as generate:
                release_notes.main()
                generate.assert_not_called()
                self.assertEqual(output.read_text(encoding="utf-8").splitlines(), [
                    f"plugin={spec.plugin or ''}", f"title={spec.title}", f"base={spec.base}"])
                output.unlink()
                self.commit(f"move past {spec.tag}")
                with self.assertRaisesRegex(ValueError, "release tag does not point"):
                    release_notes.main()
                self.assertFalse(output.exists())

    def test_only_matching_automation_draft_may_be_resumed(self):
        draft = {"draft": True, "tag_name": self.app.tag, "body": "<!-- pagalink-ci: abc -->",
                 "author": {"login": "github-actions[bot]"}}
        newer = {"draft": False, "prerelease": False, "tag_name": "v1.0.0"}
        with patch.object(assets, "api", return_value=[draft, newer]):
            self.assertEqual(assets.drafts_and_latest(self.app, "abc"), (draft, False))
            with self.assertRaises(ValueError):
                assets.drafts_and_latest(self.app, "different")
            draft["author"]["login"] = "other"
            with self.assertRaises(ValueError):
                assets.drafts_and_latest(self.app, "abc")

    def test_reject_asset_mismatch(self):
        path = self.work / self.app.asset(Target("macos", "arm64"))
        path.write_bytes(b"sample")
        metadata = {"tag_name": "v0.10.0", "assets": [self.asset(path, self.app.tag)]}
        assets.verify_asset(metadata, path)
        path.write_bytes(b"broken")
        with self.assertRaises(ValueError):
            assets.verify_asset(metadata, path)
        path.write_bytes(b"sample")
        metadata["assets"].append(metadata["assets"][0])
        with self.assertRaises(ValueError):
            assets.verify_asset(metadata, path)

    @staticmethod
    def asset(path, tag):
        return {"name": path.name, "state": "uploaded", "size": path.stat().st_size,
                "digest": "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest(),
                "browser_download_url": f"{REPO}/releases/download/{tag}/{path.name}"}

    def publish_inputs(self, spec, case):
        folder = self.work / (spec.tag + case)
        folder.mkdir()
        for target in TARGETS:
            if not spec.plugin:
                (folder / spec.asset(target)).write_bytes(b"fixture")
                continue
            root = self.work / case / target.os / target.arch / target.root
            for name in expected_files(target):
                path = root / name
                path.parent.mkdir(exist_ok=True, parents=True)
                path.write_bytes(b"fixture")
            resources = root / ("Contents/Resources" if target.mac else "Resources")
            (resources / "dependencies.tsv").write_text(
                "name\tversion\tlicense\trepository\tnotice_files\tcomponents\n"
                "demo-lib\t1\tMIT\tfixture\t1\tatrust,desktop\n"
                "other\t2\tMIT\tfixture\t1\teasyconnect\n", encoding="utf-8")
            with zipfile.ZipFile(resources / "licenses.zip", "w") as z:
                record(z, "demo-lib-1/LICENSE", b"fixture")
                record(z, "other-2/LICENSE", b"unrelated")
            binary = assets.component_paths(target)[spec.plugin]
            (root / binary).write_bytes(f"{target.arch}/{binary}".encode())
            inputs = {binary: dict(component=spec.plugin, version=spec.version, inputs="a"*64)}
            with patch.object(Target, "verify_binary"):
                index = assets.write_assets(root, target, folder / spec.asset(target), inputs,
                                            plugin=spec.plugin)
            self.assertEqual({f["path"] for f in index["files"]} & target.executables, {binary})
            for item in index["files"]:
                path = root.parent / Path(item["path"]).name
                assets.extract_member(folder / (spec.asset(target) + ".parts"), item, path)
                if path.name == "dependencies.tsv":
                    self.assertEqual(archives.read_dependencies(root.parent)[0]["components"], "atrust")
                elif path.name == "licenses.zip":
                    with zipfile.ZipFile(path) as archive:
                        self.assertEqual(archive.namelist(), ["demo-lib-1/LICENSE"])
        text = self.work / "notes.md"
        text.write_text("Release notes", encoding="utf-8")
        return folder, text

    def test_publish_is_draft_until_every_digest_matches(self):
        for spec, broken in [(self.app, False), (self.plugin, False), (self.app, True), (self.plugin, True)]:
            folder, text = self.publish_inputs(spec, str(broken))
            packages = sorted(folder.iterdir())
            calls = []

            def fake_api(path, method="GET", data=None):
                if "?per_page=" in path:
                    return []
                if path == f"repos/{assets.SLUG}/commits/refs/tags/{spec.tag}":
                    self.assertEqual(method, "GET")
                    calls.append(("tag", None))
                    return {"sha": "sha"}
                calls.append((method, data))
                if method == "POST":
                    self.assertNotIn("target_commitish", data)
                    self.assertEqual(data["tag_name"], spec.tag)
                    self.assertTrue(data["draft"])
                    return {"id": 42}
                if method == "GET":
                    entries = [self.asset(p, spec.tag) for p in folder.iterdir()]
                    if broken:
                        entries[-1]["digest"] = None
                    return {"tag_name": spec.tag, "draft": True, "assets": entries}
                return {**data, "html_url": "test only", "tag_name": spec.tag,
                        "assets": [self.asset(p, spec.tag) for p in folder.iterdir()]}

            with patch.object(assets, "api", fake_api), patch.object(assets, "git", return_value="sha"), \
                    patch("subprocess.run") as command:
                if broken:
                    with self.assertRaises(ValueError):
                        assets.publish(spec, folder, text)
                else:
                    assets.publish(spec, folder, text)
                self.assertEqual([c[0] for c in calls], ["tag", "POST", "GET"] +
                                 ([] if broken else ["tag", "PATCH"]))
                command.assert_called_once_with(["gh", "release", "upload", spec.tag, "--repo", assets.SLUG,
                                                 *packages, folder / "checksums.txt"], check=True)
                if not broken:
                    self.assertEqual(calls[-1], ("PATCH", {"draft": False, "prerelease": bool(spec.plugin),
                                                          "make_latest": "false" if spec.plugin else "true"}))

    def test_desktop_reuses_only_matching_verified_standalone_binaries(self):
        folder, _ = self.publish_inputs(self.plugin, "reuse")
        release = dict(tag_name=self.plugin.tag, draft=False, prerelease=True,
                       assets=[self.asset(p, self.plugin.tag) for p in folder.iterdir()])

        def download(args, **kwargs):
            self.assertEqual(args[:4], ["gh", "release", "download", self.plugin.tag])
            name = args[args.index("--pattern") + 1]
            (Path(args[args.index("--dir") + 1]) / name).write_bytes((folder / name).read_bytes())

        for target in TARGETS:
            binary = assets.component_paths(target)["atrust"]
            current = {binary: dict(component="atrust", version=self.plugin.version, inputs="a"*64)}
            dest = self.work / "cache" / target.os / target.arch
            dest.mkdir(parents=True)
            cached = dest / Path(binary).name
            sources = {}
            with patch.object(components, "desktop_tag", return_value="v0.11.0"), \
                    patch.object(assets, "api", return_value=[release]), \
                    patch.object(subprocess, "run", side_effect=download), \
                    patch.object(Target, "verify_binary") as verify:
                components.restore_plugins(target, current, dest, self.app, sources)
                verify.assert_called_once()
                self.assertEqual(cached.read_bytes(), f"{target.arch}/{binary}".encode())
                source = sources.pop(binary)["source"]
                self.assertEqual((source["tag"], source["base"]), (self.plugin.tag, self.app.tag))
                cached.unlink()
                with patch.dict(current[binary], inputs="b"*64):
                    components.restore_plugins(target, current, dest, self.app, sources)
                self.assertFalse(cached.exists())
                self.assertFalse(sources)
                blob = folder / (self.plugin.asset(target) + ".parts")
                blob.write_bytes(b"!" + blob.read_bytes()[1:])
                components.restore_plugins(target, current, dest, self.app, sources)
                self.assertFalse(cached.exists())
                self.assertFalse(sources)
                verify.assert_called_once()

    def test_plugin_publish_rejects_missing_platform_or_unrelated_binary(self):
        folder, _ = self.publish_inputs(self.plugin, "untrusted")
        target = TARGETS[0]
        path = folder / (self.plugin.asset(target) + ".json")
        index = json.loads(path.read_bytes())
        index["files"][0]["path"] = target.executable
        path.write_text(json.dumps(index), encoding="utf-8")
        with self.assertRaises(ValueError):
            assets.inventory(self.plugin, folder)
        path.unlink()
        with self.assertRaises(ValueError):
            assets.inventory(self.plugin, folder)

    def test_missing_or_moved_tag_stops_before_draft(self):
        for case, response in [("missing", subprocess.CalledProcessError(1, "gh")),
                               ("moved", {"sha": "different"})]:
            folder, text = self.publish_inputs(self.app, case)
            with patch.object(assets, "git", return_value="sha"), patch("subprocess.run") as upload, \
                    patch.object(assets, "api", side_effect=[[], response]) as api:
                with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                    assets.publish(self.app, folder, text)
                api.assert_called_with(f"repos/{assets.SLUG}/commits/refs/tags/{self.app.tag}")
                upload.assert_not_called()

    def test_resume_old_sha_draft_rechecks_tag_after_upload(self):
        spec = self.app
        draft = {"id": 42, "tag_name": spec.tag, "draft": True, "name": spec.title, "assets": [],
                 "body": "Release notes\n<!-- pagalink-ci: sha -->", "target_commitish": "sha",
                 "author": {"login": "github-actions[bot]"}}
        for remote in ["sha", "moved"]:
            folder, text = self.publish_inputs(spec, remote)

            def fake_api(path, method="GET", data=None):
                if "?per_page=" in path:
                    return [draft]
                if path == f"repos/{assets.SLUG}/commits/refs/tags/{spec.tag}":
                    return {"sha": remote if upload.called else "sha"}
                if path == f"repos/{assets.SLUG}":
                    return {"default_branch": "main"}
                self.assertEqual(path, f"{assets.API}/42")
                entries = [self.asset(p, spec.tag) for p in folder.iterdir()]
                if method == "GET":
                    return dict(draft, assets=entries)
                self.assertEqual(method, "PATCH")
                self.assertEqual(remote, "sha")
                self.assertEqual(data["target_commitish"], "main")
                return dict(draft, **data, assets=entries, html_url="test only")

            with patch.object(assets, "git", return_value="sha"), patch("subprocess.run") as upload, \
                    patch.object(assets, "api", fake_api):
                if remote == "moved":
                    with self.assertRaisesRegex(ValueError, "remote tag"):
                        assets.publish(spec, folder, text)
                else:
                    assets.publish(spec, folder, text)
                self.assertIn("--clobber", upload.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
