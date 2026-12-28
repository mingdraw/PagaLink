"""Offline tests. All commits are confined to a disposable repository."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import archives
import macos_preflight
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
                         "pagalink_v0.10.0_atrust_v0.1.8_macos_arm64.dmg")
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
            self.assertEqual(len(base), {"macos": 29, "linux": 26, "windows": 25}[target.os])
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

    def test_reuse_requires_trusted_run_and_exactly_six_bundles(self):
        repo = {"full_name": assets.SLUG}
        run = {"id": 31, "head_sha": "head", "head_branch": "main", "status": "completed",
               "conclusion": "success", "event": "workflow_dispatch", "path": ".github/workflows/verify.yml",
               "repository": repo, "head_repository": repo}
        names = [f"bundle-{t.os}_{t.arch}" for t in TARGETS]
        files = [{"name": name, "digest": "sha256:" + "0" * 64, "size_in_bytes": 1, "expired": False}
                 for name in names]

        def choose(candidate, entries):
            with patch.object(assets, "api", side_effect=[{"workflow_runs": [candidate]},
                              {"total_count": len(entries), "artifacts": entries}]):
                return assets.verified_run("head")

        self.assertEqual(choose(run, files), "31")
        helper = dict(files[0], name="ci-macos-amd64-preflight")
        self.assertEqual(choose(run, [*files, helper]), "31")
        self.assertEqual(choose(run, [*files, helper, helper]), "")
        self.assertEqual(choose(run, [*files[1:], helper]), "")
        for key, value in [("head_sha", "stale"), ("head_branch", "other"), ("event", "pull_request"),
                           ("head_repository", {"full_name": "fork/PagaLink"}), ("conclusion", "failure"),
                           ("path", ".github/workflows/other.yml")]:
            self.assertEqual(choose({**run, key: value}, files), "")
        for entries in [files[1:], files + [files[-1]], files + [dict(files[0], name="bundle-source")],
                        [dict(files[0], expired=True), *files[1:]],
                        [dict(files[0], digest=None), *files[1:]]]:
            self.assertEqual(choose(run, entries), "")

    def test_macos_preflight_uses_only_the_workspace_desktop_test(self):
        message = {"reason": "compiler-artifact", "target": {"name": "pagalink-desktop"},
                   "profile": {"test": True}, "executable": "desktop-test"}
        other = [json.dumps(dict(message, target={"name": "other"})),
                 json.dumps(dict(message, profile={"test": False})),
                 json.dumps({"reason": "build-finished", "success": True})]
        test = json.dumps(message)
        self.assertEqual(macos_preflight.desktop_test([*other, test]), Path("desktop-test"))
        for messages in (other, [test, test]):
            with self.assertRaises(ValueError):
                macos_preflight.desktop_test(messages)

    def test_macos_preflight_rejects_tampering_and_empty_test_filter(self):
        binary = self.work / "update-test"
        binary.write_bytes(self.binary(Target("macos", "amd64")))
        target = Target("macos", "amd64")
        with patch.object(macos_preflight.subprocess, "check_output", return_value="0 tests") as listing:
            with self.assertRaisesRegex(ValueError, "unexpected desktop test binary"):
                macos_preflight.check(binary, "0" * 64, self.work, target)
            listing.assert_not_called()
            with patch.object(Target, "verify_binary"), self.assertRaisesRegex(ValueError, "test is missing"):
                macos_preflight.check(binary, macos_preflight.digest(binary), self.work, target)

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
            (folder / spec.asset(target)).write_bytes(b"fixture")
        text = self.work / "notes.md"
        text.write_text("Release notes", encoding="utf-8")
        return folder, text

    def test_publish_is_draft_until_every_digest_matches(self):
        for spec, broken in [(self.app, False), (self.plugin, False), (self.app, True)]:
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
