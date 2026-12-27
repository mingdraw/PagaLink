"""Offline tests. All commits are confined to a disposable repository."""
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from archives import expected_files, record
import release_assets as assets
from release_notes import Release, REPO, notes, previous, summarize, validate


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
        self.assertEqual(self.app.asset("Windows-x64"), "PagaLink-Windows-x64.zip")
        self.assertEqual(self.plugin.asset("macOS-arm64"), "PagaLink-v0.10.0-atrust-v0.1.8-macOS-arm64.zip")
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
        for text in ["old summary", "internal", "cleanup", "构建 50", "through:"]:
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

    def test_baseline_is_exact_and_cannot_escape(self):
        for mac in [True, False]:
            zip_path = self.work / f"{mac}.zip"
            name = "PagaLink.app" if mac else "PagaLink-Windows-x64"
            with zipfile.ZipFile(zip_path, "w") as z:
                for rel in expected_files(mac):
                    record(z, f"{name}/{rel}", b"fixture")
            assets.unpack_base(zip_path, self.work / str(mac), mac)
            with zipfile.ZipFile(zip_path, "a") as z:
                record(z, f"{name}/../../extra", b"reject")
            with self.assertRaises(ValueError):
                assets.unpack_base(zip_path, self.work / str(mac), mac)
            self.assertFalse((self.work / "extra").exists())

    def test_large_groups_link_to_remaining_commits(self):
        body = summarize([(f"fix: 修复第{i}处", "") for i in range(30)])
        self.assertIn("另有 6 项问题修复", body)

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
        path = self.work / "PagaLink-macOS-arm64.zip"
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

    def test_publish_is_draft_until_every_digest_matches(self):
        for spec, broken in [(self.app, False), (self.plugin, False), (self.app, True)]:
            folder = self.work / (spec.tag + str(broken))
            folder.mkdir()
            for name in [spec.asset("Windows-x64"), spec.asset("macOS-arm64"), "PagaLink-source.zip"]:
                (folder / name).write_bytes(b"fixture")
            text = self.work / "notes.md"
            text.write_text("Release notes", encoding="utf-8")
            calls = []

            def fake_api(path, method="GET", data=None):
                if "?per_page=" in path:
                    return []
                calls.append((method, data))
                if method == "POST":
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
                self.assertTrue(calls[0][1]["draft"])
                self.assertEqual(command.call_count, 1)
                if broken:
                    self.assertNotIn("PATCH", [c[0] for c in calls])
                else:
                    self.assertEqual(calls[-1], ("PATCH", {"draft": False, "prerelease": bool(spec.plugin),
                                                          "make_latest": "false" if spec.plugin else "true"}))


if __name__ == "__main__":
    unittest.main()
