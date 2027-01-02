"""Exercise independent component upgrades without rebuilding or running the app."""
import runpy
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import notices
from archives import read_dependencies, record


def inventory(folder, rows):
    table = ["name\tversion\tlicense\trepository\tnotice_files\tcomponents"]
    with zipfile.ZipFile(folder / "licenses.zip", "w") as archive:
        for name, version, owners in rows:
            table.append(f"{name}\t{version}\tMIT\tfixture\t1\t{owners}")
            record(archive, f"{name}-{version}/LICENSE", f"{name} {version}".encode())
    (folder / "dependencies.tsv").write_text("\n".join(table) + "\n", encoding="utf-8")


class PluginUpdate(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        inventory(self.base, [
            ("shared", "1", "atrust,easyconnect"),
            ("common", "1", "atrust,desktop"),
            ("removed", "1", "atrust"),
            ("retained", "1", "easyconnect"),
        ])

    def test_upgrading_one_consumer_keeps_both_versions_until_the_last_upgrade(self):
        def collect(folder, plugin):
            inventory(folder, [("shared", "2", plugin), ("common", "1", plugin)])

        with patch.object(notices, "NOTICES", ()), patch.object(notices, "collect", collect):
            notices.update_notices(self.base, "atrust")
            self.assert_inventory({
                "shared-1": "easyconnect", "shared-2": "atrust",
                "common-1": "atrust,desktop", "retained-1": "easyconnect",
            })
            notices.update_notices(self.base, "easyconnect")
            self.assert_inventory({
                "shared-2": "atrust,easyconnect", "common-1": "atrust,desktop,easyconnect",
            })

    def assert_inventory(self, expected):
        rows = read_dependencies(self.base)
        self.assertEqual({f"{r['name']}-{r['version']}": r["components"] for r in rows}, expected)
        with zipfile.ZipFile(self.base / "licenses.zip") as archive:
            self.assertCountEqual(archive.namelist(), [key + "/LICENSE" for key in expected])
            for key in expected:
                self.assertEqual(archive.read(key + "/LICENSE"), key.replace("-", " ").encode())

    def test_incompatible_inventory_cannot_silently_drop_another_component(self):
        manifest = self.base / "dependencies.tsv"
        original = manifest.read_text(encoding="utf-8")
        for text in [original.replace("components", "legacy"),
                     original.replace("easyconnect", "unknown"),
                     original + original.splitlines()[1] + "\n"]:
            manifest.write_text(text, encoding="utf-8")
            with self.assertRaises(ValueError):
                notices.update_notices(self.base, "atrust")
            self.assertEqual(manifest.read_text(encoding="utf-8"), text)

    def test_unrelated_vendor_notice_is_never_overwritten(self):
        name = "third_party/ec-compat/PAGALINK.md"
        path = self.base / name
        path.parent.mkdir(parents=True)
        path.write_bytes(b"another release")
        with patch.object(notices, "NOTICES", (name,)):
            with self.assertRaisesRegex(ValueError, "unrelated vendor notice"):
                notices.update_notices(self.base, "atrust")
        self.assertEqual(path.read_bytes(), b"another release")

    def test_release_preserves_other_vendors_and_checks_their_original_bytes(self):
        name = "third_party/tailscale-rs/PAGALINK.md"
        original = self.base / "verified"
        for folder in (self.base, original):
            path = folder / name
            path.parent.mkdir(parents=True)
            path.write_bytes(b"original desktop notice")

        def collect(folder, plugin):
            inventory(folder, [("new", "2", plugin)])
            (folder / name).parent.mkdir(parents=True)
            (folder / name).write_bytes((notices.ROOT / name).read_bytes())

        with patch.object(notices, "NOTICES", (name,)), patch.object(notices, "collect", collect):
            notices.update_notices(self.base, "atrust", baseline=original)
            self.assertEqual((self.base / name).read_bytes(), (original / name).read_bytes())
            (self.base / name).write_bytes(b"unexpected change")
            with self.assertRaisesRegex(ValueError, "unrelated vendor notice"):
                notices.update_notices(self.base, "atrust", baseline=original)
            notices.update_notices(self.base, "tailscale", baseline=original)
            self.assertEqual((self.base / name).read_bytes(), (notices.ROOT / name).read_bytes())
            self.assertEqual((original / name).read_bytes(), b"original desktop notice")
        self.assertEqual(notices.notice_reference("LICENSE", "atrust", original), notices.ROOT / "LICENSE")

    def test_each_new_plugin_is_checked_against_the_unchanged_base_and_its_own_graph(self):
        script = str(Path(__file__).with_name("update-plugin.py"))
        updated = self.base / "updated"
        updated.mkdir()
        for plugin in ("forticlient", "anyconnect", "tailscale", "pagagateway", "mihomo"):
            with self.subTest(plugin=plugin):
                inventory(self.base, [
                    ("old", "1", plugin), ("shared", "1", f"atrust,{plugin}"),
                    ("unrelated", "5", "desktop,easyconnect"),
                ])
                expected = [
                    ("shared", "1", "atrust"), ("shared", "2", plugin),
                    ("unrelated", "5", "desktop,easyconnect"),
                ]
                fresh = {("shared", "2"): {plugin}}
                with patch.object(notices, "shipping_packages", return_value=(None, None, fresh)) as graph:
                    verify = runpy.run_path(script)["verify_update"]
                    inventory(updated, expected)
                    verify(self.base, updated, plugin)
                    graph.assert_called_once_with(plugin=plugin, offline=True)
                    for changed in (expected[:-1], expected[1:], expected[::2],
                                    expected + [("extra", "1", plugin)]):
                        inventory(updated, changed)
                        with self.assertRaisesRegex(ValueError, "component inventory"):
                            verify(self.base, updated, plugin)

    def test_verified_app_move_retries_brief_windows_locks(self):
        move = runpy.run_path(str(Path(__file__).with_name("update-plugin.py")))["move_verified_app"]
        app = self.base / "pending"
        app.mkdir()
        (app / "verified").write_bytes(b"original")
        destination = self.base / "published"
        errors = []
        for code in (5, 32, 33):
            error = PermissionError()
            error.winerror = code
            errors.append(error)
        rename = Path.rename

        def locked(path, dest):
            if errors:
                raise errors.pop(0)
            return rename(path, dest)

        with patch.object(Path, "rename", locked), patch("time.sleep") as sleep:
            move(app, destination)
        self.assertEqual(sleep.call_count, 3)
        self.assertFalse(app.exists())
        self.assertEqual((destination / "verified").read_bytes(), b"original")

    def test_verified_app_move_fails_closed_for_other_or_persistent_errors(self):
        move = runpy.run_path(str(Path(__file__).with_name("update-plugin.py")))["move_verified_app"]
        destination = self.base / "published"
        for code, occupied, retries in ((None, False, 0), (123, False, 0), (5, False, 6), (5, True, 0)):
            with self.subTest(code=code, occupied=occupied):
                if occupied:
                    destination.mkdir()
                error = PermissionError()
                if code is not None:
                    error.winerror = code
                with patch.object(Path, "rename", side_effect=error) as rename, patch("time.sleep") as sleep:
                    with self.assertRaises(PermissionError) as caught:
                        move(self.base / "pending", destination)
                self.assertIs(caught.exception, error)
                self.assertEqual(rename.call_count, retries + 1)
                self.assertEqual(sleep.call_count, retries)


if __name__ == "__main__":
    unittest.main()
