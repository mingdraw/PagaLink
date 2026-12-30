"""Offline component reuse and incremental release checks on all six layouts."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch

import archives
import components
import release_assets
from plugins import PLUGINS
from release_notes import Release
from targets import TARGETS, Target


class Components(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.spec = Release("v0.2.0", None, "0.2.0", "0.2.0")

    def fixture(self, target):
        root = self.folder / target.root
        for name in archives.expected_files(target):
            file = root / name
            file.parent.mkdir(exist_ok=True, parents=True)
            file.write_bytes(name.encode())
        if not target.mac:
            proof = root / archives.NETWORK_PROOF
            proof.parent.mkdir(parents=True, exist_ok=True)
            proof.write_bytes(b'{"fixture":true}')
        archive = self.folder / self.spec.asset(target)
        archive.write_bytes(archive.name.encode())
        inputs = {name: dict(component=key, version="1.0.0", inputs="a"*64)
                  for key, name in components.component_paths(target).items()}
        with patch.object(Target, "verify_binary"):
            components.write_assets(root, target, archive, inputs)
        return root, archive, inputs

    def test_layouts_streams_and_release_gate(self):
        output = self.folder / "assets"
        output.mkdir()
        for target in TARGETS:
            root, archive, inputs = self.fixture(target)
            data = archive.with_name(archive.name + ".parts")
            index = archive.with_name(archive.name + ".json")
            manifest = json.loads(index.read_bytes())
            self.assertEqual(manifest["archive_sha256"], release_assets.digest(archive))
            self.assertEqual(manifest["parts_sha256"], release_assets.digest(data))
            blob = data.read_bytes()
            offset = 0
            self.assertEqual(set(components.select(manifest, inputs)), set(inputs))
            for file in manifest["files"]:
                self.assertEqual(file["offset"], offset)
                end = offset + file["length"]
                payload = gzip.decompress(blob[offset:end])
                self.assertEqual(payload, (root / file["path"]).read_bytes())
                self.assertEqual(file["size"], len(payload))
                self.assertEqual(file["sha256"], hashlib.sha256(payload).hexdigest())
                offset = end
            self.assertEqual(offset, len(blob))
            for file in (archive, data, index):
                file.rename(output / file.name)
        files = release_assets.inventory(self.spec, output)
        self.assertEqual(len(files), 19)
        (output / "checksums.txt").unlink()
        parts = next(output.glob("*.parts"))
        parts.write_bytes(b"bad")
        with self.assertRaises(ValueError):
            release_assets.inventory(self.spec, output)
        parts.unlink()
        with self.assertRaises(ValueError):
            release_assets.inventory(self.spec, output)

    def test_identity_requires_version_and_build_inputs(self):
        target = Target("linux", "amd64")
        _, archive, inputs = self.fixture(target)
        index = json.loads(archive.with_name(archive.name + ".json").read_bytes())
        paths = components.component_paths(target)
        inputs[paths["network"]]["version"] = "1.1.0"
        inputs[paths["atrust"]]["inputs"] = "b"*64
        self.assertEqual(set(components.select(index, inputs)),
                         set(inputs) - {paths["network"], paths["atrust"]})

    def test_incomplete_restore_is_discarded(self):
        dest = self.folder / "cache"
        def restore(target, current, directory):
            (directory / "plugin").write_bytes(b"partial")
            raise ValueError("mismatch")
        with patch.dict(os.environ, PAGALINK_COMPONENTS=str(dest)), \
                patch.object(components, "identity", return_value={"plugin": {}}), \
                patch.object(components, "restore", restore):
            components.prepare(Target("linux", "amd64"))
        self.assertFalse((dest / "plugin").exists())
        self.assertEqual(json.loads((dest / "reused.json").read_bytes()), [])

    def test_release_build_skips_verified_bins_only(self):
        for missing in (set(), {"atrust"}, {"network"}, {*PLUGINS, "network"}):
            reused = list(({*PLUGINS, "network"}) - missing)
            (self.folder / "reused.json").write_text(json.dumps(reused), encoding="utf-8")
            with patch.dict(os.environ, PAGALINK_COMPONENTS=str(self.folder)), \
                    patch.object(sys, "argv", ["build-release.py"]), \
                    patch("targets.native", return_value=Target("windows", "amd64")), \
                    patch("subprocess.run") as run:
                runpy.run_path(str(Path(__file__).with_name("build-release.py")))
            calls = [call.args[0] for call in run.call_args_list]
            self.assertEqual(len(calls), 1 + len(missing))
            self.assertIn("pagalink-desktop", calls[0])
            self.assertEqual([cmd[-1] for cmd in calls if "--bin" in cmd],
                             [PLUGINS[p] for p in PLUGINS if p in missing])
            self.assertEqual(any("pagalink-network-service" in cmd for cmd in calls),
                             "network" in missing)


if __name__ == "__main__":
    unittest.main()
