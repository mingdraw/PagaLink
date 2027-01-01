"""Produce and re-read the native desktop formats used by both release channels."""
from contextlib import contextmanager
import gzip
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile

from archives import NETWORK_PROOF, expected_files, place, validate_stage

LIMIT = 1024**3


@contextmanager
def mount_image(archive):
    if sys.platform != "darwin":
        raise ValueError("mount a desktop image on macOS")
    with tempfile.TemporaryDirectory(prefix="PagaLink image ") as mount:
        subprocess.run(["/usr/bin/hdiutil", "attach", "-readonly", "-nobrowse", "-noautoopen",
                        "-mountpoint", mount, archive.absolute()], check=True, timeout=120,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        try:
            yield Path(mount)
        finally:
            for attempt in range(5):
                result = subprocess.run(["/usr/bin/hdiutil", "detach", mount], timeout=30,
                                        stdout=subprocess.DEVNULL)
                if result.returncode == 0:
                    break
                if attempt == 4:
                    result.check_returncode()
                time.sleep(0.5)


def _create_dmg(volume, archive):
    command = ["/usr/bin/hdiutil", "create", "-srcfolder", volume, "-volname",
               "PagaLink", "-fs", "HFS+", "-format", "UDZO", archive]
    for delay in (2, 4, 8, None):
        result = subprocess.run(command, timeout=240, env={**os.environ, "LC_ALL": "C"},
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, errors="replace")
        print(result.stdout, end="", flush=True)
        if result.returncode == 0:
            return
        if (delay is None or result.returncode != 1
                or "hdiutil: create failed - Resource busy" not in result.stdout.splitlines()):
            result.check_returncode()
        # Only the private staging path can contain a partial image from this attempt.
        archive.unlink(missing_ok=True)
        print(f"Retrying DMG creation in {delay}s", flush=True)
        time.sleep(delay)


def pack(root, output, target):
    names = sorted(validate_stage(root, target))
    if root.name != target.root:
        raise ValueError("unexpected app folder")
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        archive = Path(tmp) / output.name
        if target.mac:
            # The installer copies only PagaLink.app, never the Applications shortcut.
            volume = Path(tmp) / "volume"
            volume.mkdir()
            shutil.copytree(root, volume / root.name, symlinks=True)
            (volume / "Applications").symlink_to("/Applications")
            _create_dmg(volume, archive)
            subprocess.run(["/usr/bin/hdiutil", "verify", archive], check=True, timeout=120,
                           stdout=subprocess.DEVNULL)
        elif target.os == "linux":
            with archive.open("xb") as out, gzip.GzipFile(fileobj=out, filename="", mode="wb",
                                                          mtime=0, compresslevel=6) as compressed, \
                    tarfile.open(mode="w|", fileobj=compressed, format=tarfile.USTAR_FORMAT) as tar:
                for name in names:
                    item = tarfile.TarInfo(f"{target.root}/{name}")
                    item.mode = 0o755 if name in target.executables else 0o644
                    item.size = (root / name).stat().st_size
                    with (root / name).open("rb") as source:
                        tar.addfile(item, source)
        else:
            with zipfile.ZipFile(archive, "x") as z:
                for name in names:
                    place(z, root / name, f"{target.root}/{name}")
        if not 0 < archive.stat().st_size <= LIMIT // 2:
            raise ValueError("desktop archive exceeds the updater limit")
        archive.replace(output)


def unpack_base(archive, dest, target):
    """Materialize exactly the allowed files in a new folder. Never extract links."""
    root = dest / target.root
    allowed = {f"{target.root}/{path}": path for path in expected_files(target)}
    # Local builds and older plugin baselines may predate release attestations.
    optional = set()
    if not target.mac:
        name = f"{target.root}/{NETWORK_PROOF}"
        allowed[name] = NETWORK_PROOF
        optional.add(name)
    remaining = LIMIT

    def copy(name, size, source):
        nonlocal remaining
        rel = allowed.pop(name, None)
        if rel is None or not 0 < size <= remaining or (rel == NETWORK_PROOF and size > 128 * 1024):
            raise ValueError(f"unexpected baseline file or size: {name}")
        remaining -= size
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as output:
            shutil.copyfileobj(source, output)
        if path.stat().st_size != size:
            raise ValueError("invalid member length")
        if rel in target.executables and target.os != "windows":
            path.chmod(0o755)

    if root.exists() or root.is_symlink() or dest.is_symlink():
        raise ValueError("choose an unused baseline directory")
    if target.mac:
        with mount_image(archive) as mount:
            source = mount / target.root
            validate_stage(source, target)
            for name in sorted(allowed):
                path = mount / name
                with path.open("rb") as reader:
                    copy(name, path.stat().st_size, reader)
        subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", root], check=True)
    elif target.os == "linux":
        with tarfile.open(archive, "r:gz") as tar:
            for item in tar:
                if item.type != tarfile.REGTYPE or item.pax_headers or item.linkname or (
                        item.mode != (0o755 if allowed.get(item.name) in target.executables else 0o644)):
                    raise ValueError("unexpected tar member")
                with tar.extractfile(item) as reader:
                    copy(item.name, item.size, reader)
    else:
        with zipfile.ZipFile(archive) as z:
            names = set(z.namelist())
            if len(z.infolist()) != len(names) or names not in (allowed.keys(), allowed.keys() - optional):
                raise ValueError("unexpected baseline file list")
            for item in z.infolist():
                if not stat.S_ISREG(item.external_attr >> 16) or item.flag_bits & 1:
                    raise ValueError("unsafe baseline member")
                with z.open(item) as reader:
                    copy(item.filename, item.file_size, reader)
    if allowed.keys() - optional:
        raise ValueError("incomplete desktop archive")
    validate_stage(root, target)
    return root
