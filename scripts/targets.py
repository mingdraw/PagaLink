"""Desktop host, portable layout, native executables and published filenames."""
from dataclasses import dataclass
import os
from pathlib import Path
import platform
import sys
import tomllib

from plugins import ROOT, PLUGINS

FORMATS = {"linux": "tar.gz", "macos": "dmg", "windows": "zip"}
ARCHES = ("amd64", "arm64")


@dataclass(frozen=True)
class Target:
    os: str
    arch: str

    def __post_init__(self):
        if self.os not in FORMATS or self.arch not in ARCHES:
            raise ValueError(f"unsupported platform {self.os} {self.arch}")

    @property
    def mac(self):
        return self.os == "macos"

    @property
    def root(self):
        if self.mac:
            return "PagaLink.app"
        if self.os == "linux":
            return "PagaLink-Linux-" + self.arch
        return "PagaLink-Windows-" + ("x64" if self.arch == "amd64" else self.arch)

    @property
    def suffix(self):
        return ".exe" if self.os == "windows" else ""

    @property
    def msvc(self):
        if self.os != "windows":
            raise ValueError("MSVC is only used for Windows builds")
        return ("aarch64" if self.arch == "arm64" else "x86_64") + "-pc-windows-msvc"

    def release_dir(self):
        target = ROOT / os.environ.get("CARGO_TARGET_DIR", "target")
        if self.os == "windows":
            target /= self.msvc
        return target / "release"

    @property
    def executable(self):
        return "Contents/MacOS/PagaLink" if self.mac else "PagaLink" + self.suffix

    @property
    def executables(self):
        names = ["PagaLink", *PLUGINS.values()]
        if self.mac:
            names.append("PagaLinkTunnel")
        else:
            names.append("pagalink-network-service")
        return {("Contents/MacOS/" if self.mac else "") + n + self.suffix for n in names}

    def asset(self, version):
        return f"pagalink_{version}_{self.os}_{self.arch}.{FORMATS[self.os]}"

    def verify_binary(self, path: Path):
        with path.open("rb") as f:
            data = f.read(64)
            arm = self.arch == "arm64"
            if self.mac:
                valid = (data[:4] == bytes.fromhex("cffaedfe") and
                         int.from_bytes(data[4:8], "little") == (0x100000c if arm else 0x1000007))
            elif self.os == "linux":
                valid = (data[:6] == b"\x7fELF\x02\x01" and
                         int.from_bytes(data[18:20], "little") == (183 if arm else 62))
            else:
                f.seek(int.from_bytes(data[60:64], "little"))
                pe = f.read(6)
                valid = (data[:2] == b"MZ" and pe[:4] == b"PE\0\0" and
                         int.from_bytes(pe[4:], "little") == (0xaa64 if arm else 0x8664))
            if len(data) != 64 or not valid:
                raise ValueError(f"not a {self.os} {self.arch} executable: {path.name}")
        if self.os != "windows" and not os.access(path, os.X_OK):
            raise ValueError(f"missing execute permission: {path.name}")


TARGETS = tuple(Target(system, arch) for system in FORMATS for arch in ARCHES)


def native():
    system = {"darwin": "macos", "win32": "windows", "linux": "linux"}.get(sys.platform)
    arch = {"amd64": "amd64", "x86_64": "amd64", "arm64": "arm64",
            "aarch64": "arm64"}.get(platform.machine().lower())
    if not system or not arch:
        raise ValueError("unsupported desktop host")
    target = Target(system, arch)
    expected = os.environ.get("PAGALINK_TARGET")
    if expected and expected != f"{system}_{arch}":
        raise ValueError(f"expected {expected}, running on {system}_{arch}")
    return target


def desktop_tag():
    return "v" + tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]


if __name__ == "__main__":
    print(native().release_dir() if sys.argv[1:] == ["--release-dir"] else native().root)
