"""Source path spellings shared by release builds and package checks."""
import os
from pathlib import Path
import shlex


def short_path(path):
    # aws-lc-sys uses GetShortPathNameW before passing sources to the compiler.
    if os.name != "nt":
        return path
    import ctypes
    get_short = ctypes.windll.kernel32.GetShortPathNameW
    size = get_short(str(path), None, 0)
    if size:
        buffer = ctypes.create_unicode_buffer(size)
        if 0 < get_short(str(path), buffer, size) < size:
            return Path(buffer.value)
    return path


def spellings(path):
    short = short_path(path)
    return dict.fromkeys((str(path), path.as_posix(), str(short), short.as_posix()))


def configure_aws_lc(env, mappings, arch):
    # rustc's remap flags do not reach __FILE__ in AWS-LC. The ARM64 builder
    # already locates clang-cl in Visual Studio. Limit overrides to this crate.
    if arch == "amd64":
        env.setdefault("AWS_LC_SYS_CC", "clang-cl")
    flags = [f"/clang:-ffile-prefix-map={source}={label}"
             for path, label in mappings for source in spellings(path)]
    if env.get("CC_SHELL_ESCAPED_FLAGS") or any(" " in flag for flag in flags):
        env["CC_SHELL_ESCAPED_FLAGS"] = "1"
        extra = shlex.join(flags)
    else:
        extra = " ".join(flags)
    env["AWS_LC_SYS_CFLAGS"] = (env.get("AWS_LC_SYS_CFLAGS", "") + " " + extra).strip()
