#!/usr/bin/env python3
"""Install the pinned static XSH release binaries into a development image.

The AArch64 Dockerfiles run this to download the ``[xsh_release]`` pins of
``compat/upstreams.toml``. The x86-64 image builder downloads through its own
sources lock and calls ``install`` with the verified files.
"""
from __future__ import annotations

import argparse
import hashlib
import shutil
import struct
import subprocess
import tempfile
import tomllib
import urllib.request
from pathlib import Path

PROGRAMS = ("xsh", "xsht")
PT_INTERP = 3
# `xsht` has no `--version`; its help output starts with the version line.
VERSION_ARGUMENTS = {"xsh": "--version", "xsht": "--help"}


def require_static(binary: bytes, name: str) -> None:
    """Reject anything but a 64-bit little-endian ELF without a program interpreter."""
    if binary[:6] != b"\x7fELF\x02\x01":
        raise SystemExit(f"{name} is not a 64-bit little-endian ELF executable")
    offset, = struct.unpack_from("<Q", binary, 0x20)
    entry_size, count = struct.unpack_from("<HH", binary, 0x36)
    for index in range(count):
        segment_type, = struct.unpack_from("<I", binary, offset + index * entry_size)
        if segment_type == PT_INTERP:
            raise SystemExit(f"{name} requests an ELF interpreter; the image takes static binaries only")


def require_revision(output: str, name: str, revision: str) -> str:
    """Return the version line of ``output`` if it names this program and revision."""
    words = output.partition("\n")[0].split()
    if len(words) != 3 or words[0] != name or words[2] != f"({revision})":
        raise SystemExit(f"{name} reports {' '.join(words)!r}; pinned revision is {revision}")
    return " ".join(words)


def install(downloads: dict[str, Path], directory: Path, revision: str) -> None:
    """Install verified binaries and require each to report the pinned revision."""
    directory.mkdir(parents=True, exist_ok=True)
    for name in PROGRAMS:
        require_static(downloads[name].read_bytes(), name)
        destination = directory / name
        shutil.copyfile(downloads[name], destination)
        destination.chmod(0o755)
        output = subprocess.check_output([str(destination), VERSION_ARGUMENTS[name]], text=True)
        print(require_revision(output, name, revision))


def download(source: str, sha256: str, destination: Path) -> None:
    if not source.startswith("https://"):
        raise SystemExit(f"XSH source is not an https URL: {source}")
    with urllib.request.urlopen(source, timeout=300) as response, destination.open("wb") as output:
        shutil.copyfileobj(response, output, 1 << 20)
    actual = hashlib.sha256(destination.read_bytes()).hexdigest()
    if actual != sha256:
        raise SystemExit(f"{source}: SHA-256 {actual} differs from the pinned {sha256}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pins", type=Path, required=True,
                        help="TOML file with the [xsh_release] pins (compat/upstreams.toml)")
    parser.add_argument("--architecture", required=True, choices=("x86_64", "aarch64"),
                        help="which release binaries to install")
    parser.add_argument("--directory", type=Path, default=Path("/usr/local/bin"),
                        help="destination directory (default: %(default)s)")
    args = parser.parse_args()
    release = tomllib.loads(args.pins.read_text(encoding="utf-8"))["xsh_release"]
    with tempfile.TemporaryDirectory() as scratch:
        downloads = {}
        for name in PROGRAMS:
            pin = release[args.architecture][name]
            downloads[name] = Path(scratch) / name
            download(pin["source"], pin["sha256"], downloads[name])
            downloads[name].chmod(0o755)
        install(downloads, args.directory, release["revision"])


if __name__ == "__main__":
    main()
