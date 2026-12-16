"""Verify the native qualification artifacts from laputa-systems/forge run 49644025625."""

import hashlib
import json
from pathlib import Path
import platform
import sys
import tarfile


def verify(path: Path, expected: str) -> None:
    with path.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if actual != expected:
        raise SystemExit(f"{path}: expected {expected}, got {actual}")
    print(actual, path)


root = Path(".work/xsh-forge-qualification")
arch = sys.argv[1]
if platform.machine() != arch:
    raise SystemExit(f"expected native {arch}, got {platform.machine()}")
manifest_sha, archive_sha = {
    "x86_64": (
        "437b61f953b2e046e7b6b2ef48e0802858873dabb161405b45171158521a7d92",
        "f1e6b5eabbfdab0f945f46a96241996e49e8486866fbfe315d434e6906d270fa",
    ),
    "aarch64": (
        "944603b74363e4ebadd3596be13dab8a6ef697a570bfa21df95fbc7f4bc9b465",
        "5a99f2daaea59c6ab0a77494f556126575573b720baa4d63615af9b0cbcfe4ad",
    ),
}[arch]
target = f"{arch}-unknown-linux-musl"
name = f"forge-0.2.1.nightly20261109-{target}"
manifest = root / f"{name}.manifest.json"
verify(manifest, manifest_sha)
metadata = json.loads(manifest.read_bytes())
if metadata["source_revision"] != "4aafc5139434441d93bc3f4465a5f8012d062de0":
    raise SystemExit(f"unexpected Forge source revision {metadata['source_revision']}")
archive = root / f"{name}.tar.xz"
if metadata["target"] != target or metadata["archive_sha256"] != archive_sha:
    raise SystemExit("unexpected Forge target or archive digest")
verify(archive, archive_sha)
with tarfile.open(archive) as bundle:
    bundle.extractall(root, filter="data")
for path, digest in metadata["files"].items():
    verify(root / name / path, digest)
