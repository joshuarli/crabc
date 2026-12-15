"""Verify the ARM qualification artifact from laputa-systems/forge run 49644025625."""

import hashlib
import json
from pathlib import Path
import tarfile


def verify(path: Path, expected: str) -> None:
    with path.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if actual != expected:
        raise SystemExit(f"{path}: expected {expected}, got {actual}")
    print(actual, path)


root = Path(".work/xsh-forge-qualification")
name = "forge-0.2.1.nightly20261109-aarch64-unknown-linux-musl"
manifest = root / f"{name}.manifest.json"
verify(manifest, "944603b74363e4ebadd3596be13dab8a6ef697a570bfa21df95fbc7f4bc9b465")
metadata = json.loads(manifest.read_bytes())
if metadata["source_revision"] != "4aafc5139434441d93bc3f4465a5f8012d062de0":
    raise SystemExit(f"unexpected Forge source revision {metadata['source_revision']}")
archive = root / f"{name}.tar.xz"
verify(archive, "5a99f2daaea59c6ab0a77494f556126575573b720baa4d63615af9b0cbcfe4ad")
with tarfile.open(archive) as bundle:
    bundle.extractall(root, filter="data")
for path, digest in metadata["files"].items():
    verify(root / name / path, digest)
