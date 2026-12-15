"""Verify the ARM qualification artifact from laputa-systems/forge run 49599185961."""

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
verify(manifest, "f2b19ca62a8aaf67b6d4929bfc1f9b34f3dd7087ded4acc8fd370698b8409223")
metadata = json.loads(manifest.read_bytes())
if metadata["source_revision"] != "634c02614887237c7b9278bfde834e783db69abf":
    raise SystemExit(f"unexpected Forge source revision {metadata['source_revision']}")
archive = root / f"{name}.tar.xz"
verify(archive, "5d6e67bbccb7da2ae38905c5a111c7b70e2caece9db7413a2a1987a4f3e33462")
with tarfile.open(archive) as bundle:
    bundle.extractall(root, filter="data")
for path, digest in metadata["files"].items():
    verify(root / name / path, digest)
