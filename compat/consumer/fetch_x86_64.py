#!/usr/bin/env python3
"""Fetch and verify the pinned downstream consumer source archive."""

from __future__ import annotations

import argparse
import hashlib
import sys
import tomllib
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = Path(__file__).with_name("manifest.toml")
ARCHIVE = ROOT / ".work/x86_64/downstream-consumer/zlib-1.3.1.tar.gz"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ARCHIVE)
    arguments = parser.parse_args()
    pin = tomllib.loads(MANIFEST.read_text(encoding="utf-8"))["zlib"]
    output = arguments.output
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.is_symlink() or (output.exists() and not output.is_file()):
        raise SystemExit(f"consumer source archive is not a regular file: {output}")
    if not output.exists() or sha256(output) != pin["sha256"]:
        staging = output.with_name(f".{output.name}.part-{str(__import__('os').getpid())}")
        try:
            with urllib.request.urlopen(pin["source_url"], timeout=60) as response, staging.open("wb") as stream:
                while block := response.read(1 << 20):
                    stream.write(block)
            if sha256(staging) != pin["sha256"]:
                raise SystemExit("downloaded consumer source archive differs from its pin")
            staging.replace(output)
        finally:
            staging.unlink(missing_ok=True)
    if sha256(output) != pin["sha256"]:
        print("downstream consumer source: FAIL (archive differs from its pin)", file=sys.stderr)
        return 1
    print(f"downstream consumer source: PASS ({pin['version']}; {output})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
