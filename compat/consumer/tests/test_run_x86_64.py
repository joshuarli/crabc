#!/usr/bin/env python3
"""Behavior checks for the downstream consumer runner's archive boundary."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import tarfile
import tempfile
import unittest
from pathlib import Path

RUNNER = Path(__file__).resolve().parents[1] / "run_x86_64.py"


def load_runner():
    spec = importlib.util.spec_from_file_location("downstream_consumer_runner", RUNNER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ArchiveBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.runner = load_runner()
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def archive(self, members: list[tarfile.TarInfo]) -> Path:
        path = self.root / "source.tar.gz"
        with tarfile.open(path, "w:gz") as output:
            for member in members:
                if member.isdir():
                    output.addfile(member)
                else:
                    payload = b"payload"
                    member.size = len(payload)
                    output.addfile(member, io.BytesIO(payload))
        return path

    def test_verify_archive_rejects_a_changed_source(self) -> None:
        path = self.root / "zlib.tar.gz"
        path.write_bytes(b"not the pinned archive")
        with self.assertRaisesRegex(self.runner.ConsumerError, "differs from its pin"):
            self.runner.verify_archive(path, {"sha256": hashlib.sha256(b"other").hexdigest()})

    def test_verify_archive_accepts_the_pinned_bytes(self) -> None:
        path = self.root / "zlib.tar.gz"
        path.write_bytes(b"pinned archive")
        self.runner.verify_archive(path, {"sha256": hashlib.sha256(b"pinned archive").hexdigest()})

    def test_safe_extract_rejects_parent_traversal(self) -> None:
        member = tarfile.TarInfo("../escape")
        path = self.archive([member])
        with self.assertRaisesRegex(self.runner.ConsumerError, "unsafe path"):
            self.runner.safe_extract(path, self.root / "out")

    def test_safe_extract_writes_a_regular_file(self) -> None:
        member = tarfile.TarInfo("zlib-1.3.1/LICENSE")
        path = self.archive([member])
        destination = self.root / "out"
        destination.mkdir()
        self.runner.safe_extract(path, destination)
        self.assertEqual((destination / "zlib-1.3.1/LICENSE").read_bytes(), b"payload")


if __name__ == "__main__":
    unittest.main()
