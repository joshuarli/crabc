"""Installed products must identify the native bitmap allocator and its source."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "compat/x86_64"))
import installed_allocator_backend as allocator
from native_shadow_receipt import ReceiptError


class InstalledAllocatorBackendTests(unittest.TestCase):
    def test_production_backend_agrees(self) -> None:
        self.assertEqual(allocator.selected_backend("bitmap", "bitmap", "bitmap"), "bitmap")

    def test_mixed_unknown_and_missing_products_are_rejected(self) -> None:
        for backend in (None, "", "accepted-" "c", "native-shadow", "native", "pinned-c-evidence", "unknown", {}, []):
            with self.subTest(backend=backend), self.assertRaisesRegex(ReceiptError, "unsupported"):
                allocator.selected_backend("bitmap", backend)
        with self.assertRaisesRegex(ReceiptError, "unsupported"):
            allocator.selected_backend()


class InstalledAllocatorProvenanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        upstream = self.root / "crabc-allocator/PROVENANCE.md"
        upstream.parent.mkdir()
        upstream.write_bytes(b"reviewed upstream source")
        self.marker = {"path": "crabc-allocator/PROVENANCE.md",
                       "sha256": hashlib.sha256(upstream.read_bytes()).hexdigest()}
        self.state = {"allocator_backend": "bitmap"}
        self.provenance = self.state | {"native_allocator": self.marker, "accepted_allocator": None}
        self.static = {"allocator_backend": {"implementation": "Crabc Rust bitmap allocator",
                                              "upstream_sha256": self.marker["sha256"]}}

    def test_bitmap_requires_the_actual_source_marker(self) -> None:
        for marker in (None, {}, self.marker | {"sha256": "0" * 64},
                       self.marker | {"path": "other/PROVENANCE.md"}):
            with self.subTest(marker=marker), self.assertRaisesRegex(ReceiptError, "native allocator source"):
                allocator.dynamic_backend(self.root, self.state, self.provenance | {"native_allocator": marker})
        self.assertEqual(allocator.dynamic_backend(self.root, self.state, self.provenance), "bitmap")
        with self.assertRaisesRegex(ReceiptError, "accepted C dependency"):
            allocator.dynamic_backend(self.root, self.state, self.provenance | {"accepted_allocator": {}})
        (self.root / self.marker["path"]).write_bytes(b"substituted source")
        with self.assertRaisesRegex(ReceiptError, "native allocator source"):
            allocator.dynamic_backend(self.root, self.state, self.provenance)

    def test_static_and_dynamic_sources_must_agree(self) -> None:
        self.assertEqual(allocator.static_and_dynamic_backend(self.root, self.state, self.static,
                                                             self.state, self.provenance), "bitmap")
        for record in (None, {}, self.static["allocator_backend"] | {"upstream_sha256": "0" * 64},
                       self.static["allocator_backend"] | {"implementation": "other"}):
            with self.subTest(record=record), self.assertRaises(ReceiptError):
                allocator.static_and_dynamic_backend(self.root, self.state, {"allocator_backend": record},
                                                     self.state, self.provenance)

    def test_runner_preflight_validates_provenance_before_printing_backend(self) -> None:
        marker = {"path": self.marker["path"], "sha256": hashlib.sha256((ROOT / self.marker["path"]).read_bytes()).hexdigest()}
        static = {"allocator_backend": {"implementation": "Crabc Rust bitmap allocator", "upstream_sha256": marker["sha256"]}}
        dynamic = self.state | {"native_allocator": marker, "accepted_allocator": None}
        paths = [self.root / name for name in ("manifest.json", "static.json", "state.json", "dynamic.json")]
        for path, value in zip(paths, (self.state, static, self.state, dynamic)):
            path.write_text(json.dumps(value))
        for chosen in (paths[2:], paths):
            command = [sys.executable, "-B", allocator.__file__, *map(str, chosen)]
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "bitmap\n", ""))
        static["allocator_backend"]["upstream_sha256"] = "0" * 64
        paths[1].write_text(json.dumps(static))
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertIn("disagree on the native allocator source", result.stderr)
        dynamic["native_allocator"] = None
        paths[3].write_text(json.dumps(dynamic))
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertIn("native allocator source", result.stderr)
