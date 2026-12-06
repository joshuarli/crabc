#!/usr/bin/env python3
"""Behavior checks for the reviewed native x86 export delta."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import native_abi_exports as exports  # noqa: E402
import native_abi_inventory as inventory  # noqa: E402


def dynamic(
    name: str,
    *,
    symbol_type: str = "FUNC",
    binding: str = "GLOBAL",
    visibility: str = "DEFAULT",
    version: str | None = None,
    version_default: bool = False,
    size: str = "8",
) -> dict[str, object]:
    return {
        "name": name,
        "type": symbol_type,
        "binding": binding,
        "visibility": visibility,
        "version": version,
        "version_default": version_default,
        "size": size,
        "value": "0000000000000010",
        "section_index": "12",
    }


def static(name: str, nm_type: str = "T") -> dict[str, object]:
    return {"name": name, "nm_type": nm_type, "count": 1}


def report(
    *,
    shared_extra: list[dict[str, object]] | None = None,
    shared_missing: list[dict[str, object]] | None = None,
    static_extra: list[dict[str, object]] | None = None,
    static_missing: list[dict[str, object]] | None = None,
    measurement: list[dict[str, object]] | None = None,
    static_classes: list[dict[str, object]] | None = None,
    backend: str | None = "accepted-c",
) -> dict[str, object]:
    state = {} if backend is None else {"allocator_backend": backend}
    return {
        "schema": inventory.SCHEMA,
        "target": "x86_64-unknown-linux-musl",
        "product_provenance": {"dynamic_materialization": {"state": dict(state)}},
        "inputs": {"dynamic_product": {"materialization_state": {"state": dict(state)}}},
        "triage": {
            "shared_dynamic": {
                "extra": shared_extra or [],
                "missing": shared_missing or [],
                "compatibility_differences": [],
                "data_size_differences": [],
                "version_differences": [],
                "measurement_differences": measurement or [],
            },
            "static_archive": {
                "extra": static_extra or [],
                "missing": static_missing or [],
                "class_differences": static_classes or [],
            },
            "disposition": "test",
        },
    }


class NativeAbiExportsTests(unittest.TestCase):
    def setUp(self) -> None:
        work = ROOT / ".work/x86_64/native-abi-exports-tests"
        work.mkdir(parents=True, exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(dir=work)
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.report_path = self.root / "report.json"
        self.tracked_path = self.root / "tracked.json"
        target = patch.object(exports, "TARGET", "x86_64-unknown-linux-musl")
        target.start()
        self.addCleanup(target.stop)

    def write(self, value: dict[str, object]) -> None:
        self.report_path.write_text(json.dumps(value), encoding="utf-8")

    def seed(self, value: dict[str, object]) -> None:
        self.write(value)
        exports.update(self.report_path, tracked_path=self.tracked_path)

    def check(self, value: dict[str, object]) -> tuple[bool, str]:
        self.write(value)
        stream = io.StringIO()
        passed = exports.check(self.report_path, tracked_path=self.tracked_path, stream=stream)
        return passed, stream.getvalue()

    def test_equal_projection_passes(self) -> None:
        value = report(shared_extra=[dynamic("tgkill")], static_extra=[static("owned")])
        self.seed(value)
        passed, output = self.check(value)
        self.assertTrue(passed, output)
        self.assertIn("match", output)

    def test_arm_inventory_uses_reviewed_x86_delta(self) -> None:
        delta = json.loads(exports.ARM_STATIC_DELTA.read_text())
        original = report(shared_extra=[dynamic("tgkill")],
                          static_extra=[static(name) for name in delta["extra_remove"]],
                          static_missing=[static(name) for name in delta["missing_remove"]])
        self.seed(original)
        value = report(shared_extra=[dynamic("tgkill")],
                       static_extra=[static(name) for name in delta["extra_add"]] + [static("anon.0b65.0")],
                       static_missing=[static(name) for name in delta["missing_add"]])
        value["target"] = "aarch64-unknown-linux-musl"
        with patch.object(exports, "TARGET", "aarch64-unknown-linux-musl"):
            passed, output = self.check(value)
            self.assertTrue(passed, output)
            value["triage"]["static_archive"]["extra"].append(static("unreviewed_named"))
            passed, output = self.check(value)
            self.assertFalse(passed, output)
            self.assertIn("unreviewed_named", output)
            value["triage"]["static_archive"]["extra"].pop()
            value["triage"]["static_archive"]["extra"].pop(0)
            passed, output = self.check(value)
            self.assertFalse(passed, output)
            self.assertIn("static_archive.extra", output)
            value["triage"]["shared_dynamic"]["extra"] = []
            passed, output = self.check(value)
            self.assertFalse(passed, output)
            self.assertIn("shared_dynamic.extra", output)

    def test_arm_update_refuses_native_arm_collection(self) -> None:
        value = report()
        value["target"] = "aarch64-unknown-linux-musl"
        self.write(value)
        with patch.object(exports, "TARGET", "aarch64-unknown-linux-musl"):
            with self.assertRaisesRegex(exports.ExportsError, "requires native x86 collection"):
                exports.update(self.report_path, tracked_path=self.tracked_path)

    def test_new_static_extra_fails(self) -> None:
        self.seed(report(static_extra=[static("owned")]))
        passed, output = self.check(report(static_extra=[static("owned"), static("mi_malloc")]))
        self.assertFalse(passed)
        self.assertIn("static_archive.extra", output)
        self.assertIn("mi_malloc", output)

    def test_removed_dynamic_export_fails(self) -> None:
        self.seed(report(shared_extra=[dynamic("tgkill")]))
        passed, output = self.check(report())
        self.assertFalse(passed)
        self.assertIn("shared_dynamic.extra", output)
        self.assertIn("tgkill", output)

    def test_changed_binding_fails(self) -> None:
        self.seed(report(shared_extra=[dynamic("tgkill")]))
        passed, output = self.check(report(shared_extra=[dynamic("tgkill", binding="WEAK")]))
        self.assertFalse(passed)
        self.assertIn("shared_dynamic.extra", output)
        self.assertIn("WEAK", output)

    def test_rust_v0_mangled_static_extra_is_ignored(self) -> None:
        self.seed(report(static_extra=[static("owned")]))
        passed, output = self.check(
            report(static_extra=[static("owned"), static("_Rchurn636"), static("_Rchurn123")])
        )
        self.assertTrue(passed, output)
        self.assertNotIn("_Rchurn", self.tracked_path.read_text(encoding="utf-8"))

    def test_anonymous_static_names_are_ignored(self) -> None:
        self.seed(report(static_extra=[static("owned"), static("anon.0b65.0.llvm.18065665657365612692")]))
        self.assertNotIn("anon.", self.tracked_path.read_text(encoding="utf-8"))
        passed, output = self.check(report(static_extra=[static("owned"), static("anon.77aa.3"),
                                                         static("anon.0b65.1.llvm.17626645863537651630")]))
        self.assertTrue(passed, output)
        passed, output = self.check(report(static_extra=[static("owned"), static("anonymous_named")]))
        self.assertFalse(passed, output)
        self.assertIn("anonymous_named", output)

    def test_measurement_differences_are_not_gated(self) -> None:
        self.seed(report(shared_extra=[dynamic("tgkill")]))
        passed, output = self.check(
            report(
                shared_extra=[dynamic("tgkill", size="999")],
                measurement=[{"key": {"name": "tgkill", "version": None, "version_default": False}}],
            )
        )
        self.assertTrue(passed, output)


def tracked_report(tracked: dict[str, object], backend: str) -> dict[str, object]:
    shared = tracked["shared_dynamic"]
    archive = tracked["static_archive"]
    value = report(
        shared_extra=[dynamic(row["name"], symbol_type=row["type"], binding=row["binding"],
                              visibility=row["visibility"], version=row["version"],
                              version_default=row["version_default"], size=row.get("size", "8"))
                      for row in shared["extra"]],
        shared_missing=[dynamic(row["name"], symbol_type=row["type"], binding=row["binding"],
                                visibility=row["visibility"], version=row["version"],
                                version_default=row["version_default"], size=row.get("size", "8"))
                        for row in shared["missing"]],
        static_extra=[static(name) for name in archive["extra"]],
        static_missing=[static(name) for name in archive["missing"]],
        static_classes=[dict(row) for row in archive["class_differences"]],
        backend=backend,
    )
    for category in ("compatibility_differences", "data_size_differences", "version_differences"):
        value["triage"]["shared_dynamic"][category] = [dict(row) for row in shared[category]]
    return value


def mallocng_shape(tracked: dict[str, object], delta: dict[str, object]) -> dict[str, object]:
    archive = tracked["static_archive"]
    removed = {json.dumps(row, sort_keys=True) for row in delta["class_differences_remove"]}
    return {
        **tracked,
        "static_archive": {
            "extra": sorted(set(archive["extra"]) - set(delta["extra_remove"]) | set(delta["extra_add"])),
            "missing": sorted(set(archive["missing"]) - set(delta["missing_remove"]) | set(delta["missing_add"])),
            "class_differences": [row for row in archive["class_differences"]
                                  if json.dumps(row, sort_keys=True) not in removed]
            + list(delta["class_differences_add"]),
        },
    }


class AllocatorBackendDeltaTests(unittest.TestCase):
    def setUp(self) -> None:
        work = ROOT / ".work/x86_64/native-abi-exports-tests"
        work.mkdir(parents=True, exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(dir=work)
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.report_path = self.root / "report.json"
        self.delta_path = self.root / "mallocng.json"
        for name, value in (("TARGET", "x86_64-unknown-linux-musl"), ("MALLOCNG_STATIC_DELTA", self.delta_path)):
            patcher = patch.object(exports, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.tracked = json.loads(exports.TRACKED_PATH.read_text(encoding="utf-8"))
        self.reviewed = json.loads((ROOT / "compat/x86_64/native-abi-exports-mallocng.json").read_text(encoding="utf-8"))
        self.write_delta(self.reviewed)

    def write_delta(self, value: dict[str, object]) -> None:
        self.delta_path.write_text(json.dumps(value), encoding="utf-8")

    def check(self, value: dict[str, object]) -> tuple[bool, str]:
        self.report_path.write_text(json.dumps(value), encoding="utf-8")
        stream = io.StringIO()
        passed = exports.check(self.report_path, stream=stream)
        return passed, stream.getvalue()

    def test_each_backend_matches_only_its_own_expectation(self) -> None:
        mimalloc = self.tracked
        mallocng = mallocng_shape(self.tracked, self.reviewed)
        for shape, backend, expected in ((mimalloc, "accepted-c", True), (mimalloc, "mallocng", False),
                                         (mallocng, "mallocng", True), (mallocng, "accepted-c", False)):
            with self.subTest(shape=shape is mallocng, backend=backend):
                passed, output = self.check(tracked_report(shape, backend))
                self.assertEqual(passed, expected, output)
                if not expected:
                    self.assertIn("static_archive.extra", output)
                    self.assertNotIn("shared_dynamic", output)

    def test_mallocng_weak_public_entry_must_be_reviewed(self) -> None:
        value = tracked_report(mallocng_shape(self.tracked, self.reviewed), "mallocng")
        classes = value["triage"]["static_archive"]["class_differences"]
        classes[:] = [row for row in classes if row["name"] != "free"]
        passed, output = self.check(value)
        self.assertFalse(passed, output)
        self.assertIn("static_archive.class_differences", output)
        self.assertIn('"free"', output)

    def test_report_without_one_known_backend_is_rejected(self) -> None:
        missing = tracked_report(self.tracked, "accepted-c")
        missing["product_provenance"]["dynamic_materialization"]["state"].clear()
        split = tracked_report(self.tracked, "accepted-c")
        split["inputs"]["dynamic_product"]["materialization_state"]["state"]["allocator_backend"] = "mallocng"
        for value, message in ((report(backend=None), "records no single allocator backend"),
                               (missing, "records no single allocator backend"),
                               (split, "records no single allocator backend"),
                               (report(backend="native"), "no reviewed native export delta for allocator backend native")):
            with self.subTest(message=message):
                self.report_path.write_text(json.dumps(value), encoding="utf-8")
                with self.assertRaisesRegex(exports.ExportsError, message):
                    exports.check(self.report_path, stream=io.StringIO())
                with self.assertRaisesRegex(exports.ExportsError, message):
                    exports.update(self.report_path, tracked_path=self.root / "tracked.json")
        self.assertFalse((self.root / "tracked.json").exists())

    def test_mallocng_on_aarch64_has_no_expectation(self) -> None:
        value = tracked_report(self.tracked, "mallocng")
        value["target"] = "aarch64-unknown-linux-musl"
        self.report_path.write_text(json.dumps(value), encoding="utf-8")
        with patch.object(exports, "TARGET", "aarch64-unknown-linux-musl"):
            with self.assertRaisesRegex(exports.ExportsError, "no reviewed mallocng static delta for aarch64"):
                exports.check(self.report_path, stream=io.StringIO())

    def test_reviewed_mallocng_delta_fails_closed(self) -> None:
        baseline_extra = self.tracked["static_archive"]["extra"][0]
        unknown = {"name": "unreviewed", "reference": ["T"], "candidate": ["W"]}
        cases = (
            ({"extra_remove": ["not_in_baseline"]}, "reviewed mallocng static extra contract drifted"),
            ({"extra_add": sorted([*self.reviewed["extra_add"], baseline_extra])},
             "reviewed mallocng static extra contract drifted"),
            ({"missing_add": list(reversed(self.reviewed["missing_add"]))}, "reviewed mallocng missing_add roster differs"),
            ({"extra_add": ["_Rmangled"]}, "reviewed mallocng named roster differs"),
            ({"class_differences_remove": [unknown]}, "reviewed mallocng static class_differences contract drifted"),
            ({"class_differences_add": [*self.reviewed["class_differences_add"]] * 2},
             "reviewed mallocng class_differences_add roster differs"),
            ({"backend": "accepted-c"}, "reviewed mallocng static delta contract drifted"),
        )
        value = tracked_report(mallocng_shape(self.tracked, self.reviewed), "mallocng")
        for change, message in cases:
            with self.subTest(message=message, change=sorted(change)):
                self.write_delta({**self.reviewed, **change})
                self.report_path.write_text(json.dumps(value), encoding="utf-8")
                with self.assertRaisesRegex(exports.ExportsError, message):
                    exports.check(self.report_path, stream=io.StringIO())

    def test_mallocng_update_rewrites_only_the_mallocng_delta(self) -> None:
        tracked_path = self.root / "tracked.json"
        tracked_path.write_text(json.dumps(self.tracked), encoding="utf-8")
        before = tracked_path.read_bytes()
        self.delta_path.unlink()
        self.report_path.write_text(
            json.dumps(tracked_report(mallocng_shape(self.tracked, self.reviewed), "mallocng")), encoding="utf-8")
        self.assertEqual(exports.update(self.report_path, tracked_path=tracked_path), self.delta_path)
        self.assertEqual(tracked_path.read_bytes(), before)
        self.assertEqual(json.loads(self.delta_path.read_text(encoding="utf-8")), self.reviewed)
        stream = io.StringIO()
        self.assertTrue(exports.check(self.report_path, tracked_path=tracked_path, stream=stream), stream.getvalue())

    def test_mallocng_update_refuses_shared_dynamic_drift(self) -> None:
        tracked_path = self.root / "tracked.json"
        tracked_path.write_text(json.dumps(self.tracked), encoding="utf-8")
        value = tracked_report(mallocng_shape(self.tracked, self.reviewed), "mallocng")
        value["triage"]["shared_dynamic"]["extra"].append(dynamic("unreviewed_export"))
        self.report_path.write_text(json.dumps(value), encoding="utf-8")
        before = self.delta_path.read_bytes()
        with self.assertRaisesRegex(exports.ExportsError, "mallocng shared dynamic extra differs"):
            exports.update(self.report_path, tracked_path=tracked_path)
        self.assertEqual(self.delta_path.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
