#!/usr/bin/env python3
"""Rejection boundaries for retained owned-wordexp product evidence."""

from __future__ import annotations

import copy
import contextlib
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
MODULE_PATH = ROOT / "compat/x86_64/owned_wordexp_evidence.py"
TMP_ROOT = ROOT / ".work/x86_64/test-owned-wordexp-evidence"


def load_module():
    spec = importlib.util.spec_from_file_location("owned_wordexp_evidence", MODULE_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class OwnedWordexpPublicationTests(unittest.TestCase):
    def test_expected_native_input_publication_is_host_readable(self) -> None:
        module = load_module()
        root = TMP_ROOT / self.id().replace(".", "-")
        root.mkdir(parents=True, exist_ok=True)
        self.addCleanup(shutil.rmtree, root)
        work = root / "expected-inputs"
        previous_umask = os.umask(0o077)
        try:
            work.mkdir()
        finally:
            os.umask(previous_umask)
        path = work / "expected-native-inputs.json"
        output = io.StringIO()
        dynamic = root / "supplied-dynamic"
        dynamic.mkdir()
        expected = {"sealed": "inputs"}
        expected_bytes = b'{"sealed":"inputs"}\n'
        oracle = {
            "qualification": {"oracle": "fixture"},
            "loader": {"identity": {"tool": "loader"}},
            "static_libc": {"native": {"tool": "static-libc"}},
        }
        sealed: list[bytes] = []
        retain = module.qualification.make_retained_evidence_readable

        def make_readable(directory):
            self.assertEqual(directory, work)
            sealed.append(path.read_bytes())
            retain(directory)
            self.assertEqual(path.read_bytes(), sealed[-1])

        with contextlib.redirect_stdout(output), contextlib.ExitStack() as patches:
            patches.enter_context(unittest.mock.patch.object(module, "_native_requirements"))
            patches.enter_context(unittest.mock.patch.object(module, "_work_directory", return_value=work))
            patches.enter_context(unittest.mock.patch.object(module, "_products", return_value=(dynamic, None, False)))
            patches.enter_context(unittest.mock.patch.object(module, "_installed_tool_roster", return_value={"tools": "fixture"}))
            patches.enter_context(unittest.mock.patch.object(module, "_capture_oracle_inputs", return_value=oracle))
            patches.enter_context(unittest.mock.patch.object(module, "expected_native_input_seal", return_value=expected))
            patches.enter_context(unittest.mock.patch.object(module.qualification, "require_live_oracle"))
            patches.enter_context(unittest.mock.patch.object(
                module, "_tool_identity", side_effect=(oracle["static_libc"]["native"], oracle["loader"]["identity"])))
            patches.enter_context(unittest.mock.patch.object(
                module.qualification, "make_retained_evidence_readable", side_effect=make_readable))
            self.assertEqual(module.capture_expected_native_inputs(dynamic, None), path)

        self.assertEqual(path.read_bytes(), expected_bytes)
        self.assertEqual(path.stat().st_mode & 0o777, 0o644,
                         "expected native-input seal must be host-readable after capture")
        self.assertEqual(work.stat().st_mode & 0o777, 0o755,
                         "expected native-input directory must be host-traversable after capture")
        self.assertEqual(output.getvalue().splitlines(), [str(path)])
        self.assertEqual(sealed, [expected_bytes])
        self.assertEqual(path.read_bytes(), sealed[-1])

    def test_validated_report_is_discoverable_by_dynamic_qualification(self) -> None:
        module = load_module()
        root = TMP_ROOT / self.id().replace(".", "-")
        root.mkdir(parents=True, exist_ok=True)
        self.addCleanup(shutil.rmtree, root)
        work = root / "evidence"
        work.mkdir()
        report = work / "owned-wordexp-products.json"
        output = io.StringIO()

        def validate(checkout, path, expected):
            self.assertEqual((checkout, path, expected), (ROOT, report, {"sealed": "inputs"}))
            self.assertEqual(json.loads(path.read_text()), {"retained": "report"})
            self.assertEqual(output.getvalue(), "")

        with contextlib.redirect_stdout(output), unittest.mock.patch.object(module, "validate_report", side_effect=validate):
            module._publish_report(report, {"retained": "report"}, {"sealed": "inputs"})
        self.assertEqual(output.getvalue().splitlines()[-1], str(report))
        log = root / "leaf.log"
        log.write_text(output.getvalue(), encoding="utf-8")
        snapshot = module.qualification.artifact_snapshot(log, str(ROOT))
        self.assertEqual(set(snapshot), {work.relative_to(ROOT).as_posix()})
        self.assertEqual(set(snapshot[work.relative_to(ROOT).as_posix()]), {report.name})

    def test_rejected_report_does_not_publish_a_success_marker(self) -> None:
        module = load_module()
        root = TMP_ROOT / self.id().replace(".", "-")
        root.mkdir(parents=True, exist_ok=True)
        self.addCleanup(shutil.rmtree, root)
        output = io.StringIO()
        with contextlib.redirect_stdout(output), unittest.mock.patch.object(
                module, "validate_report", side_effect=module.EvidenceError("rejected")):
            with self.assertRaises(module.EvidenceError):
                module._publish_report(root / "owned-wordexp-products.json", {}, {})
        self.assertEqual(output.getvalue(), "")


class OwnedWordexpFileIdentityTests(unittest.TestCase):
    def test_file_identity_binds_bytes_mode_and_rejects_symlink_ancestors(self) -> None:
        module = load_module()
        root = TMP_ROOT / self.id().replace(".", "-")
        root.mkdir(parents=True, exist_ok=True)
        self.addCleanup(shutil.rmtree, root)
        directory = root / "physical"
        directory.mkdir()
        path = directory / "artifact"
        path.write_bytes(b"sealed bytes")
        path.chmod(0o644)
        original = module._file_identity(root, "physical/artifact", "test artifact")
        path.write_bytes(b"changed bytes")
        changed = module._file_identity(root, "physical/artifact", "test artifact")
        self.assertNotEqual(original["sha256"], changed["sha256"])
        path.chmod(0o600)
        self.assertEqual(module._file_identity(root, "physical/artifact", "test artifact")["mode"], 0o600)
        (root / "alias").symlink_to(directory, target_is_directory=True)
        with self.assertRaisesRegex(module.EvidenceError, "traverses a symlink"):
            module._file_identity(root, "alias/artifact", "test artifact")
        (root / "linked-file").symlink_to(path)
        with self.assertRaisesRegex(module.EvidenceError, "not a physical regular file"):
            module._file_identity(root, "linked-file", "test artifact")
        (root / "linked-root").symlink_to(root, target_is_directory=True)
        with self.assertRaisesRegex(module.EvidenceError, "traverses a symlink"):
            module._file_identity(root / "linked-root", "physical/artifact", "test artifact")

    def test_file_identity_rejects_leaf_or_ancestor_replacement_during_hash(self) -> None:
        for identity in ("execution", "checkout"):
            for replacement in ("directory", "symlink-ancestor", "symlink-root"):
                with self.subTest(identity=identity, replacement=replacement):
                    module = load_module()
                    base = TMP_ROOT / self.id().replace(".", "-") / identity / replacement
                    root = base / "root"
                    directory = root / "physical"
                    directory.mkdir(parents=True)
                    self.addCleanup(shutil.rmtree, base)
                    path = directory / "artifact"
                    path.write_bytes(b"sealed bytes")
                    path.chmod(0o755)
                    hash_file = module._hash_physical_file

                    def hash_then_replace(selected):
                        digest = hash_file(selected)
                        if replacement == "directory":
                            selected.unlink()
                            selected.mkdir(mode=0o755)
                            selected.chmod(0o755)
                        else:
                            replaced = directory if replacement == "symlink-ancestor" else root
                            retained = base / "retained"
                            replaced.rename(retained)
                            replaced.symlink_to(retained, target_is_directory=True)
                        return digest

                    message = "not a physical regular file" if replacement == "directory" else "traverses a symlink"
                    with unittest.mock.patch.object(module, "_hash_physical_file", side_effect=hash_then_replace):
                        with self.assertRaisesRegex(module.EvidenceError, message):
                            if identity == "execution":
                                module._file_identity(root, "physical/artifact", "test artifact")
                            else:
                                module._checkout_identity(ROOT, path, "test artifact")


class OwnedWordexpProductCopyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load_module()
        self.base = TMP_ROOT / self.id().replace(".", "-")
        shutil.rmtree(self.base, ignore_errors=True)
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        self.product = self.base / "selected/product"
        for path, data, mode in ((self.product / "share/crabc/manifest.json", b"manifest\n", 0o644),
                                 (self.product / "runtime", b"selected runtime\n", 0o755),
                                 (self.product / "lib/keep", b"selected alias target\n", 0o644),
                                 (self.base / "consumer", b"linked consumer\n", 0o755),
                                 (self.base / "fixture-shell", b"fixture shell\n", 0o755)):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(mode)
        (self.product / "lib/keep-alias").symlink_to("keep")
        for directory in ("", "share", "share/crabc", "lib"):
            (self.product / directory).chmod(0o755)
        shutil.copytree(self.product, self.base / "pristine", symlinks=True)
        try:
            self.module._make_private_null(self.base / "null-probe", "test private null probe")
        except self.module.EvidenceError as error:
            self.skipTest(f"requires a private character-device node: {error}")
        validated = (self.product, self.product / "share/crabc/manifest.json",
                     {name: self.module._sha(self.product / name) for name in ("runtime", "lib/keep")},
                     {"lib/keep-alias": "keep"})
        with unittest.mock.patch.object(self.module.copies, "dynamic_product", return_value=validated):
            self.sealed = self.module._seal_dynamic_product(self.product)

    def _copy_and_record(self, label: str) -> None:
        execution = self.base / "execution" / label
        product_files, product_aliases = self.module._copy_dynamic_product(self.sealed, execution)
        shutil.copy2(self.base / "consumer", execution / "consumer")
        (execution / "bin").mkdir()
        shutil.copy2(self.base / "fixture-shell", execution / "bin/sh")
        self.module._make_private_null(execution / "dev/null", "test private null fixture")
        record = self.module.record_execution_root(
            execution, product_files=product_files, product_aliases=product_aliases,
            consumers={"candidate": "consumer"}, fixture_files={"shell": "bin/sh"},
            fixture_devices={"null": "dev/null"})
        self.module._require_sealed_product_copy(record, self.sealed)

    def _restore_product(self) -> None:
        for path in (self.product.parent, self.base / "selected-tree"):
            if path.is_symlink():
                path.unlink()
            elif path.exists():
                shutil.rmtree(path)
        shutil.copytree(self.base / "pristine", self.product, symlinks=True)

    def _change_product(self, change: str) -> None:
        if change == "runtime":
            (self.product / "runtime").write_bytes(b"runtime changed after sealing\n")
        elif change == "manifest":
            (self.product / "share/crabc/manifest.json").write_bytes(b"manifest changed after sealing\n")
        elif change == "alias":
            (self.product / "lib/keep-alias").unlink()
            (self.product / "lib/keep-alias").symlink_to("../runtime")
        elif change == "extra":
            (self.product / "lib/extra").write_bytes(b"unsealed payload\n")
        elif change == "runtime-mode":
            (self.product / "runtime").chmod(0o700)
        elif change == "directory-mode":
            (self.product / "lib").chmod(0o700)
        elif change == "empty-directory":
            (self.product / "lib/empty").mkdir()
        elif change == "symlink-root":
            self.product.rename(self.product.with_name("product-tree"))
            self.product.symlink_to("product-tree")
        elif change == "symlink-ancestor":
            self.product.parent.rename(self.base / "selected-tree")
            self.product.parent.symlink_to("selected-tree")
        else:
            self.fail(f"unknown product change: {change}")

    def test_cell_copies_bind_the_product_validated_before_the_cells(self) -> None:
        self._copy_and_record("sealed")
        for change, message in (("runtime", "wordexp copied product runtime copy differs from source"),
                                ("manifest", "wordexp copied manifest copy differs from source"),
                                ("alias", "wordexp copied alias lib/keep-alias copy target differs from source"),
                                ("extra", "execution payload file roster drifted"),
                                ("runtime-mode", "wordexp copied product runtime copy mode differs from source"),
                                ("directory-mode", "wordexp copied product directory roster or mode differs from source"),
                                ("empty-directory", "wordexp copied product directory roster or mode differs from source"),
                                ("symlink-root", "selected dynamic product is not a physical directory"),
                                ("symlink-ancestor", "selected dynamic product traverses a symlink")):
            with self.subTest(change=change):
                self._restore_product()
                self._change_product(change)
                with self.assertRaisesRegex(self.module.EvidenceError, message):
                    self._copy_and_record(change)


class OwnedWordexpDiagnosticTests(unittest.TestCase):
    def test_cell_replay_does_not_publish_component_evidence(self) -> None:
        module = load_module()
        output = io.StringIO()
        label = "dynamic-pie-kernel-normal"
        arguments = ["wordexp", "validate-cell", "--report", "retained.json",
                     "--expected-inputs", "expected.json", "--cell", label]
        with unittest.mock.patch.object(sys, "argv", arguments), contextlib.redirect_stdout(output), \
                unittest.mock.patch.object(module, "_load_expected_native_inputs", return_value={}), \
                unittest.mock.patch.object(module, "_validate_report", create=True) as replay, \
                unittest.mock.patch.object(module, "_publish_report") as publish:
            self.assertEqual(module.main(), 0)
        replay.assert_called_once_with(ROOT, Path("retained.json"), {}, cell=label)
        publish.assert_not_called()
        self.assertEqual(output.getvalue(), f"wordexp cell {label}: PASS (diagnostic only; no component receipt)\n")

    def test_full_validation_cannot_select_a_cell(self) -> None:
        module = load_module()
        arguments = ["wordexp", "validate", "--report", "retained.json",
                     "--expected-inputs", "expected.json", "--cell", "dynamic-pie-kernel-normal"]
        with unittest.mock.patch.object(sys, "argv", arguments), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as error:
                module.main()
        self.assertEqual(error.exception.code, 2)


class OwnedWordexpExecutionRootTests(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load_module()
        self.root = TMP_ROOT / self.id().replace(".", "-")
        shutil.rmtree(self.root, ignore_errors=True)
        (self.root / "bin").mkdir(parents=True)
        self._write("consumer-pie", b"owned consumer\n", 0o755)
        self._write("oracle", b"musl oracle\n", 0o755)
        self._write("bin/sh", b"sealed external shell\n", 0o755)
        self._write("lib/libfixture.so", b"sealed shell dependency\n", 0o644)
        try:
            self.module._make_private_null(self.root / "dev/null", "test private null fixture")
        except self.module.EvidenceError as error:
            self.skipTest(f"requires a private character-device node: {error}")

    def tearDown(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)

    def _write(self, relative: str, data: bytes, mode: int) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(mode)

    def _record(self):
        return self.module.record_execution_root(
            self.root,
            product_files={},
            product_aliases={},
            consumers={"consumer": "consumer-pie", "oracle": "oracle"},
            fixture_files={
                "shell": "bin/sh",
                "shell-dependency": "lib/libfixture.so",
            },
            fixture_devices={"null": "dev/null"},
        )

    def test_published_execution_evidence_survives_outer_retention(self) -> None:
        work = self.root
        payload = tuple(work.iterdir())
        self.root = work / "execution"
        self.root.mkdir()
        for path in payload:
            path.rename(self.root / path.name)
        self.addCleanup(shutil.rmtree, work)
        temporary = self.root / "wordexp-tmp"
        temporary.mkdir(mode=0o700)
        temporary.chmod(0o700)
        self.module._validate_temporary_fixture(self.root)
        record = self._record()
        # The report lives outside the sealed execution roster.
        report_path = work / "owned-wordexp-products.json"
        output = io.StringIO()

        def validate(checkout, path, expected):
            self.module._validate_temporary_fixture(self.root, retained=True)
            self.assertEqual(self.module.validate_execution_root(self.root, record), record)

        previous_umask = os.umask(0o077)
        try:
            with contextlib.redirect_stdout(output), unittest.mock.patch.object(
                    self.module, "validate_report", side_effect=validate), \
                    unittest.mock.patch.object(self.module, "_prune_executions"):
                self.module._publish_report(report_path, {"execution": record}, {})
        finally:
            os.umask(previous_umask)
        # Include the receipt itself in the outer collector's exact tree.
        log = work / "leaf.log"
        log.write_text(f"evidence: {work}\n", encoding="utf-8")
        before = self.module.qualification.artifact_snapshot(log, str(ROOT))
        self.module.qualification.make_retained_evidence_readable(work)
        self.assertEqual(self.module.qualification.artifact_snapshot(log, str(ROOT)), before)
        validate(ROOT, report_path, {})

    def test_extra_execution_file_is_rejected(self) -> None:
        record = self._record()
        self._write("unexpected", b"not part of the sealed root", 0o644)
        with self.assertRaises(self.module.EvidenceError):
            self.module.validate_execution_root(self.root, record)

    def test_changed_shell_fixture_mode_or_bytes_is_rejected(self) -> None:
        record = self._record()
        shell = self.root / "bin/sh"
        shell.write_bytes(b"substituted shell\n")
        shell.chmod(0o644)
        with self.assertRaises(self.module.EvidenceError):
            self.module.validate_execution_root(self.root, record)

    def test_product_aliases_are_bound_and_extra_aliases_rejected(self) -> None:
        self._write("lib/libc.so.1", b"product payload\n", 0o755)
        (self.root / "lib/libc.so").symlink_to("libc.so.1")
        record = self.module.record_execution_root(
            self.root,
            product_files={"runtime": "lib/libc.so.1"},
            product_aliases={"libc": "lib/libc.so"},
            consumers={"consumer": "consumer-pie", "oracle": "oracle"},
            fixture_files={
                "shell": "bin/sh",
                "shell-dependency": "lib/libfixture.so",
            },
            fixture_devices={"null": "dev/null"},
        )
        (self.root / "lib/extra-alias").symlink_to("libc.so.1")
        with self.assertRaises(self.module.EvidenceError):
            self.module.validate_execution_root(self.root, record)

class OwnedWordexpPrunedExecutionTests(unittest.TestCase):
    MODE = "static-et-exec"

    def setUp(self) -> None:
        self.module = load_module()
        self.base = TMP_ROOT / self.id().replace(".", "-")
        shutil.rmtree(self.base, ignore_errors=True)
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        self.work = self.base / "work"
        self.case = next(name for name in self.module.WORD_EXP_CASES if self.module._case_spec(name)[0] == "normal")
        self.label = f"{self.MODE}-{self.case}"
        self.execution = self.work / "execution" / self.label
        consumer = self.module.MODE_SPECS[self.MODE][2]
        self.sources = {"candidate": self.work / "linked-consumer", "oracle": self.work / "oracle-source",
                        "shell": self.base / "fixture/bin/sh", "dependency": self.base / "fixture/lib/libfixture.so"}
        payloads = {"candidate": (b"owned consumer\n", 0o755), "oracle": (b"musl oracle\n", 0o755),
                    "shell": (b"sealed external shell\n", 0o755), "dependency": (b"shell dependency\n", 0o644)}
        for name, path in self.sources.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payloads[name][0])
            path.chmod(payloads[name][1])
        try:
            self.module._make_private_null(self.base / "fixture/dev/null", "test source null")
            self.module._make_private_null(self.execution / "dev/null", "test execution null")
        except self.module.EvidenceError as error:
            self.skipTest(f"requires a private character-device node: {error}")
        for relative, name in ((consumer, "candidate"), ("oracle", "oracle"), ("bin/sh", "shell"),
                               ("lib/libfixture.so", "dependency")):
            target = self.execution / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(self.sources[name].read_bytes())
            target.chmod(payloads[name][1])
        (self.execution / "wordexp-tmp").mkdir(mode=0o755)
        (self.execution / "wordexp-tmp").chmod(0o755)
        self.record = self.module.record_execution_root(
            self.execution, product_files={}, product_aliases={},
            consumers={"candidate": consumer, "oracle": "oracle"},
            fixture_files={"shell": "bin/sh", "shell-dependency": "lib/libfixture.so"},
            fixture_devices={"null": "dev/null"},
        )
        self.record["root"] = self.module._mounted(ROOT, self.execution)
        self.report = {"cells": {self.label: {"execution": self.record}}}

    def binding(self):
        return self.module._validate_execution_binding(
            ROOT, self.work, self.label, self.MODE, "normal", self.record, None,
            self.sources["candidate"], self.sources["oracle"],
            (self.base / "fixture", {"shell": "bin/sh", "shell-dependency": "lib/libfixture.so"}, {"null": "dev/null"}),
            [], {}, {}, {})

    def prune(self):
        self.module._prune_executions(self.work, self.report)

    def test_replay_still_binds_the_unpruned_root(self) -> None:
        self.assertEqual(self.binding(), self.execution)

    def test_pruned_execution_is_removed_and_still_binds_the_report_record(self) -> None:
        self.prune()
        self.assertFalse((self.work / "execution").exists())
        self.assertTrue((self.work / "execution-pruned.json").is_file())
        self.assertEqual(self.binding(), self.execution)

    def test_pruned_execution_rejects_changed_consumer_fixture_or_source(self) -> None:
        self.prune()
        for name, message in (("candidate", "consumer binding differs"), ("oracle", "consumer binding differs"),
                              ("shell", "external fixture binding differs"),
                              ("dependency", "external fixture binding differs")):
            with self.subTest(name=name):
                path = self.sources[name]
                original = path.read_bytes()
                path.write_bytes(original + b"changed after the run\n")
                try:
                    with self.assertRaisesRegex(self.module.EvidenceError, message):
                        self.binding()
                finally:
                    path.write_bytes(original)
        self.binding()

    def test_pruned_execution_rejects_a_record_that_differs_from_its_tombstone(self) -> None:
        self.prune()
        changed = json.loads(json.dumps(self.record))
        changed["consumers"]["candidate"]["sha256"] = "0" * 64
        self.record = changed
        with self.assertRaisesRegex(self.module.EvidenceError, "pruned execution record differs"):
            self.binding()

    def test_pruned_execution_rejects_edited_missing_or_restored_tombstones(self) -> None:
        self.prune()
        tombstone = self.work / "execution-pruned.json"
        original = tombstone.read_text()
        value = json.loads(original)
        for description, edit in (
            ("digest", lambda item: item["cells"].__setitem__(self.label, "0" * 64)),
            ("label", lambda item: item["cells"].pop(self.label)),
            ("schema", lambda item: item.__setitem__("schema", "other")),
            ("field", lambda item: item.__setitem__("extra", True)),
        ):
            with self.subTest(description=description):
                edited = json.loads(original)
                edit(edited)
                tombstone.write_text(json.dumps(edited))
                with self.assertRaises(self.module.EvidenceError):
                    self.binding()
        tombstone.write_text(original)
        self.binding()
        self.execution.mkdir(parents=True)
        with self.assertRaisesRegex(self.module.EvidenceError, "pruned execution root is present"):
            self.binding()
        shutil.rmtree(self.work / "execution")
        tombstone.unlink()
        with self.assertRaises(self.module.EvidenceError):
            self.binding()

    def test_prune_refuses_roots_the_report_does_not_record(self) -> None:
        (self.work / "execution/unrecorded").mkdir()
        with self.assertRaisesRegex(self.module.EvidenceError, "unrecorded execution root"):
            self.prune()
        self.assertTrue(self.execution.is_dir())
        self.assertFalse((self.work / "execution-pruned.json").exists())

    def publish(self, validate):
        report_path = self.work / "owned-wordexp-products.json"
        output = io.StringIO()
        previous_umask = os.umask(0o077)
        try:
            with contextlib.redirect_stdout(output), unittest.mock.patch.object(
                    self.module, "validate_report", side_effect=validate):
                self.module._publish_report(report_path, self.report, {})
        finally:
            os.umask(previous_umask)
        return report_path

    def test_publication_prunes_only_after_the_full_replay_and_validates_the_pruned_state(self) -> None:
        states = []

        def validate(checkout, path, expected):
            states.append((self.execution.is_dir(), (self.work / "execution-pruned.json").is_file()))

        report_path = self.publish(validate)
        self.assertEqual(states, [(True, False), (False, True)])
        self.assertFalse((self.work / "execution").exists())
        self.assertEqual(report_path.stat().st_mode & 0o777, 0o644)
        self.assertEqual((self.work / "execution-pruned.json").stat().st_mode & 0o777, 0o644)

    def test_rejected_report_keeps_every_execution_root(self) -> None:
        def validate(checkout, path, expected):
            raise self.module.EvidenceError("rejected")

        with self.assertRaises(self.module.EvidenceError):
            self.publish(validate)
        self.assertTrue((self.execution / "bin/sh").is_file())
        self.assertFalse((self.work / "execution-pruned.json").exists())


class OwnedWordexpCommandBindingTests(unittest.TestCase):
    def test_temporary_fixture_requires_private_mode_and_complete_cleanup(self) -> None:
        module = load_module()
        root = TMP_ROOT / self.id().replace(".", "-")
        temporary = root / "wordexp-tmp"
        temporary.mkdir(mode=0o700, parents=True)
        temporary.chmod(0o700)
        self.addCleanup(shutil.rmtree, root)
        module._validate_temporary_fixture(root)
        temporary.chmod(0o755)
        with self.assertRaises(module.EvidenceError):
            module._validate_temporary_fixture(root)
        module._validate_temporary_fixture(root, retained=True)
        temporary.chmod(0o700)
        with self.assertRaises(module.EvidenceError):
            module._validate_temporary_fixture(root, retained=True)
        (temporary / "leftover-marker").write_bytes(b"unexpected")
        with self.assertRaises(module.EvidenceError):
            module._validate_temporary_fixture(root)
        temporary.chmod(0o755)
        with self.assertRaises(module.EvidenceError):
            module._validate_temporary_fixture(root, retained=True)
        (temporary / "leftover-marker").unlink()
        temporary.rmdir()
        temporary.symlink_to(root, target_is_directory=True)
        with self.assertRaises(module.EvidenceError):
            module._validate_temporary_fixture(root)

    def test_owned_evaluator_requires_exact_source_observations_and_candidate_results(self) -> None:
        module = load_module()
        root = TMP_ROOT / self.id().replace(".", "-")
        root.mkdir(parents=True, exist_ok=True)
        self.addCleanup(shutil.rmtree, root)

        def record(prefix: str, streams: tuple[bytes, bytes, bytes]):
            result = {}
            for name, value in zip(("status", "stdout", "stderr"), streams):
                path = root / f"{prefix}.{name}"
                path.write_bytes(value)
                result[name] = module._checkout_identity(ROOT, path, f"{prefix} {name}")
            return result

        cases = (
            ("missing", b"74\n", b"owned-wordexp-shell-unavailable: SOURCE-RED ordinary-requires-shell\n",
             b"owned-wordexp-shell-unavailable: PASS\n"),
            ("inaccessible", b"74\n", b"owned-wordexp-shell-unavailable: SOURCE-RED ordinary-requires-shell\n",
             b"owned-wordexp-shell-unavailable: PASS\n"),
            ("invalid", b"74\n", b"owned-wordexp-shell-unavailable: SOURCE-RED ordinary-requires-shell\n",
             b"owned-wordexp-shell-unavailable: PASS\n"),
            ("nocmd-source", b"106\n", b"owned-wordexp-nocmd-source: SOURCE-OBSERVATION subshell-badchar\n",
             b"owned-wordexp-nocmd-source: PASS\n"),
            ("undef-source-observation", b"154\n", b"owned-wordexp-undef-source-observation: SOURCE-RED\n",
             b"owned-wordexp-undef-source-observation: PASS\n"),
        )
        for case, status, source_stdout, candidate_stdout in cases:
            with self.subTest(case=case):
                source_streams = (status, source_stdout, b"")
                candidate_streams = (b"0\n", candidate_stdout, b"")
                oracle = record("oracle", source_streams)
                candidate = record("candidate", candidate_streams)
                module._assert_case_results(ROOT, case, oracle, candidate, case)
                # A valid source observation cannot waive a changed status,
                # transcript, or diagnostic on either side of the comparison.
                for side in ("oracle", "candidate"):
                    for stream in range(3):
                        changed = list(source_streams if side == "oracle" else candidate_streams)
                        changed[stream] += b"unexpected\n"
                        broken = record("broken", tuple(changed))
                        with self.assertRaises(module.EvidenceError):
                            module._assert_case_results(ROOT, case,
                                broken if side == "oracle" else oracle,
                                broken if side == "candidate" else candidate, case)

    def test_substituted_oracle_argv_cannot_satisfy_candidate_binding(self) -> None:
        module = load_module()
        root = TMP_ROOT / self.id().replace(".", "-")
        shutil.rmtree(root, ignore_errors=True)
        root.mkdir(parents=True)
        argv = root / "candidate.argv.json"
        argv.write_text('["/oracle"]\n', encoding="utf-8")
        with self.assertRaises(module.EvidenceError):
            module.require_exact_command(argv, ["/consumer"], {}, "candidate")
        shutil.rmtree(root, ignore_errors=True)

    def test_posix_source_red_policy_requires_the_pinned_failure_and_candidate_success(self) -> None:
        module = load_module()
        root = TMP_ROOT / self.id().replace(".", "-")
        shutil.rmtree(root, ignore_errors=True)
        root.mkdir(parents=True)

        def record(prefix: str, status: bytes, stdout: bytes, stderr: bytes):
            result = {}
            for name, value in (("status", status), ("stdout", stdout), ("stderr", stderr)):
                path = root / f"{prefix}.{name}"
                path.write_bytes(value)
                result[name] = module._checkout_identity(ROOT, path, f"{prefix} {name}")
            return result

        oracle = record("oracle", b"0\n", b"owned-wordexp-posix-quiet: PASS\n", b"")
        candidate = record("candidate", b"0\n", b"owned-wordexp-posix-quiet: PASS\n", b"")
        module._assert_case_results(ROOT, "posix-quiet", oracle, candidate, "synthetic quiet cell")

        broken = record("broken", b"84\n",
                        b"owned-wordexp-posix-quiet: SOURCE-RED diagnostic-present\n", b"")
        with self.assertRaises(module.EvidenceError):
            module._assert_case_results(ROOT, "posix-quiet", broken, candidate, "released oracle transcript")

        comment_oracle = record("comment-oracle", b"244\n",
                                b"owned-wordexp-posix-nocmd-comment-control: SOURCE-RED command-marker-created\n", b"")
        comment_candidate = record("comment-candidate", b"0\n",
                                   b"owned-wordexp-posix-nocmd-comment-control: PASS\n", b"")
        module._assert_case_results(ROOT, "posix-nocmd-comment-control", comment_oracle,
                                    comment_candidate, "synthetic comment cell")

        positional_oracle = record("positional-oracle", b"137\n",
                                   b"owned-wordexp-posix-nocmd-positional: SOURCE-RED positional-parameter-rejected\n", b"")
        positional_candidate = record("positional-candidate", b"0\n",
                                      b"owned-wordexp-posix-nocmd-positional: PASS\n", b"")
        module._assert_case_results(ROOT, "posix-nocmd-positional", positional_oracle,
                                    positional_candidate, "synthetic positional cell")
        shutil.rmtree(root, ignore_errors=True)

    def test_execution_record_defers_a_nonzero_source_red_to_its_exact_policy(self) -> None:
        module = load_module()
        root = TMP_ROOT / self.id().replace(".", "-")
        shutil.rmtree(root, ignore_errors=True)
        commands = root / "commands"
        commands.mkdir(parents=True)
        values = {
            "argv": b'["/consumer"]\n', "environment": b'{}\n',
            "stdout": b"source-red\n", "stderr": b"", "status": b"84\n",
        }
        with unittest.mock.patch.object(module, "SOURCE_MOUNT", str(ROOT)):
            record = {}
            for name, content in values.items():
                path = commands / (f"source-red.{name}.json" if name in {"argv", "environment"}
                                   else f"source-red.{name}")
                path.write_bytes(content)
                record[name] = module._checkout_identity(ROOT, path, name)
            with self.assertRaises(module.EvidenceError):
                module._command_record(ROOT, root, "source-red", record, ["/consumer"], {}, "source red")
            self.assertEqual(
                module._command_record(ROOT, root, "source-red", record, ["/consumer"], {}, "source red",
                                       allow_nonzero_status=True),
                record,
            )
        shutil.rmtree(root, ignore_errors=True)


class OwnedWordexpFixtureDeviceTests(unittest.TestCase):
    def test_regular_or_wrong_device_substitutes_are_rejected(self) -> None:
        module = load_module()
        root = TMP_ROOT / self.id().replace(".", "-")
        shutil.rmtree(root, ignore_errors=True)
        (root / "dev").mkdir(parents=True)
        (root / "dev/null").write_bytes(b"")
        with self.assertRaises(module.EvidenceError):
            module._null_device_identity(root, "dev/null", "regular substitute")
        with self.assertRaises(module.EvidenceError):
            module._null_device_identity(root, "dev/zero", "wrong declared device")
        shutil.rmtree(root, ignore_errors=True)

class OwnedWordexpReconstructionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load_module()
        self.root = TMP_ROOT / self.id().replace(".", "-")
        shutil.rmtree(self.root, ignore_errors=True)
        self.work = self.root / "work"
        self.product = self.root / "product"
        self.execution = self.work / "execution/dynamic-pie-kernel-normal"
        for path, data, mode in (
            (self.product / "share/crabc/manifest.json", b"manifest\n", 0o644),
            (self.product / "runtime", b"selected runtime\n", 0o755),
            (self.product / "lib/keep", b"selected alias target\n", 0o644),
            (self.work / "candidate", b"linked consumer\n", 0o755),
            (self.work / "oracle", b"linked oracle\n", 0o755),
            (self.work / "external-shell-fixture/bin/sh", b"fixture shell\n", 0o755),
            (self.work / "external-shell-fixture/lib/ld-musl-x86_64.so.1", b"fixture loader\n", 0o755),
        ):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(mode)
        try:
            self.module._make_private_null(self.work / "external-shell-fixture/dev/null",
                                           "reconstruction private null fixture")
        except self.module.EvidenceError as error:
            self.skipTest(f"requires a private character-device node: {error}")
        (self.product / "lib/ld-musl-x86_64.so.1").symlink_to("keep")
        (self.product / "lib/keep-alias").symlink_to("keep")
        shutil.copytree(self.product, self.execution, symlinks=True)
        # Reconstruction consumes the retained phase of a completed cell.
        (self.execution / "wordexp-tmp").mkdir(mode=0o755)
        (self.execution / "wordexp-tmp").chmod(0o755)
        self._copy(self.work / "candidate", self.execution / "consumer-pie")
        self._copy(self.work / "oracle", self.execution / "oracle")
        # The one allowed external alias replacement is intentionally a regular
        # pinned fixture loader, never an untracked product modification.
        (self.execution / "lib/ld-musl-x86_64.so.1").unlink()
        self._copy(self.work / "external-shell-fixture/bin/sh", self.execution / "bin/sh")
        self._copy(self.work / "external-shell-fixture/lib/ld-musl-x86_64.so.1",
                   self.execution / "lib/ld-musl-x86_64.so.1")
        self.module._copy_private_null(self.work / "external-shell-fixture", "dev/null", self.execution,
                                       "dev/null", "reconstruction execution private null fixture")

    def tearDown(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)

    @staticmethod
    def _copy(source: Path, destination: Path) -> None:
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)

    def _fixture(self):
        source = self.work / "external-shell-fixture"
        paths = {"shell": "bin/sh", "dependency:0": "lib/ld-musl-x86_64.so.1"}
        devices = {"null": "dev/null"}
        return source, paths, devices

    def _record(self):
        product_files = {"manifest": "share/crabc/manifest.json", "product:runtime": "runtime", "product:lib/keep": "lib/keep"}
        product_aliases = {"product:lib/keep-alias": "lib/keep-alias"}
        record = self.module.record_execution_root(
            self.execution, product_files=product_files, product_aliases=product_aliases,
            consumers={"candidate": "consumer-pie", "oracle": "oracle"},
            fixture_files={"shell": "bin/sh", "dependency:0": "lib/ld-musl-x86_64.so.1"},
            fixture_devices={"null": "dev/null"},
        )
        record["root"] = self.module._mounted(ROOT, self.execution)
        return record

    def _validate(self, record):
        record = dict(record)
        record["root"] = str(self.execution)
        product_files = {name: self.module._sha(self.product / name)
                         for name in ("share/crabc/manifest.json", "runtime", "lib/keep")}
        product_aliases = {name: os.readlink(self.product / name)
                           for name in ("lib/ld-musl-x86_64.so.1", "lib/keep-alias")}
        with unittest.mock.patch.object(self.module, "SOURCE_MOUNT", str(ROOT)):
            return self.module._validate_execution_binding(
                ROOT, self.work, "dynamic-pie-kernel-normal", "dynamic-pie-kernel", "normal", record,
                self.product, self.work / "candidate", self.work / "oracle", self._fixture(),
                ["lib/ld-musl-x86_64.so.1"], product_files, product_aliases,
                self.module._product_modes(self.product, product_files),
            )

    def test_reconstructed_root_rejects_re_signed_consumer_runtime_fixture_and_alias(self) -> None:
        record = self._record()
        self._validate(record)
        for target, replacement, path in (
            ("consumer", b"oracle bytes substituted\n", self.execution / "consumer-pie"),
            ("runtime", b"runtime bytes substituted\n", self.execution / "runtime"),
            ("fixture", b"fixture bytes substituted\n", self.execution / "bin/sh"),
        ):
            with self.subTest(target=target):
                fresh = self._record()
                path.write_bytes(replacement)
                path.chmod(0o755)
                if target == "consumer":
                    fresh["consumers"]["candidate"]["sha256"] = self.module._sha(path)
                elif target == "runtime":
                    fresh["product_files"]["product:runtime"]["sha256"] = self.module._sha(path)
                else:
                    fresh["fixtures"]["shell"]["sha256"] = self.module._sha(path)
                with self.assertRaises(self.module.EvidenceError):
                    self._validate(fresh)
                # Restore this cell for the following independent substitution.
                if target == "consumer":
                    self._copy(self.work / "candidate", path)
                elif target == "runtime":
                    self._copy(self.product / "runtime", path)
                else:
                    self._copy(self.work / "external-shell-fixture/bin/sh", path)

        fresh = self._record()
        alias = self.execution / "lib/keep-alias"
        alias.unlink()
        alias.symlink_to("ld-musl-x86_64.so.1")
        fresh["product_aliases"]["product:lib/keep-alias"]["target"] = "ld-musl-x86_64.so.1"
        with self.assertRaises(self.module.EvidenceError):
            self._validate(fresh)

    def test_report_command_record_rejects_oracle_substitution(self) -> None:
        with unittest.mock.patch.object(self.module, "SOURCE_MOUNT", str(ROOT)):
            commands = self.work / "commands"
            commands.mkdir(parents=True)
            values = {
                "argv": b'["/oracle"]\n', "environment": b'{}\n', "stdout": b"ok\n",
                "stderr": b"", "status": b"0\n",
            }
            record = {}
            for name, content in values.items():
                path = commands / f"cell-candidate.{name}" if name not in {"argv", "environment"} else commands / f"cell-candidate.{name}.json"
                path.write_bytes(content)
                record[name] = self.module._checkout_identity(ROOT, path, name)
            with self.assertRaises(self.module.EvidenceError):
                self.module._command_record(ROOT, self.work, "cell-candidate", record, ["/consumer"], {}, "candidate")

    def test_pruned_cell_rejects_changed_product_mode(self) -> None:
        record = self._record()
        self.module._prune_executions(self.work, {"cells": {"dynamic-pie-kernel-normal": {"execution": record}}})
        runtime = self.product / "runtime"
        runtime.chmod(0o600 if self.module._mode(runtime) != 0o600 else 0o644)
        with self.assertRaisesRegex(self.module.EvidenceError, "product file binding differs"):
            self._validate(record)


class OwnedWordexpReplaySealTests(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load_module()
        self.root = TMP_ROOT / self.id().replace(".", "-")
        shutil.rmtree(self.root, ignore_errors=True)
        self.work = self.root / "work"
        self.product = self.root / "product"
        self.execution = self.work / "execution/dynamic-pie-kernel-normal"
        for path, data, mode in (
            (self.product / "share/crabc/manifest.json", b"manifest\n", 0o644),
            (self.product / "runtime", b"selected runtime\n", 0o755),
            (self.product / "lib/keep", b"selected alias target\n", 0o644),
        ):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(mode)
        (self.product / "lib/ld-musl-x86_64.so.1").symlink_to("keep")
        (self.product / "lib/keep-alias").symlink_to("keep")
        self.execution.mkdir(parents=True)
        shutil.copytree(self.product, self.execution, symlinks=True, dirs_exist_ok=True)
        (self.execution / "wordexp-tmp").mkdir(mode=0o755)
        (self.execution / "wordexp-tmp").chmod(0o755)
        self.source = self.root / "source.c"
        self.source.write_bytes(b"source before replay\n")
        self.addCleanup(shutil.rmtree, self.root)

    def test_report_input_seal_rejects_source_or_product_mutation_after_replay(self) -> None:
        def current_input_seal(root, work, sealed):
            return (self.product, None, {},
                    (self.work,
                     {"source": self.module._checkout_identity(root, self.source, "wordexp source")},
                     {"product": self.module._checkout_identity(root, self.product / "runtime", "dynamic product")}))

        baseline = current_input_seal(ROOT, self.work, {})

        for selected in (self.source, self.product / "runtime"):
            with self.subTest(path=selected.name):
                original = selected.read_bytes()
                selected.write_bytes(original + b"mutation during report replay\n")
                with unittest.mock.patch.object(self.module, "_validate_input_seal", side_effect=current_input_seal):
                    with self.assertRaises(self.module.EvidenceError):
                        self.module._require_input_seal_current(ROOT, self.work, {}, baseline)
                selected.write_bytes(original)

    def test_cell_copy_mutation_is_rejected_against_report_product_map(self) -> None:
        runtime = self.execution / "runtime"
        runtime.write_bytes(b"mutated cell copy\n")
        source_files = {name: self.module._sha(self.product / name)
                        for name in ("share/crabc/manifest.json", "runtime", "lib/keep")}
        source_aliases = {name: os.readlink(self.product / name)
                          for name in ("lib/ld-musl-x86_64.so.1", "lib/keep-alias")}
        record = {
            "root": self.module._mounted(ROOT, self.execution),
            "product_files": {"manifest": {"path": "share/crabc/manifest.json",
                                             "sha256": self.module._sha(self.execution / "share/crabc/manifest.json"),
                                             "mode": self.module._mode(self.execution / "share/crabc/manifest.json")},
                              "product:runtime": {"path": "runtime", "sha256": self.module._sha(runtime),
                                                  "mode": self.module._mode(runtime)},
                              "product:lib/keep": {"path": "lib/keep",
                                                   "sha256": self.module._sha(self.execution / "lib/keep"),
                                                   "mode": self.module._mode(self.execution / "lib/keep")}},
            "product_aliases": {}, "consumers": {}, "fixtures": {}, "fixture_devices": {},
        }
        with self.assertRaisesRegex(self.module.EvidenceError, "product file binding differs"):
            self.module._validate_execution_binding(
                ROOT, self.work, "dynamic-pie-kernel-normal", "dynamic-pie-kernel", "normal", record,
                self.product, self.work / "candidate", self.work / "oracle",
                (self.work, {}, {"null": "dev/null"}), ["lib/ld-musl-x86_64.so.1"],
                source_files, source_aliases, self.module._product_modes(self.product, source_files),
            )


    def test_pruned_cell_rejects_a_product_changed_after_the_run(self) -> None:
        runtime = self.execution / "runtime"
        record = {
            "root": self.module._mounted(ROOT, self.execution),
            "product_files": {"manifest": {"path": "share/crabc/manifest.json",
                                             "sha256": self.module._sha(self.execution / "share/crabc/manifest.json"),
                                             "mode": self.module._mode(self.execution / "share/crabc/manifest.json")},
                              "product:runtime": {"path": "runtime", "sha256": self.module._sha(runtime),
                                                  "mode": self.module._mode(runtime)},
                              "product:lib/keep": {"path": "lib/keep",
                                                   "sha256": self.module._sha(self.execution / "lib/keep"),
                                                   "mode": self.module._mode(self.execution / "lib/keep")}},
            "product_aliases": {}, "consumers": {}, "fixtures": {}, "fixture_devices": {},
        }
        self.module._prune_executions(self.work, {"cells": {"dynamic-pie-kernel-normal": {"execution": record}}})
        (self.product / "runtime").write_bytes(b"product changed after the pruned run\n")
        source_files = {name: self.module._sha(self.product / name)
                        for name in ("share/crabc/manifest.json", "runtime", "lib/keep")}
        source_aliases = {name: os.readlink(self.product / name)
                          for name in ("lib/ld-musl-x86_64.so.1", "lib/keep-alias")}
        with self.assertRaisesRegex(self.module.EvidenceError, "product file binding differs"):
            self.module._validate_execution_binding(
                ROOT, self.work, "dynamic-pie-kernel-normal", "dynamic-pie-kernel", "normal", record,
                self.product, self.work / "candidate", self.work / "oracle",
                (self.work, {}, {"null": "dev/null"}), ["lib/ld-musl-x86_64.so.1"],
                source_files, source_aliases, self.module._product_modes(self.product, source_files),
            )


class OwnedWordexpEnvironmentTests(unittest.TestCase):
    def test_ldd_closure_collapses_duplicate_loader_observations(self) -> None:
        module = load_module()
        closure = module._ldd_closure_candidates(
            "\t/lib/ld-musl-x86_64.so.1 (0x1)\n"
            "\tlibc.musl-x86_64.so.1 => /lib/ld-musl-x86_64.so.1 (0x1)\n"
        )
        self.assertEqual(closure, (Path("/lib/ld-musl-x86_64.so.1"),))

    def test_command_without_an_explicit_environment_is_rejected(self) -> None:
        module = load_module()
        root = TMP_ROOT / self.id().replace(".", "-")
        shutil.rmtree(root, ignore_errors=True)
        root.mkdir(parents=True)
        with self.assertRaises(module.EvidenceError):
            module._run(root, "ambient", ["/bin/true"])
        shutil.rmtree(root, ignore_errors=True)

    def test_scrubbed_command_environment_does_not_inherit_injected_include_or_library_paths(self) -> None:
        module = load_module()
        root = TMP_ROOT / self.id().replace(".", "-")
        shutil.rmtree(root, ignore_errors=True)
        root.mkdir(parents=True)
        inherited = {"CPATH": "/foreign/include", "LIBRARY_PATH": "/foreign/lib", "WORDEXP_MARKER": "ambient"}
        with unittest.mock.patch.dict("os.environ", inherited, clear=False):
            record = module._run(root, "environment", ["/usr/bin/python3", "-c",
                "import os; print('|'.join(os.environ.get(k, '') for k in ('CPATH','LIBRARY_PATH','WORDEXP_MARKER')))"],
                environment=module.evidence_environment(root))
        output = (ROOT / Path(record["stdout"]["path"]).relative_to(module.SOURCE_MOUNT)).read_bytes()
        self.assertEqual(output, b"||\n")
        shutil.rmtree(root, ignore_errors=True)


class OwnedWordexpEngineResultTests(unittest.TestCase):
    def test_source_policy_companion_rejects_changed_missing_reordered_or_extra_observations(self) -> None:
        module = load_module()
        outcomes = (
            (0, 0, "-"), (2, 0, "-"), (2, 0, "-"), (2, 0, "-"), (2, 0, "-"),
            (5, 0, "-"), (5, 0, "-"), (5, 0, "-"), (2, 0, "-"),
            (0, 1, "9:230a6563686f20785c"), (5, 0, "-"), (2, 0, "-"),
            (0, 1, "0:"), (4, 0, "-"), (4, 0, "-"), (0, 2, "1:31,1:31"),
            (2, 0, "-"), (2, 0, "-"), (2, 0, "-"), (2, 0, "-"),
        )
        transcript = b"".join(
            f"owned-wordexp-source-policy: case={index:02d} status={status} count={count} "
            f"wordhex={words} stderrhex=- effect=0 env=0\n".encode()
            for index, (status, count, words) in enumerate(outcomes, 1))
        self.assertEqual(module.WORD_EXP_CASES["source-policy"][2], transcript)
        oracle_outcomes = (
            (0, 1, "1:30"), (5, 0, "-"), (5, 0, "-"), (5, 0, "-"), (5, 0, "-"),
            (4, 0, "-"), (4, 0, "-"), (4, 0, "-"), (2, 0, "-"),
            (0, 1, "3:78270a"), (4, 0, "-"), (0, 1, "5:247b41427d"),
            (2, 0, "-"), (4, 0, "-"), (5, 0, "-"), (2, 0, "-"),
            (5, 0, "-"), (5, 0, "-"), (2, 0, "-"), (2, 0, "-"),
        )
        oracle_transcript = b"".join(
            f"owned-wordexp-source-policy: case={index:02d} status={status} count={count} "
            f"wordhex={words} stderrhex=- effect={int(index == 15)} env=0\n".encode()
            for index, (status, count, words) in enumerate(oracle_outcomes, 1))
        self.assertEqual(module.SOURCE_POLICY_ORACLE_TRACE, oracle_transcript)
        oracle = (b"0\n", oracle_transcript, b"")
        candidate = (b"0\n", transcript, b"")
        with unittest.mock.patch.object(module, "_result_streams", side_effect=[oracle, candidate]):
            module._assert_case_results(ROOT, "source-policy", {}, {}, "source-policy")
        for side, original in enumerate((oracle, candidate)):
            lines = original[1].splitlines(keepends=True)
            changed_traces = (
                b"".join(lines[1:]), b"".join(reversed(lines)), original[1] + lines[-1],
                original[1].replace(b"env=0", b"env=1", 1),
                original[1].replace(b"effect=0", b"effect=1", 1),
                original[1].replace(b"status=0", b"status=5", 1),
                original[1].replace(b"count=0", b"count=1", 1),
                original[1].replace(b"stderrhex=-", b"stderrhex=78", 1),
                original[1].replace(b"wordhex=-", b"wordhex=!record", 1),
                original[1].replace(b"wordhex=-", b"wordhex=0:", 1),
                b"owned-wordexp-source-policy: PASS\n",
            )
            for changed in (*((b"0\n", trace, b"") for trace in changed_traces),
                            (b"1\n", original[1], b""), (b"0\n", original[1], b"diagnostic\n")):
                streams = [oracle, candidate]
                streams[side] = changed
                with self.subTest(side=side, changed=changed):
                    with unittest.mock.patch.object(module, "_result_streams", side_effect=streams):
                        with self.assertRaises(module.EvidenceError):
                            module._assert_case_results(ROOT, "source-policy", {}, {}, "source-policy")
        with unittest.mock.patch.object(module, "_result_streams", side_effect=[oracle, oracle]):
            with self.assertRaises(module.EvidenceError):
                module._assert_case_results(ROOT, "source-policy", {}, {}, "source-policy")

    def test_badchar_record_requires_zero_candidate_count_and_exact_source_observation(self) -> None:
        module = load_module()
        case = "badchar-record"
        oracle = (b"0\n", b"owned-wordexp-badchar-record: SOURCE-RED fresh-count-unchanged\n", b"")
        candidate = (b"0\n", b"owned-wordexp-badchar-record: PASS\n", b"")
        with unittest.mock.patch.object(module, "_result_streams", side_effect=[oracle, candidate]):
            module._assert_case_results(ROOT, case, {}, {}, case)
        for changed_oracle, changed_candidate in (
            (candidate, candidate), (oracle, oracle),
            ((b"1\n", oracle[1], b""), candidate),
            (oracle, (b"1\n", candidate[1], b"")),
            ((b"0\n", oracle[1] + b"extra\n", b""), candidate),
            (oracle, (b"0\n", candidate[1], b"unexpected diagnostic\n")),
            ((b"0\n", oracle[1], b"unexpected diagnostic\n"), candidate),
        ):
            with self.subTest(oracle=changed_oracle, candidate=changed_candidate):
                with unittest.mock.patch.object(module, "_result_streams", side_effect=[changed_oracle, changed_candidate]):
                    with self.assertRaises(module.EvidenceError):
                        module._assert_case_results(ROOT, case, {}, {}, case)

    def test_quiet_source_observation_requires_empty_stderr(self) -> None:
        module = load_module()
        candidate = (b"0\n", b"owned-wordexp: PASS\n", b"")
        diagnostic = b"sh: eval: line 0: syntax error: unterminated quoted string\n"
        oracle = (b"0\n", b"owned-wordexp: PASS\n", b"")
        with unittest.mock.patch.object(module, "_result_streams", side_effect=[oracle, candidate]):
            module._assert_case_results(ROOT, "normal", {}, {}, "normal")
        for changed in (b"unrelated failure\n", diagnostic + b"extra\n", diagnostic[:-1], diagnostic):
            with self.subTest(diagnostic=changed), unittest.mock.patch.object(
                    module, "_result_streams", side_effect=[oracle[:2] + (changed,), candidate]):
                with self.assertRaises(module.EvidenceError):
                    module._assert_case_results(ROOT, "normal", {}, {}, "normal")

    def test_matching_unexpected_diagnostics_cannot_pass_a_source_control(self) -> None:
        module = load_module()
        case = "engine-literals"
        result = (b"0\n", b"owned-wordexp-engine-literals: PASS\n", b"unexpected diagnostic\n")
        with unittest.mock.patch.object(module, "_result_streams", side_effect=[result, result]):
            with self.assertRaises(module.EvidenceError):
                module._assert_case_results(ROOT, case, {}, {}, case)

    def test_engine_cells_require_positive_candidate_and_exact_source_observation(self) -> None:
        module = load_module()
        observations = {
            "undef": (0, "SOURCE-RED wrde-undef-untyped"),
            "append-rollback": (0, "SOURCE-RED wrde-undef-untyped"),
            "parameter-word": (0, "SOURCE-RED nocmd-parameter-word-badchar"),
            "diagnostics": (1, "FAIL 5"),
            "sigpipe": (1, "FAIL 4"),
        }
        for name, (status, observation) in observations.items():
            with self.subTest(name=name):
                case = "engine-" + name
                prefix = "owned-wordexp-" + case + ": "
                oracle = (f"{status}\n".encode(), (prefix + observation + "\n").encode(), b"")
                candidate = (b"0\n", (prefix + "PASS\n").encode(), b"")
                with unittest.mock.patch.object(module, "_result_streams", side_effect=[oracle, candidate]):
                    module._assert_case_results(ROOT, case, {}, {}, case)
                for changed_oracle, changed_candidate in (
                    (candidate, candidate),
                    (oracle, oracle),
                    (oracle, (b"1\n", candidate[1], b"")),
                    (oracle, (b"0\n", candidate[1], b"unexpected diagnostic\n")),
                    ((f"{1 - status}\n".encode(), oracle[1], b""), candidate),
                    ((b"0\n", oracle[1] + b"extra\n", b""), candidate),
                ):
                    with unittest.mock.patch.object(module, "_result_streams", side_effect=[changed_oracle, changed_candidate]):
                        with self.assertRaises(module.EvidenceError):
                            module._assert_case_results(ROOT, case, {}, {}, case)


class OwnedWordexpExpectedInputTests(unittest.TestCase):
    def test_expected_inputs_survive_scratch_cleanup_and_reject_changed_compiler(self) -> None:
        module = load_module()
        identity = lambda path, digest: {"path": path, "sha256": digest * 64, "mode": 0o755}
        tools = {
            "compiler": identity("/tool/compiler", "a"),
            "linker": identity("/tool/linker", "b"),
            "oracle-compiler": identity("/usr/local/bin/crabc-x86_64-musl-gcc", "c"),
            "chroot": identity("/tool/chroot", "d"),
            "timeout": identity("/tool/timeout", "e"),
            "ldd": identity("/tool/ldd", "f"),
            "shell": identity("/tool/shell", "0"),
        }
        oracle = {
            "qualification": {
                "version": "musl-1.2.6", "runtime_sha256": "1" * 64,
                "compiler_wrapper_sha256": "2" * 64, "pins_sha256": "3" * 64,
                "files": {name: ("1" if name == "runtime" else "2" if name == "compiler_wrapper" else "4") * 64
                          for name in module.qualification.ORACLE_FILES},
            },
            "loader": {"source_path": "/opt/musl-1.2.6/lib/ld-musl-x86_64.so.1",
                       "identity": identity("/opt/musl-1.2.6/lib/libc.so", "1")},
            "static_libc": {"native": identity("/opt/musl-1.2.6/lib/libc.a", "5"), "retained": {}},
        }
        TMP_ROOT.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=TMP_ROOT) as directory:
            root = Path(directory)
            scratch = root / "tmp"
            retained = root / "candidate"
            scratch.mkdir()
            retained.mkdir()
            with contextlib.ExitStack() as patches:
                patches.enter_context(unittest.mock.patch.dict(os.environ, {
                    "TMPDIR": str(scratch), "CRABC_QUALIFICATION_EVIDENCE_PARENT": str(retained),
                }))
                patches.enter_context(unittest.mock.patch.object(module, "_native_requirements"))
                patches.enter_context(unittest.mock.patch.object(module, "_products", return_value=(root, None, False)))
                patches.enter_context(unittest.mock.patch.object(module, "_installed_tool_roster", return_value=tools))
                patches.enter_context(unittest.mock.patch.object(module, "_capture_oracle_inputs", return_value=oracle))
                patches.enter_context(unittest.mock.patch.object(module.qualification, "require_live_oracle"))
                patches.enter_context(unittest.mock.patch.object(module, "_tool_identity", side_effect=(
                    oracle["static_libc"]["native"], oracle["loader"]["identity"],
                )))
                report = module.capture_expected_native_inputs(root, None)
            shutil.rmtree(scratch)
            scratch.mkdir()
            self.assertTrue(report.is_relative_to(retained))
            expected = module._load_expected_native_inputs(report)
            self.assertEqual(module.validate_expected_native_input(expected, tools, oracle), expected)
            changed = copy.deepcopy(tools)
            changed["compiler"]["sha256"] = "9" * 64
            with self.assertRaises(module.EvidenceError):
                module.validate_expected_native_input(expected, changed, oracle)


if __name__ == "__main__":
    unittest.main()
