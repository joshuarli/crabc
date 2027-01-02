#!/usr/bin/env python3
"""Tests for physical and source-bound Lua admission reports."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "compat/lua/source_build_admission.py"
sys.path.insert(0, str(SCRIPT.parent))
SPEC = importlib.util.spec_from_file_location("lua_source_build_admission", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
ADMISSION = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = ADMISSION
SPEC.loader.exec_module(ADMISSION)


class SourceBuildAdmissionTests(unittest.TestCase):

    def setUp(self) -> None:
        for patch in (mock.patch.object(ADMISSION, "WORK", ROOT / ".work/x86_64"),
                      mock.patch.object(ADMISSION.LUA, "ARCH", "x86_64")):
            patch.start()
            self.addCleanup(patch.stop)

    @contextlib.contextmanager
    def selected_reports(self):
        ADMISSION.WORK.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="selected-", dir=ADMISSION.WORK) as temporary:
            work = Path(temporary)
            source = {"revision": "1" * 40, "source_sha256": "2" * 64}
            artifact = work / "program"
            artifact.write_bytes(b"retained Lua application artifact")
            artifact_record = ADMISSION.LUA.artifact_record(artifact)
            manifest = {"files": {"program": artifact_record["sha256"]},
                        "source_sha256": source["source_sha256"], "allocator_backend": "bitmap",
                        "build_profile": "release"}
            static = work / "static"
            dynamic = work / "dynamic"
            for product in (static / "sysroot", dynamic / "sysroot", dynamic / "extracted"):
                directory = product / "share/crabc"
                directory.mkdir(parents=True)
                (directory / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
                (directory / "dynamic-product-state.json").write_text(json.dumps(manifest), encoding="utf-8")
            workloads = {"source": {"passed": True}, "bytecode": {"passed": True}}
            hashes = {name: artifact_record["sha256"] for name in (
                "liblua", "lua", "luac", "probe", "failure", "missing_symbol"
            )}
            lane = {
                "passed": True,
                "environment": {"sysroot_manifest": manifest},
                "workloads": workloads,
                "candidate": {"artifacts": {
                    name: {"artifact": artifact_record} for name in hashes
                }},
            }
            def publish(state, latest, runner, fields):
                report = {
                    "runner": runner, "passed": True, "result": "pass",
                    "dispatcher": {
                        "state_root": str(state),
                        "authoritative_report": str(state / "report.json"),
                        "latest_report": str(latest),
                        "source_identity": source,
                    }, **fields,
                }
                data = json.dumps(report)
                (state / "report.json").write_text(data, encoding="utf-8")
                latest.write_text(data, encoding="utf-8")
            static_report = work / "static-selected.json"
            dynamic_report = work / "dynamic-selected.json"
            publish(static, static_report, "crabc-lua-native-x86-static-source-build", {
                "environment": {"sysroot_manifest": manifest},
                "modes": {name: {"workloads": workloads} for name in ("static-et-exec", "static-pie")},
            })
            publish(dynamic, dynamic_report, "crabc-lua-native-x86-dynamic-source-build-dispatch", {
                "installed": lane, "extracted": lane,
                "reproducibility": {"status": "passed", "installed_artifacts": hashes, "extracted_artifacts": hashes},
            })
            def product(root):
                observed = json.loads((root / "share/crabc/manifest.json").read_text(encoding="utf-8"))
                return root, root / "crabc-cc", {}, observed
            with (
                mock.patch.object(ADMISSION.LUA, "current_source_identity", return_value=source),
                mock.patch.object(ADMISSION, "validate_pinned_input"),
                mock.patch.object(ADMISSION.LUA, "owned_static_sysroot", side_effect=product),
                mock.patch.object(ADMISSION.DYNAMIC, "owned_dynamic_sysroot", side_effect=product),
                mock.patch.object(ADMISSION.QUALIFICATION, "product_identity"),
            ):
                yield work, static_report, dynamic_report

    def test_aarch64_supplied_products_bind_source_and_formats(self) -> None:
        source = {"source_sha256": "a" * 64}
        static = {"format": "crabc-aarch64-owned-static-sysroot-v1", **source, "build_profile": "release", "allocator_backend": "bitmap"}
        dynamic = {"format": "crabc-aarch64-owned-dynamic-sysroot-v1", **source, "build_profile": "release", "allocator_backend": "bitmap"}
        def product(manifest):
            return lambda root: (root, None, None, manifest)
        with (mock.patch.object(ADMISSION.LUA, "ARCH", "aarch64"),
              mock.patch.object(ADMISSION.LUA, "owned_static_sysroot", side_effect=product(static)),
              mock.patch.object(ADMISSION.DYNAMIC, "owned_dynamic_sysroot", side_effect=product(dynamic)),
              mock.patch.object(ADMISSION.QUALIFICATION, "product_identity"),
              mock.patch.object(ADMISSION.QUALIFICATION, "read", side_effect=lambda _path: dynamic)):
            ADMISSION.require_current_supplied_products([Path("static")], [Path("dynamic")], source)
            dynamic["source_sha256"] = "b" * 64
            with self.assertRaisesRegex(ADMISSION.LUA.RunnerError, "different source"):
                ADMISSION.require_current_supplied_products([Path("static")], [Path("dynamic")], source)
            dynamic["source_sha256"] = source["source_sha256"]
            dynamic["format"] = static["format"]
            with self.assertRaisesRegex(ADMISSION.LUA.RunnerError, "architecture differs"):
                ADMISSION.require_current_supplied_products([Path("static")], [Path("dynamic")], source)

    def test_aarch64_supplied_reports_are_admitted_and_replayed(self) -> None:
        import run_x86_static_dispatch as static_runner
        import run_x86_dynamic_supplied as dynamic_runner
        with self.selected_reports() as (work, static, dynamic):
            for product, fmt in ((work / "static/sysroot", "static"),
                                 (work / "dynamic/sysroot", "dynamic"),
                                 (work / "dynamic/extracted", "dynamic")):
                path = product / "share/crabc/manifest.json"
                manifest = json.loads(path.read_text())
                manifest["format"] = f"crabc-aarch64-owned-{fmt}-sysroot-v1"
                path.write_text(json.dumps(manifest))
            roots = {name: str(work / "static/sysroot") for name in static_runner.SUPPLIED_ROOTS}
            context = {"checkout": str(ROOT), "preparation": {"path": str(static)}, "roots": roots,
                       "archive_seed": {"path": str(static)}}
            static.write_text(json.dumps({"supplied": context}))
            report = json.loads(dynamic.read_text())
            report["runner"] = "crabc-lua-native-x86-dynamic-supplied-cohort"
            report["consumer_source_before"] = report["consumer_source_after"] = {"revision": "1" * 40}
            report["dispatcher"].update({"state_root": str(dynamic.parent), "authoritative_report": str(dynamic)})
            cohort = {"checkout": str(ROOT), "receipt": {"path": str(static)}, "source_sha256": "2" * 64,
                      "roots": {label: {"path": str(work / "dynamic" / directory)}
                                for label, directory in (("installed", "sysroot"), ("extracted", "extracted"))}}
            report["dispatcher"]["cohort"] = cohort
            report["reproducibility"]["contract"] = "identical Lua source artifacts through supplied installed and extracted dynamic roots"
            for label in ("installed", "extracted"):
                root = Path(cohort["roots"][label]["path"])
                report[label]["environment"].update({"sysroot": str(root), "sysroot_manifest": json.loads(
                    (root / "share/crabc/manifest.json").read_text())})
            dynamic.write_text(json.dumps(report))
            with (mock.patch.object(ADMISSION.LUA, "ARCH", "aarch64"),
                  mock.patch.object(static_runner, "read_supplied"),
                  mock.patch.object(dynamic_runner, "consumer_source_seal", return_value=report["consumer_source_before"]),
                  mock.patch.object(dynamic_runner, "read_cohort", return_value=cohort) as reader):
                receipt = ADMISSION.write_receipt(work / "arm-admission", static_report=static, dynamic_report=dynamic)
                ADMISSION.validate_receipt(ROOT, receipt)
                self.assertEqual(reader.call_count, 2)
                reader.return_value = {**cohort, "source_sha256": "3" * 64}
                with self.assertRaisesRegex(ADMISSION.LUA.RunnerError, "cohort changed"):
                    ADMISSION.validate_receipt(ROOT, receipt)

    def test_supplied_receipt_rechecks_cohort_and_raw_artifacts(self) -> None:
        import run_x86_static_dispatch as static_runner
        import run_x86_dynamic_supplied as dynamic_runner
        with self.selected_reports() as (work, static, dynamic):
            roots = {"primary": str(work / "static/sysroot"), "reproduction": str(work / "static/sysroot"),
                     "extracted": str(work / "static/sysroot")}
            context = {"checkout": str(ROOT), "preparation": {"path": str(static)}, "roots": roots,
                       "archive_seed": {"path": str(static)}}
            static.write_text(json.dumps({"supplied": context}))
            report = json.loads(dynamic.read_text())
            report["runner"] = "crabc-lua-native-x86-dynamic-supplied-cohort"
            report["consumer_source_before"] = report["consumer_source_after"] = {"revision": "1" * 40}
            report["dispatcher"]["state_root"] = str(dynamic.parent)
            report["dispatcher"]["authoritative_report"] = str(dynamic)
            cohort = {"checkout": str(ROOT), "receipt": {"path": str(static)}, "source_sha256": "2" * 64,
                      "roots": {label: {"path": str(work / "dynamic" / directory)}
                                for label, directory in (("installed", "sysroot"), ("extracted", "extracted"))}}
            report["dispatcher"]["cohort"] = cohort
            report["reproducibility"]["contract"] = "identical Lua source artifacts through supplied installed and extracted dynamic roots"
            for label in ("installed", "extracted"):
                report[label]["environment"]["sysroot"] = cohort["roots"][label]["path"]
            dynamic.write_text(json.dumps(report))
            with (mock.patch.object(static_runner, "read_supplied"),
                  mock.patch.object(dynamic_runner, "consumer_source_seal", return_value=report["consumer_source_before"]),
                  mock.patch.object(dynamic_runner, "read_cohort", return_value=cohort) as reader,
                  mock.patch.object(ADMISSION.QUALIFICATION, "read", return_value={
                      "source_sha256": "2" * 64, "allocator_backend": "bitmap",
                      "build_profile": "release"}) as runtime_state):
                receipt = ADMISSION.write_receipt(work / "supplied-admission", static_report=static, dynamic_report=dynamic)
                ADMISSION.validate_receipt(ROOT, receipt)
                self.assertEqual(reader.call_count, 2)
                for changed, message in (({"source_sha256": "3" * 64}, "different source"),
                                         ({"build_profile": "debug"}, "release products"),
                                         ({"allocator_backend": "native-shadow"}, "different or invalid"),
                                         ({"allocator_backend": "accepted-" "c"}, "different or invalid")):
                    with self.subTest(runtime_state=changed):
                        runtime_state.return_value = {"source_sha256": "2" * 64,
                            "allocator_backend": "bitmap", "build_profile": "release", **changed}
                        with self.assertRaisesRegex(ADMISSION.LUA.RunnerError, message):
                            ADMISSION.validate_receipt(ROOT, receipt)
                runtime_state.return_value = {"source_sha256": "2" * 64,
                    "allocator_backend": "bitmap", "build_profile": "release"}
                stale_cohort = {**cohort, "source_sha256": "3" * 64}
                report["dispatcher"]["cohort"] = stale_cohort
                dynamic.write_text(json.dumps(report))
                reader.return_value = stale_cohort
                with self.assertRaisesRegex(ADMISSION.LUA.RunnerError, "runtime cohort uses different source"):
                    ADMISSION.validate_receipt(ROOT, receipt)
                report["dispatcher"]["cohort"] = cohort
                dynamic.write_text(json.dumps(report))
                reader.return_value = {**cohort, "changed": True}
                with self.assertRaisesRegex(ADMISSION.LUA.RunnerError, "cohort changed"):
                    ADMISSION.validate_receipt(ROOT, receipt)
                reader.return_value = cohort
                (work / "program").write_bytes(b"replaced")
                with self.assertRaisesRegex(ADMISSION.LUA.RunnerError, "artifact bytes differ"):
                    ADMISSION.validate_receipt(ROOT, receipt)

    def test_supplied_native_paths_replay_on_host_without_rewriting_reports(self) -> None:
        import run_x86_static_dispatch as static_runner
        import run_x86_dynamic_supplied as dynamic_runner

        def native(value):
            if isinstance(value, dict):
                return {key: native(child) for key, child in value.items()}
            if isinstance(value, list):
                return [native(child) for child in value]
            if isinstance(value, str) and value.startswith(str(ROOT)):
                return "/workspace" + value[len(str(ROOT)):]
            return value

        with self.selected_reports() as (work, static, dynamic):
            context = {"checkout": str(ROOT), "preparation": {"path": str(static)},
                       "roots": {label: str(work / "static/sysroot") for label in static_runner.SUPPLIED_ROOTS},
                       "archive_seed": {"path": str(static)}}
            static.write_text(json.dumps(native({"supplied": context})))
            report = json.loads(dynamic.read_text())
            seal = {"revision": "1" * 40, "inputs": {"program": ADMISSION.LUA.artifact_record(work / "program")}}
            cohort = {"checkout": str(ROOT), "receipt": {"path": str(static)}, "source_sha256": "2" * 64,
                      "roots": {label: {"path": str(work / "dynamic" / directory)}
                                for label, directory in (("installed", "sysroot"), ("extracted", "extracted"))}}
            report.update({"runner": "crabc-lua-native-x86-dynamic-supplied-cohort",
                           "consumer_source_before": seal, "consumer_source_after": seal})
            report["dispatcher"].update({"state_root": str(dynamic.parent), "authoritative_report": str(dynamic),
                                         "cohort": cohort})
            report["reproducibility"]["contract"] = "identical Lua source artifacts through supplied installed and extracted dynamic roots"
            for label in ("installed", "extracted"):
                report[label]["environment"]["sysroot"] = cohort["roots"][label]["path"]
            report = native(report)
            report["command_evidence"] = ADMISSION.LUA.command_record(
                [sys.executable, "-c", "print('/workspace/retained-output')"])
            dynamic.write_text(json.dumps(report))
            retained = {path: path.read_bytes() for path in (static, dynamic)}
            with (mock.patch.object(static_runner, "read_supplied") as static_reader,
                  mock.patch.object(dynamic_runner, "consumer_source_seal", return_value=seal),
                  mock.patch.object(dynamic_runner, "read_cohort", return_value=cohort) as dynamic_reader):
                result = ADMISSION.admit_supplied(static, dynamic)
                self.assertEqual(static_reader.call_args.args[0].cohort_checkout, ROOT)
                self.assertEqual(static_reader.call_args.args[0].installed_sysroot, work / "static/sysroot")
                self.assertEqual(dynamic_reader.call_args.kwargs["checkout"], ROOT)
                self.assertEqual(dynamic_reader.call_args.kwargs["installed"], work / "dynamic/sysroot")
                self.assertEqual(result["dynamic"]["report_sha256"], ADMISSION.LUA.sha256_file(dynamic))
                self.assertEqual({path: path.read_bytes() for path in retained}, retained)
                (work / "program").write_bytes(b"changed retained artifact")
                with self.assertRaisesRegex(ADMISSION.LUA.RunnerError, "artifact bytes differ"):
                    ADMISSION.admit_supplied(static, dynamic)

    def test_supplied_replay_uses_and_cleans_private_writable_tmp(self) -> None:
        with self.selected_reports() as (work, static, dynamic):
            checkout = work / "readonly"
            selected_work = checkout / ".work/x86_64"
            scratch = selected_work / "tmp"
            scratch.mkdir(parents=True)
            protected = (selected_work, checkout / ".work", checkout)
            for directory in protected:
                directory.chmod(0o555)
            allocated = []

            def replay(static_path, dynamic_path, state):
                self.assertEqual((static_path, dynamic_path), (static, dynamic))
                self.assertEqual(state.parent, scratch)
                child = ADMISSION.LUA.allocate_native_run_root(state / "static")
                (child / "report.json").write_text("{}")
                allocated.append(state)
                return {"passed": True}

            try:
                with (mock.patch.object(ADMISSION, "WORK", selected_work),
                      mock.patch.object(ADMISSION.LUA, "ROOT", checkout),
                      mock.patch.object(ADMISSION, "_admit_supplied", side_effect=replay)):
                    if os.geteuid() != 0:
                        with self.assertRaises(PermissionError):
                            (selected_work / "lua-supplied-admission").mkdir()
                    self.assertEqual(ADMISSION.admit_supplied(static, dynamic), {"passed": True})
                    self.assertFalse(allocated[-1].exists())
                    with mock.patch.object(ADMISSION, "_admit_supplied", side_effect=ADMISSION.LUA.RunnerError("rejected")):
                        with self.assertRaisesRegex(ADMISSION.LUA.RunnerError, "rejected"):
                            ADMISSION.admit_supplied(static, dynamic)
                    self.assertEqual(list(scratch.iterdir()), [])
            finally:
                for directory in protected:
                    directory.chmod(0o755)

    def test_retained_paths_reject_traversal_and_do_not_remap_lookalikes(self) -> None:
        self.assertEqual(ADMISSION.retained_path("/workspace/.work/receipt.json"), ROOT / ".work/receipt.json")
        self.assertEqual(ADMISSION.retained_path("/workspace-other/file"), Path("/workspace-other/file"))
        for value in ("/workspace/../outside", "/workspace/.work/../../outside"):
            with self.subTest(value=value), self.assertRaisesRegex(ADMISSION.LUA.RunnerError, "traversal"):
                ADMISSION.retained_path(value)

    def test_nondefault_dispatcher_report_selection_replays_without_global_changes(self) -> None:
        with self.selected_reports() as (work, static, dynamic):
            receipt = ADMISSION.write_receipt(work / "admission", static_report=static, dynamic_report=dynamic)
            record = ADMISSION.validate_receipt(ROOT, receipt)
            self.assertEqual(record["schema"], ADMISSION.RECEIPT_SCHEMA)
            self.assertEqual(record["admission"]["static"]["report_sha256"], ADMISSION.LUA.sha256_file(static))
            self.assertEqual(record["admission"]["dynamic"]["report_sha256"], ADMISSION.LUA.sha256_file(dynamic))

    def test_cli_selects_and_retains_nondefault_reports_for_ordinary_replay(self) -> None:
        with self.selected_reports() as (work, static, dynamic):
            output = work / "admission"
            with contextlib.redirect_stdout(io.StringIO()):
                status = ADMISSION.main([
                    "--static-report", str(static), "--dynamic-report", str(dynamic),
                    "--output", str(output),
                ])
            self.assertEqual(status, 0)
            ADMISSION.validate_receipt(ROOT, output / "admission.json")

    def test_default_receipt_retains_its_original_admission_fields(self) -> None:
        with self.selected_reports() as (work, static, dynamic):
            with (
                mock.patch.object(ADMISSION, "STATIC_REPORT", static),
                mock.patch.object(ADMISSION, "DYNAMIC_REPORT", dynamic),
            ):
                receipt = ADMISSION.write_receipt(work / "admission")
                record = ADMISSION.validate_receipt(ROOT, receipt)
            self.assertEqual(set(record), {"schema", "gate", "admission"})
            self.assertEqual(set(record["admission"]["static"]), {"report_sha256", "product_sha256"})
            self.assertEqual(set(record["admission"]["dynamic"]), {"report_sha256", "installed", "extracted"})

    def test_nondefault_selected_report_change_invalidates_retained_admission(self) -> None:
        with self.selected_reports() as (work, static, dynamic):
            receipt = ADMISSION.write_receipt(work / "admission", static_report=static, dynamic_report=dynamic)
            report = json.loads(static.read_text(encoding="utf-8"))
            report["retained_observation"] = "changed"
            data = json.dumps(report)
            static.write_text(data, encoding="utf-8")
            (work / "static/report.json").write_text(data, encoding="utf-8")
            with self.assertRaisesRegex(ADMISSION.LUA.RunnerError, "differs from a fresh admission"):
                ADMISSION.validate_receipt(ROOT, receipt)

    def test_nondefault_selected_product_change_invalidates_retained_admission(self) -> None:
        with self.selected_reports() as (work, static, dynamic):
            receipt = ADMISSION.write_receipt(work / "admission", static_report=static, dynamic_report=dynamic)
            (work / "dynamic/extracted/share/crabc/manifest.json").write_text('{"files": {}}', encoding="utf-8")
            with self.assertRaisesRegex(ADMISSION.LUA.RunnerError, "product differ"):
                ADMISSION.validate_receipt(ROOT, receipt)

    def test_report_selection_cannot_redirect_a_dispatcher_latest_path(self) -> None:
        with self.selected_reports() as (work, static, dynamic):
            forged = work / "forged-latest.json"
            forged.write_bytes(static.read_bytes())
            with self.assertRaisesRegex(ADMISSION.LUA.RunnerError, "selected latest report"):
                ADMISSION.write_receipt(work / "admission", static_report=forged, dynamic_report=dynamic)

    def test_retained_report_locator_rejects_forged_latest_and_symlink_alias(self) -> None:
        with self.selected_reports() as (work, static, dynamic):
            receipt = ADMISSION.write_receipt(work / "admission", static_report=static, dynamic_report=dynamic)
            original = json.loads(receipt.read_text(encoding="utf-8"))
            forged = work / "forged-latest.json"
            forged.write_bytes(static.read_bytes())
            alias = work / "static-alias.json"
            alias.symlink_to(static.name)
            for selected, message in ((forged, "selected latest report"), (alias, "symlink")):
                with self.subTest(selected=selected.name):
                    record = json.loads(json.dumps(original))
                    record["admission"]["static"]["report_path"] = str(selected.relative_to(ROOT))
                    receipt.write_text(json.dumps(record), encoding="utf-8")
                    with self.assertRaisesRegex(ADMISSION.LUA.RunnerError, message):
                        ADMISSION.validate_receipt(ROOT, receipt)

    def test_dispatcher_latest_cannot_name_a_symlink_to_selected_report(self) -> None:
        with self.selected_reports() as (work, static, dynamic):
            alias = work / "dispatcher-latest-alias.json"
            alias.symlink_to(static.name)
            report = json.loads(static.read_text(encoding="utf-8"))
            report["dispatcher"]["latest_report"] = str(alias)
            data = json.dumps(report)
            static.write_text(data, encoding="utf-8")
            (work / "static/report.json").write_text(data, encoding="utf-8")
            with self.assertRaisesRegex(ADMISSION.LUA.RunnerError, "symlink"):
                ADMISSION.write_receipt(work / "admission", static_report=static, dynamic_report=dynamic)

    def test_retained_report_locator_rejects_absolute_and_parent_paths(self) -> None:
        with self.selected_reports() as (work, static, dynamic):
            receipt = ADMISSION.write_receipt(work / "admission", static_report=static, dynamic_report=dynamic)
            original = json.loads(receipt.read_text(encoding="utf-8"))
            for locator in (str(static), "../outside.json", ".work/../outside.json", "", 17):
                with self.subTest(locator=locator):
                    record = json.loads(json.dumps(original))
                    record["admission"]["static"]["report_path"] = locator
                    receipt.write_text(json.dumps(record), encoding="utf-8")
                    with self.assertRaisesRegex(ADMISSION.LUA.RunnerError, "locator"):
                        ADMISSION.validate_receipt(ROOT, receipt)

    def test_lane_report_with_stale_source_identity_is_rejected(self) -> None:
        work = ROOT / ".work/x86_64/lua-admission-tests"
        work.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="report-", dir=work) as temporary:
            state = Path(temporary)
            authoritative = state / "report.json"
            latest = state / "latest.json"
            payload = {
                "runner": "crabc-lua-native-x86-static-source-build",
                "result": "pass",
                "passed": True,
                "dispatcher": {
                    "state_root": str(state),
                    "authoritative_report": str(authoritative),
                    "latest_report": str(latest),
                    "source_identity": {"revision": "0" * 40, "source_sha256": "0" * 64},
                },
            }
            encoded = json.dumps(payload).encode()
            authoritative.write_bytes(encoded)
            latest.write_bytes(encoded)
            with mock.patch.object(ADMISSION.LUA, "current_source_identity", return_value={
                "revision": "1" * 40,
                "source_sha256": "1" * 64,
            }):
                with self.assertRaisesRegex(ADMISSION.LUA.RunnerError, "stale source"):
                    ADMISSION.read_report(latest, "crabc-lua-native-x86-static-source-build")

    def test_pass_flag_cannot_override_changed_raw_workload_output(self) -> None:
        def stream(data: bytes) -> dict[str, object]:
            import hashlib

            return {
                "byte_length": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "hex": data.hex(),
                "text": data.decode("utf-8", errors="replace"),
            }

        comparison = {
            "passed": True,
            "normalization": "none",
            "status_match": True,
            "stdout_match": True,
            "stderr_match": True,
            "reference": {
                "status": 0,
                "timed_out": False,
                "stdout": stream(b"expected\n"),
                "stderr": stream(b""),
            },
            "candidate": {
                "status": 0,
                "timed_out": False,
                "stdout": stream(b"edited\n"),
                "stderr": stream(b""),
            },
        }
        with self.assertRaisesRegex(ADMISSION.LUA.RunnerError, "raw outcomes"):
            ADMISSION.validate_result_comparison(comparison)

    def test_pass_flag_cannot_override_failed_retained_command(self) -> None:
        command = {
            "command": ["/bin/true"],
            "cwd": str(ROOT),
            "status": 1,
            "stdout": {"byte_length": 0, "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "hex": "", "text": ""},
            "stderr": {"byte_length": 0, "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "hex": "", "text": ""},
        }
        with self.assertRaisesRegex(ADMISSION.LUA.RunnerError, "command did not complete"):
            ADMISSION.validate_report_records({"passed": True, "producer": command})

    def test_static_product_manifest_must_match_the_lane_report(self) -> None:
        ADMISSION.WORK.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="product-", dir=ADMISSION.WORK) as temporary:
            root = Path(temporary)
            report = {
                "dispatcher": {"state_root": str(root)},
                "environment": {"sysroot_manifest": {"files": {"libc.a": "0" * 64}}},
            }
            observed = {"files": {"libc.a": "1" * 64}}
            with (
                mock.patch.object(ADMISSION, "read_report", return_value=report),
                mock.patch.object(
                    ADMISSION.LUA,
                    "owned_static_sysroot",
                    return_value=(root, root / "cc", {}, observed),
                ),
            ):
                with self.assertRaisesRegex(ADMISSION.LUA.RunnerError, "product manifest differ"):
                    ADMISSION.admit_static()


    def test_retained_admission_passes_only_while_a_fresh_admission_is_identical(self) -> None:
        admitted = {
            "source_identity": {"revision": "1" * 40, "source_sha256": "1" * 64},
            "static": {"report_sha256": "2" * 64, "product_sha256": "3" * 64},
            "dynamic": {"report_sha256": "4" * 64, "installed": "5" * 64, "extracted": "5" * 64},
        }
        ADMISSION.WORK.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="receipt-", dir=ADMISSION.WORK) as temporary:
            output = Path(temporary) / "admission"
            with mock.patch.object(ADMISSION, "validate", return_value=admitted):
                receipt = ADMISSION.write_receipt(output)
                self.assertEqual(receipt, output / "admission.json")
                self.assertEqual(ADMISSION.validate_receipt(ROOT, receipt)["admission"], admitted)
                with self.assertRaisesRegex(ADMISSION.LUA.RunnerError, "not fresh"):
                    ADMISSION.write_receipt(output)

            replaced = {**admitted, "dynamic": {**admitted["dynamic"], "report_sha256": "6" * 64}}
            with mock.patch.object(ADMISSION, "validate", return_value=replaced):
                with self.assertRaisesRegex(ADMISSION.LUA.RunnerError, "differs from a fresh admission"):
                    ADMISSION.validate_receipt(ROOT, receipt)

            failure = ADMISSION.LUA.RunnerError("Lua source-build report was produced from stale source")
            with mock.patch.object(ADMISSION, "validate", side_effect=failure):
                with self.assertRaisesRegex(ADMISSION.LUA.RunnerError, "stale source"):
                    ADMISSION.validate_receipt(ROOT, receipt)
                with self.assertRaisesRegex(ADMISSION.LUA.RunnerError, "stale source"):
                    ADMISSION.write_receipt(Path(temporary) / "second")
                self.assertFalse((Path(temporary) / "second").exists())

            record = json.loads(receipt.read_text(encoding="utf-8"))
            record["gate"] = "consumer.rust-std-lto"
            receipt.write_text(json.dumps(record), encoding="utf-8")
            with mock.patch.object(ADMISSION, "validate", return_value=admitted):
                with self.assertRaisesRegex(ADMISSION.LUA.RunnerError, "schema"):
                    ADMISSION.validate_receipt(ROOT, receipt)


if __name__ == "__main__":
    unittest.main()
