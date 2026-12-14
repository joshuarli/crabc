#!/usr/bin/env python3
"""Contracts for the fail-closed native allocator integration gate."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "compat/allocator"))
SPEC = importlib.util.spec_from_file_location("x86_64_m8_gate", ROOT / "compat/allocator/x86_64_m8_gate.py")
assert SPEC is not None and SPEC.loader is not None
gate = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = gate
SPEC.loader.exec_module(gate)
harness = gate.harness
import owned_native_allocator_policy_receipt as policy_reader
import owned_native_allocator_dso_receipt as dso_reader
import owned_loader_synthetic_receipt as synthetic_reader
import owned_loader_libc_identity_receipt as identity_reader
import core_image


def setUpModule() -> None:
    (ROOT / ".work/x86_64/tmp").mkdir(parents=True, exist_ok=True)


class M8GateContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.pin = harness.load_pin()
        self.contract = harness.read_json(gate.CONTRACT)

    def validate(self, contract=None):
        return gate.validate_contract(self.contract if contract is None else contract, self.pin)

    def gate_record(self, contract, gate_id):
        return next(entry for entry in contract["gates"] if entry["id"] == gate_id)

    def test_checked_in_contract_names_every_m8_row(self) -> None:
        summary = self.validate()
        self.assertEqual(summary["gate_ids"], list(gate.GATE_IDS))
        self.assertIn(summary["products"]["evidence"], summary["runnable_evidence"])

    def test_missing_evidence_cannot_be_unblocked_by_editing_the_contract(self) -> None:
        unblocked = copy.deepcopy(self.contract)
        unblocked["evidence"]["consumer:lua-static"]["command"] = None
        self.gate_record(unblocked, "m8.lua")["blocked_by"] = []
        with self.assertRaisesRegex(harness.HarnessError, "missing evidence without a blocker"):
            self.validate(unblocked)

        undeclared = copy.deepcopy(self.contract)
        self.gate_record(undeclared, "m8.corpus")["evidence"].append("product:invented")
        with self.assertRaisesRegex(harness.HarnessError, "undeclared evidence"):
            self.validate(undeclared)

        foreign = copy.deepcopy(self.contract)
        foreign["evidence"]["product:loader-synthetic"]["command"] = ["python3", "x.py"]
        with self.assertRaisesRegex(harness.HarnessError, "product command"):
            self.validate(foreign)

        unused = copy.deepcopy(self.contract)
        unused["evidence"]["product:unused"] = {"command": None, "scope": "s"}
        with self.assertRaisesRegex(harness.HarnessError, "declared but unused"):
            self.validate(unused)

    def test_the_products_command_must_run_and_build_its_own_products(self) -> None:
        absent = copy.deepcopy(self.contract)
        absent["evidence"][absent["products"]["evidence"]]["command"] = None
        with self.assertRaisesRegex(harness.HarnessError, "products evidence must be runnable"):
            self.validate(absent)

        circular = copy.deepcopy(self.contract)
        circular["evidence"][circular["products"]["evidence"]]["command"].append("{dynamic_sysroot}")
        with self.assertRaisesRegex(harness.HarnessError, "cannot consume its own products"):
            self.validate(circular)

    def test_passing_runnable_evidence_never_removes_a_reviewed_blocker(self) -> None:
        contract = copy.deepcopy(self.contract)
        self.gate_record(contract, "m8.rust-std")["blocked_by"] = ["pending review"]
        summary = self.validate(contract)
        passed = {entry: {"status": "passed"} for entry in summary["runnable_evidence"]}
        report = gate.gate_report(contract, summary, passed)
        self.assertEqual(report["overall_status"], "unmet")
        for record in report["gates"]:
            if record["blocked_by"]:
                self.assertEqual(record["status"], "blocked")

    def test_a_fully_evidenced_unblocked_gate_passes_and_a_failed_run_fails(self) -> None:
        contract = copy.deepcopy(self.contract)
        for record in contract["evidence"].values():
            if record["command"] is None:
                record["command"] = ["scripts/dev-x86_64.sh", "stand-in"]
        for entry in contract["gates"]:
            entry["blocked_by"] = []
        summary = self.validate(contract)
        results = {entry: {"status": "passed"} for entry in summary["runnable_evidence"]}
        self.assertEqual(gate.gate_report(contract, summary, results)["overall_status"], "passed")
        results["product:loader-synthetic"] = {"status": "failed"}
        report = gate.gate_report(contract, summary, results)
        self.assertEqual(self.gate_record(report, "m8.dso-loader")["status"], "failed")
        del results["product:loader-synthetic"]
        report = gate.gate_report(contract, summary, results)
        self.assertEqual(self.gate_record(report, "m8.dso-loader")["status"], "blocked")


class M8ProductBindingTests(unittest.TestCase):
    PRODUCTS = {
        "evidence": "product:p", "evidence_line": "p evidence: ",
        "static_sysroot": "static-sysroot", "dynamic_sysroot": "dynamic-sysroot",
    }

    def test_the_products_directory_is_exactly_one_container_path(self) -> None:
        self.assertEqual(gate.product_directory("x\np evidence: /workspace/.work/a\n", "p evidence: "),
                         "/workspace/.work/a")
        self.assertIsNone(gate.product_directory("p evidence: /tmp/a\n", "p evidence: "))
        self.assertIsNone(gate.product_directory("p evidence: /workspace/a\np evidence: /workspace/b\n",
                                                 "p evidence: "))
        self.assertIsNone(gate.product_directory("nothing\n", "p evidence: "))

    def test_placeholders_bind_the_two_sysroots(self) -> None:
        bound = gate.bind_products(["s", "c", "--static-sysroot", "{static_sysroot}", "{dynamic_sysroot}"],
                                   self.PRODUCTS, "/workspace/.work/d")
        self.assertEqual(bound[3:], ["/workspace/.work/d/static-sysroot", "/workspace/.work/d/dynamic-sysroot"])

    def test_consumers_fail_without_products_and_run_with_them(self) -> None:
        runnable = {
            "product:p": ["scripts/dev-x86_64.sh", "produce"],
            "product:c": ["scripts/dev-x86_64.sh", "consume", "{dynamic_sysroot}"],
            "product:i": ["scripts/dev-x86_64.sh", "independent"],
        }
        calls: list[list[str]] = []

        def outcome(status, output):
            def record(command, **_kwargs):
                calls.append(list(command))
                produced = command[1] == "produce"
                return {"status": status if produced else 0, "stdout": output if produced else "", "stderr": ""}
            return record

        with tempfile.TemporaryDirectory(dir=ROOT / ".work") as directory:
            with mock.patch.object(harness, "command_record", outcome(1, "")):
                results = gate.run_evidence(runnable, self.PRODUCTS, list(runnable), Path(directory))
            self.assertEqual({key: value["status"] for key, value in results.items()},
                             {"product:p": "failed", "product:c": "failed", "product:i": "passed"})
            self.assertFalse(any(call[1] == "consume" for call in calls))

            calls.clear()
            with mock.patch.object(harness, "command_record",
                                   outcome(0, "p evidence: /workspace/.work/d\n")):
                # Selecting only the consumer still builds its products first.
                results = gate.run_evidence(runnable, self.PRODUCTS, ["product:c"], Path(directory))
            self.assertEqual(results["product:c"]["status"], "passed")
            self.assertEqual([call[1] for call in calls], ["produce", "consume"])
            self.assertEqual(calls[1][2], "/workspace/.work/d/dynamic-sysroot")
            self.assertEqual(set(results), {"product:c"})


class M8NativeAllocatorPolicyReceiptTests(unittest.TestCase):
    def test_source_provenance_products_from_dedicated_reader_are_admitted(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT / ".work/x86_64/tmp",
                                         prefix="owned-native-allocator-policy.") as directory:
            work = Path(directory)
            relative = work.relative_to(ROOT)
            receipt_path = work / "receipt.json"
            receipt_path.write_text(json.dumps({"work": relative.as_posix()}))
            static = work / "static-sysroot"
            dynamic = work / "dynamic-sysroot"
            paths = {
                "static-manifest": static / "share/crabc/manifest.json",
                "static-libc-provenance": static / "share/crabc/libc-static.provenance.json",
                "static-libc-archive": static / "usr/lib/libc.a",
                "static-driver": static / "bin/crabc-cc",
                "static-crt1": static / "usr/lib/crt1.o",
                "static-rcrt1": static / "usr/lib/rcrt1.o",
                "static-crti": static / "usr/lib/crti.o",
                "static-crtn": static / "usr/lib/crtn.o",
                "static-builtins": static / "usr/lib/libcrabc-builtins.a",
                "dynamic-manifest": dynamic / "share/crabc/manifest.json",
                "dynamic-product-state": dynamic / "share/crabc/dynamic-product-state.json",
                "dynamic-libc-provenance": dynamic / "share/crabc/libc-shared.provenance.json",
                "dynamic-libc": dynamic / "usr/lib/libc.so",
                "dynamic-loader": dynamic / "lib/ld-crabc-x86_64.so.1",
                "dynamic-driver": dynamic / "bin/crabc-cc-dynamic",
                "dynamic-crt1": dynamic / "usr/lib/crt1.o",
                "dynamic-scrt1": dynamic / "usr/lib/Scrt1.o",
                "dynamic-crti": dynamic / "usr/lib/crti.o",
                "dynamic-crtn": dynamic / "usr/lib/crtn.o",
                "dynamic-attach": dynamic / "usr/lib/crabc-dynamic-attach.o",
                "dynamic-builtins": dynamic / "usr/lib/libcrabc-builtins.a",
            }
            source = "a" * 64
            values = {
                "static-manifest": {"allocator_backend": "native-shadow"},
                "dynamic-libc-provenance": {"allocator_backend": "native-shadow"},
                "dynamic-product-state": {"allocator_backend": "native-shadow", "source_sha256": source},
            }
            products = {}
            for name, path in paths.items():
                path.parent.mkdir(parents=True, exist_ok=True)
                data = (json.dumps(values[name]).encode() if name in values else name.encode())
                path.write_bytes(data)
                products[name] = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
            products["source-basic"] = {"sha256": "b" * 64, "size": 1}
            read = gate.native_shadow_receipt.Receipt(
                path=receipt_path, runner=policy_reader.RUNNER,
                source={"revision": "c" * 40, "worktree_sha256": "d" * 64},
                products=products,
                cases=tuple({"id": f"{mode}-{program}", "logs": {}, "status": 0}
                            for program in policy_reader.PROGRAMS for mode in policy_reader.MODES)
                      + ({"id": "runner", "logs": {}, "status": 0},),
                parameters=policy_reader.PARAMETERS,
            )
            output = f"native-allocator-policy evidence: {gate.CONTAINER_ROOT / relative}\n"
            with mock.patch.object(policy_reader, "read_policy_receipt", return_value=read) as dedicated, \
                    mock.patch.object(gate.native_shadow_receipt, "read_receipt", return_value=read), \
                    mock.patch.object(gate.consumer.owned_cleanup, "product_snapshot"), \
                    mock.patch.object(gate.source_seal, "product_source_digest", return_value=source):
                result = gate.read_native_allocator_policy_receipt(
                    [gate.DISPATCHER, policy_reader.RUNNER], output)
                paths["static-rcrt1"].write_bytes(b"swapped static PIE startup object")
                with self.assertRaisesRegex(harness.HarnessError, "original product changed: static-rcrt1"):
                    gate.read_native_allocator_policy_receipt(
                        [gate.DISPATCHER, policy_reader.RUNNER], output)
            self.assertEqual(dedicated.call_args_list, [mock.call(ROOT), mock.call(ROOT)])
            self.assertEqual(result["case_count"], 22)

    def test_successful_products_command_without_its_physical_receipt_fails(self) -> None:
        products = {"evidence": "product:native-allocator-policy",
                    "evidence_line": "native-allocator-policy evidence: ",
                    "static_sysroot": "static-sysroot", "dynamic_sysroot": "dynamic-sysroot"}
        runnable = {"product:native-allocator-policy":
                    ["scripts/dev-x86_64.sh", "owned-native-allocator-policy"]}

        with tempfile.TemporaryDirectory(dir=ROOT / ".work") as directory, \
                tempfile.TemporaryDirectory(dir=ROOT / ".work/x86_64/tmp",
                                            prefix="owned-native-allocator-policy.") as evidence:
            evidence_path = gate.CONTAINER_ROOT / Path(evidence).relative_to(ROOT)

            def command_record(_command, **_kwargs):
                return {"status": 0, "stdout": f"native-allocator-policy evidence: {evidence_path}\n",
                        "stderr": ""}

            with mock.patch.object(harness, "command_record", command_record), \
                    mock.patch.object(policy_reader, "read_policy_receipt",
                                      side_effect=gate.native_shadow_receipt.ReceiptError("no receipt")) as reader:
                result = gate.run_evidence(runnable, products, list(runnable), Path(directory))
        reader.assert_called_once()
        self.assertEqual(result["product:native-allocator-policy"]["status"], "failed")


class M8RustStdReceiptTests(unittest.TestCase):
    def test_native_shadow_receipt_binds_current_source_products_and_retained_bytes(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT / ".work") as directory:
            work = Path(directory)
            output = work / "consumer"
            output.mkdir()
            retained = output / "consumer.log"
            retained.write_bytes(b"rust std passed\n")
            source = "a" * 64

            def container(path: Path) -> str:
                return str(gate.CONTAINER_ROOT / path.relative_to(ROOT))

            static = work / "static-sysroot"
            dynamic = work / "dynamic-sysroot"
            for root in (static, dynamic):
                (root / "share/crabc").mkdir(parents=True)
                (root / "share/crabc/manifest.json").write_text('{"allocator_backend":"native-shadow"}')
                (root / "share/crabc/libc-shared.provenance.json").write_text(
                    '{"allocator_backend":"native-shadow"}')
            state = dynamic / "share/crabc/dynamic-product-state.json"
            state.write_text(json.dumps({"allocator_backend": "native-shadow", "source_sha256": source}))
            command = ["scripts/dev-x86_64.sh", "consumer-rust-std-lto", "run",
                       "--allocator-evidence", "native-shadow",
                       "--development-static-sysroot", container(static),
                       "--development-dynamic-sysroot", container(dynamic),
                       "--output", container(output)]

            def snapshot(root: Path, mode: str):
                return {"root": str(root), "manifest": {"path": str(root / "share/crabc/manifest.json"),
                        "sha256": mode[0] * 64}, "files": {"lib/a": mode[1] * 64}}

            receipt = {
                "schema": "crabc.x86_64-consumer-rust-std-lto/v1", "gate": "consumer.rust-std-lto",
                "source_sha256": source, "passed": True, "qualifying": False,
                "allocator_evidence": "native-shadow", "cohort": None, "unmet_conditions": [],
                "frozen_gates": ["rust-std", "rust-std-dependent", "lto", "lto-native-facade"],
                "gates": {name: {"lanes": {"candidate": {"unmet": []}}} for name in
                          ("rust-std", "rust-std-dependent", "lto", "lto-native-facade")},
                "unwind": {"native-shadow": {"unmet": [], "cross_dso": {
                    "stock-std": {"unmet": []}, "build-std": {"unmet": []}}}},
                "provider_regressions": {"lanes": {name: {"unmet": []} for name in (
                    "metadata_bounds.py", "eh_frame_bounds.py", "dynamic_bounds.py",
                    "indirect_personality_bounds.py", "metadata_target_bounds.py", "frame_bounds.py")}},
                "products": {"native-shadow": {
                    "label": "native-shadow",
                    "static": {"root": container(static), "manifest": {
                        "path": container(static / "share/crabc/manifest.json"), "sha256": "s" * 64},
                        "files": {"lib/a": "t" * 64}},
                    "dynamic": {"root": container(dynamic), "manifest": {
                        "path": container(dynamic / "share/crabc/manifest.json"), "sha256": "d" * 64},
                        "files": {"lib/a": "y" * 64}}}},
                "retained_files": {container(retained): hashlib.sha256(retained.read_bytes()).hexdigest()},
            }
            path = output / "receipt.json"

            def read():
                path.write_text(json.dumps(receipt))
                with mock.patch.object(gate.consumer.owned_cleanup, "product_snapshot", snapshot):
                    return gate.read_native_shadow_receipt(command, source)

            self.assertEqual(read()["source_sha256"], source)
            receipt["source_sha256"] = "b" * 64
            with self.assertRaisesRegex(harness.HarnessError, "source"):
                read()
            receipt["source_sha256"] = source
            retained.write_bytes(b"changed\n")
            with self.assertRaisesRegex(harness.HarnessError, "retained"):
                read()
            retained.write_bytes(b"rust std passed\n")
            receipt["products"]["native-shadow"]["static"]["root"] = container(dynamic)
            with self.assertRaisesRegex(harness.HarnessError, "static product"):
                read()
            receipt["products"]["native-shadow"]["static"]["root"] = container(static)
            state.write_text(json.dumps({"allocator_backend": "native-shadow", "source_sha256": "c" * 64}))
            with self.assertRaisesRegex(harness.HarnessError, "dynamic product source"):
                read()


class M8LuaEvidenceTests(unittest.TestCase):
    def test_private_reader_uses_pinned_image_when_default_tag_drifts(self) -> None:
        state = "/workspace/.work/x86_64/lua-static-source-build-native-shadow/run-image-pin"
        summary = json.dumps({"state_root": state, "report": state + "/report.json",
                              "latest_report": None, "passed": True}) + "\n"
        commands = []

        def command_record(command, **_kwargs):
            commands.append(command)
            return {"status": 1, "stdout": "", "stderr": "reader stopped after image capture"}

        with mock.patch.dict(os.environ, {"CRABC_X86_64_CORE_IMAGE": core_image.CORE_IMAGE_ID}), \
                mock.patch.object(harness, "command_record", command_record):
            with self.assertRaisesRegex(harness.HarnessError, "reader failed"):
                gate.run_lua_receipt_reader("static", summary)
        self.assertEqual(len(commands), 1)
        self.assertIn(core_image.CORE_IMAGE_ID, commands[0])
        self.assertNotIn("crabc-core-evidence:x86_64", commands[0])

    def test_evidence_dispatcher_pins_image_in_child_environment(self) -> None:
        commands = []

        def command_record(command, **kwargs):
            commands.append((command, kwargs.get("env")))
            return {"status": 1, "stdout": "", "stderr": ""}

        products = {"evidence": "product:p", "evidence_line": "p evidence: ",
                    "static_sysroot": "static-sysroot", "dynamic_sysroot": "dynamic-sysroot"}
        with tempfile.TemporaryDirectory(dir=ROOT / ".work") as directory, \
                mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(harness, "command_record", command_record):
            gate.run_evidence({"product:p": ["scripts/dev-x86_64.sh", "produce"]},
                              products, ["product:p"], Path(directory))
        self.assertEqual(len(commands), 1)
        self.assertEqual(commands[0][1]["CRABC_X86_64_CORE_IMAGE"], core_image.CORE_IMAGE_ID)

    def test_mismatched_image_override_is_rejected_before_evidence(self) -> None:
        products = {"evidence": "product:p", "evidence_line": "p evidence: ",
                    "static_sysroot": "static-sysroot", "dynamic_sysroot": "dynamic-sysroot"}
        with tempfile.TemporaryDirectory(dir=ROOT / ".work") as directory, \
                mock.patch.dict(os.environ, {"CRABC_X86_64_CORE_IMAGE": "crabc-core-evidence:x86_64"}), \
                mock.patch.object(harness, "command_record") as command_record:
            with self.assertRaisesRegex(harness.HarnessError, "pinned core image"):
                gate.run_evidence({"product:p": ["scripts/dev-x86_64.sh", "produce"]},
                                  products, ["product:p"], Path(directory))
        command_record.assert_not_called()

    def test_successful_lua_commands_without_private_reports_fail(self) -> None:
        products = {"evidence": "product:p", "evidence_line": "p evidence: ",
                    "static_sysroot": "static-sysroot", "dynamic_sysroot": "dynamic-sysroot"}
        for lane in ("static", "dynamic"):
            for claim in ({"latest_report": None, "passed": True,
                           "report": "/workspace/.work/x86_64/missing/report.json",
                           "state_root": "/workspace/.work/x86_64/missing"},
                          {"latest_report": "/workspace/compat/reports/lua/latest.json", "passed": True,
                           "report": "/workspace/.work/x86_64/missing/report.json",
                           "state_root": "/workspace/.work/x86_64/elsewhere"}):
                with self.subTest(lane=lane, claim=claim), tempfile.TemporaryDirectory(dir=ROOT / ".work") as directory:
                    evidence_id = f"consumer:lua-{lane}"
                    runnable = {
                        "product:p": ["scripts/dev-x86_64.sh", "produce"],
                        evidence_id: ["scripts/dev-x86_64.sh", f"lua-{lane}-source-build",
                                      "--allocator-backend", "native-shadow"],
                    }
                    with mock.patch.object(harness, "command_record", return_value={
                        "status": 0, "stdout": json.dumps(claim) + "\n", "stderr": "",
                    }):
                        result = gate.run_evidence(runnable, products, [evidence_id], Path(directory))
                    self.assertEqual(result[evidence_id]["status"], "failed")


class M8CorpusEvidenceTests(unittest.TestCase):
    def test_private_reader_uses_pinned_image_when_default_tag_drifts(self) -> None:
        root = "/workspace/.work/x86_64/tmp/owned-package-corpus/owned-package-corpus-image-pin"
        output = (f"owned package corpus evidence: {root}\n"
                  "owned x86_64 package corpus: status: pass\n"
                  f"owned x86_64 package corpus: report: {root}/report.json\n")
        command = ["scripts/dev-x86_64.sh", "owned-package-corpus", "--dynamic-sysroot",
                   "/workspace/.work/x86_64/tmp/pinned-dynamic", "--quiet"]
        commands = []

        def command_record(reader, **_kwargs):
            commands.append(reader)
            return {"status": 1, "stdout": "", "stderr": "reader stopped after image capture"}

        with mock.patch.dict(os.environ, {"CRABC_X86_64_CORE_IMAGE": core_image.CORE_IMAGE_ID}), \
                mock.patch.object(harness, "command_record", command_record):
            with self.assertRaisesRegex(harness.HarnessError, "reader failed"):
                gate.run_corpus_receipt_reader(command, output)
        self.assertEqual(len(commands), 1)
        self.assertIn(core_image.CORE_IMAGE_ID, commands[0])
        self.assertNotIn("crabc-core-evidence:x86_64", commands[0])

    def test_successful_corpus_command_without_private_report_fails(self) -> None:
        products = {"evidence": "product:p", "evidence_line": "p evidence: ",
                    "static_sysroot": "static-sysroot", "dynamic_sysroot": "dynamic-sysroot"}
        missing = "/workspace/.work/x86_64/tmp/owned-package-corpus/owned-package-corpus-missing"
        runnable = {
            "product:p": ["scripts/dev-x86_64.sh", "produce"],
            "product:package-corpus": ["scripts/dev-x86_64.sh", "owned-package-corpus",
                                       "--dynamic-sysroot", "{dynamic_sysroot}", "--quiet"],
        }

        def command_record(command, **_kwargs):
            if command[1] == "produce":
                return {"status": 0, "stdout": "p evidence: /workspace/.work/product\n", "stderr": ""}
            return {"status": 0, "stdout": "", "stderr": (
                f"owned package corpus evidence: {missing}\n"
                "owned x86_64 package corpus: status: pass\n"
                f"owned x86_64 package corpus: report: {missing}/report.json\n")}

        with tempfile.TemporaryDirectory(dir=ROOT / ".work") as directory:
            with mock.patch.object(harness, "command_record", command_record):
                results = gate.run_evidence(runnable, products, ["product:package-corpus"], Path(directory))
        self.assertEqual(results["product:package-corpus"]["status"], "failed")


class M8ThreadsForkReceiptTests(unittest.TestCase):
    def test_successful_commands_with_missing_or_tampered_receipts_fail(self) -> None:
        products = {"evidence": "product:p", "evidence_line": "p evidence: ",
                    "static_sysroot": "static-sysroot", "dynamic_sysroot": "dynamic-sysroot"}
        commands = {
            "product:p": ["scripts/dev-x86_64.sh", "produce"],
            "product:native-worker-lifecycle": ["scripts/dev-x86_64.sh", "owned-native-worker-lifecycle"],
            "product:native-allocator-fork": ["scripts/dev-x86_64.sh", "owned-native-allocator-fork",
                                              "--static-sysroot", "{static_sysroot}", "{dynamic_sysroot}"],
            "product:native-allocator-stress": ["scripts/dev-x86_64.sh", "owned-native-allocator-stress"],
        }
        for evidence_id in tuple(commands)[1:]:
            for reason in ("no receipt", "retained product changed"):
                with self.subTest(evidence_id=evidence_id, reason=reason):
                    runner = "owned-" + evidence_id.removeprefix("product:")
                    with tempfile.TemporaryDirectory(dir=ROOT / ".work") as directory, \
                            tempfile.TemporaryDirectory(dir=ROOT / ".work/x86_64/tmp",
                                                        prefix=f"{runner}.") as evidence:
                        evidence_path = gate.CONTAINER_ROOT / Path(evidence).relative_to(ROOT)

                        def command_record(command, **_kwargs):
                            line = ("p evidence: /workspace/.work/product\n" if command[1] == "produce"
                                    else f"{runner.removeprefix('owned-')} evidence: {evidence_path}\n")
                            return {"status": 0, "stdout": line, "stderr": ""}

                        with mock.patch.object(harness, "command_record", command_record), \
                                mock.patch.object(gate.native_shadow_receipt, "read_receipt",
                                                  side_effect=gate.native_shadow_receipt.ReceiptError(reason)) as reader:
                            result = gate.run_evidence(commands, products, [evidence_id], Path(directory))
                        reader.assert_called_once()
                    self.assertEqual(result[evidence_id]["status"], "failed")


class M8AllocatorOverrideReceiptTests(unittest.TestCase):
    def test_successful_override_command_without_physical_receipt_fails(self) -> None:
        products = {"evidence": "product:p", "evidence_line": "p evidence: ",
                    "static_sysroot": "static-sysroot", "dynamic_sysroot": "dynamic-sysroot"}
        runnable = {
            "product:p": ["scripts/dev-x86_64.sh", "produce"],
            "product:allocator-override": ["scripts/dev-x86_64.sh", "owned-allocator-override",
                                           "--static-sysroot", "{static_sysroot}", "{dynamic_sysroot}"],
        }

        def command_record(command, **_kwargs):
            line = ("p evidence: /workspace/.work/product\n" if command[1] == "produce"
                    else "allocator-override evidence: "
                         "/workspace/.work/x86_64/tmp/owned-allocator-override.missing\n")
            return {"status": 0, "stdout": line, "stderr": ""}

        with tempfile.TemporaryDirectory(dir=ROOT / ".work") as directory:
            with mock.patch.object(harness, "command_record", command_record):
                result = gate.run_evidence(runnable, products, ["product:allocator-override"], Path(directory))
        self.assertEqual(result["product:allocator-override"]["status"], "failed")


class M8StartupErrnoReceiptTests(unittest.TestCase):
    def test_successful_startup_command_without_its_physical_receipt_fails(self) -> None:
        products = {"evidence": "product:p", "evidence_line": "p evidence: ",
                    "static_sysroot": "static-sysroot", "dynamic_sysroot": "dynamic-sysroot"}
        runnable = {
            "product:p": ["scripts/dev-x86_64.sh", "produce"],
            "product:mimalloc-startup-errno": ["scripts/dev-x86_64.sh", "owned-mimalloc-startup-errno",
                                              "--static-sysroot", "{static_sysroot}", "{dynamic_sysroot}"],
        }

        def command_record(command, **_kwargs):
            line = ("p evidence: /workspace/.work/product\n" if command[1] == "produce"
                    else "owned mimalloc startup errno evidence: "
                         "/workspace/.work/x86_64/tmp/owned-mimalloc-startup-errno.missing\n")
            return {"status": 0, "stdout": line, "stderr": ""}

        with tempfile.TemporaryDirectory(dir=ROOT / ".work") as directory:
            with mock.patch.object(harness, "command_record", command_record):
                result = gate.run_evidence(runnable, products, ["product:mimalloc-startup-errno"], Path(directory))
        self.assertEqual(result["product:mimalloc-startup-errno"]["status"], "failed")


class M8DsoLoaderReceiptTests(unittest.TestCase):
    def test_validated_dso_receipt_cannot_bind_a_different_supplied_loader(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT / ".work/x86_64/tmp",
                                         prefix="owned-native-allocator-dso.") as evidence, \
                tempfile.TemporaryDirectory(dir=ROOT / ".work", prefix="dso-product.") as product:
            work = Path(evidence)
            dynamic = Path(product)
            receipt_path = work / "receipt.json"
            receipt_path.write_text(json.dumps({"work": work.relative_to(ROOT).as_posix()}))
            records = {}
            for name, relative in dso_reader.PRODUCT_PATHS.items():
                path = dynamic / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                value = name.encode()
                path.write_bytes(value)
                records[name] = {"sha256": hashlib.sha256(value).hexdigest(), "size": len(value)}
            (dynamic / dso_reader.PRODUCT_PATHS["dynamic-loader"]).write_bytes(b"another loader")
            read = gate.native_shadow_receipt.Receipt(
                path=receipt_path, runner=dso_reader.RUNNER,
                source={"revision": "a" * 40, "worktree_sha256": "b" * 64},
                products=records, cases=(), parameters={},
            )
            command = [gate.DISPATCHER, dso_reader.RUNNER,
                       str(gate.CONTAINER_ROOT / dynamic.relative_to(ROOT))]
            output = ("native-allocator-dso evidence: "
                      f"{gate.CONTAINER_ROOT / work.relative_to(ROOT)}\n")
            with mock.patch.object(dso_reader, "read_native_allocator_dso_receipt", return_value=read), \
                    mock.patch.object(gate.consumer.owned_cleanup, "product_snapshot"):
                with self.assertRaisesRegex(harness.HarnessError, "another supplied product: dynamic-loader"):
                    gate.read_dso_loader_receipt("product:native-allocator-dso", command, output)

    def test_successful_commands_without_physical_receipts_fail(self) -> None:
        products = {"evidence": "product:p", "evidence_line": "p evidence: ",
                    "static_sysroot": "static-sysroot", "dynamic_sysroot": "dynamic-sysroot"}
        readers = {
            "product:native-allocator-dso": (dso_reader, "read_native_allocator_dso_receipt",
                                             "native-allocator-dso evidence: ",
                                             "/workspace/.work/x86_64/tmp/owned-native-allocator-dso.missing"),
            "product:loader-synthetic": (synthetic_reader, "read_loader_synthetic_receipt",
                                         "owned synthetic loader evidence: ",
                                         "/workspace/.work/x86_64/owned-loader-synthetic.missing"),
            "product:loader-libc-identity": (identity_reader, "read_identity_receipt",
                                             "owned loader libc identity: PASS (5 cases across PIE and non-PIE); "
                                             "evidence: ",
                                             "/workspace/.work/x86_64/tmp/owned-loader-libc-identity.missing"),
        }
        for evidence_id, (module, method, marker, work) in readers.items():
            with self.subTest(evidence_id=evidence_id):
                runner = "owned-" + evidence_id.removeprefix("product:")
                runnable = {
                    "product:p": ["scripts/dev-x86_64.sh", "produce"],
                    evidence_id: ["scripts/dev-x86_64.sh", runner, "{dynamic_sysroot}"],
                }

                def command_record(command, **_kwargs):
                    output = ("p evidence: /workspace/.work/product\n" if command[1] == "produce"
                              else f"{marker}{work}\n")
                    return {"status": 0, "stdout": output, "stderr": ""}

                with tempfile.TemporaryDirectory(dir=ROOT / ".work") as directory, \
                        mock.patch.object(harness, "command_record", command_record), \
                        mock.patch.object(module, method,
                                          side_effect=gate.native_shadow_receipt.ReceiptError("no receipt")) as reader:
                    result = gate.run_evidence(runnable, products, [evidence_id], Path(directory))
                reader.assert_called_once()
                self.assertEqual(result[evidence_id]["status"], "failed")


if __name__ == "__main__":
    unittest.main()
