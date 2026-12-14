#!/usr/bin/env python3
"""Focused fail-closed contracts for the x86 qualification manifest surface."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import platform
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

TEST_ENVIRONMENT = "linux-x86_64"


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "compat/x86_64"))
from native_arch import native_arch  # noqa: E402
GENERATOR_PATH = ROOT / "compat" / "x86_64" / "generate_qualification_manifest.py"
RUNNER_PATH = ROOT / "compat" / "x86_64" / "run_qualification_manifest.py"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


qualification = load_module("generate_qualification_manifest", GENERATOR_PATH)
load_module("source_seal", ROOT / "compat" / "x86_64" / "source_seal.py")
runner = load_module("qualification_manifest_runner", RUNNER_PATH)


class QualificationManifestTests(unittest.TestCase):
    def document(self) -> dict[str, object]:
        return json.loads(qualification.CONTRACT_PATH.read_text(encoding="utf-8"))

    def test_host_receipt_directory_maps_the_pinned_checkout_path(self):
        with tempfile.TemporaryDirectory() as directory:
            checkout = Path(directory)
            self.assertEqual(
                qualification.host_receipt_directory(checkout),
                checkout / ".work" / native_arch()["work_name"] / "qualification-receipts",
            )

    def test_profiles_keep_full_roster_and_close_only_selected_readiness(self):
        document = self.document()
        document['qualification_profile'] = 'full'
        full = qualification.validate_contract(document)
        self.assertEqual(full['active_gate_ids'], list(qualification.CHAIN))
        self.assertEqual(full['deferred_gate_ids'], [])
        document['qualification_profile'] = 'correctness'
        correctness = qualification.validate_contract(document)
        self.assertEqual(correctness['promotion_chain'], full['promotion_chain'])
        self.assertEqual(correctness['active_gate_ids'], list(qualification.CHAIN[:-1]))
        self.assertEqual(correctness['deferred_gate_ids'], ['performance.release'])
        self.assertFalse(correctness['promotion_ready'])
        for invalid in ('partial', '', None, []):
            document['qualification_profile'] = invalid
            with self.assertRaises(qualification.QualificationManifestError):
                qualification.validate_contract(document)

    def test_checked_in_contract_declares_every_ordered_gate_executable(self) -> None:
        report = qualification.load_contract()
        self.assertEqual(report["qualification_profile"], "correctness")
        self.assertEqual(report["deferred_gate_ids"], ["performance.release"])
        self.assertEqual(report["execution"], qualification.DECLARED_EXECUTION_CONTRACT)
        self.assertEqual(
            tuple(row["id"] for row in report["promotion_chain"]),
            qualification.CHAIN,
        )
        # Ready means executable and pinned, never completed.
        self.assertEqual(report["ready_gate_count"], len(qualification.active_chain(report["qualification_profile"])))
        self.assertEqual(report["runnable_prefix"], list(qualification.active_chain(report["qualification_profile"])))
        self.assertEqual(report["completed_gate_count"], 0)
        self.assertEqual(report["incomplete_gates"], list(qualification.active_chain(report["qualification_profile"])))
        self.assertFalse(report["promotion_ready"])
        gate_runner = ROOT / "compat/x86_64/run_qualification_gate.py"
        for gate in report["promotion_chain"]:
            with self.subTest(gate=gate["id"]):
                self.assertEqual(gate["state"], "ready")
                if not gate["case_manifest"].startswith("compat/x86_64/qualification-gates/"):
                    # A lane-owned dedicated case (consumer.source-build) is
                    # pinned by the same contract; its content is tested there.
                    continue
                case_manifest = json.loads((ROOT / gate["case_manifest"]).read_text(encoding="utf-8"))
                self.assertEqual(case_manifest["cases"], [{
                    "id": "gate-conditions",
                    "command": ["python3", "compat/x86_64/run_qualification_gate.py", gate["id"]],
                    "expected_stdout_line": f"x86 qualification gate {gate['id']}: PASS",
                    "timeout_seconds": gate["timeout_seconds"],
                }])
        self.assertEqual(report["private_admission"], [
            {
                "id": "posix-abi-admission",
                "case_manifest": "compat/x86_64/qualification_posix_abi.json",
                "command": ["python3", "compat/x86_64/run_qualification_posix_abi.py"],
                "non_promoting": True,
            }
        ])

    def test_runner_requires_pinned_container_inputs_and_passes_contained_tmpdir(self) -> None:
        with patch.dict(
            runner.os.environ,
            {
                "CRABC_WORK_DIR": qualification.EXECUTION_CONTRACT["work_directory"],
                "TMPDIR": qualification.EXECUTION_CONTRACT["temporary_directory"],
                "RUSTUP_HOME": qualification.EXECUTION_CONTRACT["rustup_home"],
                "CARGO_HOME": qualification.EXECUTION_CONTRACT["cargo_home"],
                "PATH": qualification.EXECUTION_CONTRACT["rust_bin_directory"] + ":/usr/bin",
            },
            clear=True,
        ), patch.object(runner.Path, "is_dir", return_value=True), patch.object(
            runner.Path, "is_file", return_value=True
        ):
            runner.require_pinned_native_execution()

        environment = runner.controlled_environment()
        self.assertEqual(
            environment["CRABC_WORK_DIR"],
            qualification.EXECUTION_CONTRACT["work_directory"],
        )
        self.assertEqual(
            environment["TMPDIR"],
            qualification.EXECUTION_CONTRACT["temporary_directory"],
        )
        self.assertEqual(
            environment["RUSTUP_HOME"],
            qualification.EXECUTION_CONTRACT["rustup_home"],
        )
        self.assertEqual(
            environment["CARGO_HOME"],
            qualification.EXECUTION_CONTRACT["cargo_home"],
        )
        self.assertEqual(
            environment["PATH"].split(":")[0],
            qualification.EXECUTION_CONTRACT["rust_bin_directory"],
        )

        with patch.dict(runner.os.environ, {}, clear=True):
            with self.assertRaisesRegex(
                runner.QualificationRunError, "pinned work directory"
            ):
                runner.require_pinned_native_execution()

    def test_runner_rejects_a_symlinked_temporary_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            external = work / "other"
            external.mkdir()
            temporary = work / "tmp"
            temporary.symlink_to(external, target_is_directory=True)
            with patch.dict(qualification.EXECUTION_CONTRACT, {
                "work_directory": str(work),
                "temporary_directory": str(temporary),
                "rust_bin_directory": str(work),
                "rustup_home": str(work),
                "cargo_home": str(work),
            }), patch.dict(runner.os.environ, {
                "CRABC_WORK_DIR": str(work), "TMPDIR": str(temporary),
                "RUSTUP_HOME": str(work), "CARGO_HOME": str(work),
                "PATH": str(work) + ":/usr/bin",
            }, clear=True), patch.object(runner.Path, "is_file", return_value=True):
                with self.assertRaisesRegex(runner.QualificationRunError, "physical"):
                    runner.require_pinned_native_execution()

    def test_real_repository_case_receives_the_dispatcher_temporary_directory(self) -> None:
        runner_path = ROOT / "compat/x86_64/run_libc_resolver_runtime.sh"
        case = {
            "id": "static-resolver-runtime",
            "command": ["bash", "compat/x86_64/run_libc_resolver_runtime.sh"],
            "expected_stdout_line": "x86 static crabc-libc resolver runtime: PASS",
            "timeout_seconds": 1,
        }
        process = Mock()
        process.pid = 2**22 + 1
        process.communicate.return_value = (
            b"x86 static crabc-libc resolver runtime: PASS\n",
            b"",
        )
        process.returncode = 0
        with tempfile.TemporaryDirectory() as directory:
            receipts = Path(directory)
            transaction = receipts / "transaction"
            (transaction / "cases").mkdir(parents=True)
            with patch.object(runner.subprocess, "Popen", return_value=process) as popen, patch.object(
                runner, "ensure_physical_receipt_directory", return_value=receipts
            ):
                record = runner.execute_chain_case(transaction, 1, {"id": "compat.resolver-network"}, case)
            self.assertEqual(record["outcome"], "passed")
            self.assertEqual(
                (transaction / record["stdout"]["path"]).read_bytes(),
                b"x86 static crabc-libc resolver runtime: PASS\n",
            )
        self.assertEqual(
            popen.call_args.kwargs["env"]["TMPDIR"],
            qualification.EXECUTION_CONTRACT["temporary_directory"],
        )
        self.assertEqual(
            popen.call_args.args[0],
            ["bash", "compat/x86_64/run_libc_resolver_runtime.sh"],
        )

    def test_runner_admits_only_the_native_target_machine(self) -> None:
        machines = {"x86_64": ("x86_64", "aarch64"), "aarch64": ("arm64", "x86_64")}
        native, foreign = machines[qualification.TARGET["machine"]]
        with patch.object(runner.platform, "system", return_value="Linux"):
            with patch.object(runner.platform, "machine", return_value=native):
                runner.require_native_linux()
            with patch.object(runner.platform, "machine", return_value=foreign):
                with self.assertRaisesRegex(runner.QualificationRunError, "refuses emulation"):
                    runner.require_native_linux()

    @unittest.skipUnless(
        sys.platform == "linux" and platform.machine() in {"x86_64", "amd64"},
        "the x86 dispatcher refuses non-native hosts before argument validation",
    )
    def test_dispatcher_rejects_malformed_operations_before_starting_a_container(self) -> None:
        for arguments, message in (
            (["--through", "compat.unknown"], "unknown prefix endpoint"),
            (["--status", "extra"], "accepts no arguments"),
            (["--publish", "compat.unknown", "posix-native", "receipt.json"], "unknown gate"),
            (["--publish", "compat.posix-process", "Posix Native", "receipt.json"], "invalid publication"),
            (["--publish", "compat.posix-process", "posix-native", "/etc/passwd"], "below the physical checkout .work"),
        ):
            with self.subTest(arguments=arguments):
                completed = subprocess.run(
                    [str(ROOT / "scripts/dev-x86_64.sh"), "qualification-manifest", *arguments],
                    cwd=ROOT,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
                self.assertEqual(completed.returncode, 2, completed.stderr)
                self.assertIn(message, completed.stderr)
                self.assertNotIn("docker", completed.stderr.lower())

    def test_execution_boundary_drift_is_rejected(self) -> None:
        document = self.document()
        execution = document["execution"]
        assert isinstance(execution, dict)
        execution["temporary_directory"] = "/tmp"
        with self.assertRaisesRegex(
            qualification.QualificationManifestError, "execution boundary drifted"
        ):
            qualification.validate_contract(document)

    def test_private_admission_never_becomes_promotion_evidence(self) -> None:
        document = self.document()
        admission = document["private_admission"]
        assert isinstance(admission, list)
        admission[0]["non_promoting"] = False
        with self.assertRaisesRegex(
            qualification.QualificationManifestError, "explicitly non-promoting"
        ):
            qualification.validate_contract(document)

        document = self.document()
        chain = document["promotion_chain"]
        assert isinstance(chain, list)
        chain[0]["id"] = "posix-abi-admission"
        with self.assertRaisesRegex(
            qualification.QualificationManifestError, "chain order drifted"
        ):
            qualification.validate_contract(document)

    def test_order_target_oracle_purity_isolation_and_timeout_drift_fail_closed(self) -> None:
        mutations = (
            ("order", lambda row: row.__setitem__("id", "compat.posix-process"), "chain order drifted"),
            ("oracle", lambda row: row.__setitem__("oracle", "ambient-glibc"), "contract drifted"),
            ("purity", lambda row: row.__setitem__("purity", "allow-ambient-target-libc"), "contract drifted"),
            ("isolation", lambda row: row.__setitem__("isolation", "host"), "contract drifted"),
            ("timeout", lambda row: row.__setitem__("timeout_seconds", 0), "positive integer"),
        )
        for name, mutate, message in mutations:
            with self.subTest(name=name):
                document = self.document()
                chain = document["promotion_chain"]
                assert isinstance(chain, list)
                mutate(chain[0])
                with self.assertRaisesRegex(qualification.QualificationManifestError, message):
                    qualification.validate_contract(document)


    def test_ready_chain_binds_cases_without_claiming_execution(self) -> None:
        document = self.document()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            private_manifest = root / "compat/x86_64/qualification_posix_abi.json"
            private_runner = root / "compat/x86_64/run_qualification_posix_abi.py"
            private_manifest.parent.mkdir(parents=True)
            private_manifest.write_bytes(qualification.CONTRACT_PATH.parent.joinpath("qualification_posix_abi.json").read_bytes())
            private_runner.write_bytes((ROOT / "compat/x86_64/run_qualification_posix_abi.py").read_bytes())
            case_runner = root / "runner.py"
            case_runner.write_text("raise SystemExit(0)\n", encoding="utf-8")
            contract_path = root / "compat/x86_64/qualification_manifest.json"
            contract_path.write_text(json.dumps(document), encoding="utf-8")
            chain = document["promotion_chain"]
            assert isinstance(chain, list)
            for index, gate in enumerate(chain):
                assert isinstance(gate, dict)
                gate["state"] = "ready"
                case_relative = f"compat/x86_64/cases/{index}.json"
                case_path = root / case_relative
                case_path.parent.mkdir(parents=True, exist_ok=True)
                case = {
                    "schema": qualification.CASE_SCHEMA,
                    "gate": gate["id"],
                    "target": qualification.DECLARED_TARGET,
                    "oracle": gate["oracle"],
                    "provenance": gate["provenance"],
                    "purity": gate["purity"],
                    "isolation": gate["isolation"],
                    "cases": [{
                        "id": "owned-case",
                        "command": ["python3", "runner.py"],
                        "expected_stdout_line": "owned case: PASS",
                        "timeout_seconds": gate["timeout_seconds"],
                    }],
                }
                case_path.write_text(json.dumps(case), encoding="utf-8")
                case_hash = hashlib.sha256(case_path.read_bytes()).hexdigest()
                gate["case_manifest"] = case_relative
            with patch.object(qualification, "ROOT", root), patch.object(
                qualification, "CONTRACT_PATH", contract_path
            ):
                report = qualification.validate_contract(document)
                self.assertFalse(report["promotion_ready"])
                self.assertEqual(report["completed_gate_count"], 0)
                self.assertEqual(report["ready_gate_count"], len(qualification.active_chain(document["qualification_profile"])))
                self.assertEqual(report["runnable_prefix"], list(qualification.active_chain(document["qualification_profile"])))

                first_case = root / chain[0]["case_manifest"]
                case = json.loads(first_case.read_text(encoding="utf-8"))
                case["target"] = {**qualification.TARGET, "machine": "aarch64"}
                first_case.write_text(json.dumps(case), encoding="utf-8")
                with self.assertRaisesRegex(qualification.QualificationManifestError, "case manifest target"):
                    qualification.validate_contract(document)


    def test_generated_manifest_is_deterministic_and_checkable(self) -> None:
        report = qualification.load_contract()
        with tempfile.TemporaryDirectory() as directory:
            generated = Path(directory) / "qualification.json"
            qualification.write_or_check(generated, report, check=False)
            qualification.write_or_check(generated, report, check=True)
            generated.write_text("{}\n", encoding="utf-8")
            with self.assertRaisesRegex(qualification.QualificationManifestError, "stale"):
                qualification.write_or_check(generated, report, check=True)

    def test_runner_refuses_planned_chain_without_starting_any_child(self) -> None:
        report = qualification.load_contract()
        report["promotion_chain"][1]["state"] = "planned"
        with patch.object(qualification, "load_contract", return_value=report), patch.object(
            qualification, "write_or_check"
        ), patch.object(runner, "require_native_linux") as native, patch.object(
            runner, "execute_chain_case"
        ) as execute:
            with self.assertRaisesRegex(runner.QualificationRunError, "planned dependencies: compat.posix-process"):
                runner.main([])
        native.assert_not_called()
        execute.assert_not_called()

    def test_runner_refuses_a_stale_generated_projection(self) -> None:
        report = qualification.load_contract()
        with patch.object(qualification, "write_or_check") as check:
            check.side_effect = qualification.QualificationManifestError("generated qualification manifest is stale")
            with self.assertRaisesRegex(qualification.QualificationManifestError, "stale"):
                runner.main(["--check-contract"])
        check.assert_called_once_with(qualification.GENERATED_PATH, report, check=True)

    def test_controlled_environment_strips_ambient_toolchain_and_runtime_overrides(self) -> None:
        overrides = {
            "CC": "poison",
            "LD_PRELOAD": "poison",
            "RUSTFLAGS": "poison",
            "MUSL_ROOT": "poison",
            "PATH": "poison",
            "PYTHONPATH": "poison",
            "PYTHONHOME": "poison",
            "BASH_ENV": "poison",
            "ENV": "poison",
        }
        with patch.dict(runner.os.environ, overrides, clear=False):
            environment = runner.controlled_environment()
        for name in overrides:
            if name != "PATH":
                self.assertNotIn(name, environment)
        self.assertNotEqual(environment["PATH"], "poison")
        self.assertEqual(environment["LC_ALL"], "C")
        self.assertEqual(environment["TZ"], "UTC")


if __name__ == "__main__":
    unittest.main()
