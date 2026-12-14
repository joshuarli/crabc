#!/usr/bin/env python3
"""Execution, dependency and receipt boundaries for qualification prefixes."""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import io
import json
import os
import sys
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

TEST_ENVIRONMENT = "linux-x86_64"

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'compat/x86_64'))

def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'compat/x86_64' / filename)
    value = importlib.util.module_from_spec(spec)
    sys.modules[name] = value
    spec.loader.exec_module(value)
    return value

manifest = module('generate_qualification_manifest', 'generate_qualification_manifest.py')
module('source_seal', 'source_seal.py')
runner = module('qualification_prefix_runner', 'run_qualification_manifest.py')

class QualificationPrefixTests(unittest.TestCase):
    def test_loader_gate_replay_requires_and_revalidates_hardened_products(self):
        validator = unittest.mock.Mock()
        family = {"inputs": {"before": {"qualification": {"path": ".work/cohort/qualification.json"}}}}
        gate_module = SimpleNamespace(validate_hardened_products=validator,
                                      _physical_work_file=lambda value, description: Path("/workspace") / value,
                                      _validate_loader_family=unittest.mock.Mock(return_value=family))
        marker = b"x86 qualification gate compat.loader-corpus: PASS\n"
        with patch.object(runner, "gate_conditions_module", return_value=gate_module):
            with self.assertRaises(runner.QualificationRunError):
                runner.validate_hardened_gate_output(b'{"conditions": []}\n' + marker)
            products = {"compatibility": {"manifest": ".work/cohort/installed/share/crabc/manifest.json"}}
            record = {"family": "compat.loader-corpus", "hardened_products": products,
                      "cohort": ".work/cohort/qualification.json", "loader_family_receipt": ".work/loader/receipt.json"}
            output = json.dumps(record).encode() + b"\n" + marker
            runner.validate_hardened_gate_output(output)
            validator.assert_called_once_with(products)
            record["cohort"] = ".work/other/qualification.json"
            with self.assertRaises(runner.QualificationRunError):
                runner.validate_hardened_gate_output(json.dumps(record).encode() + b"\n" + marker)
            record["cohort"] = ".work/cohort/qualification.json"
            validator.side_effect = RuntimeError("changed product")
            with self.assertRaises(runner.QualificationRunError):
                runner.validate_hardened_gate_output(output)

    def test_claim_only_receipt_cannot_declare_a_completed_gate(self):
        document = json.loads(manifest.CONTRACT_PATH.read_text())
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            private_path = root / manifest.PRIVATE_ADMISSION[0][1]
            private_path.parent.mkdir(parents=True)
            private_path.write_bytes((ROOT / manifest.PRIVATE_ADMISSION[0][1]).read_bytes())
            (root / manifest.PRIVATE_ADMISSION[0][2][1]).write_text('pass\n')
            case_runner = root / 'runner.py'
            case_runner.write_text("print('case: PASS')\n")
            gate = document['promotion_chain'][0]
            case = {
                'schema': manifest.CASE_SCHEMA, 'gate': gate['id'], 'target': manifest.TARGET,
                **{key: gate[key] for key in ('oracle', 'provenance', 'purity', 'isolation')},
                'cases': [{'id': 'claimed', 'command': ['python3', 'runner.py'],
                    'runner_sha256': hashlib.sha256(case_runner.read_bytes()).hexdigest(),
                    'expected_stdout_line': 'case: PASS', 'timeout_seconds': 1}],
            }
            case_path = root / 'cases.json'; case_path.write_text(json.dumps(case))
            case_hash = manifest.sha256_file(case_path)
            receipt = {
                'schema': manifest.RECEIPT_SCHEMA, 'gate': gate['id'], 'target': manifest.TARGET,
                'case_manifest_sha256': case_hash, 'case_count': 1, 'outcome': 'passed',
                **{key: gate[key] for key in ('oracle', 'provenance', 'purity', 'isolation')},
            }
            receipt_path = root / 'claims.json'; receipt_path.write_text(json.dumps(receipt))
            gate.update(state='complete', case_manifest={'path': 'cases.json', 'sha256': case_hash},
                receipt={'path': 'claims.json', 'sha256': manifest.sha256_file(receipt_path)})
            contract = root / 'contract.json'; contract.write_text(json.dumps(document))
            with patch.object(manifest, 'ROOT', root), patch.object(manifest, 'CONTRACT_PATH', contract):
                with self.assertRaises(manifest.QualificationManifestError):
                    manifest.validate_contract(document)

    def test_ready_prefix_does_not_require_a_planned_suffix(self):
        rows = [{'id': identifier, 'state': 'ready' if index < 2 else 'planned'}
            for index, identifier in enumerate(manifest.CHAIN)]
        selected = runner.select_promotion_prefix({'promotion_chain': rows}, manifest.CHAIN[1])
        self.assertEqual([row['id'] for row in selected], list(manifest.CHAIN[:2]))

    def test_prefix_cannot_skip_a_planned_dependency(self):
        rows = [{'id': identifier, 'state': 'planned' if index == 1 else 'ready'}
            for index, identifier in enumerate(manifest.CHAIN)]
        with self.assertRaises(runner.QualificationRunError):
            runner.select_promotion_prefix({'promotion_chain': rows}, manifest.CHAIN[2])

    def test_prefix_execution_runs_predecessors_but_not_the_planned_suffix(self):
        report = manifest.load_contract()
        for gate in report['promotion_chain'][2:]:
            gate['state'] = 'planned'
        executed = []

        def passed_case(transaction, order, gate, case):
            executed.append(gate['id'])
            return {'order': order, 'gate': gate['id'], 'id': case['id'], 'outcome': 'passed', 'error': None}

        with tempfile.TemporaryDirectory() as directory:
            receipts = Path(directory)
            with patch.object(runner, 'require_pinned_native_execution') as native, patch.object(
                runner, 'source_identity', return_value={'revision': 'r', 'content_sha256': 'c'}
            ), patch.object(runner, 'execution_inputs', return_value={'inputs': 1}), patch.object(
                runner, 'ensure_physical_receipt_directory', return_value=receipts
            ), patch.object(runner, 'execute_chain_case', side_effect=passed_case):
                path, receipt = runner.run_chain(report, manifest.CHAIN[1])
        native.assert_called_once()
        self.assertEqual(executed, list(manifest.CHAIN[:2]))
        self.assertEqual(receipt['outcome'], 'passed')
        self.assertEqual(receipt['qualified_gates'], list(manifest.CHAIN[:2]))
        self.assertFalse(receipt['complete_chain'])

    def test_full_chain_runs_every_ready_gate_and_stops_at_the_first_failure(self):
        report = manifest.load_contract()
        executed = []

        def case_result(transaction, order, gate, case):
            executed.append(gate['id'])
            outcome = 'failed' if gate['id'] == manifest.CHAIN[3] else 'passed'
            return {'order': order, 'gate': gate['id'], 'id': case['id'], 'outcome': outcome,
                    'error': 'exited 1' if outcome == 'failed' else None}

        with tempfile.TemporaryDirectory() as directory:
            receipts = Path(directory)
            with patch.object(runner, 'require_pinned_native_execution'), patch.object(
                runner, 'source_identity', return_value={'revision': 'r', 'content_sha256': 'c'}
            ), patch.object(runner, 'execution_inputs', return_value={'inputs': 1}), patch.object(
                runner, 'ensure_physical_receipt_directory', return_value=receipts
            ), patch.object(runner, 'execute_chain_case', side_effect=case_result):
                path, receipt = runner.run_chain(report, manifest.CHAIN[-1], profile="full")
                self.assertEqual(json.loads(path.read_text()), receipt)
        self.assertEqual(executed, list(manifest.CHAIN[:4]))
        self.assertEqual(receipt['outcome'], 'failed')
        failed_gate = report['promotion_chain'][3]
        failed_case = manifest.load_json(ROOT / failed_gate['case_manifest'], 'case manifest')['cases'][0]['id']
        self.assertIn(f'{manifest.CHAIN[3]}/{failed_case} did not pass', receipt['error'])
        self.assertEqual(receipt['qualified_gates'], list(manifest.CHAIN[:3]))
        self.assertFalse(receipt['complete_chain'])

    def test_private_admission_is_a_receipted_non_promoting_prefix(self):
        report = manifest.load_contract()
        selected = runner.select_private_admission(report)
        self.assertEqual(selected["id"], "posix-abi-admission")
        self.assertTrue(selected["non_promoting"])
        self.assertNotIn(selected["id"], manifest.CHAIN)

        parser = runner.argument_parser()
        parsed = parser.parse_args(["--private-admission"])
        self.assertTrue(parsed.private_admission)
        self.assertIsNone(parsed.through)

    def test_private_admission_rejects_dirty_source_before_starting_a_child(self):
        report = manifest.load_contract()
        with patch.object(runner, "require_pinned_native_execution"), patch.object(
            runner, "source_identity", side_effect=runner.QualificationRunError("clean committed source")
        ), patch.object(runner.subprocess, "Popen") as popen:
            with self.assertRaisesRegex(runner.QualificationRunError, "clean committed source"):
                runner.run_private_admission(report)
        popen.assert_not_called()

    def test_private_admission_runner_loads_without_an_ambient_import_path(self):
        loaded = runner.private_admission_runner_module()
        self.assertEqual(loaded.EXPECTED_ID, "qualification-posix-abi-admission")

    def test_timeout_cleanup_kills_a_leaf_that_started_its_own_session(self):
        scratch = ROOT / ".work/x86_64/tmp/qualification-timeout-supervisor-tests"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            cases_root = Path(directory) / "cases"
            cases_root.mkdir()
            leaf = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(60)"],
                start_new_session=True,
            )
            record = cases_root / ".active-child-pgid"
            record.write_text(f"{leaf.pid}\n", encoding="ascii")

            class PrivateRunner:
                @staticmethod
                def active_child_record(root):
                    return root / ".active-child-pgid"

            try:
                runner.terminate_active_private_case(PrivateRunner, cases_root)
                self.assertEqual(leaf.wait(timeout=3), -9)
            finally:
                if leaf.poll() is None:
                    leaf.kill()
                    leaf.wait()

    def test_private_subreaper_scope_restores_the_callers_prior_state(self):
        before = runner.child_subreaper_enabled()
        with runner.private_admission_subreaper():
            self.assertTrue(runner.child_subreaper_enabled())
        self.assertEqual(runner.child_subreaper_enabled(), before)

    def test_private_subreaper_scope_restores_state_when_child_accounting_fails(self):
        before = runner.child_subreaper_enabled()
        with patch.object(
            runner,
            "direct_child_processes",
            side_effect=runner.QualificationRunError("synthetic /proc failure"),
        ):
            with self.assertRaisesRegex(runner.QualificationRunError, "synthetic /proc failure"):
                with runner.private_admission_subreaper():
                    self.fail("unreachable")
        self.assertEqual(runner.child_subreaper_enabled(), before)

    def test_completed_runner_cleanup_never_signals_its_reused_pid(self):
        with patch.object(runner, "direct_child_processes", return_value=set()):
            boundary = runner.PrivateAdmissionDescendantBoundary()
        process = unittest.mock.Mock(pid=731, returncode=0)
        boundary.register_private_runner(process)
        with patch.object(runner.os, "killpg") as killpg, patch.object(
            boundary, "kill_process"
        ) as kill, patch.object(boundary, "reap_adopted_descendants") as drain:
            boundary.terminate_and_reap(process)
        killpg.assert_not_called()
        kill.assert_not_called()
        drain.assert_called_once_with()

    def test_timeout_waits_for_runner_death_before_draining_late_child_publication(self):
        with patch.object(runner, "direct_child_processes", return_value=set()):
            boundary = runner.PrivateAdmissionDescendantBoundary()
        process = unittest.mock.Mock(pid=731, returncode=None)
        boundary.register_private_runner(process)
        published = []

        def publish_after_runner_death(*, timeout):
            self.assertEqual(timeout, 3)
            published.append("late-session-leaf")

        def drain_published_child():
            self.assertEqual(published, ["late-session-leaf"])

        process.wait.side_effect = publish_after_runner_death
        with patch.object(runner.os, "killpg"), patch.object(
            boundary, "kill_process"
        ), patch.object(
            boundary, "reap_adopted_descendants", side_effect=drain_published_child
        ) as drain:
            boundary.terminate_and_reap(process)
        process.wait.assert_called_once_with(timeout=3)
        drain.assert_called_once_with()

    def test_kill_wait_expiry_retains_runner_proc_diagnostics(self):
        scratch = ROOT / ".work/x86_64/tmp/qualification-kill-wait-diagnostic-tests"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            receipts = Path(directory) / "qualification-receipts"
            transaction = receipts / "transaction"
            transaction.mkdir(parents=True)
            report = copy.deepcopy(manifest.load_contract())

            class PrivateRunner:
                @staticmethod
                def load_contract():
                    return (SimpleNamespace(timeout_seconds=1),)

                @staticmethod
                def active_child_record(cases_root):
                    return cases_root / ".active-child-pgid"

            process = unittest.mock.Mock(pid=os.getpid(), returncode=None)
            process.communicate.side_effect = (
                subprocess.TimeoutExpired(["fixture"], 1),
                (b"", b""),
            )
            process.wait.side_effect = subprocess.TimeoutExpired(["fixture"], 3)
            source = {"revision": "a" * 40, "content_sha256": "b" * 64}
            with patch.object(runner, "verify_private_admission_runner"), patch.object(
                runner, "require_pinned_native_execution"
            ), patch.object(runner, "source_identity", return_value=source), patch.object(
                runner, "execution_inputs", return_value={"fixture": "inputs"}
            ), patch.object(runner, "transaction_directory", return_value=transaction), patch.object(
                runner, "private_admission_runner_module", return_value=PrivateRunner
            ), patch.object(runner, "ensure_physical_receipt_directory", return_value=receipts), patch.object(
                runner.subprocess, "Popen", return_value=process
            ), patch.object(runner.os, "killpg"), patch.object(
                runner.PrivateAdmissionDescendantBoundary, "kill_process"
            ):
                with self.assertRaisesRegex(runner.QualificationRunError, "prefix timed out"):
                    runner.run_private_admission(report)

            diagnostic = json.loads((transaction / "runner-exit-timeout.json").read_text())
            self.assertEqual(diagnostic["pid"], os.getpid())
            self.assertRegex(diagnostic["process_state"], r"^[A-Z]")
            self.assertNotEqual(diagnostic["wait_channel"], "unavailable")
            self.assertIn("State:", diagnostic["task_status"])

    def test_runner_proc_snapshot_limits_each_read(self):
        scratch = ROOT / ".work/x86_64/tmp/qualification-kill-wait-diagnostic-tests"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            path = Path(directory) / "oversized-status"
            path.write_bytes(b"x" * 1024)
            value, error = runner.PrivateAdmissionDescendantBoundary.read_runner_proc_text(path, 128)
            self.assertEqual(value, "x" * 128)
            self.assertEqual(error, "truncated")

    def test_final_pipe_timeout_drains_again_while_the_subreaper_is_scoped(self):
        with tempfile.TemporaryDirectory() as directory:
            receipts = Path(directory) / "qualification-receipts"
            transaction = receipts / "transaction"
            transaction.mkdir(parents=True)
            report = copy.deepcopy(manifest.load_contract())

            class PrivateRunner:
                @staticmethod
                def load_contract():
                    return (SimpleNamespace(timeout_seconds=1),)

                @staticmethod
                def active_child_record(cases_root):
                    return cases_root / ".active-child-pgid"

            process = unittest.mock.Mock(pid=732, returncode=-9)
            process.communicate.side_effect = (
                subprocess.TimeoutExpired(["fixture"], 1, output=b"first", stderr=b"first"),
                subprocess.TimeoutExpired(["fixture"], 10, output=b"late", stderr=b"late"),
            )
            boundary = unittest.mock.MagicMock()
            scope = unittest.mock.MagicMock()
            scope.__enter__.return_value = boundary
            scope.__exit__.return_value = False
            inputs = {"fixture": "inputs"}
            source = {"revision": "a" * 40, "content_sha256": "b" * 64}
            with patch.object(runner, "verify_private_admission_runner"), patch.object(
                runner, "require_pinned_native_execution"
            ), patch.object(runner, "source_identity", return_value=source), patch.object(
                runner, "execution_inputs", return_value=inputs
            ), patch.object(runner, "transaction_directory", return_value=transaction), patch.object(
                runner, "private_admission_runner_module", return_value=PrivateRunner), patch.object(
                runner, "ensure_physical_receipt_directory", return_value=receipts
            ), patch.object(runner, "private_admission_subreaper", return_value=scope), patch.object(
                runner, "terminate_private_admission_process"
            ), patch.object(runner.subprocess, "Popen", return_value=process):
                with self.assertRaisesRegex(runner.QualificationRunError, "prefix timed out"):
                    runner.run_private_admission(report)
            boundary.reap_adopted_descendants.assert_called_once_with()
            receipt = json.loads((transaction / "receipt.json").read_text(encoding="utf-8"))
            self.assertEqual(receipt["outcome"], "failed")

    def test_receipt_log_cannot_be_transplanted_from_a_sibling_transaction(self):
        with tempfile.TemporaryDirectory() as directory:
            receipts = Path(directory) / "qualification-receipts"
            first = receipts / "first"
            sibling = receipts / "sibling"
            first.mkdir(parents=True)
            sibling.mkdir()
            sibling_log = sibling / "stdout.log"
            sibling_log.write_bytes(b"matching log\n")
            with patch.object(runner, "ensure_physical_receipt_directory", return_value=receipts):
                with self.assertRaisesRegex(runner.QualificationRunError, "transaction"):
                    runner.evidence_path(sibling_log, first)

    def test_receipt_final_symlink_is_rejected_before_resolution(self):
        with tempfile.TemporaryDirectory() as directory:
            receipts = Path(directory) / "qualification-receipts"
            transaction = receipts / "transaction"
            transaction.mkdir(parents=True)
            target = transaction / "target.log"
            target.write_bytes(b"log\n")
            link = transaction / "stdout.log"
            link.symlink_to(target.name)
            with patch.object(runner, "ensure_physical_receipt_directory", return_value=receipts):
                with self.assertRaisesRegex(runner.QualificationRunError, "symlink"):
                    runner.evidence_path(link, transaction)

    def test_mutable_cargo_configuration_is_rejected_before_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            cargo_home = Path(directory)
            (cargo_home / "config.toml").write_text("[build]\nrustflags = ['--cfg=poison']\n")
            with self.assertRaisesRegex(runner.QualificationRunError, "mutable Cargo home"):
                runner.require_unconfigured_cargo_home(cargo_home)

    def test_execution_input_snapshot_rechecks_cargo_configuration(self):
        with patch.object(runner, "require_unconfigured_cargo_home") as cargo_home, patch.object(
            runner, "tool_identity", return_value={"tool": "identity"}
        ), patch.object(runner, "trusted_tool_directories", return_value=[]), patch.object(
            runner, "pinned_rust_toolchain_identity", return_value={}
        ), patch.object(runner, "gcc_builtin_include_identity", return_value={}), patch.object(
            runner, "physical_file_identity", return_value={"file": "identity"}
        ), patch.object(runner, "physical_directory_identity", return_value={"directory": "identity"}):
            runner.execution_inputs()
        cargo_home.assert_called_once_with(Path(manifest.EXECUTION_CONTRACT["cargo_home"]))

    def test_prefix_timeout_reaps_unrecorded_session_escaping_descendants_and_seals_failure(self):
        scratch = ROOT / ".work/x86_64/tmp/qualification-timeout-descendant-tests"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            root = Path(directory)
            receipts = root / "qualification-receipts"
            transaction = receipts / "transaction"
            transaction.mkdir(parents=True)
            fixture = root / "launch_escaping_descendants.py"
            fixture.write_text(
                """import os
import subprocess
import sys
import time
from pathlib import Path

cases = Path(os.environ[\"CRABC_QUALIFICATION_RECEIPT_ROOT\"])
leaf_pid = cases / \"unrecorded-leaf.pid\"
grandchild_pid = cases / \"escaping-grandchild.pid\"
grandchild = subprocess.Popen(
    [sys.executable, \"-c\", \"import time; time.sleep(60)\"],
    start_new_session=True,
)
grandchild_pid.write_text(f\"{grandchild.pid}\\n\", encoding=\"ascii\")
time.sleep(60)
""",
                encoding="utf-8",
            )
            supervisor = root / "launch_unrecorded_leaf.py"
            supervisor.write_text(
                """import os
import subprocess
import sys
import time
from pathlib import Path

cases = Path(os.environ[\"CRABC_QUALIFICATION_RECEIPT_ROOT\"])
fixture = Path(os.environ[\"QUALIFICATION_TIMEOUT_FIXTURE\"])
leaf = subprocess.Popen([sys.executable, str(fixture)], start_new_session=True)
(cases / \"unrecorded-leaf.pid\").write_text(f\"{leaf.pid}\\n\", encoding=\"ascii\")
while not (cases / \"escaping-grandchild.pid\").is_file():
    time.sleep(0.01)
time.sleep(60)
""",
                encoding="utf-8",
            )
            report = copy.deepcopy(manifest.load_contract())
            admission = report["private_admission"][0]
            admission["command"] = [sys.executable, str(supervisor)]
            admission["runner_sha256"] = "test-fixture"

            class PrivateRunner:
                @staticmethod
                def load_contract():
                    return (SimpleNamespace(timeout_seconds=1),)

                @staticmethod
                def active_child_record(cases_root):
                    return cases_root / ".active-child-pgid"

            inputs = {"fixture": "inputs"}
            source = {"revision": "a" * 40, "content_sha256": "b" * 64}
            environment = {"CRABC_QUALIFICATION_RECEIPT_ROOT": "ignored"}
            environment["QUALIFICATION_TIMEOUT_FIXTURE"] = str(fixture)
            started = time.monotonic()
            with patch.object(runner, "verify_private_admission_runner"), patch.object(
                runner, "require_pinned_native_execution"
            ), patch.object(runner, "source_identity", return_value=source), patch.object(
                runner, "execution_inputs", return_value=inputs
            ), patch.object(runner, "transaction_directory", return_value=transaction), patch.object(
                runner, "private_admission_runner_module", return_value=PrivateRunner), patch.object(
                runner, "ensure_physical_receipt_directory", return_value=receipts
            ), patch.object(runner, "controlled_environment", return_value=environment):
                with self.assertRaisesRegex(runner.QualificationRunError, "prefix timed out"):
                    runner.run_private_admission(report)
            self.assertLess(time.monotonic() - started, 5)

            for name in ("unrecorded-leaf.pid", "escaping-grandchild.pid"):
                process_id = int((transaction / "cases" / name).read_text(encoding="ascii"))
                deadline = time.monotonic() + 2
                while True:
                    try:
                        os.kill(process_id, 0)
                    except ProcessLookupError:
                        break
                    if time.monotonic() >= deadline:
                        self.fail(f"timeout left {name} running")
                    time.sleep(0.01)

            receipt = json.loads((transaction / "receipt.json").read_text(encoding="utf-8"))
            self.assertEqual(receipt["outcome"], "failed")
            self.assertIn("prefix timed out", receipt["error"])

    def test_builtin_header_tree_identity_changes_with_header_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            headers = Path(directory) / "include"
            headers.mkdir()
            header = headers / "stdint.h"
            header.write_text("#define WIDTH 32\n")
            before = runner.physical_directory_identity(str(headers), "test headers")
            header.write_text("#define WIDTH 64\n")
            after = runner.physical_directory_identity(str(headers), "test headers")
            self.assertNotEqual(before["sha256"], after["sha256"])

    def test_stdout_only_claim_is_not_a_private_admission_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            receipt = Path(directory) / "receipt.json"
            receipt.write_text(json.dumps({
                "schema": manifest.RECEIPT_SCHEMA,
                "outcome": "passed-non-promoting",
                "stdout": "PASS",
            }))
            with patch.object(runner, "evidence_path", side_effect=lambda path, *unused: path):
                with self.assertRaisesRegex(runner.QualificationRunError, "fields drifted"):
                    runner.validate_private_admission_receipt(receipt)


GATE_FIXTURE = """import os
import sys

gate = sys.argv[1]
if gate in os.environ.get("QUALIFICATION_FIXTURE_FAIL", "").split(","):
    print(f"x86 qualification gate {gate}: UNMET (fixture)")
    raise SystemExit(1)
print(f"x86 qualification gate {gate}: PASS")
"""


class ChainReceiptRoundTripTests(unittest.TestCase):
    """Dispatch a real fixture chain, then reread its physical receipt."""

    def setUp(self):
        scratch = ROOT / '.work/x86_64/tmp/qualification-chain-tests'
        scratch.mkdir(parents=True, exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        for relative in (manifest.PRIVATE_ADMISSION[0][1], manifest.PRIVATE_ADMISSION[0][2][1]):
            destination = self.root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes((ROOT / relative).read_bytes())
        self.gate_runner = self.root / 'compat/x86_64/gate_fixture.py'
        self.gate_runner.write_text(GATE_FIXTURE, encoding='utf-8')
        document = json.loads(manifest.CONTRACT_PATH.read_text(encoding='utf-8'))
        # The fixture contract models the correctness scope whatever profile the
        # checked-in manifest declares; the full scope is selected explicitly.
        document['qualification_profile'] = 'correctness'
        for gate in document['promotion_chain']:
            relative = f"compat/x86_64/qualification-gates/{gate['id']}.json"
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({
                'schema': manifest.CASE_SCHEMA, 'gate': gate['id'], 'target': manifest.TARGET,
                **{key: gate[key] for key in ('oracle', 'provenance', 'purity', 'isolation')},
                'cases': [{'id': 'gate-conditions',
                           'command': ['python3', 'compat/x86_64/gate_fixture.py', gate['id']],
                           'expected_stdout_line': f"x86 qualification gate {gate['id']}: PASS",
                           'timeout_seconds': 30}],
            }), encoding='utf-8')
            gate['case_manifest'] = relative
        self.contract = self.root / 'compat/x86_64/qualification_manifest.json'
        self.contract.write_text(json.dumps(document), encoding='utf-8')
        self.receipts = self.root / '.work/x86_64/qualification-receipts'
        self.receipts.mkdir(parents=True)
        self.source = {'revision': 'a' * 40, 'content_sha256': 'b' * 64}
        self.inputs = {'tools': 'fixture'}
        self.environment = {'PATH': os.environ['PATH'], 'LC_ALL': 'C'}
        for target, name, value in (
            (manifest, 'ROOT', self.root), (manifest, 'CONTRACT_PATH', self.contract),
            (runner, 'ROOT', self.root),
        ):
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        for name, value in (
            ('require_pinned_native_execution', None),
            ('ensure_physical_receipt_directory', self.receipts),
        ):
            patcher = patch.object(runner, name, return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)
        for name, attribute in (('source_identity', 'source'), ('execution_inputs', 'inputs'),
                                ('controlled_environment', 'environment')):
            patcher = patch.object(runner, name, side_effect=lambda attribute=attribute: getattr(self, attribute))
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch.object(runner, 'validate_hardened_gate_output')
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_chain(self, through=manifest.CHAIN[-1]):
        return runner.run_chain(manifest.load_contract(), through, profile="full")

    def test_default_dispatch_executes_the_declared_profile(self):
        declared = manifest.load_contract()['qualification_profile']
        with patch.object(manifest, 'write_or_check'):
            self.assertEqual(runner.main([]), 0)
        paths = list(self.receipts.glob('*/receipt.json'))
        self.assertEqual(len(paths), 1)
        receipt = runner.validate_chain_receipt(paths[0])
        self.assertEqual(receipt['qualification_profile'], declared)
        self.assertEqual(receipt['through'], manifest.active_chain(declared)[-1])
        self.assertTrue(receipt['complete_profile'])
        self.assertEqual(receipt['complete_chain'], declared == 'full')
        self.assertEqual('performance.release' in receipt['qualified_gates'], declared == 'full')

    def test_correctness_executes_functional_cases_and_replays_without_performance(self):
        path, receipt = runner.run_chain(manifest.load_contract(), 'capability.accounting', profile='correctness')
        self.assertEqual(receipt['qualification_profile'], 'correctness')
        self.assertTrue(receipt['complete_profile'])
        self.assertFalse(receipt['complete_chain'])
        self.assertNotIn('performance.release', [case['gate'] for case in receipt['cases']])
        self.assertEqual(receipt['deferred_gate_ids'], ['performance.release'])
        self.assertEqual(runner.validate_chain_receipt(path), receipt)

    def test_loader_receipt_replay_requires_hardened_product_validation(self):
        path, _ = self.run_chain('compat.loader-corpus')
        with patch.object(runner, 'validate_hardened_gate_output',
                          side_effect=runner.QualificationRunError('hardened product changed')) as validate:
            with self.assertRaisesRegex(runner.QualificationRunError, 'hardened product changed'):
                runner.validate_chain_receipt(path)
        validate.assert_called_once()

    def test_owner_json_output_contains_the_validated_receipt(self):
        path, receipt = runner.run_chain(manifest.load_contract(), 'capability.accounting', profile='correctness')
        output = io.StringIO()
        with patch.object(manifest, 'write_or_check'), patch.object(runner.sys, 'stdout', output):
            self.assertEqual(runner.main(['--validate-receipt', str(path), '--json']), 0)
        self.assertEqual(json.loads(output.getvalue()), receipt)

    def test_owner_json_mode_rejects_private_admission_receipts(self):
        path = self.receipts / 'private.json'
        path.write_text('{}', encoding='utf-8')
        with patch.object(manifest, 'write_or_check'), patch.object(
            runner, 'receipt_kind', return_value='private-admission'
        ):
            with self.assertRaisesRegex(runner.QualificationRunError, '--json requires a qualification chain receipt'):
                runner.main(['--validate-receipt', str(path), '--json'])

    def test_receipt_validation_rejects_paired_input_snapshot_mutation(self):
        path, receipt = runner.run_chain(manifest.load_contract(), 'capability.accounting', profile='correctness')
        changed = copy.deepcopy(receipt)
        changed['inputs_before']['tools'] = 'altered pinned tools'
        changed['inputs_after']['tools'] = 'altered pinned tools'
        path.chmod(0o644)
        path.write_text(json.dumps(changed), encoding='utf-8')
        with self.assertRaisesRegex(runner.QualificationRunError, 'tool or runtime inputs drifted'):
            runner.validate_chain_receipt(path)

    def test_performance_admission_uses_only_current_correctness_receipt(self):
        spec = importlib.util.spec_from_file_location(
            'qualification_performance_evidence', ROOT / 'compat/perf/x86_64_evidence.py'
        )
        assert spec is not None and spec.loader is not None
        performance_evidence = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = performance_evidence
        spec.loader.exec_module(performance_evidence)

        correctness_path, correctness = runner.run_chain(
            manifest.load_contract(), 'capability.accounting', profile='correctness'
        )
        modules = {
            'generate_qualification_manifest': manifest,
            'run_qualification_manifest': runner,
        }
        with patch.object(performance_evidence, '_x86_module', side_effect=lambda _root, name: modules[name]):
            with patch.object(
                runner,
                'require_pinned_native_execution',
                side_effect=runner.QualificationRunError('host replay must use the image owner'),
            ), patch.object(
                performance_evidence, '_run_pinned_receipt_validator', return_value=correctness
            ) as pinned_reader:
                admitted = performance_evidence.correctness_admission(self.root)
            pinned_reader.assert_called_once_with(self.root, correctness_path)
            self.assertEqual(admitted['status'], 'available')
            self.assertEqual(admitted['source'], correctness['source_after'])
            self.assertEqual(admitted['qualified_gates'], list(manifest.CHAIN[:-1]))
            self.assertEqual(admitted['receipt']['path'], correctness_path.relative_to(self.root).as_posix())

            runner.run_chain(manifest.load_contract(), 'performance.release', profile='full')
            self.assertEqual(performance_evidence.correctness_admission(self.root), admitted)

            self.source = {'revision': 'c' * 40, 'content_sha256': 'd' * 64}
            stale = performance_evidence.correctness_admission(self.root)
            self.assertEqual(stale['status'], 'unavailable')
            self.assertTrue(any('source is stale' in item for item in stale['unmet']))
            self.source = {'revision': 'a' * 40, 'content_sha256': 'b' * 64}

            changed_inputs = copy.deepcopy(correctness)
            changed_inputs['inputs_before']['tools'] = 'altered pinned tools'
            changed_inputs['inputs_after']['tools'] = 'altered pinned tools'
            correctness_path.chmod(0o644)
            correctness_path.write_text(json.dumps(changed_inputs), encoding='utf-8')
            dispatcher = self.root / 'scripts/dev-x86_64.sh'
            dispatcher.parent.mkdir(parents=True, exist_ok=True)
            dispatcher.write_bytes((ROOT / 'scripts/dev-x86_64.sh').read_bytes())
            dispatcher.chmod(0o755)
            process = SimpleNamespace(
                pid=4821,
                returncode=1,
                communicate=lambda *, timeout: (
                    b'', b'qualification chain receipt tool or runtime inputs drifted'
                ),
            )
            with patch.object(
                runner,
                'require_pinned_native_execution',
                side_effect=runner.QualificationRunError('host replay must use the image owner'),
            ), patch.object(
                performance_evidence.subprocess, 'Popen', return_value=process
            ) as pinned_reader:
                rejected_inputs = performance_evidence.correctness_admission(self.root)
            self.assertEqual(
                pinned_reader.call_args.args[0],
                [
                    str(self.root / 'scripts/dev-x86_64.sh'), 'qualification-manifest',
                    '--validate-receipt', str(correctness_path), '--json',
                ],
            )
            self.assertEqual(rejected_inputs['status'], 'unavailable')
            self.assertTrue(any('pinned qualification receipt reader refused' in item
                                for item in rejected_inputs['unmet']))

    def test_correctness_failure_cannot_complete_profile(self):
        self.environment['QUALIFICATION_FIXTURE_FAIL'] = 'capability.accounting'
        path, receipt = runner.run_chain(manifest.load_contract(), 'capability.accounting', profile='correctness')
        self.assertEqual(receipt['outcome'], 'failed')
        self.assertFalse(receipt['complete_profile'])
        self.assertNotIn('performance.release', receipt['qualified_gates'])
        self.assertEqual(runner.validate_chain_receipt(path), receipt)

    def test_full_profile_still_executes_and_requires_performance(self):
        self.environment['QUALIFICATION_FIXTURE_FAIL'] = 'performance.release'
        path, receipt = runner.run_chain(manifest.load_contract(), 'performance.release', profile='full')
        self.assertEqual(receipt['qualification_profile'], 'full')
        self.assertEqual(receipt['cases'][-1]['gate'], 'performance.release')
        self.assertFalse(receipt['complete_profile'])
        self.assertFalse(receipt['complete_chain'])
        self.assertEqual(runner.validate_chain_receipt(path), receipt)

    def test_correctness_cannot_select_deferred_performance_or_forge_scope(self):
        report = manifest.load_contract()
        with self.assertRaisesRegex(runner.QualificationRunError, 'outside correctness'):
            runner.run_chain(report, 'performance.release', profile='correctness')
        path, receipt = runner.run_chain(report, 'capability.accounting', profile='correctness')
        receipt['deferred_gate_ids'] = []
        path.chmod(0o644)
        path.write_text(json.dumps(receipt))
        with self.assertRaisesRegex(runner.QualificationRunError, 'profile scope drifted'):
            runner.validate_chain_receipt(path)

    def test_legacy_full_receipt_still_requires_all_eight_for_complete_chain(self):
        path, receipt = self.run_chain()
        for field in runner.PROFILE_RECEIPT_FIELDS:
            receipt.pop(field)
        path.chmod(0o644)
        path.write_text(json.dumps(receipt))
        self.assertTrue(runner.validate_chain_receipt(path)['complete_chain'])
        path, receipt = runner.run_chain(manifest.load_contract(), 'capability.accounting')
        for field in runner.PROFILE_RECEIPT_FIELDS:
            receipt.pop(field)
        receipt['complete_chain'] = True
        path.chmod(0o644)
        path.write_text(json.dumps(receipt))
        with self.assertRaisesRegex(runner.QualificationRunError, 'completion flag drifted'):
            runner.validate_chain_receipt(path)

    def test_passing_chain_receipt_is_reread_from_physical_logs(self):
        path, receipt = self.run_chain()
        self.assertEqual(receipt['outcome'], 'passed')
        self.assertTrue(receipt['complete_chain'])
        self.assertEqual(receipt['qualified_gates'], list(manifest.CHAIN))
        self.assertEqual([case['gate'] for case in receipt['cases']], list(manifest.CHAIN))
        self.assertEqual(runner.validate_chain_receipt(path), receipt)
        # The root-owned container transaction stays readable by the host
        # dispatcher that translates --validate-receipt paths.
        self.assertEqual(path.parent.stat().st_mode & 0o777, 0o755)

    def test_failed_gate_seals_an_intact_failure_that_is_never_a_pass(self):
        self.environment['QUALIFICATION_FIXTURE_FAIL'] = manifest.CHAIN[2]
        path, receipt = self.run_chain()
        self.assertEqual(receipt['outcome'], 'failed')
        self.assertEqual(receipt['qualified_gates'], list(manifest.CHAIN[:2]))
        self.assertEqual(len(receipt['cases']), 3)
        self.assertIn('UNMET (fixture)', (path.parent / receipt['cases'][-1]['stdout']['path']).read_text())
        self.assertEqual(runner.validate_chain_receipt(path)['outcome'], 'failed')

        forged = dict(receipt, outcome='passed', error=None)
        path.chmod(0o644)
        path.write_text(json.dumps(forged), encoding='utf-8')
        with self.assertRaisesRegex(runner.QualificationRunError, 'claims a pass'):
            runner.validate_chain_receipt(path)

    def test_changed_log_source_or_runner_rejects_the_receipt(self):
        path, receipt = self.run_chain(manifest.CHAIN[1])
        log = path.parent / receipt['cases'][0]['stdout']['path']
        original = log.read_bytes()
        log.chmod(0o644)
        log.write_bytes(original.replace(b'PASS', b'pass'))
        with self.assertRaisesRegex(runner.QualificationRunError, 'stdout changed'):
            runner.validate_chain_receipt(path)
        log.write_bytes(original)
        self.assertEqual(runner.validate_chain_receipt(path)['outcome'], 'passed')

        self.source = {'revision': 'c' * 40, 'content_sha256': 'd' * 64}
        with self.assertRaisesRegex(runner.QualificationRunError, 'source is stale'):
            runner.validate_chain_receipt(path)
        self.source = {'revision': 'a' * 40, 'content_sha256': 'b' * 64}

        self.gate_runner.write_text(GATE_FIXTURE + '# changed\n', encoding='utf-8')
        with self.assertRaisesRegex(runner.QualificationRunError, 'drifted from its pinned case'):
            runner.validate_chain_receipt(path)

    def test_dispatch_prints_the_failing_gate_conditions_and_exits_nonzero(self):
        self.environment['QUALIFICATION_FIXTURE_FAIL'] = manifest.CHAIN[0]
        stderr = SimpleNamespace(buffer=io.BytesIO(), write=lambda text: stderr.buffer.write(text.encode()))
        with patch.object(manifest, 'write_or_check'), patch.object(runner.sys, 'stderr', stderr):
            self.assertEqual(runner.main([]), 1)
        output = stderr.buffer.getvalue().decode()
        self.assertIn(f'x86 qualification gate {manifest.CHAIN[0]}: UNMET (fixture)', output)
        self.assertIn('x86 qualification chain: FAILED', output)


if __name__ == '__main__':
    unittest.main()
