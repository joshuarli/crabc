#!/usr/bin/env python3
"""Focused behavior contracts for the x86 campaign aggregate runner."""

from __future__ import annotations

import copy
import importlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]
RUNNER = ROOT / "compat" / "x86_64" / "campaign_runner.py"
sys.path.insert(0, str(RUNNER.parent))
import campaign_report  # noqa: E402
import campaign_runner  # noqa: E402


class CampaignRunnerTests(unittest.TestCase):
    def invoke(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(RUNNER), *arguments],
            cwd=ROOT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )

    def test_static_gate_reports_declared_blockers_without_running_docker(self) -> None:
        completed = self.invoke("static")
        self.assertEqual(completed.returncode, 1, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["gate"], "static_product")
        self.assertIn(payload["state"], {"blocked", "ready"})
        self.assertTrue(payload["machine_gate_defined"])
        self.assertEqual(completed.stderr, "")

        inputs = list(copy.deepcopy(campaign_report.load_validated_campaign_inputs()))
        for family in inputs[0]["family"]:
            if family["id"] == "sysroot.static-tls":
                family["status"] = "planned"
        with mock.patch.object(campaign_report, "load_validated_campaign_inputs", return_value=inputs):
            report = campaign_report.build_report()
        output = io.StringIO()
        with mock.patch.object(campaign_runner.subprocess, "run") as run, redirect_stdout(output):
            self.assertEqual(campaign_runner.execute_gate(report, "static_product"), 1)
        run.assert_not_called()
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["state"], "blocked")
        self.assertEqual(payload["incomplete_families"], ["sysroot.static-tls"])

    def test_qualification_gate_reports_family_blockers_without_running_native_cases(self) -> None:
        inputs = list(copy.deepcopy(campaign_report.load_validated_campaign_inputs()))
        for family in inputs[0]["family"]:
            if family["id"] == "compat.abi-differential":
                family["status"] = "planned"
        with mock.patch.object(campaign_report, "load_validated_campaign_inputs", return_value=inputs):
            report = campaign_report.build_report()
        output = io.StringIO()
        with mock.patch.object(campaign_runner.subprocess, "run") as run, redirect_stdout(output):
            self.assertEqual(campaign_runner.execute_gate(report, "qualification"), 1)
        run.assert_not_called()
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["gate"], "qualification")
        self.assertEqual(payload["state"], "blocked")
        self.assertEqual(payload["incomplete_families"], ["compat.abi-differential"])
        self.assertTrue(payload["machine_gate_defined"])
        # Every active gate names its own unmet conditions.
        self.assertEqual(
            [row["gate"] for row in payload["chain_conditions"]],
            list(campaign_report.qualification_manifest.active_chain(
                campaign_report.qualification_manifest.load_contract()["qualification_profile"])),
        )
        for row in payload["chain_conditions"]:
            self.assertTrue(row["unmet"] or row["native_reads"], row)

    def test_ready_qualification_runs_only_the_pinned_ordered_chain(self) -> None:
        manifest = campaign_report.qualification_manifest.load_contract()
        report = {
            "families": [
                {
                    "id": "complete",
                    "commands": ["./scripts/dev-x86_64.sh owned-loader-synthetic DYNAMIC_SYSROOT"],
                }
            ],
            "gates": {
                "qualification": {
                    "pass": True,
                    "required_families": ["complete"],
                    "machine_gate_command": campaign_report.QUALIFICATION_RUNNER_COMMAND,
                    "manifest": manifest,
                }
            },
        }
        passed = subprocess.CompletedProcess([], 0)
        with mock.patch.object(campaign_runner.subprocess, "run", return_value=passed) as run:
            self.assertEqual(campaign_runner.execute_gate(report, "qualification"), 0)
        self.assertEqual(
            [call.args[0] for call in run.call_args_list],
            [["./scripts/dev-x86_64.sh", "qualification-manifest", "--profile", manifest["qualification_profile"]]],
        )

    def test_qualification_machine_gate_is_closed_to_its_pinned_runner(self) -> None:
        manifest = campaign_report.qualification_manifest.load_contract()
        self.assertEqual(
            campaign_runner.qualification_machine_gate_command(
                {"machine_gate_command": campaign_report.QUALIFICATION_RUNNER_COMMAND, "manifest": manifest}
            ),
            ["./scripts/dev-x86_64.sh", "qualification-manifest", "--profile", manifest["qualification_profile"]],
        )
        with self.assertRaisesRegex(
            campaign_runner.CampaignRunnerError, "pinned qualification runner"
        ):
            campaign_runner.qualification_machine_gate_command(
                {"machine_gate_command": "./scripts/dev-x86_64.sh qualification"}
            )

    def test_terminal_profile_is_explicit_and_forged_scope_never_executes(self):
        scope = campaign_report.qualification_manifest.load_contract()
        scope.update(qualification_profile='full', active_gate_ids=list(campaign_report.QUALIFICATION_CHAIN), deferred_gate_ids=[])
        gate = {'machine_gate_command': campaign_report.QUALIFICATION_RUNNER_COMMAND, 'manifest': scope, 'pass': True}
        self.assertEqual(campaign_runner.qualification_machine_gate_command(gate)[-2:], ['--profile', 'full'])
        scope['deferred_gate_ids'] = ['performance.release']
        with mock.patch.object(campaign_runner.subprocess, 'run') as run:
            with self.assertRaises(campaign_runner.CampaignRunnerError):
                campaign_runner.execute_gate({'gates': {'qualification': gate}}, 'qualification')
            run.assert_not_called()

    def test_promotion_missing_receipt_never_executes_and_explicit_receipt_only_reads(self):
        gate = {'state': 'ready', 'pass': False, 'machine_gate_defined': True,
                'machine_gate_command': campaign_report.PROMOTION_RUNNER_COMMAND}
        value = {'gates': {'promotion': gate}, 'families': []}
        # The builder probes the host architecture when imported; load it
        # before subprocess.run is replaced.
        importlib.import_module('scripts.build_x86_64_owned_sysroot')
        with mock.patch.object(campaign_runner.subprocess, 'run') as run:
            with self.assertRaisesRegex(campaign_runner.CampaignRunnerError, 'explicit qualification receipt'):
                campaign_runner.execute_gate(value, 'promotion')
            run.assert_not_called()
            run.return_value = subprocess.CompletedProcess([], 0)
            receipt = ROOT / '.work/x86_64/qualification-receipts/current/receipt.json'
            self.assertEqual(campaign_runner.execute_gate(value, 'promotion', receipt), 0)
        self.assertEqual(run.call_args.args[0],
                         ['./scripts/dev-x86_64.sh', 'promotion-closure', '--qualification-receipt', str(receipt)])

    def test_dynamic_gate_runs_its_pinned_terminal_product_runner(self) -> None:
        report = {
            "families": [
                {
                    "id": "complete",
                    "commands": ["./scripts/dev-x86_64.sh musl-oracle"],
                }
            ],
            "gates": {
                "dynamic_product": {
                    "pass": True,
                    "required_families": ["complete"],
                    "machine_gate_command": "./scripts/dev-x86_64.sh owned-dynamic-sysroot",
                }
            },
        }
        passed = subprocess.CompletedProcess([], 0)
        with mock.patch.object(campaign_runner.subprocess, "run", return_value=passed) as run:
            self.assertEqual(campaign_runner.execute_gate(report, "dynamic_product"), 0)
        self.assertEqual(
            [call.args[0] for call in run.call_args_list],
            [
                ["./scripts/dev-x86_64.sh", "musl-oracle"],
                ["./scripts/dev-x86_64.sh", "owned-dynamic-sysroot"],
            ],
        )

    def test_product_machine_gates_reject_substituted_terminal_runners(self) -> None:
        with self.assertRaisesRegex(campaign_runner.CampaignRunnerError, "pinned dynamic_product runner"):
            campaign_runner.product_machine_gate_command(
                "dynamic_product", {"machine_gate_command": "./scripts/dev-x86_64.sh musl-oracle"}
            )

    def test_registered_commands_reject_symlinked_executables_and_parents(self) -> None:
        scratch = ROOT / ".work" / "campaign-command-tests"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="command-", dir=scratch) as directory:
            fixture = Path(directory)
            (fixture / "runner.sh").symlink_to(ROOT / "scripts/dev-x86_64.sh")
            (fixture / "scripts").symlink_to(ROOT / "scripts", target_is_directory=True)
            for path in (fixture / "runner.sh", fixture / "scripts/dev-x86_64.sh"):
                with self.subTest(path=path.name):
                    command = "./" + path.relative_to(ROOT).as_posix() + " musl-oracle"
                    with self.assertRaisesRegex(campaign_runner.CampaignRunnerError, "symlink"):
                        campaign_runner.verified_command_tokens(command)
        self.assertEqual(
            campaign_runner.verified_command_tokens("./scripts/dev-x86_64.sh musl-oracle"),
            ["./scripts/dev-x86_64.sh", "musl-oracle"],
        )

    def test_unknown_aggregate_command_is_rejected(self) -> None:
        completed = self.invoke("not-a-campaign-command")
        self.assertEqual(completed.returncode, 2)
        self.assertIn("invalid choice", completed.stderr)


if __name__ == "__main__":
    unittest.main()
