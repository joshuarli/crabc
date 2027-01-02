"""Promotion remains pending until the bitmap allocator is qualified."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

TEST_ENVIRONMENT = "host"
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'compat/x86_64'))
import campaign_runner as runner
import campaign_promotion_closure as closure
import campaign_report


class PromotionPhaseTests(unittest.TestCase):
    def test_direct_core_partial_readiness_exits_pending_without_pass(self):
        partial = {'qualification_profile': 'full', 'source': {'revision': 'revision'},
                   'qualification_receipt': '/workspace/.work/receipt.json',
                   'functional_readiness': False, 'bitmap_allocator_qualification_pending': True,
                   'public_support': False}
        output, errors = io.StringIO(), io.StringIO()
        with patch.object(closure, 'validate_promotion_closure', return_value=partial), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            self.assertEqual(closure.main(['--qualification-receipt', '.work/receipt.json']), 3)
        self.assertEqual(json.loads(output.getvalue()), partial)
        self.assertIn('pending', errors.getvalue())
        self.assertNotIn('PASS', output.getvalue() + errors.getvalue())

    def test_runner_preserves_pending_result_and_explicit_receipt(self):
        receipt = Path('/workspace/.work/receipt.json')
        gate = {'machine_gate_command': campaign_report.PROMOTION_RUNNER_COMMAND}
        completed = subprocess.CompletedProcess([], 3)
        with patch.object(runner.subprocess, 'run', return_value=completed) as execute, \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(runner.execute_terminal_machine_gate('promotion', gate, receipt), 3)
        execute.assert_called_once_with(
            ['./scripts/dev-x86_64.sh', 'promotion-closure', '--qualification-receipt', str(receipt)],
            cwd=ROOT, check=False)

    def test_runner_rejects_missing_receipt_or_unregistered_command(self):
        gate = {'machine_gate_command': campaign_report.PROMOTION_RUNNER_COMMAND}
        with patch.object(runner.subprocess, 'run') as execute:
            with self.assertRaises(runner.CampaignRunnerError):
                runner.execute_terminal_machine_gate('promotion', gate)
            with self.assertRaises(runner.CampaignRunnerError):
                runner.execute_terminal_machine_gate('promotion', {'machine_gate_command': 'other'}, Path('.work/receipt'))
        execute.assert_not_called()
