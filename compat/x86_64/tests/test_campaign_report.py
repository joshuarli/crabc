#!/usr/bin/env python3
"""Focused contracts for the generated x86-64 campaign report."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path
from unittest import mock

TEST_ENVIRONMENT = "linux-x86_64"


ROOT = Path(__file__).resolve().parents[3]
REPORTER = ROOT / "compat" / "x86_64" / "campaign_report.py"
sys.path.insert(0, str(REPORTER.parent))
import campaign_report as report  # noqa: E402
import owned_dynamic_qualification as qualification
import validate_parity_ledger as ledger


def correctness_inputs() -> list:
    """Validated campaign inputs restated in the correctness scope.

    Mutation tests state their scope explicitly instead of depending on the
    checked-in campaign selection.
    """
    with mock.patch.object(qualification, "load_publication", return_value=None):
        inputs = list(copy.deepcopy(report.load_validated_campaign_inputs()))
    inputs[0]["completion"] = {"qualification_profile": "correctness", "deferred_families": ["performance.release"]}
    document = report.qualification_manifest.load_json(report.qualification_manifest.CONTRACT_PATH, "fixture")
    document["qualification_profile"] = "correctness"
    inputs[5] = report.qualification_manifest.validate_contract(document)
    return inputs


class CampaignReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # Validation is intentionally part of report construction.  Keep the
        # focused tests focused by exercising that real boundary once, then
        # inspect the one generated value in the remaining shape tests.
        with mock.patch.object(qualification, "load_publication", return_value=None):
            cls.value = report.build_report()
        with mock.patch.object(report, "load_validated_campaign_inputs", return_value=correctness_inputs()):
            cls.correctness_value = report.build_report()

    @staticmethod
    def required_families_verified(value: dict, gate: str) -> bool:
        status = {family["id"]: family["status"] for family in value["families"]}
        return all(status[family] == "foundation-verified" for family in value["gates"][gate]["required_families"])

    def test_report_is_derived_from_current_validated_contract(self) -> None:
        value = self.value
        profile = value["campaign"]["qualification_profile"]

        self.assertEqual(value["schema"], report.SCHEMA)
        self.assertEqual(
            value["validation"]["routine_c_abi_matrix_check"]["command"],
            report.MATRIX_CHECK_COMMAND,
        )
        self.assertEqual(
            value["validation"]["qualification_manifest_check"]["command"],
            report.QUALIFICATION_MANIFEST_CHECK_COMMAND,
        )
        self.assertEqual(
            value["validation"]["qualification_manifest_check"]["incomplete_gates"],
            list(report.qualification_manifest.active_chain(profile)),
        )
        self.assertEqual(
            value["validation"]["loader_libc_tls_runtime_v1_check"]["command"],
            report.TLS_RUNTIME_V1_CHECK_COMMAND,
        )
        self.assertEqual(
            value["validation"]["loader_libc_tls_runtime_v1_check"]["status"],
            "implemented-unqualified",
        )
        self.assertFalse(
            value["validation"]["loader_libc_tls_runtime_v1_check"][
                "runtime_v1_published"
            ]
        )
        self.assertEqual(
            len(value["families"]),
            sum(value["state_counts"]["families"].values()),
        )
        static_gate = value["gates"]["static_product"]
        self.assertEqual(static_gate["owner_family"], "sysroot.static-tls")
        self.assertEqual(static_gate["contract_status"], "planned")
        self.assertEqual(
            static_gate["machine_gate_command"], report.STATIC_PRODUCT_RUNNER_COMMAND
        )
        self.assertFalse(static_gate["pass"])
        dynamic_gate = value["gates"]["dynamic_product"]
        self.assertEqual(dynamic_gate["owner_family"], "sysroot.owned-artifact")
        self.assertEqual(dynamic_gate["contract_status"], "planned")
        self.assertTrue(dynamic_gate["machine_gate_defined"])
        self.assertEqual(
            dynamic_gate["machine_gate_command"], report.DYNAMIC_PRODUCT_RUNNER_COMMAND
        )
        self.assertFalse(dynamic_gate["pass"])
        promotion_gate = value["gates"]["promotion"]
        self.assertEqual(promotion_gate["contract_status"], "planned")
        self.assertTrue(promotion_gate["machine_gate_defined"])
        self.assertFalse(promotion_gate["pass"])
        qualification_gate = value["gates"]["qualification"]
        qualification_complete = self.required_families_verified(value, "qualification")
        self.assertEqual(qualification_gate["contract_status"], "foundation-verified")
        self.assertEqual(qualification_gate["state"], "passed" if qualification_complete else "blocked")
        self.assertEqual(
            qualification_gate["manifest"]["ready_gate_count"],
            len(report.qualification_manifest.active_chain(profile)),
        )
        self.assertEqual(
            qualification_gate["machine_gate_command"],
            report.QUALIFICATION_RUNNER_COMMAND,
        )
        self.assertEqual(
            qualification_gate["manifest"]["promotion_chain"],
            list(report.QUALIFICATION_CHAIN),
        )
        self.assertLessEqual(
            set(qualification_gate["manifest"]["incomplete_gates"]),
            set(report.qualification_manifest.active_chain(profile)),
        )
        self.assertEqual(qualification_gate["pass"], qualification_complete)
        self.assertEqual(
            value["validation"]["dynamic_product_contract_check"]["command"],
            report.DYNAMIC_PRODUCT_CONTRACT_CHECK_COMMAND,
        )
        self.assertEqual(
            value["validation"]["dynamic_product_contract_check"]["status"],
            "implemented-unqualified",
        )
        self.assertEqual(
            len(value["capabilities"]),
            sum(value["state_counts"]["capabilities"].values()),
        )
        for family in value["families"]:
            self.assertIn(family["readiness"]["state"], {"complete", "blocked", "ready"})
            self.assertEqual(family["commands"], family["transition"]["commands"])
            self.assertIn("routine_c_abi_matrix", family)
            self.assertIsInstance(family["routine_c_abi_matrix"]["row_ids"], list)
            self.assertEqual(family["transition"]["to"], "foundation-verified")
            self.assertTrue(family["transition"]["commands"])
        posix_runtime = next(
            family for family in value["families"] if family["id"] == "libc.posix-runtime"
        )
        self.assertEqual(
            posix_runtime["routine_c_abi_matrix"]["aggregate_command"],
            "./scripts/dev-x86_64.sh routine-c-abi-matrix libc.posix-runtime",
        )
        self.assertEqual(posix_runtime["status"], "foundation-verified")
        self.assertEqual(posix_runtime["receipts"], {
            "state": "unchecked",
            "declared": [".work/x86_64/feature-complete/out/posix-admission/family-admission.json"],
        })
        self.assertEqual(
            value["next_dependency_ready_transitions"],
            [
                family
                for family in value["families"]
                if family["readiness"]["state"] == "ready"
                and family["id"] not in value["campaign"]["deferred_families"]
            ],
        )

    def test_default_campaign_defers_performance_without_completing_functional_families(self):
        value = self.value
        self.assertEqual(value['campaign']['qualification_profile'], 'correctness')
        self.assertEqual(value['campaign']['deferred_families'], ['performance.release'])
        self.assertFalse(value['campaign']['performance_qualified'])
        self.assertIn('performance.release', [row['id'] for row in value['families']])
        for name in ('promotion', 'qualification'):
            self.assertNotIn('performance.release', value['gates'][name]['required_families'])
            if not self.required_families_verified(value, name):
                self.assertFalse(value['gates'][name]['pass'])
        self.assertNotIn('performance.release', [row['id'] for row in value['next_dependency_ready_transitions']])
        self.assertTrue(value['gates']['promotion']['machine_gate_defined'])

    def test_full_scope_retains_performance_and_functional_failure_stays_blocked(self):
        with mock.patch.object(qualification, 'load_publication', return_value=None):
            inputs = list(copy.deepcopy(report.load_validated_campaign_inputs()))
        inputs[0]['completion'] = {'qualification_profile': 'full', 'deferred_families': []}
        document = report.qualification_manifest.load_json(report.qualification_manifest.CONTRACT_PATH, 'fixture')
        document['qualification_profile'] = 'full'
        inputs[5] = report.qualification_manifest.validate_contract(document)
        with mock.patch.object(report, 'load_validated_campaign_inputs', return_value=inputs):
            value = report.build_report()
        self.assertIn('performance.release', value['gates']['promotion']['required_families'])
        self.assertIn('performance.release', value['gates']['qualification']['required_families'])
        self.assertFalse(value['gates']['qualification']['pass'])
        self.assertFalse(value['campaign']['performance_qualified'])

    def test_deferred_performance_cannot_block_ready_functional_chain_or_hide_failure(self):
        inputs = correctness_inputs()
        for family in inputs[0]['family']:
            if family['id'] != 'performance.release':
                family['status'] = report.COMPLETED_STATUS
                if family['id'] == 'libc.posix-runtime':
                    family['native_evidence'][0]['receipt'] = '.work/x86_64/missing/receipt.json'
        with mock.patch.object(report, 'load_validated_campaign_inputs', return_value=inputs):
            value = report.build_report()
            posix_receipts = next(row for row in value['families'] if row['id'] == 'libc.posix-runtime')['receipts']
            self.assertEqual(posix_receipts, {
                'state': 'unchecked',
                'declared': ['.work/x86_64/missing/receipt.json'],
            })
            self.assertTrue(value['gates']['qualification']['pass'])
            self.assertFalse(value['campaign']['promotion_ready'])
            self.assertTrue(value['gates']['promotion']['machine_gate_defined'])
            next(f for f in inputs[0]['family'] if f['id'] == 'libc.text-math-locale-stdio')['status'] = 'planned'
            blocked = report.build_report()
        self.assertFalse(blocked['gates']['qualification']['pass'])
        self.assertIn('libc.text-math-locale-stdio', blocked['gates']['qualification']['incomplete_families'])
        self.assertNotIn('performance.release', blocked['gates']['qualification']['incomplete_families'])

    def test_promotion_has_terminal_reader_but_missing_receipt_cannot_pass(self):
        with mock.patch.object(qualification, 'load_publication', return_value=None):
            inputs = copy.deepcopy(report.load_validated_campaign_inputs())
        for family in inputs[0]['family']:
            if family['id'] != 'performance.release':
                family['status'] = report.COMPLETED_STATUS
        with mock.patch.object(report, 'load_validated_campaign_inputs', return_value=inputs):
            value = report.build_report()
        self.assertTrue(value['gates']['promotion']['machine_gate_defined'])
        self.assertFalse(value['gates']['promotion']['pass'])
        self.assertFalse(value['campaign']['promotion_ready'])
        self.assertIn('qualification receipt', value['gates']['promotion']['closure_error'])

    def test_physical_terminal_closure_drives_readiness_independently_of_structural_policy(self):
        import test_campaign_promotion_closure as closure_tests

        inputs = correctness_inputs()
        fixture = closure_tests.PromotionClosureTests(methodName='runTest')
        try:
            fixture.setUp()
            inputs[0] = fixture.data
            inputs[1] = fixture.capabilities
            inputs[2]['qualification']['status'] = report.static_product.QUALIFIED_STATUS
            inputs[3]['status'] = 'materialized'
            inputs[3]['qualification_source_sha256'] = fixture.source['content_sha256']
            inputs[6]['status'] = 'verified'
            inputs[6]['runtime_v1_published'] = True
            inputs[6]['qualification_source_sha256'] = fixture.source['content_sha256']
            self.assertFalse(inputs[5]['promotion_ready'])
            receipt = fixture.complete()
            with mock.patch.object(report, 'load_validated_campaign_inputs', return_value=inputs):
                without_receipt = report.build_report()
                self.assertFalse(without_receipt['campaign']['promotion_ready'])
                for public in (False, True):
                    with self.subTest(public_support=public):
                        fixture.data['policy']['public_support'] = public
                        value = report.build_report(receipt)
                        self.assertFalse(value['campaign']['promotion_ready'])
                        self.assertEqual(value['campaign']['public_support'], public)
                        closure = value['gates']['promotion']['closure']
                        self.assertFalse(closure['functional_readiness'])
                        self.assertTrue(closure['bitmap_allocator_qualification_pending'])
                        self.assertIn('native allocator validation', value['gates']['promotion']['closure_error'])
                        self.assertFalse(value['validation']['qualification_manifest_check']['promotion_ready'])
                        self.assertFalse(value['campaign']['performance_qualified'])
                        self.assertNotIn('performance.release', value['gates']['promotion']['required_families'])
                        # Keep the report's positive readiness propagation covered
                        # without claiming the pending physical qualification passed.
                        admitted = {**closure, 'functional_readiness': True,
                                    'bitmap_allocator_qualification_pending': False}
                        with mock.patch.object(closure_tests.closure, 'validate_promotion_closure', return_value=admitted):
                            ready = report.build_report(receipt)
                        self.assertTrue(ready['campaign']['promotion_ready'])
                        self.assertTrue(ready['gates']['promotion']['closure']['functional_readiness'])
                next(row for row in fixture.data['family'] if row['id'] == 'libc.resolver')['status'] = 'planned'
                blocked = report.build_report(receipt)
                self.assertFalse(blocked['campaign']['promotion_ready'])
                self.assertIn('functional prerequisite', blocked['gates']['promotion']['closure_error'])
                next(row for row in fixture.data['family'] if row['id'] == 'libc.resolver')['status'] = report.COMPLETED_STATUS
                fixture.capabilities[0]['contract_state'] = 'selected-private'
                blocked = report.build_report(receipt)
                self.assertFalse(blocked['campaign']['promotion_ready'])
                self.assertIn('capability implementation', blocked['gates']['promotion']['closure_error'])
        finally:
            fixture.doCleanups()

    def test_scope_mismatch_and_forged_active_gate_ids_fail_closed(self):
        inputs = correctness_inputs()
        inputs[5]['qualification_profile'] = 'full'
        with mock.patch.object(report, 'load_validated_campaign_inputs', return_value=inputs):
            with self.assertRaises(report.CampaignReportError):
                report.build_report()
        inputs[5]['qualification_profile'] = 'correctness'
        inputs[5]['active_gate_ids'].append('performance.release')
        with mock.patch.object(report, 'load_validated_campaign_inputs', return_value=inputs):
            with self.assertRaises(report.CampaignReportError):
                report.build_report()

    def test_gate_state_is_derived_from_required_family_states(self) -> None:
        families = {
            "complete": {"id": "complete", "status": "foundation-verified", "native_evidence": [{"command": "complete-command"}]},
            "planned": {"id": "planned", "status": "planned", "native_evidence": [{"command": "planned-command"}]},
        }

        blocked = report.gate_report(
            "fixture", ["complete", "planned"], families, has_machine_gate=True
        )
        self.assertEqual(blocked["state"], "blocked")
        self.assertEqual(blocked["incomplete_families"], ["planned"])
        self.assertEqual(blocked["transition_commands"], [{"family": "planned", "commands": ["planned-command"]}])

        passed = report.gate_report(
            "fixture",
            ["complete"],
            families,
            has_machine_gate=True,
            contract_status="foundation-verified",
        )
        self.assertEqual(passed["state"], "passed")
        self.assertTrue(passed["pass"])
        self.assertEqual(passed["transition_commands"], [])

    def test_verified_resolver_evidence_does_not_promote_a_blocked_planned_family(self) -> None:
        resolver = {
            "id": "libc.resolver",
            "status": "planned",
            "depends_on": ["libc.headers-layouts"],
            "description": "bounded resolver fixture",
            "native_evidence": [
                {
                    "state": "verified",
                    "command": "./scripts/dev-x86_64.sh owned-resolver-network",
                    "scope": "isolated installed and extracted resolver differential",
                }
            ],
        }
        families = {
            "libc.resolver": resolver,
            "libc.headers-layouts": {"id": "libc.headers-layouts", "status": "planned"},
        }

        records, states = ledger.require_evidence(
            resolver["native_evidence"], "family[libc.resolver].native_evidence", resolver["status"]
        )
        self.assertEqual(records, resolver["native_evidence"])
        self.assertEqual(states, {"verified"})
        self.assertEqual(report.readiness(resolver, families), {
            "state": "blocked",
            "blocking_dependencies": ["libc.headers-layouts"],
        })
        self.assertEqual(report.family_obligation(resolver, []), {
            "id": "family-transition:libc.resolver",
            "family": "libc.resolver",
            "description": "bounded resolver fixture",
            "unresolved_capabilities": [],
            "required_evidence": [],
        })

    def test_reviewed_product_does_not_complete_prerequisite_families_or_platform(self):
        with mock.patch.object(qualification, "load_publication", return_value=None):
            inputs = list(copy.deepcopy(report.load_validated_campaign_inputs()))
        inputs[3]["status"] = "materialized"
        inputs[3]["qualification_source_sha256"] = "a" * 64
        inputs[6]["status"] = "verified"
        inputs[6]["runtime_v1_published"] = True
        inputs[6]["qualification_source_sha256"] = "a" * 64
        for family in inputs[0]["family"]:
            if family["id"] == "ldso.dynamic-runtime":
                family["status"] = "planned"
        with mock.patch.object(report, "load_validated_campaign_inputs", return_value=inputs):
            value = report.build_report()
            dynamic = value["gates"]["dynamic_product"]
            self.assertEqual(dynamic["contract_status"], report.COMPLETED_STATUS)
            self.assertFalse(dynamic["pass"])
            self.assertEqual(dynamic["incomplete_families"], ["ldso.dynamic-runtime"])
            self.assertEqual(len(value["families"]), 26)
            self.assertFalse(value["campaign"]["promotion_ready"])
            self.assertFalse(value["campaign"]["public_support"])
            inputs[6]["qualification_source_sha256"] = "b" * 64
            with self.assertRaisesRegex(report.CampaignReportError, "qualification sources differ"):
                report.build_report()

    def test_external_validation_errors_are_wrapped_as_campaign_errors(self) -> None:
        with mock.patch.object(
            report.ledger,
            "validate_ledger",
            side_effect=report.ledger.LedgerError("ledger drift"),
        ):
            with self.assertRaisesRegex(report.CampaignReportError, "ledger drift"):
                report.build_report()

    def test_family_filter_retains_identity_and_only_owned_capabilities(self) -> None:
        value = self.value
        family_id = value["families"][0]["id"]
        selected = report.select_family(value, family_id)

        self.assertEqual(selected["schema"], report.SCHEMA)
        self.assertEqual(selected["family"]["id"], family_id)
        self.assertEqual(selected["campaign"], value["campaign"])
        self.assertTrue(
            all(capability["x86_family"] == family_id for capability in selected["capabilities"])
        )

    def test_cli_rejects_unknown_family(self) -> None:
        with mock.patch.object(report, "build_report", return_value=self.value), mock.patch.object(
            sys, "argv", [str(REPORTER), "--family", "no.such.family"]
        ):
            with self.assertRaisesRegex(
                report.CampaignReportError, "unknown required family"
            ):
                report.main()


if __name__ == "__main__":
    unittest.main()
