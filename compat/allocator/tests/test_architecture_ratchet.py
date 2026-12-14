#!/usr/bin/env python3
"""Executable contract checks for the native-mimalloc architecture ratchet."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TEST_ENVIRONMENT = "linux-x86_64"


ROOT = Path(__file__).resolve().parents[3]
MANIFEST = ROOT / "compat/allocator/architecture-gate-v3.5.0.json"
SCRIPT = ROOT / "compat/allocator/architecture_ratchet.py"
SPEC = importlib.util.spec_from_file_location("crabc_allocator_architecture_ratchet", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
RATCHET = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = RATCHET
SPEC.loader.exec_module(RATCHET)


class ArchitectureRatchetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        RATCHET.validate_manifest(cls.manifest)
        # Evaluating the whole selected source graph takes tens of seconds;
        # every test that reads the unmodified report shares one evaluation.
        cls.evaluated_report = RATCHET.evaluate(ROOT, MANIFEST, None)

    def current_report(self) -> dict:
        return copy.deepcopy(self.evaluated_report)

    def test_checked_in_report_records_the_current_shadow_subset_as_unmet(self) -> None:
        report = self.current_report()
        self.assertEqual(report["scope"]["current"], "shadow_subset")
        self.assertTrue(report["scope"]["static_analysis_cannot_close_final_gate"])
        self.assertEqual(report["selected_production"]["status"], "static-selection-confirmed")
        # The selected production build is native x86-64; its
        # compiled route reaches no long PageMap lifecycle lease.
        self.assertEqual(
            self.manifest["phase_bc_call_graph"]["cfg_environment"]["key_values"]["target_arch"],
            "x86_64",
        )
        lease = report["phase_bc_selected_production_reachability"]["ratchets"][
            "long_pagemap_mutation_lease"
        ]
        self.assertEqual(lease["reachable_indicator_count"], 0, lease["matches"])
        dispatch = report["caller_identity_first_free_dispatch"]
        # The focused dispatch fixtures own the exact before/after routing
        # assertions. This report test protects the stable schema without
        # promoting a source-routing observation into runtime evidence.
        self.assertIn(
            dispatch["status"],
            {"forbidden", "no_caller_identity_dispatch", "phase_a_bridge", "pointer_dispatch_first"},
        )
        self.assertIsInstance(dispatch["caller_identity_first"], bool)
        self.assertFalse(dispatch["final_acceptance"])
        self.assertEqual(
            dispatch["phase_a_bridge"]["marker"],
            "CRABC-MI-PHASE-A-CALLER-IDENTITY-FREE-BRIDGE",
        )
        self.assertIn("pointer-to-page", dispatch["phase_a_bridge"]["removal_condition"])
        self.assertFalse(dispatch["phase_a_bridge"]["active"])
        self.assertEqual(dispatch["phase_a_bridge"]["marker_matches"], [])
        reallocate_dispatch = report["native_reallocate_pointer_first_dispatch"]
        self.assertEqual(reallocate_dispatch["function"], "native_reallocate")
        self.assertEqual(
            reallocate_dispatch["evidence_kind"],
            "syntactic selected-runtime realloc may-reachability",
        )
        self.assertFalse(reallocate_dispatch["final_acceptance"])
        self.assertIsInstance(reallocate_dispatch["structural_violation"], bool)
        self.assertEqual(
            "native_reallocate caller-current nonlocal refusal" in report["structural_violations"],
            reallocate_dispatch["structural_violation"],
        )
        manifest_metadata = report["selected_production"]["libc_manifest"]
        self.assertTrue(manifest_metadata["feature_declared"])
        self.assertTrue(manifest_metadata["native_engine_dependency_declared"])
        self.assertFalse(manifest_metadata["c_oracle_dependency_declared"])
        self.assertFalse(report["summary"]["final_architecture_passed"])
        self.assertEqual(report["summary"]["gate_status"], "unmet")
        self.assertTrue(report["summary"]["static_analysis_only"])
        self.assertIn("promotion-qualified runtime/artifact evidence", report["summary"]["unmet"])
        ceilings = self.manifest["ratchet_baseline"]["static_signal_ceiling"]
        # No static indicator remains selected. The hot-path PageMap lease
        # metric follows the reachable lease call sites; the ticket-zero
        # scheduler, per-call park/resume, and exited-owner admission
        # scaffolding are test-only and may not return.
        self.assertEqual(report["ratchet"]["regressions"], sorted(report["ratchet"]["regressions"]))
        for name, metric in report["metrics"].items():
            self.assertLessEqual(metric["source_indicator_count"], ceilings[name])
            self.assertEqual(metric["source_indicator_count"], 0, name)
        self.assertEqual(report["forbidden_scaffolding_compiled"]["found"], {})
        self.assertNotIn("forbidden production scaffolding is still selected", report["summary"]["unmet"])
        phase_ef = report["phase_ef_forbidden_scaffolding"]
        self.assertEqual(
            phase_ef["test_only_audits"]["selected_in_production"],
            {},
        )
        self.assertEqual(
            phase_ef["test_only_audits"]["visibility_mismatches"],
            {},
        )
        if phase_ef["production_retains_forbidden_surface"]:
            self.assertEqual(phase_ef["status"], "unmet")
            self.assertFalse(phase_ef["passed_static_absence"])
            self.assertEqual(
                set(phase_ef["production_symbols"]["found"]),
                {
                    "native_post_exit_route_registry",
                    "native_post_exit_free_route_aggregate",
                    "native_post_exit_free_route_sole_mapped_regular",
                },
            )
            self.assertEqual(
                set(phase_ef["semantic_route_or_ledger_scans"]["found"]),
                {
                    "post_exit_registry_exact_free_scan",
                    "post_exit_registry_usable_size_scan",
                    "post_exit_registry_completion_scan",
                    "detached_route_client_ledger_scan",
                    "prepared_owner_exit_client_ledger_scan",
                },
            )
            self.assertEqual(
                set(phase_ef["normal_lifecycle_failure_routes"]["found"]),
                {
                    "aggregate_route_normal_lifecycle_failure",
                    "sole_mapped_regular_route_normal_lifecycle_failure",
                },
            )
            self.assertEqual(
                phase_ef["production_symbols"]["match_counts"],
                RATCHET.PHASE_EF_PRODUCTION_SYMBOL_CEILINGS,
            )
            self.assertEqual(
                phase_ef["semantic_route_or_ledger_scans"]["match_counts"],
                RATCHET.PHASE_EF_SEMANTIC_SCAN_CEILINGS,
            )
            self.assertEqual(
                phase_ef["normal_lifecycle_failure_routes"]["match_counts"],
                RATCHET.PHASE_EF_NORMAL_LIFECYCLE_FAILURE_CEILINGS,
            )
        else:
            self.assertEqual(phase_ef["status"], "static-absence-confirmed")
            self.assertTrue(phase_ef["passed_static_absence"])
            for section in (
                "production_symbols",
                "semantic_route_or_ledger_scans",
                "normal_lifecycle_failure_routes",
            ):
                self.assertEqual(phase_ef[section]["found"], {})
                self.assertEqual(set(phase_ef[section]["match_counts"].values()), {0})
        audit_symbols = set(phase_ef["test_only_audits"]["selected_when_audit_enabled"])
        if phase_ef["production_retains_forbidden_surface"]:
            self.assertEqual(
                audit_symbols,
                {
                    "post_exit_registry_audit_type",
                    "post_exit_registry_audit_query",
                },
            )
        else:
            self.assertTrue(audit_symbols <= RATCHET.PHASE_EF_TEST_AUDIT_RULES)
        self.assertEqual(phase_ef["ratchet"]["regressions"], [])
        if phase_ef["production_retains_forbidden_surface"]:
            self.assertIn(
                "Phase E/F post-exit registry, route, ledger, or lifecycle scaffolding",
                report["summary"]["unmet"],
            )
        else:
            self.assertNotIn(
                "Phase E/F post-exit registry, route, ledger, or lifecycle scaffolding",
                report["summary"]["unmet"],
            )
        stress = report["unmodified_upstream_stress"]
        self.assertEqual(stress["current_max_workers"], 0)
        self.assertFalse(stress["current_large_mode"])
        self.assertEqual(stress["status"], "unmet")
        self.assertIsInstance(stress["reason"], str)
        self.assertTrue(stress["reason"])

        phase_bc = report["phase_bc_selected_production_reachability"]
        self.assertEqual(phase_bc["evidence_kind"], "syntactic selected-source may-reachability")
        self.assertEqual(
            {entry["function"] for entry in phase_bc["entry_points"]},
            {"native_allocate_aligned", "native_free", "native_reallocate", "native_usable_size"},
        )
        self.assertFalse(phase_bc["final_acceptance"])
        self.assertEqual(
            set(phase_bc["ratchets"]),
            set(self.manifest["phase_bc_call_graph"]["ratchets"]),
        )
        for ratchet in phase_bc["ratchets"].values():
            self.assertFalse(ratchet["final_acceptance"])
            self.assertIsInstance(ratchet["reachable_indicator_count"], int)
        for name in self.manifest["ratchet_baseline"][
            "phase_bc_selected_production_reachable_ceiling"
        ]:
            ratchet = phase_bc["ratchets"][name]
            self.assertIsInstance(ratchet["within_ratchet_ceiling"], bool)
            self.assertIsInstance(ratchet["static_final_requirement_met"], bool)
        remote_projection = phase_bc["ratchets"]["page_local_remote_free_projection"]
        self.assertFalse(remote_projection["final_acceptance"])
        self.assertEqual(set(remote_projection["pattern_counts"]), {
            "allow_collect_publication",
            "canonical_block_recovery",
            "live_page_lookup",
        })
        self.assertIsInstance(remote_projection["static_projection_present"], bool)

    def test_comment_only_scaffolding_is_not_treated_as_compiled(self) -> None:
        source = """\
// struct NativeLiveRemoteOwnerRegistry {}
/* struct NativePostExitRouteRegistry {} */
let description = \"struct PreparedOwnerExitClients {}\";
struct CurrentSource {};
"""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_path = root / "runtime.rs"
            source_path.write_text(source, encoding="utf-8")
            self.assertEqual(
                RATCHET.source_matches(root, "runtime.rs", r"\bstruct\s+NativeLiveRemoteOwnerRegistry\b"),
                [],
            )
            self.assertEqual(
                RATCHET.source_matches(root, "runtime.rs", r"\bstruct\s+CurrentSource\b")[0].line,
                4,
            )

    def test_static_absence_cannot_close_the_gate_without_runtime_artifact_evidence(self) -> None:
        report = self.current_report()
        synthetic = copy.deepcopy(report)
        synthetic["forbidden_scaffolding_compiled"]["compiled_from_selected_source"] = False
        synthetic["phase_ef_forbidden_scaffolding"]["production_retains_forbidden_surface"] = False
        synthetic["phase_ef_forbidden_scaffolding"]["test_only_audits"][
            "selected_in_production"
        ] = {}
        synthetic["phase_ef_forbidden_scaffolding"]["test_only_audits"][
            "visibility_mismatches"
        ] = {}
        synthetic["unmodified_upstream_stress"]["status"] = "verified"
        synthetic["caller_identity_first_free_dispatch"]["status"] = "no_caller_identity_dispatch"
        synthetic["native_reallocate_pointer_first_dispatch"]["status"] = "page_map_first"
        synthetic["native_reallocate_pointer_first_dispatch"]["structural_violation"] = True
        self.assertIn("native_reallocate caller-current nonlocal refusal", RATCHET.gate_unmet(synthetic))
        synthetic["native_reallocate_pointer_first_dispatch"]["structural_violation"] = False
        for metric in synthetic["metrics"].values():
            metric["source_indicator_count"] = 0
        for ratchet in synthetic["phase_bc_selected_production_reachability"]["ratchets"].values():
            if ratchet["direction"] == "maximum":
                ratchet["static_final_requirement_met"] = True
            else:
                ratchet["static_projection_present"] = True
        self.assertEqual(
            RATCHET.gate_unmet(synthetic),
            ["promotion-qualified runtime/artifact evidence"],
        )

    def test_phase_a_bridge_requires_its_explicit_removal_condition(self) -> None:
        invalid = copy.deepcopy(self.manifest)
        del invalid["caller_identity_first_free_dispatch"]["phase_a_bridge"]["removal_condition"]
        with self.assertRaisesRegex(RATCHET.RatchetError, "removal_condition"):
            RATCHET.validate_manifest(invalid)

    def test_phase_a_bridge_manifest_requires_a_sole_identity_branch(self) -> None:
        invalid = copy.deepcopy(self.manifest)
        invalid["caller_identity_first_free_dispatch"]["maximum_phase_a_identity_matches"] = 2
        with self.assertRaisesRegex(RATCHET.RatchetError, "sole identity branch"):
            RATCHET.validate_manifest(invalid)

    def test_phase_bc_manifest_does_not_allow_a_nonzero_final_ceiling(self) -> None:
        invalid = copy.deepcopy(self.manifest)
        invalid["phase_bc_call_graph"]["ratchets"]["ledger_owner_registry_scans"][
            "final_required"
        ] = 1
        with self.assertRaisesRegex(RATCHET.RatchetError, "must retain final_required 0"):
            RATCHET.validate_manifest(invalid)

    def test_phase_bc_sources_must_participate_in_runtime_evidence_hashing(self) -> None:
        invalid = copy.deepcopy(self.manifest)
        invalid["selected_production"]["sources"].remove(
            "crabc-mimalloc/src/main_heap_page.rs"
        )
        with self.assertRaisesRegex(RATCHET.RatchetError, "absent from selected source hashing"):
            RATCHET.validate_manifest(invalid)

    def test_phase_ef_manifest_keeps_exact_rules_and_the_honest_current_ceiling(self) -> None:
        invalid = copy.deepcopy(self.manifest)
        del invalid["phase_ef_forbidden_scaffolding"]["production_symbols"]["rules"][
            "native_post_exit_free_route_aggregate"
        ]
        with self.assertRaisesRegex(RATCHET.RatchetError, "production symbol rules are incomplete"):
            RATCHET.validate_manifest(invalid)

        invalid = copy.deepcopy(self.manifest)
        invalid["phase_ef_forbidden_scaffolding"]["ratchet_baseline"][
            "semantic_route_or_ledger_scan_ceiling"
        ]["post_exit_registry_exact_free_scan"] = 0
        with self.assertRaisesRegex(RATCHET.RatchetError, "preserve its current observed ceiling"):
            RATCHET.validate_manifest(invalid)

        invalid = copy.deepcopy(self.manifest)
        invalid["phase_ef_forbidden_scaffolding"]["semantic_route_or_ledger_scans"][
            "rules"
        ]["post_exit_registry_exact_free_scan"]["all_of"][0] = r"\\bany_registry_scan\\b"
        with self.assertRaisesRegex(RATCHET.RatchetError, "semantic route/ledger scan rule"):
            RATCHET.validate_manifest(invalid)

        invalid = copy.deepcopy(self.manifest)
        invalid["phase_bc_call_graph"]["cfg_environment"]["features"][
            "native-runtime-test-audit"
        ] = True
        with self.assertRaisesRegex(RATCHET.RatchetError, "audit feature must be disabled"):
            RATCHET.validate_manifest(invalid)

    def test_phase_a_bridge_marker_must_be_inside_and_before_its_sole_identity_branch(self) -> None:
        policy = copy.deepcopy(self.manifest)
        policy["caller_identity_first_free_dispatch"]["path"] = "runtime.rs"
        marker = policy["caller_identity_first_free_dispatch"]["phase_a_bridge"]["marker"]
        marked_before = f"""\
pub unsafe fn native_free() {{
    // {marker}
    if RUNTIME_PROCESS.is_on_initial_thread() {{}}
}}
"""
        marked_after = f"""\
pub unsafe fn native_free() {{
    if RUNTIME_PROCESS.is_on_initial_thread() {{}}
    // {marker}
}}
"""
        marker_outside_function = f"""\
// {marker}
pub unsafe fn native_free() {{
    if RUNTIME_PROCESS.is_on_initial_thread() {{}}
}}
"""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "runtime.rs"
            source.write_text(marked_before, encoding="utf-8")
            bridge = RATCHET.caller_identity_first_free_dispatch(root, policy)
            self.assertEqual(bridge["status"], "phase_a_bridge")
            self.assertTrue(bridge["phase_a_bridge"]["active"])
            source.write_text(marked_after, encoding="utf-8")
            late_marker = RATCHET.caller_identity_first_free_dispatch(root, policy)
            self.assertEqual(late_marker["status"], "forbidden")
            self.assertTrue(late_marker["phase_a_bridge"]["marker_matches"])
            self.assertEqual(late_marker["phase_a_bridge"]["marker_matches_before_or_at_identity"], [])
            source.write_text(marker_outside_function, encoding="utf-8")
            outside_marker = RATCHET.caller_identity_first_free_dispatch(root, policy)
            self.assertEqual(outside_marker["status"], "forbidden")
            self.assertEqual(outside_marker["phase_a_bridge"]["marker_matches"], [])

    def test_structural_checker_allows_pointer_first_but_rejects_an_extra_identity_branch(self) -> None:
        policy = copy.deepcopy(self.manifest)
        policy["caller_identity_first_free_dispatch"]["path"] = "runtime.rs"
        pointer_first_source = """\
pub unsafe fn native_free() { page_map.lookup_live_allocation(block); if RUNTIME_PROCESS.is_on_initial_thread() {} }
"""
        repeated_identity_source = """\
pub unsafe fn native_free() {
    if RUNTIME_PROCESS.is_on_initial_thread() {}
    if RUNTIME_PROCESS.is_on_initial_thread() {}
}
"""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "runtime.rs"
            source.write_text(pointer_first_source, encoding="utf-8")
            pointer_first = RATCHET.caller_identity_first_free_dispatch(root, policy)
            self.assertEqual(pointer_first["status"], "pointer_dispatch_first")
            self.assertFalse(pointer_first["structural_violation"])
            source.write_text(repeated_identity_source, encoding="utf-8")
            repeated_identity = RATCHET.caller_identity_first_free_dispatch(root, policy)
            self.assertEqual(repeated_identity["status"], "forbidden")
            self.assertTrue(repeated_identity["structural_violation"])

    def test_caller_identity_dispatch_excludes_cfg_test_branch(self) -> None:
        policy = copy.deepcopy(self.manifest)
        policy["caller_identity_first_free_dispatch"]["path"] = "runtime.rs"
        source_text = """\
pub unsafe fn native_free() {
    #[cfg(test)]
    if RUNTIME_PROCESS.is_on_initial_thread() {}
    page_map.lookup_live_allocation(block);
}
"""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "runtime.rs").write_text(source_text, encoding="utf-8")
            dispatch = RATCHET.caller_identity_first_free_dispatch(root, policy)

        self.assertEqual(dispatch["status"], "pointer_dispatch_first")
        self.assertFalse(dispatch["caller_identity_first"])
        self.assertEqual(dispatch["caller_identity_matches"], [])
        self.assertTrue(dispatch["pointer_dispatch_matches"])

    def test_native_reallocate_requires_pagemap_first_source_routing_and_rejects_current_refusal(self) -> None:
        policy = copy.deepcopy(self.manifest)
        policy["selected_production"]["runtime_source"] = "runtime.rs"
        caller_current_refusal = """\
pub unsafe fn native_reallocate(block: NonNull<u8>, new_size: usize) {
    let allocation = match unsafe { native_current_live_allocation_for_direct_pointer_operation(block) } {
        Ok(allocation) => allocation,
        Err(result) => return result,
    };
    native_reallocate_pointer_first_local(allocation, new_size)
}

unsafe fn native_current_live_allocation_for_direct_pointer_operation(
    block: NonNull<u8>,
) -> Result<LiveAllocationPointer, NativePageAllocationResult> {
    let allocation = match unsafe { page_map.lookup_live_allocation(block) } {
        Ok(Some(allocation)) => allocation,
        Ok(None) => return Err(NativePageAllocationResult::Unavailable),
        Err(_) => return Err(NativePageAllocationResult::Retained),
    };
    let Some(current) = current_thread_identity() else {
        return Err(NativePageAllocationResult::Retained);
    };
    if !allocation.is_associated_with(current) {
        return Err(NativePageAllocationResult::Unavailable);
    }
    Ok(allocation)
}

fn native_reallocate_pointer_first_local(
    allocation: LiveAllocationPointer,
    new_size: usize,
) -> NativePageAllocationResult {
    unreachable!()
}
"""
        source_faithful_pointer_route = """\
pub unsafe fn native_reallocate(block: NonNull<u8>, new_size: usize) {
    native_reallocate_from_source_page(block, new_size)
}

unsafe fn native_reallocate_from_source_page(
    block: NonNull<u8>,
    new_size: usize,
) -> NativePageAllocationResult {
    let allocation = match unsafe { page_map.lookup_live_allocation(block) } {
        Ok(Some(allocation)) => allocation,
        Ok(None) => return NativePageAllocationResult::Unavailable,
        Err(_) => return NativePageAllocationResult::Retained,
    };
    let current = current_thread_identity();
    if allocation.is_associated_with(current) {
        return native_reallocate_local_source_page(allocation, new_size);
    }
    native_reallocate_allocate_copy_and_general_free(allocation, new_size)
}
"""
        source_faithful_split_route = """\
pub unsafe fn native_reallocate(block: NonNull<u8>, new_size: usize) {
    let allocation = native_reallocate_lookup_source_page(block);
    native_reallocate_from_source_page(allocation, new_size)
}

unsafe fn native_reallocate_lookup_source_page(block: NonNull<u8>) -> LiveAllocationPointer {
    unsafe { page_map.lookup_live_allocation(block) }
}

fn native_reallocate_from_source_page(
    allocation: LiveAllocationPointer,
    new_size: usize,
) -> NativePageAllocationResult {
    let current = current_thread_identity();
    if allocation.is_associated_with(current) {
        return native_reallocate_local_source_page(allocation, new_size);
    }
    native_reallocate_allocate_copy_and_general_free(allocation, new_size)
}
"""
        caller_current_before_page_map = """\
pub unsafe fn native_reallocate(block: NonNull<u8>, new_size: usize) {
    let allocation = caller_current_allocation_for_reallocate(block);
    let current = current_thread_identity();
    if allocation.is_associated_with(current) {
        return native_reallocate_local_source_page(allocation, new_size);
    }
    let source = unsafe { page_map.lookup_live_allocation(block) };
    native_reallocate_from_source(source, new_size)
}
"""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "runtime.rs"
            source.write_text(caller_current_refusal, encoding="utf-8")
            refused = RATCHET.native_reallocate_pointer_first_dispatch(root, policy)
            self.assertEqual(
                refused["status"], "forbidden_caller_current_nonlocal_refusal"
            )
            self.assertTrue(refused["page_map_first_source_routing"])
            self.assertTrue(refused["caller_current_nonlocal_refusals"])
            self.assertTrue(refused["structural_violation"])

            source.write_text(source_faithful_pointer_route, encoding="utf-8")
            routed = RATCHET.native_reallocate_pointer_first_dispatch(root, policy)
            self.assertEqual(routed["status"], "page_map_first")
            self.assertTrue(routed["page_map_first_source_routing"])
            self.assertFalse(routed["caller_current_nonlocal_refusals"])
            self.assertFalse(routed["structural_violation"])

            source.write_text(source_faithful_split_route, encoding="utf-8")
            split_route = RATCHET.native_reallocate_pointer_first_dispatch(root, policy)
            self.assertEqual(split_route["status"], "page_map_first")
            self.assertTrue(split_route["page_map_first_source_routing"])
            self.assertFalse(split_route["caller_current_nonlocal_refusals"])
            self.assertFalse(split_route["structural_violation"])

            source.write_text(caller_current_before_page_map, encoding="utf-8")
            caller_first = RATCHET.native_reallocate_pointer_first_dispatch(root, policy)
            self.assertEqual(caller_first["status"], "missing_page_map_first_source_routing")
            self.assertFalse(caller_first["page_map_first_source_routing"])
            self.assertTrue(caller_first["structural_violation"])

    def test_native_reallocate_lookup_reachability_is_cycle_safe_and_fail_closed(self) -> None:
        policy = copy.deepcopy(self.manifest)
        policy["selected_production"]["runtime_source"] = "runtime.rs"
        cycle_with_pagemap = """\
pub unsafe fn native_reallocate(block: NonNull<u8>, new_size: usize) {
    native_reallocate_cycle_one(block, new_size)
}

fn native_reallocate_cycle_one(
    block: NonNull<u8>,
    new_size: usize,
) -> NativePageAllocationResult {
    let allocation = native_reallocate_cycle_two(block);
    native_reallocate_from_source_page(allocation, new_size)
}

fn native_reallocate_cycle_two(block: NonNull<u8>) -> LiveAllocationPointer {
    native_reallocate_cycle_one(block, 0);
    unsafe { page_map.lookup_live_allocation(block) }
}

fn native_reallocate_from_source_page(
    allocation: LiveAllocationPointer,
    new_size: usize,
) -> NativePageAllocationResult {
    let current = current_thread_identity();
    if allocation.is_associated_with(current) {
        return native_reallocate_local_source_page(allocation, new_size);
    }
    native_reallocate_allocate_copy_and_general_free(allocation, new_size)
}
"""
        cycle_without_pagemap = cycle_with_pagemap.replace(
            "    unsafe { page_map.lookup_live_allocation(block) }\n",
            "    native_reallocate_cycle_one(block, 0)\n",
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "runtime.rs"
            source.write_text(cycle_with_pagemap, encoding="utf-8")
            with_pagemap = RATCHET.native_reallocate_pointer_first_dispatch(root, policy)
            self.assertEqual(with_pagemap["status"], "page_map_first")
            self.assertTrue(with_pagemap["page_map_first_source_routing"])
            self.assertFalse(with_pagemap["structural_violation"])

            source.write_text(cycle_without_pagemap, encoding="utf-8")
            without_pagemap = RATCHET.native_reallocate_pointer_first_dispatch(root, policy)
            self.assertEqual(
                without_pagemap["status"], "missing_page_map_first_source_routing"
            )
            self.assertFalse(without_pagemap["page_map_first_source_routing"])
            self.assertTrue(without_pagemap["structural_violation"])

    def test_runtime_evidence_requires_selected_artifact_metadata_and_matching_sources(self) -> None:
        report = self.current_report()
        incomplete = {
            "format": 1,
            "schema": RATCHET.RUNTIME_EVIDENCE_SCHEMA,
            "evidence_scope": "production_general",
            "selected_production": {
                "feature": report["selected_production"]["feature"],
                "source_sha256": report["selected_production"]["sources"],
            },
            "metrics": {},
        }
        with tempfile.TemporaryDirectory() as temporary:
            evidence_path = Path(temporary) / "runtime-evidence.json"
            evidence_path.write_text(json.dumps(incomplete), encoding="utf-8")
            with self.assertRaisesRegex(RATCHET.RatchetError, "does not identify a selected artifact"):
                RATCHET.load_runtime_evidence(evidence_path, report["selected_production"])

    def test_runtime_evidence_requires_explicit_phase_bc_observations(self) -> None:
        report = self.current_report()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            artifact = root / "target/libc.so"
            artifact.parent.mkdir(parents=True)
            artifact.write_bytes(b"selected production artifact")
            incomplete = {
                "format": 1,
                "schema": RATCHET.RUNTIME_EVIDENCE_SCHEMA,
                "evidence_scope": "promotion_qualified",
                "selected_production": {
                    "feature": report["selected_production"]["feature"],
                    "source_sha256": report["selected_production"]["sources"],
                },
                "artifact": {
                    "path": "target/libc.so",
                    "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
                },
                "metrics": {
                    name: metric["final_required"] for name, metric in report["metrics"].items()
                },
            }
            evidence_path = root / "runtime-evidence.json"
            evidence_path.write_text(json.dumps(incomplete), encoding="utf-8")
            with self.assertRaisesRegex(RATCHET.RatchetError, "Phase-B/C"):
                RATCHET.load_runtime_evidence(
                    evidence_path,
                    report["selected_production"],
                    self.manifest,
                    root,
                )

    def test_runtime_evidence_requires_exact_final_scope_and_verified_artifact(self) -> None:
        report = self.current_report()
        required_phase_bc = self.manifest["phase_bc_call_graph"]["runtime_evidence_required"]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            artifact = root / "target/libc.so"
            artifact.parent.mkdir(parents=True)
            artifact.write_bytes(b"selected production artifact")
            evidence = {
                "format": 1,
                "schema": RATCHET.RUNTIME_EVIDENCE_SCHEMA,
                "evidence_scope": "production_general",
                "selected_production": {
                    "feature": report["selected_production"]["feature"],
                    "source_sha256": report["selected_production"]["sources"],
                },
                "artifact": {
                    "path": "target/libc.so",
                    "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
                },
                "metrics": {
                    name: metric["final_required"] for name, metric in report["metrics"].items()
                },
                "phase_bc": required_phase_bc,
            }
            evidence_path = root / "runtime-evidence.json"
            evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
            with self.assertRaisesRegex(RATCHET.RatchetError, "exact final scope"):
                RATCHET.load_runtime_evidence(
                    evidence_path, report["selected_production"], self.manifest, root
                )

            evidence["evidence_scope"] = "promotion_qualified"
            evidence["artifact"]["sha256"] = "0" * 64
            evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
            with self.assertRaisesRegex(RATCHET.RatchetError, "artifact SHA-256 mismatch"):
                RATCHET.load_runtime_evidence(
                    evidence_path, report["selected_production"], self.manifest, root
                )

            artifact.unlink()
            evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
            with self.assertRaisesRegex(RATCHET.RatchetError, "artifact is absent"):
                RATCHET.load_runtime_evidence(
                    evidence_path, report["selected_production"], self.manifest, root
                )

    def test_runtime_performance_claims_fail_closed_without_benchmark_samples(self) -> None:
        report = self.current_report()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            artifact = root / "target/libc.so"
            artifact.parent.mkdir(parents=True)
            artifact.write_bytes(b"selected production artifact")
            evidence = {
                "format": 1,
                "schema": RATCHET.RUNTIME_EVIDENCE_SCHEMA,
                "evidence_scope": "promotion_qualified",
                "selected_production": {
                    "feature": report["selected_production"]["feature"],
                    "source_sha256": report["selected_production"]["sources"],
                },
                "artifact": {
                    "path": "target/libc.so",
                    "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
                },
                "metrics": {
                    name: metric["final_required"] for name, metric in report["metrics"].items()
                },
                "phase_bc": self.manifest["phase_bc_call_graph"]["runtime_evidence_required"],
            }
            evidence_path = root / "runtime-evidence.json"
            evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
            with self.assertRaisesRegex(RATCHET.RatchetError, "promotion benchmark report"):
                RATCHET.load_runtime_evidence(
                    evidence_path, report["selected_production"], self.manifest, root
                )
        synthetic = copy.deepcopy(report)
        synthetic["runtime_artifact_evidence"] = {
            "present": True,
            "evidence": evidence,
            "required_phase_bc": self.manifest["phase_bc_call_graph"][
                "runtime_evidence_required"
            ],
        }
        unmet = RATCHET.gate_unmet(synthetic)
        for name in RATCHET.PROMOTION_THROUGHPUT_ROWS:
            self.assertIn(
                f"runtime evidence {name} lacks validated benchmark samples/provenance",
                unmet,
            )
        self.assertIn(
            "runtime evidence metadata_plateau_after_warmup lacks registered raw observations", unmet
        )

    def test_phase_bc_runtime_observation_must_match_the_required_value(self) -> None:
        required = self.manifest["phase_bc_call_graph"]["runtime_evidence_required"]
        observed = copy.deepcopy(required)
        observed["phase_c"]["native_free_pointer_first"] = False
        self.assertEqual(
            RATCHET.phase_bc_evidence_mismatches(observed, required),
            ["phase_bc.phase_c.native_free_pointer_first"],
        )

    def test_phase_bc_call_graph_excludes_unreachable_and_test_only_functions(self) -> None:
        manifest = copy.deepcopy(self.manifest)
        phase_bc = manifest["phase_bc_call_graph"]
        phase_bc["sources"] = ["runtime.rs", "helper.rs"]
        phase_bc["entry_points"] = [
            {"path": "runtime.rs", "function": "native_free", "public": True}
        ]
        for ratchet in phase_bc["ratchets"].values():
            ratchet.pop("entry_points", None)
        phase_bc["ratchets"]["caller_identity_first_native_free"]["entry_points"] = [
            {"path": "runtime.rs", "function": "native_free", "public": True}
        ]
        runtime_source = """\
pub unsafe fn native_free() {
    pointer_projection();
    local_compatibility_bridge();
    #[cfg(feature = "native-runtime-test-audit")]
    feature_test_only_scaffolding();
}

fn pointer_projection() {
    page_map.lookup_live_allocation(block);
    crate::aligned::recover_block_start(client, page_start, block_size);
    crate::single_thread::continue_post_owner_exit_live_allocation_with_process_page_facts(allocation, facts);
}

fn local_compatibility_bridge() {
    helper_path();
}

fn unreachable_scaffolding() {
    RUNTIME_PROCESS.page_owner_state.load(Ordering::Acquire);
    NATIVE_LIVE_REMOTE_OWNER.claim_exact_client(block);
}

#[cfg(test)]
fn test_only_scaffolding() {
    parked.resume(attachment);
    access.into_mutation_lease();
}

#[cfg(feature = "native-runtime-test-audit")]
fn feature_test_only_scaffolding() {
    NATIVE_LIVE_REMOTE_OWNER.claim_exact_client(block);
}
"""
        helper_source = """\
#[cfg(not(test))]
fn helper_path() {
    RUNTIME_PROCESS.page_owner_state.load(Ordering::Acquire);
    parked.resume(attachment);
    engine.suspend();
    page_map.begin_page_lifecycle();
    NATIVE_LIVE_REMOTE_OWNER.claim_current_slot(slot);
    clients.native_client_for_block(block);
}
"""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "runtime.rs").write_text(runtime_source, encoding="utf-8")
            (root / "helper.rs").write_text(helper_source, encoding="utf-8")
            report = RATCHET.phase_bc_selected_production_reachability(root, manifest)

        reachable = {(item["path"], item["function"]) for item in report["reachable_functions"]}
        self.assertEqual(
            reachable,
            {
                ("helper.rs", "helper_path"),
                ("runtime.rs", "local_compatibility_bridge"),
                ("runtime.rs", "native_free"),
                ("runtime.rs", "pointer_projection"),
            },
        )
        self.assertNotIn(("runtime.rs", "unreachable_scaffolding"), reachable)
        self.assertNotIn(("runtime.rs", "test_only_scaffolding"), reachable)
        self.assertNotIn(("runtime.rs", "feature_test_only_scaffolding"), reachable)
        self.assertEqual(
            report["ratchets"]["page_local_remote_free_projection"]["pattern_counts"],
            {"allow_collect_publication": 1, "canonical_block_recovery": 1, "live_page_lookup": 1},
        )
        for name in (
            "per_call_scheduler_park_resume",
            "long_pagemap_mutation_lease",
            "ledger_owner_registry_scans",
        ):
            self.assertTrue(report["ratchets"][name]["matches"])

    def test_production_cfg_keeps_not_test_and_excludes_test_consistently(self) -> None:
        manifest = copy.deepcopy(self.manifest)
        manifest["forbidden_scaffolding"]["patterns"] = {
            "production_only": {
                "path": "runtime.rs",
                "pattern": r"\bstruct\s+ProductionOnlyScaffold\b",
            },
            "test_only": {
                "path": "runtime.rs",
                "pattern": r"\bstruct\s+TestOnlyScaffold\b",
            },
            "disabled": {
                "path": "runtime.rs",
                "pattern": r"\bstruct\s+DisabledScaffold\b",
            },
        }
        source = """\
#[cfg(not(test))]
struct ProductionOnlyScaffold;
#[cfg(test)]
struct TestOnlyScaffold;
#[cfg(any())]
struct DisabledScaffold;
"""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "runtime.rs").write_text(source, encoding="utf-8")
            forbidden = RATCHET.collect_forbidden_scaffolding(root, manifest)
        self.assertEqual(set(forbidden["found"]), {"production_only"})

    def test_cfg_test_match_arm_with_a_path_pattern_masks_only_that_arm(self) -> None:
        # A `Type::Variant(..) =>` arm starts with an identifier followed by a
        # colon, like a struct field. Masking must still end at that arm's own
        # block, leaving every following production arm selected.
        source = """\
fn production(state: State) -> usize {
    match state {
        State::Active(value) => {
            value
        }
        #[cfg(test)]
        State::Parked(parked) => {
            match parked.resume() {
                Ok(value) => { let lease = test_only_lease(); value }
                Err(_) => 0,
            }
        }
        State::Dormant { lease } => {
            let lease = lease.begin_page_lifecycle();
            lease
        }
        #[cfg(test)]
        State::Expression(value) => value + test_only_lease(),
        State::Retained => 0,
    }
}
"""
        masked = RATCHET.production_rust_source(
            source, self.manifest["phase_bc_call_graph"]["cfg_environment"]
        )
        self.assertNotIn("test_only_lease", masked)
        self.assertNotIn("State::Parked", masked)
        self.assertNotIn("State::Expression", masked)
        self.assertIn("State::Active(value)", masked)
        self.assertIn(".begin_page_lifecycle()", masked)
        self.assertIn("State::Retained => 0,", masked)

    def test_production_cfg_masks_many_excluded_items_without_repeated_full_source_rewrites(
        self,
    ) -> None:
        excluded_items = 128
        source_text = "\n".join(
            f"""\
#[cfg(test)]
fn test_only_{index}() {{
    let marker = {index};
}}

fn production_{index}() {{
    let marker = {index};
}}
"""
            for index in range(excluded_items)
        )
        original_mask = RATCHET.mask_source_range
        original_strip = RATCHET.strip_rust_comments
        with mock.patch.object(
            RATCHET, "mask_source_range", wraps=original_mask
        ) as single_range_mask, mock.patch.object(
            RATCHET, "strip_rust_comments", wraps=original_strip
        ) as comment_mask:
            selected = RATCHET.production_rust_source(
                source_text, self.manifest["phase_bc_call_graph"]["cfg_environment"]
            )

        self.assertLessEqual(single_range_mask.call_count, 1)
        self.assertEqual(
            sum(
                call.args[0] is source_text
                for call in comment_mask.call_args_list
                if call.args
            ),
            1,
        )
        self.assertEqual(len(selected), len(source_text))
        self.assertNotIn("test_only_0", selected)
        self.assertNotIn(f"test_only_{excluded_items - 1}", selected)
        self.assertIn("production_0", selected)
        self.assertIn(f"production_{excluded_items - 1}", selected)

    def test_phase_ef_rejects_production_scaffolding_but_allows_test_only_audits(self) -> None:
        manifest = copy.deepcopy(self.manifest)
        policy = manifest["phase_ef_forbidden_scaffolding"]
        for section in (
            "production_symbols",
            "semantic_route_or_ledger_scans",
            "normal_lifecycle_failure_routes",
            "test_only_audits",
        ):
            for rule in policy[section]["rules"].values():
                rule["path"] = "runtime.rs"

        production_scaffolding = """\
pub struct NativePostExitRouteRegistry;

pub enum NativePostExitFreeRoute {
    Aggregate,
    SoleMappedRegular,
}

fn free_exact() {
    let mut current = self.head.load();
    while !current.is_null() {
        node.storage.free_exact(block);
    }
}

fn usable_size_exact() {
    let mut current = self.head.load();
    while !current.is_null() {
        node.storage.usable_size_exact(block);
    }
}

fn finish_completions_for_owner() {
    let mut current = self.head.load();
    while !current.is_null() {
        node.storage.finish_completion_for_owner(owner);
    }
}

fn take_for_native_free() {
    let _ = entries.iter_mut().find_map(|entry| entry.take());
    let _ = take_detached_client_for_native_free(block);
}

fn native_client_for_block() {
    for slot in 0..self.slot_count() {
        let _ = PreparedOwnerExitClientState::Live;
    }
}

fn free_remaining_in_fresh_runtime_worker_with_publisher() {
    match finish_current_thread_after_user_destructors() {
        ThreadFinishResult::Retained => {
            let _ = TicketZeroOwnerExitFreeOutcome::Poisoned;
        }
        _ => {}
    }
}

fn reclaim_and_finish() {
    match finish_current_thread_after_user_destructors() {
        ThreadFinishResult::Retained => {
            let _ = TicketZeroOwnerExitReclaimOutcome::Poisoned;
        }
        _ => {}
    }
}

#[cfg(feature = "native-runtime-test-audit")]
pub struct NativePostExitRouteRegistryAudit;

#[cfg(feature = "native-runtime-test-audit")]
pub fn native_post_exit_registry_test_audit() {}
"""
        audit_only = """\
#[cfg(feature = "native-runtime-test-audit")]
pub struct NativePostExitRouteRegistryAudit;

#[cfg(feature = "native-runtime-test-audit")]
pub fn native_post_exit_registry_test_audit() {}
"""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "runtime.rs"
            source.write_text(production_scaffolding, encoding="utf-8")
            blocked = RATCHET.phase_ef_forbidden_scaffolding(root, manifest)

            self.assertEqual(blocked["status"], "unmet")
            self.assertTrue(blocked["production_retains_forbidden_surface"])
            self.assertFalse(blocked["passed_static_absence"])
            self.assertEqual(
                set(blocked["production_symbols"]["found"]),
                RATCHET.PHASE_EF_PRODUCTION_SYMBOL_RULES,
            )
            self.assertEqual(
                set(blocked["semantic_route_or_ledger_scans"]["found"]),
                RATCHET.PHASE_EF_SEMANTIC_SCAN_RULES,
            )
            self.assertEqual(
                set(blocked["normal_lifecycle_failure_routes"]["found"]),
                RATCHET.PHASE_EF_NORMAL_LIFECYCLE_FAILURE_RULES,
            )
            self.assertTrue(
                blocked["production_symbols"]["found"]["native_post_exit_route_registry"][0][
                    "public"
                ]
            )
            self.assertEqual(blocked["test_only_audits"]["selected_in_production"], {})
            self.assertEqual(
                set(blocked["test_only_audits"]["selected_when_audit_enabled"]),
                RATCHET.PHASE_EF_TEST_AUDIT_RULES,
            )
            self.assertEqual(blocked["ratchet"]["regressions"], [])

            source.write_text(
                production_scaffolding.replace(
                    "fn free_exact()", "fn renamed_registry_exact_free_scan()", 1
                ),
                encoding="utf-8",
            )
            renamed_semantic_scan = RATCHET.phase_ef_forbidden_scaffolding(root, manifest)
            self.assertEqual(
                renamed_semantic_scan["semantic_route_or_ledger_scans"]["found"][
                    "post_exit_registry_exact_free_scan"
                ][0]["function"],
                "renamed_registry_exact_free_scan",
            )

            source.write_text(audit_only, encoding="utf-8")
            green = RATCHET.phase_ef_forbidden_scaffolding(root, manifest)
            self.assertEqual(green["status"], "static-absence-confirmed")
            self.assertTrue(green["passed_static_absence"])
            self.assertFalse(green["production_retains_forbidden_surface"])
            for section in (
                "production_symbols",
                "semantic_route_or_ledger_scans",
                "normal_lifecycle_failure_routes",
            ):
                self.assertEqual(green[section]["found"], {})
                self.assertEqual(set(green[section]["match_counts"].values()), {0})
            self.assertEqual(green["test_only_audits"]["selected_in_production"], {})
            self.assertEqual(
                set(green["test_only_audits"]["selected_when_audit_enabled"]),
                RATCHET.PHASE_EF_TEST_AUDIT_RULES,
            )

            source.write_text(
                audit_only.replace(
                    "#[cfg(feature = \"native-runtime-test-audit\")]\npub struct "
                    "NativePostExitRouteRegistryAudit;",
                    "pub struct NativePostExitRouteRegistryAudit;",
                    1,
                ),
                encoding="utf-8",
            )
            leaked_audit = RATCHET.phase_ef_forbidden_scaffolding(root, manifest)
            self.assertEqual(leaked_audit["status"], "unmet")
            self.assertFalse(leaked_audit["production_retains_forbidden_surface"])
            self.assertFalse(leaked_audit["passed_static_absence"])
            self.assertEqual(
                set(leaked_audit["test_only_audits"]["selected_in_production"]),
                {"post_exit_registry_audit_type"},
            )

    def test_phase_ef_detects_production_variants_after_a_cfg_test_legacy_variant(self) -> None:
        manifest = copy.deepcopy(self.manifest)
        policy = manifest["phase_ef_forbidden_scaffolding"]
        for section in (
            "production_symbols",
            "semantic_route_or_ledger_scans",
            "normal_lifecycle_failure_routes",
            "test_only_audits",
        ):
            for rule in policy[section]["rules"].values():
                rule["path"] = "runtime.rs"

        source_text = """\
pub enum NativePostExitFreeRoute {
    #[cfg(test)]
    TestOnlyLegacyRoute,
    Aggregate,
    SoleMappedRegular,
}
"""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "runtime.rs").write_text(source_text, encoding="utf-8")
            report = RATCHET.phase_ef_forbidden_scaffolding(root, manifest)

        self.assertTrue(report["production_retains_forbidden_surface"])
        self.assertEqual(
            set(report["production_symbols"]["found"]),
            {
                "native_post_exit_free_route_aggregate",
                "native_post_exit_free_route_sole_mapped_regular",
            },
        )
        self.assertEqual(report["test_only_audits"]["selected_in_production"], {})

    def test_feature_selection_rejects_missing_unknown_and_incomplete_implications(self) -> None:
        for mutation, message in (
            ("missing", "feature closure differs"),
            ("unknown", "feature closure differs"),
            ("debug", "mi-debug-1 requires mi-stat-2"),
            ("statistics", "mi-stat-2 requires mi-stat-1"),
        ):
            with self.subTest(mutation=mutation):
                policy = copy.deepcopy(self.manifest)
                features = policy["phase_bc_call_graph"]["cfg_environment"]["features"]
                if mutation == "missing":
                    del features["mi-debug-1"]
                elif mutation == "unknown":
                    features["unreviewed-allocator-mode"] = False
                elif mutation == "debug":
                    features["mi-debug-1"] = True
                else:
                    features["mi-stat-2"] = True
                with self.assertRaisesRegex(RATCHET.RatchetError, message):
                    RATCHET.validate_production_feature_selection(ROOT, policy)

    def test_supported_profiles_keep_current_production_graph_free_of_scaffolding(self) -> None:
        profiles = (
            (), ("mi-stat-1",), ("mi-stat-1", "mi-stat-2"),
            ("mi-debug-1", "mi-stat-1", "mi-stat-2"),
            ("mi-debug-1", "mi-debug-2", "mi-stat-1", "mi-stat-2"),
            ("mi-debug-1", "mi-debug-2", "mi-debug-3", "mi-stat-1", "mi-stat-2"),
            ("mi-show-errors",), ("mi-opt-simd",), ("mi-xmalloc",), ("mi-guarded",),
            *(tuple(f"mi-secure-{level}" for level in range(1, highest + 1))
              for highest in range(1, 6)),
        )
        for enabled in profiles:
            with self.subTest(features=enabled):
                policy = copy.deepcopy(self.manifest)
                features = policy["phase_bc_call_graph"]["cfg_environment"]["features"]
                features.update({name: True for name in enabled})
                RATCHET.validate_production_feature_selection(ROOT, policy)
                report = RATCHET.phase_bc_selected_production_reachability(ROOT, policy)
                self.assertEqual(report["regressions"], [])
                reachable = {item["function"] for item in report["reachable_functions"]}
                self.assertTrue({
                    "native_allocate_aligned", "native_free", "native_reallocate", "native_usable_size",
                    "activate_page_engine", "current_thread_native_persistent_owner_cell",
                    "with_current_thread_native_persistent_allocator",
                }.issubset(reachable))
                for name in ("per_call_scheduler_park_resume", "long_pagemap_mutation_lease", "ledger_owner_registry_scans"):
                    self.assertEqual(report["ratchets"][name]["matches"], [])
                self.assertEqual(RATCHET.collect_forbidden_scaffolding(ROOT, policy)["found"], {})
                self.assertFalse(RATCHET.phase_ef_forbidden_scaffolding(ROOT, policy)["production_retains_forbidden_surface"])

    def test_debug_cfg_reachable_scaffolding_is_detected_only_when_selected(self) -> None:
        policy = copy.deepcopy(self.manifest)
        graph = policy["phase_bc_call_graph"]
        graph["sources"] = ["runtime.rs"]
        graph["entry_points"] = [{"path": "runtime.rs", "function": "native_free", "public": True}]
        for rule in graph["ratchets"].values():
            rule.pop("entry_points", None)
        source = '\n' + """pub fn native_free() {
    #[cfg(feature = "mi-debug-1")]
    debug_path();
}
#[cfg(feature = "mi-debug-1")]
fn debug_path() { parked.resume(attachment); }
"""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "runtime.rs").write_text(source)
            release = RATCHET.phase_bc_selected_production_reachability(root, policy)
            self.assertEqual(release["ratchets"]["per_call_scheduler_park_resume"]["matches"], [])
            graph["cfg_environment"]["features"].update({"mi-debug-1": True, "mi-stat-1": True, "mi-stat-2": True})
            debug = RATCHET.phase_bc_selected_production_reachability(root, policy)
            matches = debug["ratchets"]["per_call_scheduler_park_resume"]["matches"]
            self.assertTrue(matches)
            self.assertEqual(matches[0]["function"], "debug_path")
            self.assertTrue(matches[0]["call_chain"])

    def test_default_profile_excludes_supported_debug_branch(self) -> None:
        source = '\n#[cfg(feature = "mi-debug-1")]\nfn debug_padding() {}\n#[cfg(not(feature = "mi-debug-1"))]\nfn release_layout() {}\n'
        selected = RATCHET.production_rust_source(
            source, self.manifest["phase_bc_call_graph"]["cfg_environment"]
        )
        self.assertNotIn("fn debug_padding", selected)
        self.assertIn("fn release_layout", selected)

    def test_unknown_production_cfg_fails_closed(self) -> None:
        source = """\
#[cfg(allocator_magic)]
fn hidden_or_selected() {}
"""
        for predicate in ("allocator_magic", 'feature = "unreviewed-allocator-mode"'):
            with self.subTest(predicate=predicate):
                with self.assertRaisesRegex(RATCHET.RatchetError, "unknown production cfg"):
                    RATCHET.production_rust_source(
                        source.replace("allocator_magic", predicate),
                        self.manifest["phase_bc_call_graph"]["cfg_environment"],
                    )

    def test_default_production_cfg_excludes_optional_statistics(self) -> None:
        source = '''\
#[cfg(feature = "mi-stat-1")]
fn level_one_statistics() {}
#[cfg(feature = "mi-stat-2")]
fn level_two_statistics() {}
fn default_allocator() {}
'''
        selected = RATCHET.production_rust_source(
            source, self.manifest["phase_bc_call_graph"]["cfg_environment"]
        )
        self.assertNotIn("level_one_statistics", selected)
        self.assertNotIn("level_two_statistics", selected)
        self.assertIn("default_allocator", selected)

    def test_canonical_upstream_stress_complete_matrix_is_consumed(self) -> None:
        cargo_target = {
            "kind": ["cdylib", "staticlib"],
            "crate_types": ["cdylib", "staticlib"],
            "name": "c",
            "src_path": "libc/src/lib.rs",
            "edition": "2021",
            "doc": True,
            "doctest": False,
            "test": False,
        }
        cargo_profile = {
            "opt_level": "2",
            "debuginfo": 2,
            "debug_assertions": True,
            "overflow_checks": False,
            "test": False,
        }
        artifact_ids = [
            "contract",
            "upstream_archive",
            "source_member",
            "owned_sysroot_manifest",
            "owned_sysroot_purity",
            "owned_compiler",
            "selected_loader",
            "staged_canonical_loader",
            "selected_libc",
            "selected_static_libc",
            "selected_backend_build_record",
            "stress_binary",
        ]
        matrix = [
            {
                "id": f"workers-{workers}-scale-{scale}-iterations-{iterations}",
                "workers": workers,
                "scale": scale,
                "iterations": iterations,
                "arguments": [str(workers), str(scale), str(iterations)],
                "expected_stdout": f"workers={workers} scale={scale} iterations={iterations}\n",
                "expected_stderr": "",
                "expected_exit_status": 0,
            }
            for scale, iterations in ((1, 1), (2, 2))
            for workers in (1, 2, 4, 8)
        ]
        contract = {
            "format": 5,
            "schema": "crabc-mimalloc-canonical-upstream-stress",
            "upstream": {
                "project": "microsoft/mimalloc",
                "version": "3.5.0",
                "tag": "v3.5.0",
                "tag_object": "tag-object",
                "revision": self.manifest["upstream"]["revision"],
                "repository": "https://github.com/microsoft/mimalloc.git",
                "archive_source": "https://example.invalid/mimalloc.tar.gz",
                "archive_path": "cache/mimalloc.tar.gz",
                "archive_root": "mimalloc-3.5.0",
                "archive_sha256": "1" * 64,
            },
            "target_inventory": {
                "selected": "linux-aarch64-little-endian",
                "targets": [{"id": "linux-aarch64-little-endian", "status": "applicable"}],
            },
            "backend_inventory": {
                "selected": "crabc-libc-native-mimalloc-shadow",
                "backends": [{
                    "id": "crabc-libc-native-mimalloc-shadow",
                    "allocator_feature": "native-mimalloc-shadow",
                    "c_backend_fallback": False,
                    "artifact_attestation": {
                        "cargo_compiler_artifact": {
                            "build_record_format": 1,
                            "build_record_schema": "crabc-selected-libc-cargo-build",
                            "cargo_command": [
                                "cargo", "build", "-p", "crabc-libc", "--features",
                                "native-mimalloc-shadow", "--profile", "dev",
                                "--message-format=json-render-diagnostics",
                            ],
                            "package_id_suffix": "#crabc-libc@0.3.0",
                            "manifest_path": "libc/Cargo.toml",
                            "target": cargo_target,
                            "semantic_profile": "dev",
                            "profile": cargo_profile,
                            "exact_features": ["default", "native-mimalloc-shadow"],
                            "artifacts": {
                                "selected_shared_libc": "libc.so",
                                "selected_static_libc": "libc.a",
                            },
                        },
                        "exported_free_route": {
                            "symbol": "free",
                            "required_callee_suffix": "native_free>",
                            "forbidden_callee_suffix": "mi_free>",
                        },
                    },
                }],
            },
            "source_adaptation": {"kind": "upstream-preprocessor-symbol-selection-only", "patches": []},
            "execution": {
                "matrix": matrix,
                "process_attempts_per_case": 1,
                "stop_after_first_nonpass": True,
                "large_object_mode": {"status": "not-claimed"},
            },
            "capability": {
                "id": "canonical-unmodified-upstream-pthread-stress",
                "required_worker_counts": [1, 2, 4, 8],
                "evidence_scope": "shadow_subset",
                "blocked_is_failure_closed": True,
            },
            "report": {
                "format": 4,
                "schema": "crabc-mimalloc-canonical-upstream-stress-report",
                "path": "reports/upstream-stress.json",
                "fixture_elf_fields": ["dynamic_dependencies", "elf_identity", "interpreter"],
                "artifact_ids": artifact_ids,
            },
            "compile_requirements": {
                "expected_dynamic_dependencies": ["libc.so"],
                "expected_elf_identity": {
                    "class": "ELF64",
                    "endianness": "little",
                    "machine": "AArch64",
                },
                "expected_interpreter": "/lib/ld-crabc-aarch64.so.1",
            },
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            selected_shared = root / "target/debug/libc.so"
            selected_static = root / "target/debug/libc.a"
            selected_build_record = (
                root / "target/compat/allocator/upstream-stress/selected-libc-build.json"
            )
            selected_shared.parent.mkdir(parents=True)
            selected_build_record.parent.mkdir(parents=True)
            selected_shared.write_bytes(b"attested shared libc")
            selected_static.write_bytes(b"attested static libc")
            selected_build_record.write_text('{"schema":"build-record"}\n', encoding="utf-8")

            def artifact_record(path: Path) -> dict[str, object]:
                payload = path.read_bytes()
                return {
                    "path": str(path.relative_to(root)),
                    "bytes": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                }

            shared_record = artifact_record(selected_shared)
            static_record = artifact_record(selected_static)
            build_record = artifact_record(selected_build_record)
            contract_path = root / "upstream-stress.json"
            contract_path.write_text(json.dumps(contract), encoding="utf-8")
            contract_bytes = contract_path.read_bytes()
            case_results = []
            for attempt, case in enumerate(matrix, start=1):
                stdout = case["expected_stdout"].encode()
                stderr = case["expected_stderr"].encode()
                case_results.append({
                    "case": {key: case[key] for key in ("id", "workers", "scale", "iterations", "arguments")},
                    "process_attempt": attempt,
                    "state": "passed",
                    "observation": {
                        "command": ["/fixture", *case["arguments"]],
                        "kind": "process",
                        "status": 0,
                        "stdout": {"bytes": len(stdout), "sha256": hashlib.sha256(stdout).hexdigest(), "hex": stdout.hex()},
                        "stderr": {"bytes": len(stderr), "sha256": hashlib.sha256(stderr).hexdigest(), "hex": stderr.hex()},
                    },
                })
            stress_report = {
                "format": 4,
                "schema": "crabc-mimalloc-canonical-upstream-stress-report",
                "status": "passed",
                "contract": {
                    "path": "upstream-stress.json",
                    "bytes": len(contract_bytes),
                    "sha256": hashlib.sha256(contract_bytes).hexdigest(),
                    "upstream": contract["upstream"],
                },
                "selection": {
                    "target": contract["target_inventory"]["targets"][0],
                    "backend": contract["backend_inventory"]["selected"],
                },
                "artifacts": {
                    artifact_id: (
                        shared_record if artifact_id == "selected_libc" else
                        static_record if artifact_id == "selected_static_libc" else
                        build_record if artifact_id == "selected_backend_build_record" else
                        None
                    )
                    for artifact_id in artifact_ids
                },
                "runtime": {
                    "backend_attestation": {
                        "backend": "crabc-libc-native-mimalloc-shadow",
                        "semantic_profile": "dev",
                        "cargo_features": ["default", "native-mimalloc-shadow"],
                        "build_record": build_record,
                        "compiler_artifact": {
                            "package_id": "path+file:///workspace/libc#crabc-libc@0.3.0",
                            "target": cargo_target,
                            "profile": cargo_profile,
                            "features": ["default", "native-mimalloc-shadow"],
                            "filenames": [shared_record["path"], static_record["path"]],
                            "fresh": True,
                        },
                        "artifacts": {
                            "selected_shared_libc": shared_record,
                            "selected_static_libc": static_record,
                        },
                        "exported_free": {
                            "symbol": "free",
                            "required_callee_suffix": "native_free>",
                            "forbidden_callee_suffix": "mi_free>",
                            "disassembly_sha256": "2" * 64,
                        },
                        "status": "passed",
                    },
                },
                "fixture_elf": {
                    "dynamic_dependencies": ["libc.so"],
                    "elf_identity": {
                        "class": "ELF64",
                        "endianness": "little",
                        "machine": "AArch64",
                    },
                    "interpreter": "/lib/ld-crabc-aarch64.so.1",
                },
                "dynamic_dependencies": ["libc.so"],
                "execution": {
                    "attempted": True,
                    "attempted_process_count": len(matrix),
                    "case_count": len(matrix),
                    "case_results": case_results,
                    "process_attempts_per_case": 1,
                },
                "capability": {
                    "id": contract["capability"]["id"],
                    "status": "passed",
                    "failure_closed": True,
                    "native_execution_started": True,
                    "native_execution_completed": True,
                    "passed_case_count": len(matrix),
                    "required_case_count": len(matrix),
                    "fully_verified_worker_counts": [1, 2, 4, 8],
                    "required_worker_counts": [1, 2, 4, 8],
                },
                "first_fact": {"kind": "pass", "stage": "matrix", "completed_case_count": len(matrix)},
                "upstream_pin": {
                    "archive_root": contract["upstream"]["archive_root"],
                    "repository": contract["upstream"]["repository"],
                    "revision": contract["upstream"]["revision"],
                    "sha256": contract["upstream"]["archive_sha256"],
                    "source": contract["upstream"]["archive_source"],
                    "tag": contract["upstream"]["tag"],
                    "tag_object": contract["upstream"]["tag_object"],
                    "version": contract["upstream"]["version"],
                },
            }
            report_path = root / "reports/upstream-stress.json"
            report_path.parent.mkdir()
            report_path.write_text(json.dumps(stress_report), encoding="utf-8")
            manifest = copy.deepcopy(self.manifest)
            manifest["contracts"] = {"canonical_upstream_stress": "upstream-stress.json"}
            capability = RATCHET.upstream_stress_capability(root, manifest)
            self.assertEqual(capability["status"], "verified")
            self.assertEqual(capability["current_max_workers"], 8)
            self.assertFalse(capability["current_large_mode"])

            stress_report["runtime"]["backend_attestation"]["semantic_profile"] = "test"
            report_path.write_text(json.dumps(stress_report), encoding="utf-8")
            rejected_profile = RATCHET.upstream_stress_capability(root, manifest)
            self.assertEqual(rejected_profile["status"], "unmet")
            self.assertIn("backend artifact attestation", rejected_profile["reason"])
            stress_report["runtime"]["backend_attestation"]["semantic_profile"] = "dev"

            stress_report["execution"]["case_results"][-1]["observation"]["stdout"]["hex"] = ""
            report_path.write_text(json.dumps(stress_report), encoding="utf-8")
            rejected = RATCHET.upstream_stress_capability(root, manifest)
            self.assertEqual(rejected["status"], "unmet")
            self.assertIn("byte-stream", rejected["reason"])

    def test_reports_are_published_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "reports/latest.json"
            real_replace = RATCHET.os.replace
            observations = []

            def observed_replace(source: object, destination: object) -> None:
                staged = Path(source)
                destination_path = Path(destination)
                observations.append((staged.parent, destination_path.exists(), json.loads(staged.read_text())))
                real_replace(source, destination)

            with mock.patch.object(RATCHET.os, "replace", side_effect=observed_replace):
                RATCHET.write_json(path, {"status": "complete"})
            self.assertEqual(
                observations,
                [(path.parent.resolve(), False, {"status": "complete"})],
            )
            self.assertEqual(json.loads(path.read_text()), {"status": "complete"})
            self.assertEqual(list(path.parent.glob(f".{path.name}.*")), [])

    def test_phase_bc_reachable_ceiling_is_a_ratchet_not_an_acceptance_threshold(self) -> None:
        manifest = copy.deepcopy(self.manifest)
        phase_bc = manifest["phase_bc_call_graph"]
        phase_bc["sources"] = ["runtime.rs"]
        phase_bc["entry_points"] = [
            {"path": "runtime.rs", "function": "native_free", "public": True}
        ]
        for ratchet in phase_bc["ratchets"].values():
            ratchet.pop("entry_points", None)
        phase_bc["ratchets"]["caller_identity_first_native_free"]["entry_points"] = [
            {"path": "runtime.rs", "function": "native_free", "public": True}
        ]
        baseline = manifest["ratchet_baseline"]
        baseline["phase_bc_selected_production_reachable_ceiling"] = {
            "caller_identity_first_native_free": 0,
            "ledger_owner_registry_scans": 0,
            "long_pagemap_mutation_lease": 0,
            "per_call_scheduler_park_resume": 0,
        }
        baseline["phase_bc_selected_production_reachable_floor_per_pattern"] = {
            "page_local_remote_free_projection": {
                "allow_collect_publication": 1,
                "canonical_block_recovery": 1,
                "live_page_lookup": 1,
            }
        }
        source = """\
pub unsafe fn native_free() {
    pointer_projection();
    forbidden_helper();
}
fn pointer_projection() {
    page_map.lookup_live_allocation(block);
    crate::aligned::recover_block_start(client, page_start, block_size);
    crate::single_thread::continue_post_owner_exit_live_allocation_with_process_page_facts(allocation, facts);
}
fn forbidden_helper() {
    NATIVE_LIVE_REMOTE_OWNER.claim_exact_client(block);
}
"""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "runtime.rs").write_text(source, encoding="utf-8")
            report = RATCHET.phase_bc_selected_production_reachability(root, manifest)

        ledger = report["ratchets"]["ledger_owner_registry_scans"]
        self.assertEqual(ledger["reachable_indicator_count"], 2)
        self.assertFalse(ledger["within_ratchet_ceiling"])
        self.assertFalse(ledger["final_acceptance"])
        self.assertEqual(
            report["regressions"],
            [
                "phase_bc ledger_owner_registry_scans: 2 selected-production-reachable "
                "indicators exceed ratchet ceiling 0"
            ],
        )

    def test_static_signal_ceiling_rejects_a_regression(self) -> None:
        regressed = copy.deepcopy(self.manifest)
        regressed["ratchet_baseline"]["static_signal_ceiling"][
            "local_hot_path_process_scheduler_ops"
        ] = 0
        signals = {name: [] for name in regressed["metrics"]}
        signals["local_hot_path_process_scheduler_ops"] = [
            RATCHET.SourceMatch("runtime.rs", 1, "page_owner_state")
        ]
        regressions = RATCHET.ratchet_regressions(regressed, signals)
        self.assertEqual(
            regressions,
            ["local_hot_path_process_scheduler_ops: 1 source indicators exceed ratchet ceiling 0"],
        )

    def test_cli_check_writes_a_current_report_but_gate_refuses_final_architecture(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / "architecture.json"
            checked = subprocess.run(
                [sys.executable, str(SCRIPT), "--root", str(ROOT), "--report", str(report), "--check"],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(checked.returncode, 0)
            self.assertTrue(report.is_file())
            self.assertEqual(checked.stderr, "")
            checked_report = json.loads(report.read_text(encoding="utf-8"))
            self.assertEqual(checked_report["ratchet"]["regressions"], [])
            self.assertFalse(checked_report["summary"]["final_architecture_passed"])
            gated = subprocess.run(
                [sys.executable, str(SCRIPT), "--root", str(ROOT), "--report", str(report), "--gate"],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(gated.returncode, 1)
            self.assertIn("allocator architecture ratchet: FAIL:", gated.stderr)



class ArchitectureBenchmarkEvidenceTests(unittest.TestCase):
    """Replay complete synthetic samples through the actual engine reader."""

    @classmethod
    def setUpClass(cls) -> None:
        spec = importlib.util.spec_from_file_location(
            "crabc_architecture_perf_fixtures",
            ROOT / "compat/allocator/tests/test_perf_engine_x86_64.py",
        )
        assert spec is not None and spec.loader is not None
        cls.fixtures = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = cls.fixtures
        spec.loader.exec_module(cls.fixtures)

    def setUp(self) -> None:
        self.manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        self.engine = self.fixtures.engine
        self.fixtures.install_qualification_environment(self, (self.engine,))
        bootstrap = mock.patch.object(self.engine, "BOOTSTRAP_RESAMPLES", 24)
        bootstrap.start()
        self.addCleanup(bootstrap.stop)
        loader = mock.patch.object(RATCHET, "promotion_benchmark_engine", return_value=self.engine)
        loader.start()
        self.addCleanup(loader.stop)
        self.directory = tempfile.TemporaryDirectory(dir=ROOT / ".work")
        self.addCleanup(self.directory.cleanup)
        self.writer = self.fixtures.QualifiedReportTests()
        self.writer.directory = self.directory
        self.samples = self.fixtures.synthetic_report()

    def benchmark(self, samples=None):
        path = self.writer.write(self.samples if samples is None else samples)
        return {"path": str(path), "bytes": path.stat().st_size, "sha256": RATCHET.sha256(path)}

    def test_replays_samples_and_applies_throughput_thresholds(self) -> None:
        result = RATCHET.promotion_benchmark_evidence(ROOT, self.manifest, self.benchmark())
        self.assertEqual(result["unmet"], [])
        self.assertEqual(set(result["metrics"]), {
            "single_thread_throughput_ratio", "four_thread_local_throughput_ratio",
            "cross_thread_free_throughput_ratio",
        })
        self.assertTrue(all(value >= RATCHET.promotion_benchmark_minimum()
                            for value in result["metrics"].values()))
        self.assertNotIn("metadata_plateau_after_warmup", result["metrics"])
        self.assertIn("host", result["identity"])

    def test_a_slow_lane_fails_from_raw_samples(self) -> None:
        result = RATCHET.promotion_benchmark_evidence(
            ROOT, self.manifest, self.benchmark(self.fixtures.synthetic_report(2.0)),
        )
        self.assertEqual(len(result["unmet"]), 3)
        self.assertTrue(all(value < RATCHET.promotion_benchmark_minimum()
                            for value in result["metrics"].values()))

    def test_rejects_stale_hash_raw_sample_forgery_and_partial_measurements(self) -> None:
        for mutation, message in (
            ("digest", "artifact bytes drifted"),
            ("stdout", "batches differ from raw fixture stdout"),
            ("comparison", "comparison differs"),
            ("smoke", "not --full --set matrix"),
            ("missing_sample", "samples per lane"),
            ("source", "source seal"),
            ("artifact", "executable differs"),
            ("host", "host is not uncontended"),
        ):
            with self.subTest(mutation=mutation):
                samples = copy.deepcopy(self.samples)
                row = samples["rows"]["local_scaling_1"]
                if mutation == "stdout":
                    row["lanes"]["rust_engine"]["samples"][0]["batches"][0]["ns"] += 1
                elif mutation == "comparison":
                    row["comparison"]["throughput_ratio_rust_over_c"]["bootstrap_5th_percentile"] = 999
                elif mutation == "smoke":
                    samples["mode"] = "smoke"
                elif mutation == "missing_sample":
                    row["lanes"]["rust_engine"]["samples"].pop()
                elif mutation == "source":
                    samples["provenance"]["inputs"]["engine_sources"]["sha256"] = "0" * 64
                elif mutation == "host":
                    samples["uncontended_host"]["evidence"]["windows"][0]["stat_after"]["cpus"]["all"][0] += 100000
                record = self.benchmark(samples)
                if mutation == "digest":
                    record["sha256"] = "0" * 64
                elif mutation == "artifact":
                    product = Path(record["path"]).with_suffix(".artifacts") / "engine-fixture-rust-engine"
                    product.write_bytes(b"changed retained product")
                with self.assertRaisesRegex(RATCHET.RatchetError, message):
                    RATCHET.promotion_benchmark_evidence(ROOT, self.manifest, record)

    def test_runtime_uses_verified_throughput_and_keeps_claimed_observations_unmet(self) -> None:
        selected = RATCHET.selected_source_metadata(ROOT, self.manifest)
        record = self.benchmark()
        artifact = Path(record["path"]).with_suffix(".artifacts") / "engine-fixture-rust-engine"
        evidence = {
            "format": 1, "schema": RATCHET.RUNTIME_EVIDENCE_SCHEMA,
            "evidence_scope": "promotion_qualified",
            "selected_production": {"feature": selected["feature"], "source_sha256": selected["sources"]},
            "artifact": {"path": str(artifact), "sha256": RATCHET.sha256(artifact)},
            "metrics": {"metadata_plateau_after_warmup": True, "forbidden_scaffolding_compiled": False},
            "phase_bc": self.manifest["phase_bc_call_graph"]["runtime_evidence_required"],
            "benchmark_report": record,
        }
        path = Path(self.directory.name) / "runtime.json"
        path.write_text(json.dumps(evidence), encoding="utf-8")
        report = RATCHET.evaluate(ROOT, MANIFEST, path)
        loaded = report["runtime_artifact_evidence"]
        self.assertEqual(loaded["validated_metrics"], loaded["benchmark"]["metrics"])
        self.assertNotIn("metadata_plateau_after_warmup", loaded["validated_metrics"])
        for name, value in loaded["validated_metrics"].items():
            self.assertEqual(report["metrics"][name]["dynamic_value"], value)
        self.assertEqual(report["metrics"]["metadata_plateau_after_warmup"]["dynamic_value"], "unmeasured")
        self.assertFalse(report["summary"]["final_architecture_passed"])
        unmet = RATCHET.gate_unmet(report)
        self.assertIn("runtime evidence metadata_plateau_after_warmup lacks registered raw observations", unmet)
        self.assertIn("runtime evidence Phase-B/C lacks registered raw observations", unmet)
        self.assertIn("runtime evidence forbidden_scaffolding_compiled lacks registered raw observations", unmet)
        self.assertFalse(any("lacks validated benchmark" in reason for reason in unmet))
        evidence["metrics"]["single_thread_throughput_ratio"] = True
        path.write_text(json.dumps(evidence), encoding="utf-8")
        with self.assertRaisesRegex(RATCHET.RatchetError, "differs from benchmark samples"):
            RATCHET.load_runtime_evidence(path, selected, self.manifest, ROOT)

    def test_registration_cannot_weaken_rows_or_thresholds(self) -> None:
        for field, value in (("schema", "unreviewed"), ("status", "not-registered"),
                             ("throughput_rows", {}), ("minimum_lower_95", 0.0)):
            with self.subTest(field=field):
                manifest = copy.deepcopy(self.manifest)
                manifest["runtime_evidence"]["promotion_benchmark_producer"][field] = value
                with self.assertRaisesRegex(RATCHET.RatchetError, "benchmark producer"):
                    RATCHET.validate_manifest(manifest)

if __name__ == "__main__":
    unittest.main()
