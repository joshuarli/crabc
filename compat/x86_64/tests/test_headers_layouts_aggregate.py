#!/usr/bin/env python3
"""Focused contracts for the x86 header-completion assessment boundary."""

from __future__ import annotations

import copy
import dataclasses
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "compat" / "x86_64" / "headers_layouts_aggregate.py"
RUNNER = ROOT / "compat" / "x86_64" / "run_headers_layouts_aggregate.sh"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


AGGREGATE = load_module("headers_layouts_aggregate_test", SCRIPT)


class HeadersLayoutsAggregateTests(unittest.TestCase):
    def test_supplied_product_pair_rejects_stale_source_headers_and_allocator(self) -> None:
        import owned_posix_product_evidence as products

        work = ROOT / ".work/x86_64/headers-layouts-aggregate-tests"
        work.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=work) as temporary:
            root = Path(temporary)
            (root / "include").mkdir()
            (root / "include/a.h").write_text("int a(void);\n")
            (root / "include/bits").mkdir()
            (root / "include/bits/types.h").write_text("typedef int private_type;\n")
            (root / "include/compiler.inc").write_text("#define COMPILER_INPUT 1\n")
            paths = {kind: root / ".work" / kind for kind in ("static", "dynamic")}
            source = {"revision": "1" * 40, "content_sha256": "2" * 64}
            records = {}
            for kind, path in paths.items():
                (path / "usr/include").mkdir(parents=True)
                (path / "usr/include/a.h").write_text("int a(void);\n")
                (path / "usr/include/bits").mkdir()
                (path / "usr/include/bits/types.h").write_text("typedef int private_type;\n")
                (path / "usr/include/compiler.inc").write_text("#define COMPILER_INPUT 1\n")
                (path / "usr/include/crabc-linux-uapi/linux").mkdir(parents=True)
                (path / "usr/include/crabc-linux-uapi/linux/types.h").write_text("typedef unsigned int __u32;\n")
                (path / "share/crabc").mkdir(parents=True)
                manifest = path / "share/crabc/manifest.json"
                record = {"source_sha256": source["content_sha256"], "allocator_backend": "accepted-c"}
                manifest.write_text(json.dumps(record if kind == "static" else {}))
                if kind == "dynamic":
                    (path / "share/crabc/dynamic-product-state.json").write_text(json.dumps(record))
                records[kind] = manifest
            with mock.patch.object(AGGREGATE, "ROOT", root), \
                    mock.patch.object(products, "_validate_static_product", return_value=(records["static"], {})), \
                    mock.patch.object(products, "_validate_dynamic_product", return_value=(records["dynamic"], {})):
                result = AGGREGATE.supplied_header_product_inputs(paths["static"], paths["dynamic"], source)
                self.assertEqual(result["installed_headers"]["static"]["tree_sha256"],
                                 result["installed_headers"]["dynamic"]["tree_sha256"])
                for mutation in ("source", "allocator", "headers", "extra-header", "private-headers"):
                    with self.subTest(mutation=mutation):
                        state = paths["dynamic"] / "share/crabc/dynamic-product-state.json"
                        changed = {"source_sha256": source["content_sha256"], "allocator_backend": "accepted-c"}
                        if mutation == "source":
                            changed["source_sha256"] = "3" * 64
                        elif mutation == "allocator":
                            changed["allocator_backend"] = "native-shadow"
                        elif mutation == "headers":
                            (paths["dynamic"] / "usr/include/a.h").write_text("long a(void);\n")
                        elif mutation == "extra-header":
                            (paths["dynamic"] / "usr/include/unexpected.h").write_text("int unexpected(void);\n")
                        else:
                            (paths["dynamic"] / "usr/include/crabc-linux-uapi/linux/types.h").write_text("typedef unsigned long __u32;\n")
                        state.write_text(json.dumps(changed))
                        with self.assertRaises(AGGREGATE.AggregateError):
                            AGGREGATE.supplied_header_product_inputs(paths["static"], paths["dynamic"], source)
                        (paths["dynamic"] / "usr/include/a.h").write_text("int a(void);\n")
                        (paths["dynamic"] / "usr/include/unexpected.h").unlink(missing_ok=True)
                        (paths["dynamic"] / "usr/include/crabc-linux-uapi/linux/types.h").write_text("typedef unsigned int __u32;\n")

                for relative, content, original in (
                    ("bits/types.h", "typedef long private_type;\n", "typedef int private_type;\n"),
                    ("compiler.inc", "#define COMPILER_INPUT 2\n", "#define COMPILER_INPUT 1\n"),
                    ("unexpected.inc", "#define EXTRA_INPUT 1\n", None),
                ):
                    with self.subTest(shared_mutation=relative):
                        for path in paths.values():
                            (path / "usr/include" / relative).write_text(content)
                        with self.assertRaisesRegex(AGGREGATE.AggregateError, "differ from source"):
                            AGGREGATE.supplied_header_product_inputs(paths["static"], paths["dynamic"], source)
                        for path in paths.values():
                            changed_file = path / "usr/include" / relative
                            if original is None:
                                changed_file.unlink()
                            else:
                                changed_file.write_text(original)

    def test_supplied_pair_arguments_fail_before_compiler_collection(self) -> None:
        for arguments in (("--static-product", ".work/static"),
                          ("--static-product", ".work/first", "--static-product", ".work/second")):
            result = subprocess.run(["bash", str(RUNNER), *arguments], cwd=ROOT,
                                    text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("supplied header pair", result.stderr)
            self.assertEqual(result.stdout, "")

    def current_report(self) -> dict[str, object]:
        """Build fresh facts without rewriting the checked aggregate artifact."""

        return AGGREGATE.build_report()

    def assessment_contract(self):
        return AGGREGATE.header_completion_assessment_contract(
            AGGREGATE.load_toml(AGGREGATE.FOUNDATION_PATH)
        )

    def green_facts(self):
        contract = self.assessment_contract()
        return AGGREGATE.HeaderFoundationCompletionFacts(
            installed_surface_requirements=tuple(
                (key, True) for key in contract.installed_surface_completion_keys
            ),
            declaration_identity_mismatch_rows=0,
            declaration_source_form_differences=0,
            callable_visibility_mismatch_rows=0,
            prototype_or_named_declaration_mismatch_rows=0,
            record_byte_layout_mismatch_rows=0,
            candidate_external_callable_names=("current", "deferred_a", "deferred_b"),
            current_provider_callable_names=("current",),
            # A nonzero deferred set is intentionally green when it has exact
            # C-ABI closure routing. It is not a header-completion blocker.
            expected_deferred_callable_names=("deferred_a", "deferred_b"),
            deferred_owner_groups=(
                AGGREGATE.DeferredOwnerRouting(
                    identifier="deferred-cabi-owner",
                    linkage_owner_family="libc.c-abi-compat",
                    linkage_owner_obligation="final-callable-provider-archive-closure",
                    members=("deferred_a", "deferred_b"),
                ),
            ),
            missing_reference_declaration_name_count=0,
            missing_reference_declaration_record_count=0,
            undispositioned_candidate_callable_count=0,
            undispositioned_missing_reference_name_count=0,
            scope_cut_callable_count=0,
        )

    def assess(self, facts):
        return AGGREGATE.assess_header_foundation_completion(
            facts, self.assessment_contract()
        )

    def reports_with_green_header_dimensions(self):
        """Keep real routing facts while making only generic header rows green."""

        reports = copy.deepcopy(AGGREGATE.load_context()[-1])
        by_id = {
            entry["id"]: entry
            for entry in reports
            if isinstance(entry, dict) and isinstance(entry.get("id"), str)
        }
        declaration = by_id["declaration-macro-visibility"]["summary"]
        callable_visibility = by_id["callable-visibility"]["summary"]
        prototype = by_id["prototype-layout"]["summary"]
        record_layout = by_id["record-byte-layout"]["summary"]
        assert isinstance(declaration, dict)
        assert isinstance(callable_visibility, dict)
        assert isinstance(prototype, dict)
        assert isinstance(record_layout, dict)
        declaration["mismatch_row_count"] = 0
        declaration["source_form_difference_count"] = 0
        callable_visibility["mismatch_row_count"] = 0
        prototype["mismatch_row_count"] = 0
        by_id["declaration-macro-visibility"]["difference_rows"] = []
        by_id["prototype-layout"]["difference_rows"] = []
        comparisons = record_layout["comparison_counts"]
        assert isinstance(comparisons, dict)
        comparisons["mismatch"] = 0
        return reports

    def test_current_assessment_is_finite_completed_header_foundation(self) -> None:
        report = self.current_report()
        AGGREGATE.validate_report(report)

        self.assertEqual(report["schema"], AGGREGATE.REPORT_SCHEMA)
        self.assertEqual(report["family"], "libc.headers-layouts")
        self.assertTrue(report["accounting_complete"])
        self.assertTrue(report["family_completion"])
        self.assertFalse(report["promotion_ready"])
        self.assertFalse(report["public_support"])
        self.assertEqual(report["direct_probe_count"], 55)
        self.assertEqual(report["profile_obligation_count"], 21)
        self.assertEqual(report["language_profile_count"], 7)
        self.assertEqual(report["abi_facet_count"], 25)
        self.assertEqual(report["linkage_owner_count"], 3)
        self.assertEqual(report["blockers"], [])
        self.assertNotIn("callable-provider-closure", report["blockers"])
        self.assertNotIn("runtime-semantics", report["blockers"])
        self.assertNotIn("family-promotion", report["blockers"])
        blocker_counts = report["blocker_counts"]
        assert isinstance(blocker_counts, dict)
        self.assertEqual(blocker_counts["record_byte_layout_mismatch_rows"], 0)
        self.assertEqual(blocker_counts["callable_ownership_routing_invalid"], 0)
        header_completion = report["header_completion"]
        assert isinstance(header_completion, dict)
        self.assertTrue(header_completion["complete"])
        self.assertEqual(header_completion["algorithm"], "header-foundation-v1")
        self.assertEqual(
            header_completion["explicit_nonrequirements"],
            [
                "archive-extraction",
                "final-provider-archive-closure",
                "promotion-public-support",
                "runtime-semantics",
                "selected-provider-linkage-audit",
                "static-export-complement",
                "unprovided-callable-count",
            ],
        )
        downstream = report["downstream_provider_archive_obligations"]
        assert isinstance(downstream, dict)
        self.assertEqual(downstream["linkage_owner_family"], "libc.c-abi-compat")
        self.assertEqual(
            downstream["linkage_owner_obligation"],
            "final-callable-provider-archive-closure",
        )
        self.assertTrue(downstream["routing_exact"])
        self.assertEqual(downstream["provider_archive_evidence_state"], "incomplete")
        self.assertTrue(downstream["final_provider_archive_closure_available"])
        self.assertFalse(downstream["final_provider_archive_closure_complete"])
        self.assertTrue(downstream["selected_provider_linkage_audit_available"])
        self.assertFalse(downstream["selected_provider_linkage_audit_complete"])
        generic_reports = report["generic_reports"]
        assert isinstance(generic_reports, list)
        self.assertIn(
            "record-byte-layout",
            {entry["id"] for entry in generic_reports if isinstance(entry, dict)},
        )

    def test_reviewed_cpp_linkage_forms_keep_the_raw_differences(self) -> None:
        foundation, _direct, _parity, _control, _probes, reports = AGGREGATE.load_context()
        facts, assessment = AGGREGATE.build_header_completion_assessment(foundation, reports)
        self.assertTrue(assessment["complete"])
        self.assertEqual(facts.declaration_source_form_differences, 2)
        self.assertEqual(facts.prototype_or_named_declaration_mismatch_rows, 2)
        report = self.current_report()
        joins = report["reviewed_cpp_linkage_differences"]
        self.assertEqual([row["profile"] for row in joins], ["cxx17-gnu", "cxx17-strict"])
        for row in joins:
            self.assertEqual(row["header"], "sys/membarrier.h")
            self.assertEqual(row["prototype_row"]["row"]["comparison"], "mismatch")
            self.assertEqual(row["declaration_row"]["row"]["source_form_comparison"], "mismatch")
        self.assertEqual(report["blocker_counts"]["unaccounted_declaration_source_form_differences"], 0)
        self.assertEqual(report["blocker_counts"]["unaccounted_prototype_or_named_declaration_mismatch_rows"], 0)

    def test_reviewed_cpp_linkage_forms_reject_changed_identity_and_extra_differences(self) -> None:
        foundation, _direct, _parity, _control, _probes, reports = AGGREGATE.load_context()
        for mutation in ("signature", "header", "duplicate"):
            with self.subTest(mutation=mutation):
                changed = copy.deepcopy(reports)
                by_id = {row["id"]: row for row in changed}
                prototype = by_id["prototype-layout"]
                declaration = by_id["declaration-macro-visibility"]
                if mutation == "signature":
                    prototype["difference_rows"][0]["row"]["difference"]["incompatible"][0]["reference_signature"] = "int (int, int)|mangled=_Z10membarrierij"
                elif mutation == "header":
                    declaration["difference_rows"][0]["row"]["header"] = "sys/other.h"
                else:
                    for report, count_key in ((prototype, "mismatch_row_count"), (declaration, "source_form_difference_count")):
                        report["difference_rows"].append(copy.deepcopy(report["difference_rows"][0]))
                        report["summary"][count_key] += 1
                facts, assessment = AGGREGATE.build_header_completion_assessment(foundation, changed)
                self.assertFalse(assessment["complete"])
                self.assertIn("declaration-source-forms", assessment["blockers"])
                self.assertIn("prototype-or-named-declarations", assessment["blockers"])
                self.assertGreater(AGGREGATE.header_blocker_counts(facts, self.assessment_contract())["unaccounted_prototype_or_named_declaration_mismatch_rows"], 0)

        changed = copy.deepcopy(reports)
        by_id = {row["id"]: row for row in changed}
        by_id["prototype-layout"]["difference_rows"].pop()
        with self.assertRaisesRegex(AGGREGATE.AggregateError, "prototype row count"):
            AGGREGATE.build_header_completion_assessment(foundation, changed)

    def test_reviewed_cpp_linkage_join_cannot_be_replaced_after_assessment(self) -> None:
        report = self.current_report()
        report["reviewed_cpp_linkage_differences"][0]["reference_signature"] = "int (int, int)|mangled=membarrier"
        with self.assertRaisesRegex(AGGREGATE.AggregateError, "reviewed C\\+\\+ linkage joins"):
            AGGREGATE.validate_report(report)

    def test_control_rejects_manual_completion_or_omitted_coverage(self) -> None:
        report = self.current_report()
        changed = copy.deepcopy(report)
        changed["family_completion"] = False
        with self.assertRaisesRegex(AGGREGATE.AggregateError, "family completion"):
            AGGREGATE.validate_report(changed)

        changed = copy.deepcopy(report)
        header_completion = changed["header_completion"]
        assert isinstance(header_completion, dict)
        header_completion["complete"] = False
        changed["family_completion"] = False
        with self.assertRaisesRegex(
            AGGREGATE.AggregateError, "header completion assessment"
        ):
            AGGREGATE.validate_report(changed)

        changed = copy.deepcopy(report)
        accounting_coverage = changed["accounting_coverage"]
        assert isinstance(accounting_coverage, list)
        accounting_coverage.pop()
        with self.assertRaisesRegex(AGGREGATE.AggregateError, "accounting coverage"):
            AGGREGATE.validate_report(changed)

    def test_control_rejects_stale_input_digests_and_unexpected_report_members(self) -> None:
        report = self.current_report()
        changed = copy.deepcopy(report)
        inputs = changed["inputs"]
        assert isinstance(inputs, list) and isinstance(inputs[0], dict)
        inputs[0]["sha256"] = "0" * 64
        with self.assertRaisesRegex(AGGREGATE.AggregateError, r"input\[0\] is invalid"):
            AGGREGATE.validate_report(changed)

        changed = copy.deepcopy(report)
        generic_reports = changed["generic_reports"]
        assert isinstance(generic_reports, list)
        generic_reports.append({"id": "unexpected", "summary": {}})
        with self.assertRaisesRegex(AGGREGATE.AggregateError, "generic report"):
            AGGREGATE.validate_report(changed)

    def test_fresh_assessment_hashes_its_execution_sources(self) -> None:
        report = self.current_report()
        inputs = report["inputs"]
        assert isinstance(inputs, list)
        paths = {entry["path"] for entry in inputs if isinstance(entry, dict)}

        self.assertIn("compat/x86_64/headers_layouts_aggregate.py", paths)
        self.assertIn("compat/x86_64/run_headers_layouts_aggregate.sh", paths)
        self.assertIn("compat/x86_64/header_callable_disposition.py", paths)
        self.assertIn("compat/x86_64/header_callable_extension_contract.toml", paths)
        self.assertIn("compat/x86_64/header_callable_extension_contract.py", paths)
        self.assertIn("compat/x86_64/header_callable_linkage_audit.py", paths)
        self.assertIn("compat/x86_64/header_record_layout_matrix.toml", paths)
        self.assertIn("compat/x86_64/header_record_layout_matrix.py", paths)
        self.assertIn(
            "compat/x86_64/generated/header_record_layout_matrix/report.json", paths
        )
        self.assertTrue(set(AGGREGATE.runner_paths()).issubset(paths))

    def test_generic_disposition_requires_the_reviewed_extension_route(self) -> None:
        """A raw callable extension cannot be omitted from aggregate routing."""

        work_root = ROOT / ".work" / "x86_64" / "headers-layouts-aggregate-tests"
        work_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=work_root) as temporary:
            temporary_root = Path(temporary)
            foundation: dict[str, object] = {}
            current_foundation = AGGREGATE.load_toml(AGGREGATE.FOUNDATION_PATH)
            reports: dict[str, Path] = {}
            for identifier, table, schema, path_key in AGGREGATE.GENERIC_REPORTS:
                report_path = temporary_root / f"{identifier}.json"
                summary: dict[str, object]
                if identifier == "callable-disposition":
                    summary = {
                        "candidate_external_callable_count": 1526 - len(AGGREGATE.recorded_scope_cut_callables(external_only=True)),
                        "reviewed_native_callable_extension_provider_route_count": 1,
                    }
                else:
                    summary = {"profile_count": 7, "row_count": 1330}
                checked = (
                    AGGREGATE.load_json(ROOT / current_foundation[table][path_key])
                    if identifier in {"declaration-macro-visibility", "prototype-layout"}
                    else {
                            "schema": schema,
                            "target": AGGREGATE.TARGET,
                            "platform": AGGREGATE.PLATFORM,
                            "oracle": AGGREGATE.ORACLE,
                            "summary": summary,
                        }
                )
                report_path.write_text(
                    json.dumps(checked),
                    encoding="utf-8",
                )
                foundation[table] = {
                    path_key: report_path.relative_to(ROOT).as_posix(),
                }
                reports[identifier] = report_path

            observed = AGGREGATE.generic_reports(foundation)
            self.assertEqual(
                [record["id"] for record in observed],
                [record[0] for record in AGGREGATE.GENERIC_REPORTS],
            )

            broken = json.loads(reports["callable-disposition"].read_text(encoding="utf-8"))
            broken["summary"]["reviewed_native_callable_extension_provider_route_count"] = 0
            reports["callable-disposition"].write_text(json.dumps(broken), encoding="utf-8")
            with self.assertRaisesRegex(
                AGGREGATE.AggregateError, "reviewed extension route"
            ):
                AGGREGATE.generic_reports(foundation)

    def test_all_header_dimensions_independently_block_completion(self) -> None:
        contract = self.assessment_contract()
        first_key, _value = self.green_facts().installed_surface_requirements[0]
        green = self.green_facts()
        cases = (
            (
                "installed-surface",
                dataclasses.replace(
                    green,
                    installed_surface_requirements=(
                        (first_key, False),
                        *green.installed_surface_requirements[1:],
                    ),
                ),
            ),
            (
                "declaration-identity",
                dataclasses.replace(green, declaration_identity_mismatch_rows=1),
            ),
            (
                "declaration-source-forms",
                dataclasses.replace(green, declaration_source_form_differences=1),
            ),
            (
                "callable-visibility",
                dataclasses.replace(green, callable_visibility_mismatch_rows=1),
            ),
            (
                "prototype-or-named-declarations",
                dataclasses.replace(
                    green, prototype_or_named_declaration_mismatch_rows=1
                ),
            ),
            (
                "record-byte-layouts",
                dataclasses.replace(green, record_byte_layout_mismatch_rows=1),
            ),
            (
                "callable-ownership-routing",
                dataclasses.replace(
                    green,
                    deferred_owner_groups=(
                        dataclasses.replace(
                            green.deferred_owner_groups[0],
                            linkage_owner_family="libc.posix-runtime",
                        ),
                    ),
                ),
            ),
        )
        self.assertEqual(
            tuple(identifier for identifier, _facts in cases),
            contract.required_dimensions,
        )
        for expected_blocker, facts in cases:
            with self.subTest(blocker=expected_blocker):
                assessment = self.assess(facts)
                self.assertFalse(assessment["complete"])
                self.assertIn(expected_blocker, assessment["blockers"])

    def test_recorded_scope_cuts_account_for_missing_reference_names(self) -> None:
        green = self.green_facts()
        cut = dataclasses.replace(
            green,
            scope_cut_callable_count=7,
            missing_reference_declaration_name_count=7,
            missing_reference_declaration_record_count=49,
        )
        self.assertTrue(self.assess(cut)["complete"])
        for facts in (
            dataclasses.replace(cut, scope_cut_callable_count=6),
            dataclasses.replace(cut, missing_reference_declaration_record_count=0),
            dataclasses.replace(green, missing_reference_declaration_name_count=7, missing_reference_declaration_record_count=49),
        ):
            with self.subTest(facts=facts):
                assessment = self.assess(facts)
                self.assertFalse(assessment["complete"])
                self.assertIn("callable-ownership-routing", assessment["blockers"])

    def test_provider_gaps_do_not_block_green_header_assessment(self) -> None:
        facts = self.green_facts()
        assessment = self.assess(facts)
        current_report = self.current_report()
        downstream = current_report["downstream_provider_archive_obligations"]
        assert isinstance(downstream, dict)

        self.assertTrue(assessment["complete"])
        self.assertEqual(assessment["blockers"], [])
        self.assertEqual(len(facts.expected_deferred_callable_names), 2)
        self.assertFalse(downstream["final_provider_archive_closure_complete"])
        self.assertFalse(downstream["selected_provider_linkage_audit_complete"])
        self.assertNotIn(
            "unprovided_callable_count",
            AGGREGATE.HeaderFoundationCompletionFacts.__dataclass_fields__,
        )
        self.assertNotIn(
            "selected_provider_linkage_audit_complete",
            AGGREGATE.HeaderFoundationCompletionFacts.__dataclass_fields__,
        )
        self.assertNotIn(
            "archive_extraction_complete",
            AGGREGATE.HeaderFoundationCompletionFacts.__dataclass_fields__,
        )

    def test_unavailable_provider_metadata_cannot_block_a_built_header_assessment(self) -> None:
        """The assessment builder admits only header facts, not C-ABI metadata."""

        reports = self.reports_with_green_header_dimensions()

        def unavailable(foundation):
            provider_audit = foundation.pop("selected_callable_provider_linkage_audit")
            assert isinstance(provider_audit, dict)
            disposition = foundation["callable_disposition"]
            assert isinstance(disposition, dict)
            disposition.pop("final_provider_archive_closure_complete")
            # This is downstream provider metadata, not a routing fact.
            disposition["unprovided_callable_count"] = "unavailable"

        def complete(foundation):
            provider_audit = foundation["selected_callable_provider_linkage_audit"]
            disposition = foundation["callable_disposition"]
            assert isinstance(provider_audit, dict)
            assert isinstance(disposition, dict)
            provider_audit["full_callable_closure"] = True
            disposition["final_provider_archive_closure_complete"] = True

        variants = (
            ("unavailable", unavailable, "unavailable", False),
            ("incomplete", lambda _foundation: None, "incomplete", True),
            ("complete", complete, "complete", True),
        )
        expected_assessment = None
        for name, mutate, expected_state, expected_available in variants:
            with self.subTest(provider_evidence=name):
                foundation = AGGREGATE.load_toml(AGGREGATE.FOUNDATION_PATH)
                mutate(foundation)
                facts, assessment = AGGREGATE.build_header_completion_assessment(
                    foundation, reports
                )
                self.assertTrue(assessment["complete"])
                if expected_assessment is None:
                    expected_assessment = assessment
                else:
                    self.assertEqual(assessment, expected_assessment)

                downstream = AGGREGATE.downstream_provider_archive_obligations(
                    foundation, facts, self.assessment_contract()
                )
                self.assertEqual(
                    downstream["provider_archive_evidence_state"], expected_state
                )
                self.assertEqual(
                    downstream["selected_provider_linkage_audit_available"],
                    expected_available,
                )
                self.assertEqual(
                    downstream["final_provider_archive_closure_available"],
                    expected_available,
                )
                if not expected_available:
                    self.assertFalse(
                        downstream["selected_provider_linkage_audit_complete"]
                    )
                    self.assertFalse(
                        downstream["final_provider_archive_closure_complete"])
                else:
                    expected_complete = expected_state == "complete"
                    self.assertEqual(
                        downstream["selected_provider_linkage_audit_complete"],
                        expected_complete,
                    )
                    self.assertEqual(
                        downstream["final_provider_archive_closure_complete"],
                        expected_complete,
                    )

        broken_routing = AGGREGATE.load_toml(AGGREGATE.FOUNDATION_PATH)
        disposition = broken_routing["callable_disposition"]
        assert isinstance(disposition, dict)
        disposition["report"] = "compat/x86_64/generated/missing-disposition.json"
        with self.assertRaisesRegex(AGGREGATE.AggregateError, "callable disposition"):
            AGGREGATE.build_header_completion_assessment(broken_routing, reports)

    def test_provider_success_cannot_compensate_for_a_header_mismatch(self) -> None:
        # The predicate has no provider/archive input. Even a hypothetical
        # complete provider closure cannot erase an identity mismatch.
        facts = dataclasses.replace(
            self.green_facts(), declaration_identity_mismatch_rows=1
        )
        assessment = self.assess(facts)
        self.assertFalse(assessment["complete"])
        self.assertIn("declaration-identity", assessment["blockers"])
        with self.assertRaises(TypeError):
            AGGREGATE.assess_header_foundation_completion(
                facts,
                self.assessment_contract(),
                {
                    "final_provider_archive_closure_complete": True,
                    "selected_provider_linkage_audit_complete": True,
                    "unprovided_callable_count": 0,
                },
            )

    def test_deferred_routing_rejects_missing_overlapping_and_wrong_owner_coverage(self) -> None:
        green = self.green_facts()
        group = green.deferred_owner_groups[0]
        cases = {
            "missing": dataclasses.replace(
                green,
                deferred_owner_groups=(
                    dataclasses.replace(group, members=("deferred_a",)),
                ),
            ),
            "overlapping": dataclasses.replace(
                green,
                deferred_owner_groups=(
                    group,
                    AGGREGATE.DeferredOwnerRouting(
                        identifier="overlap",
                        linkage_owner_family="libc.c-abi-compat",
                        linkage_owner_obligation="final-callable-provider-archive-closure",
                        members=("deferred_b",),
                    ),
                ),
            ),
            "wrong-owner": dataclasses.replace(
                green,
                deferred_owner_groups=(
                    dataclasses.replace(
                        group, linkage_owner_family="libc.text-math-locale-stdio"
                    ),
                ),
            ),
            "wrong-obligation": dataclasses.replace(
                green,
                deferred_owner_groups=(
                    dataclasses.replace(
                        group, linkage_owner_obligation="runtime-behavior"
                    ),
                ),
            ),
            "undispositioned": dataclasses.replace(
                green, undispositioned_candidate_callable_count=1
            ),
            "missing-reference": dataclasses.replace(
                green, missing_reference_declaration_name_count=1
            ),
            "missing-reference-record": dataclasses.replace(
                green, missing_reference_declaration_record_count=1
            ),
        }
        for name, facts in cases.items():
            with self.subTest(case=name):
                assessment = self.assess(facts)
                self.assertFalse(assessment["complete"])
                self.assertIn("callable-ownership-routing", assessment["blockers"])

    def test_accounted_incomplete_linkage_audit_is_explicit(self) -> None:
        inventory = AGGREGATE.load_json(AGGREGATE.HEADER_CALLABLE_INVENTORY_PATH)
        counts = inventory["summary"]["callable_provider_counts"]
        external_count = len(AGGREGATE.candidate_external_callable_names(inventory))
        default_count = counts["default_static"]
        report = {
            "schema": "crabc.x86_64-header-callable-linkage-audit/v2",
            "inventory_schema": "crabc.x86_64-header-callable-inventory-report/v2",
            "scope": {
                "family_promotion": False,
                "feature_archive_profiles_extracted_here": False,
                "feature_archive_provider_accounting": True,
                "public_support": False,
                "uses_whole_archive": False,
            },
            "external_callable_count": external_count,
            "ratcheted_external_callable_count": default_count,
            "summary": {
                "callable_provider_counts": counts,
                "complete": False,
                "extraction_status_counts": {"extracted": default_count},
                "incomplete_reasons": [
                    "static export complement is nonempty",
                    "one or more candidate external callables have no declared archive provider",
                ],
                "static_export_complement_count": external_count - default_count,
            },
        }
        AGGREGATE.validate_accounted_incomplete_linkage_audit_report(report)

        changed = copy.deepcopy(report)
        summary = changed["summary"]
        assert isinstance(summary, dict)
        summary["complete"] = True
        with self.assertRaisesRegex(AGGREGATE.AggregateError, "must remain incomplete"):
            AGGREGATE.validate_accounted_incomplete_linkage_audit_report(changed)

        for field in ("callable_provider_counts", "extraction_status_counts", "static_export_complement_count"):
            with self.subTest(stale_summary=field):
                changed = copy.deepcopy(report)
                if field == "callable_provider_counts":
                    changed["summary"][field]["declared_unverified_feature_archives"] -= 1
                elif field == "extraction_status_counts":
                    changed["summary"][field] = {"extracted": default_count - 1, "not-extracted": 1}
                else:
                    changed["summary"][field] += 1
                with self.assertRaisesRegex(AGGREGATE.AggregateError, "must remain incomplete"):
                    AGGREGATE.validate_accounted_incomplete_linkage_audit_report(changed)

    def test_runner_list_is_safe_complete_and_has_no_dispatcher_recursion(self) -> None:
        runners = AGGREGATE.runner_paths()

        self.assertEqual(len(runners), len(set(runners)))
        self.assertGreaterEqual(len(runners), 55)
        self.assertTrue(all(path.endswith(".sh") for path in runners))
        self.assertTrue(all(not path.startswith("/") and ".." not in Path(path).parts for path in runners))
        self.assertIn("compat/x86_64/run_header_abi_matrix.sh", runners)
        self.assertIn("compat/x86_64/run_header_record_layout_matrix.sh", runners)
        self.assertIn("compat/x86_64/run_project_header_extension_policy.sh", runners)
        self.assertIn("compat/x86_64/run_time_header_abi.sh", runners)

    def test_checked_output_rejects_drift(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            report_path = Path(temporary) / "report.json"
            report_path.write_text("{}\n", encoding="utf-8")
            with self.assertRaisesRegex(AGGREGATE.AggregateError, "output drifted"):
                AGGREGATE.check_output(AGGREGATE.build_report(), report_path)

    def test_runner_is_a_checked_native_boundary(self) -> None:
        completed = subprocess.run(
            ["bash", "-n", str(RUNNER)],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        source = RUNNER.read_text(encoding="utf-8")
        self.assertIn("--runner-contract-list", source)
        self.assertIn("--check", source)
        self.assertIn("--check-accounted-incomplete-linkage-audit", source)
        self.assertIn("ACCOUNTED-INCOMPLETE", source)
        self.assertNotIn("dev-x86_64.sh", source)
        self.assertIn("family promotion", source)


if __name__ == "__main__":
    unittest.main()
