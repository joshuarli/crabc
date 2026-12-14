#!/usr/bin/env python3
"""Focused tests for the target-local x86-64 source-map ratchet."""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import sys
import unittest
from pathlib import Path

TEST_ENVIRONMENT = "linux-host"


ROOT = Path(__file__).resolve().parents[3]
CONTRACT_PATH = ROOT / "compat/allocator/x86_64-source-map-v3.5.0.json"
FULL_LARGE_UNMAPPED_SCHEMA = (
    ROOT
    / "compat/allocator/x86_64-dynamic-full-large-unmapped-reabandon-evidence-v3.5.0.json"
)
FULL_LARGE_HOMOGENEOUS_AGGREGATE_SCHEMA = (
    ROOT
    / "compat/allocator/x86_64-dynamic-full-large-homogeneous-aggregate-evidence-v3.5.0.json"
)
FULL_MEDIUM_HOMOGENEOUS_AGGREGATE_SCHEMA = (
    ROOT
    / "compat/allocator/x86_64-dynamic-full-medium-homogeneous-aggregate-evidence-v3.5.0.json"
)
FULL_NON_DIRECT_SMALL_HOMOGENEOUS_AGGREGATE_SCHEMA = (
    ROOT
    / "compat/allocator/x86_64-dynamic-full-non-direct-small-homogeneous-aggregate-evidence-v3.5.0.json"
)
LATER_THREAD_EXIT_FULL_DIRECT_SMALL_PAGES_SCHEMA = (
    ROOT
    / "compat/allocator/x86_64-later-thread-exit-full-direct-small-pages-evidence-v3.5.0.json"
)
LIVE_OWNER_FULL_MEDIUM_REMOTE_RELEASE_SCHEMA = (
    ROOT
    / "compat/allocator/x86_64-live-owner-full-medium-remote-release-evidence-v3.5.0.json"
)
LIVE_OWNER_FULL_MEDIUM_ONE_REMOTE_UNFULL_REUSE_SCHEMA = (
    ROOT
    / "compat/allocator/x86_64-live-owner-full-medium-one-remote-unfull-reuse-evidence-v3.5.0.json"
)
DYNAMIC_NONFULL_REGULAR_PAGES_DISTINCT_BIN_AGGREGATE_SCHEMA = (
    ROOT
    / "compat/allocator/x86_64-dynamic-nonfull-regular-pages-distinct-bin-aggregate-evidence-v3.5.0.json"
)
SCRIPT_PATH = ROOT / "compat/allocator/x86_64_source_map.py"
SPEC = importlib.util.spec_from_file_location("crabc_x86_64_source_map", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
SOURCE_MAP = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = SOURCE_MAP
SPEC.loader.exec_module(SOURCE_MAP)
ARCHIVE_PATH = Path(os.environ.get("CRABC_MIMALLOC_SOURCE_MAP_ARCHIVE", SOURCE_MAP.DEFAULT_ARCHIVE_PATH))


@unittest.skipUnless(
    ARCHIVE_PATH.is_file(),
    "native allocator oracle has not populated the pinned source archive cache",
)
class X86_64SourceMapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
        cls.pin = SOURCE_MAP.load_mimalloc_pin()
        cls.sources = SOURCE_MAP.read_pinned_sources(
            ARCHIVE_PATH,
            cls.pin,
            SOURCE_MAP.source_members_from_contract(cls.contract),
        )

    def test_checked_in_contract_matches_the_verified_pinned_sources(self) -> None:
        SOURCE_MAP.validate_contract(self.contract, self.pin, self.sources)

    def test_arm_map_preserves_source_checks_without_claiming_x86_execution(self) -> None:
        contract = SOURCE_MAP.load_contract("aarch64")
        SOURCE_MAP.validate_contract(contract, self.pin, self.sources, "aarch64")
        result = SOURCE_MAP.checked_contract_result(ARCHIVE_PATH, "aarch64")
        self.assertEqual(result["target"]["architecture"], "aarch64")
        self.assertEqual(result["status_counts"], self.contract["ratchet"]["status_counts"])
        altered = copy.deepcopy(contract)
        altered["units"][3]["id"] = "x86-64-width-and-bit-operations"
        with self.assertRaises(SOURCE_MAP.SourceMapError):
            SOURCE_MAP.validate_contract(altered, self.pin, self.sources, "aarch64")
        altered = copy.deepcopy(contract)
        altered["units"][3]["source_anchor"]["sha256"] = "0" * 64
        with self.assertRaises(SOURCE_MAP.SourceMapError):
            SOURCE_MAP.validate_contract(altered, self.pin, self.sources, "aarch64")

    def test_callable_validator_returns_a_scoped_checked_result(self) -> None:
        result = SOURCE_MAP.checked_contract_result(ARCHIVE_PATH)
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["profile"], "linux-x86_64-mimalloc-engine-parity")
        self.assertEqual(result["overall_status"], "incomplete")
        self.assertEqual(result["target"], self.contract["target_context"])
        self.assertEqual(result["source_member_count"], 34)
        self.assertEqual(result["unit_count"], 34)
        self.assertEqual(result["unfinished_unit_count"], 28)
        self.assertEqual(result["status_counts"], self.contract["ratchet"]["status_counts"])
        self.assertEqual(
            result["contract"]["path"],
            "compat/allocator/x86_64-source-map-v3.5.0.json",
        )
        self.assertIn("does not establish", result["scope"])

    def test_contract_is_architecture_qualified_and_explicitly_incomplete(self) -> None:
        self.assertEqual(self.contract["format"], 1)
        self.assertEqual(self.contract["kind"], "mimalloc-x86_64-engine-source-map")
        self.assertEqual(self.contract["maturity"], "source-map-ratchet-foundation")
        self.assertEqual(
            self.contract["target_context"],
            {
                "architecture": "x86_64",
                "endianness": "little",
                "rust_target": "x86_64-unknown-linux-musl",
                "system": "linux",
            },
        )
        self.assertEqual(self.contract["overall"]["status"], "incomplete")
        self.assertEqual(
            self.contract["boundary"],
            {
                "native_execution": "not-assessed",
                "public_c_api": "excluded",
                "public_runtime_integration": "excluded",
                "source_map_scope": "private-engine-evidence-only",
            },
        )
        self.assertNotIn("aarch64", json.dumps(self.contract, sort_keys=True).lower())

    def test_source_records_and_anchor_ranges_are_pinned(self) -> None:
        source_records = self.contract["source"]["members"]
        self.assertEqual(
            [record["member"] for record in source_records],
            list(SOURCE_MAP.REQUIRED_SOURCE_MEMBERS),
        )
        self.assertEqual(len(source_records), 34)
        for unit in self.contract["units"]:
            anchor = unit["source_anchor"]
            self.assertEqual(
                anchor["sha256"],
                SOURCE_MAP.sha256_bytes(
                    SOURCE_MAP.source_range(
                        self.sources[anchor["member"]],
                        anchor["start_line"],
                        anchor["end_line"],
                    )
                ),
            )

    def test_duplicate_source_member_anchor_is_rejected(self) -> None:
        malformed = copy.deepcopy(self.contract)
        duplicate = malformed["units"][1]["source_anchor"]
        duplicate["member"] = "include/mimalloc.h"
        duplicate["start_line"] = 109
        duplicate["end_line"] = 220
        duplicate["sha256"] = SOURCE_MAP.sha256_bytes(
            SOURCE_MAP.source_range(self.sources["include/mimalloc.h"], 109, 220)
        )
        with self.assertRaisesRegex(
            SOURCE_MAP.SourceMapError,
            "cover each reviewed source member exactly once",
        ):
            SOURCE_MAP.validate_contract(malformed, self.pin, self.sources)

    def test_each_status_is_present_without_upgrading_the_whole_profile(self) -> None:
        self.assertEqual(
            self.contract["ratchet"]["status_counts"],
            {
                "implemented": 3,
                "inapplicable": 3,
                "not-started": 3,
                "partial": 25,
            },
        )
        implemented = [
            unit["id"] for unit in self.contract["units"] if unit["status"] == "implemented"
        ]
        self.assertEqual(implemented, ["x86-64-width-and-bit-operations", "bitmap-algorithms", "bitmap-layout"])
        self.assertGreater(self.contract["ratchet"]["unfinished_unit_count"], 0)

    def test_option_processing_partial_owner_pins_descriptors_output_and_startup_order(self) -> None:
        option_processing = next(
            unit for unit in self.contract["units"] if unit["id"] == "option-processing"
        )
        self.assertEqual(option_processing["status"], "partial")
        self.assertEqual(
            option_processing["rust_modules"],
            [
                "crabc_mimalloc::config",
                "crabc_mimalloc::diagnostic_output",
                "crabc_mimalloc::os",
                "crabc_mimalloc::runtime_destroy",
            ],
        )
        self.assertIn("show_errors/show_stats/verbose/max_warnings", option_processing["difference"])
        self.assertIn("16 KiB delayed output", option_processing["difference"])
        self.assertIn("caller-supplied source-shaped fputs primitive", option_processing["difference"])
        self.assertIn("short-write/error transport parity", option_processing["difference"])
        self.assertIn("private x86 runtime relation", option_processing["difference"])
        self.assertIn("source-option-route reentry", option_processing["difference"])
        self.assertIn("selected x86 libc startup", option_processing["difference"])
        self.assertIn("mi_register_output ABI", option_processing["difference"])
        self.assertIn("atomic.h", option_processing["difference"])
        self.assertIn("18 selected signed VM descriptors", option_processing["difference"])
        self.assertIn("destroy_on_exit_raw", option_processing["difference"])
        self.assertIn("Automatic/Explicit action selection", option_processing["difference"])
        self.assertIn("automatic finalizer remains retaining", option_processing["difference"])

        options = self.sources["src/options.c"]
        atomic = self.sources["include/mimalloc/atomic.h"]
        init = self.sources["src/init.c"]
        prim = self.sources["include/mimalloc/prim.h"]
        unix_prim = self.sources["src/prim/unix/prim.c"]

        def assert_contract_bound(member: str, source: bytes, anchor: bytes) -> None:
            self.assertIn(anchor, source)
            changed_sources = dict(self.sources)
            changed_sources[member] = source.replace(anchor, b"source-anchor-drift", 1)
            with self.assertRaisesRegex(SOURCE_MAP.SourceMapError, "source anchor drifted"):
                SOURCE_MAP.validate_units(self.contract, changed_sources)

        anchors = (
            b"{ 0, MI_OPTION_UNINIT, MI_OPTION(show_errors) },",
            b"{ MI_DEFAULT_VERBOSE, MI_OPTION_UNINIT, MI_OPTION(verbose) },",
            b"{ 32,  MI_OPTION_UNINIT, MI_OPTION(max_warnings) },",
            b"{ 0,   MI_OPTION_UNINIT, MI_OPTION(destroy_on_exit)},",
            b"#define MI_MAX_DELAY_OUTPUT ((size_t)(16*1024))",
            b"mi_out_buf_flush(out,true,arg);",
            b"if (mi_max_warning_count >= 0 && (long)mi_atomic_increment_acq_rel(&warning_count) > mi_max_warning_count) return;",
        )
        for anchor in anchors:
            with self.subTest(anchor=anchor):
                assert_contract_bound("src/options.c", options, anchor)

        self.assertLess(
            options.index(b"MI_OPTION_LEGACY(disallow_os_alloc,limit_os_alloc)"),
            options.index(b"MI_OPTION(destroy_on_exit)"),
        )
        self.assertLess(
            options.index(b"MI_OPTION(destroy_on_exit)"),
            options.index(b"MI_OPTION(arena_reserve)"),
        )

        assert_contract_bound(
            "include/mimalloc/atomic.h",
            atomic,
            b"#define mi_atomic_increment_acq_rel(p)           mi_atomic_add_acq_rel(p,(uintptr_t)1)",
        )

        fputs = options[options.index(b"void _mi_fputs"):options.index(b"static void mi_vfprintf")]
        prefix_dispatch = b"if (prefix != NULL) out(prefix, arg);"
        body_dispatch = b"out(message, arg);"
        self.assertLess(fputs.index(prefix_dispatch), fputs.index(body_dispatch))
        assert_contract_bound("src/options.c", options, prefix_dispatch)

        assert_contract_bound("include/mimalloc/prim.h", prim, b"void _mi_prim_out_stderr( const char* msg );")
        options_init = b"_mi_options_init();"
        os_init = b"_mi_os_init();"
        auto_setup = b"mi_process_setup_auto_thread_done();"
        post_init = b"_mi_options_post_init();"
        self.assertLess(init.index(options_init), init.index(os_init))
        self.assertLess(init.index(auto_setup), init.index(post_init))
        assert_contract_bound("src/init.c", init, options_init)
        assert_contract_bound("src/init.c", init, auto_setup)
        assert_contract_bound("src/prim/unix/prim.c", unix_prim, b"fputs(msg,stderr);")

    def test_ordinary_allocation_scope_records_private_expand_and_recalloc_slices(self) -> None:
        ordinary = next(
            unit for unit in self.contract["units"] if unit["id"] == "ordinary-allocation-paths"
        )
        self.assertEqual(ordinary["status"], "partial")
        self.assertIn("no-padding mi_expand", ordinary["difference"])
        self.assertIn("mi_recalloc", ordinary["difference"])
        self.assertIn("caller-managed private single-thread lifecycle", ordinary["difference"])
        self.assertLessEqual(ordinary["source_anchor"]["start_line"], 204)
        self.assertGreaterEqual(ordinary["source_anchor"]["end_line"], 483)

    def test_bitmap_source_floors_cannot_shrink_even_with_recomputed_anchor_hashes(self) -> None:
        for unit_id in ("bitmap-algorithms", "bitmap-layout"):
            changed = copy.deepcopy(self.contract)
            unit = next(unit for unit in changed["units"] if unit["id"] == unit_id)
            anchor = unit["source_anchor"]
            anchor["end_line"] -= 1
            anchor["sha256"] = SOURCE_MAP.sha256_bytes(SOURCE_MAP.source_range(
                self.sources[anchor["member"]], anchor["start_line"], anchor["end_line"]
            ))
            with self.subTest(unit=unit_id), self.assertRaisesRegex(
                SOURCE_MAP.SourceMapError, "shrank its reviewed source boundary"
            ):
                SOURCE_MAP.validate_units(changed, self.sources)

    def test_bitmap_promotion_does_not_allow_statistics_or_allocator_unit_promotion(self) -> None:
        changed = copy.deepcopy(self.contract)
        unit = next(unit for unit in changed["units"] if unit["id"] == "statistics-collection")
        unit["status"] = "implemented"
        with self.assertRaisesRegex(SOURCE_MAP.SourceMapError, "reviewed ratchet expansion"):
            SOURCE_MAP.validate_units(changed, self.sources)

    def test_statistics_collection_maps_the_selected_private_owner_events(self) -> None:
        statistics = next(
            unit for unit in self.contract["units"] if unit["id"] == "statistics-collection"
        )
        self.assertEqual(statistics["status"], "partial")
        self.assertEqual(
            statistics["rust_modules"],
            [
                "crabc_mimalloc::arena",
                "crabc_mimalloc::arena_owned",
                "crabc_mimalloc::bitmap",
                "crabc_mimalloc::diagnostic_output",
                "crabc_mimalloc::single_thread",
                "crabc_mimalloc::statistics",
                "crabc_mimalloc::subproc",
                "crabc_mimalloc::types",
            ],
        )
        for fragment in (
            "Each private `Theap`, `Heap`, and `MainSubprocess` owner",
            "reserved",
            "purge_calls",
            "arena_count",
            "arena_purges",
            "complete pinned v3.5.0 `mi_stats_t` image",
            "native C/Rust layout gate compares every member and tail offset",
            "selected MI_STAT=0 engine records",
            "selected mapped abandoned-page reclaim",
            "clear-once bitmap busy waits",
            "mapped binned bitmap chunk-bin transitions",
            "per-field relaxed sampling/add/reset order",
            "No public `mi_stats_t` ABI",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, statistics["difference"])
        for evidence in (
            "compat/allocator/m2-vm-x86_64-v3.5.0.fragment.json",
            "compat/allocator/m2_arena_owned_x86_64.c",
            "compat/allocator/m2_vm_x86_64.py",
            "compat/allocator/run.py",
            "compat/allocator/test_m2_vm_x86_64.py",
            "crabc-mimalloc/src/arena.rs",
            "crabc-mimalloc/src/arena_owned.rs",
            "crabc-mimalloc/src/arena_purge.rs",
            "crabc-mimalloc/src/abandoned.rs",
            "crabc-mimalloc/src/bitmap.rs",
            "crabc-mimalloc/src/bitmap_native_tests.rs",
            "crabc-mimalloc/src/diagnostic_output.rs",
            "compat/allocator/tests/test_x86_64_diagnostic_output_owner_evidence.py",
            "compat/allocator/x86_64_diagnostic_output_owner_evidence.py",
            "compat/allocator/x86_64_diagnostic_output_owner_oracle.c",
            "crabc-mimalloc/src/single_thread.rs",
            "crabc-mimalloc/src/statistics.rs",
            "crabc-mimalloc/src/subproc.rs",
            "crabc-mimalloc/src/types.rs",
        ):
            with self.subTest(evidence=evidence):
                self.assertIn(evidence, statistics["evidence"])
        counter = b"void __mi_stat_counter_increase_mt(mi_stat_counter_t* stat, size_t amount)"
        self.assertIn(counter, self.sources["src/stats.c"])
        changed_sources = dict(self.sources)
        changed_sources["src/stats.c"] = changed_sources["src/stats.c"].replace(
            counter, b"source-counter-drift", 1
        )
        with self.assertRaisesRegex(SOURCE_MAP.SourceMapError, "source anchor drifted"):
            SOURCE_MAP.validate_units(self.contract, changed_sources)

    def test_aligned_allocation_scope_records_bounded_overalloc_realloc_evidence(self) -> None:
        aligned = next(
            unit for unit in self.contract["units"] if unit["id"] == "aligned-allocation-paths"
        )
        self.assertEqual(aligned["status"], "partial")
        self.assertIn("29-value native x86-64 private differential", aligned["difference"])
        for evidence in (
            "compat/allocator/x86_64_aligned_overalloc_realloc_evidence.py",
            "compat/allocator/x86_64-aligned-overalloc-realloc-evidence-v3.5.0.json",
            "compat/allocator/tests/test_x86_64_aligned_overalloc_realloc_evidence.py",
        ):
            self.assertIn(evidence, aligned["evidence"])
        for fragment in (
            "33-byte offset-aligned request",
            "interior-base recovery",
            "aligned ceil-half reuse",
            "zeroed growth",
            "terminal PageMap/arena-page/slice release",
        ):
            self.assertIn(fragment, aligned["difference"])

    def test_regular_small_differential_maps_each_selected_engine_boundary(self) -> None:
        units = {
            unit["id"]: unit
            for unit in self.contract["units"]
            if unit["id"]
            in {
                "ordinary-allocation-paths",
                "local-and-remote-free",
                "arena-lifecycle",
                "page-map-lifecycle",
                "page-queue-kernels",
                "page-lifecycle",
                "thread-local-heap-lifecycle",
            }
        }
        self.assertEqual(len(units), 7)
        for unit in units.values():
            with self.subTest(unit=unit["id"]):
                self.assertEqual(unit["status"], "partial")
                self.assertIn(
                    "compat/allocator/x86_64_regular_small_evidence.py",
                    unit["evidence"],
                )
                self.assertIn(
                    "compat/allocator/x86_64-regular-small-evidence-v3.5.0.json",
                    unit["evidence"],
                )
                self.assertIn(
                    "compat/allocator/tests/test_x86_64_regular_small_evidence.py",
                    unit["evidence"],
                )
        self.assertIn("1025-byte generic request", units["ordinary-allocation-paths"]["difference"])
        self.assertIn("saved address and exact one-slice span", units["page-map-lifecycle"]["difference"])
        self.assertIn("queue stay single-member", units["page-queue-kernels"]["difference"])
        self.assertLessEqual(units["thread-local-heap-lifecycle"]["source_anchor"]["start_line"], 123)

    def test_direct_small_full_regular_retire_lane_is_limited_to_local_engine_boundaries(
        self,
    ) -> None:
        reviewed_unit_ids = {
            "ordinary-allocation-paths",
            "local-and-remote-free",
            "arena-lifecycle",
            "page-map-lifecycle",
            "page-queue-kernels",
            "page-lifecycle",
            "thread-local-heap-lifecycle",
        }
        lane_evidence = {
            "compat/allocator/tests/test_x86_64_direct_small_full_retire_evidence.py",
            "compat/allocator/x86_64-direct-small-full-retire-evidence-v3.5.0.json",
            "compat/allocator/x86_64_direct_small_full_retire_evidence.py",
        }
        units = {unit["id"]: unit for unit in self.contract["units"]}

        self.assertEqual(
            {
                unit_id
                for unit_id, unit in units.items()
                if lane_evidence <= set(unit["evidence"])
            },
            reviewed_unit_ids,
        )
        for evidence in lane_evidence:
            with self.subTest(evidence=evidence):
                self.assertEqual(
                    {
                        unit_id
                        for unit_id, unit in units.items()
                        if evidence in unit["evidence"]
                    },
                    reviewed_unit_ids,
                )
        for unit_id in reviewed_unit_ids:
            with self.subTest(unit=unit_id):
                unit = units[unit_id]
                self.assertEqual(unit["status"], "partial")
                self.assertIn("1024-byte direct-small page", unit["difference"])
                self.assertIn("ordinary regular bin", unit["difference"])
                self.assertIn("`retire_expire == 16`", unit["difference"])
                self.assertIn("`BIN_FULL`", unit["difference"])
                self.assertIn("unfull, remote, thread-exit", unit["difference"])

    def test_dynamic_full_medium_homogeneous_aggregate_lane_is_scoped_to_reviewed_units(
        self,
    ) -> None:
        reviewed_unit_ids = {
            "local-and-remote-free",
            "arena-lifecycle",
            "page-map-lifecycle",
            "page-queue-kernels",
            "page-lifecycle",
            "thread-local-heap-lifecycle",
        }
        lane_evidence = {
            "compat/allocator/tests/test_x86_64_dynamic_full_medium_homogeneous_aggregate_evidence.py",
            "compat/allocator/x86_64-dynamic-full-medium-homogeneous-aggregate-evidence-v3.5.0.json",
            "compat/allocator/x86_64_dynamic_full_medium_homogeneous_aggregate_evidence.py",
        }
        units = {unit["id"]: unit for unit in self.contract["units"]}
        self.assertEqual(
            {
                unit_id
                for unit_id, unit in units.items()
                if lane_evidence <= set(unit["evidence"])
            },
            reviewed_unit_ids,
        )
        schema = json.loads(
            FULL_MEDIUM_HOMOGENEOUS_AGGREGATE_SCHEMA.read_text(encoding="utf-8")
        )
        expected = schema["trace"]["expected_values"]
        self.assertEqual(
            expected[
                "trace.dynamic_full_medium_homogeneous_aggregate.request_size"
            ],
            10248,
        )
        self.assertEqual(
            expected[
                "trace.dynamic_full_medium_homogeneous_aggregate.block_size"
            ],
            12288,
        )
        self.assertEqual(
            expected["trace.dynamic_full_medium_homogeneous_aggregate.reserved"],
            42,
        )
        self.assertEqual(
            expected[
                "trace.dynamic_full_medium_homogeneous_aggregate.slice_count"
            ],
            8,
        )

        for page in ("page0", "page1"):
            with self.subTest(page=page):
                self.assertEqual(
                    expected[
                        f"trace.dynamic_full_medium_homogeneous_aggregate.{page}.unmapped_prefix_free_count"
                    ],
                    5,
                )
                self.assertEqual(
                    expected[
                        f"trace.dynamic_full_medium_homogeneous_aggregate.{page}.used_after_unmapped_prefix"
                    ],
                    37,
                )
                self.assertEqual(
                    expected[
                        f"trace.dynamic_full_medium_homogeneous_aggregate.{page}.used_after_reabandon_boundary"
                    ],
                    36,
                )
        for unit_id in reviewed_unit_ids:
            with self.subTest(unit=unit_id):
                unit = units[unit_id]
                self.assertEqual(unit["status"], "partial")

    def test_dynamic_full_non_direct_small_homogeneous_aggregate_lane_is_scoped_to_reviewed_units(
        self,
    ):
        reviewed_unit_ids = {
            "local-and-remote-free",
            "arena-lifecycle",
            "page-map-lifecycle",
            "page-queue-kernels",
            "page-lifecycle",
            "thread-local-heap-lifecycle",
        }
        lane_evidence = {
            "compat/allocator/tests/test_x86_64_dynamic_full_non_direct_small_homogeneous_aggregate_evidence.py",
            "compat/allocator/x86_64-dynamic-full-non-direct-small-homogeneous-aggregate-evidence-v3.5.0.json",
            "compat/allocator/x86_64_dynamic_full_non_direct_small_homogeneous_aggregate_evidence.py",
        }
        units = {unit["id"]: unit for unit in self.contract["units"]}
        self.assertEqual(
            {
                unit_id
                for unit_id, unit in units.items()
                if lane_evidence <= set(unit["evidence"])
            },
            reviewed_unit_ids,
        )
        schema = json.loads(
            FULL_NON_DIRECT_SMALL_HOMOGENEOUS_AGGREGATE_SCHEMA.read_text(encoding="utf-8")
        )
        expected = schema["trace"]["expected_values"]
        self.assertEqual(
            expected[
                "trace.dynamic_full_non_direct_small_homogeneous_aggregate.request_size"
            ],
            1032,
        )
        self.assertEqual(
            expected[
                "trace.dynamic_full_non_direct_small_homogeneous_aggregate.block_size"
            ],
            1280,
        )
        self.assertEqual(
            expected[
                "trace.dynamic_full_non_direct_small_homogeneous_aggregate.reserved"
            ],
            51,
        )
        self.assertEqual(
            expected[
                "trace.dynamic_full_non_direct_small_homogeneous_aggregate.slice_count"
            ],
            1,
        )

    def test_later_thread_exit_full_direct_small_pages_lane_is_scoped_to_reviewed_units(
        self,
    ) -> None:
        reviewed_unit_ids = {
            "local-and-remote-free",
            "arena-lifecycle",
            "page-map-lifecycle",
            "page-queue-kernels",
            "page-lifecycle",
            "thread-local-heap-lifecycle",
        }
        lane_evidence = {
            "compat/allocator/tests/test_x86_64_later_thread_exit_full_direct_small_pages_evidence.py",
            "compat/allocator/x86_64-later-thread-exit-full-direct-small-pages-evidence-v3.5.0.json",
            "compat/allocator/x86_64_later_thread_exit_full_direct_small_pages_evidence.py",
        }
        units = {unit["id"]: unit for unit in self.contract["units"]}
        self.assertEqual(
            {
                unit_id
                for unit_id, unit in units.items()
                if lane_evidence <= set(unit["evidence"])
            },
            reviewed_unit_ids,
        )
        for evidence in lane_evidence:
            with self.subTest(evidence=evidence):
                self.assertEqual(
                    {
                        unit_id
                        for unit_id, unit in units.items()
                        if evidence in unit["evidence"]
                    },
                    reviewed_unit_ids,
                )
        schema = json.loads(
            LATER_THREAD_EXIT_FULL_DIRECT_SMALL_PAGES_SCHEMA.read_text(encoding="utf-8")
        )
        expected = schema["trace"]["expected_values"]
        prefix = "trace.later_thread_exit_full_direct_small_pages"
        self.assertEqual(len(expected), 67)
        for leaf, value in (
            ("page_count", 2),
            ("request_size", 1024),
            ("block_size", 1024),
            ("capacity", 64),
            ("reserved", 64),
            ("slice_count", 1),
            ("direct_cache_range_start", 113),
            ("direct_cache_range_end", 128),
            ("abandoned_count_after_thread_done", 0),
            ("abandoned_count_after_first_terminal", 0),
            ("abandoned_count_after_second_boundary", 1),
            ("abandoned_count_after_final_terminal", 0),
        ):
            with self.subTest(field=leaf):
                self.assertEqual(expected[f"{prefix}.{leaf}"], value)
        for page in ("page0", "page1"):
            with self.subTest(page=page):
                self.assertEqual(
                    expected[f"{prefix}.{page}.unmapped_prefix_free_count"], 9
                )
                self.assertEqual(
                    expected[f"{prefix}.{page}.used_after_unmapped_prefix"], 56
                )
                self.assertEqual(
                    expected[f"{prefix}.{page}.used_after_reabandon_boundary"], 54
                )
                self.assertEqual(
                    expected[
                        f"{prefix}.{page}.arena_slice_released_after_terminal_free"
                    ],
                    1,
                )
        self.assertTrue(schema["scope"]["c_oracle_real_pthread_thread_done_and_join_required"])
        self.assertTrue(schema["scope"]["rust_later_main_typed_route_only"])
        self.assertTrue(schema["scope"]["rust_scoped_test_worker_and_join_observed"])
        self.assertFalse(
            schema["scope"]["rust_crabc_pthread_or_tls_callback_parity_claimed"]
        )
        for unit_id in reviewed_unit_ids:
            with self.subTest(unit=unit_id):
                self.assertEqual(units[unit_id]["status"], "partial")

    def test_dynamic_nonfull_regular_pages_distinct_bin_aggregate_lane_is_scoped_to_reviewed_units(
        self,
    ) -> None:
        reviewed_unit_ids = {
            "local-and-remote-free",
            "arena-lifecycle",
            "page-map-lifecycle",
            "page-queue-kernels",
            "page-lifecycle",
            "thread-local-heap-lifecycle",
        }
        lane_evidence = {
            "compat/allocator/tests/test_x86_64_dynamic_nonfull_regular_pages_distinct_bin_aggregate_evidence.py",
            "compat/allocator/x86_64-dynamic-nonfull-regular-pages-distinct-bin-aggregate-evidence-v3.5.0.json",
            "compat/allocator/x86_64_dynamic_nonfull_regular_pages_distinct_bin_aggregate_evidence.py",
        }
        units = {unit["id"]: unit for unit in self.contract["units"]}
        self.assertEqual(
            {
                unit_id
                for unit_id, unit in units.items()
                if lane_evidence <= set(unit["evidence"])
            },
            reviewed_unit_ids,
        )
        schema = json.loads(
            DYNAMIC_NONFULL_REGULAR_PAGES_DISTINCT_BIN_AGGREGATE_SCHEMA.read_text(
                encoding="utf-8"
            )
        )
        expected = schema["trace"]["expected_values"]
        prefix = "trace.dynamic_nonfull_regular_pages_distinct_bin_aggregate"
        global_trace_fields = {
            "full_retain_two",
            "arena_backed",
            "both_medium",
            "distinct_pages",
            "distinct_bins",
            "one_client_each_before_thread_done",
            "ordinary_queue_one_each_before_thread_done",
            "direct_cache_empty_before_thread_done",
            "no_remote_free_before_thread_done",
            "producer_thread_done_completed",
            "producer_joined_before_consumer_frees",
            "both_ordinary_queues_detached_after_thread_done",
        }
        page_after_exit = {
            "page_map_all_slices_registered_after_thread_done",
            "arena_page_bitmap_set_after_thread_done",
            "mapped_abandoned_after_thread_done",
            "dynamic_abandoned_bitmap_set_after_thread_done",
            "dynamic_abandoned_count_one_after_thread_done",
            "used_one_after_thread_done",
        }
        expected_keys = {f"{prefix}.{leaf}" for leaf in global_trace_fields}
        for page in ("page0", "page1"):
            expected_keys.update(f"{prefix}.{page}.{leaf}" for leaf in page_after_exit)
        expected_keys.update(
            {
                f"{prefix}.second_page_map_all_slices_unregistered_after_second_free",
                f"{prefix}.second_arena_page_bitmap_clear_after_second_free",
                f"{prefix}.second_arena_slice_released_after_second_free",
                f"{prefix}.second_dynamic_abandoned_bitmap_clear_after_second_free",
                f"{prefix}.second_dynamic_abandoned_count_zero_after_second_free",
                f"{prefix}.first_page_map_all_slices_registered_after_second_free",
                f"{prefix}.first_arena_page_bitmap_set_after_second_free",
                f"{prefix}.first_mapped_abandoned_after_second_free",
                f"{prefix}.first_dynamic_abandoned_bitmap_set_after_second_free",
                f"{prefix}.first_dynamic_abandoned_count_one_after_second_free",
                f"{prefix}.first_used_one_after_second_free",
                f"{prefix}.first_ordinary_queue_detached_after_second_free",
                f"{prefix}.first_page_map_all_slices_unregistered_after_final_free",
                f"{prefix}.first_arena_page_bitmap_clear_after_final_free",
                f"{prefix}.first_arena_slice_released_after_final_free",
                f"{prefix}.first_dynamic_abandoned_bitmap_clear_after_final_free",
                f"{prefix}.first_dynamic_abandoned_count_zero_after_final_free",
                f"{prefix}.route_empty_after_final_free",
                f"{prefix}.valid",
            }
        )
        self.assertEqual(set(expected), expected_keys)
        self.assertEqual(len(expected), 43)
        self.assertEqual(set(expected.values()), {1})
        for unit_id in reviewed_unit_ids:
            with self.subTest(unit=unit_id):
                self.assertEqual(units[unit_id]["status"], "partial")

    def test_remote_free_scopes_record_both_bounded_native_differentials(self) -> None:
        remote = next(
            unit for unit in self.contract["units"] if unit["id"] == "local-and-remote-free"
        )
        page = next(unit for unit in self.contract["units"] if unit["id"] == "page-lifecycle")
        arena = next(unit for unit in self.contract["units"] if unit["id"] == "arena-lifecycle")
        for unit in (remote, page):
            with self.subTest(unit=unit["id"]):
                self.assertEqual(unit["status"], "partial")
                self.assertIn("25-field native C/Rust differential", unit["difference"])
                self.assertIn("28-field native C/Rust differential", unit["difference"])
                self.assertIn("8-field native C/Rust differential", unit["difference"])
                self.assertIn("13-field native C/Rust differential", unit["difference"])
                self.assertIn("18-field native C/Rust differential", unit["difference"])
                self.assertIn("21-field native C/Rust differential", unit["difference"])
                self.assertIn("25-field native C/Rust differential", unit["difference"])
                self.assertIn("46-field native C/Rust differential", unit["difference"])
                self.assertIn("53-field native C/Rust differential", unit["difference"])
                self.assertIn("40-field native C/Rust differential", unit["difference"])
                self.assertIn("1025-byte ordinary regular-small arena page", unit["difference"])
                self.assertIn("quick-collect", unit["difference"])
                self.assertIn("same-Theap", unit["difference"])
                self.assertIn(
                    "compat/allocator/x86_64_aggregate_post_exit_evidence.py",
                    unit["evidence"],
                )
                self.assertIn(
                    "compat/allocator/x86_64-aggregate-post-exit-evidence-v3.5.0.json",
                    unit["evidence"],
                )
                self.assertIn(
                    "compat/allocator/tests/test_x86_64_aggregate_post_exit_evidence.py",
                    unit["evidence"],
                )
                self.assertIn(
                    "compat/allocator/x86_64_aggregate_still_live_evidence.py",
                    unit["evidence"],
                )
                self.assertIn(
                    "compat/allocator/x86_64-aggregate-still-live-evidence-v3.5.0.json",
                    unit["evidence"],
                )
                self.assertIn(
                    "compat/allocator/tests/test_x86_64_aggregate_still_live_evidence.py",
                    unit["evidence"],
                )
                self.assertIn(
                    "compat/allocator/x86_64_aggregate_same_bin_still_live_evidence.py",
                    unit["evidence"],
                )
                self.assertIn(
                    "compat/allocator/x86_64-aggregate-same-bin-still-live-evidence-v3.5.0.json",
                    unit["evidence"],
                )
                self.assertIn(
                    "compat/allocator/tests/test_x86_64_aggregate_same_bin_still_live_evidence.py",
                    unit["evidence"],
                )
                self.assertIn(
                    "compat/allocator/x86_64_remote_free_evidence.py", unit["evidence"]
                )
                self.assertIn(
                    "compat/allocator/tests/test_x86_64_remote_free_evidence.py",
                    unit["evidence"],
                )
                self.assertIn(
                    "compat/allocator/x86_64_direct_remote_evidence.py", unit["evidence"]
                )
                self.assertIn(
                    "compat/allocator/tests/test_x86_64_direct_remote_evidence.py",
                    unit["evidence"],
                )
                self.assertIn(
                    "compat/allocator/x86_64_mapped_reclaim_evidence.py", unit["evidence"]
                )
                self.assertIn(
                    "compat/allocator/tests/test_x86_64_mapped_reclaim_evidence.py",
                    unit["evidence"],
                )
                self.assertIn(
                    "compat/allocator/x86_64_unmapped_reabandon_evidence.py",
                    unit["evidence"],
                )
                self.assertIn(
                    "compat/allocator/x86_64_mapped_post_exit_evidence.py",
                    unit["evidence"],
                )
                self.assertIn(
                    "compat/allocator/x86_64-mapped-post-exit-evidence-v3.5.0.json",
                    unit["evidence"],
                )
                self.assertIn(
                    "compat/allocator/tests/test_x86_64_mapped_post_exit_evidence.py",
                    unit["evidence"],
                )
                self.assertIn(
                    "compat/allocator/tests/test_x86_64_unmapped_reabandon_evidence.py",
                    unit["evidence"],
                )
                self.assertIn(
                    "compat/allocator/x86_64_retired_prepass_evidence.py", unit["evidence"]
                )
                self.assertIn(
                    "compat/allocator/x86_64-retired-prepass-evidence-v3.5.0.json",
                    unit["evidence"],
                )
                self.assertIn(
                    "compat/allocator/tests/test_x86_64_retired_prepass_evidence.py",
                    unit["evidence"],
                )
                self.assertIn(
                    "compat/allocator/x86_64_regular_small_evidence.py",
                    unit["evidence"],
                )
                self.assertIn(
                    "compat/allocator/x86_64-regular-small-evidence-v3.5.0.json",
                    unit["evidence"],
                )
                self.assertIn(
                    "compat/allocator/tests/test_x86_64_regular_small_evidence.py",
                    unit["evidence"],
                )
        self.assertLessEqual(remote["source_anchor"]["start_line"], 44)
        self.assertGreaterEqual(remote["source_anchor"]["end_line"], 515)
        self.assertLessEqual(page["source_anchor"]["start_line"], 150)
        self.assertIn("None proves general asynchronous public free routing", remote["difference"])
        self.assertIn("None proves general page routing", page["difference"])
        self.assertGreaterEqual(arena["source_anchor"]["end_line"], 1409)
        self.assertIn("mapped-abandon bitmap transition", arena["difference"])
        self.assertIn("compat/allocator/x86_64_mapped_reclaim_evidence.py", arena["evidence"])
        self.assertIn("13-field C/Rust differential", arena["difference"])
        self.assertIn("compat/allocator/x86_64_unmapped_reabandon_evidence.py", arena["evidence"])
        self.assertIn("18-field C/Rust differential", arena["difference"])
        self.assertIn("21-field C/Rust differential", arena["difference"])
        self.assertIn("25-field C/Rust differential", arena["difference"])
        self.assertIn("46-field C/Rust differential", arena["difference"])
        self.assertIn("53-field C/Rust differential", arena["difference"])
        self.assertIn("40-field C/Rust differential", arena["difference"])
        self.assertIn("ordinary regular-small arena page", arena["difference"])
        self.assertIn("ordinary arena bitmap/exact slice release", arena["difference"])
        self.assertIn("compat/allocator/x86_64_mapped_post_exit_evidence.py", arena["evidence"])
        self.assertIn("compat/allocator/x86_64_retired_prepass_evidence.py", arena["evidence"])
        self.assertIn("compat/allocator/x86_64_aggregate_post_exit_evidence.py", arena["evidence"])
        self.assertIn("compat/allocator/x86_64_aggregate_still_live_evidence.py", arena["evidence"])
        self.assertIn(
            "compat/allocator/x86_64_aggregate_same_bin_still_live_evidence.py",
            arena["evidence"],
        )
        self.assertIn(
            "compat/allocator/x86_64-aggregate-still-live-evidence-v3.5.0.json",
            arena["evidence"],
        )
        self.assertIn(
            "compat/allocator/tests/test_x86_64_aggregate_still_live_evidence.py",
            arena["evidence"],
        )
        self.assertIn(
            "compat/allocator/x86_64-aggregate-same-bin-still-live-evidence-v3.5.0.json",
            arena["evidence"],
        )
        self.assertIn(
            "compat/allocator/tests/test_x86_64_aggregate_same_bin_still_live_evidence.py",
            arena["evidence"],
        )
        self.assertIn(
            "compat/allocator/x86_64_regular_small_evidence.py", arena["evidence"]
        )
        self.assertIn(
            "compat/allocator/x86_64-regular-small-evidence-v3.5.0.json",
            arena["evidence"],
        )
        self.assertIn(
            "compat/allocator/tests/test_x86_64_regular_small_evidence.py",
            arena["evidence"],
        )
        for terminal_field in (
            "page_map_unregistered_after_final_free",
            "arena_page_bitmap_clear_after_final_free",
            "arena_slice_released_after_final_free",
        ):
            self.assertIn(terminal_field, arena["difference"])

        initialization = next(
            unit
            for unit in self.contract["units"]
            if unit["id"] == "process-and-thread-initialization"
        )
        theap = next(
            unit
            for unit in self.contract["units"]
            if unit["id"] == "thread-local-heap-lifecycle"
        )
        for unit in (initialization, theap):
            self.assertEqual(unit["status"], "partial")
            self.assertIn("18-field native differential", unit["difference"])
            self.assertIn("21-field native differential", unit["difference"])
            self.assertIn("25-field native differential", unit["difference"])
            self.assertIn("46-field native differential", unit["difference"])
            self.assertIn("53-field native differential", unit["difference"])
            self.assertIn(
                "compat/allocator/x86_64_aggregate_post_exit_evidence.py",
                unit["evidence"],
            )
            self.assertIn(
                "compat/allocator/x86_64-aggregate-post-exit-evidence-v3.5.0.json",
                unit["evidence"],
            )
            self.assertIn(
                "compat/allocator/x86_64_aggregate_still_live_evidence.py",
                unit["evidence"],
            )
            self.assertIn(
                "compat/allocator/x86_64-aggregate-still-live-evidence-v3.5.0.json",
                unit["evidence"],
            )
            self.assertIn(
                "compat/allocator/tests/test_x86_64_aggregate_still_live_evidence.py",
                unit["evidence"],
            )
            self.assertIn(
                "compat/allocator/x86_64_aggregate_same_bin_still_live_evidence.py",
                unit["evidence"],
            )
            self.assertIn(
                "compat/allocator/x86_64-aggregate-same-bin-still-live-evidence-v3.5.0.json",
                unit["evidence"],
            )
            self.assertIn(
                "compat/allocator/tests/test_x86_64_aggregate_same_bin_still_live_evidence.py",
                unit["evidence"],
            )
            self.assertIn("compat/allocator/x86_64_retired_prepass_evidence.py", unit["evidence"])
            self.assertIn(
                "compat/allocator/x86_64-retired-prepass-evidence-v3.5.0.json",
                unit["evidence"],
            )
            self.assertIn("Theap/TLD teardown", unit["difference"])
            self.assertIn("compat/allocator/x86_64_mapped_post_exit_evidence.py", unit["evidence"])

        self.assertLessEqual(theap["source_anchor"]["start_line"], 123)
        self.assertIn("40-field native differential", theap["difference"])
        self.assertIn("same-Theap 1025-byte ordinary regular-small page", theap["difference"])
        self.assertIn("generic quick-collect/same-page reuse", theap["difference"])
        self.assertIn("compat/allocator/x86_64_regular_small_evidence.py", theap["evidence"])
        self.assertIn(
            "compat/allocator/x86_64-regular-small-evidence-v3.5.0.json",
            theap["evidence"],
        )
        self.assertIn(
            "compat/allocator/tests/test_x86_64_regular_small_evidence.py",
            theap["evidence"],
        )

    def test_full_non_direct_small_post_exit_lane_is_limited_to_its_reviewed_units(self) -> None:
        reviewed_unit_ids = {
            "local-and-remote-free",
            "arena-lifecycle",
            "process-and-thread-initialization",
            "page-map-lifecycle",
            "page-queue-kernels",
            "page-lifecycle",
            "thread-local-heap-lifecycle",
        }
        lane_evidence = {
            "compat/allocator/tests/test_x86_64_full_non_direct_small_force_collect_post_exit_evidence.py",
            "compat/allocator/x86_64-full-non-direct-small-force-collect-post-exit-evidence-v3.5.0.json",
            "compat/allocator/x86_64_full_non_direct_small_force_collect_post_exit_evidence.py",
        }
        main_heap_page_source = "crabc-mimalloc/src/main_heap_page.rs"
        main_heap_page_module = "crabc_mimalloc::main_heap_page"
        units = {unit["id"]: unit for unit in self.contract["units"]}

        self.assertEqual(
            {
                unit_id
                for unit_id, unit in units.items()
                if lane_evidence <= set(unit["evidence"])
            },
            reviewed_unit_ids,
        )
        for evidence in lane_evidence:
            with self.subTest(evidence=evidence):
                self.assertEqual(
                    {
                        unit_id
                        for unit_id, unit in units.items()
                        if evidence in unit["evidence"]
                    },
                    reviewed_unit_ids,
                )
        self.assertEqual(
            {
                unit_id
                for unit_id, unit in units.items()
                if main_heap_page_source in unit["evidence"]
            },
            reviewed_unit_ids,
        )
        self.assertEqual(
            {
                unit_id
                for unit_id, unit in units.items()
                if main_heap_page_module in unit["rust_modules"]
            },
            reviewed_unit_ids,
        )
        for unit_id in reviewed_unit_ids:
            with self.subTest(unit=unit_id):
                unit = units[unit_id]
                self.assertEqual(unit["status"], "partial")
                self.assertIn("25-field native C/Rust differential", unit["difference"])
                self.assertIn("1032-byte arena full non-direct-small", unit["difference"])

    def test_full_direct_small_post_exit_lane_preserves_cache_preflight_and_mapped_force_route(
        self,
    ) -> None:
        reviewed_unit_ids = {
            "local-and-remote-free",
            "arena-lifecycle",
            "process-and-thread-initialization",
            "page-map-lifecycle",
            "page-queue-kernels",
            "page-lifecycle",
            "thread-local-heap-lifecycle",
        }
        lane_evidence = {
            "compat/allocator/tests/test_x86_64_full_direct_small_force_collect_post_exit_evidence.py",
            "compat/allocator/x86_64-full-direct-small-force-collect-post-exit-evidence-v3.5.0.json",
            "compat/allocator/x86_64_full_direct_small_force_collect_post_exit_evidence.py",
        }
        units = {unit["id"]: unit for unit in self.contract["units"]}

        self.assertEqual(
            {
                unit_id
                for unit_id, unit in units.items()
                if lane_evidence <= set(unit["evidence"])
            },
            reviewed_unit_ids,
        )
        for evidence in lane_evidence:
            with self.subTest(evidence=evidence):
                self.assertEqual(
                    {
                        unit_id
                        for unit_id, unit in units.items()
                        if evidence in unit["evidence"]
                    },
                    reviewed_unit_ids,
                )
        for unit_id in reviewed_unit_ids:
            with self.subTest(unit=unit_id):
                unit = units[unit_id]
                self.assertEqual(unit["status"], "partial")
                self.assertIn(
                    "compat/allocator/x86_64-full-direct-small-force-collect-post-exit-evidence-v3.5.0.json",
                    unit["evidence"],
                )
                self.assertIn("28-field native C/Rust differential", unit["difference"])
                self.assertIn("complete rounded direct-cache range", unit["difference"])
                self.assertIn("immediately publishes mapped abandonment", unit["difference"])
                self.assertIn("ordinary queue detached", unit["difference"])
                self.assertIn(
                    "arena_abandoned_bin_bitmap_clear_after_final_free",
                    unit["difference"],
                )

    def test_dynamic_full_medium_one_remote_lane_is_scoped_to_reviewed_units(self) -> None:
        reviewed_unit_ids = {
            "local-and-remote-free",
            "arena-lifecycle",
            "page-map-lifecycle",
            "page-queue-kernels",
            "page-lifecycle",
            "thread-local-heap-lifecycle",
        }
        lane_evidence = {
            "compat/allocator/tests/test_x86_64_dynamic_full_medium_one_remote_force_collect_to_mapped_evidence.py",
            "compat/allocator/x86_64-dynamic-full-medium-one-remote-force-collect-to-mapped-evidence-v3.5.0.json",
            "compat/allocator/x86_64_dynamic_full_medium_one_remote_force_collect_to_mapped_evidence.py",
        }
        units = {unit["id"]: unit for unit in self.contract["units"]}
        self.assertEqual(
            {
                unit_id
                for unit_id, unit in units.items()
                if lane_evidence <= set(unit["evidence"])
            },
            reviewed_unit_ids,
        )
        for unit_id in reviewed_unit_ids:
            with self.subTest(unit=unit_id):
                unit = units[unit_id]
                self.assertEqual(unit["status"], "partial")
                self.assertIn("29-field native C/Rust differential", unit["difference"])
                self.assertIn("dynamic full-medium one-remote force-collect-to-mapped route", unit["difference"])
        theap = units["thread-local-heap-lifecycle"]
        self.assertIn("exact eight-slice release", theap["difference"])
        self.assertIn("not general lifecycle", theap["difference"])

    def test_live_owner_full_medium_remote_release_lane_is_scoped_to_reviewed_units(
        self,
    ) -> None:
        # This follows the existing full-medium lane's reviewed setup, queue,
        # free, ownership, PageMap, page, and arena release boundaries.
        reviewed_unit_ids = {
            "ordinary-allocation-paths",
            "local-and-remote-free",
            "arena-lifecycle",
            "page-map-lifecycle",
            "page-queue-kernels",
            "page-lifecycle",
            "thread-local-heap-lifecycle",
        }
        lane_evidence = {
            "compat/allocator/tests/test_x86_64_live_owner_full_medium_remote_release_evidence.py",
            "compat/allocator/x86_64-live-owner-full-medium-remote-release-evidence-v3.5.0.json",
            "compat/allocator/x86_64_live_owner_full_medium_remote_release_evidence.py",
        }
        units = {unit["id"]: unit for unit in self.contract["units"]}

        self.assertEqual(
            {
                unit_id
                for unit_id, unit in units.items()
                if lane_evidence <= set(unit["evidence"])
            },
            reviewed_unit_ids,
        )
        for evidence in lane_evidence:
            with self.subTest(evidence=evidence):
                self.assertEqual(
                    {
                        unit_id
                        for unit_id, unit in units.items()
                        if evidence in unit["evidence"]
                    },
                    reviewed_unit_ids,
                )

        schema = json.loads(
            LIVE_OWNER_FULL_MEDIUM_REMOTE_RELEASE_SCHEMA.read_text(encoding="utf-8")
        )
        expected = schema["trace"]["expected_values"]
        prefix = "trace.live_owner_full_medium_release."
        self.assertEqual(len(expected), 35)
        self.assertEqual(expected[prefix + "request"], 10248)
        self.assertEqual(expected[prefix + "block_size"], 12288)
        self.assertEqual(expected[prefix + "capacity"], 42)
        self.assertEqual(expected[prefix + "reserved"], 42)
        self.assertEqual(expected[prefix + "slice_count"], 8)
        self.assertEqual(expected[prefix + "joined_remote_free_count"], 42)
        self.assertEqual(expected[prefix + "worker_joined_before_owner_collect"], 1)
        self.assertEqual(expected[prefix + "full_queue_empty_after_collect"], 1)
        self.assertEqual(expected[prefix + "regular_queue_count_after_collect"], 1)
        self.assertEqual(expected[prefix + "page_count_after_collect"], 1)
        self.assertEqual(
            expected[prefix + "successor_regular_member_after_collect"], 1
        )
        self.assertEqual(
            expected[prefix + "first_page_map_all_slices_clear_after_collect"], 1
        )
        self.assertEqual(
            expected[prefix + "first_arena_page_bitmap_clear_after_collect"], 1
        )
        self.assertEqual(expected[prefix + "first_slices_free_after_collect"], 1)
        scope = schema["scope"]
        for field in (
            "c_oracle_all_first_page_remote_frees_required",
            "c_oracle_join_before_non_atomic_owner_observation_required",
            "c_oracle_live_owner_only",
            "c_oracle_no_thread_teardown",
            "c_oracle_real_pthread_required",
            "c_oracle_successor_survives_first_page_release",
            "rust_scoped_joined_remote_producers_only",
        ):
            self.assertTrue(scope[field])
        self.assertFalse(scope["general_remote_free_routing_claimed"])
        self.assertFalse(scope["public_crabc_support"])
        for unit_id in reviewed_unit_ids:
            with self.subTest(unit=unit_id):
                self.assertEqual(units[unit_id]["status"], "partial")

    def test_live_owner_full_medium_one_remote_unfull_reuse_lane_is_scoped_to_reviewed_units(
        self,
    ) -> None:
        reviewed_unit_ids = {
            "ordinary-allocation-paths",
            "local-and-remote-free",
            "arena-lifecycle",
            "page-map-lifecycle",
            "page-queue-kernels",
            "page-lifecycle",
            "thread-local-heap-lifecycle",
        }
        lane_evidence = {
            "compat/allocator/tests/test_x86_64_live_owner_full_medium_one_remote_unfull_reuse_evidence.py",
            "compat/allocator/x86_64-live-owner-full-medium-one-remote-unfull-reuse-evidence-v3.5.0.json",
            "compat/allocator/x86_64_live_owner_full_medium_one_remote_unfull_reuse_evidence.py",
        }
        units = {unit["id"]: unit for unit in self.contract["units"]}
        self.assertEqual(
            {
                unit_id
                for unit_id, unit in units.items()
                if lane_evidence <= set(unit["evidence"])
            },
            reviewed_unit_ids,
        )
        for evidence in lane_evidence:
            with self.subTest(evidence=evidence):
                self.assertEqual(
                    {
                        unit_id
                        for unit_id, unit in units.items()
                        if evidence in unit["evidence"]
                    },
                    reviewed_unit_ids,
                )

        schema = json.loads(
            LIVE_OWNER_FULL_MEDIUM_ONE_REMOTE_UNFULL_REUSE_SCHEMA.read_text(
                encoding="utf-8"
            )
        )
        expected = schema["trace"]["expected_values"]
        prefix = "trace.live_owner_full_medium_one_remote_unfull_reuse."
        self.assertEqual(len(expected), 43)
        for key, value in {
            "request": 10248,
            "block_size": 12288,
            "capacity": 42,
            "reserved": 42,
            "slice_count": 8,
            "joined_remote_free_count": 1,
            "worker_joined_before_owner_collect": 1,
            "full_queue_empty_after_collect": 1,
            "regular_queue_count_after_collect": 2,
            "page_count_after_collect": 2,
            "first_used_after_collect": 41,
            "predecessor_exhausted_before_reuse": 1,
            "reused_exact_remote_block": 1,
            "successor_full_after_predecessor_exhaustion": 1,
        }.items():
            self.assertEqual(expected[prefix + key], value)
        scope = schema["scope"]
        for field in (
            "c_oracle_one_full_page_remote_free_required",
            "c_oracle_join_before_non_atomic_owner_observation_required",
            "c_oracle_live_owner_only",
            "c_oracle_no_thread_teardown",
            "c_oracle_non_abandoning_full_queue_only",
            "c_oracle_real_pthread_required",
            "c_oracle_successor_capacity_precedes_reuse",
            "c_oracle_both_live_page_metadata_preserved",
            "c_rust_common_trace_facts_only",
            "rust_scoped_joined_remote_producers_only",
        ):
            self.assertTrue(scope[field])
        for field in (
            "aarch64_status_reused",
            "general_allocation_routing_claimed",
            "general_lifecycle_claimed",
            "general_remote_free_routing_claimed",
            "public_crabc_support",
            "public_mi_api_claimed",
            "public_x86_libc_or_ldso_support",
        ):
            self.assertFalse(scope[field])
        for unit_id in reviewed_unit_ids:
            with self.subTest(unit=unit_id):
                self.assertEqual(units[unit_id]["status"], "partial")

    def test_dynamic_full_medium_unmapped_reabandon_lane_is_scoped_to_reviewed_units(
        self,
    ) -> None:
        reviewed_unit_ids = {
            "local-and-remote-free",
            "arena-lifecycle",
            "page-map-lifecycle",
            "page-queue-kernels",
            "page-lifecycle",
            "thread-local-heap-lifecycle",
        }
        lane_evidence = {
            "compat/allocator/tests/test_x86_64_dynamic_full_medium_unmapped_reabandon_evidence.py",
            "compat/allocator/x86_64-dynamic-full-medium-unmapped-reabandon-evidence-v3.5.0.json",
            "compat/allocator/x86_64_dynamic_full_medium_unmapped_reabandon_evidence.py",
        }
        units = {unit["id"]: unit for unit in self.contract["units"]}
        self.assertEqual(
            {
                unit_id
                for unit_id, unit in units.items()
                if lane_evidence <= set(unit["evidence"])
            },
            reviewed_unit_ids,
        )
        for evidence in lane_evidence:
            with self.subTest(evidence=evidence):
                self.assertEqual(
                    {
                        unit_id
                        for unit_id, unit in units.items()
                        if evidence in unit["evidence"]
                    },
                    reviewed_unit_ids,
                )
        for unit_id in reviewed_unit_ids:
            with self.subTest(unit=unit_id):
                unit = units[unit_id]
                self.assertEqual(unit["status"], "partial")
                self.assertIn("34-field native C/Rust differential", unit["difference"])
                self.assertIn(
                    "dynamic full-medium unmapped-reabandon route", unit["difference"]
                )
                self.assertIn("10248-byte request", unit["difference"])
                self.assertIn("12288-byte blocks", unit["difference"])
                self.assertIn("capacity/reserved 42", unit["difference"])
                self.assertIn("eight slices", unit["difference"])
                self.assertIn("no remote mi_free", unit["difference"])
                self.assertIn("used == 42", unit["difference"])
                self.assertIn("Five normal-collector frees", unit["difference"])
                self.assertIn("used == 37", unit["difference"])
                self.assertIn("sixth free", unit["difference"])
                self.assertIn("used == 36", unit["difference"])
                self.assertIn("dynamic bitmap/count 1", unit["difference"])
                self.assertIn("all eight arena slices", unit["difference"])
                self.assertIn("not general lifecycle", unit["difference"])

    def test_dynamic_full_large_one_remote_lane_is_scoped_to_reviewed_units(self) -> None:
        reviewed_unit_ids = {
            "local-and-remote-free",
            "arena-lifecycle",
            "page-map-lifecycle",
            "page-queue-kernels",
            "page-lifecycle",
            "thread-local-heap-lifecycle",
        }
        lane_evidence = {
            "compat/allocator/tests/test_x86_64_dynamic_full_large_one_remote_force_collect_to_mapped_evidence.py",
            "compat/allocator/x86_64-dynamic-full-large-one-remote-force-collect-to-mapped-evidence-v3.5.0.json",
            "compat/allocator/x86_64_dynamic_full_large_one_remote_force_collect_to_mapped_evidence.py",
        }
        units = {unit["id"]: unit for unit in self.contract["units"]}
        self.assertEqual(
            {
                unit_id
                for unit_id, unit in units.items()
                if lane_evidence <= set(unit["evidence"])
            },
            reviewed_unit_ids,
        )
        for unit_id in reviewed_unit_ids:
            with self.subTest(unit=unit_id):
                unit = units[unit_id]
                self.assertEqual(unit["status"], "partial")
                self.assertIn("31-field native C/Rust differential", unit["difference"])
                self.assertIn("dynamic full-large one-remote force-collect-to-mapped route", unit["difference"])
                self.assertIn("63 PageMap-registered source page-area slices", unit["difference"])
                self.assertIn("final PageMap-null arena slice is slack", unit["difference"])

    def test_dynamic_full_large_unmapped_reabandon_lane_is_scoped_to_reviewed_units(
        self,
    ) -> None:
        reviewed_unit_ids = {
            "local-and-remote-free",
            "arena-lifecycle",
            "page-map-lifecycle",
            "page-queue-kernels",
            "page-lifecycle",
            "thread-local-heap-lifecycle",
        }
        lane_evidence = {
            "compat/allocator/tests/test_x86_64_dynamic_full_large_unmapped_reabandon_evidence.py",
            "compat/allocator/x86_64-dynamic-full-large-unmapped-reabandon-evidence-v3.5.0.json",
            "compat/allocator/x86_64_dynamic_full_large_unmapped_reabandon_evidence.py",
        }
        units = {unit["id"]: unit for unit in self.contract["units"]}
        self.assertEqual(
            {
                unit_id
                for unit_id, unit in units.items()
                if lane_evidence <= set(unit["evidence"])
            },
            reviewed_unit_ids,
        )
        schema = json.loads(FULL_LARGE_UNMAPPED_SCHEMA.read_text(encoding="utf-8"))
        expected = schema["trace"]["expected_values"]
        self.assertEqual(expected["trace.dynamic_full_large_unmapped_exit.request_size"], 86706)
        self.assertEqual(expected["trace.dynamic_full_large_unmapped_exit.block_size"], 98304)
        self.assertEqual(expected["trace.dynamic_full_large_unmapped_exit.reserved"], 42)
        self.assertEqual(expected["trace.dynamic_full_large_unmapped_exit.slice_count"], 64)
        self.assertEqual(
            expected["trace.dynamic_full_large_unmapped_exit.page_map_slice_count_after_thread_done"],
            63,
        )
        self.assertEqual(
            expected["trace.dynamic_full_large_unmapped_exit.unmapped_prefix_free_count"],
            5,
        )
        self.assertEqual(
            expected["trace.dynamic_full_large_unmapped_exit.used_after_unmapped_prefix"],
            37,
        )
        self.assertEqual(
            expected["trace.dynamic_full_large_unmapped_exit.used_after_reabandon_boundary"],
            36,
        )
        self.assertEqual(
            expected["trace.dynamic_full_large_unmapped_exit.dynamic_abandoned_count_after_thread_done"],
            0,
        )
        self.assertEqual(
            expected["trace.dynamic_full_large_unmapped_exit.dynamic_abandoned_count_after_reabandon_boundary"],
            1,
        )
        for unit_id in reviewed_unit_ids:
            with self.subTest(unit=unit_id):
                self.assertEqual(units[unit_id]["status"], "partial")

    def test_dynamic_full_large_homogeneous_aggregate_lane_is_scoped_to_reviewed_units(
        self,
    ) -> None:
        reviewed_unit_ids = {
            "local-and-remote-free",
            "arena-lifecycle",
            "page-map-lifecycle",
            "page-queue-kernels",
            "page-lifecycle",
            "thread-local-heap-lifecycle",
        }
        lane_evidence = {
            "compat/allocator/tests/test_x86_64_dynamic_full_large_homogeneous_aggregate_evidence.py",
            "compat/allocator/x86_64-dynamic-full-large-homogeneous-aggregate-evidence-v3.5.0.json",
            "compat/allocator/x86_64_dynamic_full_large_homogeneous_aggregate_evidence.py",
        }
        units = {unit["id"]: unit for unit in self.contract["units"]}
        self.assertEqual(
            {
                unit_id
                for unit_id, unit in units.items()
                if lane_evidence <= set(unit["evidence"])
            },
            reviewed_unit_ids,
        )
        schema = json.loads(
            FULL_LARGE_HOMOGENEOUS_AGGREGATE_SCHEMA.read_text(encoding="utf-8")
        )
        expected = schema["trace"]["expected_values"]
        self.assertEqual(
            expected[
                "trace.dynamic_full_large_homogeneous_aggregate.request_size"
            ],
            86706,
        )
        self.assertEqual(
            expected[
                "trace.dynamic_full_large_homogeneous_aggregate.block_size"
            ],
            98304,
        )
        self.assertEqual(
            expected[
                "trace.dynamic_full_large_homogeneous_aggregate.reserved"
            ],
            42,
        )
        self.assertEqual(
            expected[
                "trace.dynamic_full_large_homogeneous_aggregate.slice_count"
            ],
            64,
        )
        for page in ("page0", "page1"):
            with self.subTest(page=page):
                self.assertEqual(
                    expected[
                        f"trace.dynamic_full_large_homogeneous_aggregate.{page}.page_map_slice_count_after_thread_done"
                    ],
                    63,
                )
                self.assertEqual(
                    expected[
                        f"trace.dynamic_full_large_homogeneous_aggregate.{page}.unmapped_prefix_free_count"
                    ],
                    5,
                )
                self.assertEqual(
                    expected[
                        f"trace.dynamic_full_large_homogeneous_aggregate.{page}.used_after_unmapped_prefix"
                    ],
                    37,
                )
                self.assertEqual(
                    expected[
                        f"trace.dynamic_full_large_homogeneous_aggregate.{page}.used_after_reabandon_boundary"
                    ],
                    36,
                )
        for unit_id in reviewed_unit_ids:
            with self.subTest(unit=unit_id):
                unit = units[unit_id]
                self.assertEqual(unit["status"], "partial")

    def test_dynamic_full_direct_small_one_remote_lane_is_scoped_to_reviewed_units(
        self,
    ) -> None:
        reviewed_unit_ids = {
            "local-and-remote-free",
            "arena-lifecycle",
            "page-map-lifecycle",
            "page-queue-kernels",
            "page-lifecycle",
            "thread-local-heap-lifecycle",
        }
        lane_evidence = {
            "compat/allocator/tests/test_x86_64_dynamic_full_direct_small_one_remote_force_collect_to_mapped_evidence.py",
            "compat/allocator/x86_64-dynamic-full-direct-small-one-remote-force-collect-to-mapped-evidence-v3.5.0.json",
            "compat/allocator/x86_64_dynamic_full_direct_small_one_remote_force_collect_to_mapped_evidence.py",
        }
        units = {unit["id"]: unit for unit in self.contract["units"]}
        self.assertEqual(
            {
                unit_id
                for unit_id, unit in units.items()
                if lane_evidence <= set(unit["evidence"])
            },
            reviewed_unit_ids,
        )
        for unit_id in reviewed_unit_ids:
            with self.subTest(unit=unit_id):
                unit = units[unit_id]
                self.assertEqual(unit["status"], "partial")
                self.assertIn("32-field native C/Rust differential", unit["difference"])
                self.assertIn(
                    "dynamic full direct-small one-remote force-collect-to-mapped route",
                    unit["difference"],
                )
                self.assertIn("exact rounded direct-cache range [113, 128]", unit["difference"])
                self.assertIn(
                    "direct-cache clear-before-page-count-detach", unit["difference"]
                )
                self.assertIn("partial-collector client frees", unit["difference"])
                self.assertIn("one-slice release", unit["difference"])
                self.assertIn("not general lifecycle", unit["difference"])

    def test_dynamic_full_direct_small_unmapped_reabandon_lane_is_scoped_to_reviewed_units(
        self,
    ) -> None:
        reviewed_unit_ids = {
            "local-and-remote-free",
            "arena-lifecycle",
            "page-map-lifecycle",
            "page-queue-kernels",
            "page-lifecycle",
            "thread-local-heap-lifecycle",
        }
        lane_evidence = {
            "compat/allocator/tests/test_x86_64_dynamic_full_direct_small_unmapped_reabandon_evidence.py",
            "compat/allocator/x86_64-dynamic-full-direct-small-unmapped-reabandon-evidence-v3.5.0.json",
            "compat/allocator/x86_64_dynamic_full_direct_small_unmapped_reabandon_evidence.py",
        }
        units = {unit["id"]: unit for unit in self.contract["units"]}
        self.assertEqual(
            {
                unit_id
                for unit_id, unit in units.items()
                if lane_evidence <= set(unit["evidence"])
            },
            reviewed_unit_ids,
        )
        for evidence in lane_evidence:
            with self.subTest(evidence=evidence):
                self.assertEqual(
                    {
                        unit_id
                        for unit_id, unit in units.items()
                        if evidence in unit["evidence"]
                    },
                    reviewed_unit_ids,
                )
        for unit_id in reviewed_unit_ids:
            with self.subTest(unit=unit_id):
                unit = units[unit_id]
                self.assertEqual(unit["status"], "partial")
                self.assertIn("38-field native C/Rust differential", unit["difference"])
                self.assertIn(
                    "dynamic full direct-small unmapped-reabandon route",
                    unit["difference"],
                )
                self.assertIn("1024-byte direct-small", unit["difference"])
                self.assertIn("capacity/reserved 64", unit["difference"])
                self.assertIn("one slice", unit["difference"])
                self.assertIn(
                    "exact rounded direct-cache range [113, 128]",
                    unit["difference"],
                )
                self.assertIn("no remote mi_free", unit["difference"])
                self.assertIn(
                    "direct-cache clear-before-page-count-detach",
                    unit["difference"],
                )
                self.assertIn("used == 64", unit["difference"])
                self.assertIn(
                    "first partial-collector consumer free keeps used == 64",
                    unit["difference"],
                )
                self.assertIn("Nine partial-collector frees", unit["difference"])
                self.assertIn("used == 56", unit["difference"])
                self.assertIn("tenth partial collector", unit["difference"])
                self.assertIn("generic unown consumes the retained current head", unit["difference"])
                self.assertIn("used == 54", unit["difference"])
                self.assertIn("dynamic bitmap/count 1", unit["difference"])
                self.assertIn("one-slice release", unit["difference"])
                self.assertIn("not general lifecycle", unit["difference"])

    def test_dynamic_full_non_direct_small_one_remote_lane_is_scoped_to_reviewed_units(
        self,
    ) -> None:
        reviewed_unit_ids = {
            "local-and-remote-free",
            "arena-lifecycle",
            "page-map-lifecycle",
            "page-queue-kernels",
            "page-lifecycle",
            "thread-local-heap-lifecycle",
        }
        lane_evidence = {
            "compat/allocator/tests/test_x86_64_dynamic_full_non_direct_small_one_remote_force_collect_to_mapped_evidence.py",
            "compat/allocator/x86_64-dynamic-full-non-direct-small-one-remote-force-collect-to-mapped-evidence-v3.5.0.json",
            "compat/allocator/x86_64_dynamic_full_non_direct_small_one_remote_force_collect_to_mapped_evidence.py",
        }
        units = {unit["id"]: unit for unit in self.contract["units"]}
        self.assertEqual(
            {
                unit_id
                for unit_id, unit in units.items()
                if lane_evidence <= set(unit["evidence"])
            },
            reviewed_unit_ids,
        )
        for unit_id in reviewed_unit_ids:
            with self.subTest(unit=unit_id):
                unit = units[unit_id]
                self.assertEqual(unit["status"], "partial")
                self.assertIn("30-field native C/Rust differential", unit["difference"])
                self.assertIn(
                    "dynamic full non-direct-small one-remote force-collect-to-mapped route",
                    unit["difference"],
                )
                self.assertIn("1032-byte non-direct-small", unit["difference"])
                self.assertIn("1280-byte blocks", unit["difference"])
                self.assertIn("capacity/reserved 51", unit["difference"])
                self.assertIn("empty direct-cache image", unit["difference"])
                self.assertIn("used == 50", unit["difference"])
                self.assertIn("used + 2 == reserved", unit["difference"])
                self.assertIn("normal-collector client frees", unit["difference"])
                self.assertIn("one-slice release", unit["difference"])
                self.assertIn("not general lifecycle", unit["difference"])

    def test_dynamic_full_non_direct_small_unmapped_reabandon_lane_is_scoped_to_reviewed_units(
        self,
    ) -> None:
        reviewed_unit_ids = {
            "local-and-remote-free",
            "arena-lifecycle",
            "page-map-lifecycle",
            "page-queue-kernels",
            "page-lifecycle",
            "thread-local-heap-lifecycle",
        }
        lane_evidence = {
            "compat/allocator/tests/test_x86_64_dynamic_full_non_direct_small_unmapped_reabandon_evidence.py",
            "compat/allocator/x86_64-dynamic-full-non-direct-small-unmapped-reabandon-evidence-v3.5.0.json",
            "compat/allocator/x86_64_dynamic_full_non_direct_small_unmapped_reabandon_evidence.py",
        }
        units = {unit["id"]: unit for unit in self.contract["units"]}
        self.assertEqual(
            {
                unit_id
                for unit_id, unit in units.items()
                if lane_evidence <= set(unit["evidence"])
            },
            reviewed_unit_ids,
        )
        for evidence in lane_evidence:
            with self.subTest(evidence=evidence):
                self.assertEqual(
                    {
                        unit_id
                        for unit_id, unit in units.items()
                        if evidence in unit["evidence"]
                    },
                    reviewed_unit_ids,
                )
        for unit_id in reviewed_unit_ids:
            with self.subTest(unit=unit_id):
                unit = units[unit_id]
                self.assertEqual(unit["status"], "partial")
                self.assertIn("35-field native C/Rust differential", unit["difference"])
                self.assertIn(
                    "dynamic full non-direct-small unmapped-reabandon route",
                    unit["difference"],
                )
                self.assertIn("1032-byte non-direct-small", unit["difference"])
                self.assertIn("1280-byte blocks", unit["difference"])
                self.assertIn("capacity/reserved 51", unit["difference"])
                self.assertIn("empty direct-cache image", unit["difference"])
                self.assertIn("no remote mi_free", unit["difference"])
                self.assertIn("used == 51", unit["difference"])
                self.assertIn("Six normal-collector frees", unit["difference"])
                self.assertIn("used == 45", unit["difference"])
                self.assertIn("seventh free", unit["difference"])
                self.assertIn("used == 44", unit["difference"])
                self.assertIn("dynamic bitmap/count 1", unit["difference"])
                self.assertIn("one-slice release", unit["difference"])
                self.assertIn("not general lifecycle", unit["difference"])

    def test_dynamic_os_aligned_singleton_owner_exit_lane_is_scoped_to_reviewed_units(
        self,
    ) -> None:
        reviewed_unit_ids = {
            "aligned-allocation-paths",
            "arena-lifecycle",
            "local-and-remote-free",
            "os-allocation-policy",
            "page-map-lifecycle",
            "page-queue-kernels",
            "page-lifecycle",
            "process-and-thread-initialization",
            "thread-local-heap-lifecycle",
        }
        lane_evidence = {
            "compat/allocator/tests/test_x86_64_dynamic_os_aligned_singleton_evidence.py",
            "compat/allocator/x86_64-dynamic-os-aligned-singleton-evidence-v3.5.0.json",
            "compat/allocator/x86_64_dynamic_os_aligned_singleton_evidence.py",
            "crabc-mimalloc/tests/native_dynamic_os_singleton_owner_exit.rs",
        }
        units = {unit["id"]: unit for unit in self.contract["units"]}
        self.assertEqual(
            {
                unit_id
                for unit_id, unit in units.items()
                if lane_evidence <= set(unit["evidence"])
            },
            reviewed_unit_ids,
        )
        for unit_id in reviewed_unit_ids:
            with self.subTest(unit=unit_id):
                unit = units[unit_id]
                self.assertEqual(unit["status"], "partial")
                self.assertIn("21-value native C/Rust differential", unit["difference"])
                self.assertIn("semantically full", unit["difference"])
                self.assertIn("`BIN_HUGE`", unit["difference"])
                self.assertIn("production Heap attachment", unit["difference"])
                self.assertIn("`native_thread_done`", unit["difference"])
                self.assertIn("no-audit integration test", unit["difference"])
                for evidence in lane_evidence:
                    self.assertIn(evidence, unit["evidence"])

        self.assertLessEqual(
            units["aligned-allocation-paths"]["source_anchor"]["start_line"], 68
        )
        self.assertLessEqual(
            units["page-queue-kernels"]["source_anchor"]["start_line"], 174
        )
        self.assertLessEqual(
            units["thread-local-heap-lifecycle"]["source_anchor"]["start_line"], 24
        )

    def test_dynamic_arena_singleton_post_exit_lane_scope_and_expected_trace(self) -> None:
        reviewed_unit_ids = {
            "arena-lifecycle",
            "local-and-remote-free",
            "page-map-lifecycle",
            "page-queue-kernels",
            "page-lifecycle",
            "process-and-thread-initialization",
            "thread-local-heap-lifecycle",
        }
        lane_evidence = {
            "compat/allocator/tests/test_x86_64_dynamic_arena_singleton_post_exit_evidence.py",
            "compat/allocator/x86_64-dynamic-arena-singleton-post-exit-evidence-v3.5.0.json",
            "compat/allocator/x86_64_dynamic_arena_singleton_post_exit_evidence.py",
        }
        units = {unit["id"]: unit for unit in self.contract["units"]}
        self.assertEqual(
            {
                unit_id
                for unit_id, unit in units.items()
                if lane_evidence <= set(unit["evidence"])
            },
            reviewed_unit_ids,
        )
        for evidence in lane_evidence:
            with self.subTest(evidence=evidence):
                self.assertEqual(
                    {
                        unit_id
                        for unit_id, unit in units.items()
                        if evidence in unit["evidence"]
                    },
                    reviewed_unit_ids,
                )
        for unit_id in reviewed_unit_ids:
            with self.subTest(unit=unit_id):
                self.assertEqual(units[unit_id]["status"], "partial")
                self.assertIn("detached arena singleton", units[unit_id]["difference"])
                self.assertIn("524289", units[unit_id]["difference"])
                self.assertIn("589824", units[unit_id]["difference"])
                self.assertIn("nine slices", units[unit_id]["difference"])
                self.assertIn("PageMap unregister", units[unit_id]["difference"])
                self.assertIn("non-x86 targets", units[unit_id]["difference"])
                self.assertIn(
                    "the C oracle's real worker calls `mi_thread_done()`",
                    units[unit_id]["difference"],
                )
                self.assertIn("consumer joins it", units[unit_id]["difference"])
                self.assertIn(
                    "Rust uses a scoped test worker/join",
                    units[unit_id]["difference"],
                )
                self.assertIn(
                    "does not establish crabc pthread/TLS callback parity",
                    units[unit_id]["difference"],
                )

        schema = json.loads(
            (
                ROOT
                / "compat/allocator/x86_64-dynamic-arena-singleton-post-exit-evidence-v3.5.0.json"
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(
            schema["schema"],
            "crabc-mimalloc-x86_64-dynamic-arena-singleton-post-exit-evidence",
        )
        self.assertEqual(schema["target"]["architecture"], "x86_64")
        self.assertFalse(schema["scope"]["aarch64_status_reused"])
        self.assertFalse(schema["scope"]["emulation_accepted"])
        self.assertTrue(schema["scope"]["c_oracle_one_full_arena_singleton_only"])
        self.assertTrue(
            schema["scope"]["c_oracle_real_thread_done_join_and_terminal_consumer_free"]
        )
        expected = schema["trace"]["expected_values"]
        prefix = "trace.dynamic_arena_singleton_post_exit."
        self.assertEqual(
            expected,
            {
                prefix + "request_size": 524289,
                prefix + "block_size": 589824,
                prefix + "capacity": 1,
                prefix + "reserved": 1,
                prefix + "slice_count": 9,
                prefix + "page_map_slice_count_before_free": 9,
                prefix + "source_thread_teardown_completed": 1,
                prefix + "source_thread_joined_before_free": 1,
                prefix + "source_unmapped_after_thread_done": 1,
                prefix + "source_unowned_after_thread_done": 1,
                prefix + "source_queue_detached_after_thread_done": 1,
                prefix + "source_used_after_thread_done": 1,
                prefix + "page_map_registered_before_free": 1,
                prefix + "page_map_all_slices_registered_before_free": 1,
                prefix + "arena_page_bitmap_set_before_free": 1,
                prefix + "terminal_free_completed": 1,
                prefix + "page_map_clear_after_terminal_free": 1,
                prefix + "arena_page_bitmap_clear_after_terminal_free": 1,
                prefix + "arena_slice_released_after_terminal_free": 1,
                prefix + "terminal_cleanup": 1,
                prefix + "valid": 1,
            },
        )

    def test_mapped_allocation_adoption_lane_is_scoped_to_its_four_source_boundaries(
        self,
    ) -> None:
        reviewed_unit_ids = {
            "arena-lifecycle",
            "page-lifecycle",
            "page-queue-kernels",
            "tls-interface-and-thread-identity",
        }
        lane_evidence = {
            "compat/allocator/tests/test_x86_64_mapped_adoption_evidence.py",
            "compat/allocator/x86_64-mapped-adoption-evidence-v3.5.0.json",
            "compat/allocator/x86_64_mapped_adoption_evidence.py",
        }
        units = {unit["id"]: unit for unit in self.contract["units"]}
        self.assertEqual(
            {
                unit_id
                for unit_id, unit in units.items()
                if lane_evidence <= set(unit["evidence"])
            },
            reviewed_unit_ids,
        )
        for unit_id in reviewed_unit_ids:
            with self.subTest(unit=unit_id):
                unit = units[unit_id]
                self.assertEqual(unit["status"], "partial")
                self.assertIn("18-value native C/Rust differential", unit["difference"])
                for evidence in lane_evidence:
                    self.assertIn(evidence, unit["evidence"])
        self.assertEqual(
            units["arena-lifecycle"]["source_anchor"],
            {
                "member": "src/arena.c",
                "start_line": 240,
                "end_line": 2435,
                "sha256": "3788b80c8dc13476b8f749089ba916f731d79633b96db33dfed859970400f36c",
            },
        )
        self.assertIn("99-value native C/Rust differential", units["arena-lifecycle"]["difference"])
        self.assertIn("22-value native C/Rust differential starts from an OS-disallow clean miss", units["arena-lifecycle"]["difference"])
        self.assertIn("crabc_mimalloc::arena_purge", units["arena-lifecycle"]["rust_modules"])
        self.assertIn("compat/allocator/m2_arena_owned_x86_64.c", units["arena-lifecycle"]["evidence"])
        self.assertIn("compat/allocator/x86_64_automatic_arena_reservation_evidence.py", units["arena-lifecycle"]["evidence"])
        self.assertIn("compat/allocator/x86_64-automatic-arena-reservation-evidence-v3.5.0.json", units["arena-lifecycle"]["evidence"])
        self.assertEqual(
            units["tls-interface-and-thread-identity"]["source_anchor"],
            {
                "member": "include/mimalloc/prim-tls.h",
                "start_line": 14,
                "end_line": 421,
                "sha256": "6ba6061a15d04e62bc3b621fe4c9d8f665a7c817384bf3369c246a58e1d75e43",
            },
        )
        self.assertIn(
            "crabc_mimalloc::dynamic_theap",
            units["tls-interface-and-thread-identity"]["rust_modules"],
        )
        self.assertIn(
            "Pinned C reaches the exact bitmap claim through its next same-heap allocation",
            units["tls-interface-and-thread-identity"]["difference"],
        )
        self.assertIn(
            "Rust explicitly invokes its test-only `adopt()` adapter",
            units["tls-interface-and-thread-identity"]["difference"],
        )
        self.assertIn(
            "does not make generic allocation scan abandoned pages",
            units["tls-interface-and-thread-identity"]["difference"],
        )

    def test_direct_small_allocation_adoption_lane_is_scoped_to_its_seven_source_boundaries(
        self,
    ) -> None:
        reviewed_unit_ids = {
            "arena-lifecycle",
            "core-layouts-and-configuration",
            "ordinary-allocation-paths",
            "page-lifecycle",
            "page-map-lifecycle",
            "page-queue-kernels",
            "tls-interface-and-thread-identity",
        }
        lane_evidence = {
            "compat/allocator/tests/test_x86_64_direct_small_allocation_adoption_evidence.py",
            "compat/allocator/x86_64-direct-small-allocation-adoption-evidence-v3.5.0.json",
            "compat/allocator/x86_64_direct_small_allocation_adoption_evidence.py",
        }
        units = {unit["id"]: unit for unit in self.contract["units"]}
        self.assertEqual(
            {
                unit_id
                for unit_id, unit in units.items()
                if lane_evidence <= set(unit["evidence"])
            },
            reviewed_unit_ids,
        )
        for unit_id in reviewed_unit_ids:
            with self.subTest(unit=unit_id):
                self.assertEqual(units[unit_id]["status"], "partial")
                for evidence in lane_evidence:
                    self.assertIn(evidence, units[unit_id]["evidence"])
        self.assertEqual(
            {
                units[unit_id]["source_anchor"]["member"]
                for unit_id in reviewed_unit_ids
            },
            {
                "include/mimalloc/prim-tls.h",
                "include/mimalloc/types.h",
                "src/alloc.c",
                "src/arena.c",
                "src/page-map.c",
                "src/page-queue.c",
                "src/page.c",
            },
        )
        self.assertIn(
            "32-value native C/Rust differential",
            units["core-layouts-and-configuration"]["difference"],
        )
        self.assertEqual(
            units["core-layouts-and-configuration"]["source_anchor"],
            {
                "member": "include/mimalloc/types.h",
                "start_line": 35,
                "end_line": 598,
                "sha256": "98c7115c84a86e1624e0dbb9abe8fb7b1bd238c94f0ef4a2ab0c18b6f361c184",
            },
        )

    def test_implemented_bit_scope_anchors_every_claimed_scalar_helper(self) -> None:
        unit = next(
            unit
            for unit in self.contract["units"]
            if unit["id"] == "x86-64-width-and-bit-operations"
        )
        anchor = unit["source_anchor"]
        self.assertEqual(anchor["member"], "include/mimalloc/bits.h")
        self.assertLessEqual(anchor["start_line"], 49)
        self.assertGreaterEqual(anchor["end_line"], 350)
        anchored_source = SOURCE_MAP.source_range(
            self.sources[anchor["member"]],
            anchor["start_line"],
            anchor["end_line"],
        )
        for helper in (
            b"static inline size_t mi_popcount",
            b"static inline size_t mi_ctz",
            b"static inline size_t mi_clz",
            b"static inline bool mi_bsf",
            b"static inline bool mi_bsr",
            b"static inline size_t mi_rotr",
            b"static inline size_t mi_rotl",
            b"static inline uint32_t mi_rotl32",
        ):
            self.assertIn(helper, anchored_source)

    def test_implemented_bit_scope_rejects_a_config_only_anchor(self) -> None:
        malformed = copy.deepcopy(self.contract)
        unit = next(
            unit
            for unit in malformed["units"]
            if unit["id"] == "x86-64-width-and-bit-operations"
        )
        anchor = unit["source_anchor"]
        anchor["end_line"] = 145
        anchor["sha256"] = SOURCE_MAP.sha256_bytes(
            SOURCE_MAP.source_range(self.sources[anchor["member"]], anchor["start_line"], 145)
        )
        with self.assertRaisesRegex(
            SOURCE_MAP.SourceMapError,
            "does not anchor every claimed scalar helper",
        ):
            SOURCE_MAP.validate_contract(malformed, self.pin, self.sources)

    def test_completion_claim_is_rejected(self) -> None:
        malformed = copy.deepcopy(self.contract)
        malformed["overall"]["status"] = "complete"
        with self.assertRaisesRegex(SOURCE_MAP.SourceMapError, "cannot claim x86-64 engine completion"):
            SOURCE_MAP.validate_contract(malformed, self.pin, self.sources)

    def test_unratcheted_mapping_change_is_rejected(self) -> None:
        malformed = copy.deepcopy(self.contract)
        malformed["units"][0]["difference"] += " Changed without a ratchet review."
        with self.assertRaisesRegex(SOURCE_MAP.SourceMapError, "ratchet drifted"):
            SOURCE_MAP.validate_contract(malformed, self.pin, self.sources)

    def test_unreviewed_implemented_status_is_rejected(self) -> None:
        malformed = copy.deepcopy(self.contract)
        malformed["units"][9]["status"] = "implemented"
        with self.assertRaisesRegex(SOURCE_MAP.SourceMapError, "cannot claim implemented status"):
            SOURCE_MAP.validate_contract(malformed, self.pin, self.sources)

    def test_implemented_status_downgrade_is_rejected_despite_a_recomputed_ratchet(self) -> None:
        malformed = copy.deepcopy(self.contract)
        implemented = next(
            unit
            for unit in malformed["units"]
            if unit["id"] == "x86-64-width-and-bit-operations"
        )
        implemented["status"] = "partial"
        status_counts = SOURCE_MAP.status_counts(malformed["units"])
        malformed["ratchet"]["status_counts"] = status_counts
        malformed["ratchet"]["unfinished_unit_count"] = (
            status_counts["partial"] + status_counts["not-started"]
        )
        malformed["ratchet"]["units_sha256"] = SOURCE_MAP.canonical_sha256(
            malformed["units"]
        )
        with self.assertRaisesRegex(
            SOURCE_MAP.SourceMapError,
            "implemented-status baseline changed",
        ):
            SOURCE_MAP.validate_contract(malformed, self.pin, self.sources)

    def test_unratcheted_status_model_change_is_rejected(self) -> None:
        malformed = copy.deepcopy(self.contract)
        malformed["status_model"]["partial"] += " Changed without review."
        with self.assertRaisesRegex(SOURCE_MAP.SourceMapError, "ratchet drifted"):
            SOURCE_MAP.validate_contract(malformed, self.pin, self.sources)

    def test_anchor_hash_drift_is_rejected(self) -> None:
        malformed = copy.deepcopy(self.contract)
        malformed["units"][0]["source_anchor"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(SOURCE_MAP.SourceMapError, "source anchor drifted"):
            SOURCE_MAP.validate_contract(malformed, self.pin, self.sources)

    def test_source_member_substitution_is_rejected_before_archive_access(self) -> None:
        malformed = copy.deepcopy(self.contract)
        malformed["source"]["members"][0]["member"] = "src/os.c"
        with self.assertRaisesRegex(SOURCE_MAP.SourceMapError, "source-member inventory changed"):
            SOURCE_MAP.source_members_from_contract(malformed)


if __name__ == "__main__":
    unittest.main()
