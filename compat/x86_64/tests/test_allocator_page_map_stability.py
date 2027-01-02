"""Kernel mapping and resident-memory bounds at drained checkpoints."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import allocator_page_map_stability as stability


# A transient peak must not look like a sustained mapping-count increase.
TRANSIENT_SPIKE = [
    846, 830, 861, 831, 847, 771, 853, 821, 766, 830,
    990, 821, 765, 773, 821, 821, 821, 824, 757, 845,
]
NATIVE_SPIKE = [
    777, 865, 726, 831, 840, 906, 822, 857, 872, 852,
    859, 900, 998, 781, 846, 839, 894, 856, 823, 858,
]
# A single resident-memory step, then level.
NATIVE_RSS_STEP = [
    559, 566, 570, 572, 573, 548, 572, 573, 573, 574,
    588, 613, 634, 637, 637, 531, 636, 637, 638, 638,
]
# Sustained resident-memory growth.
NATIVE_RSS_LEAK = [
    593, 568, 649, 561, 645, 626, 707, 665, 730, 739,
    810, 813, 840, 875, 872, 874, 965, 969, 1006, 1013,
]


def soak_output(entries: list[int], resident: list[int] | None = None) -> str:
    lines = ["soak seed=0x000000005eed0002 rounds=1200 workers=8 checkpoint_interval=60"]
    for index, count in enumerate(entries, 1):
        lines.append(
            f"checkpoint round={index * 60} allocations={index} frees={index} "
            f"mappings={count} threads=1 rss_kib={(resident[index - 1] if resident else 560) * 1024} "
            f"private_dirty_kib={(resident[index - 1] if resident else 560) * 1024}"
        )
    lines.append("summary allocations=1200 frees=1200 cleanup_runs=9600")
    return "\n".join(lines) + "\n"


class KernelSoakStabilityTests(unittest.TestCase):
    def test_mapping_peak_is_transient_across_equivalent_churn(self) -> None:
        result = stability.mapping_stability(TRANSIENT_SPIKE)
        self.assertEqual((result["first_half_max"], result["second_half_max"]), (861, 990))
        self.assertEqual((result["first_window_median"], result["last_window_median"]), (846, 821))
        self.assertFalse(result["exceeds_twenty_percent"])

    def test_native_peak_is_transient_across_equivalent_churn(self) -> None:
        result = stability.mapping_stability(NATIVE_SPIKE)
        self.assertEqual((result["first_half_max"], result["second_half_max"]), (906, 998))
        self.assertEqual((result["first_window_median"], result["last_window_median"]), (831, 856))
        self.assertFalse(result["exceeds_twenty_percent"])

    def test_sustained_mapping_accumulation_is_rejected(self) -> None:
        for source in (TRANSIENT_SPIKE, NATIVE_SPIKE):
            accumulating = [entries + 16 * index for index, entries in enumerate(source)]
            self.assertTrue(stability.mapping_stability(accumulating)["exceeds_twenty_percent"])

    def test_soak_reader_uses_the_same_plateau_and_keeps_other_bounds(self) -> None:
        record, failures = stability.evaluate_soak_output(soak_output(NATIVE_SPIKE), "soak-static-pie")
        self.assertEqual(failures, [])
        self.assertEqual(record["growth"]["mappings"], stability.mapping_stability(NATIVE_SPIKE))
        accumulating = [entries + 16 * index for index, entries in enumerate(NATIVE_SPIKE)]
        _, failures = stability.evaluate_soak_output(soak_output(accumulating), "soak-static-pie")
        self.assertEqual(len(failures), 1)
        self.assertIn("mappings window median grew", failures[0])

    def test_resident_memory_may_wander_but_not_leak(self) -> None:
        _, failures = stability.evaluate_soak_output(soak_output(NATIVE_SPIKE, NATIVE_RSS_STEP), "soak-static-pie")
        self.assertEqual(failures, [])
        _, failures = stability.evaluate_soak_output(soak_output(NATIVE_SPIKE, NATIVE_RSS_LEAK), "soak-static-pie")
        self.assertEqual(len(failures), 2)
        self.assertIn("rss_kib grew", failures[0])
        self.assertIn("private_dirty_kib grew", failures[1])

    def test_drain_thread_and_checkpoint_coverage_are_required(self) -> None:
        valid = soak_output(NATIVE_SPIKE)
        for changed, reason in (
            (valid.replace("allocations=1 frees=1", "allocations=1 frees=0", 1), "not drained"),
            (valid.replace("threads=1", "threads=2", 1), "thread observation"),
            (valid.replace("round=60 ", "round=59 ", 1), "checkpoint rounds"),
        ):
            with self.subTest(reason=reason):
                _, failures = stability.evaluate_soak_output(changed, "soak-static-pie")
                self.assertTrue(any(reason in failure for failure in failures), failures)

    def test_versioned_summary_reader_rejects_obsolete_and_missing_growth(self) -> None:
        record, failures = stability.evaluate_soak_output(soak_output(NATIVE_SPIKE), "soak-static-pie")
        self.assertFalse(failures)
        payload = {"schema": stability.SOAK_SCHEMA, "results": {"soak-static-pie": record}}
        with patch.object(Path, "read_text", return_value=json.dumps(payload)):
            self.assertEqual(stability.read_soak_summary(Path("unused")), payload["results"])
        payload["schema"] = "old-audit"
        with patch.object(Path, "read_text", return_value=json.dumps(payload)):
            with self.assertRaisesRegex(ValueError, "schema"):
                stability.read_soak_summary(Path("unused"))
        payload["schema"] = stability.SOAK_SCHEMA
        del record["growth"]["private_dirty_kib"]
        with patch.object(Path, "read_text", return_value=json.dumps(payload)):
            with self.assertRaisesRegex(ValueError, "growth"):
                stability.read_soak_summary(Path("unused"))

    def test_too_few_checkpoints_cannot_establish_a_plateau(self) -> None:
        with self.assertRaisesRegex(ValueError, "at least eight"):
            stability.mapping_stability([100] * 7)


if __name__ == "__main__":
    unittest.main()
