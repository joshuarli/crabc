#!/usr/bin/env python3
"""Judge kernel memory, mapping and thread observations at drained checkpoints."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Sequence

RSS_WANDER_KIB = 32 * 1024
SOAK_SCHEMA = "crabc.owned-native-allocator-soak/kernel-v1"


def _median_twice(values: Sequence[int]) -> int:
    ordered = sorted(values)
    middle = len(ordered) // 2
    return 2 * ordered[middle] if len(ordered) % 2 else ordered[middle - 1] + ordered[middle]


def mapping_stability(entries: Sequence[int]) -> dict[str, int | float | bool]:
    if len(entries) < 8:
        raise ValueError("mapping stability needs at least eight drained checkpoints")
    if any(entry <= 0 for entry in entries):
        raise ValueError("mapping stability needs positive mapping counts")
    window = len(entries) // 4
    first, last = _median_twice(entries[:window]), _median_twice(entries[-window:])
    half = len(entries) // 2
    return {"first_half_max": max(entries[:half]), "second_half_max": max(entries[half:]),
            "window_checkpoints": window, "first_window_median": first / 2,
            "last_window_median": last / 2, "exceeds_twenty_percent": last * 10 > first * 12}


def fields(line: str) -> dict[str, str]:
    return {key: value for key, value in (item.split("=", 1) for item in line.split()[1:])}


def evaluate_soak_output(output: str, label: str) -> tuple[dict[str, object], list[str]]:
    lines = output.splitlines()
    if not lines or not lines[0].startswith("soak "):
        raise ValueError(f"{label}: missing soak header")
    summaries = [line for line in lines if line.startswith("summary ")]
    if len(summaries) != 1:
        raise ValueError(f"{label}: missing or duplicate summary")
    checkpoints = [fields(line) for line in lines if line.startswith("checkpoint ")]
    record: dict[str, object] = {"header": fields(lines[0]), "summary": fields(summaries[0]),
                                 "checkpoints": checkpoints}
    failures: list[str] = []
    if len(checkpoints) < 8:
        failures.append(f"{label}: at least eight checkpoints are required")
        return record, failures
    required = ("round", "allocations", "frees", "rss_kib", "private_dirty_kib", "mappings", "threads")
    try:
        points = [{key: int(point[key]) for key in required} for point in checkpoints]
    except (KeyError, ValueError) as error:
        raise ValueError(f"{label}: missing or invalid checkpoint observation") from error
    if any(point["rss_kib"] <= 0 or point["private_dirty_kib"] < 0 or point["threads"] != 1 for point in points):
        failures.append(f"{label}: invalid memory or drained thread observation")
    if any(point["allocations"] <= 0 or point["allocations"] != point["frees"] for point in points):
        failures.append(f"{label}: checkpoint allocations were not drained")
    try:
        rounds = int(record["header"]["rounds"])
        interval = int(record["header"]["checkpoint_interval"])
        total_allocations = int(record["summary"]["allocations"])
        total_frees = int(record["summary"]["frees"])
        expected_rounds = list(range(interval, rounds + 1, interval)) if interval > 0 else []
        if rounds > 0 and (not expected_rounds or expected_rounds[-1] != rounds):
            expected_rounds.append(rounds)
        if rounds <= 0 or interval <= 0 or [point["round"] for point in points] != expected_rounds:
            failures.append(f"{label}: checkpoint rounds do not match the workload")
        if total_allocations <= 0 or total_allocations != total_frees:
            failures.append(f"{label}: summary allocations were not drained")
    except (KeyError, ValueError) as error:
        raise ValueError(f"{label}: malformed workload or summary") from error
    try:
        plateau = mapping_stability([point["mappings"] for point in points])
    except ValueError as error:
        failures.append(f"{label}: {error}")
        plateau = {}
    growth: dict[str, object] = {"mappings": plateau}
    if plateau.get("exceeds_twenty_percent"):
        failures.append(f"{label}: mappings window median grew from {plateau['first_window_median']} to {plateau['last_window_median']}")
    half = len(points) // 2
    for key in ("rss_kib", "private_dirty_kib"):
        entries = [point[key] for point in points]
        first, later = max(entries[:half]), max(entries[half:])
        growth[key] = {"first_half_max": first, "second_half_max": later}
        if later > first + first // 10 + RSS_WANDER_KIB:
            failures.append(f"{label}: {key} grew from {first} to {later} across equivalent churn")
    record["growth"] = growth
    return record, failures


def read_soak_summary(path: Path) -> dict[str, object]:
    """Read the versioned kernel evidence; reject obsolete or malformed shapes."""
    data = json.loads(path.read_text())
    if not isinstance(data, dict) or set(data) != {"schema", "results"} or data["schema"] != SOAK_SCHEMA:
        raise ValueError("invalid soak evidence schema")
    results = data["results"]
    if not isinstance(results, dict) or not results:
        raise ValueError("missing soak results")
    for record in results.values():
        if not isinstance(record, dict) or set(record) != {"header", "summary", "checkpoints", "growth"}:
            raise ValueError("invalid soak evidence record")
        if not isinstance(record["growth"], dict) or set(record["growth"]) != {"mappings", "rss_kib", "private_dirty_kib"}:
            raise ValueError("invalid kernel growth evidence")
    return results


def main() -> None:
    work = Path(sys.argv[1])
    summary: dict[str, object] = {}
    failures: list[str] = []
    outputs = sorted(work.glob("soak-*.stdout"))
    if not outputs:
        raise SystemExit("native-allocator-soak: no soak transcripts")
    for stdout in outputs:
        label = stdout.stem
        record, case_failures = evaluate_soak_output(stdout.read_text(), label)
        summary[label] = record
        failures.extend(case_failures)
    summary_path = work / "soak-summary.json"
    summary_path.write_text(json.dumps({"schema": SOAK_SCHEMA, "results": summary}, indent=2, sort_keys=True) + "\n")
    read_soak_summary(summary_path)
    for label, record in summary.items():
        print(f"{label}: {record['summary']} final {record['checkpoints'][-1]}")
    if failures:
        raise SystemExit("native-allocator-soak: " + "; ".join(failures))


if __name__ == "__main__":
    main()
