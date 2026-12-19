"""Judge one architecture's matched native XSH shards: Crabc against stock musl.

The owner's 2026-12-18 ruling lets a shard that skipped only cases with a
classified environment reason count as complete, provided both providers
skipped the same IDs with the same reasons. Any failure, any unclassified
skip and any difference between the providers is still NO-GO. Skips are
reported, never dropped. Extending SKIP_CLASSES needs an owner ruling.
"""

from collections import Counter
from collections.abc import Mapping, Sequence
import json
from pathlib import Path
import re
import sys

type Row = tuple[str, object]  # (outcome, reason) of one case_finished event

PROVIDERS = ("crabc", "musl")
SHARDS = 4

# Class name -> full-match patterns for the `detail` of a `test_skip` reason.
SKIP_CLASSES = {
    "util-linux-namespaces": [r"requires private util-linux IPC, mount and PID namespaces"],
    "user-namespaces": [r"the kernel refuses .*\bnamespaces?", r"user namespaces are unavailable"],
    "fixture-environment": [r"fixture environment is absent", r"requires .+ fixtures?"],
    "instruction-selection": [r".+ instruction selection"],
}
_COMPILED = [(name, [re.compile(p) for p in patterns]) for name, patterns in SKIP_CLASSES.items()]


def classify(reason: object) -> str | None:
    """The class of a skip reason, or None when it is not a classified environment reason."""
    if not isinstance(reason, dict) or reason.get("kind") != "test_skip" or not isinstance(reason.get("detail"), str):
        return None
    for name, patterns in _COMPILED:
        if any(p.fullmatch(reason["detail"]) for p in patterns):
            return name
    return None


def shard_exit_problem(exit_code: int, summary: Mapping[str, object], terminal: Sequence[Mapping[str, object]]) -> str | None:
    """Why one shard's exit status is not complete, or None. Exit 2 is accepted only for skips alone."""
    if exit_code == 0:
        return None
    counts = summary.get("counts")
    if not isinstance(counts, dict):
        return f"exit {exit_code}"
    skipped = sum(event["outcome"] == "skipped" for event in terminal)
    if (exit_code == 2 and summary.get("status") == 2 and skipped
            and counts.get("skipped") == skipped
            and not any(counts.get(k) for k in ("failed", "timed_out", "cancelled", "not_executed"))
            and counts.get("passed", 0) + skipped == len(terminal)):
        return None
    return f"exit {exit_code}"


def judge(rows: Mapping[str, Mapping[str, Row]], incomplete: Sequence[str], expected: Sequence[str] | None) -> list[str]:
    """Problems and the skip report for the per-provider {case: (outcome, reason)} rows."""
    problems = list(incomplete)
    for provider in PROVIDERS:
        if expected is None or sorted(rows[provider]) != expected:
            problems.append(f"{provider}: corpus union not proved")
    for case in sorted(rows["crabc"].keys() | rows["musl"].keys()):
        pair = [rows[p].get(case) for p in PROVIDERS]
        if pair[0] != pair[1] or any(row is None or row[0] not in {"passed", "skipped"} for row in pair):
            problems.append(f"{case} differs or did not pass: {json.dumps(pair)}")
        elif pair[0][0] == "skipped" and classify(pair[0][1]) is None:
            problems.append(f"{case} has an unclassified skip: {json.dumps(pair[0][1])}")
    return problems


def read_shard(base: Path, provider: str, index: int, expected: list[str] | None, rows: dict[str, Row]) -> tuple[list[str], str | None]:
    """Validate one shard's receipts and add its terminal rows; returns the inventory."""
    status = json.loads((base / "status.json").read_text())
    inventory = json.loads((base / "inventory.json").read_text())
    selected = json.loads((base / "selected.json").read_text())
    events = [json.loads(line) for line in (base / "events.jsonl").read_text().splitlines()]
    if expected is None:
        expected = inventory
    assert expected == sorted(set(inventory)) == inventory
    assert status == {"provider": provider, "shard": index, "exit": status["exit"]}
    assert selected == expected[index::SHARDS]
    assert events[0]["event"] == "run_started" and events[0]["selected"] == selected
    assert all(event["schema"] == 1 and event["run_id"] == events[0]["run_id"] for event in events)
    assert events[-1]["event"] == "run_finished"
    assert events[-1]["selected"] == events[-1]["completed"] == len(selected)
    assert sum(event["event"] == "run_started" for event in events) == 1
    assert sum(event["event"] == "run_finished" for event in events) == 1
    terminal = [event for event in events if event["event"] == "case_finished"]
    assert sorted(event["case_id"] for event in terminal) == selected
    assert not set(selected).intersection(rows)
    rows.update((event["case_id"], (event["outcome"], event["reason"])) for event in terminal)
    return expected, shard_exit_problem(status["exit"], events[-1], terminal)


def check(reports: str | Path, arch: str) -> tuple[bool, list[str]]:
    """Return (ok, report lines) for the native shards of one architecture under reports/."""
    expected: list[str] | None = None
    rows: dict[str, dict[str, Row]] = {}
    incomplete: list[str] = []
    for provider in PROVIDERS:
        rows[provider] = {}
        for index in range(SHARDS):
            base = Path(reports) / f"native-{arch}-{provider}-{index}"
            try:
                expected, problem = read_shard(base, provider, index, expected, rows[provider])
                if problem:
                    incomplete.append(f"{provider}/{index}: {problem}")
            except (OSError, ValueError, KeyError, IndexError, AssertionError) as error:
                incomplete.append(f"{provider}/{index}: missing or invalid evidence: {error}")
    lines = []
    for provider in PROVIDERS:
        lines.append(f"{provider} {dict(Counter(outcome for outcome, _ in rows[provider].values()))}")
        skips = Counter((classify(reason) or "UNCLASSIFIED", reason.get("detail") if isinstance(reason, dict) else reason)
                        for outcome, reason in rows[provider].values() if outcome == "skipped")
        lines.extend(f"  skipped {n:4d} {name}: {detail}" for (name, detail), n in sorted(skips.items(), key=lambda i: (i[0][0], -i[1], str(i[0][1]))))
    problems = judge(rows, incomplete, expected)
    lines.extend(f"NO-GO {problem}" for problem in problems)
    lines.append(f"{arch}: {'NO-GO' if problems else 'GO'}")
    return not problems, lines


if __name__ == "__main__":
    ok, lines = check(sys.argv[2], sys.argv[1])
    print("\n".join(lines))
    raise SystemExit(0 if ok else "full native parity did not pass")
