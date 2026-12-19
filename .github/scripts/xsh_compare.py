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
    "fixture-environment": [
        r"fixture environment is absent", r"requires .+ fixtures?", r"set [A-Z][A-Z0-9_]* to .+",
        re.escape("the frozen checkpoint commit is not in this repository's history"),
    ],
    "instruction-selection": [r".+ instruction selection"],
    # Root, credentials, capabilities and network namespaces the native runner lacks; the joint guest
    # gate runs these cases as root.
    "runner-privileges": [
        r"requires \d+ supplementary groups?",
        *map(re.escape, (
            "changing credentials requires root", "changing numeric owners requires root",
            "chroot requires root", "chroot needs Linux root privileges",
            "credential transitions require root inside a Linux namespace",
            "foreground mdev daemon requires Linux root privileges",
            "requires a root Linux test process", "requires root user",
            "requires root to set arbitrary uid and gid", "requires root to set unused uid and gid",
            "running senders as other users needs real root", "setting supplementary groups requires root",
            "this scenario needs real root, because its server drops group privileges",
            "needs a supplementary group", "no supplementary group available for chgrp",
            "IPv4 source-route IP_OPTIONS requires CAP_NET_RAW", "raw sockets need CAP_NET_RAW",
            "TCP probes need a raw ICMP socket", "/dev/kmsg is not readable by this user",
            "file capability fixture unavailable", "fixture project-ID update refused",
            "cannot build a network namespace with dummy and veth devices",
            "recycling a pid needs an unprivileged user and pid namespace",
        )),
    ],
    # Cases for another platform or host configuration: macOS requests, or the fallback a Linux
    # host with these features never takes.
    "other-platform": list(map(re.escape, (
        "clonefile is macOS only", "covers non-Linux hosts", "F_BARRIERFSYNC and F_FULLFSYNC are macOS requests",
        "requires macOS and hdiutil to attach an HFS+ volume", "live collection runs on Linux",
        "Linux mdev behavior has dedicated tests", "syscall tracing is supported on Linux",
        "/dev/shm supports xattrs on this system",
    ))),
    # Host tools the test image does not install.
    "host-tool": list(map(re.escape, (
        "requires the host mold linker", "requires docker with the xsh-oracle image (dev/reference/oracle.sh)",
        "/bin/xsh is not installed", "setfacl is not installed",
    ))),
}
_COMPILED = [(name, [re.compile(p) for p in patterns]) for name, patterns in SKIP_CLASSES.items()]

# Tests of XSH's `skip` builtin, which pass by skipping: each case ID with its exact reason (owner, 2026-12-19).
SKIP_SELF_TESTS = {
    "tests/xsh/basic.xsh::test_skip": "later",
    "tests/xsh/stdlib/test.xsh::test_skip_function_is_covered": "covered skip",
}


def classify(reason: object) -> str | None:
    """The class of a skip reason, or None when it is not a classified environment reason."""
    if not isinstance(reason, dict) or reason.get("kind") != "test_skip" or not isinstance(reason.get("detail"), str):
        return None
    for name, patterns in _COMPILED:
        if any(p.fullmatch(reason["detail"]) for p in patterns):
            return name
    return None


def skip_class(case: str, reason: object) -> str | None:
    """The class of one case's skip: a skip self-test by its ID and exact reason, otherwise by its reason."""
    if case in SKIP_SELF_TESTS and isinstance(reason, dict) and reason.get("kind") == "test_skip" \
            and reason.get("detail") == SKIP_SELF_TESTS[case]:
        return "skip-self-test"
    return classify(reason)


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
        elif pair[0][0] == "skipped" and skip_class(case, pair[0][1]) is None:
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
        skips = Counter((skip_class(case, reason) or "UNCLASSIFIED", reason.get("detail") if isinstance(reason, dict) else reason)
                        for case, (outcome, reason) in rows[provider].items() if outcome == "skipped")
        lines.extend(f"  skipped {n:4d} {name}: {detail}" for (name, detail), n in sorted(skips.items(), key=lambda i: (i[0][0], -i[1], str(i[0][1]))))
    problems = judge(rows, incomplete, expected)
    lines.extend(f"NO-GO {problem}" for problem in problems)
    lines.append(f"{arch}: {'NO-GO' if problems else 'GO'}")
    return not problems, lines


if __name__ == "__main__":
    ok, lines = check(sys.argv[2], sys.argv[1])
    print("\n".join(lines))
    raise SystemExit(0 if ok else "full native parity did not pass")
