from pathlib import Path
from statistics import median
import x86_64_evidence as evidence

records = {}
for trial in sorted(Path("trials").iterdir()):
    pair, offset, loops, role = trial.name.split("-")
    result = evidence.timing_launcher_status(evidence.load_json(trial / "result.json", trial.name))
    assert result == {"kind": "exit", "code": 0}, (trial, result)
    lines = (trial / "perf.csv").read_text().splitlines()
    (event,) = [line.split(",") for line in lines if ",instructions:u," in line]
    count = int(event[0])
    assert count > 0 and int(event[3]) > 0 and float(event[4]) == 100.0
    records[(int(pair), int(offset), int(loops), role)] = count
assert len(records) == 60
for offset, n1 in [(0, 38), (3, 39)]:
    by_role = {}
    for role in ("crabc", "musl"):
        counts = [[records[(pair, offset, n1 * step, role)] for step in (1, 2, 3)] for pair in range(1, 6)]
        intervals = [[(mid - lo) / n1, (hi - mid) / n1] for lo, mid, hi in counts]
        both = [(hi - lo) / (2 * n1) for lo, _, hi in counts]
        by_role[role] = both
        print(offset, role, "raw", counts, "N2-N1 / N3-N2", intervals)
        print(offset, role, "N3-N1 slope", both, "median", median(both), "range", (min(both), max(both)))
    excesses = [c - m for c, m in zip(by_role["crabc"], by_role["musl"], strict=True)]
    ratios = [c / m for c, m in zip(by_role["crabc"], by_role["musl"], strict=True)]
    print(offset, "paired excess", excesses, "paired ratio", ratios, "median ratio", median(ratios))
