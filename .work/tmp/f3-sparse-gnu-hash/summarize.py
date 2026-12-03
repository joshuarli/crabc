from collections import defaultdict
from pathlib import Path
from statistics import median

import x86_64_evidence as evidence

records = defaultdict(dict)
for path in sorted(Path("pmu").iterdir()):
    trial, family, style, workload = path.name.split("-")
    status = evidence.timing_launcher_status(evidence.load_json(path / "result.json", str(path)))
    assert status == {"kind": "exit", "code": 0}, (path, status)
    (event,) = [r.split(",") for r in (path / "perf.csv").read_text().splitlines()
                if ",instructions:u," in r]
    assert int(event[0]) > 0 and int(event[3]) > 0 and float(event[4]) == 100.0
    records[(family, style, workload)][int(trial)] = int(event[0])

def counts(key):
    assert set(records[key]) == set(range(1, 6))
    return [records[key][i] for i in range(1, 6)]

assert sum(len(v) for v in records.values()) == 60
for workload in ("startup", "constructor"):
    matrix = {}
    print(workload)
    for family in ("base", "filter"):
        for style in ("sysv", "both"):
            raw = counts((family, style, workload))
            nop = counts((family, style, "nop"))
            adjusted = [v - n for v, n in zip(raw, nop, strict=True)]
            matrix[(family, style)] = adjusted
            print(family, style, "raw", raw, "nop", nop, "corrected", adjusted,
                  "median", median(adjusted), "range", (min(adjusted), max(adjusted)))
        deltas = [g - s for s, g in zip(matrix[(family, "sysv")], matrix[(family, "both")], strict=True)]
        print(family, "dual minus SysV", deltas, "median", median(deltas),
              "range", (min(deltas), max(deltas)))
    seq = [fb - fs - bb + bs for bs, bb, fs, fb in zip(
        matrix[("base", "sysv")], matrix[("base", "both")],
        matrix[("filter", "sysv")], matrix[("filter", "both")], strict=True)]
    print("filter × dual interaction", seq, "median", median(seq))
