from pathlib import Path
from statistics import median
import sys

import x86_64_evidence as evidence

output = Path(sys.argv[1])
for row, low, high in [("allocator_64", 100000, 200000), ("allocator_4k", 50000, 100000)]:
    slope = {}
    for implementation in ("musl", "crabc"):
        result = {}
        for count in (low, high):
            result[count] = observations = []
            for trial in range(1, 6):
                directory = output / f"{implementation}-{row}-{count}-{trial}"
                execution = evidence.load_json(directory / "result.json", "launcher result")
                assert evidence.timing_launcher_status(execution) == {"kind": "exit", "code": 0}
                lines = [line.split(",") for line in (directory / "perf.csv").read_text().splitlines()]
                (event,) = [line for line in lines if len(line) >= 5 and line[2] == "instructions:u"]
                assert int(event[0]) > 0 and int(event[3]) > 0 and float(event[4]) == 100.0
                observations.append(int(event[0]))
            print(implementation, row, count, observations)
        slope[implementation] = slopes = [(b-a)/(high-low) for a, b in zip(result[low], result[high], strict=True)]
        print(implementation, row, "instructions per pair", slopes, "median", median(slopes))
    excess = [a-b for a, b in zip(slope["crabc"], slope["musl"], strict=True)]
    print(row, "instructions per pair excess", excess, "median", median(excess), flush=True)
