import json
import os
from pathlib import Path
import subprocess
import sys
import time

pid = int(sys.argv[1])
revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
stat_file = Path(f"/proc/{pid}/stat")
def process_start():
    try:
        fields = stat_file.read_text().rsplit(") ", 1)[1].split()
    except FileNotFoundError:
        return None
    return fields[19] if fields[0] != "Z" else None
start = process_start()
if start is None:
    sys.exit("qualification process was already gone")
while process_start() == start:
    time.sleep(30)
work = Path(".work/x86_64/feature-complete")
summary = json.loads((work / "summary.json").read_text())
if not summary["complete"] or summary["profile"] != "correctness" or summary["source"]["revision"] != revision:
    sys.exit("qualification ended without a complete correctness result at the selected revision")
if subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() != revision:
    sys.exit("checkout changed during qualification")
dynamic = work / "out/dynamic"
out = Path(".work/x86_64") / ("f3-release-" + revision[:9])
subprocess.run(["./scripts/dev-x86_64.sh","perf-c","plan","--dynamic-product",dynamic/"installed",
                "--dynamic-qualification",dynamic/"qualification.json","--work-dir",out], check=True)
roster = json.loads((out/"attempt-roster.json").read_text())
print(roster["correctness_admission"]["status"], out, flush=True)
