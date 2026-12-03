import json
from pathlib import Path
import subprocess
import sys
import time

checkout = Path.cwd()
revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
work = checkout / ".work/x86_64" / ("f3-release-" + revision[:9])
path = work / "attempt-roster.json"
planner = Path("/proc") / sys.argv[1] / "stat"
def identity():
    try:
        fields = planner.read_text().rsplit(") ", 1)[1].split()
    except FileNotFoundError:
        return None
    return fields[19] if fields[0] != "Z" else None
start = identity()
while start is not None and identity() == start:
    time.sleep(15)
if not path.is_file():
    sys.exit("release roster missing after planner exit")
roster = json.loads(path.read_text())
if roster["source_revision"] != revision or roster["budget"] != "full" or roster["correctness_admission"]["status"] != "available":
    sys.exit("release roster did not admit this source and full budget")
dispatcher = ["./scripts/dev-x86_64.sh", "perf-c"]
product = checkout / ".work/x86_64/feature-complete/out/dynamic/installed"
ready = Path.home() / ".local/bin/perf-gate-ready"
def wait_ready(label):
    while True:
        code = subprocess.run([ready]).returncode
        if code == 0: break
        if code != 75: sys.exit(f"host admission failed: {code}")
        print(f"{label}: perf gate deferred: host busy", flush=True)
        time.sleep(60)

native = checkout / ".work/x86_64"
report = work / "native-facade-full.json"
sources = ["--rustybench-source", native/"native-facade-inputs/rustybench",
           "--rustix-source", native/"native-facade-inputs/rustix"]
facade = ["./scripts/dev-x86_64.sh", "perf-native"]
wait_ready("Rust facade")
print("starting full Rust facade comparison", flush=True)
measurement = subprocess.run([*facade, "--mode", "full", "--report", report, *sources])
post = subprocess.run([ready, "-1"]).returncode
if post == 0 and measurement.returncode == 0:
    replay = subprocess.run([*facade, "--validate-report", report, *sources])
    print(f"Rust facade replay exit {replay.returncode}", flush=True)
else:
    print(f"Rust facade requires retry: measurement={measurement.returncode} post-run readiness={post}", flush=True)
for i in (1, 2, 3):
    wait_ready(f"C attempt {i}")
    destination = work / f"attempt-{i}"
    print(f"starting full C attempt {i}", flush=True)
    result = subprocess.run([*dispatcher, "run", "--dynamic-product", product, "--work-dir", destination,
                             "--attempt-roster", path, "--attempt-index", str(i)])
    after = subprocess.run([ready, "-1"]).returncode
    if after: sys.exit(f"attempt {i} inadmissible; post-run readiness returned {after}")
    result.check_returncode()
    if json.loads((destination/"report.json").read_text())["status"] != "complete-evidence":
        sys.exit(f"attempt {i} incomplete")
collector = work / "collector"
subprocess.run([*dispatcher, "collect", "--dynamic-product", product, "--work-dir", collector, "--attempt-roster", path], check=True)
subprocess.run([*dispatcher, "check", collector/"collector.json"], check=True)
