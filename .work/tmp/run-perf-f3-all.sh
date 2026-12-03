#!/bin/sh
set -eu
cd /home/josh/repos/crabc/.work/wt/x86-cand4
exec >> .work/tmp/perf-f3-all.log 2>&1
echo "wrapper $$ $(date -u +%H:%M:%S)" > .work/tmp/perf-f3-all.wrapper
export DOCKER_HOST=unix:///var/run/docker.sock
P="$PWD/.work/x86_64/feature-complete/out/dynamic/installed"
Q="$PWD/.work/x86_64/feature-complete/out/dynamic/qualification.json"
W=.work/x86_64/runtime-c-performance-f3
doas -n rm -rf "$W" 2>/dev/null || true
./scripts/dev-x86_64.sh perf-c plan \
  --dynamic-product "$P" --dynamic-qualification "$Q" --work-dir "$W"
for index in 1 2 3; do
  python3 - "$index" <<'PY'
import sys, time
index = sys.argv[1]
for _ in range(720):
    parts = open("/proc/loadavg").read().split()
    load = float(parts[0])
    runnable = int(parts[3].split("/")[0])
    if load <= 1.0 and runnable <= 2:
        print(f"attempt {index}: quiet window load={load} runnable={runnable}")
        break
    time.sleep(10)
else:
    raise SystemExit(f"attempt {index}: no quiet host window within two hours")
PY
  ./scripts/dev-x86_64.sh perf-c run \
    --dynamic-product "$P" --work-dir "$W/attempt-$index" \
    --attempt-roster "$W/attempt-roster.json" --attempt-index "$index"
done
./scripts/dev-x86_64.sh perf-c collect \
  --dynamic-product "$P" --work-dir "$W/collector" --attempt-roster "$W/attempt-roster.json"
./scripts/dev-x86_64.sh perf-c check "$W/collector/collector.json"
