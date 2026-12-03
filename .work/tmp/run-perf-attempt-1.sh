#!/bin/sh
set -eu
cd /home/josh/repos/crabc/.work/wt/x86-cand4
exec >> .work/tmp/perf-attempt-1.log 2>&1
echo "wrapper $$ $(date -u +%H:%M:%S)" > .work/tmp/perf-attempt-1.wrapper
export DOCKER_HOST=unix:///var/run/docker.sock
python3 - <<'PY'
import time
for _ in range(720):
    parts = open("/proc/loadavg").read().split()
    load = float(parts[0])
    runnable = int(parts[3].split("/")[0])
    if load <= 1.0 and runnable <= 2:
        print(f"quiet window: load={load} runnable={runnable}")
        break
    time.sleep(10)
else:
    raise SystemExit("no quiet host window within two hours")
PY
P="$PWD/.work/x86_64/feature-complete/out/dynamic/installed"
exec ./scripts/dev-x86_64.sh perf-c run \
  --dynamic-product "$P" \
  --work-dir .work/x86_64/runtime-c-performance-final/attempt-1 \
  --attempt-roster .work/x86_64/runtime-c-performance-final/attempt-roster.json \
  --attempt-index 1
