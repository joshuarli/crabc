#!/bin/sh
set -eu
. /home/josh/crabc-env.sh
P=.work/x86_64/f3-opt/out/dynamic/installed
W=.work/x86_64/f3-opt/smoke
rm -rf "$W"
./scripts/dev-x86_64.sh perf-c plan --implementation-smoke \
    --dynamic-product "$P" --work-dir "$W"
./scripts/dev-x86_64.sh perf-c run --implementation-smoke \
    --dynamic-product "$P" --work-dir "$W/attempt-1" \
    --attempt-roster "$W/attempt-roster.json" --attempt-index 1
./scripts/dev-x86_64.sh perf-c collect \
    --dynamic-product "$P" --work-dir "$W/collector" --attempt-roster "$W/attempt-roster.json"
./scripts/dev-x86_64.sh perf-c check "$W/collector/collector.json"
echo SMOKE-DONE
