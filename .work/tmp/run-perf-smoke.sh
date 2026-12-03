#!/bin/sh
set -eu
cd /home/josh/repos/crabc/.work/wt/x86-cand4
exec >> .work/tmp/perf-smoke-1.log 2>&1
export DOCKER_HOST=unix:///var/run/docker.sock
P="$PWD/.work/x86_64/feature-complete/out/dynamic/installed"
echo "$$" > .work/tmp/perf-smoke-1.pid
exec ./scripts/dev-x86_64.sh perf-c run --implementation-smoke \
  --dynamic-product "$P" \
  --work-dir .work/x86_64/perf-smoke/attempt-1 \
  --attempt-roster .work/x86_64/perf-smoke/attempt-roster.json \
  --attempt-index 1
