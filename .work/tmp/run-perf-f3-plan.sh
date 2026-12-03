#!/bin/sh
set -eu
cd /home/josh/repos/crabc/.work/wt/x86-cand4
exec >> .work/tmp/perf-f3-plan.log 2>&1
export DOCKER_HOST=unix:///var/run/docker.sock
echo "$$" > .work/tmp/perf-f3-plan.pid
P="$PWD/.work/x86_64/feature-complete/out/dynamic/installed"
Q="$PWD/.work/x86_64/feature-complete/out/dynamic/qualification.json"
doas -n rm -rf .work/x86_64/runtime-c-performance-f3 2>/dev/null || true
exec ./scripts/dev-x86_64.sh perf-c plan \
  --dynamic-product "$P" \
  --dynamic-qualification "$Q" \
  --work-dir .work/x86_64/runtime-c-performance-f3
