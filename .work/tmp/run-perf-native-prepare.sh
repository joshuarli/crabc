#!/bin/sh
set -eu
cd /home/josh/repos/crabc/.work/wt/x86-cand4
exec >> .work/tmp/perf-native-prepare.log 2>&1
export DOCKER_HOST=unix:///var/run/docker.sock
echo "$$" > .work/tmp/perf-native-prepare.pid
exec ./scripts/dev-x86_64.sh perf-native --prepare \
  --rustybench-source "$PWD/.work/x86_64/native-facade-inputs/rustybench" \
  --rustix-source "$PWD/.work/x86_64/native-facade-inputs/rustix"
