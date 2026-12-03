#!/bin/sh
set -eu
archive=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
scratch=$(realpath "$1")
run=$(mktemp -d "$scratch/f3-paired.XXXXXXXX")
printf 'Replay outputs in %s\n' "$run"
(cd "$archive" && sha256sum -c SHA256SUMS && sha256sum -c REPLAY.sha256)
mkdir -p "$run/workspace" "$run/ab" "$run/retained/build/harness"
tar -xzf "$archive/replay-workspace.tar.gz" -C "$run/workspace"
tar -xzf "$archive/trials.tar.gz" -C "$run/ab" base.so combined.so tls-inputs
cp "$archive/run-paired.sh" "$run/ab/"
cp "$archive/x86_64_timing_launcher" "$run/retained/build/harness/"
docker run --rm --network none --cap-add PERFMON --security-opt seccomp=unconfined \
  --cpuset-cpus=1 -v "$run/workspace:/workspace:ro" -v "$run/ab:/ab" \
  -v "$run/retained:/retained:ro" -w /workspace \
  sha256:b243d937bf906259565a2e3e1b4162a6d1162a5209405995b12a62a9beccd394 \
  sh /ab/run-paired.sh combined paired
