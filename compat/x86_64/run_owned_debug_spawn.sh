#!/usr/bin/env bash
# The spawn workload on a debug static library. Its unoptimized frames need the
# most of the spawn child's fixed stack, and no other check runs one.
set -euo pipefail
readonly ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
[ "$#" -eq 0 ] || { printf 'usage: %s\n' "$0" >&2; exit 2; }
work="$(mktemp -d "$TMPDIR/owned-debug-spawn.XXXXXX")"
readonly work
python3 -B "$ROOT/scripts/build_x86_64_owned_sysroot.py" --profile debug \
    --output "$work/static" >"$work/static-build.json"
exec bash "$ROOT/compat/x86_64/run_owned_dynamic_spawn.sh" --static-sysroot "$work/static"
