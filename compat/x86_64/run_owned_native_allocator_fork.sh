#!/usr/bin/env bash
# Installed native-allocator fork composition against pinned musl 1.2.6.
#
# The probe runs a multithreaded parent with live allocations and concurrent
# churn, forks from the initial thread, from a worker and after a joined
# worker, forks repeatedly under three-thread churn, and runs a
# single-threaded _Fork, and repeats a credential rendezvous while C11 and
# explicitly scheduled threads attach to the allocator. Allocating pthread_atfork handlers record their
# order. Each product must match the pinned oracle transcript. The native
# bitmap allocator is the installed runtime; supplied products are validated
# before use.
set -euo pipefail
ulimit -c 0
readonly ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
eval "$(python3 -B "$ROOT/compat/x86_64/native_arch.py")"
readonly arch oracle
readonly probe="$ROOT/compat/x86_64/owned_native_allocator_fork_probe.c"
readonly scenarios=(initial worker joined registration-retained repeat underscore synccall-create)

usage() {
    printf 'usage: %s [--static-sysroot STATIC_SYSROOT] [DYNAMIC_SYSROOT]\n' "$0" >&2
    exit 2
}

static_sysroot=''
dynamic_sysroot=''
while [ "$#" -gt 0 ]; do
    case "$1" in
        --static-sysroot)
            [ "$#" -ge 2 ] && [ -z "$static_sysroot" ] && [ -n "$2" ] || usage
            static_sysroot="$(realpath -e "$2")"
            shift 2
            ;;
        -*|'') usage ;;
        *)
            [ -z "$dynamic_sysroot" ] || usage
            dynamic_sysroot="$(realpath -e "$1")"
            shift
            ;;
    esac
done
[ -z "$static_sysroot" ] || [ -n "$dynamic_sysroot" ] || usage

python3 -B - "$ROOT" "${TMPDIR:-}" "$static_sysroot" "$dynamic_sysroot" <<'PY'
from pathlib import Path
import sys
root, temporary = map(Path, sys.argv[1:3])
if not temporary.is_dir() or temporary.resolve() != temporary or not temporary.is_relative_to(root / '.work'):
    raise SystemExit('native-allocator-fork TMPDIR must be a physical checkout .work directory')
for argument in sys.argv[3:]:
    if argument and not Path(argument).is_relative_to(root / '.work'):
        raise SystemExit('native-allocator-fork products must be checkout .work directories')
PY

work="$(mktemp -d "$TMPDIR/owned-native-allocator-fork.XXXXXX")"
readonly work
chmod a+rx "$work"
printf 'native-allocator-fork evidence: %s\n' "$work"

if [ -z "$static_sysroot" ]; then
    python3 -B "$ROOT/scripts/build_x86_64_owned_sysroot.py" \
        --architecture "$arch" --output "$work/static-sysroot" >"$work/static-build.json"
    static_sysroot="$work/static-sysroot"
fi
if [ -z "$dynamic_sysroot" ]; then
    python3 -B "$ROOT/scripts/build_x86_64_owned_dynamic_sysroot.py" \
        --architecture "$arch" --output "$work/dynamic-sysroot" >"$work/dynamic-build.json"
    dynamic_sysroot="$work/dynamic-sysroot"
fi
python3 -B - "$ROOT" "$static_sysroot" "$dynamic_sysroot" "$arch" <<'PY'
import json
from pathlib import Path
import sys
root, static, dynamic = map(Path, sys.argv[1:4])
arch = sys.argv[4]
sys.path.insert(0, str(root / 'compat/x86_64'))
import crabc_cc_owned_dynamic as driver
import owned_static_sysroot_package as package
package.validate_installed_tree(static, package.source_entries(static))
static_manifest = json.loads((static / 'share/crabc/manifest.json').read_text())
static_format = 'crabc-x86-64-owned-static-sysroot-v1' if arch == 'x86_64' else 'crabc-aarch64-owned-static-sysroot-v1'
dynamic_format = 'crabc-x86-64-owned-dynamic-sysroot-v1' if arch == 'x86_64' else 'crabc-aarch64-owned-dynamic-sysroot-v1'
if (static_manifest.get('format') != static_format
        or static_manifest.get('target') != f'{arch}-unknown-linux-musl'
        or static_manifest.get('allocator_backend') != 'bitmap'):
    raise SystemExit(f'static product is not a bitmap {arch} sysroot')
manifest = driver.validate_installation(dynamic)
if (manifest.get('format') != dynamic_format
        or manifest.get('target') != f'{arch}-unknown-linux-musl'):
    raise SystemExit(f'dynamic product is not an {arch} dynamic sysroot')
for name in ('dynamic-product-state.json', 'libc-shared.provenance.json'):
    if json.loads((dynamic / 'share/crabc' / name).read_text()).get('allocator_backend') != 'bitmap':
        raise SystemExit(f'dynamic {name} is not bitmap')
PY

# Run one mode and scenario; retain stdout, stderr and status, then compare
# with the oracle transcript for the same scenario.
run_case() {
    local mode="$1"
    local scenario="$2"
    local name="$mode-$scenario"
    shift 2
    local status=0
    # synccall-create takes a few seconds on an idle machine. Six at a time on
    # four processors took musl 72 seconds. The limit is only for a real hang.
    timeout 300 "$@" >"$work/$name.stdout" 2>"$work/$name.stderr" || status=$?
    printf '%s\n' "$status" >"$work/$name.status"
    if [ "$status" -ne 0 ]; then
        printf 'native-allocator-fork: %s exited %s\n' "$name" "$status" >&2
        cat "$work/$name.stderr" >&2
        return 1
    fi
    [ ! -s "$work/$name.stderr" ] || { cat "$work/$name.stderr" >&2; return 1; }
    [ "$mode" != oracle ] || return 0
    cmp "$work/oracle-$scenario.stdout" "$work/$name.stdout" || {
        printf 'native-allocator-fork: %s transcript differs from musl\n' "$name" >&2
        return 1
    }
}

"$oracle" -static -fno-pie -no-pie -std=c11 -pthread "$probe" -o "$work/oracle"
for scenario in "${scenarios[@]}"; do
    run_case oracle "$scenario" "$work/oracle" "$scenario"
done

for mode in static static-pie; do
    "$static_sysroot/bin/crabc-cc" "-$mode" -std=c11 -pthread "$probe" -o "$work/$mode"
    for scenario in "${scenarios[@]}"; do
        run_case "$mode" "$scenario" "$work/$mode" "$scenario"
    done
done

cp -a "$dynamic_sysroot" "$work/execution-root"
for mode in pie non-pie; do
    "$dynamic_sysroot/bin/crabc-cc-dynamic" "--dynamic-$mode" -std=c11 -pthread "$probe" -o "$work/dynamic-$mode"
    cp "$work/dynamic-$mode" "$work/execution-root/consumer-$mode"
    for scenario in "${scenarios[@]}"; do
        run_case "kernel-$mode" "$scenario" chroot "$work/execution-root" "/consumer-$mode" "$scenario"
        run_case "direct-$mode" "$scenario" chroot "$work/execution-root" "/lib/ld-crabc-$arch.so.1" \
            "/consumer-$mode" "$scenario"
    done
done
printf 'owned native-allocator fork: PASS (musl + bitmap static/static-PIE/dynamic PIE/non-PIE kernel/direct; initial/worker/joined/repeated fork, _Fork, credential rendezvous during C11/explicit-scheduling creation); evidence: %s\n' "$work"
