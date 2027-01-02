#!/usr/bin/env bash
# Resource-sized installed pthread_atfork registry against pinned musl.
set -euo pipefail
ulimit -c 0
readonly ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
eval "$(python3 -B "$ROOT/compat/x86_64/native_arch.py")"
readonly oracle_cc="$oracle"
readonly probe="$ROOT/compat/x86_64/owned_atfork_registry_probe.c"
readonly private_probe="$ROOT/compat/x86_64/owned_process_private_symbols_probe.c"
[ "$(uname -s)" = Linux ] || { printf 'atfork registry requires native Linux\n' >&2; exit 1; }
provided_static_sysroot=''
provided_dynamic_sysroot=''
if [ "$#" -eq 1 ] && [ -n "$1" ] && [[ "$1" != -* ]]; then
    provided_dynamic_sysroot="$1"
elif [ "$#" -eq 3 ] && [ "$1" = --static-sysroot ] && [ -n "$2" ] && [ -n "$3" ] && [[ "$2" != -* ]] && [[ "$3" != -* ]]; then
    provided_static_sysroot="$2"
    provided_dynamic_sysroot="$3"
elif [ "$#" -ne 0 ]; then
    printf 'usage: %s [--static-sysroot STATIC_SYSROOT] [DYNAMIC_SYSROOT]\n' "$0" >&2
    exit 2
fi
if [ -n "$provided_static_sysroot" ]; then
    provided_static_sysroot="$(realpath -e "$provided_static_sysroot")"
fi
if [ -n "$provided_dynamic_sysroot" ]; then
    provided_dynamic_sysroot="$(realpath -e "$provided_dynamic_sysroot")"
fi
python3 -B - "$ROOT" "${TMPDIR:-}" "$provided_dynamic_sysroot" "$provided_static_sysroot" <<'PY'
from pathlib import Path
import sys
root, temporary = map(Path, sys.argv[1:3])
if not temporary.is_dir() or temporary.resolve() != temporary or not temporary.is_relative_to(root / '.work'):
    raise SystemExit('atfork-registry TMPDIR must be a physical checkout .work directory')
for argument in sys.argv[3:]:
    if not argument:
        continue
    product = Path(argument)
    if not product.is_dir() or not product.is_relative_to(root / '.work'):
        raise SystemExit('atfork-registry product must be a checkout .work directory')
PY
work="$(mktemp -d "$TMPDIR/owned-atfork-registry.XXXXXX")"
readonly work
chmod a+rx "$work"
printf 'atfork-registry evidence: %s\n' "$work"
uname -smr >"$work/execution-host.txt"
"$oracle_cc" -static -fno-pie -no-pie -std=c11 -pthread "$probe" -o "$work/oracle"
for scenario in ordinary exit-hooks allocating-threads locale-threads; do
    timeout 20 "$work/oracle" "$scenario" >"$work/oracle-$scenario.stdout"
done
if [ -z "$provided_dynamic_sysroot" ]; then
    python3 -B "$ROOT/scripts/build_x86_64_owned_sysroot.py" --architecture "$arch" --output "$work/static-sysroot" >"$work/static-build.json"
    provided_static_sysroot="$work/static-sysroot"
fi
if [ -n "$provided_static_sysroot" ]; then
    for mode in static static-pie; do
        "$provided_static_sysroot/bin/crabc-cc" "-$mode" -std=c11 "$probe" -o "$work/$mode"
        "$provided_static_sysroot/bin/crabc-cc" "-$mode" -std=c11 \
            "$ROOT/compat/x86_64/owned_atfork_internal_alloc_probe.c" -o "$work/$mode-internal-alloc"
        timeout 20 "$work/$mode-internal-alloc"
        for scenario in ordinary exit-hooks allocating-threads locale-threads; do
            timeout 20 "$work/$mode" "$scenario" >"$work/$mode-$scenario.stdout"
            cmp "$work/oracle-$scenario.stdout" "$work/$mode-$scenario.stdout"
        done
    done
fi
if [ -z "$provided_dynamic_sysroot" ]; then
    python3 -B "$ROOT/scripts/build_x86_64_owned_dynamic_sysroot.py" --architecture "$arch" --output "$work/dynamic-sysroot" >"$work/dynamic-build.json"
    provided_dynamic_sysroot="$work/dynamic-sysroot"
fi
cp -a "$provided_dynamic_sysroot" "$work/execution-root"
"$provided_dynamic_sysroot/bin/crabc-cc-dynamic" --dynamic-pie -std=c11 \
    -c "$private_probe" -o "$work/private-symbols.o"
"$oracle_cc" "$work/private-symbols.o" -o "$work/oracle-private-symbols"
timeout 20 "$work/oracle-private-symbols" >"$work/oracle-private-symbols.stdout"
for mode in pie non-pie; do
    "$provided_dynamic_sysroot/bin/crabc-cc-dynamic" "--dynamic-$mode" \
        "$work/private-symbols.o" -o "$work/execution-root/private-symbols-$mode"
    timeout 20 chroot "$work/execution-root" "/private-symbols-$mode" \
        >"$work/private-symbols-$mode.stdout"
    cmp "$work/oracle-private-symbols.stdout" "$work/private-symbols-$mode.stdout"
    timeout 20 chroot "$work/execution-root" "/lib/ld-crabc-$arch.so.1" \
        "/private-symbols-$mode" >"$work/private-symbols-direct-$mode.stdout"
    cmp "$work/oracle-private-symbols.stdout" "$work/private-symbols-direct-$mode.stdout"
    "$provided_dynamic_sysroot/bin/crabc-cc-dynamic" "--dynamic-$mode" -std=c11 \
        "$ROOT/compat/x86_64/owned_atfork_internal_alloc_probe.c" -o "$work/execution-root/internal-alloc-$mode"
    timeout 20 chroot "$work/execution-root" "/internal-alloc-$mode"
    timeout 20 chroot "$work/execution-root" "/lib/ld-crabc-$arch.so.1" "/internal-alloc-$mode"
    "$provided_dynamic_sysroot/bin/crabc-cc-dynamic" "--dynamic-$mode" -std=c11 "$probe" -o "$work/dynamic-$mode"
    cp "$work/dynamic-$mode" "$work/execution-root/consumer-$mode"
    for scenario in ordinary exit-hooks allocating-threads locale-threads; do
        timeout 20 chroot "$work/execution-root" "/consumer-$mode" "$scenario" >"$work/dynamic-$mode-$scenario.stdout"
        cmp "$work/oracle-$scenario.stdout" "$work/dynamic-$mode-$scenario.stdout"
        timeout 20 chroot "$work/execution-root" "/lib/ld-crabc-$arch.so.1" \
            "/consumer-$mode" "$scenario" >"$work/direct-$mode-$scenario.stdout"
        cmp "$work/oracle-$scenario.stdout" "$work/direct-$mode-$scenario.stdout"
    done
done
# Keep the default products at the paths used by the other installed checks.
# Supplying products must never cause a rebuild or test another pair.
if [ "$#" -eq 0 ]; then
    readonly bitmap="$work/bitmap"
    mkdir "$bitmap"
    readonly builder="$ROOT/scripts/build_x86_64_owned_combined_sysroot.py"
    python3 -B "$builder" build "$bitmap/installed"
    readonly products="$bitmap/installed.build"
    TMPDIR="$bitmap" bash "$ROOT/compat/x86_64/run_owned_atfork_registry.sh" \
        --static-sysroot "$products/static" "$products/dynamic"
    TMPDIR="$bitmap" bash "$ROOT/compat/x86_64/run_owned_native_allocator_fork.sh" \
        --static-sysroot "$products/static" "$products/dynamic"
    python3 -B "$builder" package "$bitmap/installed" "$bitmap/runtime.tar"
    python3 -B "$builder" extract "$bitmap/runtime.tar" "$bitmap/extracted"
    python3 -B "$builder" compare "$bitmap/installed" "$bitmap/extracted"
    TMPDIR="$bitmap" bash "$ROOT/compat/x86_64/run_owned_atfork_registry.sh" \
        --static-sysroot "$bitmap/extracted" "$bitmap/extracted"
fi
if [ -n "$provided_static_sysroot" ]; then
    modes='static/static-PIE and dynamic PIE/non-PIE kernel/direct'
else
    modes='dynamic PIE/non-PIE kernel/direct'
fi
printf 'owned atfork registry: PASS (musl + installed %s, 4096-4099 ordered callbacks, three-generation inherited registry, child/parent/worker registration, failed-fork parent completion; atexit/__cxa_atexit order, registration during exit, fork-inherited and worker-thread exit hooks; allocation in children forked while threads allocate, setlocale and bindtextdomain in children forked while threads call them; dynamic private-hook lookup rejection and public aliases); evidence: %s\n' "$modes" "$work"
