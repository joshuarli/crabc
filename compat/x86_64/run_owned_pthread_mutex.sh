#!/usr/bin/env bash
# Installed static/dynamic extended and priority-inheritance mutex evidence.
set -euo pipefail
ulimit -c 0

readonly ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
eval "$(python3 -B "$ROOT/compat/x86_64/native_arch.py")"
readonly ORACLE_CC="$oracle"
readonly PROBE="$ROOT/compat/x86_64/owned_pthread_mutex_probe.c"
readonly -a SCENARIOS=(recursive errorcheck timed robust robust-handoff recursive-condition c11 pi pi-condition-lifecycle attributes c11-condition many-threads)

# Aggregate dynamic gates supply an already built installed or extracted
# product. The focused command builds and checks both static entries; the
# pthread family supplies its sealed static product with --static-sysroot.
. "$ROOT/compat/x86_64/owned_pthread_product_arguments.sh"
owned_pthread_product_arguments pthread-mutex "$@"

fail() {
    printf 'ERROR: x86 owned pthread mutex: %s\n' "$*" >&2
    exit 1
}

[ "$(uname -s)" = Linux ] || fail "requires native Linux"
case "$(uname -m)" in
    x86_64|amd64|aarch64|arm64) ;;
    *) fail "refuses emulation on $(uname -m)" ;;
esac
[ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"
[ -n "${TMPDIR:-}" ] && [ -d "$TMPDIR" ] || fail "requires repository-local TMPDIR"
checkout="$(realpath -e "$ROOT")" || fail "cannot resolve checkout root"
temporary="$(realpath -e "$TMPDIR")" || fail "cannot resolve TMPDIR"
case "$temporary" in
    "$checkout"/.work/*) ;;
    *) fail "TMPDIR physically escapes checkout .work: $temporary" ;;
esac

work="$(mktemp -d "$TMPDIR/owned-pthread-mutex.XXXXXX")"
# Qualification seals the executables, driver receipts, and observed streams
# after this process exits. Successful component evidence must survive too.
trap 'status=$?; printf "pthread-mutex evidence: %s\n" "$work"; exit "$status"' EXIT

run_case() {
    local root="$1" executable="$2" scenario="$3" output="$4"
    timeout 30 python3 -B "$ROOT/compat/x86_64/run_pthread_wait_witness.py" \
        "$root" "$executable" "$scenario" >"$output"
}

# This is a second dynamic entry route over the installed consumer produced
# with CRABC_OWNED_WITNESS. It is intentionally not a same-object comparison:
# the pinned-musl oracle uses its own compiler/linker product. It verifies that
# the owned loader's explicit invocation preserves the same scenario witness
# as the consumer's PT_INTERP entry.
run_dynamic_direct_case() {
    local root="$1" mode="$2" scenario="$3" output="$4"
    timeout 30 python3 -B "$ROOT/compat/x86_64/run_pthread_wait_witness.py" \
        "$root" "/lib/ld-crabc-$arch.so.1" "/consumer-$mode" "$scenario" >"$output"
}

"$ORACLE_CC" -std=c11 -pthread -I"$ROOT/include" "$PROBE" -o "$work/oracle"
for scenario in "${SCENARIOS[@]}"; do
    run_case "" "$work/oracle" "$scenario" "$work/oracle-$scenario.stdout" ||
        fail "pinned musl $scenario regression failed"
done

check_static_mode() {
    local mode="$1" label="$2"
    "$static_sysroot/bin/crabc-cc" "$mode" -std=c11 -DCRABC_OWNED_WITNESS \
        "$PROBE" -o "$work/$label"
    local scenario
    for scenario in "${SCENARIOS[@]}"; do
        run_case "" "$work/$label" "$scenario" "$work/$label-$scenario.stdout" ||
            fail "owned $label $scenario regression failed"
        cmp "$work/oracle-$scenario.stdout" "$work/$label-$scenario.stdout" ||
            fail "owned $label $scenario output differs from pinned musl"
    done
}

if [ "$check_static" -eq 1 ]; then
    static_sysroot="$provided_static_sysroot"
    if [ -z "$static_sysroot" ]; then
        static_sysroot="$work/static-sysroot"
        python3 -B "$ROOT/scripts/build_x86_64_owned_sysroot.py" --output "$static_sysroot" \
            >"$work/static-build.json"
    fi
    check_static_mode -static static
    check_static_mode -static-pie static-pie
fi
if [ -z "$provided_dynamic_sysroot" ]; then
    python3 -B "$ROOT/scripts/build_x86_64_owned_dynamic_sysroot.py" --output "$work/dynamic-sysroot" \
        >"$work/dynamic-build.json"
    provided_dynamic_sysroot="$work/dynamic-sysroot"
fi

cp -a "$provided_dynamic_sysroot" "$work/execution-root"
for mode in pie non-pie; do
    "$provided_dynamic_sysroot/bin/crabc-cc-dynamic" "--dynamic-$mode" -std=c11 \
        -DCRABC_OWNED_WITNESS "$PROBE" -o "$work/dynamic-$mode"
    cp "$work/dynamic-$mode" "$work/execution-root/consumer-$mode"
    for scenario in "${SCENARIOS[@]}"; do
        run_case "$work/execution-root" "/consumer-$mode" "$scenario" \
            "$work/dynamic-$mode-$scenario.stdout" ||
            fail "owned dynamic $mode $scenario regression failed"
        cmp "$work/oracle-$scenario.stdout" "$work/dynamic-$mode-$scenario.stdout" ||
            fail "owned dynamic $mode $scenario output differs from pinned musl"
        run_dynamic_direct_case "$work/execution-root" "$mode" "$scenario" \
            "$work/dynamic-$mode-direct-$scenario.stdout" ||
            fail "owned dynamic direct $mode $scenario regression failed"
        cmp "$work/dynamic-$mode-$scenario.stdout" \
            "$work/dynamic-$mode-direct-$scenario.stdout" ||
            fail "owned dynamic direct $mode $scenario output differs from PT_INTERP entry"
    done
done

printf 'owned pthread mutexes: PASS (musl + installed static ET_EXEC/static-PIE and dynamic PIE/non-PIE recursive, error-checking, timed, robust-owner, parked-waiter handoff, condition, C11, and PI behavior, and lock cost beside many threads; dynamic PT_INTERP and direct-loader entries)\n'
