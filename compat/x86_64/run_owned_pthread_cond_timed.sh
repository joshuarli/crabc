#!/usr/bin/env bash
# Installed static/dynamic timed conditions with pinned-musl semantics.
set -euo pipefail
ulimit -c 0
readonly ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
eval "$(python3 -B "$ROOT/compat/x86_64/native_arch.py")"
readonly oracle_cc="$oracle"
readonly probe="$ROOT/compat/x86_64/owned_pthread_cond_timed_probe.c"
# Aggregate dynamic gates supply an already built installed or extracted
# product. The focused command builds and checks both static entries; the
# pthread family supplies its sealed static product with --static-sysroot.
. "$ROOT/compat/x86_64/owned_pthread_product_arguments.sh"
owned_pthread_product_arguments pthread-cond-timed "$@"
work="$(mktemp -d "$TMPDIR/owned-pthread-cond-timed.XXXXXX")"
readonly work
printf 'pthread-cond-timed evidence: %s\n' "$work"
# Seconds the scenario may take. The approach scenario starts and cancels
# 4,000 threads, so a busy machine needs far longer for it than for the rest.
witness() {
    local limit=20
    [ "${!#}" != approach ] || limit=180
    timeout "$limit" python3 -B "$ROOT/compat/x86_64/run_pthread_wait_witness.py" "$@" || {
        printf 'ERROR: exit %s (124 is the %s s limit): %s\n' "$?" "$limit" "$*" >&2
        return 1
    }
}
# Compile the same cancellation and cross-process fixtures into every product.
compile_and_check_companions() {
    local product="$1" root="$2"
    shift 2
    local variant scenario executable
    local -a defines scenarios
    for variant in timed-private shared timed-shared fork-shared; do
        defines=()
        scenarios=(main-entry main-blocked worker-entry worker-blocked main-disabled worker-disabled main-masked worker-masked main-signaled worker-signaled approach)
        local source="$ROOT/compat/x86_64/owned_pthread_cond_cancel_probe.c"
        case "$variant" in
            timed-private) defines=(-DCRABC_TIMED_CONDITION) ;;
            shared) defines=(-DCRABC_SHARED_CONDITION) ;;
            timed-shared) defines=(-DCRABC_TIMED_CONDITION -DCRABC_SHARED_CONDITION) ;;
            fork-shared)
                source="$ROOT/compat/x86_64/owned_pthread_cond_shared_probe.c"
                scenarios=(ordinary timed)
                ;;
        esac
        "$@" -std=c11 "${defines[@]}" "$source" -o "$work/$product-$variant"
        executable="$work/$product-$variant"
        if [ -n "$root" ]; then
            cp "$executable" "$root/$product-$variant"
            executable="/$product-$variant"
        fi
        for scenario in "${scenarios[@]}"; do
            witness \
                "$root" "$executable" "$scenario" >"$work/$product-$variant-$scenario.stdout"
            if [ "$product" != oracle ]; then
                cmp "$work/oracle-$variant-$scenario.stdout" "$work/$product-$variant-$scenario.stdout"
            fi
            # A dynamic product also runs through explicit loader entry.
            if [ -n "$root" ]; then
                witness \
                    "$root" "/lib/ld-crabc-$arch.so.1" "$executable" "$scenario" \
                    >"$work/$product-direct-$variant-$scenario.stdout"
                cmp "$work/oracle-$variant-$scenario.stdout" "$work/$product-direct-$variant-$scenario.stdout"
            fi
        done
    done
}
compile_and_check_companions oracle "" "$oracle_cc" -pthread -I"$ROOT/include"
"$oracle_cc" -std=c11 -pthread -I"$ROOT/include" "$probe" -o "$work/oracle"
scenarios=(realtime monotonic attributes pending-validation c11 robust-timeout robust-cancel robust-unrecoverable pi-robust-cancel private-shared-mutex private-timeout-relock-cancel shared-timeout-relock-cancel handoff-realtime handoff-monotonic handoff-shared timeout-race spurious-realtime spurious-monotonic shared-lifecycle-realtime shared-lifecycle-monotonic)
for scenario in "${scenarios[@]}"; do
    witness "" "$work/oracle" "$scenario" >"$work/oracle-$scenario.stdout"
done
if [ "$check_static" -eq 1 ]; then
    static_sysroot="$provided_static_sysroot"
    if [ -z "$static_sysroot" ]; then
        static_sysroot="$work/static-sysroot"
        python3 -B "$ROOT/scripts/build_x86_64_owned_sysroot.py" --output "$static_sysroot" >"$work/static-build.json"
    fi
    for mode in static static-pie; do
        compile_and_check_companions "$mode" "" "$static_sysroot/bin/crabc-cc" "-$mode"
        "$static_sysroot/bin/crabc-cc" "-$mode" -std=c11 -DCRABC_OWNED_WITNESS "$probe" -o "$work/$mode"
        for scenario in "${scenarios[@]}"; do
            witness "" "$work/$mode" "$scenario" >"$work/$mode-$scenario.stdout"
            cmp "$work/oracle-$scenario.stdout" "$work/$mode-$scenario.stdout"
        done
    done
fi
if [ -z "$provided_dynamic_sysroot" ]; then
    python3 -B "$ROOT/scripts/build_x86_64_owned_dynamic_sysroot.py" --output "$work/dynamic-sysroot" >"$work/dynamic-build.json"
    provided_dynamic_sysroot="$work/dynamic-sysroot"
fi
cp -a "$provided_dynamic_sysroot" "$work/execution-root"
for mode in pie non-pie; do
    compile_and_check_companions "dynamic-$mode" "$work/execution-root" "$provided_dynamic_sysroot/bin/crabc-cc-dynamic" "--dynamic-$mode"
    "$provided_dynamic_sysroot/bin/crabc-cc-dynamic" "--dynamic-$mode" -std=c11 -DCRABC_OWNED_WITNESS "$probe" -o "$work/dynamic-$mode"
    cp "$work/dynamic-$mode" "$work/execution-root/consumer-$mode"
    for scenario in "${scenarios[@]}"; do
        witness "$work/execution-root" "/consumer-$mode" "$scenario" >"$work/dynamic-$mode-$scenario.stdout"
        cmp "$work/oracle-$scenario.stdout" "$work/dynamic-$mode-$scenario.stdout"
        witness "$work/execution-root" "/lib/ld-crabc-$arch.so.1" "/consumer-$mode" "$scenario" >"$work/direct-$mode-$scenario.stdout"
        cmp "$work/oracle-$scenario.stdout" "$work/direct-$mode-$scenario.stdout"
    done
done
printf 'owned timed pthread conditions: PASS (musl + requested installed static and dynamic kernel/direct entries, clocks/timeouts, timed signal/broadcast, raw futex spurious wakes and timeout races, shared lifecycle, C11, timed/shared cancellation, timeout/relock cancellation with shared mutex, distinct-address fork handoffs and robust relock precedence); evidence: %s\n' "$work"
