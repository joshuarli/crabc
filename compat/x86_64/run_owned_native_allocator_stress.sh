#!/usr/bin/env bash
# Installed bitmap allocator stress and seeded soak.
# The owned stress probe checks mixed-size allocation, calloc, realloc, remote
# transfers and blocks outliving owners. Each product transcript must match the
# pinned musl oracle in the original ordered case matrix and watchdog.
# The seeded soak retains its lifecycle churn and judges drained kernel RSS,
# private-dirty, mapping count and thread count. A leak negative control must
# fail the same growth judge. There is no allocator-specific audit interface.
# Modes are the musl oracle and the bitmap static-PIE and dynamic PIE products.
#
# Development knobs (defaults in parentheses):
#   CRABC_NATIVE_ALLOCATOR_STRESS_CASES   "T S I,..." (see default_cases)
#   CRABC_NATIVE_ALLOCATOR_STRESS_TIMEOUT per-case watchdog seconds (300)
#   CRABC_NATIVE_ALLOCATOR_SOAK_SEEDS     space-separated (0x5eed0001 0x5eed0002 0x5eed0003)
#   CRABC_NATIVE_ALLOCATOR_SOAK_ROUNDS    rounds per seed (1200)
#   CRABC_NATIVE_ALLOCATOR_SOAK_WORKERS   concurrent owners per round (8)
#   CRABC_NATIVE_ALLOCATOR_SOAK_INTERVAL  rounds per drained checkpoint (60)
#   CRABC_NATIVE_ALLOCATOR_SOAK_WATCHDOG  seconds per soak process (900)
#   CRABC_NATIVE_ALLOCATOR_SKIP           "stress" or "soak" to run only the other
#
# Every run publishes a revision-bound receipt through
# `native_shadow_receipt.py` under `.work/x86_64/reports/native-shadow/
# owned-native-allocator-stress/latest`: the source seal, digests of every
# executed program and product provenance file, each case's exit status and
# raw logs in order, and whether every knob above held its default. The
# previous receipt is withdrawn before the first case, so a failed or
# interrupted run leaves either a failing receipt or none.
set -euo pipefail
ulimit -c 0
readonly ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly oracle_cc=/usr/local/bin/crabc-x86_64-musl-gcc
readonly soak_probe="$ROOT/compat/x86_64/owned_native_allocator_soak_probe.c"
readonly stress_source="$ROOT/compat/x86_64/owned_native_allocator_stress_probe.c"
readonly modes=(oracle static-pie dynamic-pie)

# Workers 1, 2, 4, 8 at each setting; SCALE 101 and 150 are large-object
# mode, and the last case is the source's default 32 workers, 50%, 50 rounds.
readonly default_cases='1 1 1,2 1 1,4 1 1,8 1 1,1 10 10,2 10 10,4 10 10,8 10 10,1 50 20,2 50 20,4 50 20,8 50 20,1 50 50,2 50 50,4 50 50,8 50 50,1 101 5,2 101 5,4 101 5,8 101 5,1 150 20,2 150 20,4 150 20,8 150 20,32 50 50'
stress_cases="${CRABC_NATIVE_ALLOCATOR_STRESS_CASES:-$default_cases}"
stress_timeout="${CRABC_NATIVE_ALLOCATOR_STRESS_TIMEOUT:-300}"
soak_seeds="${CRABC_NATIVE_ALLOCATOR_SOAK_SEEDS:-0x5eed0001 0x5eed0002 0x5eed0003}"
soak_rounds="${CRABC_NATIVE_ALLOCATOR_SOAK_ROUNDS:-1200}"
soak_workers="${CRABC_NATIVE_ALLOCATOR_SOAK_WORKERS:-8}"
soak_interval="${CRABC_NATIVE_ALLOCATOR_SOAK_INTERVAL:-60}"
soak_watchdog="${CRABC_NATIVE_ALLOCATOR_SOAK_WATCHDOG:-900}"
skip="${CRABC_NATIVE_ALLOCATOR_SKIP:-}"
readonly receipt_runner=owned-native-allocator-stress
canonical=yes
for knob in STRESS_CASES STRESS_TIMEOUT SOAK_SEEDS SOAK_ROUNDS SOAK_WORKERS SOAK_INTERVAL SOAK_WATCHDOG SKIP; do
    knob="CRABC_NATIVE_ALLOCATOR_$knob"
    [ -z "${!knob+x}" ] || canonical=no
done

source_seal() {
    python3 -B - "$ROOT" <<'PYSEAL'
import json
from pathlib import Path
import sys
root = Path(sys.argv[1])
sys.path.insert(0, str(root / 'compat/x86_64'))
from native_shadow_receipt import source_seal
print(json.dumps(source_seal(root), sort_keys=True, separators=(',', ':')))
PYSEAL
}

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
case "$skip" in ''|stress|soak) ;; *) usage ;; esac

python3 -B - "$ROOT" "${TMPDIR:-}" "$static_sysroot" "$dynamic_sysroot" <<'PY'
from pathlib import Path
import sys
root, temporary = map(Path, sys.argv[1:3])
if not temporary.is_dir() or temporary.resolve() != temporary or not temporary.is_relative_to(root / '.work'):
    raise SystemExit('native-allocator-stress TMPDIR must be a physical checkout .work directory')
for argument in sys.argv[3:]:
    if argument and not Path(argument).is_relative_to(root / '.work'):
        raise SystemExit('native-allocator-stress products must be checkout .work directories')
PY

work="$(mktemp -d "$TMPDIR/owned-native-allocator-stress.XXXXXX")"
readonly work
chmod a+rx "$work"
printf 'native-allocator-stress evidence: %s\n' "$work"

rm -rf "$ROOT/.work/x86_64/reports/native-shadow/$receipt_runner/latest"
receipt_cases=()
receipt_products=()
source_before="$(source_seal)"
# Publishes this run's receipt on every exit. A failure outside a case (a
# build, an oracle mismatch, or the soak growth judge) is its own case.
publish_receipt() {
    local status=$?
    trap - EXIT
    local source_after
    if ! source_after="$(source_seal)" || [ "$source_after" != "$source_before" ]; then
        printf 'native-allocator-stress: source changed during the run\n' >&2
        status=1
    fi
    if [ "$status" -ne 0 ]; then
        printf '%s\n' "$status" >"$work/runner.status"
        receipt_cases+=("runner=$status:runner.status")
    fi
    local -a arguments=(--runner "$receipt_runner" --work "$work" --canonical "$canonical")
    local entry
    for entry in "${receipt_cases[@]}"; do arguments+=(--case "$entry"); done
    for entry in "${receipt_products[@]}"; do arguments+=(--product "$entry"); done
    for entry in STRESS_CASES="$stress_cases" STRESS_TIMEOUT="$stress_timeout" SOAK_SEEDS="$soak_seeds" \
        SOAK_ROUNDS="$soak_rounds" SOAK_WORKERS="$soak_workers" SOAK_INTERVAL="$soak_interval" \
        SOAK_WATCHDOG="$soak_watchdog" SKIP="$skip"; do
        arguments+=(--parameter "$entry")
    done
    if ! python3 -B "$ROOT/compat/x86_64/native_shadow_receipt.py" write "${arguments[@]}"; then
        status=1
    elif [ "$(source_seal)" != "$source_before" ]; then
        rm -rf "$ROOT/.work/x86_64/reports/native-shadow/$receipt_runner/latest"
        printf 'native-allocator-stress: source changed while publishing the receipt\n' >&2
        status=1
    fi
    exit "$status"
}
trap publish_receipt EXIT

# Build or validate the same bitmap products used by the other owned runners.
if [ -z "$static_sysroot" ]; then
    python3 -B "$ROOT/scripts/build_x86_64_owned_sysroot.py" \
        --output "$work/static-sysroot" >"$work/static-build.json"
    static_sysroot="$work/static-sysroot"
fi
if [ -z "$dynamic_sysroot" ]; then
    python3 -B "$ROOT/scripts/build_x86_64_owned_dynamic_sysroot.py" \
        --output "$work/dynamic-sysroot" >"$work/dynamic-build.json"
    dynamic_sysroot="$work/dynamic-sysroot"
fi
python3 -B "$ROOT/compat/x86_64/installed_allocator_backend.py" \
    "$static_sysroot/share/crabc/manifest.json" \
    "$static_sysroot/share/crabc/libc-static.provenance.json" \
    "$dynamic_sysroot/share/crabc/dynamic-product-state.json" \
    "$dynamic_sysroot/share/crabc/libc-shared.provenance.json" >"$work/backend.txt"
[ "$(cat "$work/backend.txt")" = bitmap ]
receipt_products+=(
    "stress-source=$stress_source" "soak-source=$soak_probe"
    "static-libc-archive=$static_sysroot/usr/lib/libc.a"
    "static-driver=$static_sysroot/bin/crabc-cc"
    "dynamic-libc=$dynamic_sysroot/usr/lib/libc.so"
    "dynamic-driver=$dynamic_sysroot/bin/crabc-cc-dynamic"
    "static-manifest=$static_sysroot/share/crabc/manifest.json"
    "static-libc-provenance=$static_sysroot/share/crabc/libc-static.provenance.json"
    "dynamic-manifest=$dynamic_sysroot/share/crabc/manifest.json"
    "dynamic-product-state=$dynamic_sysroot/share/crabc/dynamic-product-state.json"
    "dynamic-libc-provenance=$dynamic_sysroot/share/crabc/libc-shared.provenance.json"
)

# Build the identical soak probe for every mode.
build_soak() {
    local -a flags=(-std=c11 -O2 -pthread)
    "$oracle_cc" -static -fno-pie -no-pie "${flags[@]}" "$soak_probe" -o "$work/soak-oracle"
    "$static_sysroot/bin/crabc-cc" -static-pie "${flags[@]}" \
        "$soak_probe" -o "$work/soak-static-pie"
    "$dynamic_sysroot/bin/crabc-cc-dynamic" --dynamic-pie "${flags[@]}" \
        "$soak_probe" -o "$work/soak-dynamic-pie"
    cp "$work/soak-dynamic-pie" "$work/execution-root/soak-dynamic-pie"
    local mode
    for mode in "${modes[@]}"; do receipt_products+=("soak-$mode=$work/soak-$mode"); done
}

# Compile the same owned workload through each installed product.
build_stress() {
    local -a flags=(-std=c11 -O2 -pthread)
    "$oracle_cc" -static -fno-pie -no-pie "${flags[@]}" "$stress_source" -o "$work/stress-oracle"
    "$static_sysroot/bin/crabc-cc" -static-pie "${flags[@]}" "$stress_source" -o "$work/stress-static-pie"
    "$dynamic_sysroot/bin/crabc-cc-dynamic" --dynamic-pie "${flags[@]}" "$stress_source" -o "$work/stress-dynamic-pie"
    cp "$work/stress-dynamic-pie" "$work/execution-root/stress-dynamic-pie"
    local mode
    for mode in "${modes[@]}"; do receipt_products+=("stress-$mode=$work/stress-$mode"); done
}

# Runs one built program in one mode; retains stdout, stderr, status, and
# elapsed seconds under $work/$label.*.
run_mode() {
    local name="$1"
    local mode="$2"
    local label="$3"
    local watchdog="$4"
    shift 4
    local -a command=("$work/$name-$mode")
    [ "$mode" != dynamic-pie ] || command=(chroot "$work/execution-root" "/$name-dynamic-pie")
    local status=0
    local start end
    start=$(date +%s)
    timeout "$watchdog" bash -c 'exec 9</proc/self; exec "$@"' _ "${command[@]}" "$@" \
        >"$work/$label.stdout" 2>"$work/$label.stderr" || status=$?
    end=$(date +%s)
    printf '%s\n' "$status" >"$work/$label.status"
    printf '%s\n' "$((end - start))" >"$work/$label.seconds"
    receipt_cases+=("$label=$status:$label.stdout,$label.stderr,$label.status,$label.seconds")
    if [ "$status" -ne 0 ] || [ -s "$work/$label.stderr" ]; then
        printf 'native-allocator-stress: %s exited %s after %ss\n' "$label" "$status" "$((end - start))" >&2
        head -c 4096 "$work/$label.stderr" >&2
        return 1
    fi
}

cp -a "$dynamic_sysroot" "$work/execution-root"

if [ "$skip" != stress ]; then
    build_stress
    IFS=, read -r -a cases <<<"$stress_cases"
    for case in "${cases[@]}"; do
        read -r threads scale iterations <<<"$case"
        for mode in "${modes[@]}"; do
            label="stress-$threads-$scale-$iterations-$mode"
            run_mode stress "$mode" "$label" "$stress_timeout" "$threads" "$scale" "$iterations"
            if [ "$mode" != oracle ] && ! cmp -s "$work/stress-$threads-$scale-$iterations-oracle.stdout" \
                "$work/$label.stdout"; then
                printf 'native-allocator-stress: %s stdout differs from musl\n' "$label" >&2
                exit 1
            fi
            printf 'stress %s %s %s %s: pass (%ss)\n' "$threads" "$scale" "$iterations" "$mode" \
                "$(cat "$work/$label.seconds")"
        done
    done
fi

if [ "$skip" != soak ]; then
    build_soak
    for seed in $soak_seeds; do
        for mode in "${modes[@]}"; do
            label="soak-$seed-$mode"
            run_mode soak "$mode" "$label" "$((soak_watchdog + 60))" \
                "$seed" "$soak_rounds" "$soak_workers" "$soak_interval" "$soak_watchdog"
            printf 'soak %s %s: pass (%ss)\n' "$seed" "$mode" "$(cat "$work/$label.seconds")"
        done
    done
    python3 -B "$ROOT/compat/x86_64/allocator_page_map_stability.py" "$work"
    receipt_cases+=("soak-growth=0:soak-summary.json")
    # Run an actual leaking workload and require the same judge to reject it.
    CRABC_ALLOCATOR_SOAK_LEAK=1 run_mode soak oracle leak-control "$((soak_watchdog + 60))" \
        0x5eed0001 1200 1 60 "$soak_watchdog"
    mkdir "$work/negative"
    cp "$work/leak-control.stdout" "$work/negative/soak-leak.stdout"
    if python3 -B "$ROOT/compat/x86_64/allocator_page_map_stability.py" "$work/negative" \
        >"$work/negative-judge.stdout" 2>"$work/negative-judge.stderr"; then
        printf '%s\n' 'native-allocator-soak: leak negative control was accepted' >&2
        exit 1
    fi
    if ! grep -Eq '(rss_kib grew|private_dirty_kib grew|mappings window median grew)' "$work/negative-judge.stderr"; then
        printf '%s\n' 'native-allocator-soak: leak negative control failed for an unexpected reason' >&2
        exit 1
    fi
    receipt_cases+=("leak-negative-control=0:negative-judge.stdout,negative-judge.stderr,negative/soak-summary.json")
fi
if [ "$canonical" = yes ]; then
    printf 'owned native-allocator stress/soak: PASS (musl, bitmap static-PIE/dynamic PIE, kernel growth and leak control); evidence: %s\n' "$work"
else
    printf 'owned native-allocator stress/soak: development run complete (non-canonical); evidence: %s\n' "$work"
fi
