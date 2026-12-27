#!/usr/bin/env bash
# Native SCHED_FIFO progress reproducer for the selected pthread-key lock.
#
#   compat/pthread-stress/run_tsd_fifo_progress.sh --sysroot HOST_SYSROOT [--repeat N] [--include-registry] [--include-signal] [--signal-only]
#   compat/pthread-stress/run_tsd_fifo_progress.sh --dynamic-sysroot HOST_SYSROOT [the same options]
#
# HOST_SYSROOT is an installed owned static product below this checkout's .work,
# built in the pinned image with
#   scripts/build_x86_64_owned_sysroot.py --output /workspace/.work/<arch>/NAME
# The fixture is compiled with that installed crabc-cc and linked against its
# installed libc, then run beside a pinned-musl control build. With
# --dynamic-sysroot HOST_SYSROOT is an installed dynamic product instead, and
# the fixture runs in a root made of that product, through its own loader. The
# watchdog then can't read the locks of a stalled trial. The container has
# no network and only CAP_SYS_NICE added. Each trial pins the SCHED_FIFO tasks to
# one CPU and runs under compat/pthread-stress/tsd_fifo_watchdog.py on another
# CPU, with a stall limit, a total deadline, a kernel RLIMIT_RTTIME backstop, and
# an outer hard kill of the whole container.
#
# Exit status: 0 every crabc trial made progress; 1 a crabc trial made no
# progress (or its control did); 77 SCHED_FIFO or CAP_SYS_NICE is unavailable.
set -euo pipefail

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly HERE=compat/pthread-stress
readonly CONTAINER_TIMEOUT=240

fail() {
    printf 'ERROR: tsd fifo progress: %s\n' "$*" >&2
    exit 2
}

if [ "${1:-}" != --in-container ]; then
    sysroot=""
    linkage=static
    repeat=3
    include_registry=0
    include_signal=1
    signal_only=0
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --sysroot) [ "$#" -ge 2 ] || fail "--sysroot needs a path"; sysroot="$2"; shift 2 ;;
            --dynamic-sysroot) [ "$#" -ge 2 ] || fail "--dynamic-sysroot needs a path"; sysroot="$2"; linkage=dynamic; shift 2 ;;
            --repeat) [ "$#" -ge 2 ] || fail "--repeat needs a count"; repeat="$2"; shift 2 ;;
            --include-registry) include_registry=1; shift ;;
            --include-signal) include_signal=1; shift ;;
            --signal-only) signal_only=1; shift ;;
            *) fail "usage: $0 --sysroot|--dynamic-sysroot HOST_SYSROOT [--repeat N] [--include-registry] [--include-signal] [--signal-only]" ;;
        esac
    done
    [ -n "$sysroot" ] || fail "--sysroot or --dynamic-sysroot is required"
    sysroot="$(cd -P -- "$sysroot" 2>/dev/null && pwd -P)" || fail "cannot resolve sysroot"
    case "$sysroot" in
        "$ROOT_DIR"/.work/*) ;;
        *) fail "sysroot must be below $ROOT_DIR/.work" ;;
    esac
    [[ "$repeat" =~ ^[1-9][0-9]?$ ]] || fail "--repeat must be 1 through 99"
    eval "$(python3 -B "$ROOT_DIR/compat/x86_64/native_arch.py" "$(uname -m)")"
    if [ "$arch" = x86_64 ]; then image=${CRABC_X86_64_CORE_IMAGE:-$image}; else image=${CRABC_AARCH64_CORE_IMAGE:-$image}; fi
    docker image inspect "$image" >/dev/null || fail "pinned image $image is unavailable"
    mkdir -p "$ROOT_DIR/.work/$work_name/tmp"
    name="crabc-tsd-fifo-$$"
    trap 'docker kill "$name" >/dev/null 2>&1 || true' EXIT
    timeout -s KILL "$CONTAINER_TIMEOUT" docker run --rm --init --name "$name" \
        --platform "$platform" --cap-add SYS_NICE --network none \
        --env PYTHONDONTWRITEBYTECODE=1 \
        --env TMPDIR="/workspace/.work/$work_name/tmp" \
        --env TSD_FIFO_ORACLE="$oracle" \
        --volume "$ROOT_DIR:/workspace" --workdir /workspace \
        "$image" bash "/workspace/$HERE/run_tsd_fifo_progress.sh" \
        --in-container "/workspace/${sysroot#"$ROOT_DIR"/}" "$repeat" "$include_registry" "$include_signal" "$linkage" "$signal_only"
    exit
fi

sysroot="$2"
repeat="$3"
include_registry="$4"
include_signal="$5"
linkage="$6"
signal_only="$7"
cd /workspace
work="$(mktemp -d "$TMPDIR/tsd-fifo.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT
oracle="$TSD_FIFO_ORACLE"
source_file="$HERE/tsd_fifo_progress.c"

lock_arguments=()
if [ "$linkage" = dynamic ]; then
    # One process, so that the watchdog measures and kills the fixture itself.
    # The progress file has another name inside the product's root.
    cp -a "$sysroot" "$work/root"
    mkdir -p "$work/root/tmp"
    export TMPDIR="$work/root/tmp"
    "$sysroot/bin/crabc-cc-dynamic" --dynamic-pie -std=c11 -D_GNU_SOURCE -O1 \
        -fno-stack-protector -c "/workspace/$source_file" -o "$work/fixture.o"
    "$sysroot/bin/crabc-cc-dynamic" --dynamic-pie "$work/fixture.o" -o "$work/root/fixture"
    cat >"$work/crabc-fixture" <<EOF
#!/bin/sh
progress=\${1#$work/root}
shift
exec chroot $work/root /fixture "\$progress" "\$@"
EOF
    chmod +x "$work/crabc-fixture"
else
    (
        cd "$work"
        "$sysroot/bin/crabc-cc" -static -std=c11 -D_GNU_SOURCE -O1 \
            -fno-stack-protector -c "/workspace/$source_file" -o fixture.o
        "$sysroot/bin/crabc-cc" -static --link-receipt fixture.receipt.json fixture.o -o crabc-fixture
    )
    for symbol in SELECTED_TSD_LOCK SELECTED_WORKER_REGISTRY_LOCK; do
        read -r address size < <(nm -S "$work/crabc-fixture" | awk -v symbol="$symbol" 'index($4, symbol) { print $1, $2 + 0; exit }')
        [ -n "${address:-}" ] && [ -n "${size:-}" ] || fail "$symbol is absent from the installed product, so lock state cannot be attributed"
        lock_arguments+=(--lock "$symbol:$address:$((10#$size))")
    done
fi
"$oracle" -std=c11 -D_GNU_SOURCE -O1 -pthread -fno-stack-protector \
    -I/workspace/include "$source_file" -o "$work/musl-fixture"

nproc_allowed="$(python3 -c 'import os; print(len(os.sched_getaffinity(0)))')"
[ "$nproc_allowed" -ge 2 ] || fail "needs at least two allowed CPUs"

crabc_failed=0
control_failed=0
unavailable=0
run_trial() {
    local label="$1" binary="$2" scenario="$3" status=0
    shift 3
    printf '%s ' "$label"
    python3 -B "$HERE/tsd_fifo_watchdog.py" --binary "$binary" --scenario "$scenario" "$@" || status=$?
    return "$status"
}

scenarios=()
if [ "$signal_only" -eq 0 ]; then
    scenarios=(getset delete)
    [ "$include_registry" -eq 0 ] || scenarios+=(registry)
fi
[ "$include_signal" -eq 0 ] || scenarios+=(signal signal-worker)
for scenario in "${scenarios[@]}"; do
    for attempt in $(seq "$repeat"); do
        status=0
        run_trial "control[musl]" "$work/musl-fixture" "$scenario" || status=$?
        case "$status" in
            0) ;;
            77) unavailable=1 ;;
            *) control_failed=1 ;;
        esac
        status=0
        run_trial "crabc[installed]" "$work/crabc-fixture" "$scenario" "${lock_arguments[@]}" || status=$?
        case "$status" in
            0) ;;
            77) unavailable=1 ;;
            *) crabc_failed=1 ;;
        esac
    done
done

if [ "$unavailable" -ne 0 ]; then
    printf 'tsd fifo progress: UNAVAILABLE (SCHED_FIFO or CAP_SYS_NICE denied)\n'
    exit 77
fi
if [ "$control_failed" -ne 0 ]; then
    printf 'tsd fifo progress: INVALID (the pinned-musl control did not complete)\n'
    exit 1
fi
if [ "$crabc_failed" -ne 0 ]; then
    printf 'tsd fifo progress: FAIL (installed crabc made no progress under SCHED_FIFO)\n'
    exit 1
fi
printf 'tsd fifo progress: PASS\n'
