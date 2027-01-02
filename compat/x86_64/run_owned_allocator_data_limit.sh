#!/usr/bin/env bash
# RLIMIT_DATA after allocator startup and the addresses of the allocator's
# memory, on the installed static product.
#
# The probe starts the allocator, sets RLIMIT_DATA the way XSH's fuzz worker
# does, and allocates to the limit.  It runs first with pinned musl
# 1.2.6, which charges the limit only for memory it hands out, and then through
# the sealed installed driver in ET_EXEC and static-PIE modes at two limits.
# The product must reach almost the whole budget, as musl does: an allocator
# whose startup reservation is writable spends the budget before the program
# allocates.
#
# A second probe checks where that memory lies: outside the ranges that the
# compilers' address and thread checkers need, and still in reach once a
# program holds more than the allocator's own range.
#
# usage: run_owned_allocator_data_limit.sh [--static-sysroot STATIC_SYSROOT]
# Without a supplied sysroot the runner builds the static product itself.
set -euo pipefail
ulimit -c 0

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
eval "$(python3 -B "$ROOT_DIR/compat/x86_64/native_arch.py")"
readonly ORACLE_CC="$oracle"
readonly BUILDER="$ROOT_DIR/scripts/build_x86_64_owned_sysroot.py"
readonly PROBE="$ROOT_DIR/compat/x86_64/owned_allocator_data_limit_probe.c"
readonly ADDRESS_PROBE="$ROOT_DIR/compat/x86_64/owned_allocator_address_probe.c"
# XSH's worker limit, and one below the allocator's 128 MiB first arena.
readonly -a LIMITS_MIB=(1024 96)

fail() {
    printf 'ERROR: owned allocator data limit: %s\n' "$*" >&2
    exit 1
}

usage() {
    printf 'usage: %s [--static-sysroot STATIC_SYSROOT]\n' "$0" >&2
    exit 2
}

supplied_sysroot=""
case "$#" in
    0) ;;
    2) [ "$1" = --static-sysroot ] && [ -n "$2" ] || usage; supplied_sysroot="$2" ;;
    *) usage ;;
esac

[ "$(uname -s)" = Linux ] || fail "requires native Linux"
[ "$arch" = x86_64 ] || fail "AArch64 qualification pending: address-placement witness requires validated native sanitizer ranges"
for tool in python3 realpath timeout mktemp; do
    command -v "$tool" >/dev/null 2>&1 || fail "requires $tool"
done
[ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"
[ -f "$PROBE" ] || fail "missing allocator data-limit probe"
[ -f "$ADDRESS_PROBE" ] || fail "missing allocator address probe"
[ -n "${TMPDIR:-}" ] && [ -d "$TMPDIR" ] || fail "requires repository-local TMPDIR"
checkout_physical="$(realpath -e "$ROOT_DIR")" || fail "cannot resolve checkout root"
tmpdir_physical="$(realpath -e "$TMPDIR")" || fail "cannot resolve TMPDIR"
case "$tmpdir_physical" in
    "$checkout_physical"/.work/*) ;;
    *) fail "TMPDIR physically escapes checkout .work: $tmpdir_physical" ;;
esac

work_dir="$(mktemp -d "$TMPDIR/crabc-owned-allocator-data-limit.XXXXXX")"
cleanup() {
    local status=$?

    trap - EXIT
    if [ "$status" -eq 0 ]; then
        rm -rf -- "$work_dir"
    else
        printf 'owned allocator data limit: retained failure evidence at %s\n' "$work_dir" >&2
    fi
    exit "$status"
}
trap cleanup EXIT

if [ -n "$supplied_sysroot" ]; then
    sysroot="$(realpath -e "$supplied_sysroot")" || fail "cannot resolve supplied static product"
    case "$sysroot" in
        "$checkout_physical"/.work/*) ;;
        *) fail "supplied static product must be under checkout .work" ;;
    esac
else
    sysroot="$work_dir/owned-static-sysroot"
    python3 -B "$BUILDER" --output "$sysroot" >"$work_dir/sysroot-build.json"
fi
for required in bin/crabc-cc usr/lib/libc.a; do
    [ -f "$sysroot/$required" ] || fail "installed sysroot lacks $required"
done

run_probe() {
    local label="$1" program="$2" limit
    for limit in "${LIMITS_MIB[@]}"; do
        timeout 120 env -i "$program" "$limit" >"$work_dir/output" || {
            cat "$work_dir/output" >&2
            fail "$label did not allocate to a $limit MiB RLIMIT_DATA"
        }
        printf '%s limit=%s MiB: %s\n' "$label" "$limit" "$(grep '^allocated=' "$work_dir/output")"
    done
}

run_address_probe() {
    local label="$1" program="$2" case_name
    for case_name in range beyond; do
        timeout 120 env -i "$program" "$case_name" >"$work_dir/output" 2>&1 || {
            cat "$work_dir/output" >&2
            fail "$label failed the address case $case_name"
        }
        printf '%s addresses: %s\n' "$label" "$(tail -n 1 "$work_dir/output")"
    done
}

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -fno-builtin -fno-stack-protector \
    -I"$ROOT_DIR/include" "$PROBE" -o "$work_dir/musl"
run_probe musl "$work_dir/musl"
"$ORACLE_CC" -std=c11 -fno-builtin -fno-stack-protector -pthread \
    -I"$ROOT_DIR/include" "$ADDRESS_PROBE" -o "$work_dir/musl-address"
run_address_probe musl "$work_dir/musl-address"

for mode in -static -static-pie; do
    "$sysroot/bin/crabc-cc" "$mode" -std=c11 -D_GNU_SOURCE -fno-builtin \
        -fno-stack-protector "$PROBE" -o "$work_dir/crabc$mode"
    run_probe "crabc $mode" "$work_dir/crabc$mode"
    "$sysroot/bin/crabc-cc" "$mode" -std=c11 -fno-builtin -fno-stack-protector \
        "$ADDRESS_PROBE" -o "$work_dir/crabc$mode-address"
    run_address_probe "crabc $mode" "$work_dir/crabc$mode-address"
done

printf '%s\n' 'x86 owned allocator data limit: PASS (musl and installed ET_EXEC/static-PIE allocate to RLIMIT_DATA after startup, outside the checkers'"'"' ranges)'
