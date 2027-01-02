#!/usr/bin/env bash
# Native Linux/x86-64 bounded static crabc-libc private pthread-condition
# evidence.
#
# The same project-header fixture first runs against pinned musl 1.2.6, then
# as a true `-nostdlib -static` executable linked only with the selected crabc
# archive. It proves only all-zero/NULL-attribute process-private cond init,
# destroy, wait, signal, and broadcast paired with the selected normal mutex:
# one deterministic signal, two-waiter broadcast, eight reused two-waiter
# signal/broadcast rounds, middle-waiter cancellation and survivor/replacement
# wakes, four 64-handoff ping-pong rounds, no-waiter signal, stale errno
# preservation, and quiescent destroy.
# It is not condition attributes, process-shared/timed/C11 behavior,
# allocator/dynamic-TLS integration, general pthread completion,
# CRT, loader, sysroot, or public x86 support.
set -euo pipefail
ulimit -c 0
. "$(dirname "${BASH_SOURCE[0]}")/source_runtime_libc.sh"

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
readonly STATIC_C_ABI_EXPORTS="$ROOT_DIR/compat/x86_64/static_c_abi_exports.txt"
readonly EXECUTION_TIMEOUT=20s

fail() {
    printf 'ERROR: x86 static libc private pthread condition: %s\n' "$*" >&2
    exit 1
}

require_native_linux_x86_64() {
    [ "$(uname -s)" = Linux ] || fail "requires native Linux"
    case "$(uname -m)" in
        x86_64|amd64) ;;
        *) fail "refuses emulation on $(uname -m)" ;;
    esac
}

require_tool() {
    command -v "$1" >/dev/null 2>&1 || fail "requires $1"
}

assert_selected_c_abi_surface() {
    local archive_path="$1"
    local symbols_path="$2"
    local expected_path="$3"
    local members_path="$work_dir/selected-c-abi-members"
    local -a members

    mapfile -t members < <(ar t "$archive_path" | grep -E '^c\..+\.rcgu\.o$')
    [ "${#members[@]}" -gt 0 ] || fail "archive has no crabc-libc object members"
    mkdir "$members_path"
    (
        cd "$members_path"
        ar x "$archive_path" "${members[@]}"
        nm -g --defined-only --format=posix "${members[@]}"
    ) | awk '$2 ~ /^[TWDVBR]$/ && $1 !~ /^(_R|_ZN|DW\.ref\.|anon\.)/ && $1 != "crabc_x86_64_signal_restorer" && $1 != "__crabc_x86_pthread_clone" { print $1 }' |
        sort -u >"$symbols_path"
    [ -f "$STATIC_C_ABI_EXPORTS" ] || fail "missing static C ABI export contract"
    grep -Ev '^(#|$)' "$STATIC_C_ABI_EXPORTS" | LC_ALL=C sort -u >"$expected_path"
    if ! cmp -s "$expected_path" "$symbols_path"; then
        diff -u "$expected_path" "$symbols_path" >&2 || true
        fail "selected static C ABI export surface drifted"
    fi
}

# Check private mutex and condition behavior on each public entry's call
# closure, whichever private Rust helpers the optimizer keeps out of line. A
# thread-pointer read through %fs is fine; any store to %fs-relative memory or
# call to __errno_location would publish errno, which these entries never do.
# FUTEX_WAIT_PRIVATE=0x80, FUTEX_WAKE_PRIVATE=0x81, FUTEX_REQUEUE_PRIVATE=0x83.
closure_check() {
    local root="$1"
    shift
    python3 "$ROOT_DIR/compat/x86_64/elf_call_closure.py" check "$candidate" \
        --label 'x86 static libc private pthread condition' --root "$root" \
        --no-instruction ',%fs:' --not-reaches __errno_location "$@"
}

require_native_linux_x86_64
for tool in ar awk cargo cmp diff grep mkdir nm objdump readelf realpath rustup sha256sum sort timeout; do
    require_tool "$tool"
done
[ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"

bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_types_header_abi.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_pthread_c11_header_abi.sh" >/dev/null

checkout_physical="$(realpath -e "$ROOT_DIR")" || fail "cannot resolve checkout root"
tmpdir_physical="$(realpath -e "${TMPDIR:-}")" || fail "requires repository-local TMPDIR"
case "$tmpdir_physical" in
    "$checkout_physical"/.work/*) ;;
    *) fail "TMPDIR physically escapes checkout .work" ;;
esac
work_dir="$(mktemp -d "$tmpdir_physical/crabc-x86-64-libc-pthread-cond-private.XXXXXX")"
report_dir="$ROOT_DIR/.work/x86_64/reports/libc-pthread-cond-private"
mkdir -p "$report_dir"
reference="$report_dir/musl-pthread-cond-private-reference"
candidate="$report_dir/crabc-static-pthread-cond-private-candidate"
reference_stdout="$report_dir/musl.stdout"
reference_stderr="$report_dir/musl.stderr"
candidate_stdout="$report_dir/crabc.stdout"
candidate_stderr="$report_dir/crabc.stderr"
rm -f "$reference" "$candidate" "$report_dir/SHA256SUMS"
finish() {
    local status=$?
    local artifact

    (
        cd "$ROOT_DIR"
        : >"$report_dir/SHA256SUMS"
        for artifact in \
            compat/x86_64/libc_pthread_cond_private_probe.c \
            compat/x86_64/libc_pthread_cond_private_start.S \
            .work/x86_64/reports/libc-pthread-cond-private/musl-pthread-cond-private-reference \
            .work/x86_64/reports/libc-pthread-cond-private/crabc-static-pthread-cond-private-candidate \
            .work/x86_64/reports/libc-pthread-cond-private/musl.stdout \
            .work/x86_64/reports/libc-pthread-cond-private/musl.stderr \
            .work/x86_64/reports/libc-pthread-cond-private/crabc.stdout \
            .work/x86_64/reports/libc-pthread-cond-private/crabc.stderr; do
            if [ -f "$artifact" ]; then
                sha256sum "$artifact" >>"$report_dir/SHA256SUMS"
            fi
        done
    )
    rm -rf -- "$work_dir"
    return "$status"
}
trap finish EXIT
: >"$reference_stdout"
: >"$reference_stderr"
: >"$candidate_stdout"
: >"$candidate_stderr"
expected_stdout="$work_dir/expected.stdout"
printf '%s\n' \
    'cond-static-initializer: pass' \
    'cond-one-waiter-signal: pass' \
    'cond-two-waiter-broadcast: pass' \
    'cond-no-waiter-signal: pass' \
    'cond-reused-signal-broadcast-8: pass' \
    'cond-canceled-middle-survivors-and-reuse: pass' \
    'cond-ping-pong-4x64: pass' >"$expected_stdout"
cargo_target="$work_dir/cargo-target"
archive="$cargo_target/x86_64-unknown-linux-musl/debug/libc.a"
header_trace="$work_dir/header-trace"
archive_symbols="$work_dir/archive-symbols"
archive_elf_symbols="$work_dir/archive-elf-symbols"
selected_c_abi_symbols="$work_dir/selected-c-abi-symbols"
expected_c_abi_symbols="$work_dir/expected-c-abi-symbols"
archive_relocations="$work_dir/archive-relocations"
archive_disassembly="$work_dir/archive-disassembly"
candidate_symbols="$work_dir/candidate-symbols"
candidate_program_headers="$work_dir/candidate-program-headers"
candidate_dynamic="$work_dir/candidate-dynamic"
candidate_relocations="$work_dir/candidate-relocations"
candidate_disassembly="$work_dir/candidate-disassembly"
errno_disassembly="$work_dir/errno-disassembly"

cd "$ROOT_DIR"
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -I"$ROOT_DIR/include" -E -H \
    compat/x86_64/libc_pthread_cond_private_probe.c >/dev/null 2>"$header_trace"
for header in errno.h pthread.h bits/alltypes.h; do
    grep -Fq "$ROOT_DIR/include/$header" "$header_trace" ||
        fail "fixture did not use the project $header header"
done

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -pthread -fno-builtin -fno-stack-protector \
    -I"$ROOT_DIR/include" compat/x86_64/libc_pthread_cond_private_probe.c \
    -o "$reference"
if timeout "$EXECUTION_TIMEOUT" "$reference" \
    >"$reference_stdout" 2>"$reference_stderr"; then
    :
else
    reference_status=$?
    fail "pinned-musl reference execution exited ${reference_status}"
fi
cmp -s "$expected_stdout" "$reference_stdout" ||
    fail "pinned-musl phase stream differed"
[ ! -s "$reference_stderr" ] || fail "pinned-musl reference emitted stderr"

build_source_runtime_libc "$cargo_target/x86_64-unknown-linux-musl/debug/libc.a"
[ -f "$archive" ] || fail "cargo did not emit the x86 static libc archive"

nm -A --defined-only "$archive" >"$archive_symbols"
readelf --symbols --wide "$archive" >"$archive_elf_symbols"
assert_selected_c_abi_surface "$archive" "$selected_c_abi_symbols" \
    "$expected_c_abi_symbols"
for symbol in __errno_location __crabc_x86_static_tls_bootstrap \
    pthread_create pthread_exit pthread_join pthread_cancel \
    _pthread_cleanup_push _pthread_cleanup_pop pthread_mutex_init \
    pthread_mutex_destroy pthread_mutex_lock pthread_mutex_trylock \
    pthread_mutex_unlock pthread_cond_init pthread_cond_destroy \
    pthread_cond_wait pthread_cond_signal pthread_cond_broadcast; do
    grep -Eq "[[:space:]][TW][[:space:]]${symbol}$" "$archive_symbols" ||
        fail "archive does not define ${symbol}"
done
grep -Eq 'GLOBAL +HIDDEN +.*__crabc_x86_pthread_clone$' "$archive_elf_symbols" ||
    fail "archive pthread clone boundary is not hidden"
grep -Eq 'GLOBAL +HIDDEN +.*__crabc_x86_static_tls_bootstrap$' "$archive_elf_symbols" ||
    fail "archive Static Initial TLS v1 bootstrap is not hidden"
for unselected in pthread_cond_timedwait pthread_mutex_timedlock \
    \
    malloc free calloc realloc __tls_get_addr; do
    if grep -Eq "[[:space:]][TW][[:space:]]${unselected}$" "$archive_symbols"; then
        fail "archive accidentally exports unselected ${unselected}"
    fi
done
readelf --relocs --wide "$archive" >"$archive_relocations"
objdump -dr "$archive" >"$archive_disassembly"
grep -Eq 'R_X86_64_TPOFF(32|64)?' "$archive_relocations" ||
    fail "archive errno lacks an initial-TLS TPOFF relocation"
if grep -Eq 'TLSGD|TLSLD|TLSDESC|GOTTPOFF|DTPMOD(64)?|__tls_get_addr|crabc_core|crabc_allocator|sha_crypt' \
    "$archive_relocations" "$archive_disassembly"; then
    fail "archive selects dynamic TLS or an unowned runtime dependency"
fi

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -DCRABC_PTHREAD_COND_PRIVATE_FREESTANDING \
    -I"$ROOT_DIR/include" -nostdlib -static -fno-pie -no-pie -ffreestanding \
    -fno-builtin -fno-stack-protector -Wl,-e,_start -Wl,--no-undefined \
    compat/x86_64/libc_pthread_cond_private_probe.c \
    compat/x86_64/libc_pthread_cond_private_start.S "$archive" -o "$candidate"

linked_symbols "$candidate" "$archive" >"$candidate_symbols"
readelf --program-headers --wide "$candidate" >"$candidate_program_headers"
readelf --dynamic --wide "$candidate" >"$candidate_dynamic" || true
readelf --relocs --wide "$candidate" >"$candidate_relocations"
objdump -d "$candidate" >"$candidate_disassembly"
for symbol in __errno_location __crabc_x86_static_tls_bootstrap \
    pthread_create pthread_exit pthread_join pthread_cancel \
    _pthread_cleanup_push _pthread_cleanup_pop pthread_mutex_init \
    pthread_mutex_destroy pthread_mutex_lock pthread_mutex_trylock \
    pthread_mutex_unlock pthread_cond_init pthread_cond_destroy \
    pthread_cond_wait pthread_cond_signal pthread_cond_broadcast \
    __crabc_x86_pthread_clone; do
    grep -Eq "[[:space:]]${symbol}$" "$candidate_symbols" ||
        fail "candidate does not define ${symbol}"
done
unresolved_symbols="$(awk '$7 == "UND" && NF >= 8 { print }' "$candidate_symbols")"
if [ -n "$unresolved_symbols" ]; then
    printf '%s\n' "$unresolved_symbols" >&2
    fail "candidate retains an unresolved symbol"
fi
if grep -Eq 'Requesting program interpreter|INTERP' "$candidate_program_headers" ||
    grep -Eq 'NEEDED' "$candidate_dynamic"; then
    fail "candidate selected a dynamic runtime"
fi
grep -Eq '[[:space:]]TLS[[:space:]]' "$candidate_program_headers" ||
    fail "candidate lacks the selected errno TLS segment"
if grep -Eq 'TLSGD|TLSLD|TLSDESC|GOTTPOFF|DTPMOD(64)?|DTPOFF(32|64)?|__tls_get_addr' \
    "$candidate_relocations" "$candidate_symbols" "$candidate_disassembly"; then
    fail "candidate relocations retain a dynamic TLS model"
fi
if grep -Eq 'crabc_core|crabc_allocator|sha_crypt' \
    "$candidate_symbols" "$candidate_disassembly"; then
    fail "candidate selects an unowned runtime dependency"
fi
objdump -d --disassemble=__errno_location "$candidate" >"$errno_disassembly"
grep -Eq '%fs:0x0|%fs:-' "$errno_disassembly" ||
    fail "candidate errno does not use direct fs initial TLS"
grep -Eq 'call.*__crabc_x86_static_tls_bootstrap' \
    compat/x86_64/libc_pthread_cond_private_start.S ||
    fail "fixture start does not delegate first-thread TLS to libc"
if grep -Eqi 'arch_prctl|mov[[:space:]]+%rsi,[[:space:]]*%fs:0' \
    compat/x86_64/libc_pthread_cond_private_start.S; then
    fail "fixture start must not install a private FS base"
fi
closure_check pthread_mutex_lock --instruction '^lock cmpxchg' --syscall 'nr=202,a2=0x80' ||
    fail "pthread_mutex_lock lacks its compare-exchange acquire or private futex wait"
closure_check pthread_mutex_unlock --instruction '^xchg .*\(%r' --syscall 'nr=202,a2=0x81' ||
    fail "pthread_mutex_unlock lacks its exchange release or private futex wake"
# The waiter requeues onto the mutex, waking none and moving one (r10=1).
closure_check pthread_cond_wait --syscall 'nr=202,a2=0x80' \
    --syscall 'nr=202,a2=0x83,a3=0,a4=1' ||
    fail "pthread_cond_wait lacks its private futex wait or requeue path"
for public_symbol in pthread_cond_signal pthread_cond_broadcast; do
    closure_check "$public_symbol" --syscall 'nr=202,a2=0x81' --syscalls-only 202 ||
        fail "${public_symbol} lacks its private futex wake path"
done

if timeout "$EXECUTION_TIMEOUT" "$candidate" \
    >"$candidate_stdout" 2>"$candidate_stderr"; then
    :
else
    candidate_status=$?
    fail "candidate execution exited ${candidate_status}"
fi
cmp -s "$reference_stdout" "$candidate_stdout" ||
    fail "candidate phase stream differed from pinned musl"
cmp -s "$reference_stderr" "$candidate_stderr" ||
    fail "candidate stderr differed from pinned musl"

printf 'x86 static crabc-libc private pthread condition: PASS\n'
