#!/usr/bin/env bash
# Native Linux/x86-64 static crabc-libc pthread-barrier evidence.
#
# The same project-header fixture first executes with pinned musl 1.2.6, then
# as a true `-nostdlib -static` candidate linked solely through the selected
# crabc archive. It proves the complete public barrier surface: attribute
# lifecycle/pshared records, count validation, private reusable two-thread
# handoff, repeated generations, signal interruption under contention, and
# same-address private and shared reuse with fresh thread or process
# participants. The
# fixture's raw process, clock, signal, and output plumbing is test-only and
# does not select a C process runtime, CRT, loader, sysroot, or public x86 support.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/source_runtime_libc.sh"

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ELF_CALL_CLOSURE="$ROOT_DIR/compat/x86_64/elf_call_closure.py"
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
readonly STATIC_C_ABI_EXPORTS="$ROOT_DIR/compat/x86_64/static_c_abi_exports.txt"
readonly EXECUTION_TIMEOUT=30s

fail() {
    printf 'ERROR: x86 static libc pthread barrier: %s\n' "$*" >&2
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

require_native_linux_x86_64
for tool in ar awk cargo cmp diff grep mkdir mktemp nm objdump readelf rustup sha256sum sort timeout; do
    require_tool "$tool"
done
[ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"

bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_types_header_abi.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_pthread_c11_header_abi.sh" >/dev/null

mkdir -p "$ROOT_DIR/.work/x86_64/tmp" \
    "$ROOT_DIR/.work/x86_64/reports/libc-pthread-barrier"
work_dir="$(mktemp -d "$ROOT_DIR/.work/x86_64/tmp/crabc-x86-64-libc-pthread-barrier.XXXXXX")"
report_dir="$ROOT_DIR/.work/x86_64/reports/libc-pthread-barrier"
reference_stdout="$report_dir/musl.stdout"
reference_stderr="$report_dir/musl.stderr"
candidate_stdout="$report_dir/crabc.stdout"
candidate_stderr="$report_dir/crabc.stderr"
reference="$report_dir/musl-pthread-barrier-reference"
candidate="$report_dir/crabc-static-pthread-barrier-candidate"
rm -f "$reference" "$candidate" "$report_dir/SHA256SUMS"
finish() {
    local status=$?
    local artifact

    (
        cd "$ROOT_DIR"
        : >"$report_dir/SHA256SUMS"
        for artifact in \
            compat/x86_64/libc_pthread_barrier_probe.c \
            compat/x86_64/libc_pthread_barrier_start.S \
            .work/x86_64/reports/libc-pthread-barrier/musl-pthread-barrier-reference \
            .work/x86_64/reports/libc-pthread-barrier/crabc-static-pthread-barrier-candidate \
            .work/x86_64/reports/libc-pthread-barrier/musl.stdout \
            .work/x86_64/reports/libc-pthread-barrier/musl.stderr \
            .work/x86_64/reports/libc-pthread-barrier/crabc.stdout \
            .work/x86_64/reports/libc-pthread-barrier/crabc.stderr; do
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
    'barrier-attributes-and-precedence: pass' \
    'barrier-private-basic: pass' \
    'barrier-private-generations-64: pass' \
    'barrier-private-reuse-six-lifetimes: pass' \
    'barrier-signal-contention: pass' \
    'barrier-shared-generations-32: pass' \
    'barrier-shared-reuse-six-lifetimes: pass' >"$expected_stdout"
cargo_target="$work_dir/cargo-target"
archive="$cargo_target/x86_64-unknown-linux-musl/debug/libc.a"
header_trace="$work_dir/header-trace"
archive_symbols="$work_dir/archive-symbols"
archive_elf_symbols="$work_dir/archive-elf-symbols"
selected_symbols="$work_dir/selected-symbols"
expected_symbols="$work_dir/expected-symbols"
archive_relocations="$work_dir/archive-relocations"
archive_disassembly="$work_dir/archive-disassembly"
candidate_symbols="$work_dir/candidate-symbols"
candidate_headers="$work_dir/candidate-program-headers"
candidate_dynamic="$work_dir/candidate-dynamic"
candidate_relocations="$work_dir/candidate-relocations"
candidate_disassembly="$work_dir/candidate-disassembly"
errno_disassembly="$work_dir/errno-disassembly"

cd "$ROOT_DIR"
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -I"$ROOT_DIR/include" -E -H \
    compat/x86_64/libc_pthread_barrier_probe.c >/dev/null 2>"$header_trace"
for header in errno.h pthread.h signal.h bits/alltypes.h sys/mman.h sys/syscall.h time.h; do
    grep -Fq "$ROOT_DIR/include/$header" "$header_trace" ||
        fail "fixture did not use project $header"
done

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -pthread -fno-builtin -fno-stack-protector \
    -I"$ROOT_DIR/include" compat/x86_64/libc_pthread_barrier_probe.c \
    -o "$reference"
if timeout "$EXECUTION_TIMEOUT" "$reference" \
    >"$reference_stdout" 2>"$reference_stderr"; then
    :
else
    status=$?
    fail "pinned-musl barrier fixture exited ${status}"
fi
cmp -s "$expected_stdout" "$reference_stdout" ||
    fail "pinned-musl barrier phase stream differed"
[ ! -s "$reference_stderr" ] || fail "pinned-musl barrier emitted stderr"

build_source_runtime_libc "$cargo_target/x86_64-unknown-linux-musl/debug/libc.a"
[ -f "$archive" ] || fail "cargo did not emit the x86 static libc archive"

nm -A --defined-only "$archive" >"$archive_symbols"
readelf --symbols --wide "$archive" >"$archive_elf_symbols"
assert_selected_c_abi_surface "$archive" "$selected_symbols" "$expected_symbols"
for symbol in __errno_location __crabc_x86_static_tls_bootstrap pthread_create pthread_join \
    pthread_barrierattr_init pthread_barrierattr_destroy \
    pthread_barrierattr_setpshared pthread_barrierattr_getpshared \
    pthread_barrier_init pthread_barrier_destroy pthread_barrier_wait; do
    grep -Eq "[[:space:]][TW][[:space:]]${symbol}$" "$archive_symbols" ||
        fail "archive does not define ${symbol}"
done
readelf --relocs --wide "$archive" >"$archive_relocations"
objdump -dr "$archive" >"$archive_disassembly"
grep -Eq 'R_X86_64_TPOFF(32|64)?' "$archive_relocations" ||
    fail "archive lacks the selected worker initial-TLS relocation"
if grep -Eq 'TLSGD|TLSLD|TLSDESC|GOTTPOFF|DTPMOD(64)?|__tls_get_addr|crabc_core|crabc_allocator|sha_crypt' \
    "$archive_relocations" "$archive_disassembly"; then
    fail "archive selects dynamic TLS or an unowned runtime dependency"
fi

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -DCRABC_PTHREAD_BARRIER_FREESTANDING \
    -I"$ROOT_DIR/include" -nostdlib -static -fno-pie -no-pie -ffreestanding \
    -fno-builtin -fno-stack-protector -Wl,-e,_start -Wl,--no-undefined \
    compat/x86_64/libc_pthread_barrier_probe.c \
    compat/x86_64/libc_pthread_barrier_start.S "$archive" -o "$candidate"

linked_symbols "$candidate" >"$candidate_symbols"
readelf --program-headers --wide "$candidate" >"$candidate_headers"
readelf --dynamic --wide "$candidate" >"$candidate_dynamic" || true
readelf --relocs --wide "$candidate" >"$candidate_relocations"
objdump -d "$candidate" >"$candidate_disassembly"
for symbol in __errno_location __crabc_x86_static_tls_bootstrap pthread_create pthread_join \
    pthread_barrierattr_init pthread_barrierattr_destroy \
    pthread_barrierattr_setpshared pthread_barrierattr_getpshared \
    pthread_barrier_init pthread_barrier_destroy pthread_barrier_wait \
    __crabc_x86_pthread_clone; do
    grep -Eq "[[:space:]]${symbol}$" "$candidate_symbols" ||
        fail "candidate does not define ${symbol}"
done
# The barrier is its own futex state machine: nothing the fixture runs,
# including its thread start routines, reaches a mutex, condition, or rwlock
# entry. Archive members that merely share an object file with the barrier are
# not run and do not count.
unselected_arguments=()
for unselected in pthread_mutex_init pthread_mutex_destroy pthread_mutex_lock \
    pthread_cond_init pthread_cond_destroy pthread_cond_wait pthread_rwlock_init \
    pthread_rwlock_destroy pthread_rwlock_rdlock; do
    unselected_arguments+=(--not-reaches "$unselected")
done
python3 "$ELF_CALL_CLOSURE" check "$candidate" \
    --label 'x86 static libc pthread barrier' --root _start --follow-addresses \
    "${unselected_arguments[@]}" ||
    fail "fixture reaches an unselected mutex, condition, or rwlock entry"
unresolved_symbols="$(awk '$7 == "UND" && NF >= 8 { print }' "$candidate_symbols")"
if [ -n "$unresolved_symbols" ]; then
    printf '%s\n' "$unresolved_symbols" >&2
    fail "candidate retains an unresolved symbol"
fi
if grep -Eq 'Requesting program interpreter|INTERP' "$candidate_headers" ||
    grep -Eq 'NEEDED' "$candidate_dynamic"; then
    fail "candidate selected a dynamic runtime"
fi
grep -Eq '[[:space:]]TLS[[:space:]]' "$candidate_headers" ||
    fail "candidate lacks the selected initial-TLS segment"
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
    compat/x86_64/libc_pthread_barrier_start.S ||
    fail "fixture start does not delegate first-thread TLS to libc"
if grep -Eqi 'arch_prctl|mov[[:space:]]+%rsi,[[:space:]]*%fs:0' \
    compat/x86_64/libc_pthread_barrier_start.S; then
    fail "fixture start must not install a private FS base"
fi
# pthread_barrier_wait hands off with an atomic read-modify-write and sleeps
# or wakes only through futex=202; initialization is pure record setup.
python3 "$ELF_CALL_CLOSURE" check "$candidate" \
    --label 'x86 static libc pthread barrier' --root pthread_barrier_wait \
    --syscall 'nr=202' --syscalls-only 202 --instruction '^lock (xadd|cmpxchg)' ||
    fail "pthread_barrier_wait lacks its atomic handoff or futex-only wait"
python3 "$ELF_CALL_CLOSURE" check "$candidate" \
    --label 'x86 static libc pthread barrier' --root pthread_barrier_init \
    --no-syscall 'nr=*' --no-instruction '%fs:' ||
    fail "pthread_barrier_init must not select a syscall or TLS seam"

if timeout "$EXECUTION_TIMEOUT" "$candidate" \
    >"$candidate_stdout" 2>"$candidate_stderr"; then
    :
else
    status=$?
    fail "freestanding barrier fixture exited ${status}"
fi
cmp -s "$reference_stdout" "$candidate_stdout" ||
    fail "candidate barrier phase stream differed from pinned musl"
cmp -s "$reference_stderr" "$candidate_stderr" ||
    fail "candidate barrier stderr differed from pinned musl"

printf 'x86 static crabc-libc pthread barrier: PASS\n'
