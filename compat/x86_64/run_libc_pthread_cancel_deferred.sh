#!/usr/bin/env bash
# Native Linux/x86-64 bounded static crabc-libc deferred-cancellation evidence.
#
# The same project-header fixture first runs against pinned musl 1.2.6, then
# as a `-nostdlib -static` executable linked only with the selected crabc
# archive. It selects disabled/masked workers whose queued requests reach
# explicit testcancel and invalid-descriptor read/write cancellation points, plus
# cleanup-LIFO-before-selected-TSD exit order. It does not select
# async or blocking cancellation, signal policy, a general pthread runtime,
# CRT, loader, sysroot, or public x86 support.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/source_runtime_libc.sh"

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
readonly STATIC_C_ABI_EXPORTS="$ROOT_DIR/compat/x86_64/static_c_abi_exports.txt"
readonly EXECUTION_TIMEOUT=20s

fail() {
    printf 'ERROR: x86 static libc deferred pthread cancellation: %s\n' "$*" >&2
    if [ -n "${work_dir:-}" ]; then
        printf 'evidence: %s\n' "$work_dir" >&2
    fi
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
for tool in ar awk cargo cmp diff grep mapfile mkdir mktemp nm objdump readelf rustup sha256sum sort timeout; do
    require_tool "$tool"
done
[ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"

bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_types_header_abi.sh" >/dev/null

mkdir -p "$ROOT_DIR/.work/x86_64"
work_dir="$(mktemp -d "$ROOT_DIR/.work/x86_64/libc-pthread-cancel-deferred.XXXXXX")"
chmod 755 "$work_dir"
cargo_target="$work_dir/cargo-target"
reference="$work_dir/musl-pthread-cancel-deferred-reference"
candidate="$work_dir/crabc-static-pthread-cancel-deferred-candidate"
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
cancellation_non_exit_disassembly="$work_dir/cancellation-non-exit-disassembly"
cancellation_testcancel_disassembly="$work_dir/cancellation-testcancel-disassembly"

cd "$ROOT_DIR"
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -I"$ROOT_DIR/include" -E -H \
    compat/x86_64/libc_pthread_cancel_deferred_probe.c >/dev/null 2>"$header_trace"
for header in errno.h pthread.h stdint.h unistd.h bits/alltypes.h; do
    grep -Fq "$ROOT_DIR/include/$header" "$header_trace" ||
        fail "fixture did not use the project $header header"
done

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -pthread -fno-builtin \
    -fno-stack-protector -I"$ROOT_DIR/include" \
    compat/x86_64/libc_pthread_cancel_deferred_probe.c -o "$reference"
if timeout "$EXECUTION_TIMEOUT" "$reference" >"$work_dir/reference.stdout" 2>"$work_dir/reference.stderr"; then
    reference_status=0
else
    reference_status=$?
fi
printf '%s\n' "$reference_status" >"$work_dir/reference.status"
(
    cd "$work_dir"
    sha256sum musl-pthread-cancel-deferred-reference reference.stdout \
        reference.stderr reference.status >reference.sha256
)
if [ "$reference_status" -ne 0 ]; then
    fail "pinned-musl reference execution exited ${reference_status}"
fi

build_source_runtime_libc "$cargo_target/x86_64-unknown-linux-musl/debug/libc.a"
[ -f "$archive" ] || fail "cargo did not emit the x86 static libc archive"

nm -A --defined-only "$archive" >"$archive_symbols"
readelf --symbols --wide "$archive" >"$archive_elf_symbols"
assert_selected_c_abi_surface "$archive" "$selected_c_abi_symbols" \
    "$expected_c_abi_symbols"
for symbol in __errno_location __crabc_x86_static_tls_bootstrap \
    pthread_create pthread_exit pthread_join pthread_cancel \
    pthread_setcancelstate pthread_setcanceltype pthread_testcancel \
    _pthread_cleanup_push _pthread_cleanup_pop \
    pthread_key_create pthread_key_delete pthread_getspecific pthread_setspecific \
    read write; do
    grep -Eq "[[:space:]][TW][[:space:]]${symbol}$" "$archive_symbols" ||
        fail "archive does not define ${symbol}"
done
grep -Eq 'GLOBAL +HIDDEN +.*__crabc_x86_pthread_clone$' "$archive_elf_symbols" ||
    fail "archive pthread clone boundary is not hidden"
grep -Eq 'GLOBAL +HIDDEN +.*__crabc_x86_static_tls_bootstrap$' "$archive_elf_symbols" ||
    fail "archive Static Initial TLS v1 bootstrap is not hidden"
readelf --relocs --wide "$archive" >"$archive_relocations"
objdump -dr "$archive" >"$archive_disassembly"
grep -Eq 'R_X86_64_TPOFF(32|64)?' "$archive_relocations" ||
    fail "archive errno lacks an initial-TLS TPOFF relocation"
if grep -Eq 'TLSGD|TLSLD|TLSDESC|GOTTPOFF|DTPMOD(64)?|__tls_get_addr|crabc_core|crabc_allocator|sha_crypt' \
    "$archive_relocations" "$archive_disassembly"; then
    fail "archive selects dynamic TLS or an unowned runtime dependency"
fi

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE \
    -DCRABC_PTHREAD_CANCEL_DEFERRED_FREESTANDING -I"$ROOT_DIR/include" \
    -nostdlib -static -fno-pie -no-pie -ffreestanding -fno-builtin \
    -fno-stack-protector -Wl,-e,_start -Wl,--no-undefined \
    compat/x86_64/libc_pthread_cancel_deferred_probe.c \
    compat/x86_64/libc_pthread_cancel_deferred_start.S "$archive" -o "$candidate"

linked_symbols "$candidate" "$archive" >"$candidate_symbols"
readelf --program-headers --wide "$candidate" >"$candidate_program_headers"
readelf --dynamic --wide "$candidate" >"$candidate_dynamic" || true
readelf --relocs --wide "$candidate" >"$candidate_relocations"
objdump -d "$candidate" >"$candidate_disassembly"
for symbol in __errno_location __crabc_x86_static_tls_bootstrap \
    pthread_create pthread_exit pthread_join pthread_cancel \
    pthread_setcancelstate pthread_setcanceltype pthread_testcancel \
    _pthread_cleanup_push _pthread_cleanup_pop \
    pthread_key_create pthread_key_delete pthread_getspecific pthread_setspecific read write \
    __crabc_x86_pthread_clone; do
    grep -Eq "[[:space:]]${symbol}$" "$candidate_symbols" ||
        fail "candidate does not define ${symbol}"
done
unresolved_symbols="$(awk '$7 == "UND" && NF >= 8 && !($5 == "LOCAL" && ($8 == "_PROCEDURE_LINKAGE_TABLE_" || $8 == "__rela_iplt_start" || $8 == "__rela_iplt_end")) { print }' "$candidate_symbols")"
if [ -n "$unresolved_symbols" ]; then
    printf '%s\n' "$unresolved_symbols" >&2
    fail "candidate retains an unresolved symbol"
fi
if grep -Eq 'Requesting program interpreter|INTERP' "$candidate_program_headers" ||
    grep -Eq 'NEEDED|JMPREL|PLTGOT' "$candidate_dynamic"; then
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
    compat/x86_64/libc_pthread_cancel_deferred_start.S ||
    fail "fixture start does not delegate first-thread TLS to libc"
if grep -Eqi 'arch_prctl|mov[[:space:]]+%rsi,[[:space:]]*%fs:0' \
    compat/x86_64/libc_pthread_cancel_deferred_start.S; then
    fail "fixture start must not install a private FS base"
fi

# The selected request/state/helpers have no signal or syscall route. The
# delivery helper may contain only the existing SYS_exit tail, so inspect it
# separately and reject the signal syscalls that would widen this artifact.
: >"$cancellation_non_exit_disassembly"
for symbol in pthread_cancel pthread_setcancelstate pthread_setcanceltype \
    _pthread_cleanup_push _pthread_cleanup_pop; do
    objdump -d --disassemble="$symbol" "$candidate" >>"$cancellation_non_exit_disassembly"
done
if grep -Eq '[[:space:]]syscall' "$cancellation_non_exit_disassembly"; then
    fail "selected request/state/cleanup helpers must not issue syscalls"
fi
objdump -d --disassemble=pthread_testcancel "$candidate" >"$cancellation_testcancel_disassembly"
if grep -Eqi 'tgkill|tkill|rt_sigaction|rt_sigprocmask|\$0x(ea|c8|c9|d)' \
    "$cancellation_non_exit_disassembly" "$cancellation_testcancel_disassembly"; then
    fail "selected deferred cancellation must not select a signal route"
fi

if timeout "$EXECUTION_TIMEOUT" "$candidate" >"$work_dir/candidate.stdout" 2>"$work_dir/candidate.stderr"; then
    candidate_status=0
else
    candidate_status=$?
fi
printf '%s\n' "$candidate_status" >"$work_dir/candidate.status"
(
    cd "$work_dir"
    sha256sum cargo-target/x86_64-unknown-linux-musl/debug/libc.a \
        crabc-static-pthread-cancel-deferred-candidate candidate.stdout \
        candidate.stderr candidate.status >candidate.sha256
)
if [ "$candidate_status" -ne 0 ]; then
    fail "candidate execution exited ${candidate_status}"
fi

printf 'x86 static crabc-libc deferred pthread cancellation: PASS; evidence: %s\n' "$work_dir"
