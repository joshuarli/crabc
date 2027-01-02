#!/usr/bin/env bash
# Native Linux/x86-64 selected static crabc-libc fcntl status-control evidence.
#
# The same project-header C fixture first executes through pinned musl, then
# as a true -nostdlib -static candidate linked solely through the selected
# crabc archive. It proves only public F_GETFD/F_SETFD/F_GETFL/F_SETFL forms:
# legal absent-vararg dispatch, scalar-vararg dispatch, O_LARGEFILE, descriptor
# versus open-file-description state, and C errno results. Fixture setup and
# teardown use raw Linux open/dup/close syscalls, so no preceding C archive
# descriptor-entry or descriptor-I/O symbol is pulled into this candidate.
# Other fcntl command forms are deliberately EINVAL without reading a vararg or
# issuing a syscall; this is not generic fcntl, locking, descriptor lifecycle,
# filesystem policy, pthread cancellation, CRT, loader, sysroot, or public x86
# support.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/source_runtime_libc.sh"

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
readonly STATIC_C_ABI_EXPORTS="$ROOT_DIR/compat/x86_64/static_c_abi_exports.txt"
readonly INITIAL_TLS_BYTES=4096
readonly INITIAL_TLS_ALIGNMENT=64

fail() {
    printf 'ERROR: x86 static libc fcntl status control: %s\n' "$*" >&2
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

    # Inspect only crate-owned C object members. Compiler-builtins remains
    # toolchain support rather than a selected C ABI export surface.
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

helper_symbol() {
    local fragment="$1"
    local symbols="$work_dir/${fragment}-symbols"

    nm --defined-only --format=posix "$candidate" |
        awk -v fragment="$fragment" 'index($1, fragment) && $2 ~ /^[Tt]$/ { print $1 }' \
        >"$symbols"
    [ "$(wc -l <"$symbols")" -eq 1 ] || {
        cat "$symbols" >&2
        fail "expected exactly one ${fragment} helper symbol"
    }
    cat "$symbols"
}

assert_helper_syscall() {
    local fragment="$1"
    local helper
    local disassembly="$work_dir/${fragment}-disassembly"

    helper="$(helper_symbol "$fragment")"
    objdump -d --disassemble="$helper" "$candidate" >"$disassembly"
    grep -Eq '\$0x48,%(e|r)ax' "$disassembly" ||
        fail "${fragment} lacks Linux fcntl=72"
    grep -Eq '[[:space:]]syscall([[:space:]]|$)' "$disassembly" ||
        fail "${fragment} lacks its Linux syscall"
}

assert_fcntl_no_argument_path() {
    local dispatcher="$work_dir/fcntl-disassembly"
    local helper
    local helper_disassembly="$work_dir/fcntl-no-argument-disassembly"

    objdump -d --disassemble=fcntl "$candidate" >"$dispatcher"
    grep -Eq '\$0x1,%esi' "$dispatcher" ||
        fail "fcntl lacks F_GETFD no-vararg dispatch"
    grep -Eq '\$0x3,%esi' "$dispatcher" ||
        fail "fcntl lacks F_GETFL no-vararg dispatch"
    grep -Fq 'fcntl_no_argument' "$dispatcher" ||
        fail "fcntl lacks its two-word helper tail path"
    if grep -Eq '[[:space:]]syscall([[:space:]]|$)' "$dispatcher"; then
        fail "fcntl dispatcher must not enter Linux before command dispatch"
    fi
    helper="$(helper_symbol fcntl_no_argument)"
    objdump -d --disassemble="$helper" "$candidate" >"$helper_disassembly"
    grep -Eq '\$0x48,%(e|r)ax' "$helper_disassembly" ||
        fail "F_GETFD/F_GETFL helper lacks Linux fcntl=72"
    grep -Eq 'xor[[:space:]].*%(e|r)dx' "$helper_disassembly" ||
        fail "F_GETFD/F_GETFL helper does not supply rdx=0"
    grep -Eq '[[:space:]]syscall([[:space:]]|$)' "$helper_disassembly" ||
        fail "F_GETFD/F_GETFL helper lacks its Linux syscall"
}

assert_fcntl_scalar_path() {
    local dispatcher="$work_dir/fcntl-disassembly"
    local helper
    local helper_disassembly="$work_dir/fcntl-scalar-disassembly"

    objdump -d --disassemble=fcntl "$candidate" >"$dispatcher"
    grep -Eq '\$0x2,%esi' "$dispatcher" ||
        fail "fcntl lacks F_SETFD scalar dispatch"
    grep -Eq '\$0x4,%esi' "$dispatcher" ||
        fail "fcntl lacks F_SETFL scalar dispatch"
    grep -Fq 'fcntl_scalar' "$dispatcher" ||
        fail "fcntl lacks its scalar helper tail path"
    helper="$(helper_symbol fcntl_scalar)"
    objdump -d --disassemble="$helper" "$candidate" >"$helper_disassembly"
    awk '
        /\$0x4,%esi/ { setfl_dispatch_seen = 1 }
        setfl_dispatch_seen && /or.*\$0x8000,%edx/ { setfl_largefile_rule_seen = 1 }
        END { exit setfl_largefile_rule_seen ? 0 : 1 }
    ' "$helper_disassembly" ||
        fail "F_SETFL helper lacks musl's command-path O_LARGEFILE rule"
    grep -Eq '\$0x48,%(e|r)ax' "$helper_disassembly" ||
        fail "F_SETFD/F_SETFL helper lacks Linux fcntl=72"
    grep -Eq '[[:space:]]syscall([[:space:]]|$)' "$helper_disassembly" ||
        fail "F_SETFD/F_SETFL helper lacks its Linux syscall"
}

assert_fcntl_unsupported_path() {
    local dispatcher="$work_dir/fcntl-disassembly"
    local helper
    local helper_disassembly="$work_dir/fcntl-unsupported-disassembly"

    objdump -d --disassemble=fcntl "$candidate" >"$dispatcher"
    grep -Fq 'fcntl_unsupported' "$dispatcher" ||
        fail "fcntl lacks its unsupported-command path"
    helper="$(helper_symbol fcntl_unsupported)"
    objdump -d --disassemble="$helper" "$candidate" >"$helper_disassembly"
    if grep -Eq '[[:space:]]syscall([[:space:]]|$)' "$helper_disassembly"; then
        fail "unsupported fcntl commands must not issue a syscall"
    fi
}

assert_fixture_tls_capacity() {
    local tls_filesz
    local tls_memsz
    local tls_alignment

    read -r tls_filesz tls_memsz tls_alignment < <(
        awk '$1 == "TLS" { print $5, $6, $NF; exit }' \
            "$candidate_program_headers"
    )
    [ -n "${tls_filesz:-}" ] || fail "candidate lacks a parsable PT_TLS segment"
    if (( tls_filesz != 0 )); then
        fail "fixture TLS scratch cannot initialize nonzero PT_TLS data"
    fi
    if (( tls_memsz == 0 || tls_memsz > INITIAL_TLS_BYTES )); then
        fail "fixture TLS scratch does not cover PT_TLS memsz ${tls_memsz}"
    fi
    if (( tls_alignment == 0 || tls_alignment > INITIAL_TLS_ALIGNMENT ||
        INITIAL_TLS_ALIGNMENT % tls_alignment != 0 )); then
        fail "fixture TLS scratch is incompatible with PT_TLS alignment ${tls_alignment}"
    fi
}

require_native_linux_x86_64
for tool in ar awk cargo cat cmp diff grep nm objdump readelf rustup wc; do
    require_tool "$tool"
done
[ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"

bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_fcntl_header_abi.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_x86_fcntl_status_reference.sh" >/dev/null

mkdir -p "$ROOT_DIR/.work/x86_64/tmp"
work_dir="$(mktemp -d "$ROOT_DIR/.work/x86_64/tmp/libc-fcntl-status-control.XXXXXX")"
trap 'rm -rf -- "$work_dir"' EXIT
report_dir="$ROOT_DIR/.work/x86_64/reports/libc-fcntl-status-control"
mkdir -p "$report_dir"
cargo_target="$work_dir/cargo-target"
reference="$work_dir/musl-fcntl-status-control-reference"
candidate="$work_dir/crabc-static-fcntl-status-control-candidate"
reference_records="$work_dir/musl.records"
candidate_records="$work_dir/crabc.records"
archive="$cargo_target/x86_64-unknown-linux-musl/debug/libc.a"
header_trace="$work_dir/header-trace"
archive_symbols="$work_dir/archive-symbols"
selected_c_abi_symbols="$work_dir/selected-c-abi-symbols"
expected_c_abi_symbols="$work_dir/expected-c-abi-symbols"
archive_relocations="$work_dir/archive-relocations"
candidate_symbols="$work_dir/candidate-symbols"
candidate_program_headers="$work_dir/candidate-program-headers"
candidate_dynamic="$work_dir/candidate-dynamic"
candidate_relocations="$work_dir/candidate-relocations"
candidate_disassembly="$work_dir/candidate-disassembly"
errno_disassembly="$work_dir/errno-disassembly"

cd "$ROOT_DIR"
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -I"$ROOT_DIR/include" -E -H \
    compat/x86_64/libc_fcntl_status_control_probe.c >/dev/null 2>"$header_trace"
for header in errno.h fcntl.h sys/types.h sys/syscall.h bits/fcntl.h \
    bits/syscall.h; do
    grep -Fq "$ROOT_DIR/include/$header" "$header_trace" ||
        fail "fixture did not use the project $header header"
done

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -fno-builtin -fno-stack-protector \
    -I"$ROOT_DIR/include" compat/x86_64/libc_fcntl_status_control_probe.c \
    -o "$reference"
if "$reference" >"$reference_records"; then
    :
else
    status=$?
    cp "$reference_records" "$report_dir/musl.records"
    fail "pinned-musl fcntl status-control fixture exited ${status}"
fi
cp "$reference_records" "$report_dir/musl.records"

# The instruction judge requires inlining the raw syscall adapter into each
# selected wrapper. One codegen unit makes that boundary deterministic.
build_source_runtime_libc "$cargo_target/x86_64-unknown-linux-musl/debug/libc.a" -- \
    -C codegen-units=1
[ -f "$archive" ] || fail "cargo did not emit the x86 static libc archive"

nm -A --defined-only "$archive" >"$archive_symbols"
assert_selected_c_abi_surface "$archive" "$selected_c_abi_symbols" \
    "$expected_c_abi_symbols"
for symbol in __errno_location fcntl; do
    grep -Eq "[[:space:]][TW][[:space:]]${symbol}$" "$archive_symbols" ||
        fail "archive does not define ${symbol}"
done
for unselected in fcntl64 lockf lockf64 fchown preadv2 pwritev2 \
    openat2 close_range \
    _Fork vfork clone syscall \
    malloc free calloc realloc; do
    if grep -Eq "[[:space:]][TW][[:space:]]${unselected}$" "$archive_symbols"; then
        fail "archive accidentally exports unselected ${unselected}"
    fi
done
readelf --relocs --wide "$archive" >"$archive_relocations"
grep -Eq 'R_X86_64_TPOFF(32|64)?' "$archive_relocations" ||
    fail "archive errno lacks an initial-TLS TPOFF relocation"
if grep -Eq 'TLSGD|TLSLD|TLSDESC|GOTTPOFF|DTPMOD(64)?|__tls_get_addr|crabc_core|crabc_allocator|sha_crypt' \
    "$archive_relocations"; then
    fail "archive selects dynamic TLS or an unowned runtime dependency"
fi

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE \
    -DCRABC_FCNTL_STATUS_CONTROL_FREESTANDING -I"$ROOT_DIR/include" \
    -nostdlib -static -Wl,--gc-sections -fno-pie -no-pie -ffreestanding -fno-builtin \
    -fno-stack-protector -Wl,-e,_start -Wl,--no-undefined \
    compat/x86_64/libc_fcntl_status_control_probe.c \
    compat/x86_64/libc_fcntl_status_control_start.S "$archive" -o "$candidate"

linked_symbols "$candidate" >"$candidate_symbols"
readelf --program-headers --wide "$candidate" >"$candidate_program_headers"
readelf --dynamic --wide "$candidate" >"$candidate_dynamic" || true
readelf --relocs --wide "$candidate" >"$candidate_relocations"
objdump -d "$candidate" >"$candidate_disassembly"
for symbol in __errno_location fcntl; do
    grep -Eq "[[:space:]]${symbol}$" "$candidate_symbols" ||
        fail "candidate does not define ${symbol}"
done
for unrelated in ioctl open openat creat close dup dup2 dup3 read write pread pwrite \
    pipe pipe2; do
    if grep -Eq "[[:space:]]${unrelated}$" "$candidate_symbols"; then
        fail "fcntl status-control candidate unexpectedly pulls ${unrelated}"
    fi
done
# The linker markers and the archive's weak loader-record import are the
# only LOCAL undefined names a closed static candidate may carry.
unresolved_symbols="$(awk '$7 == "UND" && NF >= 8 && !($5 == "LOCAL" && ($8 == "_PROCEDURE_LINKAGE_TABLE_" || $8 == "__rela_iplt_start" || $8 == "__rela_iplt_end" || $8 == "__crabc_x86_64_fixed_graph_dlfcn_v1")) { print }' "$candidate_symbols")"
if [ -n "$unresolved_symbols" ]; then
    printf '%s\n' "$unresolved_symbols" >&2
    fail "candidate retains an unresolved symbol"
fi
if grep -Eq 'Requesting program interpreter|INTERP' "$candidate_program_headers"; then
    fail "candidate selected a dynamic interpreter"
fi
if grep -Eq 'NEEDED' "$candidate_dynamic"; then
    fail "candidate selected a dynamic dependency"
fi
grep -Eq '[[:space:]]TLS[[:space:]]' "$candidate_program_headers" ||
    fail "candidate lacks the selected errno TLS segment"
assert_fixture_tls_capacity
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

assert_fcntl_no_argument_path
assert_fcntl_scalar_path
assert_fcntl_unsupported_path

if "$candidate" >"$candidate_records"; then
    :
else
    status=$?
    cp "$candidate_records" "$report_dir/crabc.records"
    fail "freestanding fcntl status-control fixture exited ${status}"
fi
cp "$candidate_records" "$report_dir/crabc.records"
if ! cmp -s "$reference_records" "$candidate_records"; then
    diff -u "$reference_records" "$candidate_records" >&2 || true
    fail "pinned-musl and crabc fcntl observations differ"
fi
cp "$reference" "$report_dir/musl.elf"
cp "$candidate" "$report_dir/crabc.elf"
cp "$archive.source-runtime.json" "$report_dir/source-runtime.json"
cp "$candidate_program_headers" "$report_dir/crabc-program-headers.txt"

printf 'x86 static crabc-libc fcntl status control: PASS (%s)\n' "$report_dir"
