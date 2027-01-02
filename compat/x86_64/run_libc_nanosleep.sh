#!/usr/bin/env bash
# Native Linux/x86-64 selected static crabc-libc nanosleep evidence.
#
# The same project-header C fixture first executes through pinned musl, then
# as a true -nostdlib -static candidate linked solely through the selected
# crabc archive. It proves nanosleep's ordinary zero-or--1/errno convention,
# invalid timespec, and direct non-cancellation path. Local raw timer calls
# merely trigger deterministic interruption. It does not establish C sleep
# policy, C clock/timer state, pthread cancellation, libc.so, CRT, loader,
# sysroot, or public x86 support.
set -euo pipefail
readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
readonly STATIC_C_ABI_EXPORTS="$ROOT_DIR/compat/x86_64/static_c_abi_exports.txt"
readonly SOURCE_RUNTIME_HELPER="$ROOT_DIR/compat/x86_64/native_static_source_runtime_closure.py"

fail() {
    printf 'ERROR: x86 static libc nanosleep: %s\n' "$*" >&2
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

assert_named_syscall() {
    local symbol="$1"
    local syscall_word="$2"
    local disassembly="$work_dir/${symbol}-disassembly"

    objdump -d --disassemble="$symbol" "$candidate" >"$disassembly"
    grep -Eq "\\\$0x${syscall_word}(,|[[:space:]]|$)" "$disassembly" ||
        fail "${symbol} lacks fixed syscall ${syscall_word}"
    grep -Eq '[[:space:]]syscall([[:space:]]|$)' "$disassembly" ||
        fail "${symbol} lacks its named Linux syscall"
}

require_native_linux_x86_64
for tool in ar cmp diff nm objdump python3 readelf readlink sha256sum; do
    require_tool "$tool"
done
[ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"

bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_time_header_abi.sh" >/dev/null

report_dir="$ROOT_DIR/.work/x86_64/reports/libc-nanosleep"
[ "$(readlink -f "$ROOT_DIR/.work")" = "$ROOT_DIR/.work" ] ||
    fail "checkout .work must be a physical directory"
mkdir -p "$report_dir"
[ "$(readlink -f "$report_dir")" = "$report_dir" ] ||
    fail "nanosleep evidence must remain inside the physical checkout"
work_dir="$report_dir/latest"
rm -rf -- "$work_dir"
mkdir "$work_dir"
source_runtime_work=reports/libc-nanosleep/latest/source-runtime
source_runtime_receipt="$work_dir/source-runtime/receipt.json"
reference="$work_dir/musl-nanosleep-reference"
candidate="$work_dir/crabc-static-nanosleep-candidate"
link_map="$work_dir/candidate.map"
link_trace="$work_dir/candidate.trace"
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
    compat/x86_64/libc_nanosleep_probe.c >/dev/null 2>"$header_trace"
for header in errno.h features.h signal.h time.h sys/syscall.h bits/alltypes.h \
    bits/signal.h bits/syscall.h; do
    grep -Fq "$ROOT_DIR/include/$header" "$header_trace" ||
        fail "fixture did not use the project $header header"
done

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -fno-builtin -fno-stack-protector \
    -I"$ROOT_DIR/include" compat/x86_64/libc_nanosleep_probe.c \
    -o "$reference"
if "$reference"; then
    :
else
    status=$?
    fail "pinned-musl nanosleep fixture exited ${status}"
fi

# The instruction judge below requires inlining the raw syscall adapter into
# each selected wrapper. One codegen unit makes that boundary deterministic.
archive="$(python3 "$SOURCE_RUNTIME_HELPER" build \
    --work "$source_runtime_work" --print-archive -- -C codegen-units=1)"
[ -f "$archive" ] || fail "cargo did not emit the x86 static libc archive"
[ -f "$source_runtime_receipt" ] || fail "source runtime closure receipt is missing"

nm -A --defined-only "$archive" >"$archive_symbols"
assert_selected_c_abi_surface "$archive" "$selected_c_abi_symbols" \
    "$expected_c_abi_symbols"
for symbol in __errno_location nanosleep; do
    grep -Eq "[[:space:]][TW][[:space:]]${symbol}$" "$archive_symbols" ||
        fail "archive does not define ${symbol}"
done
for unselected in timer_create malloc free \
    calloc realloc; do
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

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -DCRABC_NANOSLEEP_FREESTANDING \
    -I"$ROOT_DIR/include" -nostdlib -static -Wl,--gc-sections -fno-pie -no-pie \
    -ffreestanding -fno-builtin -fno-stack-protector -Wl,-e,_start \
    -Wl,--no-undefined -Wl,-Map,"$link_map" \
    -Wl,--trace-symbol=rust_eh_personality \
    compat/x86_64/libc_nanosleep_probe.c \
    compat/x86_64/libc_nanosleep_start.S "$archive" -o "$candidate" \
    2>"$link_trace"
python3 "$SOURCE_RUNTIME_HELPER" audit-final-link \
    --receipt "$source_runtime_receipt" --candidate "$candidate" \
    --link-map "$link_map" --trace "$link_trace" \
    --label crabc-static-nanosleep-candidate

readelf --symbols --wide "$candidate" >"$candidate_symbols"
readelf --program-headers --wide "$candidate" >"$candidate_program_headers"
readelf --dynamic --wide "$candidate" >"$candidate_dynamic" || true
readelf --relocs --wide "$candidate" >"$candidate_relocations"
objdump -d "$candidate" >"$candidate_disassembly"
for symbol in __errno_location nanosleep; do
    grep -Eq "[[:space:]]${symbol}$" "$candidate_symbols" ||
        fail "candidate does not define ${symbol}"
done
if grep -Eq '[[:space:]]sleep$' "$candidate_symbols"; then
    fail "nanosleep candidate unexpectedly pulls separately selected sleep"
fi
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

assert_named_syscall nanosleep 23

if "$candidate"; then
    :
else
    status=$?
    fail "freestanding nanosleep fixture exited ${status}"
fi

sha256sum compat/x86_64/libc_nanosleep_probe.c \
    compat/x86_64/libc_nanosleep_start.S "$reference" "$candidate" \
    >"$work_dir/executed-inputs.sha256"
printf 'musl-reference exit=0\ncrabc-candidate exit=0\n' >"$work_dir/results.txt"
printf 'x86 static crabc-libc nanosleep: PASS\n'
printf 'x86 static crabc-libc nanosleep evidence: %s\n' "$work_dir"
