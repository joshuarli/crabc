#!/usr/bin/env bash
# Native Linux/x86-64 selected static crabc-libc process-context evidence.
#
# The same project-header C fixture first runs against pinned musl, then as a
# true `-nostdlib -static` executable linked solely through the selected
# crabc archive. It proves only scalar identity, process-group/session, and
# umask behavior, child-only state changes, parent isolation, and initial-TLS
# errno translation. Fixture-local raw child control does not select a C
# process lifecycle API, CRT, pthread/TLS, loader, allocator, sysroot,
# libc.so, or public x86 support.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/source_runtime_libc.sh"

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
readonly STATIC_C_ABI_EXPORTS="$ROOT_DIR/compat/x86_64/static_c_abi_exports.txt"
readonly ELF_CALL_CLOSURE="$ROOT_DIR/compat/x86_64/elf_call_closure.py"

fail() {
    printf 'ERROR: x86 static libc process context: %s\n' "$*" >&2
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

    # `libc/Cargo.toml` fixes the Rust staticlib crate name to `c`. Inspect
    # only its C object members, so toolchain compiler-builtins do not blur
    # the explicitly closed selected C export contract. The signal restorer
    # remains the one audited hidden frame-internal exception.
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
for tool in ar cargo cmp diff nm objdump python3 readelf readlink rustup sha256sum; do
    require_tool "$tool"
done
[ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"

bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh" >/dev/null

mkdir -p "$ROOT_DIR/.work/x86_64/tmp" "$ROOT_DIR/.work/x86_64/reports/libc-process-context"
work_dir="$(mktemp -d "$ROOT_DIR/.work/x86_64/tmp/libc-process-context.XXXXXX")"
trap 'rm -rf -- "$work_dir"' EXIT
report_dir="$ROOT_DIR/.work/x86_64/reports/libc-process-context"
[ "$(readlink -f "$report_dir")" = "$report_dir" ] ||
    fail "report path escapes the worktree"
cargo_target="$work_dir/cargo-target"
reference="$work_dir/musl-process-context-reference"
candidate="$work_dir/crabc-static-process-context-candidate"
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

# Each wrapper's call closure reaches exactly its Linux syscall, with each
# named register carrying the stated argument (a caller argument or constant),
# whether Rust inlines the raw syscall leaf or keeps it out of line.
assert_named_syscall() {
    local symbol="$1" syscall_number="$2" arguments="${3:-}"

    python3 "$ELF_CALL_CLOSURE" check "$candidate" \
        --label 'x86 static libc process context' --root "$symbol" \
        --syscall "nr=${syscall_number}${arguments:+,$arguments}" \
        --syscalls-only "$syscall_number" ||
        fail "${symbol} does not reach Linux syscall ${syscall_number}${arguments:+ with $arguments}"
}

cd "$ROOT_DIR"
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -I"$ROOT_DIR/include" -E -H \
    compat/x86_64/libc_process_context_probe.c >/dev/null 2>"$header_trace"
for header in errno.h sys/stat.h sys/types.h unistd.h sys/syscall.h bits/syscall.h; do
    grep -Fq "$ROOT_DIR/include/$header" "$header_trace" \
        || fail "fixture did not use the project $header header"
done

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -fno-builtin -fno-stack-protector \
    -I"$ROOT_DIR/include" compat/x86_64/libc_process_context_probe.c -o "$reference"
if "$reference" >"$report_dir/musl.stdout" 2>"$report_dir/musl.stderr"; then
    printf '0\n' >"$report_dir/musl.exit"
else
    result=$?
    printf '%s\n' "$result" >"$report_dir/musl.exit"
    fail "pinned-musl fixture failed with status $result; raw output: $report_dir"
fi

build_source_runtime_libc "$cargo_target/x86_64-unknown-linux-musl/debug/libc.a"
[ -f "$archive" ] || fail "cargo did not emit the x86 static libc archive"

nm -A --defined-only "$archive" >"$archive_symbols"
assert_selected_c_abi_surface "$archive" "$selected_c_abi_symbols" "$expected_c_abi_symbols"
for symbol in __errno_location getpid getppid getuid getgid geteuid getegid \
    umask setsid setpgid getpgid getsid getpgrp setpgrp; do
    grep -Eq "[[:space:]][TW][[:space:]]${symbol}$" "$archive_symbols" \
        || fail "archive does not define ${symbol}"
done
for unselected in _Fork vfork clone syscall \
    malloc free calloc realloc; do
    if grep -Eq "[[:space:]][TW][[:space:]]${unselected}$" "$archive_symbols"; then
        fail "archive accidentally exports unselected ${unselected}"
    fi
done
readelf --relocs --wide "$archive" >"$archive_relocations"
grep -Eq 'R_X86_64_TPOFF(32|64)?' "$archive_relocations" \
    || fail "archive errno lacks an initial-TLS TPOFF relocation"
if grep -Eq 'TLSGD|TLSLD|TLSDESC|GOTTPOFF|DTPMOD(64)?|__tls_get_addr|crabc_core|crabc_allocator|sha_crypt' \
    "$archive_relocations"; then
    fail "archive selects dynamic TLS or an unowned runtime dependency"
fi

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -DCRABC_PROCESS_CONTEXT_FREESTANDING \
    -I"$ROOT_DIR/include" -nostdlib -static -fno-pie -no-pie \
    -ffreestanding -fno-builtin -fno-stack-protector -Wl,-e,_start \
    -Wl,--no-undefined compat/x86_64/libc_process_context_probe.c \
    compat/x86_64/libc_process_context_start.S "$archive" -o "$candidate"

linked_symbols "$candidate" >"$candidate_symbols"
readelf --program-headers --wide "$candidate" >"$candidate_program_headers"
readelf --dynamic --wide "$candidate" >"$candidate_dynamic" || true
readelf --relocs --wide "$candidate" >"$candidate_relocations"
objdump -d "$candidate" >"$candidate_disassembly"
for symbol in __errno_location getpid getppid getuid getgid geteuid getegid \
    umask setsid setpgid getpgid getsid getpgrp setpgrp; do
    grep -Eq "[[:space:]]${symbol}$" "$candidate_symbols" \
        || fail "candidate does not define ${symbol}"
done
unresolved_symbols="$(awk '$7 == "UND" && NF >= 8 && !($5 == "LOCAL" && ($8 == "_PROCEDURE_LINKAGE_TABLE_" || $8 == "__rela_iplt_start" || $8 == "__rela_iplt_end")) { print }' "$candidate_symbols")"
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
grep -Eq '[[:space:]]TLS[[:space:]]' "$candidate_program_headers" \
    || fail "candidate lacks the selected errno TLS segment"
if grep -Eq 'TLSGD|TLSLD|TLSDESC|GOTTPOFF|DTPMOD(64)?|DTPOFF(32|64)?|__tls_get_addr' \
    "$candidate_relocations" "$candidate_symbols" "$candidate_disassembly"; then
    fail "candidate relocations retain a dynamic TLS model"
fi
if grep -Eq 'crabc_core|crabc_allocator|sha_crypt' \
    "$candidate_symbols" "$candidate_disassembly"; then
    fail "candidate selects an unowned runtime dependency"
fi
objdump -d --disassemble=__errno_location "$candidate" >"$errno_disassembly"
grep -Eq '%fs:0x0|%fs:-' "$errno_disassembly" \
    || fail "candidate errno does not use direct fs initial TLS"

# The C fixture differentially proves identity, group/session, and mask
# behavior. These named emitted-code gates additionally pin every selected
# Linux syscall word instead of inferring the boundary from a successful run.
assert_named_syscall getpid 0x27
assert_named_syscall getppid 0x6e
assert_named_syscall getuid 0x66
assert_named_syscall getgid 0x68
assert_named_syscall geteuid 0x6b
assert_named_syscall getegid 0x6c
assert_named_syscall umask 0x5f a1=arg:rdi
assert_named_syscall setsid 0x70
assert_named_syscall setpgid 0x6d a1=arg:rdi,a2=arg:rsi
assert_named_syscall getpgid 0x79 a1=arg:rdi
assert_named_syscall getsid 0x7c a1=arg:rdi
assert_named_syscall getpgrp 0x79 a1=0
# The legacy alias is setpgid(0, 0).
assert_named_syscall setpgrp 0x6d a1=0,a2=0

if "$candidate" >"$report_dir/crabc.stdout" 2>"$report_dir/crabc.stderr"; then
    printf '0\n' >"$report_dir/crabc.exit"
else
    result=$?
    printf '%s\n' "$result" >"$report_dir/crabc.exit"
    fail "crabc fixture failed with status $result; raw output: $report_dir"
fi
cmp -s "$report_dir/musl.stdout" "$report_dir/crabc.stdout" ||
    fail "pinned-musl and crabc fixture stdout differs; raw output: $report_dir"
cmp -s "$report_dir/musl.stderr" "$report_dir/crabc.stderr" ||
    fail "pinned-musl and crabc fixture stderr differs; raw output: $report_dir"
cp "$reference" "$report_dir/musl.elf"
cp "$candidate" "$report_dir/crabc.elf"
cp "$archive.source-runtime.json" "$report_dir/source-runtime.json"
(
    cd "$report_dir"
    sha256sum musl.elf crabc.elf musl.stdout crabc.stdout \
        musl.stderr crabc.stderr musl.exit crabc.exit source-runtime.json \
        >physical.sha256
)

printf 'x86 static crabc-libc process context: PASS (raw evidence: %s)\n' "$report_dir"
