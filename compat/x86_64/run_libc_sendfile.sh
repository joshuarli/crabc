#!/usr/bin/env bash
# Native Linux/x86-64 selected static crabc-libc sendfile differential.
# The same project-header fixture runs under pinned musl and in a freestanding
# executable linked with the selected crabc archive. Retained records bind
# observable regular-file transfers and errors to both physical executables.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/source_runtime_libc.sh"
readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
readonly STATIC_C_ABI_EXPORTS="$ROOT_DIR/compat/x86_64/static_c_abi_exports.txt"
readonly INITIAL_TLS_BYTES=4096
readonly INITIAL_TLS_ALIGNMENT=64
fail() { printf 'ERROR: x86 static libc sendfile: %s\n' "$*" >&2; exit 1; }
require_tool() { command -v "$1" >/dev/null 2>&1 || fail "requires $1"; }
require_native_linux_x86_64() {
    [ "$(uname -s)" = Linux ] || fail "requires native Linux"
    case "$(uname -m)" in x86_64|amd64) ;; *) fail "refuses emulation" ;; esac
}
assert_selected_c_abi_surface() {
    local archive_path="$1" symbols_path="$2" expected_path="$3"
    local members_path="$work_dir/selected-c-abi-members"; local -a members
    mapfile -t members < <(ar t "$archive_path" | grep -E '^c\..+\.rcgu\.o$')
    [ "${#members[@]}" -gt 0 ] || fail "archive has no crabc-libc object members"
    mkdir "$members_path"
    (cd "$members_path"; ar x "$archive_path" "${members[@]}"; nm -g --defined-only --format=posix "${members[@]}") |
        awk '$2 ~ /^[TWDVBR]$/ && $1 !~ /^(_R|_ZN|DW\.ref\.|anon\.)/ && $1 != "crabc_x86_64_signal_restorer" && $1 != "__crabc_x86_pthread_clone" {print $1}' |
        sort -u >"$symbols_path"
    [ -f "$STATIC_C_ABI_EXPORTS" ] || fail "missing static_c_abi_exports.txt"
    grep -Ev '^(#|$)' "$STATIC_C_ABI_EXPORTS" | LC_ALL=C sort -u >"$expected_path"
    cmp -s "$expected_path" "$symbols_path" || { diff -u "$expected_path" "$symbols_path" >&2 || true; fail "C ABI export closure drifted"; }
}
assert_fixture_tls_capacity() {
    local filesz memsz alignment
    read -r filesz memsz alignment < <(awk '$1 == "TLS" {print $5,$6,$NF; exit}' "$candidate_program_headers")
    [ -n "${filesz:-}" ] || fail "candidate lacks parsable PT_TLS"
    (( filesz == 0 && memsz > 0 && memsz <= INITIAL_TLS_BYTES )) || fail "PT_TLS exceeds fixture scratch"
    (( alignment > 0 && alignment <= INITIAL_TLS_ALIGNMENT && INITIAL_TLS_ALIGNMENT % alignment == 0 )) || fail "PT_TLS alignment incompatible"
}
assert_sendfile_syscall_path() {
    objdump -d --disassemble=sendfile "$candidate" >"$work_dir/disassembly"
    grep -Eq '\$0x28,%(e|r)ax' "$work_dir/disassembly" || fail "sendfile lacks Linux syscall 40"
    grep -Eq '[[:space:]]syscall([[:space:]]|$)' "$work_dir/disassembly" || fail "sendfile lacks syscall"
}
require_native_linux_x86_64
for tool in ar awk cargo cat chmod cmp cp diff grep mapfile mkdir nm objdump readelf rustup sha256sum sort wc; do require_tool "$tool"; done
[ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"
bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_sendfile_header_abi.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_x86_sendfile_reference.sh" >/dev/null
mkdir -p "$ROOT_DIR/.work/x86_64/tmp" "$ROOT_DIR/.work/x86_64/reports"
work_dir="$(mktemp -d "$ROOT_DIR/.work/x86_64/tmp/libc-sendfile.XXXXXX")"; trap 'rm -rf -- "$work_dir"' EXIT
cargo_target="$work_dir/cargo-target"; archive="$cargo_target/x86_64-unknown-linux-musl/debug/libc.a"
candidate="$work_dir/crabc-static-sendfile-candidate"; header_trace="$work_dir/header-trace"
reference="$work_dir/musl-sendfile-reference"
reference_records="$work_dir/musl.records"; candidate_records="$work_dir/crabc.records"
archive_symbols="$work_dir/archive-symbols"; archive_relocations="$work_dir/archive-relocations"
selected_symbols="$work_dir/selected-c-abi-symbols"; expected_symbols="$work_dir/expected-c-abi-symbols"
candidate_symbols="$work_dir/candidate-symbols"; candidate_program_headers="$work_dir/candidate-program-headers"
candidate_dynamic="$work_dir/candidate-dynamic"; candidate_relocations="$work_dir/candidate-relocations"
cd "$ROOT_DIR"
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -I"$ROOT_DIR/include" -E -H \
    compat/x86_64/libc_sendfile_probe.c >/dev/null 2>"$header_trace"
for header in errno.h fcntl.h sys/sendfile.h sys/syscall.h sys/types.h unistd.h; do grep -Fq "$ROOT_DIR/include/$header" "$header_trace" || fail "fixture did not use project $header"; done
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -fno-builtin -fno-stack-protector \
    -I"$ROOT_DIR/include" compat/x86_64/libc_sendfile_probe.c \
    -o "$reference"
"$reference" >"$reference_records" || fail "pinned-musl sendfile fixture failed"
build_source_runtime_libc "$cargo_target/x86_64-unknown-linux-musl/debug/libc.a"
[ -f "$archive" ] || fail "cargo did not emit libc.a"
nm -A --defined-only "$archive" >"$archive_symbols"; assert_selected_c_abi_surface "$archive" "$selected_symbols" "$expected_symbols"
grep -Eq '[[:space:]][TW][[:space:]]sendfile$' "$archive_symbols" || fail "archive lacks sendfile"
readelf --relocs --wide "$archive" >"$archive_relocations"
grep -Eq 'R_X86_64_TPOFF(32|64)?' "$archive_relocations" || fail "archive lacks initial TLS relocation"
if grep -Eq 'TLSGD|TLSLD|TLSDESC|GOTTPOFF|DTPMOD(64)?|__tls_get_addr|crabc_core|crabc_allocator|sha_crypt' "$archive_relocations"; then fail "archive selects dynamic TLS or unowned dependency"; fi
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -DCRABC_SENDFILE_FREESTANDING \
    -I"$ROOT_DIR/include" -nostdlib -static -fno-pie -no-pie \
    -ffreestanding -fno-builtin -fno-stack-protector -Wl,-e,_start \
    -Wl,--no-undefined compat/x86_64/libc_sendfile_probe.c \
    compat/x86_64/libc_sendfile_start.S "$archive" -o "$candidate"
linked_symbols "$candidate" >"$candidate_symbols"; readelf --program-headers --wide "$candidate" >"$candidate_program_headers"; readelf --dynamic --wide "$candidate" >"$candidate_dynamic" || true; readelf --relocs --wide "$candidate" >"$candidate_relocations"
for symbol in __errno_location sendfile; do grep -Eq "[[:space:]]$symbol$" "$candidate_symbols" || fail "candidate lacks $symbol"; done
for unrelated in fcntl open openat close dup dup2 dup3 read write pipe pipe2 splice copy_file_range; do grep -Eq "[[:space:]]$unrelated$" "$candidate_symbols" && fail "candidate unexpectedly pulls $unrelated"; done
unresolved_symbols="$(awk '$7 == "UND" && NF >= 8 {print}' "$candidate_symbols")"; [ -z "$unresolved_symbols" ] || fail "candidate retains unresolved symbols"
if grep -Eq 'Requesting program interpreter|INTERP' "$candidate_program_headers" || grep -Eq 'NEEDED' "$candidate_dynamic"; then fail "candidate selected dynamic runtime"; fi
if grep -Eq 'TLSGD|TLSLD|TLSDESC|GOTTPOFF|DTPMOD(64)?|DTPOFF(32|64)?|__tls_get_addr' "$candidate_relocations" "$candidate_symbols"; then fail "candidate retains dynamic TLS"; fi
if grep -Eq 'crabc_core|crabc_allocator|sha_crypt' "$candidate_symbols"; then fail "candidate selects unowned dependency"; fi
grep -Eq '[[:space:]]TLS[[:space:]]' "$candidate_program_headers" || fail "candidate lacks TLS"; assert_fixture_tls_capacity; assert_sendfile_syscall_path
"$candidate" >"$candidate_records" || fail "freestanding sendfile fixture failed"
[ -s "$reference_records" ] || fail "pinned-musl fixture emitted no case records"
if ! cmp -s "$reference_records" "$candidate_records"; then
    diff -u "$reference_records" "$candidate_records" >&2 || true
    fail "pinned-musl and freestanding sendfile records differ"
fi
report_dir="$(mktemp -d "$ROOT_DIR/.work/x86_64/reports/libc-sendfile.XXXXXX")"
chmod 755 "$report_dir"
cp "$reference" "$report_dir/musl-reference.elf"
cp "$candidate" "$report_dir/crabc-candidate.elf"
cp "$reference_records" "$report_dir/musl.records"
cp "$candidate_records" "$report_dir/crabc.records"
cp "$candidate_program_headers" "$report_dir/crabc-program-headers.txt"
cp "$selected_symbols" "$report_dir/selected-c-abi-symbols.txt"
cp "$ROOT_DIR/compat/x86_64/libc_sendfile_probe.c" "$report_dir/libc_sendfile_probe.c"
cp "$ROOT_DIR/compat/x86_64/libc_sendfile_start.S" "$report_dir/libc_sendfile_start.S"
cp "$ROOT_DIR/compat/x86_64/run_libc_sendfile.sh" "$report_dir/run_libc_sendfile.sh"
(
    cd "$report_dir"
    sha256sum musl-reference.elf crabc-candidate.elf musl.records crabc.records \
        crabc-program-headers.txt selected-c-abi-symbols.txt \
        libc_sendfile_probe.c libc_sendfile_start.S run_libc_sendfile.sh >sha256sums.txt
)
cat "$candidate_records"
printf 'sendfile physical receipt: %s\n' "$report_dir"
printf 'x86 static crabc-libc sendfile: PASS\n'
