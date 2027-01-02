#!/usr/bin/env bash
# Native Linux/x86-64 selected static crabc-libc integer-parsing evidence.
#
# The project-header C fixture first executes against pinned musl, then as a
# true -nostdlib static candidate linked only through the selected archive.
# It selects exactly strtol/strtoul/strtoll/strtoull/strtoimax/strtoumax plus
# atoi/atol/atoll. Musl's six historical `__strto*_internal` spellings are
# weak, same-address aliases of those selected public entries; they add no
# parser body. Floating, wide, locale-specific, allocation, stdio, random,
# and other internal conversions remain outside this artifact.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/source_runtime_libc.sh"

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
readonly STATIC_C_ABI_EXPORTS="$ROOT_DIR/compat/x86_64/static_c_abi_exports.txt"
readonly INITIAL_TLS_BYTES=4096
readonly INITIAL_TLS_ALIGNMENT=64

fail() { printf 'ERROR: x86 static libc integer parsing: %s\n' "$*" >&2; exit 1; }
require_tool() { command -v "$1" >/dev/null 2>&1 || fail "requires $1"; }

assert_selected_c_abi_surface() {
    local archive_path="$1" symbols_path="$2" expected_path="$3"
    local members_path="$work_dir/selected-c-abi-members"; local -a members
    mapfile -t members < <(ar t "$archive_path" | grep -E '^c\..+\.rcgu\.o$')
    [ "${#members[@]}" -gt 0 ] || fail "archive has no crabc-libc object members"
    mkdir "$members_path"
    ( cd "$members_path"; ar x "$archive_path" "${members[@]}"; \
      nm -g --defined-only --format=posix "${members[@]}" ) |
        awk '$2 ~ /^[TWDVBR]$/ && $1 !~ /^(_R|_ZN|DW\.ref\.|anon\.)/ && $1 != "crabc_x86_64_signal_restorer" && $1 != "__crabc_x86_pthread_clone" { print $1 }' |
        sort -u >"$symbols_path"
    [ -f "$STATIC_C_ABI_EXPORTS" ] || fail "missing static C ABI export contract"
    grep -Ev '^(#|$)' "$STATIC_C_ABI_EXPORTS" | LC_ALL=C sort -u >"$expected_path"
    if ! cmp -s "$expected_path" "$symbols_path"; then
        diff -u "$expected_path" "$symbols_path" >&2 || true
        fail "selected static C ABI export surface drifted"
    fi
}

assert_fixture_tls_capacity() {
    local tls_filesz tls_memsz tls_alignment

    read -r tls_filesz tls_memsz tls_alignment < <(
        awk '$1 == "TLS" { print $5, $6, $NF; exit }' "$headers"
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

[ "$(uname -s)" = Linux ] || fail "requires native Linux"
case "$(uname -m)" in x86_64|amd64) ;; *) fail "requires native x86-64" ;; esac
for tool in ar awk cargo cmp diff grep nm objdump readelf rustup sha256sum sort; do require_tool "$tool"; done
[ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"
bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_integer_parse_header_abi.sh" >/dev/null

mkdir -p "$ROOT_DIR/.work/x86_64/tmp"
work_dir="$(mktemp -d "$ROOT_DIR/.work/x86_64/tmp/libc-integer-parse.XXXXXX")"
trap 'rm -rf -- "$work_dir"' EXIT
target_dir="$work_dir/cargo-target"; archive="$target_dir/x86_64-unknown-linux-musl/debug/libc.a"
reference="$work_dir/musl-integer-parse-reference"; candidate="$work_dir/crabc-static-integer-parse-candidate"
trace="$work_dir/header-trace"; archive_symbols="$work_dir/archive-symbols"
selected_symbols="$work_dir/selected-c-abi-symbols"; expected_symbols="$work_dir/expected-c-abi-symbols"
symbols="$work_dir/candidate-symbols"; headers="$work_dir/candidate-program-headers"
dynamic="$work_dir/candidate-dynamic"; relocs="$work_dir/candidate-relocations"; disassembly="$work_dir/candidate-disassembly"
errno_disassembly="$work_dir/errno-disassembly"
reference_records="$work_dir/musl.records"; candidate_records="$work_dir/crabc.records"

cd "$ROOT_DIR"
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -I"$ROOT_DIR/include" -E -H \
    compat/x86_64/libc_integer_parse_probe.c >/dev/null 2>"$trace"
for header in errno.h inttypes.h stdint.h limits.h stddef.h stdlib.h features.h bits/alltypes.h; do
    grep -Fq "$ROOT_DIR/include/$header" "$trace" || fail "fixture did not use project $header"
done
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -fno-builtin -fno-stack-protector \
    -I"$ROOT_DIR/include" compat/x86_64/libc_integer_parse_probe.c -o "$reference"
"$reference" >"$reference_records" || fail "pinned-musl integer parsing fixture failed"

build_source_runtime_libc "$target_dir/x86_64-unknown-linux-musl/debug/libc.a"
[ -f "$archive" ] || fail "cargo did not emit the x86 static libc archive"
nm -A --defined-only "$archive" >"$archive_symbols"
assert_selected_c_abi_surface "$archive" "$selected_symbols" "$expected_symbols"
for symbol in atoi atol atoll strtol strtoul strtoll strtoull strtoimax strtoumax; do
    grep -Eq "[[:space:]][TW][[:space:]]${symbol}$" "$archive_symbols" ||
        fail "archive does not define ${symbol}"
done
for alias in __strtol_internal __strtoul_internal __strtoll_internal \
    __strtoull_internal __strtoimax_internal __strtoumax_internal; do
    grep -Eq "[[:space:]]W[[:space:]]${alias}$" "$archive_symbols" ||
        fail "archive does not weakly define ${alias}"
    if grep -Eq "[[:space:]]T[[:space:]]${alias}$" "$archive_symbols"; then
        fail "archive uses a ${alias} wrapper instead of musl's weak alias"
    fi
done
for unselected in strtol_l strtoul_l strtoll_l strtoull_l \
    malloc calloc realloc free rand; do
    if grep -Eq "[[:space:]][TW][[:space:]]${unselected}$" "$archive_symbols"; then
        fail "archive accidentally exports unselected ${unselected}"
    fi
done
readelf --relocs --wide "$archive" >"$work_dir/archive-relocations"
grep -Eq 'R_X86_64_TPOFF(32|64)?' "$work_dir/archive-relocations" ||
    fail "archive errno lacks an initial-TLS TPOFF relocation"
if grep -Eq 'TLSGD|TLSLD|TLSDESC|GOTTPOFF|DTPMOD(64)?|__tls_get_addr|crabc_core|crabc_allocator|sha_crypt' \
    "$work_dir/archive-relocations"; then
    fail "archive selects dynamic TLS or an unowned runtime dependency"
fi

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -DCRABC_INTEGER_PARSE_FREESTANDING \
    -I"$ROOT_DIR/include" -nostdlib -static -fno-pie -no-pie -ffreestanding \
    -fno-builtin -fno-stack-protector -Wl,-e,_start -Wl,--no-undefined \
    compat/x86_64/libc_integer_parse_probe.c \
    compat/x86_64/libc_integer_parse_start.S "$archive" -o "$candidate"
linked_symbols "$candidate" >"$symbols"
readelf --program-headers --wide "$candidate" >"$headers"
readelf --dynamic --wide "$candidate" >"$dynamic" || true
readelf --relocs --wide "$candidate" >"$relocs"
objdump -d "$candidate" >"$disassembly"
for symbol in __errno_location atoi atol atoll strtol strtoul strtoll strtoull strtoimax strtoumax; do
    grep -Eq "[[:space:]]${symbol}$" "$symbols" || fail "candidate lacks ${symbol}"
done
if awk '$7 == "UND" && NF >= 8 { print }' "$symbols" | grep . >/dev/null; then
    fail "candidate has unresolved symbols"
fi
if grep -Eq 'Requesting program interpreter|INTERP|NEEDED' "$headers" "$dynamic"; then
    fail "candidate is dynamic"
fi
grep -Eq '[[:space:]]TLS[[:space:]]' "$headers" || fail "candidate lacks the selected errno TLS segment"
assert_fixture_tls_capacity
if grep -Eq 'TLSGD|TLSLD|TLSDESC|GOTTPOFF|DTPMOD(64)?|DTPOFF(32|64)?|__tls_get_addr' \
    "$relocs" "$symbols" "$disassembly"; then
    fail "candidate relocations retain a dynamic TLS model"
fi
objdump -d --disassemble=__errno_location "$candidate" >"$errno_disassembly"
grep -Eq '%fs:0x0|%fs:-' "$errno_disassembly" ||
    fail "candidate errno does not use direct fs initial TLS"
if grep -Eq 'crabc_core|crabc_allocator|sha_crypt' "$symbols" "$disassembly"; then
    fail "candidate selects an unowned runtime dependency"
fi
"$candidate" >"$candidate_records" || fail "freestanding integer parsing fixture failed"
[ -s "$reference_records" ] || fail "pinned-musl fixture emitted no differential record"
if ! cmp -s "$reference_records" "$candidate_records"; then
    diff -u "$reference_records" "$candidate_records" >&2 || true
    fail "pinned-musl and freestanding integer parsing records differ"
fi
grep -Eq '^integer-parse-differential-fnv1a64=[0-9a-f]{16}$' "$candidate_records" ||
    fail "candidate lacks the guarded integer parsing record"

mkdir -p "$ROOT_DIR/.work/x86_64/reports"
report_dir="$(mktemp -d "$ROOT_DIR/.work/x86_64/reports/libc-integer-parse.XXXXXX")"
chmod 755 "$report_dir"
cp "$reference" "$report_dir/musl-reference.elf"
cp "$candidate" "$report_dir/crabc-candidate.elf"
cp "$reference_records" "$report_dir/musl.records"
cp "$candidate_records" "$report_dir/crabc.records"
cp "$headers" "$report_dir/crabc-program-headers.txt"
cp "$selected_symbols" "$report_dir/selected-c-abi-symbols.txt"
cp "$ROOT_DIR/compat/x86_64/libc_integer_parse_probe.c" "$report_dir/libc_integer_parse_probe.c"
cp "$ROOT_DIR/compat/x86_64/libc_integer_parse_start.S" "$report_dir/libc_integer_parse_start.S"
cp "$ROOT_DIR/compat/x86_64/run_libc_integer_parse.sh" "$report_dir/run_libc_integer_parse.sh"
(
    cd "$report_dir"
    sha256sum musl-reference.elf crabc-candidate.elf musl.records crabc.records \
        crabc-program-headers.txt selected-c-abi-symbols.txt \
        libc_integer_parse_probe.c libc_integer_parse_start.S \
        run_libc_integer_parse.sh >sha256sums.txt
)
cat "$candidate_records"
printf 'integer parsing physical receipt: %s\n' "$report_dir"
printf 'x86 static libc integer parsing: PASS\n'
