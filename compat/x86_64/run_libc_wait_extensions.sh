#!/usr/bin/env bash
# Native Linux/x86-64 private static crabc-libc wait3/wait4 evidence.
#
# The same GNU project-header C fixture runs against pinned musl 1.2.6 and a
# true `-nostdlib -static` candidate. Raw child/pipe/exit operations belong to
# the fixture only; the selected C ABI surface remains exactly wait3/wait4.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/source_runtime_libc.sh"

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
readonly STATIC_C_ABI_EXPORTS="$ROOT_DIR/compat/x86_64/static_c_abi_exports.txt"

fail() {
    printf 'ERROR: x86 static libc wait extensions: %s\n' "$*" >&2
    exit 1
}

require_tool() {
    command -v "$1" >/dev/null 2>&1 || fail "requires $1"
}

assert_selected_c_abi_surface() {
    local archive_path="$1" symbols_path="$2" expected_path="$3"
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

assert_named_syscall() {
    local symbol="$1" syscall_word="$2"
    local disassembly="$work_dir/${symbol}-disassembly"

    objdump -d --disassemble="$symbol" "$candidate" >"$disassembly"
    grep -Eq "\\\$0x${syscall_word}" "$disassembly" ||
        fail "${symbol} lacks Linux wait4 syscall ${syscall_word}"
    grep -Eq '[[:space:]]syscall([[:space:]]|$)' "$disassembly" ||
        fail "${symbol} lacks its Linux syscall instruction"
}

[ "$(uname -s)" = Linux ] || fail "requires native Linux"
case "$(uname -m)" in x86_64|amd64) ;; *) fail "requires native x86-64" ;; esac
for tool in ar cargo cmp diff grep nm objdump readelf rustup sha256sum sort; do
    require_tool "$tool"
done
[ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"
bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_wait_extensions_header_abi.sh" >/dev/null

mkdir -p "$ROOT_DIR/.work/x86_64/reports"
work_dir="$(mktemp -d "$ROOT_DIR/.work/x86_64/reports/libc-wait-extensions.XXXXXX")"
chmod a+rx "$work_dir"
target_dir="$work_dir/cargo-target"
archive="$target_dir/x86_64-unknown-linux-musl/debug/libc.a"
reference="$work_dir/musl-wait-extensions-reference"
candidate="$work_dir/crabc-static-wait-extensions-candidate"
header_trace="$work_dir/header-trace"
archive_symbols="$work_dir/archive-symbols"
selected_symbols="$work_dir/selected-c-abi-symbols"
expected_symbols="$work_dir/expected-c-abi-symbols"
symbols="$work_dir/candidate-symbols"
headers="$work_dir/candidate-program-headers"
dynamic="$work_dir/candidate-dynamic"
relocations="$work_dir/candidate-relocations"
disassembly="$work_dir/candidate-disassembly"
errno_disassembly="$work_dir/errno-disassembly"

cd "$ROOT_DIR"
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -I "$ROOT_DIR/include" -E -H \
    compat/x86_64/libc_wait_extensions_probe.c >/dev/null 2>"$header_trace"
for header in errno.h sys/resource.h sys/time.h sys/syscall.h sys/types.h \
    sys/wait.h bits/syscall.h features.h; do
    grep -Fq "$ROOT_DIR/include/$header" "$header_trace" ||
        fail "fixture did not use the project <$header>"
done
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -fno-builtin -fno-stack-protector \
    -I "$ROOT_DIR/include" compat/x86_64/libc_wait_extensions_probe.c \
    -o "$reference"
if "$reference" >"$work_dir/musl.stdout" 2>"$work_dir/musl.stderr"; then
    reference_status=0
else
    reference_status=$?
fi
printf '%s\n' "$reference_status" >"$work_dir/musl.status"
[ "$reference_status" -eq 0 ] ||
    fail "pinned-musl wait-extension fixture failed (evidence $work_dir)"

build_source_runtime_libc "$target_dir/x86_64-unknown-linux-musl/debug/libc.a"
[ -f "$archive" ] || fail "cargo did not emit the x86 static libc archive"
nm -A --defined-only "$archive" >"$archive_symbols"
assert_selected_c_abi_surface "$archive" "$selected_symbols" "$expected_symbols"
for symbol in wait3 wait4; do
    grep -Eq "[[:space:]][TW][[:space:]]${symbol}$" "$archive_symbols" ||
        fail "archive does not define ${symbol}"
done
if grep -Eq 'crabc_core|crabc_allocator|sha_crypt' "$archive_symbols"; then
    fail "archive selects an unowned runtime dependency"
fi

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE \
    -DCRABC_WAIT_EXTENSIONS_FREESTANDING -I "$ROOT_DIR/include" \
    -nostdlib -static -fno-pie -no-pie -ffreestanding -fno-builtin \
    -fno-stack-protector -Wl,-e,_start -Wl,--no-undefined \
    compat/x86_64/libc_wait_extensions_probe.c \
    compat/x86_64/libc_wait_extensions_start.S "$archive" -o "$candidate"
linked_symbols "$candidate" >"$symbols"
readelf --program-headers --wide "$candidate" >"$headers"
readelf --dynamic --wide "$candidate" >"$dynamic" || true
readelf --relocs --wide "$candidate" >"$relocations"
objdump -d "$candidate" >"$disassembly"
for symbol in __errno_location wait3 wait4; do
    grep -Eq "[[:space:]]${symbol}$" "$symbols" ||
        fail "candidate lacks ${symbol}"
done
if awk '$7 == "UND" && NF >= 8 { print }' "$symbols" | grep . >/dev/null; then
    fail "candidate retains an unresolved symbol"
fi
if grep -Eq 'Requesting program interpreter|INTERP|NEEDED' "$headers" "$dynamic"; then
    fail "candidate is dynamic"
fi
grep -Eq '[[:space:]]TLS[[:space:]]' "$headers" ||
    fail "candidate lacks the selected errno TLS segment"
if grep -Eq 'TLSGD|TLSLD|TLSDESC|GOTTPOFF|DTPMOD(64)?|DTPOFF(32|64)?|__tls_get_addr' \
    "$relocations" "$symbols" "$disassembly"; then
    fail "candidate retains a dynamic TLS model"
fi
if grep -Eq 'crabc_core|crabc_allocator|sha_crypt' "$symbols" "$disassembly"; then
    fail "candidate selects an unowned runtime dependency"
fi
objdump -d --disassemble=__errno_location "$candidate" >"$errno_disassembly"
grep -Eq '%fs:0x0|%fs:-' "$errno_disassembly" ||
    fail "candidate errno does not use direct fs initial TLS"

# wait4=61 (0x3d) takes rusage in Linux/x86-64 r10. wait3 may retain musl's
# source-level delegation as a call or inline it, but in either case it must
# reach the same wait4 syscall path.
assert_named_syscall wait4 3d
wait4_disassembly="$work_dir/wait4-disassembly"
objdump -d --disassemble=wait4 "$candidate" >"$wait4_disassembly"
grep -Fq '%r10' "$wait4_disassembly" ||
    fail "wait4 lacks the x86 r10 rusage argument path"
wait3_disassembly="$work_dir/wait3-disassembly"
objdump -d --disassemble=wait3 "$candidate" >"$wait3_disassembly"
if ! grep -Eq '<wait4>|\$0x3d' "$wait3_disassembly"; then
    fail "wait3 does not reach the wait4 delegation path"
fi

if "$candidate" >"$work_dir/crabc.stdout" 2>"$work_dir/crabc.stderr"; then
    candidate_status=0
else
    candidate_status=$?
fi
printf '%s\n' "$candidate_status" >"$work_dir/crabc.status"
sha256sum "$reference" "$candidate" "$work_dir/musl.stdout" \
    "$work_dir/crabc.stdout" "$work_dir/musl.stderr" "$work_dir/crabc.stderr" \
    >"$work_dir/sha256sum.txt"
[ "$candidate_status" -eq "$reference_status" ] ||
    fail "wait-extension status differs from pinned musl (evidence $work_dir)"
cmp "$work_dir/musl.stdout" "$work_dir/crabc.stdout" ||
    fail "wait-extension stdout differs from pinned musl (evidence $work_dir)"
cmp "$work_dir/musl.stderr" "$work_dir/crabc.stderr" ||
    fail "wait-extension stderr differs from pinned musl (evidence $work_dir)"
printf 'x86 static crabc-libc wait extensions: PASS (evidence %s)\n' "$work_dir"
