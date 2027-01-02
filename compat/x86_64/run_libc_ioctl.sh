#!/usr/bin/env bash
# Native Linux/x86-64 selected static crabc-libc generic ioctl evidence.
#
# The Rust leaf uses `raw_syscall::SYS_IOCTL` (Linux ioctl=16). The same
# project-header C fixture first executes through pinned musl 1.2.6,
# then as a true -nostdlib -static candidate linked only with the selected
# crabc archive. It proves a generic Linux ioctl=16 forwarding boundary for
# FIONREAD/TIOCINQ pointer output, FIONBIO and TIOCSPTLCK pointer input,
# TIOCGPTPEER scalar flags, the exact no-vararg FIOCLEX/FIONCLEX descriptor
# requests, and errno translation. The two-word
# FIOCLEX/FIONCLEX paths force rdx=0 (the expected instruction shape is
# `xor %edx, %edx`) before syscall; every other admitted call has an explicit
# third C word. Other two-word forms remain outside this artifact. It does not
# select a device
# vocabulary, terminal/session behavior, socket options, cancellation, CRT,
# loader, sysroot, dynamic libc, or public x86 support.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/source_runtime_libc.sh"

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
readonly STATIC_C_ABI_EXPORTS="$ROOT_DIR/compat/x86_64/static_c_abi_exports.txt"
readonly INITIAL_TLS_BYTES=4096
readonly INITIAL_TLS_ALIGNMENT=64

fail() {
    printf 'ERROR: x86 static libc generic ioctl: %s\n' "$*" >&2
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

hash_report() {
    (
        cd "$report_dir"
        sha256sum ./*.elf ./*.stdout ./*.stderr ./*.status >sha256sums.txt
    )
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

assert_ioctl_no_argument_path() {
    local dispatcher="$work_dir/ioctl-disassembly"
    local helper
    local helper_disassembly="$work_dir/ioctl-no-argument-disassembly"

    objdump -d --disassemble=ioctl "$candidate" >"$dispatcher"
    grep -Eq '\$0x5451,%esi' "$dispatcher" ||
        fail "ioctl lacks FIOCLEX no-vararg dispatch"
    grep -Eq '\$0x5450,%esi' "$dispatcher" ||
        fail "ioctl lacks FIONCLEX no-vararg dispatch"
    grep -Fq 'ioctl_no_argument' "$dispatcher" ||
        fail "ioctl lacks its two-word helper tail path"
    if grep -Eq '[[:space:]]syscall([[:space:]]|$)' "$dispatcher"; then
        fail "ioctl dispatcher must not enter Linux before request dispatch"
    fi

    helper="$(helper_symbol ioctl_no_argument)"
    objdump -d --disassemble="$helper" "$candidate" >"$helper_disassembly"
    grep -Eq '\$0x10,%(e|r)ax' "$helper_disassembly" ||
        fail "FIOCLEX/FIONCLEX helper lacks Linux ioctl=16"
    grep -Eq 'xor[[:space:]].*%(e|r)dx|mov[[:space:]]+\$0x0,%(e|r)dx' \
        "$helper_disassembly" ||
        fail "FIOCLEX/FIONCLEX helper does not supply rdx=0"
    grep -Eq '[[:space:]]syscall([[:space:]]|$)' "$helper_disassembly" ||
        fail "FIOCLEX/FIONCLEX helper lacks its Linux syscall"
}

assert_ioctl_word_path() {
    local helper
    local helper_disassembly="$work_dir/ioctl-word-disassembly"

    helper="$(helper_symbol ioctl_word)"
    objdump -d --disassemble="$helper" "$candidate" >"$helper_disassembly"
    grep -Eq '\$0x10,%(e|r)ax' "$helper_disassembly" ||
        fail "three-word ioctl helper lacks Linux ioctl=16"
    grep -Eq '[[:space:]]syscall([[:space:]]|$)' "$helper_disassembly" ||
        fail "three-word ioctl helper lacks its Linux syscall"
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
for tool in ar awk cargo cat cmp cp diff grep mkdir nm objdump readelf rustup \
    sha256sum sort wc; do
    require_tool "$tool"
done
[ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"

bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_ioctl_header_abi.sh" >/dev/null

mkdir -p "$ROOT_DIR/.work/x86_64/tmp"
work_dir="$(mktemp -d "$ROOT_DIR/.work/x86_64/tmp/libc-ioctl.XXXXXX")"
trap 'rm -rf -- "$work_dir"' EXIT
report_dir="$ROOT_DIR/.work/x86_64/reports/libc-ioctl"
mkdir -p "$report_dir"
rm -f "$report_dir"/{musl-reference,crabc-candidate}.elf \
    "$report_dir"/{musl,crabc}.{stdout,stderr,status} \
    "$report_dir/sha256sums.txt"
cargo_target="$work_dir/cargo-target"
reference="$work_dir/musl-ioctl-reference"
candidate="$work_dir/crabc-static-ioctl-candidate"
archive="$cargo_target/x86_64-unknown-linux-musl/debug/libc.a"
header_trace="$work_dir/header-trace"
archive_symbols="$work_dir/archive-symbols"
archive_elf_symbols="$work_dir/archive-elf-symbols"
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
    compat/x86_64/libc_ioctl_probe.c >/dev/null 2>"$header_trace"
for header in errno.h fcntl.h sys/ioctl.h sys/syscall.h sys/types.h; do
    grep -Fq "$ROOT_DIR/include/$header" "$header_trace" ||
        fail "fixture did not use the project $header header"
done

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -fno-builtin -fno-stack-protector \
    -I"$ROOT_DIR/include" compat/x86_64/libc_ioctl_probe.c -o "$reference"
cp "$reference" "$report_dir/musl-reference.elf"
if "$reference" >"$report_dir/musl.stdout" 2>"$report_dir/musl.stderr"; then
    reference_status=0
else
    reference_status=$?
fi
printf '%s\n' "$reference_status" >"$report_dir/musl.status"
hash_report
[ "$reference_status" -eq 0 ] ||
    fail "pinned-musl ioctl fixture exited ${reference_status}; report: $report_dir"

build_source_runtime_libc "$cargo_target/x86_64-unknown-linux-musl/debug/libc.a"
[ -f "$archive" ] || fail "cargo did not emit the x86 static libc archive"

nm -A --defined-only "$archive" >"$archive_symbols"
readelf --symbols --wide "$archive" >"$archive_elf_symbols"
assert_selected_c_abi_surface "$archive" "$selected_c_abi_symbols" \
    "$expected_c_abi_symbols"
for symbol in __errno_location __crabc_x86_static_tls_bootstrap ioctl; do
    grep -Eq "[[:space:]][TW][[:space:]]${symbol}$" "$archive_symbols" ||
        fail "archive does not define ${symbol}"
done
grep -Eq 'GLOBAL +HIDDEN +.*__crabc_x86_static_tls_bootstrap$' \
    "$archive_elf_symbols" ||
    fail "Static Initial TLS v1 bootstrap is not hidden"
readelf --relocs --wide "$archive" >"$archive_relocations"
grep -Eq 'R_X86_64_TPOFF(32|64)?' "$archive_relocations" ||
    fail "archive errno lacks an initial-TLS TPOFF relocation"
if grep -Eq 'TLSGD|TLSLD|TLSDESC|GOTTPOFF|DTPMOD(64)?|__tls_get_addr|crabc_core|crabc_allocator|sha_crypt' \
    "$archive_relocations"; then
    fail "archive selects dynamic TLS or an unowned runtime dependency"
fi

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -DCRABC_IOCTL_FREESTANDING \
    -I"$ROOT_DIR/include" -nostdlib -static -fno-pie -no-pie -ffreestanding \
    -fno-builtin -fno-stack-protector -Wl,-e,_start -Wl,--no-undefined \
    compat/x86_64/libc_ioctl_probe.c compat/x86_64/libc_ioctl_start.S \
    "$archive" -o "$candidate"
cp "$candidate" "$report_dir/crabc-candidate.elf"
hash_report

linked_symbols "$candidate" "$archive" >"$candidate_symbols"
readelf --program-headers --wide "$candidate" >"$candidate_program_headers"
readelf --dynamic --wide "$candidate" >"$candidate_dynamic" || true
readelf --relocs --wide "$candidate" >"$candidate_relocations"
objdump -d "$candidate" >"$candidate_disassembly"
for symbol in __errno_location __crabc_x86_static_tls_bootstrap ioctl \
    crabc_x86_64_ioctl_probe; do
    grep -Eq "[[:space:]]${symbol}$" "$candidate_symbols" ||
        fail "candidate does not define ${symbol}"
done
grep -Eq 'GLOBAL +HIDDEN +.*__crabc_x86_static_tls_bootstrap$' "$candidate_symbols" ||
    fail "candidate bootstrap visibility drifted"
for unrelated in fcntl tcgetattr tcsetattr read write close pipe pipe2 \
    open openat socket connect; do
    if grep -Eq "[[:space:]][TW][[:space:]]${unrelated}$" "$candidate_symbols"; then
        fail "ioctl candidate unexpectedly pulls ${unrelated}"
    fi
done
unresolved_symbols="$(awk '$7 == "UND" && NF >= 8 { print }' "$candidate_symbols")"
if [ -n "$unresolved_symbols" ]; then
    printf '%s\n' "$unresolved_symbols" >&2
    fail "candidate retains an unresolved symbol"
fi
if grep -Eq 'Requesting program interpreter|INTERP' "$candidate_program_headers"; then
    fail "candidate selected a dynamic interpreter"
fi
if grep -Eq 'NEEDED|DT_NEEDED' "$candidate_dynamic"; then
    fail "candidate selected a DT_NEEDED dynamic dependency"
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

assert_ioctl_no_argument_path
assert_ioctl_word_path

if "$candidate" >"$report_dir/crabc.stdout" 2>"$report_dir/crabc.stderr"; then
    candidate_status=0
else
    candidate_status=$?
fi
printf '%s\n' "$candidate_status" >"$report_dir/crabc.status"
hash_report
[ "$candidate_status" -eq 0 ] ||
    fail "freestanding ioctl fixture exited ${candidate_status}; report: $report_dir"
cmp "$report_dir/musl.stdout" "$report_dir/crabc.stdout" ||
    fail "ioctl fixture standard output differs; report: $report_dir"
cmp "$report_dir/musl.stderr" "$report_dir/crabc.stderr" ||
    fail "ioctl fixture diagnostic output differs; report: $report_dir"

printf 'x86 static crabc-libc generic ioctl: PASS (%s)\n' "$report_dir"
