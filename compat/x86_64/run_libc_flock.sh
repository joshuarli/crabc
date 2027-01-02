#!/usr/bin/env bash
# Native Linux/x86-64 selected static crabc-libc flock evidence.
#
# The same project-header C fixture first runs through pinned musl, then as a
# true -nostdlib -static candidate linked solely through the selected crabc
# archive. The ordered records compare shared/exclusive compatibility,
# distinct opens, duplicate release, fork-inherited ownership after parent
# close, stale errno on success, and EINVAL/EBADF. Fixture setup uses raw Linux
# syscalls, so no unrelated C lifecycle API is pulled in. This is not fcntl
# record locking, lockf, generic C, CRT, pthread/TLS lifecycle, loader,
# sysroot, or public x86 support.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/source_runtime_libc.sh"

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
readonly STATIC_C_ABI_EXPORTS="$ROOT_DIR/compat/x86_64/static_c_abi_exports.txt"
readonly INITIAL_TLS_BYTES=4096
readonly INITIAL_TLS_ALIGNMENT=64

fail() {
    printf 'ERROR: x86 static libc flock: %s\n' "$*" >&2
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

assert_flock_syscall_path() {
    local disassembly="$work_dir/flock-disassembly"

    objdump -d --disassemble=flock "$candidate" >"$disassembly"
    grep -Eq '\$0x49,%(e|r)ax' "$disassembly" ||
        fail "flock lacks Linux syscall 73"
    grep -Eq '[[:space:]]syscall([[:space:]]|$)' "$disassembly" ||
        fail "flock lacks its Linux syscall"
}

require_native_linux_x86_64
for tool in ar awk cargo cat chmod cmp cp diff grep mapfile mkdir mktemp nm objdump readelf rustup sha256sum sort wc; do
    require_tool "$tool"
done
[ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"

bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_flock_header_abi.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_x86_flock_reference.sh" >/dev/null

mkdir -p "$ROOT_DIR/.work/tmp"
work_dir="$(mktemp -d "$ROOT_DIR/.work/tmp/libc-flock.XXXXXX")"
trap 'rm -rf -- "$work_dir"' EXIT
cargo_target="$work_dir/cargo-target"
reference="$work_dir/musl-flock-reference"
candidate="$work_dir/crabc-static-flock-candidate"
reference_records="$work_dir/musl-records"
candidate_records="$work_dir/candidate-records"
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
    compat/x86_64/libc_flock_probe.c >/dev/null 2>"$header_trace"
for header in errno.h fcntl.h sys/file.h sys/syscall.h sys/types.h; do
    grep -Fq "$ROOT_DIR/include/$header" "$header_trace" ||
        fail "fixture did not use the project $header header"
done

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -fno-builtin -fno-stack-protector \
    -I"$ROOT_DIR/include" compat/x86_64/libc_flock_probe.c -o "$reference"
if "$reference" >"$reference_records"; then
    :
else
    status=$?
    fail "pinned-musl flock fixture exited ${status}"
fi

build_source_runtime_libc "$cargo_target/x86_64-unknown-linux-musl/debug/libc.a"
[ -f "$archive" ] || fail "cargo did not emit the x86 static libc archive"

nm -A --defined-only "$archive" >"$archive_symbols"
assert_selected_c_abi_surface "$archive" "$selected_c_abi_symbols" \
    "$expected_c_abi_symbols"
for symbol in __errno_location flock; do
    grep -Eq "[[:space:]][TW][[:space:]]${symbol}$" "$archive_symbols" ||
        fail "archive does not define ${symbol}"
done
for unselected in fcntl64 lockf lockf64 fchown preadv2 pwritev2 openat2 \
    close_range _Fork vfork \
    clone syscall malloc free calloc realloc; do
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

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -DCRABC_FLOCK_FREESTANDING \
    -I"$ROOT_DIR/include" -nostdlib -static -fno-pie -no-pie -ffreestanding \
    -fno-builtin -fno-stack-protector -Wl,-e,_start -Wl,--no-undefined \
    compat/x86_64/libc_flock_probe.c compat/x86_64/libc_flock_start.S \
    "$archive" -o "$candidate"

linked_symbols "$candidate" >"$candidate_symbols"
readelf --program-headers --wide "$candidate" >"$candidate_program_headers"
readelf --dynamic --wide "$candidate" >"$candidate_dynamic" || true
readelf --relocs --wide "$candidate" >"$candidate_relocations"
objdump -d "$candidate" >"$candidate_disassembly"
for symbol in __errno_location flock; do
    grep -Eq "[[:space:]]${symbol}$" "$candidate_symbols" ||
        fail "candidate does not define ${symbol}"
done
for unrelated in fcntl open openat close dup dup2 dup3 read write pipe pipe2 \
    lockf; do
    if grep -Eq "[[:space:]]${unrelated}$" "$candidate_symbols"; then
        fail "flock candidate unexpectedly pulls ${unrelated}"
    fi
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

assert_flock_syscall_path

if "$candidate" >"$candidate_records"; then
    :
else
    status=$?
    fail "freestanding flock fixture exited ${status}"
fi

[ -s "$reference_records" ] || fail "pinned-musl fixture emitted no case records"
if ! cmp -s "$reference_records" "$candidate_records"; then
    diff -u "$reference_records" "$candidate_records" >&2 || true
    fail "pinned-musl and freestanding flock cases differ"
fi

mkdir -p "$ROOT_DIR/.work/x86_64/reports"
report_dir="$(mktemp -d "$ROOT_DIR/.work/x86_64/reports/libc-flock.XXXXXX")"
chmod 755 "$report_dir"
cp "$reference" "$report_dir/musl-reference.elf"
cp "$candidate" "$report_dir/crabc-candidate.elf"
cp "$reference_records" "$report_dir/musl.records"
cp "$candidate_records" "$report_dir/crabc.records"
cp "$candidate_program_headers" "$report_dir/crabc-program-headers.txt"
cp "$selected_c_abi_symbols" "$report_dir/selected-c-abi-symbols.txt"
cp "$ROOT_DIR/compat/x86_64/libc_flock_probe.c" "$report_dir/libc_flock_probe.c"
cp "$ROOT_DIR/compat/x86_64/libc_flock_start.S" "$report_dir/libc_flock_start.S"
cp "$ROOT_DIR/compat/x86_64/run_libc_flock.sh" "$report_dir/run_libc_flock.sh"
(
    cd "$report_dir"
    sha256sum musl-reference.elf crabc-candidate.elf musl.records crabc.records \
        crabc-program-headers.txt selected-c-abi-symbols.txt \
        libc_flock_probe.c libc_flock_start.S run_libc_flock.sh >sha256sums.txt
)

cat "$reference_records"
printf 'flock physical receipt: %s\n' "$report_dir"
printf 'x86 static crabc-libc flock: PASS\n'
