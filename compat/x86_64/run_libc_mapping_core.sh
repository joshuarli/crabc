#!/usr/bin/env bash
# Native Linux/x86-64 selected static crabc-libc mapping-core evidence.
#
# The same project-header C fixture first executes through pinned musl 1.2.6
# and then as a true -nostdlib -static candidate linked only through the
# selected crabc archive. It proves the coherent caller-owned mapping
# lifecycle: mmap/munmap, musl-rounded mprotect, madvise, musl's POSIX
# DONTNEED no-op/direct-positive-error convention, mincore residency, and
# shared file mapping readback after the original descriptor closes, regular
# file offset mapping, sync/readback, partial unmap, remap, close/reopen
# persistence, anonymous zero-fill, and byte-identical execution records
# retained with both ELFs in a physical receipt.
# It is deliberately not the complete <sys/mman.h> family, musl's process-wide
# __vm_wait contract, owned msync cancellation behavior, mremap, mlock*, shared
# memory, allocator, CRT, loader, sysroot, or public x86 support.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/source_runtime_libc.sh"

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
readonly STATIC_C_ABI_EXPORTS="$ROOT_DIR/compat/x86_64/static_c_abi_exports.txt"
readonly INITIAL_TLS_BYTES=4096
readonly INITIAL_TLS_ALIGNMENT=64

fail() {
    printf 'ERROR: x86 static libc mapping core: %s\n' "$*" >&2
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

assert_direct_raw_syscall_path() {
    local symbol="$1"
    local disassembly="$2"
    local helper
    local helper_disassembly
    local index=0
    local -a helpers

    mapfile -t helpers < <(
        awk '
            /(call|jmp).*<[^>]*raw_syscall[^>]*>/ {
                helper = $0
                sub(/^.*</, "", helper)
                sub(/>.*/, "", helper)
                if (!seen[helper]++) {
                    print helper
                }
            }
        ' "$disassembly"
    )
    for helper in "${helpers[@]}"; do
        helper_disassembly="$work_dir/${symbol}-raw-syscall-${index}-disassembly"
        objdump -d --disassemble="$helper" "$candidate" >"$helper_disassembly"
        grep -Eq '[[:space:]]syscall([[:space:]]|$)' "$helper_disassembly" ||
            fail "${symbol} direct raw-syscall helper lacks syscall instruction"
        index=$((index + 1))
    done
    if grep -Eq '[[:space:]]syscall([[:space:]]|$)' "$disassembly" ||
        [ "${#helpers[@]}" -gt 0 ]; then
        return
    fi
    fail "${symbol} lacks a direct raw-syscall helper edge"
}

assert_named_syscall() {
    local symbol="$1"
    local syscall_word="$2"
    local disassembly="$work_dir/${symbol}-disassembly"

    objdump -d --disassemble="$symbol" "$candidate" >"$disassembly"
    grep -Eq "\\\$0x${syscall_word}(,|[[:space:]]|\$)" "$disassembly" ||
        fail "${symbol} lacks Linux syscall ${syscall_word}"
    assert_direct_raw_syscall_path "$symbol" "$disassembly"
}

assert_fixture_tls_capacity() {
    local tls_filesz
    local tls_memsz
    local tls_alignment

    read -r tls_filesz tls_memsz tls_alignment < <(
        awk '$1 == "TLS" { print $5, $6, $NF; exit }' "$candidate_program_headers"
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
for tool in ar awk cargo chmod cmp cp diff grep mktemp nm objdump readelf rustup sha256sum sort; do
    require_tool "$tool"
done
[ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"

bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_mman_header_abi.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_x86_mapping_reference.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_x86_madvise_reference.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_x86_mincore_reference.sh" >/dev/null

mkdir -p "$ROOT_DIR/.work/x86_64/tmp" "$ROOT_DIR/.work/x86_64/reports"
work_dir="$(mktemp -d "$ROOT_DIR/.work/x86_64/tmp/libc-mapping-core.XXXXXX")"
trap 'rm -rf -- "$work_dir"' EXIT
report_dir="$(mktemp -d "$ROOT_DIR/.work/x86_64/reports/libc-mapping-core.XXXXXX")"
chmod 755 "$report_dir"
cargo_target="$work_dir/cargo-target"
archive="$cargo_target/x86_64-unknown-linux-musl/debug/libc.a"
reference="$work_dir/musl-mapping-core-reference"
candidate="$work_dir/crabc-static-mapping-core-candidate"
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
reference_records="$report_dir/musl.records"
candidate_records="$report_dir/crabc.records"

cd "$ROOT_DIR"
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -I"$ROOT_DIR/include" -E -H \
    compat/x86_64/libc_mapping_core_probe.c >/dev/null 2>"$header_trace"
for header in errno.h fcntl.h stdint.h features.h sys/mman.h sys/syscall.h bits/alltypes.h bits/mman.h \
    bits/syscall.h; do
    grep -Fq "$ROOT_DIR/include/$header" "$header_trace" ||
        fail "fixture did not use the project $header header"
done

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -fno-builtin -fno-stack-protector \
    -I"$ROOT_DIR/include" compat/x86_64/libc_mapping_core_probe.c -o "$reference"
if (cd "$work_dir" && "$reference" >"$reference_records"); then
    :
else
    status=$?
    fail "pinned-musl mapping-core fixture exited ${status}"
fi

build_source_runtime_libc "$cargo_target/x86_64-unknown-linux-musl/debug/libc.a"
[ -f "$archive" ] || fail "cargo did not emit x86 static libc archive"

nm -A --defined-only "$archive" >"$archive_symbols"
assert_selected_c_abi_surface "$archive" "$selected_c_abi_symbols" \
    "$expected_c_abi_symbols"
for symbol in __errno_location __madvise __mmap __mprotect __munmap madvise mincore mmap mprotect msync munmap posix_madvise; do
    grep -Eq "[[:space:]][TW][[:space:]]${symbol}$" "$archive_symbols" ||
        fail "archive does not define ${symbol}"
done
readelf --relocs --wide "$archive" >"$archive_relocations"
grep -Eq 'R_X86_64_TPOFF(32|64)?' "$archive_relocations" ||
    fail "archive errno lacks an initial-TLS TPOFF relocation"
if grep -Eq 'TLSGD|TLSLD|TLSDESC|GOTTPOFF|DTPMOD(64)?|__tls_get_addr|crabc_core|crabc_allocator|sha_crypt|__vm_wait' \
    "$archive_relocations"; then
    fail "archive selects dynamic TLS, unowned runtime state, or external VM wait"
fi

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -DCRABC_MAPPING_CORE_FREESTANDING \
    -I"$ROOT_DIR/include" -nostdlib -static -fno-pie -no-pie -ffreestanding \
    -fno-builtin -fno-stack-protector -Wl,-e,_start -Wl,--no-undefined \
    compat/x86_64/libc_mapping_core_probe.c \
    compat/x86_64/libc_mapping_core_start.S "$archive" -o "$candidate"

linked_symbols "$candidate" >"$candidate_symbols"
readelf --program-headers --wide "$candidate" >"$candidate_program_headers"
readelf --dynamic --wide "$candidate" >"$candidate_dynamic" || true
readelf --relocs --wide "$candidate" >"$candidate_relocations"
objdump -d "$candidate" >"$candidate_disassembly"
for symbol in __errno_location __madvise __mmap __mprotect __munmap madvise mincore mmap mprotect msync munmap posix_madvise; do
    grep -Eq "[[:space:]]${symbol}$" "$candidate_symbols" ||
        fail "candidate does not define ${symbol}"
done
for unrelated in mremap mlock mlock2 munlock mlockall munlockall \
    remap_file_pages shm_open shm_unlink memfd_create malloc free calloc realloc \
    pthread_create pthread_exit pthread_join; do
    if grep -Eq "[[:space:]]${unrelated}$" "$candidate_symbols"; then
        fail "mapping-core candidate unexpectedly pulls ${unrelated}"
    fi
done
unresolved_symbols="$(awk '$7 == "UND" && NF >= 8 { print }' "$candidate_symbols")"
if [ -n "$unresolved_symbols" ]; then
    printf '%s\n' "$unresolved_symbols" >&2
    fail "candidate retains an unresolved symbol"
fi
if grep -Eq 'Requesting program interpreter|INTERP' "$candidate_program_headers" ||
    grep -Eq 'NEEDED' "$candidate_dynamic"; then
    fail "candidate selected a dynamic runtime"
fi
grep -Eq '[[:space:]]TLS[[:space:]]' "$candidate_program_headers" ||
    fail "candidate lacks the selected errno TLS segment"
assert_fixture_tls_capacity
if grep -Eq 'TLSGD|TLSLD|TLSDESC|GOTTPOFF|DTPMOD(64)?|DTPOFF(32|64)?|__tls_get_addr|crabc_core|crabc_allocator|sha_crypt|__vm_wait' \
    "$candidate_relocations" "$candidate_symbols" "$candidate_disassembly"; then
    fail "candidate retains dynamic TLS, unowned runtime state, or external VM wait"
fi
objdump -d --disassemble=__errno_location "$candidate" >"$errno_disassembly"
grep -Eq '%fs:0x0|%fs:-' "$errno_disassembly" ||
    fail "candidate errno does not use direct fs initial TLS"

assert_named_syscall __mmap 9
assert_named_syscall __mprotect a
assert_named_syscall __munmap b
assert_named_syscall __madvise 1c
assert_named_syscall posix_madvise 1c
assert_named_syscall mincore 1b
assert_named_syscall msync 1a

cp "$reference" "$report_dir/musl-reference.elf"
cp "$candidate" "$report_dir/crabc-candidate.elf"
cp "$candidate_program_headers" "$report_dir/crabc-program-headers.txt"
cp "$selected_c_abi_symbols" "$report_dir/selected-c-abi-symbols.txt"
cp "$archive.source-runtime.json" "$report_dir/source-runtime.json"
cp compat/x86_64/libc_mapping_core_probe.c "$report_dir/libc_mapping_core_probe.c"
cp compat/x86_64/libc_mapping_core_start.S "$report_dir/libc_mapping_core_start.S"
cp compat/x86_64/run_libc_mapping_core.sh "$report_dir/run_libc_mapping_core.sh"

if (cd "$work_dir" && "$candidate" >"$candidate_records"); then
    :
else
    status=$?
    fail "freestanding mapping-core fixture exited ${status}"
fi

[ -s "$reference_records" ] || fail "pinned-musl mapping fixture emitted no records"
if ! cmp -s "$reference_records" "$candidate_records"; then
    diff -u "$reference_records" "$candidate_records" >&2 || true
    fail "freestanding mapping records differ from pinned musl"
fi
(
    cd "$report_dir"
    sha256sum musl-reference.elf crabc-candidate.elf musl.records crabc.records \
        crabc-program-headers.txt selected-c-abi-symbols.txt source-runtime.json \
        libc_mapping_core_probe.c libc_mapping_core_start.S \
        run_libc_mapping_core.sh >sha256sums.txt
)

cat "$reference_records"
printf 'mapping-core physical receipt: %s\n' "$report_dir"
printf 'x86 static crabc-libc mapping core: PASS\n'
