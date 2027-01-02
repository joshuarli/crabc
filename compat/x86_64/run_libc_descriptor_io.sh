#!/usr/bin/env bash
# Native Linux/x86-64 selected static crabc-libc descriptor-I/O evidence.
#
# The same project-header C fixture first runs against pinned musl, then as a
# true `-nostdlib -static` candidate linked solely through the selected crabc
# archive. It proves a bounded descriptor transfer/lifecycle block only; its
# fixture-local raw memfd_create/fcntl setup does not select pathname/open/C
# fcntl APIs, cancellation, AIO, CRT, loader, sysroot, or public x86 support.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/source_runtime_libc.sh"

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
readonly STATIC_C_ABI_EXPORTS="$ROOT_DIR/compat/x86_64/static_c_abi_exports.txt"

fail() {
    printf 'ERROR: x86 static libc descriptor I/O: %s\n' "$*" >&2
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
    if [ "$syscall_word" = 0 ]; then
        grep -Eq 'xor[[:space:]]+%eax,%eax|mov[[:space:]]+\$0x0,%eax' "$disassembly" \
            || fail "${symbol} lacks the fixed syscall zero register setup"
    else
        grep -Eq "\\\$0x${syscall_word}" "$disassembly" \
            || fail "${symbol} lacks the fixed syscall ${syscall_word}"
    fi
    assert_direct_raw_syscall_path "$symbol" "$disassembly"
}

assert_ebusy_retry() {
    local symbol="$1"
    local disassembly="$work_dir/${symbol}-disassembly"

    objdump -d --disassemble="$symbol" "$candidate" >"$disassembly"
    grep -Eq '\$0xfffffffffffffff0|\$0xfffffff0|\$-0x10' "$disassembly" \
        || fail "${symbol} lacks the raw -EBUSY retry comparison"
    grep -Eq '[[:space:]]j(e|ne|z|nz)[[:space:]]' "$disassembly" \
        || fail "${symbol} lacks a retry branch"
}

require_native_linux_x86_64
for tool in ar cargo cmp diff nm objdump readelf rustup sha256sum; do
    require_tool "$tool"
done
[ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"

bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh" >/dev/null

mkdir -p "$ROOT_DIR/.work/x86_64"
work_dir="$(mktemp -d "$ROOT_DIR/.work/x86_64/libc-descriptor-io.XXXXXX")"
chmod g+rx "$work_dir"
cargo_target="$work_dir/cargo-target"
reference="$work_dir/musl-descriptor-io-reference"
candidate="$work_dir/crabc-static-descriptor-io-candidate"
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
    compat/x86_64/libc_descriptor_io_probe.c >/dev/null 2>"$header_trace"
for header in errno.h fcntl.h sys/mman.h sys/types.h unistd.h sys/syscall.h bits/syscall.h bits/fcntl.h; do
    grep -Fq "$ROOT_DIR/include/$header" "$header_trace" \
        || fail "fixture did not use the project $header header"
done
grep -Fq "$ROOT_DIR/include/sys/uio.h" "$header_trace" \
    || fail "fixture did not use the project sys/uio.h header"

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -fno-builtin -fno-stack-protector \
    -I"$ROOT_DIR/include" compat/x86_64/libc_descriptor_io_probe.c -o "$reference"
if "$reference" >"$work_dir/musl.stdout" 2>"$work_dir/musl.stderr"; then
    printf '0\n' >"$work_dir/musl.status"
else
    status=$?
    printf '%s\n' "$status" >"$work_dir/musl.status"
    fail "pinned-musl descriptor probe failed with status $status; raw evidence: $work_dir"
fi

# Pin one codegen unit for the instruction-level syscall ABI judge below.
# Multi-unit dev builds may retain calls to private raw_syscall helpers; the
# installed release product already uses one unit. Keep the direct-instruction
# assertions intact instead of depending on cross-unit inlining heuristics.
build_source_runtime_libc "$cargo_target/x86_64-unknown-linux-musl/debug/libc.a" -- \
    -C codegen-units=1
[ -f "$archive" ] || fail "cargo did not emit the x86 static libc archive"

nm -A --defined-only "$archive" >"$archive_symbols"
assert_selected_c_abi_surface "$archive" "$selected_c_abi_symbols" "$expected_c_abi_symbols"
for symbol in __errno_location __lseek __dup3 close read write pread pwrite readv writev preadv pwritev lseek ftruncate \
    fsync fdatasync dup dup2 dup3 pipe pipe2; do
    grep -Eq "[[:space:]][TW][[:space:]]${symbol}$" "$archive_symbols" \
        || fail "archive does not define ${symbol}"
done
for unselected in preadv2 pwritev2 vmsplice \
    close_range _Fork \
    vfork clone syscall \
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

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -DCRABC_DESCRIPTOR_IO_FREESTANDING \
    -I"$ROOT_DIR/include" -nostdlib -static -fno-pie -no-pie \
    -ffreestanding -fno-builtin -fno-stack-protector -Wl,-e,_start \
    -Wl,--no-undefined -Wl,--gc-sections compat/x86_64/libc_descriptor_io_probe.c \
    compat/x86_64/libc_descriptor_io_start.S "$archive" -o "$candidate"

linked_symbols "$candidate" >"$candidate_symbols"
readelf --program-headers --wide "$candidate" >"$candidate_program_headers"
readelf --dynamic --wide "$candidate" >"$candidate_dynamic" || true
readelf --relocs --wide "$candidate" >"$candidate_relocations"
objdump -d "$candidate" >"$candidate_disassembly"
for symbol in __errno_location __lseek __dup3 close read write pread pwrite readv writev preadv pwritev lseek ftruncate \
    fsync fdatasync dup dup2 dup3 pipe pipe2; do
    grep -Eq "[[:space:]]${symbol}$" "$candidate_symbols" \
        || fail "candidate does not define ${symbol}"
done
for unselected in splice tee copy_file_range; do
    if grep -Eq "[[:space:]]${unselected}$" "$candidate_symbols"; then
        fail "candidate unexpectedly pulls independently selected transfer ${unselected}"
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

# The fixture differentially proves descriptor/file-description behavior.
# These emitted-code gates pin the direct Linux numbers, the pwritev2 offset
# register path, pipe2's zero-flags delegation, and musl's EBUSY retry loops.
assert_named_syscall close 3
assert_named_syscall read 0
assert_named_syscall write 1
assert_named_syscall pread 11
assert_named_syscall __lseek 8
assert_named_syscall ftruncate 4d
assert_named_syscall fsync 4a
assert_named_syscall fdatasync 4b
assert_named_syscall dup 20
assert_named_syscall dup2 21
assert_named_syscall __dup3 124
assert_named_syscall pipe 16
assert_named_syscall pipe2 125

pwrite_disassembly="$work_dir/pwrite-disassembly"
objdump -d --disassemble=pwrite "$candidate" >"$pwrite_disassembly"
for syscall_word in 148 12 48; do
    grep -Eq "\\\$0x${syscall_word}" "$pwrite_disassembly" \
        || fail "pwrite lacks fixed syscall ${syscall_word}"
done
grep -Eq '[[:space:]]syscall([[:space:]]|$)' "$pwrite_disassembly" \
    || fail "pwrite lacks its direct Linux syscall path"
for register in '%r10' '%r8' '%r9'; do
    grep -Fq "$register" "$pwrite_disassembly" \
        || fail "pwritev2 lacks the x86 ${register} argument path"
done
assert_ebusy_retry dup2
assert_ebusy_retry __dup3

if "$candidate" >"$work_dir/crabc.stdout" 2>"$work_dir/crabc.stderr"; then
    printf '0\n' >"$work_dir/crabc.status"
else
    status=$?
    printf '%s\n' "$status" >"$work_dir/crabc.status"
    fail "crabc descriptor probe failed with status $status; raw evidence: $work_dir"
fi
cmp "$work_dir/musl.status" "$work_dir/crabc.status" \
    || fail "descriptor exit statuses differ; raw evidence: $work_dir"
cmp "$work_dir/musl.stdout" "$work_dir/crabc.stdout" \
    || fail "descriptor observation streams differ; raw evidence: $work_dir"
cmp "$work_dir/musl.stderr" "$work_dir/crabc.stderr" \
    || fail "descriptor error streams differ; raw evidence: $work_dir"
cp "$ROOT_DIR/compat/x86_64/libc_descriptor_io_probe.c" "$work_dir/probe.c"
cp "$ROOT_DIR/compat/x86_64/run_libc_descriptor_io.sh" "$work_dir/runner.sh"
(
    cd "$work_dir"
    sha256sum probe.c runner.sh \
        musl-descriptor-io-reference crabc-static-descriptor-io-candidate \
        musl.stdout musl.stderr musl.status crabc.stdout crabc.stderr crabc.status \
        >hashes.sha256
)
chmod -R g+rX "$work_dir"

printf 'x86 static crabc-libc descriptor I/O: PASS (%s)\n' "$work_dir"
