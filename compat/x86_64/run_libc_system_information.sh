#!/usr/bin/env bash
# Native Linux/x86-64 selected static crabc-libc processor/page-count evidence.
#
# The same project-header C fixture first runs against pinned musl, then as a
# true `-nostdlib -static` executable linked solely through the selected crabc
# archive. It proves only the legacy fixed-mask `sched_getaffinity` CPU
# helpers and sysinfo-derived page observations, including musl's child-local
# affinity-error CPU-zero fallback.
# It is not load observation, affinity control, topology, sysconf, a general
# system-information runtime, CRT, pthread/TLS lifecycle, loader, sysroot, or
# public x86 support.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/source_runtime_libc.sh"

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
readonly STATIC_C_ABI_EXPORTS="$ROOT_DIR/compat/x86_64/static_c_abi_exports.txt"
# Weak compiler/personality symbols that stay LOCAL undefined in static links.
readonly TOOLCHAIN_LOCAL_UNDEFINED="_ITM_deregisterTMCloneTable _ITM_registerTMCloneTable __cxa_finalize __deregister_frame_info __register_frame_info"

fail() {
    printf 'ERROR: x86 static libc system information: %s\n' "$*" >&2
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

checkout_local_tmpdir() {
    local physical_work_dir physical_tmpdir

    [ -n "${TMPDIR:-}" ] || fail "requires a checkout-local TMPDIR"
    physical_work_dir="$(realpath -e "$ROOT_DIR/.work")" \
        || fail "checkout .work directory must exist"
    [ "$physical_work_dir" = "$ROOT_DIR/.work" ] \
        || fail "checkout .work directory must be physical"
    physical_tmpdir="$(realpath -e "$TMPDIR")" \
        || fail "TMPDIR must be a physical checkout .work directory"
    [ "$physical_tmpdir" = "$TMPDIR" ] \
        || fail "TMPDIR must be a physical checkout .work directory"
    case "$physical_tmpdir" in
        "$physical_work_dir"/*) ;;
        *) fail "TMPDIR must be a physical checkout .work directory" ;;
    esac
    printf '%s\n' "$physical_tmpdir"
}

assert_selected_c_abi_surface() {
    local archive_path="$1"
    local symbols_path="$2"
    local expected_path="$3"
    local members_path="$work_dir/selected-c-abi-members"
    local -a members

    # `libc/Cargo.toml` fixes the Rust staticlib crate name to `c`. Inspect
    # only its C object members, so compiler-builtins do not blur the closed
    # selected C export contract. The signal restorer is frame-internal.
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
    local raw_syscall_symbol
    local raw_syscall_disassembly="$work_dir/${symbol}-raw-syscall-disassembly"

    objdump -d --disassemble="$symbol" "$candidate" >"$disassembly"
    grep -Eq "\\\$0x${syscall_word}" "$disassembly" \
        || fail "${symbol} lacks the fixed syscall ${syscall_word}"
    if grep -Eq '[[:space:]]syscall([[:space:]]|$)' "$disassembly"; then
        return
    fi
    # Rust may retain the public helper's named syscall input while emitting a
    # direct call to the selected local raw-syscall wrapper. That is still a
    # direct kernel path: find that exact local target, then require its own
    # kernel instruction. The final-artifact closure below separately rejects
    # ambient runtime edges, system-file parsing, and sysconf indirection.
    raw_syscall_symbol="$(
        sed -nE 's/^.*[[:space:]]call[[:space:]]+[[:xdigit:]]+[[:space:]]+<([^>]*raw_syscall[^>]*syscall[0-9][^>]*)>.*$/\1/p' "$disassembly" |
            sed -n '1p'
    )"
    [ -n "$raw_syscall_symbol" ] \
        || fail "${symbol} lacks its named owned raw-syscall path"
    objdump -d --disassemble="$raw_syscall_symbol" "$candidate" >"$raw_syscall_disassembly"
    grep -Eq '[[:space:]]syscall([[:space:]]|$)' "$raw_syscall_disassembly" \
        || fail "${symbol} matched owned raw-syscall target lacks the kernel instruction"
}

require_native_linux_x86_64
for tool in ar cargo cmp diff nm objdump readelf realpath rustup; do
    require_tool "$tool"
done
[ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"

bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_system_header_abi.sh" >/dev/null

work_tmpdir="$(checkout_local_tmpdir)"
work_dir="$(mktemp -d "$work_tmpdir/crabc-x86-64-libc-system-information.XXXXXX")"
# Passing runs leave no disposable build state. A failure keeps its complete
# archive, final ELF, and disassembly receipts at this printed checkout path.
cleanup_work_dir() {
    local status=$?

    trap - EXIT
    if [ "$status" -eq 0 ]; then
        rm -rf -- "$work_dir"
    else
        printf 'x86 static libc system-information retained failure evidence: %s\n' "$work_dir" >&2
    fi
    exit "$status"
}
trap cleanup_work_dir EXIT
cargo_target="$work_dir/cargo-target"
reference="$work_dir/musl-system-information-reference"
candidate="$work_dir/crabc-static-system-information-candidate"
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
"$ORACLE_CC" -std=c11 -I"$ROOT_DIR/include" -E -H \
    compat/x86_64/libc_system_information_probe.c >/dev/null 2>"$header_trace"
for header in errno.h stdint.h sys/prctl.h sys/syscall.h bits/syscall.h sys/sysinfo.h; do
    grep -Fq "$ROOT_DIR/include/$header" "$header_trace" \
        || fail "fixture did not use the project $header header"
done

"$ORACLE_CC" -std=c11 -fno-builtin -fno-stack-protector \
    -I"$ROOT_DIR/include" compat/x86_64/libc_system_information_probe.c \
    -o "$reference"
if "$reference"; then
    :
else
    status=$?
    fail "pinned-musl system-information fixture exited ${status}"
fi

build_source_runtime_libc "$cargo_target/x86_64-unknown-linux-musl/debug/libc.a"
[ -f "$archive" ] || fail "cargo did not emit the x86 static libc archive"

nm -A --defined-only "$archive" >"$archive_symbols"
assert_selected_c_abi_surface "$archive" "$selected_c_abi_symbols" "$expected_c_abi_symbols"
for symbol in get_nprocs_conf get_nprocs get_phys_pages get_avphys_pages; do
    grep -Eq "[[:space:]][TW][[:space:]]${symbol}$" "$archive_symbols" \
        || fail "archive does not define ${symbol}"
done
# `getloadavg` and `gethostid` have their own selected archive artifacts.
# Keep them out of this older processor/page candidate below, but do not
# misclassify their separately ratcheted archive exports as unselected here.
for unselected in sethostid \
    _Fork vfork clone syscall \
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

"$ORACLE_CC" -std=c11 -DCRABC_SYSTEM_INFORMATION_FREESTANDING \
    -I"$ROOT_DIR/include" -nostdlib -static -fno-pie -no-pie \
    -ffreestanding -fno-builtin -fno-stack-protector -Wl,-e,_start \
    -Wl,--no-undefined compat/x86_64/libc_system_information_probe.c \
    compat/x86_64/libc_system_information_start.S "$archive" -o "$candidate"

linked_symbols "$candidate" >"$candidate_symbols"
readelf --program-headers --wide "$candidate" >"$candidate_program_headers"
readelf --dynamic --wide "$candidate" >"$candidate_dynamic" || true
readelf --relocs --wide "$candidate" >"$candidate_relocations"
objdump -d "$candidate" >"$candidate_disassembly"
for symbol in __errno_location get_nprocs_conf get_nprocs get_phys_pages get_avphys_pages; do
    grep -Eq "[[:space:]]${symbol}$" "$candidate_symbols" \
        || fail "candidate does not define ${symbol}"
done
for separately_selected in getloadavg gethostid; do
    if grep -Eq "[[:space:]]${separately_selected}$" "$candidate_symbols"; then
        fail "processor/page candidate unexpectedly retains separately selected ${separately_selected}"
    fi
done
unresolved_symbols="$(awk -v allow="$TOOLCHAIN_LOCAL_UNDEFINED" '$7 == "UND" && NF >= 8 && !($5 == "LOCAL" && ($8 == "_PROCEDURE_LINKAGE_TABLE_" || $8 == "__rela_iplt_start" || $8 == "__rela_iplt_end" || index(" " allow " ", " " $8 " ") > 0)) { print }' "$candidate_symbols")"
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

# These direct emitted-code gates keep the helpers from silently acquiring a
# system-file, sysconf, or indirect runtime path. The canonical CPU helper
# contains the fixed musl affinity-mask query; the duplicate public helper is
# exercised behaviorally and may validly tail-call or fold to that code.
assert_named_syscall get_nprocs cc
assert_named_syscall get_phys_pages 63
assert_named_syscall get_avphys_pages 63

if "$candidate"; then
    :
else
    status=$?
    fail "freestanding system-information fixture exited ${status}"
fi

printf 'x86 static crabc-libc processor/page system information: PASS\n'
