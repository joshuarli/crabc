#!/usr/bin/env bash
# Native Linux/x86-64 selected static crabc-libc process-resources evidence.
#
# The same project-header C fixture first runs against pinned musl, then as a
# true `-nostdlib -static` candidate linked solely through the selected crabc
# archive. It proves only the closed limits, usage, priority, and nice block.
# Fixture-local raw child/pipe control contains mutations and holds a live
# prlimit target; it does not select C process, pipe, descriptor, scheduler,
# CRT, pthread/TLS, loader, sysroot, or public x86 support.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/source_runtime_libc.sh"

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
readonly STATIC_C_ABI_EXPORTS="$ROOT_DIR/compat/x86_64/static_c_abi_exports.txt"

fail() {
    printf 'ERROR: x86 static libc process resources: %s\n' "$*" >&2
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
    grep -Eq '[[:space:]]syscall([[:space:]]|$)' "$disassembly" \
        || fail "${symbol} lacks its named Linux syscall"
}

require_native_linux_x86_64
for tool in ar cargo cmp diff nm objdump readelf rustup sha256sum; do
    require_tool "$tool"
done
[ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"

bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh" >/dev/null

mkdir -p "$ROOT_DIR/.work/x86_64/tmp"
work_dir="$(mktemp -d "$ROOT_DIR/.work/x86_64/tmp/crabc-x86-64-libc-process-resources.XXXXXX")"
trap 'printf "x86 static crabc-libc process resources evidence: %s\n" "$work_dir" >&2' EXIT
cargo_target="$work_dir/cargo-target"
reference="$work_dir/musl-process-resources-reference"
candidate="$work_dir/crabc-static-process-resources-candidate"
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
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -D_LARGEFILE64_SOURCE \
    -I"$ROOT_DIR/include" -E -H \
    compat/x86_64/libc_process_resources_probe.c >/dev/null 2>"$header_trace"
for header in errno.h fcntl.h limits.h sys/resource.h sys/time.h sys/types.h unistd.h \
    sys/syscall.h bits/syscall.h; do
    grep -Fq "$ROOT_DIR/include/$header" "$header_trace" \
        || fail "fixture did not use the project $header header"
done

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -D_LARGEFILE64_SOURCE \
    -fno-builtin -fno-stack-protector \
    -I"$ROOT_DIR/include" compat/x86_64/libc_process_resources_probe.c -o "$reference"
if "$reference" >"$work_dir/musl.stream"; then
    :
else
    status=$?
    fail "pinned-musl resource fixture exited ${status}"
fi

build_source_runtime_libc "$cargo_target/x86_64-unknown-linux-musl/debug/libc.a"
[ -f "$archive" ] || fail "cargo did not emit the x86 static libc archive"

nm -A --defined-only "$archive" >"$archive_symbols"
assert_selected_c_abi_surface "$archive" "$selected_c_abi_symbols" "$expected_c_abi_symbols"
for symbol in __errno_location getrlimit setrlimit prlimit getrusage getpriority \
    setpriority nice; do
    grep -Eq "[[:space:]][TW][[:space:]]${symbol}$" "$archive_symbols" \
        || fail "archive does not define ${symbol}"
done
for unselected in getrlimit64 setrlimit64 prlimit64 times \
    _Fork vfork clone syscall malloc free calloc \
    realloc; do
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

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -D_LARGEFILE64_SOURCE \
    -DCRABC_PROCESS_RESOURCES_FREESTANDING \
    -I"$ROOT_DIR/include" -nostdlib -static -fno-pie -no-pie \
    -ffreestanding -fno-builtin -fno-stack-protector -Wl,-e,_start \
    -Wl,--no-undefined compat/x86_64/libc_process_resources_probe.c \
    compat/x86_64/libc_process_resources_start.S "$archive" -o "$candidate"

linked_symbols "$candidate" >"$candidate_symbols"
readelf --program-headers --wide "$candidate" >"$candidate_program_headers"
readelf --dynamic --wide "$candidate" >"$candidate_dynamic" || true
readelf --relocs --wide "$candidate" >"$candidate_relocations"
objdump -d "$candidate" >"$candidate_disassembly"
for symbol in __errno_location getrlimit setrlimit prlimit getrusage getpriority \
    setpriority nice; do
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

# The fixture differentially proves limits, usage, priority, and nice
# behavior. These emitted-code gates pin Linux numbers and prlimit's r10
# old-limit pointer rather than inferring them from one successful run.
assert_named_syscall getrlimit 12e
assert_named_syscall setrlimit 12e
assert_named_syscall prlimit 12e
assert_named_syscall getrusage 62
assert_named_syscall getpriority 8c
assert_named_syscall setpriority 8d

prlimit_disassembly="$work_dir/prlimit-disassembly"
objdump -d --disassemble=prlimit "$candidate" >"$prlimit_disassembly"
grep -Fq '%r10' "$prlimit_disassembly" \
    || fail "prlimit lacks the x86 r10 fourth-argument path"

nice_disassembly="$work_dir/nice-disassembly"
objdump -d --disassemble=nice "$candidate" >"$nice_disassembly"
grep -Eq '<getpriority>|\$0x8c' "$nice_disassembly" \
    || { cat "$nice_disassembly" >&2; fail "nice does not reach getpriority"; }
grep -Eq '<setpriority>|\$0x8d' "$nice_disassembly" \
    || fail "nice does not reach setpriority"
grep -Eq '\$0xd|\$13' "$nice_disassembly" \
    || fail "nice lacks the EACCES compatibility branch"
grep -Eq '\$0x1|\$1' "$nice_disassembly" \
    || fail "nice lacks the EPERM compatibility mapping"

if "$candidate" >"$work_dir/crabc.stream"; then
    :
else
    status=$?
    fail "freestanding resource fixture exited ${status}"
fi

cmp "$work_dir/musl.stream" "$work_dir/crabc.stream" \
    || fail "pinned-musl and crabc process-resource streams differ"
printf '%s\n' 'musl=0 crabc=0' >"$work_dir/status.txt"
(
    cd "$work_dir"
    sha256sum musl-process-resources-reference \
        crabc-static-process-resources-candidate musl.stream crabc.stream \
        >sha256.txt
)

printf 'x86 static crabc-libc process resources: PASS\n'
