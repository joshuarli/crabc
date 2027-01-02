#!/usr/bin/env bash
# Native Linux/x86-64 selected static crabc-libc alternate-stack evidence.
#
# The same project-header C body first runs against pinned musl 1.2.6 and
# then as a dependency-free `-nostdlib -static` executable linked solely
# through the selected crabc archive. It proves the narrow stack_t/preflight
# query/disable boundary and bounded nested SA_ONSTACK delivery through the
# already selected signal-action restorer. Binary observation streams and the
# two static executables remain in the ignored lane report directory.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/source_runtime_libc.sh"

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
readonly STATIC_C_ABI_EXPORTS="$ROOT_DIR/compat/x86_64/static_c_abi_exports.txt"
readonly INITIAL_TLS_BYTES=4096
readonly INITIAL_TLS_ALIGNMENT=64

fail() {
    printf 'ERROR: x86 static libc signal altstack: %s\n' "$*" >&2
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

    # Inspect only crate-owned C objects. Compiler-builtins archive members
    # are toolchain support, not part of the selected C ABI ratchet.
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

# Prove sigaltstack reaches exactly the Linux sigaltstack syscall with the
# caller's new and old stack records unchanged, whether Rust inlines the raw
# syscall leaf or keeps it out of line.
assert_sigaltstack_syscall() {
    python3 "$ROOT_DIR/compat/x86_64/elf_call_closure.py" check "$candidate" \
        --label 'x86 static libc signal altstack' --root sigaltstack \
        --syscall 'nr=131,a1=arg:rdi,a2=arg:rsi' --syscalls-only 131 ||
        fail "sigaltstack does not reach its Linux sigaltstack syscall"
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
for tool in ar awk cargo cmp diff grep nm objdump python3 readelf rustup sha256sum sort timeout; do
    require_tool "$tool"
done
[ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"

bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_signal_header_abi.sh" >/dev/null

report_root="$ROOT_DIR/.work/x86_64/reports/libc-signal-altstack"
mkdir -p "$report_root"
work_dir="$(mktemp -d "$report_root/run.XXXXXX")"
trap 'chmod -R a+rX "$report_root"' EXIT
cargo_target="$work_dir/cargo-target"
archive="$cargo_target/x86_64-unknown-linux-musl/debug/libc.a"
reference="$work_dir/musl-signal-altstack-reference"
candidate="$work_dir/crabc-static-signal-altstack-candidate"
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
restorer_disassembly="$work_dir/restorer-disassembly"

cd "$ROOT_DIR"
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -I"$ROOT_DIR/include" -E -H \
    compat/x86_64/libc_signal_altstack_probe.c >/dev/null 2>"$header_trace"
for header in errno.h features.h signal.h stddef.h stdint.h sys/syscall.h bits/syscall.h \
    bits/alltypes.h bits/signal.h; do
    grep -Fq "$ROOT_DIR/include/$header" "$header_trace" ||
        fail "fixture did not use the project $header header"
done

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -fno-builtin -fno-stack-protector \
    compat/x86_64/libc_signal_altstack_probe.c -o "$reference"
if timeout 20s "$reference" >"$work_dir/musl.stdout" 2>"$work_dir/musl.stderr"; then
    status=0
else
    status=$?
fi
printf '%s\n' "$status" >"$work_dir/musl.status"
[ "$status" -eq 0 ] || fail "pinned-musl signal-altstack fixture exited ${status}; evidence: ${work_dir}"

build_source_runtime_libc "$cargo_target/x86_64-unknown-linux-musl/debug/libc.a"
[ -f "$archive" ] || fail "cargo did not emit x86 static libc archive"

nm -A --defined-only "$archive" >"$archive_symbols"
assert_selected_c_abi_surface "$archive" "$selected_c_abi_symbols" \
    "$expected_c_abi_symbols"
for symbol in __errno_location sigaltstack sigaction signal sigemptyset raise; do
    grep -Eq "[[:space:]][TW][[:space:]]${symbol}$" "$archive_symbols" ||
        fail "archive does not define ${symbol}"
done
readelf --relocs --wide "$archive" >"$archive_relocations"
grep -Eq 'R_X86_64_TPOFF(32|64)?' "$archive_relocations" ||
    fail "archive errno lacks an initial-TLS TPOFF relocation"
if grep -Eq 'TLSGD|TLSLD|TLSDESC|GOTTPOFF|DTPMOD(64)?|__tls_get_addr|crabc_core|crabc_allocator|sha_crypt' \
    "$archive_relocations"; then
    fail "archive selects dynamic TLS or an unowned runtime dependency"
fi

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -DCRABC_SIGNAL_ALTSTACK_FREESTANDING \
    -I"$ROOT_DIR/include" -nostdlib -static -fno-pie -no-pie -ffreestanding \
    -fno-builtin -fno-stack-protector -Wl,-e,_start -Wl,--no-undefined \
    compat/x86_64/libc_signal_altstack_probe.c \
    compat/x86_64/libc_signal_altstack_start.S "$archive" -o "$candidate"

linked_symbols "$candidate" "$archive" >"$candidate_symbols"
readelf --program-headers --wide "$candidate" >"$candidate_program_headers"
readelf --dynamic --wide "$candidate" >"$candidate_dynamic" || true
readelf --relocs --wide "$candidate" >"$candidate_relocations"
objdump -d "$candidate" >"$candidate_disassembly"
for symbol in __errno_location sigaltstack sigaction signal sigemptyset raise \
    crabc_x86_64_signal_restorer; do
    grep -Eq "[[:space:]]${symbol}$" "$candidate_symbols" ||
        fail "candidate does not define ${symbol}"
done
grep -Eq 'GLOBAL +HIDDEN +.*crabc_x86_64_signal_restorer$' "$candidate_symbols" ||
    fail "candidate restorer is not hidden from a public dynamic surface"
for unrelated in syscall malloc free calloc realloc tgkill signalfd pthread_create \
    pthread_exit pthread_join pthread_kill pthread_sigmask sysconf getauxval clone fork vfork posix_spawn wait \
    waitpid waitid; do
    if grep -Eq "[[:space:]]${unrelated}$" "$candidate_symbols"; then
        fail "signal-altstack candidate unexpectedly pulls ${unrelated}"
    fi
done
if grep -Eq '[[:space:]](__gxx_personality_v0|__cxa_[[:alnum:]_]+|_Unwind_[[:alnum:]_]+)$' \
    "$candidate_symbols"; then
    fail "signal-altstack candidate unexpectedly pulls a C++ runtime"
fi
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
if grep -Eq 'TLSGD|TLSLD|TLSDESC|GOTTPOFF|DTPMOD(64)?|DTPOFF(32|64)?|__tls_get_addr|crabc_core|crabc_allocator|sha_crypt' \
    "$candidate_relocations" "$candidate_symbols" "$candidate_disassembly"; then
    fail "candidate retains dynamic TLS or an unowned runtime dependency"
fi
objdump -d --disassemble=__errno_location "$candidate" >"$errno_disassembly"
grep -Eq '%fs:0x0|%fs:-' "$errno_disassembly" ||
    fail "candidate errno does not use direct fs initial TLS"
objdump -d --disassemble=crabc_x86_64_signal_restorer "$candidate" >"$restorer_disassembly"
grep -Eq '\$0xf,%rax|\$0x0*15,%rax' "$restorer_disassembly" ||
    fail "candidate restorer lacks rt_sigreturn syscall number 15"
grep -Eq '\bsyscall\b' "$restorer_disassembly" ||
    fail "candidate restorer lacks x86 syscall instruction"
assert_sigaltstack_syscall

if timeout 20s "$candidate" >"$work_dir/crabc.stdout" 2>"$work_dir/crabc.stderr"; then
    status=0
else
    status=$?
fi
printf '%s\n' "$status" >"$work_dir/crabc.status"
[ "$status" -eq 0 ] || fail "freestanding signal-altstack fixture exited ${status}; evidence: ${work_dir}"

python3 - "$work_dir/musl.stdout" "$work_dir/expected.stdout" <<'PY'
import struct
import sys

# The records carry entry state, install/query/disable errno, both live
# handler observations, their bounded nesting order, and restored state.
expected = (
    2, 0, 2, 34, 0, 65536, 7,
    10, 1, 1, 34, 1, 0, 34, 1, 7, 2,
    12, 1, 1, 34, 1, 1,
    7, 0, 0, 34, 2, 0, 7, 34, 0,
    10, 1, 1, 0, 12, 1, 1, 0,
    1, 1, 1, 1, 1, 1,
)
assert len(expected) == 46
with open(sys.argv[2], 'wb') as output:
    output.write(struct.pack('<46I', *expected))
with open(sys.argv[1], 'rb') as observed:
    assert observed.read() == struct.pack('<46I', *expected), 'musl observation drift'
PY
cmp "$work_dir/musl.stdout" "$work_dir/crabc.stdout" ||
    fail "crabc physical observations differ from pinned musl; evidence: ${work_dir}"
cmp "$work_dir/musl.stderr" "$work_dir/crabc.stderr" ||
    fail "crabc stderr differs from pinned musl; evidence: ${work_dir}"
[ ! -s "$work_dir/musl.stderr" ] || fail "pinned musl produced stderr; evidence: ${work_dir}"
cmp "$work_dir/musl.status" "$work_dir/crabc.status" ||
    fail "crabc status differs from pinned musl; evidence: ${work_dir}"

(
    cd "$work_dir"
    sha256sum musl-signal-altstack-reference crabc-static-signal-altstack-candidate \
        musl.stdout musl.stderr musl.status crabc.stdout crabc.stderr crabc.status \
        expected.stdout >SHA256SUMS
)
sha256sum compat/x86_64/libc_signal_altstack_probe.c \
    compat/x86_64/libc_signal_altstack_start.S \
    compat/x86_64/run_libc_signal_altstack.sh >"$work_dir/SOURCE-SHA256SUMS"

printf 'x86 static crabc-libc signal altstack: PASS (%s)\n' "$work_dir"
