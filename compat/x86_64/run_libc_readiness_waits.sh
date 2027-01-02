#!/usr/bin/env bash
# Native Linux/x86-64 selected static crabc-libc readiness/signal-waits evidence.
#
# The same project-header C fixture first runs against pinned musl, then as a
# true `-nostdlib -static` candidate linked solely through the selected crabc
# archive. It proves only poll/ppoll/select/pselect readiness plus pause and
# sigsuspend signal-wait endpoints. Pre-existing selected pipe and simple
# signal-control calls provide fixture plumbing; raw tgkill creates atomic
# pending-signal observations. This fixture does not exercise epoll/eventfd;
# their separate static artifact owns those archive exports. It does not select
# C pathname or fcntl APIs, process lifecycle, pthread cancellation, timers,
# CRT, loader, sysroot, or public x86 support.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/source_runtime_libc.sh"

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
readonly STATIC_C_ABI_EXPORTS="$ROOT_DIR/compat/x86_64/static_c_abi_exports.txt"

fail() {
    printf 'ERROR: x86 static libc readiness/signal waits: %s\n' "$*" >&2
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
    grep -Eq "\\\$0x${syscall_word}" "$disassembly" \
        || fail "${symbol} lacks the fixed syscall ${syscall_word}"
    grep -Eq '[[:space:]]syscall([[:space:]]|$)' "$disassembly" \
        || fail "${symbol} lacks its named Linux syscall"
}

require_native_linux_x86_64
for tool in ar cargo cmp diff nm objdump readelf rustup sha256sum; do
    require_tool "$tool"
done
[ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"

bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh" >/dev/null

mkdir -p "$ROOT_DIR/.work/x86_64"
work_dir="$(mktemp -d "$ROOT_DIR/.work/x86_64/libc-readiness-waits.XXXXXX")"
mkdir -p "$ROOT_DIR/.work/x86_64/reports"
report_dir="$(mktemp -d "$ROOT_DIR/.work/x86_64/reports/libc-readiness-waits.XXXXXX")"
preserve_run() {
    local status=$?
    for artifact in musl-readiness-waits-reference \
        crabc-static-readiness-waits-candidate \
        reference.stdout reference.stderr reference.status \
        candidate.stdout candidate.stderr candidate.status; do
        if [ -f "$work_dir/$artifact" ]; then
            cp "$work_dir/$artifact" "$report_dir/$artifact"
        fi
    done
    printf '%s\n' "$status" >"$report_dir/runner.status"
    (cd "$report_dir" && sha256sum musl-readiness-waits-reference \
        crabc-static-readiness-waits-candidate \
        reference.stdout reference.stderr candidate.stdout candidate.stderr \
        >SHA256SUMS) 2>/dev/null || true
    chmod -R a+rX "$report_dir"
    printf 'readiness-waits evidence: %s\n' "$report_dir" >&2
    rm -rf -- "$work_dir"
}
trap preserve_run EXIT
cargo_target="$work_dir/cargo-target"
reference="$work_dir/musl-readiness-waits-reference"
candidate="$work_dir/crabc-static-readiness-waits-candidate"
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
    compat/x86_64/libc_readiness_waits_probe.c >/dev/null 2>"$header_trace"
for header in errno.h poll.h signal.h sys/select.h sys/syscall.h sys/types.h \
    time.h unistd.h bits/alltypes.h bits/poll.h bits/signal.h bits/syscall.h; do
    grep -Fq "$ROOT_DIR/include/$header" "$header_trace" \
        || fail "fixture did not use the project $header header"
done

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -fno-builtin -fno-stack-protector \
    -I"$ROOT_DIR/include" compat/x86_64/libc_readiness_waits_probe.c \
    -o "$reference"
reference_status=0
"$reference" >"$work_dir/reference.stdout" 2>"$work_dir/reference.stderr" \
    || reference_status=$?
printf '%s\n' "$reference_status" >"$work_dir/reference.status"
if [ "$reference_status" -eq 0 ]; then
    :
else
    fail "pinned-musl readiness/signal-waits fixture exited ${reference_status}"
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
for symbol in __errno_location close read write pipe sigaction sigemptyset \
    sigaddset sigismember sigprocmask poll ppoll select pselect pause \
    sigsuspend; do
    grep -Eq "[[:space:]][TW][[:space:]]${symbol}$" "$archive_symbols" \
        || fail "archive does not define ${symbol}"
done
# The shared default archive intentionally also exposes independently selected
# transfer leaves such as splice, tee, and copy_file_range. The final reachable
# candidate below, rather than archive-member co-location, proves this artifact
# does not retain them.
for unselected in vmsplice _Fork \
    vfork clone \
    pthread_sigmask syscall malloc free calloc realloc; do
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

# Discard unrelated Rust codegen sections before checking this final readiness
# and signal-waits closure against separately selected archive leaves.
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -DCRABC_READINESS_WAITS_FREESTANDING \
    -I"$ROOT_DIR/include" -nostdlib -static -fno-pie -no-pie \
    -ffreestanding -fno-builtin -fno-stack-protector -Wl,-e,_start \
    -Wl,--no-undefined -Wl,--gc-sections compat/x86_64/libc_readiness_waits_probe.c \
    compat/x86_64/libc_readiness_waits_start.S "$archive" -o "$candidate"

linked_symbols "$candidate" >"$candidate_symbols"
readelf --program-headers --wide "$candidate" >"$candidate_program_headers"
readelf --dynamic --wide "$candidate" >"$candidate_dynamic" || true
readelf --relocs --wide "$candidate" >"$candidate_relocations"
objdump -d "$candidate" >"$candidate_disassembly"
for symbol in __errno_location close read write pipe sigaction sigemptyset \
    sigaddset sigismember sigprocmask poll ppoll select pselect pause \
    sigsuspend crabc_x86_64_signal_restorer; do
    grep -Eq "[[:space:]]${symbol}$" "$candidate_symbols" \
        || fail "candidate does not define ${symbol}"
done
if grep -Eq '[[:space:]]signalfd$' "$candidate_symbols"; then
    fail "readiness/signal-waits candidate unexpectedly pulls separately selected signalfd"
fi
if grep -Eq '[[:space:]]splice$' "$candidate_symbols"; then
    fail "readiness/signal-waits candidate unexpectedly pulls separately selected splice"
fi
if grep -Eq '[[:space:]]tee$' "$candidate_symbols"; then
    fail "readiness/signal-waits candidate unexpectedly pulls separately selected tee"
fi
if grep -Eq '[[:space:]]copy_file_range$' "$candidate_symbols"; then
    fail "readiness/signal-waits candidate unexpectedly pulls separately selected copy_file_range"
fi
if grep -Eq '[[:space:]]sleep$' "$candidate_symbols"; then
    fail "readiness/signal-waits candidate unexpectedly pulls separately selected sleep"
fi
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

# The fixture proves descriptor readiness, timeout copying, and atomic
# temporary-mask restoration. `pause` has no race-free in-process signal
# trigger under this deliberately closed scope, so retain it in the candidate
# and pin its direct Linux instruction path instead of risking a hanging test.
assert_named_syscall poll 7
assert_named_syscall ppoll 10f
assert_named_syscall select 17
assert_named_syscall pselect 10e
assert_named_syscall pause 22
assert_named_syscall sigsuspend 82

for symbol in ppoll select; do
    disassembly="$work_dir/${symbol}-disassembly"
    objdump -d --disassemble="$symbol" "$candidate" >"$disassembly"
    grep -Fq '%r8' "$disassembly" \
        || fail "${symbol} lacks its x86 fifth-argument path"
done
pselect_disassembly="$work_dir/pselect-disassembly"
objdump -d --disassemble=pselect "$candidate" >"$pselect_disassembly"
for register in '%r8' '%r9'; do
    grep -Fq "$register" "$pselect_disassembly" \
        || fail "pselect lacks the x86 ${register} argument path"
done
sigsuspend_disassembly="$work_dir/sigsuspend-disassembly"
objdump -d --disassemble=sigsuspend "$candidate" >"$sigsuspend_disassembly"
grep -Eq '\$0x8,%e(si|dx)|\$0x8,%r(si|dx)' "$sigsuspend_disassembly" \
    || fail "sigsuspend lacks Linux's eight-byte kernel signal-set size"

candidate_status=0
"$candidate" >"$work_dir/candidate.stdout" 2>"$work_dir/candidate.stderr" \
    || candidate_status=$?
printf '%s\n' "$candidate_status" >"$work_dir/candidate.status"
if [ "$candidate_status" -eq 0 ]; then
    :
else
    fail "freestanding readiness/signal-waits fixture exited ${candidate_status}"
fi
cmp "$work_dir/reference.stdout" "$work_dir/candidate.stdout" \
    || fail "pinned-musl and candidate readiness stdout differ"
cmp "$work_dir/reference.stderr" "$work_dir/candidate.stderr" \
    || fail "pinned-musl and candidate readiness stderr differ"

printf 'x86 static crabc-libc readiness/signal waits: PASS\n'
