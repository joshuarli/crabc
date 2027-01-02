#!/usr/bin/env bash
# Native Linux/x86-64 selected static crabc-libc event-descriptor evidence.
#
# The project-header fixture first runs against pinned musl 1.2.6, then as a
# true `-nostdlib -static` candidate linked only with the selected crabc
# archive. It proves bounded epoll/eventfd/inotify behavior, packed records,
# exact x86 syscall paths, descriptor reuse, and the kernel's eight-byte epoll signal mask. It
# is not a general watcher policy, fanotify, timerfd, cancellation, libc.so,
# CRT, loader, sysroot, family completion, promotion, or public x86 support.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/source_runtime_libc.sh"

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
readonly STATIC_C_ABI_EXPORTS="$ROOT_DIR/compat/x86_64/static_c_abi_exports.txt"
readonly EXECUTION_TIMEOUT=20s

fail() {
    printf 'ERROR: x86 static libc event descriptors: %s\n' "$*" >&2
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

assert_named_syscall() {
    local symbol="$1"
    local syscall_word="$2"
    local disassembly="$work_dir/${symbol}-disassembly"

    objdump -d --disassemble="$symbol" "$candidate" >"$disassembly"
    grep -Eq "\\\$0x${syscall_word}(,|[[:space:]]|\\\$)" "$disassembly" ||
        fail "$symbol lacks Linux syscall $syscall_word"
    grep -Eq '[[:space:]]syscall([[:space:]]|$)' "$disassembly" ||
        fail "$symbol lacks its Linux syscall instruction"
}

assert_named_zero_syscall() {
    local symbol="$1"
    local disassembly="$work_dir/${symbol}-disassembly"

    objdump -d --disassemble="$symbol" "$candidate" >"$disassembly"
    grep -Eq 'xor[[:space:]]+%e?ax,%e?ax|mov[[:space:]]+\$0x0,%e?ax' \
        "$disassembly" || fail "$symbol lacks Linux syscall 0 in rax"
    grep -Eq '[[:space:]]syscall([[:space:]]|$)' "$disassembly" ||
        fail "$symbol lacks its Linux syscall instruction"
}

assert_x86_event_descriptor_register_paths() {
    local control_disassembly="$work_dir/epoll-ctl-register-disassembly"
    local wait_disassembly="$work_dir/epoll-pwait-register-disassembly"

    objdump -d --disassemble=epoll_ctl "$candidate" >"$control_disassembly"
    grep -Fq '%r10' "$control_disassembly" ||
        fail "epoll_ctl lacks the x86 fourth-argument r10 path"
    objdump -d --disassemble=epoll_pwait "$candidate" >"$wait_disassembly"
    for register in '%r10' '%r9'; do
        grep -Fq "$register" "$wait_disassembly" ||
            fail "epoll_pwait lacks the x86 ${register} argument path"
    done
    grep -Eq '\$0x8,%r9|\$0x8,%r9d' "$wait_disassembly" ||
        fail "epoll_pwait lacks Linux's eight-byte kernel signal-set size"
}

require_native_linux_x86_64
for tool in ar awk cargo cat chmod cmp cp diff grep mkdir mktemp nm objdump od readelf rustup \
    sha256sum sort timeout wc; do
    require_tool "$tool"
done
[ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"

bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_epoll_header_abi.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_event_descriptors_header_abi.sh" >/dev/null

mkdir -p "$ROOT_DIR/.work/x86_64/tmp" \
    "$ROOT_DIR/.work/x86_64/reports/libc-event-descriptors"
work_dir="$(mktemp -d "$ROOT_DIR/.work/x86_64/tmp/libc-event-descriptors.XXXXXX")"
report_dir="$(mktemp -d "$ROOT_DIR/.work/x86_64/reports/libc-event-descriptors/run.XXXXXX")"
chmod 755 "$report_dir"
cargo_target="$work_dir/cargo-target"
reference="$work_dir/musl-event-descriptors-reference"
candidate="$work_dir/crabc-static-event-descriptors-candidate"
archive="$cargo_target/x86_64-unknown-linux-musl/debug/libc.a"
reference_work="$work_dir/reference-work"
candidate_work="$work_dir/candidate-work"
header_trace="$work_dir/header-trace"
archive_symbols="$work_dir/archive-symbols"
archive_elf_symbols="$work_dir/archive-elf-symbols"
selected_c_abi_symbols="$work_dir/selected-c-abi-symbols"
expected_c_abi_symbols="$work_dir/expected-c-abi-symbols"
archive_relocations="$work_dir/archive-relocations"
archive_disassembly="$work_dir/archive-disassembly"
candidate_symbols="$work_dir/candidate-symbols"
candidate_program_headers="$work_dir/candidate-program-headers"
candidate_dynamic="$work_dir/candidate-dynamic"
candidate_relocations="$work_dir/candidate-relocations"
candidate_disassembly="$work_dir/candidate-disassembly"
errno_disassembly="$work_dir/errno-disassembly"

retain_artifacts() {
    local status=$?
    local artifact

    trap - EXIT
    if [ -f "$reference" ]; then
        cp "$reference" "$report_dir/musl.elf" || status=1
    fi
    if [ -f "$candidate" ]; then
        cp "$candidate" "$report_dir/crabc.elf" || status=1
    fi
    (
        cd "$ROOT_DIR"
        sha256sum compat/x86_64/libc_event_descriptors_probe.c \
            compat/x86_64/libc_event_descriptors_start.S \
            compat/x86_64/run_libc_event_descriptors.sh
    ) >"$report_dir/source.sha256" || status=1
    (
        cd "$report_dir"
        for artifact in musl.elf crabc.elf musl.records crabc.records \
            musl.status crabc.status musl.stderr crabc.stderr observations.txt \
            expected-observations.txt; do
            if [ -f "$artifact" ]; then sha256sum "$artifact"; fi
        done
    ) >"$report_dir/artifact.sha256" || status=1
    rm -rf -- "$work_dir" || status=1
    exit "$status"
}
trap retain_artifacts EXIT

mkdir "$reference_work" "$candidate_work"
cd "$ROOT_DIR"
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -I"$ROOT_DIR/include" -E -H \
    compat/x86_64/libc_event_descriptors_probe.c >/dev/null 2>"$header_trace"
for header in errno.h fcntl.h features.h signal.h stdint.h sys/epoll.h sys/eventfd.h \
    sys/inotify.h sys/prctl.h sys/syscall.h sys/types.h unistd.h bits/alltypes.h bits/signal.h \
    bits/syscall.h; do
    grep -Fq "$ROOT_DIR/include/$header" "$header_trace" ||
        fail "fixture did not use the project $header header"
done

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -fno-builtin -fno-stack-protector \
    -I"$ROOT_DIR/include" compat/x86_64/libc_event_descriptors_probe.c \
    compat/x86_64/libc_event_descriptors_start.S -o "$reference"
if (cd "$reference_work" && timeout "$EXECUTION_TIMEOUT" "$reference" \
    >"$report_dir/musl.records" 2>"$report_dir/musl.stderr"); then
    printf '0\n' >"$report_dir/musl.status"
else
    reference_status=$?
    printf '%s\n' "$reference_status" >"$report_dir/musl.status"
    fail "pinned-musl reference execution exited $reference_status; receipt: $report_dir"
fi
[ "$(wc -c <"$report_dir/musl.records")" -eq 336 ] ||
    fail "pinned-musl reference emitted an unexpected receipt length; receipt: $report_dir"

# Pin one codegen unit for the instruction-level syscall ABI judge below.
# Multi-unit dev builds may retain calls to private raw_syscall helpers; the
# installed release product already uses one unit. Keep the direct-instruction
# assertions intact instead of depending on cross-unit inlining heuristics.
build_source_runtime_libc "$cargo_target/x86_64-unknown-linux-musl/debug/libc.a" -- \
    -C codegen-units=1
[ -f "$archive" ] || fail "cargo did not emit the x86 static libc archive"

nm -A --defined-only "$archive" >"$archive_symbols"
readelf --symbols --wide "$archive" >"$archive_elf_symbols"
assert_selected_c_abi_surface "$archive" "$selected_c_abi_symbols" \
    "$expected_c_abi_symbols"
for symbol in __errno_location __crabc_x86_static_tls_bootstrap epoll_create \
    epoll_create1 epoll_ctl epoll_wait epoll_pwait eventfd eventfd_read \
    eventfd_write inotify_init inotify_init1 inotify_add_watch inotify_rm_watch; do
    grep -Eq "[[:space:]][TW][[:space:]]${symbol}$" "$archive_symbols" ||
        fail "archive does not define $symbol"
done
grep -Eq 'GLOBAL +HIDDEN +.*__crabc_x86_static_tls_bootstrap$' "$archive_elf_symbols" ||
    fail "archive Static Initial TLS v1 bootstrap is not hidden"
# timerfd and signalfd are separately selected archive leaves. Their wrappers
# may be present here, but must not be pulled into this event-descriptor
# candidate below.
for unselected in epoll_pwait2 signalfd4 fanotify_init fanotify_mark aio_read aio_write \
    io_setup io_submit mq_open sem_open malloc free calloc realloc __tls_get_addr; do
    if grep -Eq "[[:space:]][TW][[:space:]]${unselected}$" "$archive_symbols"; then
        fail "archive accidentally exports unselected $unselected"
    fi
done
readelf --relocs --wide "$archive" >"$archive_relocations"
objdump -dr "$archive" >"$archive_disassembly"
grep -Eq 'R_X86_64_TPOFF(32|64)?' "$archive_relocations" ||
    fail "archive errno lacks an initial-TLS TPOFF relocation"
if grep -Eq 'TLSGD|TLSLD|TLSDESC|GOTTPOFF|DTPMOD(64)?|__tls_get_addr|crabc_core|crabc_allocator|sha_crypt' \
    "$archive_relocations" "$archive_disassembly"; then
    fail "archive selects dynamic TLS or an unowned runtime dependency"
fi

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -DCRABC_EVENT_DESCRIPTORS_FREESTANDING \
    -I"$ROOT_DIR/include" -nostdlib -static -fno-pie -no-pie -ffreestanding \
    -fno-builtin -fno-stack-protector -Wl,-e,_start -Wl,--no-undefined -Wl,--gc-sections \
    compat/x86_64/libc_event_descriptors_probe.c \
    compat/x86_64/libc_event_descriptors_start.S "$archive" -o "$candidate"

linked_symbols "$candidate" "$archive" >"$candidate_symbols"
readelf --program-headers --wide "$candidate" >"$candidate_program_headers"
readelf --dynamic --wide "$candidate" >"$candidate_dynamic" || true
readelf --relocs --wide "$candidate" >"$candidate_relocations"
objdump -d "$candidate" >"$candidate_disassembly"
for symbol in __errno_location __crabc_x86_static_tls_bootstrap epoll_create \
    epoll_create1 epoll_ctl epoll_wait epoll_pwait eventfd eventfd_read \
    eventfd_write inotify_init inotify_init1 inotify_add_watch inotify_rm_watch; do
    grep -Eq "[[:space:]]${symbol}$" "$candidate_symbols" ||
        fail "candidate does not define $symbol"
done
for unselected in timerfd_create timerfd_gettime timerfd_settime signalfd signalfd4; do
    if grep -Eq "[[:space:]]${unselected}$" "$candidate_symbols"; then
        fail "event-descriptor candidate unexpectedly pulls ${unselected}"
    fi
done
unresolved_symbols="$(awk '$7 == "UND" && NF >= 8 && !($5 == "LOCAL" && $8 == "__crabc_x86_64_fixed_graph_dlfcn_v1") { print }' "$candidate_symbols")"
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
grep -Eq 'call.*__crabc_x86_static_tls_bootstrap' \
    compat/x86_64/libc_event_descriptors_start.S ||
    fail "fixture start does not delegate first-thread TLS to libc"
if grep -Eqi 'arch_prctl|mov[[:space:]]+%rsi,[[:space:]]*%fs:0' \
    compat/x86_64/libc_event_descriptors_start.S; then
    fail "fixture start must not install a private FS base"
fi

assert_named_syscall epoll_create 123
assert_named_syscall epoll_create1 123
assert_named_syscall epoll_ctl e9
assert_named_syscall epoll_wait 119
assert_named_syscall epoll_pwait 119
assert_named_syscall eventfd 122
assert_named_zero_syscall eventfd_read
assert_named_syscall eventfd_write 1
assert_named_syscall inotify_init 126
assert_named_syscall inotify_init1 126
assert_named_syscall inotify_add_watch fe
assert_named_syscall inotify_rm_watch ff
assert_x86_event_descriptor_register_paths

if (cd "$candidate_work" && timeout "$EXECUTION_TIMEOUT" "$candidate" \
    >"$report_dir/crabc.records" 2>"$report_dir/crabc.stderr"); then
    printf '0\n' >"$report_dir/crabc.status"
else
    candidate_status=$?
    printf '%s\n' "$candidate_status" >"$report_dir/crabc.status"
    fail "candidate execution exited $candidate_status; receipt: $report_dir"
fi
cmp -s "$report_dir/musl.records" "$report_dir/crabc.records" ||
    fail "candidate observations differ from pinned musl; receipt: $report_dir"
cmp -s "$report_dir/musl.stderr" "$report_dir/crabc.stderr" ||
    fail "candidate diagnostics differ from pinned musl; receipt: $report_dir"
od -v -An -tx8 -w8 "$report_dir/musl.records" | awk '{ print $1 }' \
    >"$report_dir/observations.txt"
cat >"$report_dir/expected-observations.txt" <<'EOF'
0000000000000001
a1b2c3d4e5f60718
0000000000000001
8172635445362718
0000000000000003
0000000000000001
1029384756abcdef
0000000000000001
fedcba6547382910
0000000000006261
0000000000000001
0000000000000001
0123456789abcdef
0000000000000010
0000000000000011
0000000000000002
0000000000000001
0000000000000002
0000000000000001
13579bdf2468ace0
0000000000000001
02468ace13579bdf
0000000000000001
fedcba9876543210
0000000000000011
0000000000000001
9a8b7c6d5e4f3021
0000000000000100
0000000000000010
0000000000000001
0000000000008000
0000000000000016
0000000000000001
0000000000000001
0000000000000040
0000000000000080
0000000000000001
0000000000000200
0000000000008000
0000000000000001
0000000000000001
0000000000000100
EOF
cmp -s "$report_dir/expected-observations.txt" "$report_dir/observations.txt" ||
    fail "pinned-musl observations differ from the event-descriptor contract; receipt: $report_dir"
printf 'x86 static crabc-libc event descriptors: PASS (%s)\n' "$report_dir"
