#!/usr/bin/env bash
# Native Linux/x86-64 selected static crabc-libc socket transport evidence.
#
# The same project-header C fixture first runs against pinned musl, then as a
# `-nostdlib -static` executable linked solely through the selected crabc
# archive. It selects local AF_UNIX named stream/datagram and pair traffic, plus
# AF_INET loopback UDP and TCP lifecycle calls, including nonblocking TCP
# readiness, SO_ERROR, shutdown, descriptor duplication, and peer closure.
# It observes Linux 5.10's atomic SOCK_CLOEXEC | SOCK_NONBLOCK success for
# socket, socketpair, and accept4,
# plus musl's zero-flag accept4 dispatch through accept under a syscall filter.
# Raw close/dup/fcntl/poll/getsockopt are fixture observers only; this is not
# socket options, ioctl/interface, message/vector I/O,
# resolver/netdb, pathname/fcntl APIs, pthread cancellation, libc.so, CRT,
# loader, or sysroot.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/source_runtime_libc.sh"

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
readonly STATIC_C_ABI_EXPORTS="$ROOT_DIR/compat/x86_64/static_c_abi_exports.txt"

fail() {
    printf 'ERROR: x86 static libc socket transport: %s\n' "$*" >&2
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
    # only its C object members, so compiler-builtins do not blur the closed
    # C export contract. The hidden signal restorer remains the one audited
    # frame-internal exception.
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

report_dir="$ROOT_DIR/.work/x86_64/reports/libc-socket-transport"
mkdir -p "$report_dir"
work_dir="$(mktemp -d "$report_dir/run.XXXXXX")"
trap 'result=$?; if [ "$result" -eq 0 ]; then rm -rf -- "$work_dir"; else printf "socket transport raw run retained: %s\n" "$work_dir" >&2; fi' EXIT
cargo_target="$work_dir/cargo-target"
reference="$work_dir/musl-socket-transport-reference"
candidate="$work_dir/crabc-static-socket-transport-candidate"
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
    compat/x86_64/libc_socket_transport_probe.c >/dev/null 2>"$header_trace"
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -I"$ROOT_DIR/include" -E -H \
    compat/x86_64/libc_socket_tcp_probe.c >/dev/null 2>>"$header_trace"
for header in errno.h fcntl.h netinet/in.h sys/socket.h sys/un.h sys/types.h \
    sys/syscall.h poll.h bits/fcntl.h bits/syscall.h; do
    grep -Fq "$ROOT_DIR/include/$header" "$header_trace" \
        || fail "fixture did not use the project $header header"
done
if grep -Fq "$ROOT_DIR/include/arpa/inet.h" "$header_trace"; then
    fail "fixture unexpectedly used the project arpa/inet.h header"
fi

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -fno-builtin -fno-stack-protector \
    -I"$ROOT_DIR/include" compat/x86_64/libc_socket_transport_probe.c \
    compat/x86_64/libc_socket_tcp_probe.c \
    -o "$reference"
if "$reference" >"$work_dir/musl-transport.trace"; then
    :
else
    status=$?
    fail "pinned-musl socket transport fixture exited ${status}"
fi

# The instruction judge below requires inlining the raw syscall adapter into
# each selected wrapper. One codegen unit makes that boundary deterministic.
build_source_runtime_libc "$cargo_target/x86_64-unknown-linux-musl/debug/libc.a" -- \
    -C codegen-units=1
[ -f "$archive" ] || fail "cargo did not emit the x86 static libc archive"

nm -A --defined-only "$archive" >"$archive_symbols"
assert_selected_c_abi_surface "$archive" "$selected_c_abi_symbols" "$expected_c_abi_symbols"
for symbol in __errno_location socket socketpair bind listen accept accept4 \
    connect send recv sendto recvfrom shutdown getsockname getpeername; do
    grep -Eq "[[:space:]][TW][[:space:]]${symbol}$" "$archive_symbols" \
        || fail "archive does not define ${symbol}"
done
# The archive ratchets the aggregate selected static C surface, which
# includes the separately evidenced interface-discovery exports. Keep the
# socket artifact's negative boundary on its final candidate below instead.
for unselected in gethostbyname gethostbyaddr _Fork vfork clone \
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

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -DCRABC_SOCKET_TRANSPORT_FREESTANDING \
    -I"$ROOT_DIR/include" -nostdlib -static -Wl,--gc-sections -fno-pie -no-pie \
    -ffreestanding -fno-builtin -fno-stack-protector -Wl,-e,_start \
    -Wl,--no-undefined compat/x86_64/libc_socket_transport_probe.c \
    compat/x86_64/libc_socket_tcp_probe.c \
    compat/x86_64/libc_socket_transport_start.S "$archive" -o "$candidate"

linked_symbols "$candidate" >"$candidate_symbols"
readelf --program-headers --wide "$candidate" >"$candidate_program_headers"
readelf --dynamic --wide "$candidate" >"$candidate_dynamic" || true
readelf --relocs --wide "$candidate" >"$candidate_relocations"
objdump -d "$candidate" >"$candidate_disassembly"
for symbol in __errno_location socket socketpair bind listen accept accept4 \
    connect send recv sendto recvfrom shutdown getsockname getpeername; do
    grep -Eq "[[:space:]]${symbol}$" "$candidate_symbols" \
        || fail "candidate does not define ${symbol}"
done
if grep -Eq "[[:space:]][TW][[:space:]]ioctl$" "$candidate_symbols"; then
    fail "socket-transport candidate unexpectedly pulls generic ioctl"
fi
if grep -Eq '[[:space:]](if_nametoindex|if_indextoname|if_nameindex|if_freenameindex|getifaddrs|freeifaddrs)$' "$candidate_symbols"; then
    fail "socket-transport candidate unexpectedly pulls interface discovery"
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

# The behavior fixture exercises each entry point locally. These emitted-code
# gates additionally pin every selected wrapper to its direct x86 Linux
# syscall boundary. Together with the fixture's SOCK_CLOEXEC | SOCK_NONBLOCK
# observations on all selected descriptor-creation paths, this proves the
# Linux-5.10 direct atomic-flag path without a fcntl fallback.
assert_named_syscall socket 29
assert_named_syscall connect 2a
assert_named_syscall accept 2b
# Musl's send and recv call the public sendto and recvfrom entries.
assert_public_forward() {
    local symbol="$1" target="$2"
    local disassembly="$work_dir/${symbol}-disassembly"
    objdump -d --disassemble="$symbol" "$candidate" >"$disassembly"
    grep -Eq "(call|jmp)[[:space:]]+[0-9a-f]+ <${target}>" "$disassembly" \
        || fail "${symbol} does not reach the public ${target}"
}
assert_public_forward send sendto
assert_public_forward recv recvfrom
assert_named_syscall sendto 2c
assert_named_syscall recvfrom 2d
assert_named_syscall shutdown 30
assert_named_syscall bind 31
assert_named_syscall listen 32
assert_named_syscall getsockname 33
assert_named_syscall getpeername 34
assert_named_syscall socketpair 35
assert_named_syscall accept4 120

if "$candidate" >"$work_dir/crabc-transport.trace"; then
    :
else
    status=$?
    fail "freestanding socket transport fixture exited ${status}"
fi
if ! cmp -s "$work_dir/musl-transport.trace" "$work_dir/crabc-transport.trace"; then
    diff -u "$work_dir/musl-transport.trace" "$work_dir/crabc-transport.trace" >&2 || true
    fail "pinned-musl and freestanding candidate socket observations differ"
fi
mkdir -p "$report_dir"
cp "$work_dir/musl-transport.trace" "$report_dir/musl-transport.trace"
cp "$work_dir/crabc-transport.trace" "$report_dir/crabc-transport.trace"
evidence_dir="$(mktemp -d "$report_dir/evidence.XXXXXX")"
cp "$reference" "$candidate" "$archive" \
    "$work_dir/musl-transport.trace" "$work_dir/crabc-transport.trace" \
    "$archive_symbols" "$archive_relocations" "$candidate_symbols" \
    "$candidate_program_headers" "$candidate_dynamic" \
    "$candidate_relocations" "$candidate_disassembly" \
    "$evidence_dir/"
cp compat/x86_64/libc_socket_transport_probe.c \
    compat/x86_64/libc_socket_tcp_probe.c \
    compat/x86_64/libc_socket_transport_start.S \
    compat/x86_64/run_libc_socket_transport.sh "$evidence_dir/"
printf 'musl=0\ncrabc=0\ntrace=identical\n' >"$evidence_dir/status"
(cd "$evidence_dir" && sha256sum -- * >SHA256SUMS)

printf 'x86 static crabc-libc socket transport: PASS\n'
printf 'socket transport evidence: %s\n' "$evidence_dir"
