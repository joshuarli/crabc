#!/usr/bin/env bash
# Native Linux/x86-64 bounded static pthread task-name evidence.
#
# The same GNU project-header fixture first executes through pinned musl, then
# a dependency-free crabc archive and -nostdlib -static candidate. It selects
# selected main, worker self, and a parked live worker through Linux's
# task-comm operations.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/source_runtime_libc.sh"

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
readonly STATIC_C_ABI_EXPORTS="$ROOT_DIR/compat/x86_64/static_c_abi_exports.txt"

fail() {
    printf 'ERROR: x86 static pthread task name: %s\n' "$*" >&2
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
    grep -Ev '^(#|$)' "$STATIC_C_ABI_EXPORTS" | LC_ALL=C sort -u >"$expected_path"
    if ! cmp -s "$expected_path" "$symbols_path"; then
        diff -u "$expected_path" "$symbols_path" >&2 || true
        fail "selected static C ABI export surface drifted"
    fi
}

assert_pthread_name_path() {
    local symbol
    local option
    local disassembly

    for symbol in pthread_setname_np pthread_getname_np; do
        case "$symbol" in
            pthread_setname_np) option=0xf ;;
            pthread_getname_np) option=0x10 ;;
        esac
        disassembly="$work_dir/${symbol}-disassembly"
        objdump -d --disassemble="$symbol" "$candidate" >"$disassembly"
        grep -Eq '\$0x9d(,|[[:space:]]|$)' "$disassembly" ||
            fail "$symbol lacks fixed prctl syscall 157"
        grep -Eq "\\\$$option(,|[[:space:]]|\\$)" "$disassembly" ||
            fail "$symbol lacks its fixed prctl option $option"
        grep -Eq '[[:space:]]syscall([[:space:]]|$)' "$disassembly" ||
            fail "$symbol lacks a direct prctl syscall"
    done
}

require_native_linux_x86_64
for tool in ar awk cargo chmod cmp diff grep mkdir nm objdump python3 readelf rustup sha256sum sort; do
    require_tool "$tool"
done
[ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"

bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_pthread_c11_header_abi.sh" >/dev/null

mkdir -p "$ROOT_DIR/.work/x86_64/tmp"
work_dir="$(mktemp -d "$ROOT_DIR/.work/x86_64/tmp/crabc-x86-64-pthread-name.XXXXXX")"
chmod 755 "$work_dir"
cleanup_work_dir() {
    local status=$?
    trap - EXIT
    printf 'x86 static pthread task name raw evidence: %s\n' "$work_dir" >&2
    exit "$status"
}
trap cleanup_work_dir EXIT
reference="$work_dir/musl-pthread-name-reference"
candidate="$work_dir/crabc-static-pthread-name-candidate"
source_runtime_helper="$ROOT_DIR/compat/x86_64/native_static_source_runtime_closure.py"
source_runtime_work="tmp/${work_dir##*/}/source-runtime"
source_runtime_receipt="$work_dir/source-runtime/receipt.json"
candidate_link_map="$work_dir/candidate.map"
candidate_link_trace="$work_dir/candidate.trace"
header_trace="$work_dir/header-trace"
archive_symbols="$work_dir/archive-symbols"
archive_elf_symbols="$work_dir/archive-elf-symbols"
selected_symbols="$work_dir/selected-symbols"
expected_symbols="$work_dir/expected-symbols"
archive_relocations="$work_dir/archive-relocations"
archive_disassembly="$work_dir/archive-disassembly"
candidate_symbols="$work_dir/candidate-symbols"
candidate_headers="$work_dir/candidate-program-headers"
candidate_dynamic="$work_dir/candidate-dynamic"
candidate_relocations="$work_dir/candidate-relocations"
candidate_disassembly="$work_dir/candidate-disassembly"
errno_disassembly="$work_dir/errno-disassembly"

cd "$ROOT_DIR"
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -I"$ROOT_DIR/include" -E -H \
    compat/x86_64/libc_pthread_name_probe.c >/dev/null 2>"$header_trace"
for header in errno.h pthread.h stdint.h sys/prctl.h sys/syscall.h bits/alltypes.h \
    bits/syscall.h; do
    grep -Fq "$ROOT_DIR/include/$header" "$header_trace" ||
        fail "fixture did not use project $header"
done

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -pthread -fno-builtin -fno-stack-protector \
    -I"$ROOT_DIR/include" compat/x86_64/libc_pthread_name_probe.c \
    -o "$reference"
reference_status=0
"$reference" >"$work_dir/musl.stdout" 2>"$work_dir/musl.stderr" || reference_status=$?
[ "$reference_status" -eq 0 ] || fail "pinned-musl pthread task-name fixture exited ${reference_status}"

archive="$(python3 "$source_runtime_helper" build \
    --work "$source_runtime_work" --features '' --print-archive)"
[ -f "$archive" ] || fail "cargo did not emit the x86 static libc archive"
[ -f "$source_runtime_receipt" ] || fail "source-built libc lacks runtime closure receipt"

nm -A --defined-only "$archive" >"$archive_symbols"
readelf --symbols --wide "$archive" >"$archive_elf_symbols"
assert_selected_c_abi_surface "$archive" "$selected_symbols" "$expected_symbols"
for symbol in __errno_location __crabc_x86_static_tls_bootstrap \
    pthread_setname_np pthread_getname_np pthread_self; do
    grep -Eq "[[:space:]][TW][[:space:]]${symbol}$" "$archive_symbols" ||
        fail "archive does not define ${symbol}"
done
grep -Eq 'GLOBAL +HIDDEN +.*__crabc_x86_static_tls_bootstrap$' "$archive_elf_symbols" ||
    fail "archive Static Initial TLS v1 bootstrap is not hidden"
readelf --relocs --wide "$archive" >"$archive_relocations"
objdump -dr "$archive" >"$archive_disassembly"
grep -Eq 'R_X86_64_TPOFF(32|64)?' "$archive_relocations" ||
    fail "archive errno lacks initial-TLS relocation"
if grep -Eq 'TLSGD|TLSLD|TLSDESC|GOTTPOFF|DTPMOD(64)?|__tls_get_addr|crabc_core|crabc_allocator|sha_crypt' \
    "$archive_relocations" "$archive_disassembly"; then
    fail "archive selects dynamic TLS or an unowned runtime dependency"
fi
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -DCRABC_PTHREAD_NAME_FREESTANDING \
    -I"$ROOT_DIR/include" -nostdlib -static -fno-pie -no-pie \
    -ffreestanding -fno-builtin -fno-stack-protector -Wl,-e,_start \
    -Wl,--no-undefined -Wl,--gc-sections -Wl,-Map,"$candidate_link_map" \
    -Wl,--trace-symbol=rust_eh_personality \
    compat/x86_64/libc_pthread_name_probe.c \
    compat/x86_64/libc_pthread_name_start.S "$archive" -o "$candidate" \
    2>"$candidate_link_trace"
python3 "$source_runtime_helper" audit-final-link \
    --receipt "$source_runtime_receipt" --candidate "$candidate" \
    --link-map "$candidate_link_map" --trace "$candidate_link_trace" \
    --label pthread-name

linked_symbols "$candidate" "$archive" >"$candidate_symbols"
readelf --program-headers --wide "$candidate" >"$candidate_headers"
readelf --dynamic --wide "$candidate" >"$candidate_dynamic" || true
readelf --relocs --wide "$candidate" >"$candidate_relocations"
objdump -d "$candidate" >"$candidate_disassembly"
for symbol in __errno_location __crabc_x86_static_tls_bootstrap \
    pthread_setname_np pthread_getname_np pthread_self; do
    grep -Eq "[[:space:]]${symbol}$" "$candidate_symbols" ||
        fail "candidate does not define ${symbol}"
done
unresolved_symbols="$(awk '$7 == "UND" && NF >= 8 && !($5 == "LOCAL" && $8 == "__crabc_x86_64_fixed_graph_dlfcn_v1") { print }' "$candidate_symbols")"
if [ -n "$unresolved_symbols" ]; then
    printf '%s\n' "$unresolved_symbols" >&2
    fail "candidate retains an unresolved symbol"
fi
if grep -Eq 'Requesting program interpreter|INTERP' "$candidate_headers" ||
    grep -Eq 'NEEDED' "$candidate_dynamic"; then
    fail "candidate selected a dynamic runtime"
fi
grep -Eq '[[:space:]]TLS[[:space:]]' "$candidate_headers" ||
    fail "candidate lacks selected errno TLS"
if grep -Eq 'TLSGD|TLSLD|TLSDESC|GOTTPOFF|DTPMOD(64)?|DTPOFF(32|64)?|__tls_get_addr' \
    "$candidate_relocations" "$candidate_symbols" "$candidate_disassembly"; then
    fail "candidate retains a dynamic TLS model"
fi
if grep -Eq 'crabc_core|crabc_allocator|sha_crypt' \
    "$candidate_symbols" "$candidate_disassembly"; then
    fail "candidate selects an unowned runtime dependency"
fi
objdump -d --disassemble=__errno_location "$candidate" >"$errno_disassembly"
grep -Eq '%fs:0x0|%fs:-' "$errno_disassembly" ||
    fail "candidate errno does not use direct fs initial TLS"

assert_pthread_name_path

candidate_status=0
"$candidate" >"$work_dir/crabc.stdout" 2>"$work_dir/crabc.stderr" || candidate_status=$?
printf 'musl_exit=%s\ncrabc_exit=%s\n' "$reference_status" "$candidate_status" \
    >"$work_dir/exit-status"
(
    cd "$work_dir"
    sha256sum musl-pthread-name-reference crabc-static-pthread-name-candidate \
        musl.stdout musl.stderr crabc.stdout crabc.stderr exit-status \
        >hashes.sha256
)
[ "$candidate_status" -eq 0 ] || fail "freestanding pthread task-name fixture exited ${candidate_status}"
cmp "$work_dir/musl.stdout" "$work_dir/crabc.stdout" ||
    fail "musl/crabc task-name observation streams differ"
cmp "$work_dir/musl.stderr" "$work_dir/crabc.stderr" ||
    fail "musl/crabc task-name error streams differ"
for marker in self-max15 self-empty self-zero-buffer self-restore \
    other-read-initial other-max15 other-too-long other-short-buffer \
    other-zero-buffer other-empty worker-self-observed-empty; do
    grep -Fxq "$marker" "$work_dir/musl.stdout" ||
        fail "oracle observation stream lacks $marker"
done

printf 'x86 static crabc-libc pthread task name: PASS\n'
