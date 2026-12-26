#!/usr/bin/env bash
# Native Linux/x86-64 fixed pathname-stream static evidence.
#
# One project-header fixture first runs against pinned musl 1.2.6, then links
# as a true `-nostdlib -static` candidate through the selected crabc archive.
# It proves one regular-file `r`/`w+` pathname slot, caller-buffered full I/O,
# logical positioning, fpos_t, rewind, and slot reuse across open/close errors. It is not
# fdopen/freopen, append/general mode parsing, stream allocation/registry,
# line/unbuffered buffering, general stdio, dynamic runtime, or public x86.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/source_runtime_libc.sh"

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
readonly STATIC_C_ABI_EXPORTS="$ROOT_DIR/compat/x86_64/static_c_abi_exports.txt"
readonly EXECUTION_TIMEOUT=20s
readonly INITIAL_TLS_BYTES=4096
readonly INITIAL_TLS_ALIGNMENT=64

fail() { printf 'ERROR: x86 static libc pathname stream: %s\n' "$*" >&2; exit 1; }
require_tool() { command -v "$1" >/dev/null 2>&1 || fail "requires $1"; }

assert_selected_c_abi_surface() {
    local archive_path="$1" symbols_path="$2" expected_path="$3"
    local members_path="$work_dir/selected-c-abi-members"; local -a members
    mapfile -t members < <(ar t "$archive_path" | grep -E '^c\..+\.rcgu\.o$')
    [ "${#members[@]}" -gt 0 ] || fail "archive has no crabc-libc object members"
    mkdir "$members_path"
    ( cd "$members_path"; ar x "$archive_path" "${members[@]}"; \
      nm -g --defined-only --format=posix "${members[@]}" ) |
        awk '$2 ~ /^[TWDVBR]$/ && $1 !~ /^(_R|_ZN|DW\.ref\.|anon\.)/ && $1 != "crabc_x86_64_signal_restorer" && $1 != "__crabc_x86_pthread_clone" { print $1 }' |
        sort -u >"$symbols_path"
    grep -Ev '^(#|$)' "$STATIC_C_ABI_EXPORTS" | LC_ALL=C sort -u >"$expected_path"
    if ! cmp -s "$expected_path" "$symbols_path"; then
        diff -u "$expected_path" "$symbols_path" >&2 || true
        fail "selected static C ABI export surface drifted"
    fi
}

assert_fixture_tls_capacity() {
    local tls_filesz tls_memsz tls_alignment
    read -r tls_filesz tls_memsz tls_alignment < <(
        awk '$1 == "TLS" { print $5, $6, $NF; exit }' "$candidate_program_headers"
    )
    [ -n "${tls_filesz:-}" ] || fail "candidate lacks a parsable PT_TLS segment"
    (( tls_filesz == 0 )) || fail "fixture TLS scratch cannot initialize PT_TLS data"
    (( tls_memsz > 0 && tls_memsz <= INITIAL_TLS_BYTES )) ||
        fail "fixture TLS scratch does not cover PT_TLS memsz ${tls_memsz}"
    (( tls_alignment > 0 && tls_alignment <= INITIAL_TLS_ALIGNMENT &&
       INITIAL_TLS_ALIGNMENT % tls_alignment == 0 )) ||
        fail "fixture TLS scratch is incompatible with PT_TLS alignment ${tls_alignment}"
}

[ "$(uname -s)" = Linux ] || fail "requires native Linux"
case "$(uname -m)" in x86_64|amd64) ;; *) fail "requires native x86-64" ;; esac
for tool in ar awk cargo cmp diff grep mkdir nm objdump python3 readelf rustup sha256sum sort timeout; do require_tool "$tool"; done
[ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"

bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_stdio_standard_header_abi.sh" >/dev/null

[ -n "${TMPDIR:-}" ] && [ -d "$TMPDIR" ] || fail "requires checkout-local TMPDIR"
case "$(realpath "$TMPDIR")" in "$ROOT_DIR"/.work/*) ;; *) fail "TMPDIR escapes checkout .work" ;; esac
work_dir="$(mktemp -d "$TMPDIR/crabc-x86-64-libc-stdio-path-stream.XXXXXX")"
trap 'chmod -R a+rX "$work_dir"' EXIT
printf 'x86 pathname stream evidence: %s\n' "$work_dir"
target_dir="$work_dir/cargo-target"
archive="$target_dir/x86_64-unknown-linux-musl/debug/libc.a"
reference="$work_dir/musl-path-stream-reference"
candidate="$work_dir/crabc-static-path-stream-candidate"
trace="$work_dir/header-trace"
archive_symbols="$work_dir/archive-symbols"
selected_symbols="$work_dir/selected-c-abi-symbols"
expected_symbols="$work_dir/expected-c-abi-symbols"
candidate_symbols="$work_dir/candidate-symbols"
candidate_program_headers="$work_dir/candidate-program-headers"
candidate_dynamic="$work_dir/candidate-dynamic"
candidate_relocations="$work_dir/candidate-relocations"
candidate_disassembly="$work_dir/candidate-disassembly"
errno_disassembly="$work_dir/errno-disassembly"

cd "$ROOT_DIR"
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -I"$ROOT_DIR/include" -E -H \
    compat/x86_64/libc_stdio_path_stream_probe.c >/dev/null 2>"$trace"
for header in errno.h stdio.h unistd.h features.h bits/alltypes.h; do
    grep -Fq "$ROOT_DIR/include/$header" "$trace" ||
        fail "fixture did not use the project $header header"
done
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -fno-builtin -fno-stack-protector \
    -I"$ROOT_DIR/include" compat/x86_64/libc_stdio_path_stream_probe.c \
    -o "$reference"
reference_status=0
timeout "$EXECUTION_TIMEOUT" "$reference" \
    >"$work_dir/fixed-reference.stdout" 2>"$work_dir/fixed-reference.stderr" ||
    reference_status=$?
printf '%s\n' "$reference_status" >"$work_dir/fixed-reference.status"
[ "$reference_status" -eq 0 ] || fail "pinned-musl pathname-stream fixture exited $reference_status"

build_source_runtime_libc "$target_dir/x86_64-unknown-linux-musl/debug/libc.a"
[ -f "$archive" ] || fail "cargo did not emit the x86 static libc archive"
nm -A --defined-only "$archive" >"$archive_symbols"
assert_selected_c_abi_surface "$archive" "$selected_symbols" "$expected_symbols"
# The default archive owns the same weak positioning boundary as installed
# stdio. Retain section identity: distinct relocatable functions can both
# have value zero, so address equality alone cannot prove a real alias.
readelf --symbols --wide "$archive" >"$work_dir/positioning-symbols"
readelf --symbols --wide /opt/musl-1.2.6/lib/libc.a >"$work_dir/musl-positioning-symbols"
python3 -B - "$ROOT_DIR/compat/x86_64" "$work_dir/positioning-symbols" \
    "$work_dir/musl-positioning-symbols" <<'PY'
from collections import defaultdict
from pathlib import Path
import sys
sys.path.insert(0, sys.argv[1])
from owned_stdio_alias_contract_reader import SymbolRow, same_definition

for path in map(Path, sys.argv[2:]):
    rows = defaultdict(list)
    member = ''
    for line in path.read_text(encoding='utf-8').splitlines():
        if line.startswith('File: '):
            member = line[6:]
        fields = line.split()
        if len(fields) >= 8 and fields[0].endswith(':') and fields[6] != 'UND':
            rows[fields[7]].append(SymbolRow(
                member, fields[1], fields[3], fields[4], fields[5], fields[6], fields[7],
            ))
    for name in ('fseeko', 'ftello'):
        if len(rows[name]) != 1 or len(rows['__' + name]) != 1:
            raise SystemExit(f'{path}: expected unique positioning definitions for {name}')
        public, internal = rows[name][0], rows['__' + name][0]
        if (public.symbol_type, public.binding, public.visibility) != ('FUNC', 'WEAK', 'DEFAULT'):
            raise SystemExit(f'{path}: {name} must be FUNC WEAK DEFAULT')
        if (internal.symbol_type, internal.binding, internal.visibility) != ('FUNC', 'GLOBAL', 'HIDDEN'):
            raise SystemExit(f'{path}: __{name} must be FUNC GLOBAL HIDDEN')
        if not same_definition(public, internal):
            raise SystemExit(f'{path}: {name} must alias its hidden positioning body')
PY
for symbol in __errno_location __crabc_x86_static_tls_bootstrap close fclose fopen \
    fgetpos fseek fseeko fsetpos ftell ftello rewind setvbuf; do
    grep -Eq "[[:space:]][TW][[:space:]]${symbol}$" "$archive_symbols" ||
        fail "archive does not define ${symbol}"
done
for unselected in fdopen freopen setbuf setbuffer setlinebuf fmemopen \
    open_memstream fopencookie popen pclose flockfile ftrylockfile funlockfile; do
    if grep -Eq "[[:space:]][TW][[:space:]]${unselected}$" "$archive_symbols"; then
        fail "archive accidentally exports unselected ${unselected}"
    fi
done
readelf --relocs --wide "$archive" >"$work_dir/archive-relocations"
grep -Eq 'R_X86_64_TPOFF(32|64)?' "$work_dir/archive-relocations" ||
    fail "archive errno lacks an initial-TLS TPOFF relocation"

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -DCRABC_STDIO_PATH_STREAM_FREESTANDING \
    -I"$ROOT_DIR/include" -nostdlib -static -fno-pie -no-pie -ffreestanding \
    -fno-builtin -fno-stack-protector -Wl,-e,_start -Wl,--no-undefined \
    compat/x86_64/libc_stdio_path_stream_probe.c \
    compat/x86_64/libc_stdio_path_stream_start.S "$archive" -o "$candidate"
linked_symbols "$candidate" "$archive" >"$candidate_symbols"
readelf --program-headers --wide "$candidate" >"$candidate_program_headers"
readelf --dynamic --wide "$candidate" >"$candidate_dynamic" || true
readelf --relocs --wide "$candidate" >"$candidate_relocations"
objdump -d "$candidate" >"$candidate_disassembly"
for symbol in close fclose fopen fgetpos fseek fseeko fsetpos ftell ftello rewind setvbuf \
    fread fwrite fgetc fputc fflush fileno lseek; do
    grep -Eq "[[:space:]]${symbol}$" "$candidate_symbols" ||
        fail "candidate lacks ${symbol}"
done
if awk '$7 == "UND" && NF >= 8 { print }' "$candidate_symbols" | grep . >/dev/null; then
    fail "candidate retains an unresolved symbol"
fi
if grep -Eq 'Requesting program interpreter|INTERP|NEEDED' "$candidate_program_headers" "$candidate_dynamic"; then
    fail "candidate selected a dynamic runtime"
fi
grep -Eq '[[:space:]]TLS[[:space:]]' "$candidate_program_headers" ||
    fail "candidate lacks the selected errno TLS segment"
assert_fixture_tls_capacity
if grep -Eq 'TLSGD|TLSLD|TLSDESC|GOTTPOFF|DTPMOD(64)?|DTPOFF(32|64)?|__tls_get_addr' \
    "$candidate_relocations" "$candidate_symbols" "$candidate_disassembly"; then
    fail "candidate retains a dynamic TLS model"
fi
objdump -d --disassemble=__errno_location "$candidate" >"$errno_disassembly"
grep -Eq '%fs:0x0|%fs:-' "$errno_disassembly" ||
    fail "candidate errno does not use direct fs initial TLS"
grep -Eq 'call.*__crabc_x86_static_tls_bootstrap' \
    compat/x86_64/libc_stdio_path_stream_start.S ||
    fail "fixture start does not delegate first-thread TLS to libc"
grep -Eq '[[:space:]]syscall$' "$candidate_disassembly" ||
    fail "candidate lacks a direct Linux syscall instruction"
for syscall_name in SYS_OPEN SYS_CLOSE SYS_LSEEK; do
    grep -Fq "raw_syscall::$syscall_name" \
        "$ROOT_DIR/libc/src/c_abi/x86_64/stdio_standard.rs" ||
        fail "pathname stream implementation omits raw ${syscall_name} ownership"
done
candidate_status=0
timeout "$EXECUTION_TIMEOUT" "$candidate" \
    >"$work_dir/fixed-candidate.stdout" 2>"$work_dir/fixed-candidate.stderr" ||
    candidate_status=$?
printf '%s\n' "$candidate_status" >"$work_dir/fixed-candidate.status"
for suffix in stdout stderr status; do
    cmp "$work_dir/fixed-reference.$suffix" "$work_dir/fixed-candidate.$suffix" ||
        fail "fixed pathname-stream $suffix differs from pinned musl"
done

# The default archive above deliberately has only one fixed path slot. Build
# the separately selected owned runtime for a same-object musl comparison of
# adopted descriptors, pathname replacement, update transitions, and lifetime.
owned_probe="$ROOT_DIR/compat/x86_64/libc_stdio_path_stream_owned_probe.c"
owned_object="$work_dir/path-stream-owned.o"
owned_reference="$work_dir/musl-owned-path-stream-reference"
owned_candidate="$work_dir/crabc-owned-path-stream-candidate"
owned_sysroot="$work_dir/owned-sysroot"
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -I"$ROOT_DIR/include" -E -H \
    "$owned_probe" >/dev/null 2>"$work_dir/owned-header-trace"
for header in errno.h fcntl.h stdio.h string.h unistd.h; do
    grep -Fq "$ROOT_DIR/include/$header" "$work_dir/owned-header-trace" ||
        fail "owned fixture did not use the project $header header"
done
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -I"$ROOT_DIR/include" \
    -fno-builtin -fno-stack-protector -c "$owned_probe" -o "$owned_object"
"$ORACLE_CC" -static -fno-pie -no-pie "$owned_object" -o "$owned_reference"
python3 -B "$ROOT_DIR/scripts/build_x86_64_owned_sysroot.py" \
    --output "$owned_sysroot" >"$work_dir/owned-sysroot-build.json"
( cd "$work_dir"; "$owned_sysroot/bin/crabc-cc" -static \
    --link-receipt path-stream-owned.crabc-link.json \
    "$owned_object" -o "$owned_candidate" )
readelf --program-headers --wide "$owned_candidate" >"$work_dir/owned-candidate-program-headers"
readelf --dynamic --wide "$owned_candidate" >"$work_dir/owned-candidate-dynamic" || true
if grep -Eq 'Requesting program interpreter|INTERP|NEEDED' \
    "$work_dir/owned-candidate-program-headers" "$work_dir/owned-candidate-dynamic"; then
    fail "owned candidate selected a dynamic runtime"
fi
for runtime in reference candidate; do
    if [ "$runtime" = reference ]; then owned_program="$owned_reference"; else owned_program="$owned_candidate"; fi
    set +e
    timeout "$EXECUTION_TIMEOUT" "$owned_program" \
        "$work_dir/path-a" "$work_dir/path-b" "$work_dir/missing" \
        >"$work_dir/owned-$runtime.stdout" 2>"$work_dir/owned-$runtime.stderr"
    owned_status=$?
    set -e
    printf '%s\n' "$owned_status" >"$work_dir/owned-$runtime.status"
    [ "$owned_status" -eq 0 ] || fail "$runtime owned pathname-stream fixture exited $owned_status"
done
for suffix in stdout stderr status; do
    cmp "$work_dir/owned-reference.$suffix" "$work_dir/owned-candidate.$suffix" ||
        fail "owned pathname-stream $suffix differs from pinned musl"
done

lifetime_probe="$ROOT_DIR/compat/x86_64/libc_stdio_path_stream_lifetime_probe.c"
lifetime_object="$work_dir/path-stream-lifetime.o"
lifetime_reference="$work_dir/musl-path-stream-lifetime-reference"
lifetime_candidate="$work_dir/crabc-path-stream-lifetime-candidate"
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -I"$ROOT_DIR/include" -E -H \
    "$lifetime_probe" >/dev/null 2>"$work_dir/lifetime-header-trace"
for header in errno.h fcntl.h stdio.h string.h sys/stat.h unistd.h; do
    grep -Fq "$ROOT_DIR/include/$header" "$work_dir/lifetime-header-trace" ||
        fail "lifetime fixture did not use the project $header header"
done
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -I"$ROOT_DIR/include" \
    -fno-builtin -fno-stack-protector -c "$lifetime_probe" -o "$lifetime_object"
"$ORACLE_CC" -static -fno-pie -no-pie "$lifetime_object" -o "$lifetime_reference"
( cd "$work_dir"; "$owned_sysroot/bin/crabc-cc" -static \
    --link-receipt path-stream-lifetime.crabc-link.json \
    "$lifetime_object" -o "$lifetime_candidate" )
readelf --program-headers --wide "$lifetime_candidate" >"$work_dir/lifetime-candidate-program-headers"
readelf --dynamic --wide "$lifetime_candidate" >"$work_dir/lifetime-candidate-dynamic" || true
if grep -Eq 'Requesting program interpreter|INTERP|NEEDED' \
    "$work_dir/lifetime-candidate-program-headers" "$work_dir/lifetime-candidate-dynamic"; then
    fail "lifetime candidate selected a dynamic runtime"
fi

for scenario in buffered-reopen adopted-position null-append failed-reopen adopted-read-error; do
    for runtime in reference candidate; do
        if [ "$runtime" = reference ]; then
            program="$lifetime_reference"
        else
            program="$lifetime_candidate"
        fi
        status=0
        LC_ALL=C timeout "$EXECUTION_TIMEOUT" "$program" "$scenario" \
            "$work_dir/$scenario-$runtime-first" \
            "$work_dir/$scenario-$runtime-second" \
            >"$work_dir/$scenario-$runtime.stdout" \
            2>"$work_dir/$scenario-$runtime.stderr" || status=$?
        printf '%s\n' "$status" >"$work_dir/$scenario-$runtime.status"
    done
    for suffix in stdout stderr status; do
        cmp "$work_dir/$scenario-reference.$suffix" \
            "$work_dir/$scenario-candidate.$suffix" ||
            fail "$scenario $suffix differs from pinned musl"
    done
    [ "$(cat "$work_dir/$scenario-reference.status")" = 0 ] ||
        fail "$scenario pinned-musl fixture failed"
done
(
    cd "$work_dir"
    sha256sum cargo-target/x86_64-unknown-linux-musl/debug/libc.a \
        musl-path-stream-reference crabc-static-path-stream-candidate \
        musl-owned-path-stream-reference crabc-owned-path-stream-candidate \
        path-stream-owned.o path-stream-owned.crabc-link.json \
        musl-path-stream-lifetime-reference \
        crabc-path-stream-lifetime-candidate path-stream-lifetime.o \
        path-stream-lifetime.crabc-link.json owned-sysroot-build.json \
        *-reference.stdout *-reference.stderr *-reference.status \
        *-candidate.stdout *-candidate.stderr *-candidate.status \
        >lifetime-products-and-streams.sha256
    sha256sum -c lifetime-products-and-streams.sha256 >/dev/null
)

printf 'x86 static crabc-libc fixed and owned pathname streams: PASS; evidence: %s\n' "$work_dir"
