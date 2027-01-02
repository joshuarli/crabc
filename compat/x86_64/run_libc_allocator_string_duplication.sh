#!/usr/bin/env bash
# Native Linux/x86-64 opt-in crabc-libc C-string-duplication evidence.
#
# Pinned musl supplies the reference only; the candidate is the source-sealed owned
# static product with the bitmap allocator and its own startup.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/source_runtime_libc.sh"

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
# Weak compiler and personality names that stay local and undefined in a static link.
readonly TOOLCHAIN_LOCAL_UNDEFINED="_ITM_deregisterTMCloneTable _ITM_registerTMCloneTable __cxa_finalize __deregister_frame_info __register_frame_info"

fail() {
    printf 'ERROR: x86 static libc allocator string duplication: %s\n' "$*" >&2
    exit 1
}

require_tool() {
    command -v "$1" >/dev/null 2>&1 || fail "requires $1"
}

[ "$(uname -s)" = Linux ] || fail "requires native Linux"
case "$(uname -m)" in
    x86_64|amd64) ;;
    *) fail "requires native x86-64" ;;
esac
for tool in ar awk cargo grep nm objdump readelf rustup sort; do
    require_tool "$tool"
done
[ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"

bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh" >/dev/null

work_dir="$(mktemp -d "${TMPDIR:?}/crabc-x86-64-libc-allocator-string-duplication.XXXXXX")"
trap 'rm -rf -- "$work_dir"' EXIT
product="$work_dir/static-product"
archive="$product/usr/lib/libc.a"
reference="$work_dir/pinned-musl-string-duplication-reference"
candidate="$work_dir/crabc-string-duplication-candidate"
header_trace="$work_dir/header-trace"
link_map="$work_dir/candidate.map"
candidate_symbols="$work_dir/candidate-symbols"
candidate_program_headers="$work_dir/candidate-program-headers"
candidate_dynamic="$work_dir/candidate-dynamic"
candidate_relocations="$work_dir/candidate-relocations"
candidate_disassembly="$work_dir/candidate-disassembly"

cd "$ROOT_DIR"
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -I"$ROOT_DIR/include" -E -H \
    compat/x86_64/libc_allocator_string_duplication_probe.c \
    >/dev/null 2>"$header_trace"
for header in errno.h stddef.h stdint.h stdlib.h string.h sys/mman.h \
    sys/syscall.h bits/alltypes.h bits/syscall.h; do
    grep -Fq "$ROOT_DIR/include/$header" "$header_trace" \
        || fail "fixture did not use project $header"
done

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -fno-builtin -fno-stack-protector \
    -I"$ROOT_DIR/include" compat/x86_64/libc_allocator_string_duplication_probe.c \
    -o "$reference"
env -i LC_ALL=C TZ=UTC "$reference" \
    || fail "pinned-musl string-duplication reference failed"

# Verify that the owned product's Cargo closure really selects this client.
python3 -B - "$ROOT_DIR/libc/Cargo.toml" <<'PYFEATURE'
import sys, tomllib
with open(sys.argv[1], "rb") as stream:
    features = tomllib.load(stream)["features"]
assert "x86-allocator-string-duplication" in features["x86-owned-static-runtime"]
PYFEATURE
python3 -B "$ROOT_DIR/scripts/build_x86_64_owned_sysroot.py" --output "$product" >"$work_dir/build.log"
PYTHONPATH="$ROOT_DIR/compat/x86_64" python3 -B -c \
    'import sys; from pathlib import Path; import owned_posix_product_evidence as p; p._validate_static_product(Path(sys.argv[1]))' "$product"
nm -A --defined-only "$archive" >"$work_dir/archive-symbols"
for symbol in strdup strndup malloc free; do
    grep -Eq "[[:space:]][TW][[:space:]]${symbol}$" "$work_dir/archive-symbols" \
        || fail "owned archive lacks $symbol"
done
readelf --symbols --wide "$archive" >"$work_dir/archive-elf-symbols"
for symbol in strdup strndup; do
    awk -v symbol="$symbol" '$4 == "FUNC" && $5 == "GLOBAL" && $8 == symbol { found = 1 }
        END { exit(found ? 0 : 1) }' "$work_dir/archive-elf-symbols" \
        || fail "owned archive $symbol is not a strong global function"
done
awk '$4 == "FUNC" && $5 == "WEAK" && $8 == "malloc" { found = 1 }
     END { exit(found ? 0 : 1) }' "$work_dir/archive-elf-symbols" \
    || fail "owned archive malloc lost its weak binding"
"$product/bin/crabc-cc" -std=c11 -D_GNU_SOURCE -fno-builtin -fno-stack-protector \
    -c compat/x86_64/libc_allocator_string_duplication_probe.c -o "$work_dir/probe.o"
mold -static --no-dynamic-linker --no-undefined --eh-frame-hdr --gc-sections \
    -z relro -z now -e _start -Map "$link_map" \
    "$product/usr/lib/crt1.o" "$product/usr/lib/crti.o" "$work_dir/probe.o" \
    "$archive" "$product/usr/lib/libcrabc-builtins.a" "$product/usr/lib/crtn.o" -o "$candidate"

linked_symbols "$candidate" "$archive" >"$candidate_symbols"
readelf --program-headers --wide "$candidate" >"$candidate_program_headers"
readelf --dynamic --wide "$candidate" >"$candidate_dynamic" || true
readelf --relocs --wide "$candidate" >"$candidate_relocations"
objdump -d "$candidate" >"$candidate_disassembly"

for symbol in strdup strndup malloc free; do
    grep -Eq "[[:space:]]${symbol}$" "$candidate_symbols" \
        || fail "candidate lacks crabc string-duplication symbol $symbol"
done
if grep -Eq 'libc\.a\((strdup|strndup|aligned_alloc|calloc|free|malloc|memalign|posix_memalign|realloc|reallocarray|valloc)\.lo\)' \
    "$link_map"; then
    fail "candidate selected a pinned-musl duplication or allocator implementation"
fi
if awk -v allow="$TOOLCHAIN_LOCAL_UNDEFINED" '$7 == "UND" && NF >= 8 && !($5 == "LOCAL" && (index(" " allow " ", " " $8 " ") > 0 || $8 == "_PROCEDURE_LINKAGE_TABLE_" || $8 == "__rela_iplt_start" || $8 == "__rela_iplt_end")) { print }' "$candidate_symbols" | grep . >/dev/null; then
    fail "candidate has unresolved symbols"
fi
if grep -Eq 'Requesting program interpreter|INTERP|NEEDED' \
    "$candidate_program_headers" "$candidate_dynamic"; then
    fail "candidate is dynamic"
fi
if grep -Eq 'TLSGD|TLSLD|TLSDESC|DTPMOD(64)?|DTPOFF(32|64)?|__tls_get_addr' \
    "$candidate_relocations" "$candidate_symbols" "$candidate_disassembly"; then
    fail "candidate retains a dynamic TLS model"
fi
grep -Eq '[[:space:]]TLS[[:space:]]' "$candidate_program_headers" \
    || fail "candidate lacks the allocator and errno static TLS image"
if grep -Eqi 'glibc|ld-linux|libc\.so\.6' "$candidate_program_headers" \
    "$candidate_dynamic" "$link_map"; then
    fail "candidate selected glibc"
fi

env -i LC_ALL=C TZ=UTC "$candidate" \
    || fail "crabc string-duplication candidate failed"

printf 'x86 static libc allocator string duplication: PASS\n'
