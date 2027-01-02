#!/usr/bin/env bash
# Native Linux/x86-64 private POSIX spawn file-actions lifecycle evidence.
#
# Pinned musl supplies the reference only. The candidate runs the complete
# file-actions lifecycle on the source-sealed owned bitmap product.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/source_runtime_libc.sh"
export LC_ALL=C

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
# Weak compiler and personality names that stay local and undefined in a static link.
readonly TOOLCHAIN_LOCAL_UNDEFINED="_ITM_deregisterTMCloneTable _ITM_registerTMCloneTable __cxa_finalize __deregister_frame_info __register_frame_info"

fail() { printf 'ERROR: x86 static libc spawn file-actions: %s\n' "$*" >&2; exit 1; }
require_tool() { command -v "$1" >/dev/null 2>&1 || fail "requires $1"; }
[ "$(uname -s)" = Linux ] || fail "requires native Linux"
case "$(uname -m)" in x86_64|amd64) ;; *) fail "requires native x86-64" ;; esac
for tool in ar awk cargo cmp grep nm objdump readelf rustup sort; do require_tool "$tool"; done
[ -x "$ORACLE_CC" ] || fail "missing pinned musl compiler"

bash "$ROOT_DIR/compat/x86_64/run_posix_spawn_file_actions_header_abi.sh"
bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh" >/dev/null

work_dir="$(mktemp -d "${TMPDIR:?}/libc-posix-spawn-file-actions.XXXXXX")"
trap 'rm -rf -- "$work_dir"' EXIT
report_dir="$work_dir/report"
mkdir -p "$report_dir"
reference_stdout="$report_dir/reference.stdout"
reference_stderr="$report_dir/reference.stderr"
reference_status="$report_dir/reference.status"
candidate_stdout="$report_dir/candidate.stdout"
candidate_stderr="$report_dir/candidate.stderr"
candidate_status="$report_dir/candidate.status"
expected_stdout="$report_dir/expected.stdout"
rm -f "$reference_stdout" "$reference_stderr" "$reference_status" \
    "$candidate_stdout" "$candidate_stderr" "$candidate_status"
cat >"$expected_stdout" <<'EOF'
action 2 3 11 0 0 -
action 1 3 0 0 0 -
action 3 3 0 577 384 /tmp/crabc-spawn-first
action 2 1 3 0 0 -
action 1 3 0 0 0 -
action 3 3 0 0 0 /tmp/crabc-spawn-second
action 2 2 3 0 0 -
EOF
product="$work_dir/static-product"
archive="$product/usr/lib/libc.a"
reference="$work_dir/musl-spawn-file-actions-reference"
candidate="$work_dir/crabc-spawn-file-actions-candidate"
link_map="$work_dir/candidate.map"
candidate_symbols="$work_dir/candidate-symbols"
candidate_program_headers="$work_dir/candidate-program-headers"
candidate_dynamic="$work_dir/candidate-dynamic"
candidate_relocations="$work_dir/candidate-relocations"
candidate_disassembly="$work_dir/candidate-disassembly"

cd "$ROOT_DIR"
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -fno-builtin -fno-stack-protector \
    -I"$ROOT_DIR/include" compat/x86_64/libc_posix_spawn_file_actions_probe.c \
    -o "$reference"
if env -i LC_ALL=C TZ=UTC "$reference" >"$reference_stdout" 2>"$reference_stderr"; then
    printf '0\n' >"$reference_status"
else
    result=$?
    printf '%s\n' "$result" >"$reference_status"
    fail "pinned-musl reference failed (status $result)"
fi
cmp -s "$expected_stdout" "$reference_stdout" \
    || fail "pinned-musl reference action records differ from expected bytes"
[ ! -s "$reference_stderr" ] || fail "pinned-musl reference wrote stderr"

# Owned runtime selects the same file-actions provider as this feature.
python3 -B - "$ROOT_DIR" <<'PYFEATURE'
from pathlib import Path
import sys, tomllib
root = Path(sys.argv[1])
with (root / "libc/Cargo.toml").open("rb") as stream:
    features = tomllib.load(stream)["features"]
assert "x86-allocator-runtime" in features["x86-posix-spawn-file-actions"]
target = (root / "libc/src/c_abi/x86_64/static_c_abi.rs").read_text()
assert '#[cfg(any(feature = "x86-posix-spawn-file-actions", crabc_x86_owned_runtime))]' in target
PYFEATURE
python3 -B "$ROOT_DIR/scripts/build_x86_64_owned_sysroot.py" --output "$product" >"$work_dir/build.log"
PYTHONPATH="$ROOT_DIR/compat/x86_64" python3 -B -c \
    'import sys; from pathlib import Path; import owned_posix_product_evidence as p; p._validate_static_product(Path(sys.argv[1]))' "$product"
nm -A --defined-only "$archive" >"$work_dir/archive-symbols"
for symbol in posix_spawn_file_actions_init posix_spawn_file_actions_destroy \
    posix_spawn_file_actions_addclose posix_spawn_file_actions_adddup2 \
    posix_spawn_file_actions_addopen posix_spawn_file_actions_addchdir_np \
    posix_spawn_file_actions_addfchdir_np malloc free; do
    grep -Eq "[[:space:]][TW][[:space:]]${symbol}$" "$work_dir/archive-symbols" \
        || fail "owned archive lacks $symbol"
done
"$product/bin/crabc-cc" -std=c11 -D_GNU_SOURCE -fno-builtin -fno-stack-protector \
    -c compat/x86_64/libc_posix_spawn_file_actions_probe.c -o "$work_dir/probe.o"
mold -static --no-dynamic-linker --no-undefined --eh-frame-hdr --gc-sections \
    -z relro -z now -e _start -Map "$link_map" \
    "$product/usr/lib/crt1.o" "$product/usr/lib/crti.o" "$work_dir/probe.o" \
    "$archive" "$product/usr/lib/libcrabc-builtins.a" "$product/usr/lib/crtn.o" -o "$candidate"

linked_symbols "$candidate" "$archive" >"$candidate_symbols"
readelf --program-headers --wide "$candidate" >"$candidate_program_headers"
readelf --dynamic --wide "$candidate" >"$candidate_dynamic" || true
readelf --relocs --wide "$candidate" >"$candidate_relocations"
objdump -d "$candidate" >"$candidate_disassembly"
for symbol in posix_spawn_file_actions_init posix_spawn_file_actions_destroy \
    posix_spawn_file_actions_addclose posix_spawn_file_actions_adddup2 \
    posix_spawn_file_actions_addopen posix_spawn_file_actions_addchdir_np \
    posix_spawn_file_actions_addfchdir_np; do
    grep -Eq "[[:space:]]${symbol}$" "$candidate_symbols" ||
        fail "candidate lacks $symbol"
done
if grep -Eq 'libc\.a\((aligned_alloc|calloc|free|libc_calloc|lite_malloc|malloc|malloc_usable_size|memalign|posix_memalign|realloc|reallocarray|replaced|valloc)\.lo\)' \
    "$link_map"; then
    fail "candidate selected a pinned-musl allocator implementation"
fi
if grep -Eq 'libc\.a\(posix_spawn_file_actions_(init|addclose|adddup2|addopen|addchdir|addfchdir|destroy)\.lo\)' \
    "$link_map"; then
    fail "candidate selected a pinned-musl file-actions implementation"
fi
if awk -v allow="$TOOLCHAIN_LOCAL_UNDEFINED" '$7 == "UND" && NF >= 8 && !($5 == "LOCAL" && (index(" " allow " ", " " $8 " ") > 0 || $8 == "_PROCEDURE_LINKAGE_TABLE_" || $8 == "__rela_iplt_start" || $8 == "__rela_iplt_end")) { print }' "$candidate_symbols" | grep . >/dev/null; then
    fail "candidate has unresolved symbols"
fi
if grep -Eq 'Requesting program interpreter|INTERP|NEEDED' \
    "$candidate_program_headers" "$candidate_dynamic"; then
    fail "candidate is dynamic"
fi
if grep -Eq 'TLSGD|TLSLD|TLSDESC|GOTTPOFF|DTPMOD(64)?|DTPOFF(32|64)?|__tls_get_addr' \
    "$candidate_relocations" "$candidate_symbols" \
    "$candidate_disassembly"; then
    fail "candidate retains dynamic TLS"
fi
grep -Eq '[[:space:]]TLS[[:space:]]' "$candidate_program_headers" \
    || fail "candidate lacks the selected allocator and errno static TLS image"
if grep -Eq 'sha_crypt' "$candidate_symbols" "$candidate_disassembly"; then
    fail "candidate selects an unowned runtime dependency"
fi
if grep -Eq '[[:space:]](posix_spawn|posix_spawnp|fork|vfork|clone|execve|posix_spawnattr_setflags)$' \
    "$candidate_symbols"; then
    fail "candidate leaked an execution or separately owned spawn entry"
fi
if env -i LC_ALL=C TZ=UTC "$candidate" >"$candidate_stdout" 2>"$candidate_stderr"; then
    printf '0\n' >"$candidate_status"
else
    result=$?
    printf '%s\n' "$result" >"$candidate_status"
    fail "owned candidate failed (status $result)"
fi
cmp -s "$expected_stdout" "$candidate_stdout" \
    || fail "owned candidate action records differ from expected bytes"
cmp -s "$reference_stdout" "$candidate_stdout" \
    || fail "owned candidate action records differ from pinned musl"
cmp -s "$reference_stderr" "$candidate_stderr" \
    || fail "owned candidate stderr differs from pinned musl"
printf 'x86 static libc spawn file-actions lifecycle: PASS\n'
