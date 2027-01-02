#!/usr/bin/env bash
# Pinned-musl differential for the private x86 scalar pow/powf artifact.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/source_runtime_libc.sh"

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
readonly STATIC_C_ABI_EXPORTS="$ROOT_DIR/compat/x86_64/static_c_abi_exports.txt"
readonly RECORD_SIZE=40
readonly EXPECTED_RECORDS=256
readonly EXPECTED_EDGE_RECORDS=4800
readonly SELECTED_SYMBOLS=(pow powf)
readonly FENV_SIBLINGS=(feclearexcept fegetenv fegetround fesetenv fesetround fetestexcept)
readonly PRIVATE_PROVIDERS=(
	crabc_x86_math_pow_provider_exp_data
	crabc_x86_math_pow_provider_log_data
	crabc_x86_math_pow_provider_exp2f_data
	crabc_x86_math_pow_provider_log2f_data
	crabc_x86_math_pow_provider_invalid
	crabc_x86_math_pow_provider_invalidf
	crabc_x86_math_pow_provider_oflow
	crabc_x86_math_pow_provider_oflowf
	crabc_x86_math_pow_provider_uflow
	crabc_x86_math_pow_provider_uflowf
	crabc_x86_math_pow_provider_xflow
	crabc_x86_math_pow_provider_xflowf
	crabc_x86_math_pow_provider_fabs
)

fail() { printf 'ERROR: x86 static libc pow/powf: %s\n' "$*" >&2; exit 1; }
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

[ "$(uname -s)" = Linux ] || fail "requires native Linux"
case "$(uname -m)" in x86_64|amd64) ;; *) fail "requires native x86-64" ;; esac
for tool in ar awk cargo cmp diff grep mkdir mktemp nm objdump readelf realpath rustup sha256sum sort wc python3; do
	require_tool "$tool"
done
[ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"
bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_math_pow_header_abi.sh" >/dev/null

[ -n "${TMPDIR:-}" ] || fail "requires a checkout-local TMPDIR"
case "$(realpath -e "$TMPDIR")" in "$ROOT_DIR"/.work/*) ;; *) fail "TMPDIR escapes the checkout" ;; esac
work_dir="$(mktemp -d "$TMPDIR/crabc-x86-64-libc-math-pow.XXXXXX")"
chmod a+rx "$work_dir"
printf 'Retained pow archive evidence: %s\n' "$work_dir"
target_dir="$work_dir/cargo-target"
archive="$target_dir/x86_64-unknown-linux-musl/debug/libc.a"
reference="$work_dir/musl-reference"
candidate="$work_dir/crabc-candidate"
reference_output="$work_dir/reference.records"
candidate_output="$work_dir/candidate.records"
trace="$work_dir/header-trace"
archive_symbols="$work_dir/archive-symbols"
archive_globals="$work_dir/archive-globals"
selected_symbols="$work_dir/selected-c-abi-symbols"
expected_symbols="$work_dir/expected-c-abi-symbols"
candidate_symbols="$work_dir/candidate-symbols"
headers="$work_dir/candidate-program-headers"
dynamic="$work_dir/candidate-dynamic"
relocs="$work_dir/candidate-relocations"
disassembly="$work_dir/candidate-disassembly"
edge_reference="$work_dir/musl-edges-reference"
edge_candidate="$work_dir/crabc-edges-candidate"
edge_reference_output="$work_dir/musl-edges-reference.records"
edge_candidate_output="$work_dir/crabc-edges-candidate.records"

cd "$ROOT_DIR"
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -I"$ROOT_DIR/include" -E -H \
	compat/x86_64/libc_math_pow_probe.c >/dev/null 2>"$trace"
for header in fenv.h float.h math.h stddef.h stdint.h features.h bits/alltypes.h; do
	grep -Fq "$ROOT_DIR/include/$header" "$trace" ||
		fail "fixture did not use project $header"
done
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -I"$ROOT_DIR/include" -fno-builtin \
	-fno-stack-protector compat/x86_64/libc_math_pow_probe.c -lm -o "$reference"
"$reference" >"$reference_output" || fail "pinned-musl pow/powf fixture failed"
reference_bytes="$(wc -c < "$reference_output")"
[ "$reference_bytes" -gt 0 ] || fail "pinned-musl fixture emitted no records"
[ "$((reference_bytes % RECORD_SIZE))" -eq 0 ] ||
	fail "pinned-musl fixture emitted a partial record"
record_count="$((reference_bytes / RECORD_SIZE))"
[ "$record_count" -eq "$EXPECTED_RECORDS" ] ||
	fail "pinned-musl fixture did not produce ${EXPECTED_RECORDS} complete records"

build_source_runtime_libc "$target_dir/x86_64-unknown-linux-musl/debug/libc.a"
[ -f "$archive" ] || fail "cargo did not emit the x86 static libc archive"
nm -A --defined-only "$archive" >"$archive_symbols"
nm -A -g --defined-only "$archive" >"$archive_globals"
assert_selected_c_abi_surface "$archive" "$selected_symbols" "$expected_symbols"
for symbol in "${SELECTED_SYMBOLS[@]}" "${FENV_SIBLINGS[@]}"; do
	grep -Eq "[[:space:]][TW][[:space:]]${symbol}$" "$archive_symbols" ||
		fail "archive does not define ${symbol}"
done
for symbol in "${SELECTED_SYMBOLS[@]}"; do
	grep -Eq "[[:space:]]T[[:space:]]${symbol}$" "$archive_symbols" ||
		fail "archive does not provide a strong crabc-owned ${symbol}"
done

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -DCRABC_MATH_POW_FREESTANDING \
	-I"$ROOT_DIR/include" -nostdlib -static -fno-pie -no-pie -ffreestanding \
	-fno-builtin -fno-stack-protector -Wl,-e,_start -Wl,--no-undefined \
	-Wl,--gc-sections compat/x86_64/libc_math_pow_probe.c \
	compat/x86_64/libc_math_pow_start.S "$archive" -o "$candidate"
linked_symbols "$candidate" "$archive" >"$candidate_symbols"
readelf --program-headers --wide "$candidate" >"$headers"
readelf --dynamic --wide "$candidate" >"$dynamic" || true
readelf --relocs --wide "$candidate" >"$relocs"
objdump -d "$candidate" >"$disassembly"
for symbol in "${SELECTED_SYMBOLS[@]}" "${FENV_SIBLINGS[@]}"; do
	grep -Eq "[[:space:]]${symbol}$" "$candidate_symbols" ||
		fail "candidate lacks ${symbol}"
done
for symbol in "${SELECTED_SYMBOLS[@]}"; do
	grep -Eq "[[:space:]]FUNC[[:space:]]+GLOBAL[[:space:]]+DEFAULT[[:space:]]+[0-9]+[[:space:]]${symbol}$" \
		"$candidate_symbols" || fail "candidate does not retain strong ${symbol}"
	if grep -Eq "[[:space:]]FUNC[[:space:]]+WEAK[[:space:]].*[[:space:]]${symbol}$" \
		"$candidate_symbols"; then
		fail "candidate falls through to weak compiler-builtins ${symbol}"
	fi
done
for provider in "${PRIVATE_PROVIDERS[@]}"; do
	grep -Eq "[[:space:]](FUNC|OBJECT)[[:space:]]+LOCAL[[:space:]]+(DEFAULT|HIDDEN)[[:space:]]+[0-9]+[[:space:]]${provider}$" \
		"$candidate_symbols" || fail "candidate does not retain local ${provider}"
	if grep -Eq "[[:space:]](FUNC|OBJECT)[[:space:]]+GLOBAL[[:space:]].*[[:space:]]${provider}$" \
		"$candidate_symbols"; then
		fail "candidate exposes private ${provider}"
	fi
done
for unselected in powl exp expf expl exp2 exp2f exp2l expm1 expm1f expm1l \
	exp10 exp10f exp10l pow10 pow10f pow10l log logf logl log1p log1pf log1pl \
	log2 log2f log2l log10 log10f log10l fabs fabsf fabsl fma fmaf fmal \
	sin sinf sinl sincos sincosf sincosl cos cosf cosl tan tanf tanl \
	sinh sinhf sinhl cosh coshf coshl tanh tanhf tanhl asin asinf asinl acos \
	acosf acosl atan atanf atanl atan2 atan2f atan2l asinh asinhf asinhl acosh \
	acoshf acoshl atanh atanhf atanhl fmod fmodf fmodl remainder remainderf \
	remainderl remquo remquof remquol modf modff modfl floor floorf floorl \
	ceil ceilf ceill trunc truncf truncl round roundf roundl sqrt sqrtf sqrtl \
	cbrt cbrtf cbrtl scalbn scalbnf scalbnl scalbln scalblnf cabs cabsf cabsl \
	carg cargf cargl cproj cprojf cprojl; do
	if grep -Eq "[[:space:]]${unselected}$" "$candidate_symbols"; then
		fail "candidate accidentally retains unselected ${unselected}"
	fi
done
if awk '$7 == "UND" && NF >= 8 { print }' "$candidate_symbols" | grep . >/dev/null; then
	fail "candidate has unresolved symbols"
fi
if grep -Eq 'Requesting program interpreter|INTERP|NEEDED' "$headers" "$dynamic"; then
	fail "candidate is dynamic"
fi
if grep -Eq '[[:space:]]TLS[[:space:]]|TLSGD|TLSLD|TLSDESC|GOTTPOFF|DTPMOD(64)?|DTPOFF(32|64)?|__tls_get_addr' \
	"$headers" "$relocs" "$candidate_symbols" "$disassembly"; then
	fail "candidate retains TLS"
fi
if grep -Eq 'crabc_core|crabc_allocator|float_parse|math_special|math_complex|math_elementary_long_double|libm' \
	"$candidate_symbols" "$disassembly"; then
	fail "candidate selects an unowned math/runtime dependency"
fi
for instruction in addsd addss subsd subss mulsd mulss divsd divss cvtsd2ss cvtss2sd; do
	grep -Eq "[[:space:]]${instruction}([[:space:]]|$)" "$disassembly" ||
		fail "candidate lacks scalar ${instruction} path"
done
if grep -Eq '[[:space:]](fldt|fstpt)([[:space:]]|$)' "$disassembly"; then
	fail "candidate accidentally retains binary80 instructions"
fi
if grep -Eq '[[:space:]](v[a-z0-9]+|addp[sd]|subp[sd]|mulp[sd]|divp[sd]|sqrtp[sd])([[:space:]]|$)' "$disassembly"; then
	fail "candidate accidentally retains AVX or packed-SIMD math"
fi
if grep -Eq 'vfmadd|vfnmadd|vfmsub|vfnmsub' "$disassembly"; then
	fail "candidate accidentally retains an FMA ISA instruction"
fi

"$candidate" >"$candidate_output" || fail "freestanding pow/powf fixture failed"
python3 "$ROOT_DIR/compat/x86_64/verify_math_pow_records.py" "$reference_output" "$candidate_output"

printf 'x86 static libc pow/powf: PASS (%s records)\n' "$record_count"

# Link the broad edge matrix against the same final archive used above. The
# source-object differential alone cannot prove the archive's selected body.
edge_flags=(-std=c11 -D_GNU_SOURCE -I"$ROOT_DIR/include" -nostdlib -static
	-fno-pie -no-pie -ffreestanding -fno-builtin -frounding-math
	-fno-stack-protector -Wl,-e,_start -Wl,--no-undefined -Wl,--gc-sections)
"$ORACLE_CC" "${edge_flags[@]}" compat/x86_64/libc_math_pow_edges_probe.c \
	compat/x86_64/libc_math_pow_edges_start.S /opt/musl-1.2.6/lib/libc.a \
	-o "$edge_reference"
"$ORACLE_CC" "${edge_flags[@]}" compat/x86_64/libc_math_pow_edges_probe.c \
	compat/x86_64/libc_math_pow_edges_start.S "$archive" -o "$edge_candidate"
linked_symbols "$edge_candidate" "$archive" >"$work_dir/edge-candidate-symbols"
readelf --program-headers --wide "$edge_candidate" >"$work_dir/edge-candidate-program-headers"
readelf --dynamic --wide "$edge_candidate" >"$work_dir/edge-candidate-dynamic" || true
readelf --relocs --wide "$edge_candidate" >"$work_dir/edge-candidate-relocations"
for symbol in "${SELECTED_SYMBOLS[@]}"; do
	grep -Eq "[[:space:]]FUNC[[:space:]]+GLOBAL[[:space:]]+DEFAULT[[:space:]]+[0-9]+[[:space:]]${symbol}$" \
		"$work_dir/edge-candidate-symbols" || fail "edge candidate lacks strong ${symbol}"
done
if awk '$7 == "UND" && NF >= 8 { print }' "$work_dir/edge-candidate-symbols" | grep . >/dev/null; then
	fail "edge candidate has unresolved symbols"
fi
if grep -Eq 'Requesting program interpreter|INTERP|NEEDED|[[:space:]]TLS[[:space:]]' \
	"$work_dir/edge-candidate-program-headers" "$work_dir/edge-candidate-dynamic"; then
	fail "edge candidate is dynamic or retains TLS"
fi
"$edge_reference" >"$edge_reference_output" || fail "pinned-musl edge fixture failed"
"$edge_candidate" >"$edge_candidate_output" || fail "freestanding archive edge fixture failed"
for stream in "$edge_reference_output" "$edge_candidate_output"; do
	[ "$(wc -c <"$stream")" -eq "$((EXPECTED_EDGE_RECORDS * RECORD_SIZE))" ] ||
		fail "edge fixture did not produce ${EXPECTED_EDGE_RECORDS} complete records: $stream"
done
python3 "$ROOT_DIR/compat/x86_64/verify_math_pow_edges.py" \
	"$edge_reference_output" "$edge_candidate_output" |
	tee "$work_dir/edge-archive-summary.txt"
sha256sum "$reference" "$candidate" "$reference_output" "$candidate_output" \
	"$edge_reference" "$edge_candidate" "$edge_reference_output" \
	"$edge_candidate_output" >"$work_dir/sha256sums.txt"

bash "$ROOT_DIR/compat/x86_64/run_libc_math_pow_edges.sh"
