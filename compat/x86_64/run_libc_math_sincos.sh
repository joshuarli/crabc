#!/usr/bin/env bash
# Pinned-musl differential for the private x86 scalar sincos/sincosf artifact.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/source_runtime_libc.sh"

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
readonly STATIC_C_ABI_EXPORTS="$ROOT_DIR/compat/x86_64/static_c_abi_exports.txt"
readonly RECORD_SIZE=40
readonly EXPECTED_RECORDS=1024
readonly SELECTED_SYMBOLS=(sincos sincosf)
readonly FENV_SIBLINGS=(feclearexcept fegetenv fegetround fesetenv fesetround fetestexcept)
readonly PRIVATE_PROVIDERS=(
	crabc_x86_math_sincos_kernel_sin
	crabc_x86_math_sincos_kernel_cos
	crabc_x86_math_sincos_kernel_sindf
	crabc_x86_math_sincos_kernel_cosdf
	crabc_x86_math_sincos_reduce_pio2
	crabc_x86_math_sincos_reduce_pio2f
	crabc_x86_math_sincos_reduce_pio2_large
	crabc_x86_math_sincos_provider_floor
	crabc_x86_math_sincos_provider_scalbn
)

fail() { printf 'ERROR: x86 static libc sincos/sincosf: %s\n' "$*" >&2; exit 1; }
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
for tool in ar awk cargo cmp cp diff grep mkdir mktemp nm objdump readelf rustup sha256sum sort wc; do
	require_tool "$tool"
done
[ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"
bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh" >/dev/null
bash "$ROOT_DIR/compat/x86_64/run_math_sincos_header_abi.sh" >/dev/null

evidence_dir="$ROOT_DIR/.work/sincos"
mkdir -p "$evidence_dir"
work_dir="$(mktemp -d "$evidence_dir/run.XXXXXX")"
receipt_dir="$(mktemp -d "$evidence_dir/evidence.XXXXXX")"
chmod 755 "$work_dir" "$receipt_dir"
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

cd "$ROOT_DIR"
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -I"$ROOT_DIR/include" -E -H \
	compat/x86_64/libc_math_sincos_probe.c >/dev/null 2>"$trace"
for header in fenv.h float.h math.h stddef.h stdint.h features.h bits/alltypes.h; do
	grep -Fq "$ROOT_DIR/include/$header" "$trace" ||
		fail "fixture did not use project $header"
done
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -I"$ROOT_DIR/include" -E -H \
	compat/x86_64/libc_math_sincosl_probe.c >/dev/null 2>"$work_dir/sincosl-header-trace"
for header in fenv.h float.h math.h stddef.h stdint.h features.h bits/alltypes.h; do
	grep -Fq "$ROOT_DIR/include/$header" "$work_dir/sincosl-header-trace" ||
		fail "binary80 fixture did not use project $header"
done
"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -I"$ROOT_DIR/include" -fno-builtin \
	-fno-stack-protector compat/x86_64/libc_math_sincos_probe.c -lm -o "$reference"
"$reference" >"$reference_output" || fail "pinned-musl sincos/sincosf fixture failed"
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

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -DCRABC_MATH_SINCOS_FREESTANDING \
	-I"$ROOT_DIR/include" -nostdlib -static -fno-pie -no-pie -ffreestanding \
	-fno-builtin -fno-stack-protector -Wl,-e,_start -Wl,--no-undefined \
	-Wl,--gc-sections compat/x86_64/libc_math_sincos_probe.c \
	compat/x86_64/libc_math_sincos_start.S "$archive" -o "$candidate"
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
for unselected in sin sinf sinl sincosl cos cosf cosl tan tanf tanl \
	sinh sinhf sinhl cosh coshf coshl tanh tanhf tanhl asin asinf asinl acos \
	acosf acosl atan atanf atanl atan2 atan2f atan2l asinh asinhf asinhl acosh \
	acoshf acoshl atanh atanhf atanhl log logf logl log1p log1pf log1pl \
	log2 log2f log2l log10 log10f log10l exp expf expl exp2 exp2f exp2l \
	expm1 expm1f expm1l exp10 exp10f exp10l pow powf powl fma fmaf fmal \
	fmod fmodf fmodl remainder remainderf remainderl remquo remquof remquol \
	modf modff modfl floor floorf floorl scalbn scalbnf scalbnl scalbln scalblnf \
	sqrt sqrtf sqrtl cbrt cbrtf cbrtl cabs cabsf cabsl carg cargf cargl \
	cproj cprojf cprojl; do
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
for instruction in addsd addss subsd subss mulsd mulss cvtsd2ss cvtss2sd; do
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

"$candidate" >"$candidate_output" || fail "freestanding sincos/sincosf fixture failed"
cp "$reference" "$candidate" "$reference_output" "$candidate_output" "$receipt_dir/"
if ! cmp -s "$reference_output" "$candidate_output"; then
	cmp -l "$reference_output" "$candidate_output" | sed -n '1,120p' >&2 || true
	( cd "$receipt_dir"; sha256sum ./* >sha256sums.txt )
	fail "candidate sincos/sincosf record stream differs from pinned musl; raw evidence: $receipt_dir"
fi

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -I"$ROOT_DIR/include" -fno-builtin \
	-frounding-math -ffp-contract=off -fno-stack-protector \
	compat/x86_64/libc_math_sincosl_probe.c -lm -o "$work_dir/musl-sincosl"
"$work_dir/musl-sincosl" >"$work_dir/musl-sincosl.records" ||
	fail "pinned-musl sincosl fixture failed"
[ "$(wc -c < "$work_dir/musl-sincosl.records")" -eq 16384 ] ||
	fail "pinned-musl sincosl fixture emitted an incomplete stream"

"$ORACLE_CC" -std=c11 -D_GNU_SOURCE -DCRABC_MATH_SINCOSL_FREESTANDING \
	-I"$ROOT_DIR/include" -nostdlib -static -fno-pie -no-pie -ffreestanding \
	-fno-builtin -frounding-math -ffp-contract=off -fno-stack-protector \
	-Wl,-e,_start -Wl,--no-undefined -Wl,--gc-sections \
	compat/x86_64/libc_math_sincosl_probe.c \
	compat/x86_64/libc_math_sincosl_start.S "$archive" -o "$work_dir/crabc-sincosl"
linked_symbols "$work_dir/crabc-sincosl" "$archive" >"$work_dir/sincosl-symbols"
readelf --program-headers --wide "$work_dir/crabc-sincosl" >"$work_dir/sincosl-headers"
readelf --dynamic --wide "$work_dir/crabc-sincosl" >"$work_dir/sincosl-dynamic" || true
readelf --relocs --wide "$work_dir/crabc-sincosl" >"$work_dir/sincosl-relocations"
grep -Eq '[[:space:]]FUNC[[:space:]]+GLOBAL[[:space:]]+DEFAULT[[:space:]]+[0-9]+[[:space:]]sincosl$' \
	"$work_dir/sincosl-symbols" || fail "candidate does not retain strong sincosl"
if awk '$7 == "UND" && NF >= 8 { print }' "$work_dir/sincosl-symbols" | grep . >/dev/null; then
	fail "sincosl candidate has unresolved symbols"
fi
if grep -Eq 'Requesting program interpreter|INTERP|NEEDED' \
	"$work_dir/sincosl-headers" "$work_dir/sincosl-dynamic"; then
	fail "sincosl candidate is dynamic"
fi
if grep -Eq '[[:space:]]TLS[[:space:]]|TLSGD|TLSLD|TLSDESC|GOTTPOFF|DTPMOD(64)?|DTPOFF(32|64)?|__tls_get_addr' \
	"$work_dir/sincosl-headers" "$work_dir/sincosl-relocations" "$work_dir/sincosl-symbols"; then
	fail "sincosl candidate retains TLS"
fi
"$work_dir/crabc-sincosl" >"$work_dir/crabc-sincosl.records" ||
	fail "freestanding sincosl fixture failed"
cp "$work_dir/musl-sincosl" "$work_dir/crabc-sincosl" \
	"$work_dir/musl-sincosl.records" "$work_dir/crabc-sincosl.records" "$receipt_dir/"
cp "$trace" "$work_dir/sincosl-header-trace" "$candidate_symbols" \
	"$work_dir/sincosl-symbols" "$headers" "$work_dir/sincosl-headers" \
	"$dynamic" "$work_dir/sincosl-dynamic" "$relocs" \
	"$work_dir/sincosl-relocations" "$receipt_dir/"
( cd "$receipt_dir"; sha256sum ./* >sha256sums.txt )
if ! cmp -s "$work_dir/musl-sincosl.records" "$work_dir/crabc-sincosl.records"; then
	cmp -l "$work_dir/musl-sincosl.records" "$work_dir/crabc-sincosl.records" |
		sed -n '1,120p' >&2 || true
	fail "candidate sincosl record stream differs from pinned musl; raw evidence: $receipt_dir"
fi

printf 'x86 static libc sincos/sincosf/sincosl: PASS (%s binary32/64 and 256 binary80 records; raw evidence: %s)\n' \
	"$record_count" "$receipt_dir"
rm -rf -- "$work_dir"
