#!/usr/bin/env bash
set -euo pipefail

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ARCH="$(python3 -B -c 'import sys; sys.path.insert(0, sys.argv[1]); from native_arch import native_arch; print(native_arch()["arch"])' "$ROOT_DIR/compat/x86_64")"
readonly ARCH
MUSL_VERSION="$(python3 -B "$ROOT_DIR/compat/x86_64/musl_oracle.py" --pins "$ROOT_DIR/compat/upstreams.toml" version)"
readonly MUSL_VERSION
readonly MUSL_ROOT="/opt/musl-${MUSL_VERSION}"
readonly MUSL_LIBC="${MUSL_ROOT}/lib/libc.so"
readonly MUSL_LOADER="${MUSL_ROOT}/lib/ld-musl-${ARCH}.so.1"
readonly ORACLE_CC=/usr/local/bin/crabc-${ARCH}-musl-gcc

fail() {
    printf 'ERROR: pinned x86 musl oracle: %s\n' "$*" >&2
    exit 1
}

require_native_linux_x86_64() {
    [ "$(uname -s)" = Linux ] || fail "requires native Linux"
    case "$(uname -m)" in
        x86_64|amd64|aarch64|arm64) ;;
        *) fail "refuses emulation on $(uname -m)" ;;
    esac
}

require_tool() {
    command -v "$1" >/dev/null 2>&1 || fail "requires $1"
}

# Oracle probes inherit the same checkout-owned scratch boundary as candidates.
readonly temporary_root="${TMPDIR:-}"
case "$temporary_root" in
    "$ROOT_DIR"/.work/*) ;;
    *) fail "oracle TMPDIR must be a physical checkout .work directory" ;;
esac
[ -d "$temporary_root" ] && [ "$(realpath "$temporary_root")" = "$temporary_root" ] || {
    fail "oracle TMPDIR must be a physical checkout .work directory"
}

require_native_linux_x86_64
require_tool readelf
require_tool sha256sum
require_tool realpath
[ -x "$ORACLE_CC" ] || fail "missing x86 oracle compiler wrapper"
[ -f "$MUSL_LIBC" ] || fail "missing pinned musl libc"
[ -f "$MUSL_LOADER" ] || fail "missing pinned musl loader"
[ -d "${MUSL_ROOT}/include" ] || fail "missing pinned musl headers"

if ! diff -u <(
    python3 -B "$ROOT_DIR/compat/x86_64/musl_oracle.py" --pins "$ROOT_DIR/compat/upstreams.toml" --architecture "$ARCH" manifest
) "${MUSL_ROOT}/.crabc-oracle"; then
    fail "source-verification manifest does not match the pinned snapshot"
fi

sha256sum -c "${MUSL_ROOT}/.crabc-musl-gcc-specs.sha256" >/dev/null || {
    fail "musl-gcc specs integrity check failed"
}

grep -Fxq \
    'exec /usr/bin/gcc -fuse-ld=mold -specs /opt/musl-1.2.6/lib/musl-gcc.specs "$@"' \
    "$ORACLE_CC" || fail "compiler wrapper does not select the pinned specs"

compiler_target="$(
    env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u LIBRARY_PATH \
        -u GCC_EXEC_PREFIX -u COMPILER_PATH "$ORACLE_CC" -dumpmachine
)"
case "$compiler_target" in
    "$ARCH"*-musl*) ;;
    *) fail "oracle compiler is not an x86_64 musl GCC: ${compiler_target}" ;;
esac

work_dir="$(mktemp -d "$temporary_root/crabc-x86-64-musl-oracle.XXXXXX")"
trap 'rm -rf -- "$work_dir"' EXIT
probe="${work_dir}/probe"
canonical_libc="$(realpath "$MUSL_LIBC")"
version_file="$work_dir/libc-version"
file_header="$work_dir/file-header"
program_headers="$work_dir/program-headers"
dynamic_section="$work_dir/dynamic-section"

"$MUSL_LIBC" >"$version_file" 2>&1 || true
grep -Fxq "musl libc (${ARCH})" "$version_file" || {
    fail "pinned libc did not identify itself as musl x86_64"
}
grep -Fxq "Version ${MUSL_VERSION}" "$version_file" || {
    fail "pinned libc did not report musl ${MUSL_VERSION}"
}

env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u LIBRARY_PATH \
    -u GCC_EXEC_PREFIX -u COMPILER_PATH \
    "$ORACLE_CC" \
    "-DCRABC_MUSL_ORACLE_LIBC_PATH=\"${canonical_libc}\"" \
    "-DCRABC_MUSL_ORACLE_ARCH=\"${ARCH}\"" \
    "${ROOT_DIR}/compat/x86_64/musl_oracle_probe.c" \
    -o "$probe"

readelf --file-header --wide "$probe" >"$file_header"
machine_name='Advanced Micro Devices X86-64'
if [ "$ARCH" = aarch64 ]; then machine_name=AArch64; fi
grep -Fq "$machine_name" "$file_header" || {
    fail "oracle probe is not an x86-64 ELF executable"
}
readelf --program-headers --wide "$probe" >"$program_headers"
interpreter="$(sed -n 's/.*Requesting program interpreter: \(.*\)].*/\1/p' "$program_headers")"
[ "$interpreter" = "$MUSL_LOADER" ] || {
    fail "oracle probe interpreter is ${interpreter:-missing}, not ${MUSL_LOADER}"
}
readelf --dynamic --wide "$probe" >"$dynamic_section"
grep -Fq 'Shared library: [libc.so]' "$dynamic_section" || {
    fail "oracle probe does not need musl libc.so"
}
if grep -Eq 'libc\.so\.6|ld-linux|libgcc_s|\((RPATH|RUNPATH)\)' "$dynamic_section"; then
    fail "oracle probe permits a glibc or search-path runtime dependency"
fi

runtime_output="$(env -u LD_LIBRARY_PATH -u LD_PRELOAD "$probe")"
[ "$runtime_output" = "pinned musl ${ARCH} runtime: ${canonical_libc}" ] || {
    fail "oracle probe did not map exactly the pinned musl libc"
}

label=x86
if [ "$ARCH" = aarch64 ]; then label=aarch64; fi
printf '%s pinned musl %s oracle toolchain: PASS (%s)\n' \
    "$label" "${MUSL_VERSION} snapshot" "$compiler_target"
