#!/usr/bin/env bash
# Build one explicit native crabc-libc archive for the differential bootstrap.
#
# Archive construction stays outside the reusable comparator so a future
# selected artifact can supply its own immutable archive input instead.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/source_runtime_libc.sh"

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
eval "$(python3 -B "$ROOT_DIR/compat/x86_64/native_arch.py")"
readonly arch_label="$([ "$arch" = x86_64 ] && printf x86 || printf %s "$arch")"

fail() {
    printf 'ERROR: %s static C ABI differential bootstrap: %s\n' "$arch_label" "$*" >&2
    exit 1
}

work_dir="$(mktemp -d /tmp/crabc-x86-64-static-c-abi-differential-build.XXXXXX)"
trap 'rm -rf -- "$work_dir"' EXIT
archive="$work_dir/cargo-target/$target_triple/debug/libc.a"

cd "$ROOT_DIR"
build_source_runtime_libc "$archive"
[ -f "$archive" ] || fail "cargo did not emit the explicit $arch static libc archive"

bash "$ROOT_DIR/compat/x86_64/run_static_c_abi_differential.sh" --archive "$archive"
