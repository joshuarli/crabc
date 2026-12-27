#!/usr/bin/env bash
# Check what realloc does with a large block that grows and shrinks, on
# x86-64 and AArch64: the room it reserves holds no memory, a tight address
# limit still gives the exact size, and shrinking gives the memory back.
#
#   compat/realloc-growth/run.sh STATIC_SYSROOT DYNAMIC_SYSROOT
#
# Both are installed products below this checkout's .work.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
if [ "${1:-}" != --in-container ]; then
    [ "$#" -eq 2 ] || { printf 'usage: %s STATIC_SYSROOT DYNAMIC_SYSROOT\n' "$0" >&2; exit 2; }
    products=()
    for sysroot in "$@"; do
        sysroot="$(realpath -e -- "$sysroot")"
        case "$sysroot" in
            "$root"/.work/*) products+=("/workspace/${sysroot#"$root"/}") ;;
            *) printf 'ERROR: the sysroot must be below %s/.work\n' "$root" >&2; exit 2 ;;
        esac
    done
    eval "$(python3 -B "$root/compat/x86_64/native_arch.py" "$(uname -m)")"
    if [ "$arch" = x86_64 ]; then image=${CRABC_X86_64_CORE_IMAGE:-$image}; else image=${CRABC_AARCH64_CORE_IMAGE:-$image}; fi
    exec timeout 300 docker run --rm --init --platform "$platform" --network none \
        --volume "$root:/workspace" --workdir /workspace "$image" \
        bash compat/realloc-growth/run.sh --in-container "${products[@]}" "$oracle"
fi

static="$2" dynamic="$3" oracle="$4"
work="$(mktemp -d)"
source=/workspace/compat/realloc-growth/realloc_growth.c
flags=(-std=c11 -O2 -fno-builtin -Wall -Wextra -Werror)
loader=("$dynamic"/lib/ld-crabc-*.so.1)
cd "$work"
"$oracle" -static -no-pie "${flags[@]}" "$source" -o musl -pthread
# The drivers take one object, and write their receipt beside it.
"$static/bin/crabc-cc" -static "${flags[@]}" -c "$source" -o static.o
"$static/bin/crabc-cc" -static static.o -o static
"$dynamic/bin/crabc-cc-dynamic" -pie "${flags[@]}" -c "$source" -o dynamic.o
"$dynamic/bin/crabc-cc-dynamic" -pie dynamic.o -o dynamic
failed=0
check() {
    local name="$1"
    shift
    printf '%s:\n' "$name"
    "$@" || { printf 'ERROR: %s\n' "$name" >&2; failed=1; }
}
check musl ./musl 0
check 'Crabc, static' ./static 1
# The program starts itself again, so the loader has to be its interpreter.
interpreter="$(readelf -p .interp dynamic | sed -n 's/.* \(\/.*\)$/\1/p')"
mkdir -p "$(dirname "$interpreter")"
ln -s "${loader[0]}" "$interpreter"
check 'Crabc, dynamic' env LD_LIBRARY_PATH="$dynamic/usr/lib" ./dynamic 1
exit "$failed"
