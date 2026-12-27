#!/usr/bin/env bash
# Build the compiler's atomic operations with the installed drivers, and
# compare what they do with the pinned musl's, on x86-64 and AArch64.
#
#   compat/atomic-builtins/run.sh STATIC_SYSROOT DYNAMIC_SYSROOT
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
    exec timeout 120 docker run --rm --init --platform "$platform" --network none \
        --volume "$root:/workspace" --workdir /workspace "$image" \
        bash compat/atomic-builtins/run.sh --in-container "${products[@]}" "$oracle"
fi

static="$2" dynamic="$3" oracle="$4"
work="$(mktemp -d)"
source=/workspace/compat/atomic-builtins/atomic_builtins.c
loader=("$dynamic"/lib/ld-crabc-*.so.1)
cd "$work"
"$oracle" -static -no-pie -std=c11 -O2 "$source" -o musl -pthread
./musl >musl.txt
# The drivers take one object, and write their receipt beside it.
"$static/bin/crabc-cc" -static -std=c11 -O2 -c "$source" -o static.o
"$static/bin/crabc-cc" -static static.o -o static
./static >static.txt
"$dynamic/bin/crabc-cc-dynamic" -pie -std=c11 -O2 -c "$source" -o dynamic.o
"$dynamic/bin/crabc-cc-dynamic" -pie dynamic.o -o dynamic
"${loader[0]}" --library-path "$dynamic/usr/lib" ./dynamic >dynamic.txt
for product in static dynamic; do
    if ! cmp -s "$product.txt" musl.txt; then
        printf 'ERROR: %s: operation, Crabc'\''s answer, musl'\''s line\n' "$product" >&2
        paste -d'|' "$product.txt" musl.txt | awk -F'|' '$1 != $2 && ++n <= 20' >&2
        exit 1
    fi
done
printf 'atomic operations: PASS (%s answers)\n' "$(wc -l <musl.txt)"
