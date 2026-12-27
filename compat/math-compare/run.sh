#!/usr/bin/env bash
# Compare Crabc's math functions with the pinned musl's, on x86-64 and AArch64.
#
#   compat/math-compare/run.sh STATIC_SYSROOT
#
# STATIC_SYSROOT is an installed static product below this checkout's .work.
# Both programs print 210,000 answers, which must be the same.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
if [ "${1:-}" != --in-container ]; then
    [ "$#" -eq 1 ] || { printf 'usage: %s STATIC_SYSROOT\n' "$0" >&2; exit 2; }
    sysroot="$(realpath -e -- "$1")"
    case "$sysroot" in
        "$root"/.work/*) ;;
        *) printf 'ERROR: the sysroot must be below %s/.work\n' "$root" >&2; exit 2 ;;
    esac
    eval "$(python3 -B "$root/compat/x86_64/native_arch.py" "$(uname -m)")"
    if [ "$arch" = x86_64 ]; then image=${CRABC_X86_64_CORE_IMAGE:-$image}; else image=${CRABC_AARCH64_CORE_IMAGE:-$image}; fi
    exec timeout 120 docker run --rm --init --platform "$platform" --network none \
        --volume "$root:/workspace" --workdir /workspace "$image" \
        bash compat/math-compare/run.sh --in-container "/workspace/${sysroot#"$root"/}" "$oracle"
fi

sysroot="$2" oracle="$3"
work="$(mktemp -d)"
source=/workspace/compat/math-compare/math_compare.c
flags=(-std=c11 -O1 -fno-builtin)
# The driver takes one object, and writes its receipt beside it.
cd "$work"
"$sysroot/bin/crabc-cc" -static "${flags[@]}" -c "$source" -o crabc.o
"$sysroot/bin/crabc-cc" -static crabc.o -o crabc
"$oracle" -static -no-pie "${flags[@]}" "$source" -o musl
./crabc >crabc.txt
./musl >musl.txt
lines="$(wc -l <musl.txt)"
if ! cmp -s crabc.txt musl.txt; then
    printf 'ERROR: function, argument in hexadecimal, Crabc'\''s answer, musl'\''s answer\n' >&2
    paste -d'|' crabc.txt musl.txt | awk -F'|' '$1 != $2 { n = split($2, m, " "); print $1, m[n] }' | sort -u | awk 'NR <= 20' >&2
    exit 1
fi
printf 'math comparison: PASS (%s answers)\n' "$lines"
