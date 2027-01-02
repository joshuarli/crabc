#!/usr/bin/env bash
# First-use, concurrent allocation, address-space exhaustion and recovery.
# The bitmap allocator has no provider lifecycle-audit hooks; these cases
# observe application behavior rather than a provider-specific phase counter.
set -euo pipefail
ulimit -c 0
readonly ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
eval "$(python3 -B "$ROOT/compat/x86_64/native_arch.py")"
readonly PROBE="$ROOT/compat/x86_64/owned_allocator_lazy_init_probe.c"
readonly INTERPRETER="/lib/ld-crabc-${arch}.so.1"
readonly CHROOT="$(command -v chroot)"

if [ "$#" -ne 3 ] || [ "$1" != --static-sysroot ]; then
    echo "usage: $0 --static-sysroot STATIC_SYSROOT DYNAMIC_SYSROOT" >&2
    exit 2
fi
static="$(realpath -e "$2")"
dynamic="$(realpath -e "$3")"
[ -n "${TMPDIR:-}" ] && [ "$(realpath -e "$TMPDIR")" = "$TMPDIR" ] || { echo 'TMPDIR must be a physical directory' >&2; exit 2; }
case "$TMPDIR" in "$ROOT/.work/"*) ;; *) echo 'TMPDIR must be under the checkout .work directory' >&2; exit 2 ;; esac
for product in "$static" "$dynamic"; do
    case "$product" in "$ROOT/.work/"*) ;; *) echo 'products must be under the checkout .work directory' >&2; exit 2 ;; esac
done
readonly work="$(mktemp -d "$TMPDIR/owned-allocator-lazy-init.XXXXXX")"
chmod a+rx "$work"
printf 'allocator first-use evidence: %s\n' "$work"
readonly -a cases=(no-allocation malloc calloc realloc aligned_alloc posix_memalign
    memalign valloc reallocarray strdup strndup race address-space-exhausted address-space-released)

run_cases() {
    local label="$1"; shift
    local mode status
    for mode in "${cases[@]}"; do
        status=0
        timeout 30 "$@" "$mode" >"$work/$label-$mode.stdout" 2>"$work/$label-$mode.stderr" || status=$?
        printf '%s\n' "$status" >"$work/$label-$mode.status"
        if [ "$status" -ne 0 ] || [ -s "$work/$label-$mode.stdout" ] || [ -s "$work/$label-$mode.stderr" ]; then
            printf 'allocator first-use: %s %s failed (status %s)\n' "$label" "$mode" "$status" >&2
            cat "$work/$label-$mode.stderr" >&2
            return 1
        fi
    done
}

"$oracle" -std=c11 -static -fno-pie -no-pie -fno-builtin -DCRABC_ALLOCATOR_NO_LIFECYCLE_AUDIT "$PROBE" -o "$work/oracle"
run_cases oracle "$work/oracle"
"$dynamic/bin/crabc-cc-dynamic" --dynamic-pie -std=c11 -fno-builtin \
    -DCRABC_ALLOCATOR_NO_LIFECYCLE_AUDIT -c "$PROBE" -o "$work/probe.o"
for mode in static static-pie; do
    (cd "$work" && "$static/bin/crabc-cc" "-$mode" --link-receipt "$mode.link.json" probe.o -o "$mode")
    root="$work/$mode-root"
    mkdir -p "$root/work"
    cp "$work/$mode" "$root/work/probe"
    run_cases "$mode" env -i PATH=/usr/bin:/bin "$CHROOT" "$root" /work/probe
done
for mode in pie non-pie; do
    "$dynamic/bin/crabc-cc-dynamic" "--dynamic-$mode" "$work/probe.o" -o "$work/dynamic-$mode"
    for entry in kernel direct; do
        root="$work/dynamic-$mode-$entry-root"
        mkdir -p "$root/lib" "$root/usr/lib" "$root/work"
        cp "$dynamic/lib/ld-crabc-${arch}.so.1" "$root/lib/"
        cp "$dynamic/usr/lib/libc.so" "$root/usr/lib/"
        cp "$work/dynamic-$mode" "$root/work/probe"
        if [ "$entry" = direct ]; then
            run_cases "dynamic-$mode-$entry" env -i PATH=/usr/bin:/bin "$CHROOT" "$root" "$INTERPRETER" /work/probe
        else
            run_cases "dynamic-$mode-$entry" env -i PATH=/usr/bin:/bin "$CHROOT" "$root" /work/probe
        fi
    done
done
printf 'allocator first-use: PASS (14 cases in oracle and six owned entry modes); evidence: %s\n' "$work"
