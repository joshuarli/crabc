#!/bin/sh
set -eu
cd /evidence
mkdir pmu roots
all='base-sysv base-both filter-sysv filter-both'
for lane in $all; do
    dest="roots/$lane"
    mkdir -p "$dest/app/bin" "$dest/lib" "$dest/usr/lib" "$dest/dev"
    cp /prior/roots/base/app/bin/workload /prior/roots/base/app/bin/counts-nop \
        /prior/roots/base/app/bin/constructor "$dest/app/bin/"
    install "$lane.so" "$dest/usr/lib/libc.so"
    ln "$dest/usr/lib/libc.so" "$dest/lib/ld-crabc-x86_64.so.1"
    mknod "$dest/dev/null" c 1 3
done
printf 'ok\n' > expected
sha256sum /launcher roots/*/app/bin/* roots/*/usr/lib/libc.so > startup-identities.txt
cmp /prior/roots/base/app/bin/workload /prior/roots/test/app/bin/workload
for app in /prior/roots/base/app/bin/*; do
    readelf -dW "$app" > "executable.$(basename "$app").dynamic"
done
rg_hash() { grep -q '(HASH)' "$1" && ! grep -q '(GNU_HASH)' "$1"; }
rg_hash executable.workload.dynamic
rg_hash executable.constructor.dynamic
for trial in 1 2 3 4 5; do
    case "$trial" in
        1|5) order="$all" ;;
        2) order='filter-both filter-sysv base-both base-sysv' ;;
        3) order='base-both filter-both base-sysv filter-sysv' ;;
        4) order='filter-sysv base-sysv filter-both base-both' ;;
    esac
    for lane in $order; do
        for cell in nop startup constructor; do
            dest="/evidence/pmu/$trial-$lane-$cell"
            mkdir "$dest"
            case "$cell" in
                nop) set -- /app/bin/counts-nop ;;
                startup) set -- /app/bin/workload startup 1 ;;
                constructor) set -- /app/bin/constructor startup_constructor_destructor 1 ;;
            esac
            env -i PATH=/usr/bin:/bin LANG=C LC_ALL=C TZ=UTC LD_LIBRARY_PATH=/app/lib:/usr/lib:/lib \
                perf stat -x, -e instructions:u -o "$dest/perf.csv" -- /launcher \
                    "/evidence/roots/$lane" "$dest/stdout" "$dest/stderr" "$dest/result.json" 20000 "$@"
            test ! -s "$dest/stderr"
            if [ "$cell" = nop ]; then test ! -s "$dest/stdout"; else cmp "$dest/stdout" expected; fi
        done
    done
done
PYTHONPATH=/workspace/compat/perf:/workspace python3 -B summarize.py
