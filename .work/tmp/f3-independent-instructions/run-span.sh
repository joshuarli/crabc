#!/bin/bash
set -euo pipefail
cd /bench
launcher=/launcher
mkdir trials
printf 'ok\n' > expected.out
for role in crabc musl; do
    dest="/bench/$role"
    src="/staged/$role"
    mkdir -p "$dest"/app/{bin,input} "$dest"/{lib,usr/lib,dev}
    install "$src/app/bin/workload" "$dest/app/bin/"
    for fixture in span-aligned.bin span-unaligned.bin span-destination.bin; do
        cp --sparse=always --reflink=auto "$src/app/input/$fixture" "$dest/app/input/"
        cmp "$src/app/input/$fixture" "$dest/app/input/$fixture"
    done
    if [ "$role" = crabc ]; then
        install /candidate/usr/lib/libc.so "$dest/usr/lib/libc.so"
        ln "$dest/usr/lib/libc.so" "$dest/lib/ld-crabc-x86_64.so.1"
        ln -s ld-crabc-x86_64.so.1 "$dest/lib/ld-musl-x86_64.so.1"
    else
        install "$src/usr/lib/libc.so" "$dest/usr/lib/libc.so"
        install "$src/lib/ld-musl-x86_64.so.1" "$dest/lib/ld-musl-x86_64.so.1"
    fi
    touch "$dest/dev/null"
    objdump -d --disassemble=memset "$dest/usr/lib/libc.so" > "$role.memset"
    sha256sum "$dest"/app/bin/workload "$dest"/usr/lib/libc.so "$dest"/app/input/span-*.bin
done
printf '%s  %s\n' 79eba1786c29f186140e91cbd297a0e2762eb4784d308e18309170c163aa548e musl/usr/lib/libc.so  \
    8bf99df620a3f8f41c4d13acf83aa3214617fec3b3ea055620083514305be4f5 crabc/app/bin/workload \
    066151302290544901481fb3158e15ac70f1a3dc53281877e72d67c9a58219b2 musl/app/bin/workload | sha256sum -c
for trial in 1 2 3 4 5; do
    if [ "$((trial % 2))" = 0 ]; then order='musl crabc'; else order='crabc musl'; fi
    for offset in 0 3; do
        if [ "$offset" = 0 ]; then n1=38; input=aligned; else n1=39; input=unaligned; fi
        for scale in 1 2 3; do
            n="$((n1 * scale))"
            for role in $order; do
                trial_dir="/bench/trials/$trial-$offset-$n-$role"
                mkdir "$trial_dir"
                perf stat -x, -e instructions:u -o "$trial_dir/perf.csv" -- "$launcher" "/bench/$role" \
                    "$trial_dir/stdout" "$trial_dir/stderr" "$trial_dir/result.json" 20000 \
                    /app/bin/workload span_matrix "$n" memset 134217728 "$offset" \
                    "/app/input/span-$input.bin" /app/input/span-destination.bin
                cmp expected.out "$trial_dir/stdout"
                test ! -s "$trial_dir/stderr"
            done
        done
    done
done
PYTHONPATH=/repo/compat/perf:/repo python3 -B /bench/summarize.py
