#!/bin/sh
set -eu
export LC_ALL=C PYTHONPATH=/workspace/compat/perf:/workspace
output=/work/totals
mkdir "$output"
printf 'ok\n' > "$output/expected"
launcher=/launcher/x86_64_timing_launcher
sha256sum "$launcher" /work/roots/{crabc,musl}/app/bin/workload /work/roots/{crabc,musl}/usr/lib/libc.so
for trial in 1 2 3 4 5; do
    for row in allocator_64 allocator_4k; do
        if [ "$row" = allocator_64 ]; then counts='100000 200000'; else counts='50000 100000'; fi
        for count in $counts; do
            for implementation in musl crabc; do
                result="$output/$implementation-$row-$count-$trial"
                mkdir "$result"
                perf stat -x, -e instructions:u -o "$result/perf.csv" -- "$launcher" "/work/roots/$implementation" \
                    "$result/stdout" "$result/stderr" "$result/result.json" 20000 /app/bin/workload "$row" "$count"
                cmp "$result/stdout" "$output/expected"
                test ! -s "$result/stderr"
            done
        done
    done
done
python3 -B /work/summarize.py "$output"
