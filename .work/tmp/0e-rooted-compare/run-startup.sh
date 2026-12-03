#!/bin/sh
set -eu
variant=$1
experiment=/ab
retained=/fixtures
out="$experiment/measure-$variant-$2"
mkdir "$out"
for lane in base "$variant" musl; do
    root="$out/$lane"
    mkdir -p "$root/usr/lib"
    if [ "$lane" = musl ]; then source="$retained/musl"; else source="$retained/mallocng"; fi
    cp -a "$source/app" "$source/lib" "$root/"
    if [ "$lane" = musl ]; then
        cp "$source/usr/lib/libc.so" "$root/usr/lib/libc.so"
        cp -a "$source/opt" "$root/"
    else
        install -m 0755 "$experiment/$lane.so" "$root/usr/lib/libc.so"
        rm "$root/lib/ld-crabc-x86_64.so.1"
        ln "$root/usr/lib/libc.so" "$root/lib/ld-crabc-x86_64.so.1"
    fi
    mkdir "$root/dev"
    if ! mknod "$root/dev/null" c 1 3; then touch "$root/dev/null"; fi
done
launcher=/launcher
printf 'ok\n' > "$out/expected"
sha256sum "$launcher" "$out"/*/app/bin/* "$out"/*/usr/lib/libc.so
for trial in 1 2 3 4 5; do
    if [ "$((trial % 2))" = 0 ]; then order="musl $variant base"; else order="base $variant musl"; fi
    for lane in $order; do
        for kind in nop startup constructor graph; do
            result="$out/$lane-$kind-$trial"
            mkdir "$result"
            case "$kind" in
                nop) set -- /app/bin/counts-nop ;;
                startup) set -- /app/bin/workload startup 1 ;;
                constructor) set -- /app/bin/constructor startup_constructor_destructor 1 ;;
                graph) set -- /app/bin/workload dlopen_graph 1 /app/lib/libbench_graph_root.so ;;
            esac
            perf stat -x, -e instructions:u -o "$result/perf.csv" -- "$launcher" "$out/$lane" \
                "$result/stdout" "$result/stderr" "$result/result.json" 20000 "$@"
            awk -F, 'NF >= 5 && $3 == "instructions:u" && $1 ~ /^[0-9]+$/ && $5 == 100.0 { valid = 1 } END { exit !valid }' "$result/perf.csv"
            if [ "$kind" = nop ]; then test ! -s "$result/stdout"; else cmp "$out/expected" "$result/stdout"; fi
            test ! -s "$result/stderr"
        done
    done
done
PYTHONPATH=/workspace/compat/perf:/workspace python3 -B - "$out" <<'PY'
from pathlib import Path
from statistics import median
import sys
import x86_64_evidence as evidence

out = Path(sys.argv[1])
runs = {}
for result in sorted(out.glob("*/result.json")):
    status = evidence.timing_launcher_status(evidence.load_json(result, str(result)))
    if status != {"kind": "exit", "code": 0}:
        raise SystemExit((result, status))
    lane, kind, _ = result.parent.name.rsplit("-", 2)
    events = [line.split(",") for line in result.with_name("perf.csv").read_text().splitlines()]
    (event,) = [event for event in events if len(event) >= 5 and event[2] == "instructions:u"]
    assert int(event[0]) > 0 and int(event[3]) > 0 and float(event[4]) == 100.0
    runs.setdefault(lane, {}).setdefault(kind, []).append(int(event[0]))
for lane, kinds in runs.items():
    for kind, count in kinds.items():
        if kind == "nop":
            print(lane, kind, count)
            continue
        corrected = [v - overhead for v, overhead in zip(count, kinds["nop"], strict=True)]
        print(lane, kind, "raw", count, "corrected", corrected, "median", median(corrected), "range", (min(corrected), max(corrected)))

assert set(runs) == {"base", "candidate", "musl"}
for lane in runs:
    assert set(runs[lane]) == {"nop", "startup", "constructor", "graph"}
    assert all(len(counts) == 5 for counts in runs[lane].values())
for kind in ("startup", "constructor", "graph"):
    def corrected(role):
        return [sample - nop for sample, nop in zip(runs[role][kind], runs[role]["nop"], strict=True)]
    candidate = corrected("candidate")
    for reference in ("base", "musl"):
        ratios = [value / ref for value, ref in zip(candidate, corrected(reference), strict=True)]
        print(f"candidate/{reference} {kind} {ratios} median={median(ratios):.9f} range={min(ratios):.9f}..{max(ratios):.9f}")
PY
