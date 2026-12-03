#!/bin/sh
set -eu
. /home/josh/crabc-env.sh
W=.work/x86_64/f3-baseline/out/dynamic
i=0
while [ "$i" -lt 20 ]; do
    i=$((i+1))
    if ! output=$(./scripts/dev-x86_64.sh materialized-dynamic-sysroot --resume "$W" --next 2>&1); then
        printf '%s\n' "$output"
        case "$output" in
            *"no missing dynamic product cases"*) ;;
            *) echo "RESUME-FAILED"; exit 1 ;;
        esac
        break
    fi
    printf '%s\n' "$output" | tail -3
done
./scripts/dev-x86_64.sh materialized-dynamic-sysroot --resume "$W" --finish
echo RESUME-DONE
