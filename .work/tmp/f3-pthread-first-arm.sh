#!/bin/sh
set -eu
export TMPDIR=/workspace/.work/aarch64/tmp CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
product=/workspace/.work/aarch64/pthread-first-final
python3 -B scripts/build_x86_64_owned_dynamic_sysroot.py --architecture aarch64 --output "$product" > /workspace/.work/aarch64/first-arm-build.log 2>&1
work=/workspace/.work/aarch64/first-mask-fixtures
mkdir -p "$work/oracle" "$work/old/lib" "$work/old/usr/lib" "$work/fixed/lib" "$work/fixed/usr/lib"
/usr/local/bin/crabc-aarch64-musl-gcc -static -fno-pie -no-pie -pthread -fno-builtin /workspace/compat/x86_64/owned_signal_handler_fork_probe.c -o "$work/oracle/probe"
/old-product/bin/crabc-cc-dynamic --dynamic-pie -O2 /workspace/compat/x86_64/owned_signal_handler_fork_probe.c -o "$work/old/probe"
"$product/bin/crabc-cc-dynamic" --dynamic-pie -O2 /workspace/compat/x86_64/owned_signal_handler_fork_probe.c -o "$work/fixed/probe"
for lane in old fixed; do
    if [ "$lane" = old ]; then source=/old-product; else source=$product; fi
    cp "$source/lib/ld-crabc-aarch64.so.1" "$work/$lane/lib/"
    cp "$source/usr/lib/libc.so" "$work/$lane/usr/lib/"
done
for lane in oracle old fixed; do
    for mode in first-mask default-mask explicit-mask c11-mask clone-failure; do
        set +e
        timeout 30 chroot "$work/$lane" /probe "$mode" > "$work/$lane-$mode.stdout" 2> "$work/$lane-$mode.stderr"
        status=$?
        set -e
        printf '%s\n' "$status" > "$work/$lane-$mode.status"
        printf '%s %s %s\n' "$lane" "$mode" "$status"
        if [ "$lane" = old ] && [ "$mode" = first-mask ]; then
            test "$status" = 51
        else
            test "$status" = 0
            if [ "$lane" != oracle ]; then
                cmp "$work/oracle-$mode.stdout" "$work/$lane-$mode.stdout"
                cmp "$work/oracle-$mode.stderr" "$work/$lane-$mode.stderr"
            fi
        fi
    done
done
sha256sum "$work/oracle/probe" "$work/old/probe" "$work/fixed/probe" "$product/usr/lib/libc.so" > "$work/identities.sha256"
cat /sys/fs/cgroup/memory.events
