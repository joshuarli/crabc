#!/bin/sh
set -eu
printf 'arch: '; uname -m
printf 'work filesystem: '; df -T /workspace | tail -1
printf 'memory.max: '; cat /sys/fs/cgroup/memory.max
printf 'memory.swap.max: '; cat /sys/fs/cgroup/memory.swap.max
printf 'cpu.max: '; cat /sys/fs/cgroup/cpu.max
cat /sys/fs/cgroup/memory.events
test "$(cat /sys/fs/cgroup/memory.max)" = 1073741824
test "$(cat /sys/fs/cgroup/memory.swap.max)" = 0
test "$(cat /sys/fs/cgroup/cpu.max)" = '100000 100000'
test "$(awk '$1 == "oom" {print $2}' /sys/fs/cgroup/memory.events)" = 0
export CARGO_BUILD_JOBS=1
export TMPDIR=/workspace/.work/aarch64/lookup-tests
rustc --edition=2021 --test --cfg crabc_general_initial_graph \
  --cfg crabc_general_initial_tls_materialization_v1 --cfg crabc_general_loader_libc_tls_runtime_v1 \
  --cfg crabc_general_initial_lifecycle --cfg crabc_dynamic_main_thread_runtime_v1 \
  --cfg 'feature="x86_64-owned-dynamic-runtime"' ldso/src/lib.rs \
  -o .work/aarch64/lookup-tests/loader-tests
.work/aarch64/lookup-tests/loader-tests --test-threads=1
cat /sys/fs/cgroup/memory.events
test "$(awk '$1 == "oom" {print $2}' /sys/fs/cgroup/memory.events)" = 0
