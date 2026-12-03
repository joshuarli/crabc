#!/bin/sh
set -eu

# Run in the native ARM devbox after seeding the exact checkout's Cargo
# registry and authenticated mimalloc archive on the ext4 work volume.
lane=/work/crabc-pointer-equality-4a98
revision=4a98b032837db9f24232f66c1f69b868493d0689
image=sha256:7b7cd03d19a2e65ea35addb5358bcb849dd935e8cb717581e42233356d40d683
cd "$lane"
test "$(git rev-parse HEAD)" = "$revision"
test "$(uname -s)/$(uname -m)" = Linux/aarch64
test "$(df -T "$lane" | awk 'END {print $2}')" = ext4
test "$(docker image inspect "$image" --format '{{.Os}}/{{.Architecture}} {{.Id}}')" = "linux/arm64 $image"
git rev-parse HEAD
uname -smr
df -T "$lane"
docker image inspect "$image" --format '{{.Os}}/{{.Architecture}} {{.Id}}'
printf '%s  %s\n' 1e432f0559a4ab512143b9bff7a700541a2c8d4712b26a72de3e0222790da305 \
  "$lane/compat/allocator/.cache/mimalloc-3.5.0.tar.gz" | sha256sum -c -

docker run --rm --init --platform linux/arm64 --network none \
  --memory 1g --memory-swap 1g --cpus 1 --workdir /workspace \
  -e GIT_OPTIONAL_LOCKS=0 -v "$lane:/workspace" "$image" sh -ec '
    export TMPDIR=/workspace/.work/aarch64/tmp CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
    sh .work/aarch64/lookup-tests/startup-arm-check.sh > .work/aarch64/lookup-tests/loader-tests.log 2>&1
    grep -E "test result:|^oom(_kill)? " .work/aarch64/lookup-tests/loader-tests.log
  '

docker run --rm --init --platform linux/arm64 --network none \
  --memory 2g --memory-swap 2g --cpus 1 --workdir /workspace \
  -e GIT_OPTIONAL_LOCKS=0 -v "$lane:/workspace" "$image" sh -ec '
    export TMPDIR=/workspace/.work/aarch64/tmp CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
    product=/workspace/.work/aarch64/installed-pointer-equality
    python3 -B scripts/build_x86_64_owned_dynamic_sysroot.py --architecture aarch64 --output "$product" > .work/aarch64/lookup-tests/build.log 2>&1
    sha256sum "$product/lib/ld-crabc-aarch64.so.1" "$product/share/crabc/manifest.json"
    bash compat/x86_64/run_general_dynamic_elf_scope.sh "$product" > .work/aarch64/lookup-tests/scope.log 2>&1
    cat .work/aarch64/lookup-tests/scope.log
    cat /sys/fs/cgroup/memory.events
    test "$(awk '\''$1 == "oom" {print $2}'\'' /sys/fs/cgroup/memory.events)" = 0
  '
