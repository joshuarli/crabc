#!/bin/sh
set -eu
cd "$HOME/repos/crabc/.work/wt/f3-dns-clock"
image_id=$(python3 -B compat/x86_64/core_image.py)
common_git=$(git rev-parse --path-format=absolute --git-common-dir)
work=$PWD/.work/x86_64
docker run --rm --init --platform linux/amd64 --network none --memory 4g --memory-swap 4g --cpus 1 --cpuset-cpus 5 \
    --ulimit core=0:0 --ulimit memlock=67108864:67108864 --workdir /workspace \
    --env GIT_OPTIONAL_LOCKS=0 --env GIT_CONFIG_COUNT=1 --env GIT_CONFIG_KEY_0=safe.directory --env GIT_CONFIG_VALUE_0=/workspace \
    --env RUSTC_WRAPPER=/usr/local/bin/kache --env CARGO_HOME=/workspace/.work/x86_64/cargo --env TMPDIR=/workspace/.work/x86_64/tmp \
    --volume "$PWD:/workspace" --volume "$common_git:$common_git:ro" "$image_id" \
    python3 -B scripts/build_x86_64_owned_sysroot.py --output /workspace/.work/x86_64/f3-dns-clock-static \
    > "$work/f3-dns-clock-static-build.log" 2>&1
docker run --rm --init --platform linux/amd64 --network none --memory 4g --memory-swap 4g --cpus 1 \
    --ulimit core=0:0 --cap-add SYS_CHROOT --workdir /workspace --env PYTHONDONTWRITEBYTECODE=1 \
    --env TMPDIR=/workspace/.work/x86_64/tmp --volume "$PWD:/workspace" --volume "$common_git:$common_git:ro" \
    "$image_id" bash compat/x86_64/run_owned_resolver_cancellation.sh --static \
    /workspace/.work/x86_64/f3-dns-clock-static /workspace/.work/x86_64/f3-dns-clock-static-cancellation \
    > "$work/f3-dns-clock-static-cancellation.log" 2>&1
