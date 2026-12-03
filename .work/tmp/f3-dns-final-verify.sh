#!/bin/sh
set -eu
cd "$HOME/repos/crabc/.work/wt/f3-resolver-vdso"
image_id=$(python3 -B compat/x86_64/core_image.py)
common_git=$(git rev-parse --path-format=absolute --git-common-dir)
native=/workspace/.work/x86_64
products=$native/resolver-products
bounded() {
    docker run --rm --init --platform linux/amd64 --network none --memory 4g --memory-swap 4g --cpus 1 --cpuset-cpus 5 \
        --ulimit core=0:0 --ulimit memlock=67108864:67108864 --cap-add SYS_CHROOT --workdir /workspace \
        --env GIT_OPTIONAL_LOCKS=0 --env GIT_CONFIG_COUNT=1 --env GIT_CONFIG_KEY_0=safe.directory --env GIT_CONFIG_VALUE_0=/workspace \
        --env RUSTC_WRAPPER=/usr/local/bin/kache --env CARGO_HOME="$native/cargo" --env TMPDIR="$native/tmp" \
        --env PYTHONDONTWRITEBYTECODE=1 --volume "$PWD:/workspace" --volume "$common_git:$common_git:ro" "$image_id" "$@"
}
bounded python3 -B compat/resolver-network/prepare_x86_64.py --output "$products" > .work/x86_64/f3-final-prepare.log 2>&1
bounded python3 -B compat/resolver-network/run_x86_64.py --static-sysroot "$products/static-sysroot" \
    --dynamic-sysroot "$products/dynamic-sysroot" --extracted-static-sysroot "$products/static-extraction/crabc-x86_64-owned-static-sysroot" \
    --extracted-dynamic-sysroot "$products/dynamic-extraction" --work-root "$native/f3-resolver-verify" \
    --report "$native/f3-resolver-network.json" > .work/x86_64/f3-final-network.log 2>&1
./scripts/dev-x86_64.sh perf-c run --implementation-smoke --cpu 5 --timeout 60 --workload resolver_dns_tcp --workload resolver_dns_dual \
    --dynamic-product .work/x86_64/resolver-products/dynamic-sysroot --work-dir .work/x86_64/f3-final-clock-smoke \
    > .work/x86_64/f3-final-clock-smoke.log 2>&1
