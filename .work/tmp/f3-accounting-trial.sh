set -eu
cd "$HOME/repos/crabc/.work/wt/f3-current-check"
pin=$(python3 -B compat/x86_64/core_image.py)
common_git=$(git rev-parse --path-format=absolute --git-common-dir)
native=/workspace/.work/x86_64
exec docker run --rm --init --name crabc-f3-accounting-trial --network none --memory 4g --memory-swap 4g --cpus 1 --cpuset-cpus 4 --platform linux/amd64 --workdir /workspace \
  -e RUSTC_WRAPPER=/usr/local/bin/kache -e TARGET_TRIPLE=x86_64-unknown-linux-musl -e ARCH=x86_64 -e CARGO_HOME="$native/cargo" -e CRABC_WORK_DIR="$native" -e TMPDIR="$native/tmp" \
  -e PYTHONDONTWRITEBYTECODE=1 -e GIT_OPTIONAL_LOCKS=0 -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=/workspace -e CRABC_X86_HEADER_DECLARATION_IMAGE_ID="crabc-core-evidence@$pin" \
  -v "$PWD:/workspace" -v "$common_git:$common_git:ro" -v "$PWD/.work/x86_64/tmp:/tmp" -v "$PWD/.work/x86_64/target:/workspace/target" "$pin" \
  timeout 1800 python3 -B compat/x86_64/run_qualification_gate.py capability.accounting
