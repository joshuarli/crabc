#!/bin/bash
# same shape as run_in_dynamic_loader_mount_container, offline; $CO = checkout
CO=${CO:-/home/user/crabc}; W=$CO/.work/x86_64; IMG=$(cat /home/user/scratch/img); mkdir -p $W/{tmp,target,cargo}
exec docker run --rm --init --network none $XARGS --cap-add=SYS_CHROOT --cap-add=SYS_ADMIN --cap-add=SYS_PTRACE --security-opt=apparmor=unconfined --workdir /workspace \
 --env RUSTC_WRAPPER=/usr/local/bin/kache --env CARGO_HOME=/workspace/.work/x86_64/cargo --env CRABC_WORK_DIR=/workspace/.work/x86_64 --env TMPDIR=/workspace/.work/x86_64/tmp \
 --env PYTHONDONTWRITEBYTECODE=1 --env GIT_OPTIONAL_LOCKS=0 --env GIT_CONFIG_COUNT=1 --env GIT_CONFIG_KEY_0=safe.directory --env GIT_CONFIG_VALUE_0=/workspace \
 -v $CO:/workspace -v $W/tmp:/tmp $IMG "$@"
