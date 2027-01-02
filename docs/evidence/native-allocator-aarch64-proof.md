# Native AArch64 allocator proof: pending

The owned static and dynamic builders select the bitmap allocator for AArch64,
but neither the products nor the checks below have been run on AArch64 in this
lane. The legacy `scripts/build_owned_sysroot.py` still expects the former
allocator object and must be reconciled before its sysroot path can be claimed.
The worker lifecycle runner selects its oracle and loader for the native
architecture. The startup-errno receipt reader recognizes the bitmap product
and names the native loader. These changes are not AArch64 execution evidence.

On a native AArch64 Linux VM, using a Linux filesystem and the pinned native
image with its Cargo cache already populated, run from the repository root.
Use new output paths if these already exist. The following are the exact
installed-product checks to run; `rust-check.sh` selects the native image.

```sh
export CRABC_RUST_CHECK_NETWORK=none
export CRABC_RUST_CHECK_WRAPPER=
scripts/lanes/rust-check.sh python3 -B scripts/build_x86_64_owned_sysroot.py --architecture aarch64 --output /workspace/.work/aarch64/cutover-static
scripts/lanes/rust-check.sh python3 -B scripts/build_x86_64_owned_dynamic_sysroot.py --architecture aarch64 --output /workspace/.work/aarch64/cutover-dynamic
scripts/lanes/rust-check.sh python3 -B crabc-allocator/check_static.py
scripts/lanes/rust-check.sh bash compat/x86_64/run_owned_native_allocator_fork.sh --static-sysroot /workspace/.work/aarch64/cutover-static /workspace/.work/aarch64/cutover-dynamic
scripts/lanes/rust-check.sh bash compat/x86_64/run_owned_native_worker_lifecycle.sh --static-sysroot /workspace/.work/aarch64/cutover-static /workspace/.work/aarch64/cutover-dynamic
scripts/lanes/rust-check.sh bash compat/x86_64/run_owned_atfork_registry.sh --static-sysroot /workspace/.work/aarch64/cutover-static /workspace/.work/aarch64/cutover-dynamic
scripts/lanes/rust-check.sh bash compat/x86_64/run_owned_allocator_startup_errno.sh --static-sysroot /workspace/.work/aarch64/cutover-static /workspace/.work/aarch64/cutover-dynamic
scripts/lanes/rust-check.sh bash compat/x86_64/run_owned_allocator_data_limit.sh --static-sysroot /workspace/.work/aarch64/cutover-static
```

The final command currently rejects AArch64: its address-placement witness
encodes x86-64 sanitizer ranges. It needs an architecture-appropriate witness
without dropping the limit, placement or beyond-window checks before the
same proof can pass on AArch64. The startup runner still contains obsolete
provider machinery and must also be cleaned up while preserving its matrix.
None of these commands proves XSH, XTTY, Asterinas, consumer boot, rollback,
rescue, performance or memory ordering; those remain separate pending work.
