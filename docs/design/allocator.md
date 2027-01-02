# Allocator design

The owned x86-64 static and dynamic sysroots select `crabc-allocator`, a
`no_std` bitmap allocator adapted from XSH. Its [README](../../crabc-allocator/README.md)
describes the allocation contract, VM and hardening limits, and test commands;
[provenance](../../crabc-allocator/PROVENANCE.md) records its upstream sources
and license. The crate depends on `crabc-core`, not libc. The owned libc wraps
its Rust-mangled ABI to provide C allocation and errno behavior.

Static startup establishes TLS and initializes the allocator from `AT_PAGESZ`
before executable preinit and constructors. Dynamic startup initializes it
after the loader's TLS handoff and before application startup. Initialization
failure is fatal. Allocation before initialization, after TLS is available,
fails with `ENOMEM`. The static and dynamic startup adapters and allocation
wrappers remain libc-owned; the loader does not own the allocator.

The allocator uses per-thread heaps and out-of-line metadata. It supports remote
free and opportunistic reclamation. Libc calls `thread_exit` after the last
allocating thread destructor. `__crabc_malloc_idle` offers an explicit
synchronous idle sweep; no background scavenger is started. See the crate
README for pressure, reclamation, misuse-detection and memory-return limits.

## Fork

Libc's prepared fork paths call the allocator's before/after hooks around the
process copy, without allocator calls or foreign callbacks while its locks are
held. A child can recover a vanished thread's page when it frees a block on
that page; not all memory belonging to vanished threads is reclaimed. Raw
`_Fork` does not acquire these locks or promise that repair. See
[`pthread_atfork.rs`](../../libc/src/c_abi/x86_64/pthread_atfork.rs) and the
[allocator README](../../crabc-allocator/README.md#calling-contract).

## Evidence and outstanding qualification

The installed x86-64 runners include `owned-allocator-lazy-init`,
`owned-allocator-startup-errno`, `owned-allocator-data-limit`,
`owned-native-allocator-fork` and `owned-native-worker-lifecycle`; invoke them
through `./scripts/dev-x86_64.sh`. Their results cover only the executed
products and configurations. See [CRAB-82](../../work/tickets/CRAB-82.json)
for the remaining native AArch64, XSH, XTTY, Asterinas and recovery work. A
product selection or an x86-64 pass does not establish those claims.
