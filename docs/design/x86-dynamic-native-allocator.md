# Native allocator ownership in the x86 dynamic runtime

The installed x86-64 dynamic and static sysroot builders select the
`crabc-allocator` bitmap allocator. Libc owns its C ABI wrappers, startup and
thread/fork integration; the dynamic loader owns mappings, relocation and TLS,
not allocator state. The loader's runtime handshake transfers no allocator
pointer or ownership.

Following the validated TLS handoff and installation of startup state,
`libc/src/c_abi/x86_64/owned_dynamic_runtime.rs` initializes the allocator
with the page size before application preinit and constructors. Static startup
performs the corresponding initialization in `static_startup.rs`. Failure
terminates startup rather than selecting another provider. Thread teardown and
prepared fork use the same libc-owned lifecycle hooks described in the
[allocator design](allocator.md).

Installed-product tests include `owned-native-allocator-dso`,
`owned-native-allocator-fork`, `owned-allocator-startup-errno`, and the
worker-lifecycle and lazy-init runners. A pass is specific to the supplied
product and host; it is not native AArch64, consumer or Asterinas proof. The
remaining qualification is tracked by [CRAB-82](../../work/tickets/CRAB-82.json).
