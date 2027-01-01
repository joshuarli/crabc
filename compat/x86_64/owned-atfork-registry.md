# Owned atfork callback registry

Owned Linux/x86-64 static and dynamic products allocate one process-lifetime
record for each successful `pthread_atfork` registration. There is no fixed
callback count. If the existing owned allocator cannot supply a record,
registration returns positive `ENOMEM` before acquiring the registry lock or
changing the list. The frozen private archive still uses its no-allocation
32-record table and reports `ENOMEM` when that table is full.

`libc/src/c_abi/x86_64/pthread_atfork.rs` translates
`src/thread/pthread_atfork.c` from musl 1.2.6, release revision
`9fa28ece75d8a2191de7c5bb53bed224c5947417` (MIT; archive digest in
`compat/upstreams.toml`). `AtforkNode` retains the source record's three
optional callbacks followed by previous/next links. Registration allocates
before locking and prepends the completed record. `__fork_handler` traverses
newest to oldest for prepare callbacks, leaving the head cursor at the oldest
record. Parent or child completion follows the previous links forward through
registration order and restores the newest head before unlocking. A failed
fork executes the parent callbacks and also restores that orientation.

The owned internal allocation entry in
`libc/src/c_abi/x86_64/static_c_abi.rs::allocator::allocate_internal` uses the
same backend, alignment and failure translation as the existing C malloc
wrapper. It preserves musl's private `__libc_malloc` choice without calling an
application replacement for public malloc. This adds no allocator algorithm,
backend, dependency, C allocation API, or AArch64 change. Records are never
freed because the source API has no callback deregistration operation. Each
callback must remain executable whenever a later fork can reach it.

The selected runtime retains its existing paired registry lock even when the
list is empty. Musl's unlocked empty-list fast path is omitted so a concurrent
first registration cannot cross an unprotected fork snapshot. All node links
and the traversal cursor are accessed under the lock; allocation remains
outside it. User callbacks must return normally and must not reenter this
registry while its lock is held. The outer fork transaction and the private
archive's callback table are otherwise unchanged by this registry slice.

Run `./scripts/dev-x86_64.sh owned-atfork-registry` for the installed-product
differential. `owned_atfork_registry_probe.c` first completes an empty-registry
fork, then registers 67 distinct callback triples and verifies exact reverse
prepare and forward parent/child order. It also observes a null triple,
registration and another fork in the first child, parent and worker
registrations after a completed fork, callback records surviving worker exit,
and repeated forks. The probe extends the registry to 4096 allocated records,
reusing 70 distinct callbacks with a changed permutation every 70 records so
order remains observable across distant nodes. Three child generations
inherit and extend their own copies to 4099 records while the original parent
retains 4096. Contained syscall
failures then verify parent completion and subsequent registration at resource
size. The runner records the native Linux/x86-64 host identity beside raw
oracle and candidate stdout for every installed entry mode.

The `allocating-threads` scenario covers the allocator's own locks. In each of
40 new processes four threads make the first allocations while the main thread
forks, and every child must allocate, run a thread that allocates, fork again
and exit. A child that inherits a held allocator lock ends at its alarm. See
[the allocator's fork section](../../docs/design/allocator.md#fork-with-the-c-backend).

The `locale-threads` scenario does the same for the locks behind `setlocale`
and `bindtextdomain`, which `fork` holds in musl's order after the exit
registry and before named IPC: four threads call one of them while the main
thread forks 200 times, and every child must make the same call.

On native Linux x86-64 and AArch64, `run_owned_atfork_registry.sh` without
arguments builds the default products and a separate private bitmap pair.
It compares both pairs to the pinned musl oracle through static, static PIE,
and dynamic PIE and non-PIE with kernel and direct interpreter entry.
The combined builder retains both private bitmap products in
`bitmap/installed.build/`. The installed allocator fork scenarios use that
same pair. The gate also packages the combined tree, extracts it to a new
path and compares all declared bytes. It reruns the registry and exit checks
with both drivers in `bitmap/extracted/` so the package has to work after
relocation. Other consumers continue to receive the default products.

Pass a dynamic sysroot alone to run
the dynamic entries, or pass `--static-sysroot STATIC_SYSROOT DYNAMIC_SYSROOT`
to test both supplied products without rebuilding them. The dynamic qualification
catalog runs the same leaf on each supplied product. Driver receipts retain ordinary owned
linkage evidence. The focused private `libc-pthread-atfork` gate independently
checks that the older 32-record path remains intact. The runtime fixture does
not force exhaustion of the allocator or change the outer fork subsystem's
existing limits.

The installed products keep `__aio_atfork`, `__execvpe`, `__futimesat`,
`__ldso_atfork`, `__membarrier_init`, `__stdio_exit`, `__fork_handler` and
`__funcs_on_exit` private to libc, matching the hidden declarations in pinned
musl's internal and source-only headers. The static archive retains hidden
definitions; its weak atfork and exit fallbacks can still be replaced during
static linking. The inert private-fixture `__stdio_exit` fallback retains
musl `exit.c`'s default-visible weak shape, while the owned stream-finalization
body is strong and hidden. Public `execvpe` and `futimesat` retain their weak,
default-visible aliases.

The runner compiles `owned_process_private_symbols_probe.c` once with installed
headers and links that object against pinned musl and both dynamic executable
kinds. Kernel and direct-loader entry must reject every private spelling
through `dlsym(RTLD_DEFAULT, ...)`, report `dlerror`, and still resolve the
public process, atfork, exit and alias names.

The same lookup probe rejects the seven component test markers listed in
`owned_process_private_symbols_probe.c`. Component runners identify their
archive members through real allocation, environment, file-action, directory
and temporary-name APIs. Typed volatile public function pointers in the C
probes retain ordinary extraction while the existing member, backend and link
map checks establish ownership. The real `__crabc_runtime_v1` descriptor getter
remains exported for Rust facade consumers.
