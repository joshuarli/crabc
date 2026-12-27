# General runtime-loader ownership work

The materialized initial dynamic product is the execution substrate, not a
substitute for runtime loading. `run_general_dynamic_dlopen.sh` reuses the
ordinary nested plugin consumer, whose plugin and transitive dependency are
absent from the initial graph. It runs as an executed installed/extracted runtime-load differential, not a
private selected-graph callback seam. The complete dynamic campaign remains open.

The compatibility source is musl 1.2.6, revision
`9fa28ece75d8a2191de7c5bb53bed224c5947417`, MIT:
`ldso/dynlink.c::{dlopen,load_library,load_deps,extend_bfs_deps,do_relocs,
queue_ctors,do_init_fini,install_new_tls,__libc_exit_fini}` and
`src/ldso/dlclose.c`. `dynlink.c::{find_sym2,do_dlsym,dladdr,dl_iterate_phdr}`
and `src/ldso/dlinfo.c` provide lookup and introspection behavior. Runtime maps remain resident after close; reopen retains
identity and process finalization owns destructors. Failed admission rolls back
only new maps. Physical close-time unmapping is not the musl parity target.

`general_dynamic_iterate_consumer.c`, run by
`run_general_dynamic_dlopen.sh`, is the installed/extracted callback witness
for the unwinder proposal's frame-enumeration prerequisite. Musl 1.2.6
`ldso/dynlink.c::dl_iterate_phdr` invokes the callback without holding its
loader read lock, checks and propagates its nonzero return, then takes that
lock only to read `current->next`; `src/ldso/dlclose.c` validates the handle
without unmapping it. The witness consequently closes the admitted
`libscope-first.so` from its outer callback, reads the borrowed name and
program-header mapping afterward, opens `libscope-second.so` exactly once,
and performs a nested enumeration that returns a sentinel at the retained
target. The outer walk must subsequently observe that appended DSO, while a
separate one-callback early-return probe proves return propagation. It does
not claim async-signal safety or unwind-provider qualification. A separate
`worker` invocation closes the target and opens/closes/reopens the second DSO
on a pthread joined inside the callback. Both invocations must complete and
match pinned musl; the component reader authenticates both output pairs.

The native entry is `x86_64_runtime_registry::runtime_iterate`, reached by
libc's `general_dlfcn::dl_iterate_phdr` private bridge. It snapshots one
`ProgramHeaderInfo` under `RuntimeGuard`, drops that guard before application
code, then reacquires it to read the current node's successor. Completed
appends can join the walk; this is not an atomic graph snapshot. The paused
AArch64 implementation in `ldso/src/loader.rs` is a separate owner.

The approved unwinder retains borrowed `.eh_frame`, LSDA and personality/text
addresses beyond the discovery callback. Native `RuntimeObject` nodes own
immutable names and retain mapped ELF objects for process lifetime.
`open_transaction` completes fallible relocation, protection and all-thread
TLS preparation before appending `UnpublishedObjects` under `RuntimeGuard`;
`relinquish` removes the appended nodes from the rollback owner's destructor.
Before publication, that destructor unmaps only its private runtime maps and
nodes. Initial objects borrow the permanent `GeneralInitialLoaderState`.
`runtime_close` only validates a handle, as pinned musl does: it neither
unlinks nor destroys those nodes/maps. Process finalization owns destructors.
This supplies the provider's post-callback mapping lifetime without a frame
registry or per-unwind pin. The stack descriptor is callback-local and TLS
data belongs to the calling thread; neither gets the ELF mapping guarantee.
The worker fixture checks the borrowed PHDR/name and read-only image bytes
after close and callback return. It is loader evidence; provider metadata
bounds and actual concurrent backtrace consumers remain separate requirements.

## Conventional musl main startup

The installed x86 product admits two explicit initial-main owners. Rust
`Scrt1.o` is selected only by its bounded `CRABC\0` `PT_NOTE` record (type
`0x43525401`, revision 1) *and* one exact weak undefined object
`GLOB_DAT` relocation for `__crabc_x86_64_owned_crt_handoff`. A missing half,
malformed or duplicate CRABC record, or a different relocation fails before a
write. That existing owned route keeps its 72-byte main-only RuntimeV1
descriptor and its 32-byte handoff unchanged.

An ordinary musl `crt1.o` has no CRABC note. Its selected libc keeps exactly
one weak undefined `STT_OBJECT` `R_X86_64_GLOB_DAT`, addend-zero request for
`__crabc_x86_64_loader_conventional_startup_v1`; no main image, other DSO,
strong/defined request, different visibility, or other relocation form is an
admission. The loader opens the declared installation aliases
`/usr/lib/libc.so` and `/lib/libc.musl-x86_64.so.1`, derives each opened file's
`(st_dev, st_ino)`, and considers only identities already admitted to the
initial graph. One admitted identity is required; same-inode aliases unify,
an unloaded alias has no authority, and distinct admitted aliases reject. The
pathname, SONAME, and possession of the import never grant this role.

The only conventional wire is the immutable 88-byte
`__crabc_x86_64_loader_conventional_startup_v1` record:

```text
u64 magic = 0x43524142435f4331; u32 version = 1; u32 abi_size = 88;
u32 process_mode = 2; u32 owner = 1; AtomicU8 state; u8 reserved[7];
const u8 *thread_pointer; const usize *dtv; usize dtv_words; usize module_count;
u64 generation = 1; usize run_initial; usize process_fini;
```

Ldso reserves its `PUBLISHING` state before the single `ARCH_SET_FS`, fills it
from the same retained `InstalledInitialTls` and graph owner as RuntimeV1,
publishes the RuntimeRegistry, then performs the record's sole release store
to `READY`. Libc first acquires and validates this complete record, including
the current TP/DTV prefix, before reading errno or any FS-relative slot. Raw
callback words become C-ABI `void(void)` callbacks only after that acquire;
`run_initial` is an explicit C-ABI adapter over the registry's internal Rust
implementation, and `process_fini` is the registry finalizer.

The loader-controlled GOT slot is the lifecycle selector. A non-null slot
selects and validates conventional startup, ignoring musl CRT's dummy
`init`, `fini`, and `rtld_fini` arguments. A null slot selects the owned path,
which still requires every existing owned callback and cannot fall back to
the conventional record. The ordinary main is a queued RuntimeRegistry node
after dependency postorder; its fini node is registered before any constructor
and finalizes in the same reverse order. Musl `dynlink.c` does not dispatch a
main `DT_PREINIT_ARRAY`, so this path does not add one.

A conventional main may have its own entry point and never call
`__libc_start_main`; Go's internal linker makes every cgo program so. musl's
`__dls3` has set up the initial thread and `environ` by then, so such a
program can use libc. After it publishes the record, ldso therefore calls the
in-image `__crabc_x86_64_libc_prepare_process_v1` with the main image's
initial stack. That call attaches the initial thread and publishes the
environment, auxiliary vector and stack guard, and runs no constructor. A
later `__libc_start_main` keeps the attached thread and runs the
constructors. The owned `Scrt1.o` path never makes this call.

The ELF source mapping is musl 1.2.6 `ldso/dynlink.c::{decode_dyn,count_syms,
gnu_lookup_filtered,find_sym,do_init_fini}` and
`crt/crt1.c` with `src/env/__libc_start_main.c`, under musl's MIT license.
GNU hash buckets certify only exported lookup candidates; an all-zero GNU
table has no exports yet may still carry relocation-indexed undefined dynsym
records. Direct relocations therefore validate each referenced 24-byte dynsym
record independently. `DT_VERSYM` filters external export candidates only;
direct/local records and `dladdr` retain their separate bounds. Musl does not
match requested version names or dereference `VERDEF`/`VERNEED`, so their
paired bounded tags remain source-inert metadata here rather than a glibc
version framework. Relocation preflight protects every consumed hash, version,
and direct-symbol record before the first write, preventing one relocation
from changing a later import's admission.

An ELF file may store its program-header table beyond the first file page.
`map_elf_for_role` reads the ELF header first, then maps that bounded table
separately. It still requires the complete table inside the file and a
readable, file-backed `PT_LOAD` for the retained `dl_iterate_phdr` view. This
follows musl `map_library`'s separate program-header read without increasing
the selected 32-entry admission bound.
`run_general_dynamic_elf_scope.sh` checks a relocated table in initial and
runtime DSOs, PIE and non-PIE, against pinned musl.

Musl `find_sym2` includes `STB_GNU_UNIQUE` in its eligible bindings for
relocations and `dlsym`; `dladdr` uses the same binding set. The installed
`run_general_dynamic_elf_scope.sh` case exercises a real `GLOB_DAT` reference
to a GNU unique DSO object, followed by `dlsym` and `dladdr`, in PIE and
non-PIE against pinned musl. `x86_64_general_relocation.rs` and
`x86_64_runtime_registry.rs` own those checks without GNU unique coalescing.

The retained Alpine `libcrypto.so.3` consumer carries the exact ordinary-DSO
set `DT_SYMBOLIC=0`, `DT_FLAGS=DF_SYMBOLIC|DF_BIND_NOW`, and
`DT_FLAGS_1=DF_1_NOW|DF_1_NODELETE`. Musl `decode_dyn` accepts those values,
while `prepare_lazy` consults only BIND_NOW/NOW and `do_relocs` still starts
external lookup at `head` (except `STB_LOCAL`). The installed initial graph
therefore admits exactly one zero-valued `DT_SYMBOLIC` plus those two inert
bits on a mapped process-lifetime DSO, retaining BIND_NOW/NOW behavior. It
does not add self-first lookup, unload policy, or a general flag allowance:
duplicate/nonzero `DT_SYMBOLIC`, `DT_TEXTREL`, `DF_TEXTREL`, and every other
unapproved flag still reject. This maps to musl 1.2.6
`ldso/dynlink.c::{decode_dyn,do_relocs,prepare_lazy}`.

This is an x86 installed-product boundary only. It does not widen the paused
AArch64 contract or claim the remaining dynamic-loader family complete.

## Relocation and coherent TLS generations

`x86_64_general_relocation.rs` takes borrowed slice-sized scope views and
uses the same lookup, preflight and apply algorithms for initial and runtime
transactions. Ordinary runtime relocation writes only the new suffix: retained
maps supply symbols, while only explicitly queued deferred GOT/PLT words may
be filled by a later successful admission. The initial private handoff
remains initial-only. Runtime GD relocations use monotonic module IDs with no
initial-array ceiling; TPOFF still requires an initial module with retained
Variant-II placement. Forty-object and new-GD-versus-IE regressions check the
direct algorithm boundary, including all-or-nothing failure before writes.

`x86_64_runtime_tls_view.rs` implements one prepared current-view generation.
FS+8 and FS+16 remain the immutable initial DTV and size table described by
the unchanged 72-byte RuntimeV1 record. The reserved aligned FS+24 word holds
an atomic pointer to a descriptor containing both current tables. Readers
acquire that pointer once; a new DTV cannot be paired with an old size table.
Existing module addresses are copied unchanged, preserving live mutations;
new module storage is copied from relocated templates with the ELF alignment
phase and zeroed TBSS. Prepared-but-abandoned generations unmap only their own
storage and cannot change a live thread's view.

The existing aligned FS+32 slot is reserved for libc's opaque
`SelectedWorkerCancellation *` cancellation-state pointer, not a ThreadControl
pointer. It is zero in fresh main/worker allocations, is never copied
from another thread, and survives descriptor growth unchanged. libc owns
release publication before callbacks/handler unmask, signal-safe acquire
lookup and clear/reclamation lifetime. ldso never dereferences it or calls
the pthread owner while locked. FS+40 remains the compiler's process guard;
neither reservation expands RuntimeV1 or the existing TCB allocation extent.

This descriptor layout and retained-generation storage are crabc ownership
machinery, not musl's private `struct pthread` or signal-barrier implementation.
Published old views remain mapped for in-flight readers and for TLS images
referenced by later views. Their release is attached to the existing opaque
worker-token boundary, after kernel clear-child-TID and reader withdrawal.
A failed unmap retains the current unreleased head for retry. The main thread's
views remain process-owned. An actual mmap test proves multiple generations,
over-aligned template/TBSS, unchanged addresses/live values, abandoned
preparation, old-view readers, bounds and unchanged initial attachment.
Concurrent acquire readers remain valid during repeated generation
publication; malformed/gapped/duplicate/overflowing module populations leave
the live view unchanged. The installed initial-product gate passes
through the same resolver/release path. `PreparedAllThreads` owns every
unpublished per-thread view under the mutation guard: partial failure drops
only new views and leaves every live descriptor untouched. Successful admission
publishes all views before making new object scope observable.

The ELF parser validates the initialized `PT_TLS.p_filesz` prefix against a
readable file-backed PT_LOAD. `p_memsz` describes the separate per-thread
allocation, so a pure-TBSS or extended zero-fill tail need not occupy a mapped
ELF extent. The aligned allocation must still fit Rust's object-size bound;
filesz/memsz, alignment/phase, duplicate-TLS and initialized-prefix checks
remain active. This follows musl 1.2.6 `map_library` and initial main-template
admission in `ldso/dynlink.c`. `general_dynamic_tbss.c` proves a filesz-zero,
8192-byte, 4096-aligned main template outside every LOAD extent, with distinct
zero-filled worker storage in installed PIE/non-PIE processes. The musl oracle and the candidate print the same result. Legacy general
initial-TLS negative cases still reject malformed prefixes before FS changes.

## One executing runtime registry

`x86_64_runtime_registry.rs` owns runtime object nodes and their dependencies in stable loader-owned
mappings, independent of the initial fixed stack-array capacity. The initial
canonical map owner becomes immutable at commit and is borrowed by the runtime
registry. Before commit, it rolls back its owned mappings, including a directly
admitted main after its dependencies; a kernel-mapped main is always borrowed.
Admission and scope changes serialize with worker TLS
allocation/release under one loader mutation boundary; no pthread list lock or
libc allocation is acquired there. The selected pthread owner calls allocate
before list publication and release only after list withdrawal, with that list
lock released in both cases.

All current-thread descriptors are prepared before any new module scope is
published. Scope publication follows descriptor publication for the retained
main and every registered worker, including allocations not yet cloned. Worker
creation copies the latest complete module population under the same lock.
No lock spans application constructors/destructors. Per-object execution
ownership handles recursive loading, concurrent initialization and process
shutdown while preserving source-shaped dependency and finalization order.

Initial registry nodes borrow canonical map identities and immutable metadata.
Their callback addresses and initial queue are prepared before ARCH_SET_FS;
publication follows the existing initial graph/RuntimeV1 commit without a
fallible step. The registry becomes the sole executing callback owner for the
installed feature; the old initial execution state serves only cfg-disjoint
private roots. Runtime nodes own newly mapped objects until relocation,
callback preflight, protection, RELRO and all-thread TLS preparation succeed.
Failed transactions drop only these new nodes/maps in reverse order. Retained
objects are not made rollback eligible; previously resolved words are never
relocated again.

The mutation boundary is a raw private futex lock, independent of libc malloc
and the pthread list. Constructor claims identify the executing kernel TID;
same-thread recursion skips its own claim, other threads wait outside the lock.
Finalizer ownership is registered before constructor invocation, but eligibility
requires completed initialization. An exiting constructor never dispatches
its own partially initialized object's destructor; completed dependencies
still finalize, matching musl's separate `ctor_visitor`/`constructed` states. Process shutdown closes
new admissions; process finalization is once-only and distinct from retained
`dlclose`, which validates identity without unloading or calling destructors.

`general_dlfcn.rs` is the cfg-selected installed C bridge. It owns real TLS
diagnostics and C sentinel adaptation, not object state. Its private function
imports resolve directly to the interpreter; the 72-byte RuntimeV1 and
32-byte OwnedCrtHandoff do not expand. An x86 tail trampoline preserves the
original C return address for `RTLD_NEXT`. Names, program headers and link-map
records borrow retained objects; `dl_iterate_phdr` drops the lock around user
callbacks and reads the successor afterward, admitting nested loading.

The installed static product has no loader. Its `static_dlfcn.rs` leaf is
musl 1.2.6's loaderless `libc.a` surface: every `dlopen` fails with
`Dynamic loading not supported`, `dlsym` reports `Symbol not found: %s`,
`dlclose` and `dlinfo` reject every handle as `Invalid library handle %p`,
`dladdr` returns 0, and `dl_iterate_phdr` reports only the executable.
`dlopen`, `dladdr` and `dl_iterate_phdr` keep musl's archive `STB_WEAK`
bindings. Both leaves share `dlfcn_diagnostic.rs` for per-thread `dlerror`
state and musl's `%s`/`%p`/`%d`/`%m` spellings. `run_ldso_static_dlfcn.sh`
(`ldso-static-dlfcn`) compares archive bindings, static ET_EXEC and static
PIE output, and weak overrides with musl `libc.a`; the dynamic runner
compares the seven `libc.so` exports with musl's.

`dlerror` text is pinned musl's, with musl `dlerror.c`'s lifetime: each
message is formatted into an internal-allocator buffer sized to it, replaced
and freed by the thread's next loader error, consumed once by `dlerror`, and
handed at a non-final thread's exit to a lock-free list that the next error
drains (`__dl_thread_cleanup`). `runtime_open` fills a private
`RuntimeDiagnostic` (message kind, errno or relocation type, and the full
copied names in an exact-size mapping that libc unmaps) before rollback
unmaps the failed suffix; `general_dlfcn` formats it with libc's own
`strerror` table. A bare name over `NAME_MAX` carries `UNSET_ERRNO`, so `%m`
shows the dlopen caller's errno as in musl. The RuntimeV1 loader facade
copies the same bytes instead of publishing them as `dlerror`. The kinds follow musl 1.2.6 `ldso/dynlink.c`'s
dlopen order: root load (`%m`, or the NOLOAD text for every NOLOAD root
failure), dependency load with `(needed by <path>)`, constructor state after
multithreaded fork, then the first relocation in `reloc_all`/`do_relocs`
order (DT_JMPREL, then DT_RELA): missing symbol, runtime initial-exec TLS,
or unsupported type. `map_elf_reporting_error` keeps `map_library`'s errno
classes: syscall errors survive, a directory is `EISDIR`, and every rejected
image form is `ENOEXEC`. Invalid handles print `%p` as musl does. Structural
crabc rejections without a musl message report the root as `ENOEXEC`.

Musl interprets only `RTLD_LAZY`, `RTLD_NOLOAD` and `RTLD_GLOBAL`: a mode
without `RTLD_LAZY` binds now and unknown bits are inert. The kernel-mapped
main image is named by `AT_EXECFN` (unless it names `/proc/`), else
`argv[0]`, in `dladdr`, `dl_iterate_phdr` and its link map; direct loader
entry names it by the program path. `RuntimeObject` is `repr(C)` with its
link map first, so a handle and its `RTLD_DI_LINKMAP` result are one address
as in musl. `general_dynamic_dlfcn_contract.c` checks all of this, plus
handle scope, `dlpi_adds`, retained close and exit-time dlopen, byte for byte
against pinned musl in `run_general_dynamic_dlopen.sh`. Musl also lists its
vDSO and, being libc, its loader; the contract compares only application
objects because the owned interpreter is a separate image with no vDSO node.

## Executed evidence and remaining conditions

`run_general_dynamic_dlopen.sh` first reuses the unchanged portable nested
plugin fixtures. Its ordinary TLS consumer then loads 41 runtime-new DSOs
while four workers remain alive, checks newly created worker templates,
GD/dlsym TLS, over-alignment, TBSS, retained live values/addresses, local/global
scope, promotion, repeated close/reopen/NOLOAD/NODELETE, introspection,
recursive self-open and concurrent once-only construction. Full stdout,
including reverse-order process destructors, matches pinned musl. A separate
scope consumer proves `RTLD_NEXT` from a local caller and ordered global
promotion. Five pre-callback failure cases preserve object count, existing
scope and TLS and permit a later successful load; new initial-exec TLS and
undefined-symbol failures are musl differentials, while malformed ELF cases
are owned fail-closed tests. The materialized product gate repeats these
consumers through both freshly installed and extracted sealed drivers.

Four further musl differentials share `general_dynamic_dlfcn_contract_dso.c`
and the path-reducing output helpers in `general_dynamic_dlfcn_contract.h`.
`general_dynamic_dlfcn_contract_rollback.c` fails a root whose TLS
dependency maps before a later dependency is missing or lacks a relocated
symbol: no constructor runs, no image or `dlpi_adds` is published, NOLOAD
reports both objects unloaded, and once the complete dependency is renamed
into place the retry constructs dependency-first and a thread that existed
across the failure reads the new TLS module. `..._concurrent.c` runs that
failure repeatedly beside sixteen global successes (half adding TLS) and
two dlsym/`dl_iterate_phdr` readers; readers never observe a rolled-back
object, published definitions and their TLS stay resolvable, images and
`dlpi_adds` only grow, and each thread keeps its own `dlerror`. It runs three
rounds per failure kind and prints only invariant counts. `..._reentrant.c`
reopens an unconstructed root with NOLOAD from its dependency's constructor,
which runs the root constructor nested, as musl `do_init_fini` skips only
objects the calling thread is visiting. That constructor consumes the
caller's pending error, reopens and closes itself, is found through its
handle but not `RTLD_DEFAULT` under `RTLD_LOCAL`, loads a new object, rolls
back a nested failure sharing the constructing dependency, and leaves a
failed open pending across the successful outer `dlopen`.
`..._malformed.c` with `..._malformed.py` covers the inputs `map_library`
rejects with `ENOEXEC`: empty and short files, `ET_REL` and `ET_CORE`, a
program-header table past EOF, no program headers, no `PT_DYNAMIC`, and a
relocatable dependency; none publishes an image and a valid load follows.
Musl does not validate the ELF identity or machine before mapping, so those
owned rejections stay outside the differential.

Four more share those objects. `..._fork.c` forks 24 times while another
thread alternates the failing graph with sixteen global loads (musl's
`__ldso_atfork` takes the loader and init/fini locks, so each child sees a
committed graph, the same failure text, working new loads and TLS in a new
child thread), and forks from a runtime constructor whose child fails a load,
reopens its still-constructing object and loads a TLS module.
`..._iterate.c` reopens and closes each visited image, runs the failing graph
and loads a new object from `dl_iterate_phdr` callbacks while another thread
loads. `..._tls.c` races eight TLS module loads against continuous thread
creation and exit plus a worker created before any load; every reader sees
the template and a private copy. `..._relr.c` loads a DSO whose 73 relative
relocations are a `DT_RELR` stream across a bitmap boundary. The installed
driver has no packed-relocation option, so `..._relr.py` packs its RELA form
in GNU ld's `-z pack-relative-relocs` shape; musl runs both its own linker's
output and an oracle object packed by the same rewrite. The owned mapper
still requires `DT_RELRENT` and rejects `DT_TEXTREL`, which musl accepts;
real linkers emit the former and the product links with `-z text`.

`run_general_dynamic_constructor_exit.sh` separately compares the same exiting
constructor as a runtime-new DSO and an initial dependency. Both retain the
completed earlier dependency's destructor but skip the incomplete object's
destructor. The source-root tests keep the harness libc's own ELF TLS resolver;
the owned resolver is exported only in production. Raw mincore-after-unmap
probes run in isolated no-libc child mappings so unrelated parallel test mmap
reuse cannot manufacture a failure. This harness isolation is not dynamic
fork support; the full source suite remains parallel.

Runtime counts and scratch allocation are resource-sized. Existing initial
ELF/path/per-object admission bounds remain; this is not a claim to remove
every initial parser limit. Library search is shared by initial and runtime
loads as described below. Installed initial discovery and symbol scope are
breadth-first. This keeps a
main direct dependency ahead of a same-named grandchild when committing
first-load identity and ancestry; legacy private roots retain their prior
discovery algorithm. Broader introspection/order parity still needs its own
qualification.

`dladdr` derives the first mapped page from the admitted PT_LOAD records,
matching musl's `kernel_mapped_dso` and `dladdr`. This differs from the ELF
load bias for non-PIE executables and from the loader's rollback span for the
kernel-owned main image. The installed consumer checks main-image results
against program-header geometry in PIE and non-PIE modes; neither path grants
the loader an unmap right over the executable.

## Deferred GOT/PLT admission and RELRO safety correction

`x86_64_deferred_relocations.rs` implements pinned musl's
`prepare_lazy/do_relocs/redo_lazy_relocs`: `RTLD_LAZY` may retain unresolved
strong GOT/PLT relocations, but not malformed symbols, absolute data/TLS
relocations, or objects requesting BIND_NOW. Undefined weak references bind
zero immediately. This is retry-on-later-dlopen behavior, not a first-call
PLT resolver. Calling a still-unresolved function is not made safe.

The registry retains validated pending coordinates in raw loader-owned
storage. New relocation preflight admits deferred destinations with the same
writable-load check as immediate ones. Retries use prospective final global scope: LOCAL
provider admission leaves a pending word unchanged, while later NOLOAD/GLOBAL
promotion can resolve it. Failed graph/TLS/relocation preparation cannot alter
retained pending words, visibility or TLS descriptors. All registered TLS
views publish before atomic aligned GOT-pointer stores; no callbacks occur
under the loader lock.

There is one explicitly isolated pinned-source safety correction. Musl seals
RELRO in `reloc_all`, then `redo_lazy_relocs` writes deferred GLOB_DAT through
that read-only page when a provider arrives. The ordinary GOT fixture faults
with SIGSEGV in pinned musl 1.2.6. Crabc preallocates a page/write journal,
temporarily makes only affected RELRO pages RW as the final fallible admission
step, publishes the committed graph/TLS and resolved pointers, and restores
every page read-only before callbacks or return. Abandonment or a later
mprotect failure restores earlier pages without writing any pointer. An
impossible restoration failure terminates rather than exposing a writable
runtime outside the transaction. This correction is not reported as musl
parity. Source tests prove actual protection faults after abandonment, late
permission failure and successful commit, with raw no-libc child isolation.

The installed driver defaults to NOW. `--binding lazy` selects genuine lazy
ELF; unresolved imports additionally require shared-object-only repeated
`--runtime-import NAME` declarations. Exact strong undefined object symbols
are checked against owned definitions before linking, and output dynamic
imports are checked again. No incidental undefined symbol, foreign provider
or private fixture graph is admitted; the receipt records binding and imports.

`run_general_dynamic_lazy.sh` runs installed/extracted PIE and non-PIE
consumers. It checks NOW rejection, deferred PLT/GOT admission, a later failed
absolute relocation leaving old GOT bytes/object count/visibility unchanged,
LOCAL versus GLOBAL promotion, preexisting-worker GD TLS, retained close, and
read-only GOT protection after completion. PLT output is a musl differential;
the GOT/RELRO fault versus success is the isolated safety correction above.
The complete dynamic campaign and broader introspection/order
qualification remain open. Main/last-thread process exit is qualified by the
separate installed `run_general_dynamic_pthread_exit.sh` consumer.

Dynamic fork freezes one coherent loader/libc state. Its source oracle is
musl 1.2.6 `src/process/fork.c`, `_Fork.c::__post_Fork`, and
`ldso/dynlink.c::{__ldso_atfork,queue_ctors,do_init_fini,__libc_exit_fini}`
under the same pinned MIT provenance above. User prepare callbacks precede
internal locks; parent/error and child callbacks follow their completion.
`pthread_atfork::fork` takes loader graph/callback ownership before key,
stdio, timezone, thread-list and process locks. `dynamic_tls::PreparedLoaderFork`
consumes exactly one parent/error or child completion through the two sealed
private imports `__crabc_x86_64_runtime_fork_prepare` and
`__crabc_x86_64_runtime_fork_complete`; they do not extend RuntimeV1.

`x86_64_runtime_lock::CallbackGuard` represents musl's separate init/fini
lock. Constructor bodies release it; finalizers retain it through process
exit. Fork takes it only when another logical runtime task can own callbacks,
so same-task constructor recursion and sole-task finalizer fork retain source
behavior. `runtime_fork_complete` translates a surviving constructor visitor's
Linux TID and marks other copied visitors `CONSTRUCTOR_ABANDONED`.
`open_transaction` rejects any constructor queue containing that state,
matching musl's `ctor_visitor->tid < 0` check. A completed root is not
requeued, including a completed member of a recursive cycle with another
abandoned visitor. It never restarts a partial constructor. Normal finalization cannot complete an abandoned constructor;
the isolated rejection fixture therefore finishes with `_Exit`.

`x86_64_initial_worker_tls::adopt_after_fork` changes the active TLS population
to the surviving TP and withdraws inherited allocation tokens. It unmaps no
copied storage, retains monotonic allocation identities, and leaves the
immutable initial RuntimeV1 record unchanged. FS+24 keeps the complete runtime
view chain, FS+32 keeps cancellation/cleanup state, and FS+40 keeps the process
canary. New child workers still copy relocated ELF templates rather than the
survivor's live values; later growth enumerates the adopted root and only new
workers. Libc transfers TSD and stack metadata before withdrawing old handles,
adopts robust-list metadata, refreshes its main TP/TID identity, and registers
a process-lifetime clear-child-TID word before user child callbacks.

`run_general_dynamic_fork.sh` proves this transaction with ordinary ELF DSOs
and pinned-musl differential process cases through installed/extracted PIE
and non-PIE. It covers main/worker callers with a live sibling, atfork order and
loader reentry, copied TLS/TSD/cleanup/canary state, fresh worker/module growth,
ordinary/kernel robust owner death, raw-fork failure unwind, recursive and
vanished constructors, held finalizers, and a worker surviving the adopted
main's kernel retirement. The focused dispatcher is `owned-dynamic-fork`.
Allocator-wide fork repair, arbitrary application locks, and full dynamic
campaign completion remain separate requirements. No public support promotion
or AArch64 qualification follows from this component.

## Installed library search and preload admission

`ldso/src/x86_64_library_search.rs` maps musl 1.2.6 `ldso/dynlink.c`
`path_open`, `fixup_rpath`, `load_library`, and initial environment admission
(revision `9fa28ece75d8a2191de7c5bb53bed224c5947417`, MIT). Names containing
slashes open directly. Short names first reuse retained first-load names and
file identities, then search startup `LD_LIBRARY_PATH`, the requesting
object's path and first-load ancestors, and the system tier. `DT_RUNPATH`
overrides `DT_RPATH`; musl follows ancestry for either tag. Empty colon/newline
components are skipped. ENOENT, ENOTDIR, EACCES and ENAMETOOLONG permit another
component; other open failures stop selection.

For the canonical installed interpreter `/lib/ld-crabc-x86_64.so.1`, musl's
installation prefix is empty, so the system tier reads
`/etc/ld-musl-x86_64.path`. This conventional compatibility pathname also
serves the installed interpreter alias. An absent file selects
`/lib:/usr/local/lib:/usr/lib` in that order. A present empty file, an open
error other than ENOENT, or a read/allocation failure suppresses defaults.
The first system-tier lookup retains its decision and a loader-owned mmap
copy of a present file. It never reopens that file after `dlopen`, `chdir`,
`setenv` or `unlink`; it calls neither libc allocation nor application code.
System directories in product evidence contain only installed libc/loader
files and explicitly built application DSOs, never the oracle runtime.

Musl `dlopen` calls `load_library(file, head)`: it starts from the executable,
including when a DSO invokes it. It does not use the return-address caller's
RUNPATH. The private libc/loader open ABI remains unchanged.
`x86_64_general_initial_graph.rs` retains first-load pathname/ancestry;
`x86_64_runtime_registry.rs` preserves that ancestry across retained dlclose,
reopen and duplicate identities. Failed loads retain no new ancestor nodes.

`load_preload` and `load_direct_deps` map to the same initial graph admission
in `x86_64_general_initial_graph.rs`. Nonsecure `LD_PRELOAD` is split on colon
and C whitespace, including vertical tab. Preloads are searched without a
requesting object: the main executable's RUNPATH does not select them.
Successful preloads become main pseudo-dependencies before ordinary
DT_NEEDED, preserving main-first global scope, once-only identity, initial
TLS materialization, and dependency-first constructors. Unused successful
preloads remain retained and finalize at exit. Missing/unmappable optional
preloads are ignored as in musl; an admitted object's missing dependency or
unresolved relocation fails the whole initial transaction before main.
Graph-capacity failures cannot masquerade as ignored optional preloads.

`$ORIGIN` and `${ORIGIN}` expand from the admitted DSO pathname. The main
executable obtains its name from `/proc/self/exe`; an unavailable proc path
suppresses that expansion as in musl. Unknown variables suppress the entire
object path. Initial UID/EUID/GID/EGID and AT_SECURE disable environment path
and preload admission for privileged images; secure mode also disables main
ORIGIN and nonabsolute DSO origins. Environment selection is fixed at startup
rather than refreshed after `setenv`.

The installed driver accepts `--application-runpath PATHS` and records that
explicit policy in its link plan and output receipt. A declared DSO with a
nondefault RUNPATH must carry a matching receipt bound to its bytes, RUNPATH
and canonical absolute `output_path`. Moving the DSO and unchanged receipt to
another directory requires a new declaration. Runtime path selection does
not add libraries to the final link command. Admitted pathnames, `$ORIGIN`
expansions and the environment/preload lists are sized to their bytes, as
in pinned musl; only its `2*NAME_MAX+2` search-candidate buffer and
`NAME_MAX` bare-name limit apply.

`run_general_dynamic_search.sh` runs the same 37 process decisions against
installed candidate and separately built pinned-musl roots, in PIE and
non-PIE modes, including extracted installations. It covers ancestry,
environment precedence, duplicate identity, legacy RPATH and RUNPATH
precedence, default directories, pathfile absence/content/empty/open/read
errors/cache, initial and privileged configured search, preload TLS and
lifecycle, C whitespace, ignored optional preloads, and unresolved failure.
Legacy-tag tests make exact dynamic-entry substitutions while preserving the
required process result; the driver normally emits RUNPATH.

Main ORIGIN is checked both without proc and with a read-only proc mount in
the disposable container namespace. Real setuid execution drops the launcher
to uid 65534, then executes root-owned fixture copies; each consumer requires
ruid=65534, euid=0 and AT_SECURE=1. It proves environment/preload suppression,
main ORIGIN rejection, absolute DSO ORIGIN admission, and relative DSO ORIGIN
rejection. The runner requires mount authority, never skips these proofs,
and unmounts proc and removes temporary setuid bits on completion or failure.
The coordinator's dedicated materialized-loader dispatcher supplies only
that command's additional namespace-mount authority.

The fixed search regressions cover a dependency available only through main
ancestry or `/lib`, a preloaded identity (8, not 7), and initial breadth-first
identity selection (7, not 8); all match musl. Direct interpreter command-line
entry reuses this policy for owned PIE and non-PIE executables. Its independent
main-image role, transaction mapping ownership, stack/auxv handoff, options,
listing and relocated-interpreter prefix behavior are specified and tested
in [direct-interpreter.md](direct-interpreter.md).
