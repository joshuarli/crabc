//! Bounded Linux/x86-64 static `pthread_create`/`pthread_join` worker leaf.
//!
//! This is a deliberately private lifecycle leaf, not an x86 pthread
//! runtime. Its allocation, clone flag selection, child-stack handoff, and
//! join-after-`CLONE_CHILD_CLEARTID` ordering are source-mapped to pinned musl
//! 1.2.6 release commit `9fa28ece75d8a2191de7c5bb53bed224c5947417`, under
//! musl's MIT license:
//!
//! - `src/thread/pthread_create.c::__pthread_create` supplies the exact
//!   Linux thread clone flags and the `EAGAIN` translation for allocation or
//!   clone failure. Owned creation blocks application signals before clone,
//!   publishes worker identity/cancellation state, then restores the inherited
//!   pthread mask. Explicit scheduling ports its `start` 1/2/3 futex handshake;
//!   `start_c11` retains its blocked application mask.
//! - `src/thread/pthread_create.c::__pthread_exit` supplies the selected
//!   cleanup-before-TSD-destructor-before-result ordering, selected list
//!   transitions, initial-thread `pthread_exit`, and the last-thread ordinary
//!   exit decision. The separate deferred cancellation leaf owns active
//!   selected-worker cleanup records, explicit `pthread_testcancel`, and one
//!   paired private `pthread_cond_wait` cancellation point. The owned product
//!   additionally uses SIGCANCEL and its syscall PC window; normal robust
//!   mutex owner death composes through the selected robust-list owner.
//! - `src/thread/x86_64/clone.s::__clone` supplies the seven-argument SysV
//!   entry layout, `clone=56` register shuffle, aligned child-stack callback,
//!   and `exit=60` tail. The assembly below is a lexical private-symbol rename
//!   of that source.
//! - `src/thread/pthread_join.c::{__pthread_timedjoin_np,__pthread_tryjoin_np}`
//!   supplies the essential wait-before-reclaim ordering and GNU join modes:
//!   a joiner waits for `CLONE_CHILD_CLEARTID` to clear the worker TID before it
//!   releases worker-owned memory; timed joins test cancellation before their
//!   first deadline read, while tryjoin returns `EBUSY` before it enters that
//!   cancellation point. Its `weak_alias(__pthread_timedjoin_np,
//!   pthread_timedjoin_np)` and `weak_alias(__pthread_tryjoin_np,
//!   pthread_tryjoin_np)` targets supply the public weak binding below. Its
//!   disabled/masked state handling also governs the owned join path.
//!   `src/thread/__timedwait.c::__timedwait_cp` supplies the absolute-realtime
//!   deadline validation and relative futex conversion. Musl times its private
//!   `detach_state` wait before its untimed `__tl_sync`; this selected lifecycle
//!   instead times its shared clear-child-TID edge until it is zero, then enters
//!   its existing result/reclamation transaction. It deliberately makes no
//!   claim that the two private state records have byte identity.
//!   Because this runtime additionally claims the target, it registers explicit
//!   cancellation cleanup to restore joinability before any user handlers.
//! - `src/thread/pthread_detach.c` supplies the single successful
//!   joinable-to-detached ownership transition. This selected artifact keeps
//!   musl's prompt detach shape but uses its established AArch64-style later
//!   external reaper because a worker cannot unmap its own active stack/TLS.
//!
//! The admitted contract is one selected worker: `pthread_create(NULL)` or an
//! initialized attribute record with a private guarded stack or an aligned
//! caller stack, a normal returning start routine or selected-worker
//! `pthread_exit`, and one `pthread_join` **or** `pthread_detach`. An
//! initialized record may request detached-at-create. Frozen private builds
//! reject explicit scheduling with `ENOTSUP`; owned builds apply it through
//! the pre-callback handshake below. Inherited scheduler metadata is ignored
//! as in musl.
//! The private C11 lifecycle sibling reuses the default allocation/clone/
//! join/detach seam through a distinct typed `int (*)(void *)` start mode; it
//! never reinterprets that callback as the pointer-returning pthread type.
//! The child gets a distinct copy of the
//! libc-owned Static Initial TLS v1 final-executable image, including its
//! initialized prefix, zeroed TBSS tail, high-alignment layout, and `errno`,
//! and returns its Variant-II thread pointer as the opaque `pthread_t`, exactly
//! matching its selected `pthread_self` identity. The private registry maps
//! that public TP back to the private control record and serializes identity
//! scan/result publication with join withdrawal, and validates `%fs:0`, Linux
//! `gettid`, and the still-live child-TID word so a foreign thread cannot turn
//! a copied TLS base into a control-record write after task-ID reuse. It is
//! intentionally neither signal-safe nor reentrant. A successful selected
//! detach is prompt: it changes ownership to detached without waiting for the
//! child. A later selected create/join boundary reclaims the detached
//! worker's single guard/stack/TLS/control mapping only after
//! `CLONE_CHILD_CLEARTID` has cleared the child TID. This follows the existing
//! AArch64 runtime's safe external reaping shape; it is not a claim of general
//! detached-thread reclamation or full pthread behavior. It provides selected
//! initial-thread `pthread_exit`
//! in both owned products and static fork child-list/TLS/TSD repair. Owned
//! builds additionally provide scheduler application, GNU default attributes
//! and live-thread inspection through their corresponding leaves. Dynamic
//! fork composes through its separate loader transaction; affinity attributes
//! and full pthread behavior are not provided by this component.
//! Dynamic workers retain the loader's opaque allocation/release token through
//! the same create/join seam and logical initial/last-task accounting. The
//! dynamic startup owner runs executable/loader finalization for the final
//! task; dynamic fork is coordinated by its separate loader transaction.
//! It
//! leaves caller `errno` untouched because pthread APIs report errors as
//! positive return values. Each selected worker carries its
//! own private mapped list node; creation is limited by actual mapping/TLS
//! allocation, not an artifact-local numeric registry ceiling.

#[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"), target_endian = "little")))]
compile_error!("the x86 pthread create/join leaf requires little-endian Linux/x86-64");

use core::ffi::{c_int, c_long, c_void};
use core::mem::{align_of, size_of};
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU8, AtomicUsize, Ordering};
#[cfg(feature = "native-mimalloc-shadow")]
use core::ptr::NonNull;
#[cfg(feature = "native-mimalloc-shadow")]
use core::sync::atomic::AtomicPtr;

#[cfg(feature = "native-mimalloc-shadow")]
use crabc_mimalloc::__crabc_runtime::{
    current_native_allocator_thread_descriptor,
    native_allocator_descriptor_retirement,
    native_allocator_initial_thread_descriptor,
    register_current_native_allocator_worker_descriptor,
    begin_native_allocator_source_fork_quiescence,
    NativeAllocatorChildRetainedThreadRegistry, NativeAllocatorDescriptorRetirement,
    NativeAllocatorForkQuiescence, NativeAllocatorPinnedThreadRegistry,
    NativeAllocatorQuiescenceError, NativeAllocatorThreadDescriptor,
};

use super::{
    pthread_cancel, pthread_cond, pthread_identity, pthread_mutex, pthread_tsd, raw_syscall,
    static_tls,
};

// Pinned musl 1.2.6 spells these source bodies `__pthread_*` and publishes
// weak public aliases with `weak_alias`.  The static source body for detach is
// local in C. Rust emits its definition and assembly aliases in separate
// codegen units, so its canonical provider needs external linkage with ELF
// hidden visibility. That keeps it non-preemptible and outside the dynamic
// API while allowing both weak public aliases to name the same body.
// Create/exit/join retain their source hidden-global providers.
core::arch::global_asm!(
    ".hidden __pthread_create",
    ".weak pthread_create",
    ".set pthread_create, __pthread_create",
    ".hidden __pthread_exit",
    ".weak pthread_exit",
    ".set pthread_exit, __pthread_exit",
    ".hidden __pthread_detach",
    ".weak pthread_detach",
    ".set pthread_detach, __pthread_detach",
    ".weak thrd_detach",
    ".set thrd_detach, __pthread_detach",
    ".hidden __pthread_join",
    ".weak pthread_join",
    ".set pthread_join, __pthread_join",
);

const EAGAIN: c_int = 11;
const EINTR: c_int = 4;
const EINVAL: c_int = 22;
const EBUSY: c_int = 16;
const ETIMEDOUT: c_int = 110;
const EDEADLK: c_int = 35;
const ECANCELED: c_int = 125;
const ENOTSUP: c_int = 95;
const LINUX_ERRNO_MAX: i64 = 4_095;

const PROT_NONE: i64 = 0;
const PROT_READ_WRITE: i64 = 0x3;
const MAP_PRIVATE_ANONYMOUS: i64 = 0x22;
const FUTEX_WAIT: i64 = 0;
const FUTEX_PRIVATE_FLAG: i64 = 128;
const CLOCK_REALTIME: c_int = 0;
const NANOS_PER_SECOND: c_long = 1_000_000_000;
const MIN_PAGE_SIZE: usize = 4_096;

/// Linux/x86-64's public `struct timespec` ABI at the timed-join boundary.
///
/// This private raw record is read only after a joinable selected target has
/// actually reached its wait loop. That preserves musl's rule that a completed
/// target succeeds even if the supplied deadline would otherwise be invalid.
#[repr(C)]
struct RawTimespec {
    tv_sec: c_long,
    tv_nsec: c_long,
}

const _: () = {
    assert!(size_of::<RawTimespec>() == 16);
    assert!(align_of::<RawTimespec>() == 8);
};

/// Publish the process-main selected cancellation state after its TLS owner
/// established the documented FS+32 cache word.
///
/// The static startup and materialized dynamic startup composition boundaries
/// call this before any constructor or application callback can execute. The
/// backing state is process-lifetime storage, so unlike a worker record it
/// has no registry membership or mapped-control retirement edge. The first
/// cancellation request installs the source handler before delivering through
/// the lifecycle-owned target transaction.
#[cfg(crabc_x86_owned_runtime)]
pub(super) unsafe fn publish_initial_selected_pthread_cancellation_state() {
    // SAFETY: each selected process startup calls this only after its static
    // or dynamic TLS owner installed the concrete x86 TCB and before it
    // exposes constructor/application execution on this initial task.
    unsafe {
        pthread_identity::publish_current_selected_cancellation_state(
            pthread_cancel::main_cancellation_state(),
        )
    };
    let thread_pointer = pthread_identity::current_thread_pointer();
    INITIAL_SIGNAL_TARGET_TP.store(thread_pointer as usize, Ordering::Relaxed);
    INITIAL_SIGNAL_TARGET_CANCELLATION.store(pthread_cancel::main_cancellation_state() as usize, Ordering::Relaxed);
    // The TLS owner recorded this task's TID when it attached the initial
    // thread moments ago; reuse it rather than asking the kernel again.
    let tid = static_tls::selected_initial_thread_id(thread_pointer).or_else(current_linux_thread_id);
    INITIAL_SIGNAL_TARGET_TID.store(tid.unwrap_or(0), Ordering::Release);
}

// The initial task has no reclaimable registry mapping. Fork may adopt a
// worker's permanently retained mapping as main, including its cancellation
// state; these identities are republished only by startup or the sole child.
static INITIAL_SIGNAL_TARGET_LOCK: AtomicU8 = AtomicU8::new(0);
static INITIAL_SIGNAL_TARGET_TID: AtomicI32 = AtomicI32::new(0);
static INITIAL_SIGNAL_TARGET_TP: AtomicUsize = AtomicUsize::new(0);
static INITIAL_SIGNAL_TARGET_CANCELLATION: AtomicUsize = AtomicUsize::new(0);

const CLONE_VM: i32 = 0x0000_0100;
const CLONE_FS: i32 = 0x0000_0200;
const CLONE_FILES: i32 = 0x0000_0400;
const CLONE_SIGHAND: i32 = 0x0000_0800;
const CLONE_THREAD: i32 = 0x0001_0000;
const CLONE_SYSVSEM: i32 = 0x0004_0000;
const CLONE_SETTLS: i32 = 0x0008_0000;
const CLONE_PARENT_SETTID: i32 = 0x0010_0000;
const CLONE_CHILD_CLEARTID: i32 = 0x0020_0000;
const CLONE_DETACHED: i32 = 0x0040_0000;
const PTHREAD_CLONE_FLAGS: i32 = CLONE_VM
    | CLONE_FS
    | CLONE_FILES
    | CLONE_SIGHAND
    | CLONE_THREAD
    | CLONE_SYSVSEM
    | CLONE_SETTLS
    | CLONE_PARENT_SETTID
    | CLONE_CHILD_CLEARTID
    | CLONE_DETACHED;

/// Static-archive fallback for musl's private membarrier registration hook.
///
/// Musl 1.2.6 `src/thread/pthread_create.c` exposes its inert `dummy_0()`
/// through `weak_alias(dummy_0, __membarrier_init)`. Its separate
/// `src/linux/membarrier.c` object supplies the real strong registration body
/// only when that optional membarrier support is linked. Preserve the weak
/// static binding next to the selected `pthread_create` owner so a stronger
/// application or runtime spelling can replace it.
///
/// This selected worker seam does not call the fallback. It therefore neither
/// invokes Linux `membarrier`, registers a private expedited command, nor
/// selects the public membarrier API, dynamic TLS, loader state, or a general
/// multi-threaded process-startup policy.
#[inline(never)]
#[no_mangle]
#[linkage = "weak"]
pub unsafe extern "C" fn __membarrier_init() {}
core::arch::global_asm!(".hidden __membarrier_init");

// Keep the control record in the worker's own stack mapping when the stack is
// private; a caller stack keeps one private control page. Static Initial TLS
// v1 or the loader-owned initial block is materialized in that same stack
// mapping, so an owned worker is one guard/stack/TLS/control map. A
// caller-provided stack remains caller-owned. None of these mappings guesses
// an errno offset or overlays user TLS.
const CONTROL_REGION_SIZE: usize = 4_096;

/// The selected pthread callback ABI.
///
/// This remains distinct from [`C11StartRoutine`].  Both return through the
/// x86-64 integer return register, but the C abstract machines have different
/// function types and must not be joined by a function-pointer cast.
pub(super) type PthreadStartRoutine = unsafe extern "C" fn(*mut c_void) -> *mut c_void;

/// The selected C11 callback ABI.
///
/// The C11 lifecycle leaf stores this typed function pointer in
/// [`SelectedWorkerStart::C11`], then the worker trampoline explicitly
/// sign-extends its `int` result into the private pointer-sized join storage.
pub(super) type C11StartRoutine = unsafe extern "C" fn(*mut c_void) -> c_int;

/// One typed start mode admitted by the bounded selected-worker seam.
///
/// This is intentionally private to the two static C lifecycle leaves.  It is
/// not a general callback adapter, a public Rust API, or a claim that other
/// pthread/C11 entry points share implementation semantics.
#[derive(Clone, Copy)]
pub(super) enum SelectedWorkerStart {
    Pthread(PthreadStartRoutine),
    C11(C11StartRoutine),
}

/// The representation a selected callback is permitted to publish at join.
///
/// This tag prevents a cross-API explicit exit from being silently decoded as
/// the other API's result type. In particular, `pthread_exit(void *)` from a
/// C11-mode callback cannot turn an arbitrary pointer into a `thrd_join` int.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum SelectedWorkerResultKind {
    Pthread,
    C11,
    Invalid,
}

impl SelectedWorkerResultKind {
    const NONE: u8 = 0;
    const PTHREAD: u8 = 1;
    const C11_TAG: u8 = 2;
    const INVALID: u8 = 3;

    #[inline]
    const fn encode(self) -> u8 {
        match self {
            Self::Pthread => Self::PTHREAD,
            Self::C11 => Self::C11_TAG,
            Self::Invalid => Self::INVALID,
        }
    }

    #[inline]
    fn decode(value: u8) -> Self {
        match value {
            Self::PTHREAD => Self::Pthread,
            Self::C11_TAG => Self::C11,
            // A missing/unknown tag is never decoded as either public result
            // representation. This keeps an interrupted or cross-mode exit
            // from manufacturing a pointer-or-int result.
            Self::NONE | Self::INVALID | _ => Self::Invalid,
        }
    }
}

/// One private callback result before it reaches the shared join word.
#[derive(Clone, Copy)]
enum SelectedWorkerResult {
    Pthread(usize),
    C11(c_int),
    Invalid,
}

impl SelectedWorkerResult {
    #[inline]
    const fn kind(self) -> SelectedWorkerResultKind {
        match self {
            Self::Pthread(_) => SelectedWorkerResultKind::Pthread,
            Self::C11(_) => SelectedWorkerResultKind::C11,
            Self::Invalid => SelectedWorkerResultKind::Invalid,
        }
    }

    #[inline]
    fn encode(self) -> usize {
        match self {
            Self::Pthread(result) => result,
            Self::C11(result) => encode_c11_result(result),
            Self::Invalid => 0,
        }
    }
}

impl SelectedWorkerStart {
    /// Run one typed callback and encode its result for the private join word.
    ///
    /// The C11 arm performs the conversion at the typed trampoline boundary,
    /// mirroring musl's separate `start_c11` helper.  It does not reinterpret
    /// a C11 function pointer as a pthread callback.
    unsafe fn invoke(self, argument: *mut c_void) -> SelectedWorkerResult {
        match self {
            Self::Pthread(start) => {
                // SAFETY: the C ABI caller supplied one valid pthread start
                // routine and keeps its argument valid for the callback.
                SelectedWorkerResult::Pthread(unsafe { start(argument) as usize })
            }
            Self::C11(start) => {
                // SAFETY: the C ABI caller supplied one valid C11 start
                // routine and keeps its argument valid for the callback.
                SelectedWorkerResult::C11(unsafe { start(argument) })
            }
        }
    }

    #[inline]
    const fn result_kind(self) -> SelectedWorkerResultKind {
        match self {
            Self::Pthread(_) => SelectedWorkerResultKind::Pthread,
            Self::C11(_) => SelectedWorkerResultKind::C11,
        }
    }
}

/// Encode a C11 `int` result in the private pointer-sized join word.
///
/// x86-64 LP64 has a 64-bit `usize` and a 32-bit C `int`, so the `isize`
/// conversion preserves every signed C11 result before the bit-preserving
/// storage cast.  [`decode_c11_result`] is its exact inverse for values made
/// by this typed C11 path, including `INT_MIN` and `INT_MAX`.
#[inline]
pub(super) fn encode_c11_result(result: c_int) -> usize {
    (result as isize) as usize
}

/// Decode one private C11 join result without treating it as a C pointer.
#[inline]
pub(super) fn decode_c11_result(result: usize) -> c_int {
    (result as isize) as c_int
}

/// One reclaimed selected worker result, tagged before either public join ABI
/// decodes the shared storage word.
#[derive(Clone, Copy)]
pub(super) struct SelectedWorkerJoinResult {
    pub(super) encoded_result: usize,
    pub(super) kind: SelectedWorkerResultKind,
}

/// One selected worker's one-winner post-create ownership state.
///
/// `Joinable` is the only claimable state. A joiner owns `JoinClaimed` until
/// it has observed clear-child-tid and reclaimed the mappings. A detacher
/// publishes `Detached` without waiting; a later external selected lifecycle
/// call may change that state to `DetachedReclaiming` after it observes the
/// kernel-cleared child TID. The worker itself never releases its stack or TLS
/// mapping: it is still executing with both while it exits.
#[derive(Clone, Copy, Eq, PartialEq)]
enum SelectedWorkerLifecycleState {
    Joinable,
    JoinClaimed,
    Detached,
    DetachedReclaiming,
}

/// One task's membership in the private last-thread transition.
///
/// This is deliberately distinct from [`SelectedWorkerLifecycleState`]: the
/// latter chooses join/detach ownership for a control mapping, whereas this
/// state commits a running task to `pthread_exit`.  Keeping both task-state
/// publications under the list lock gives exactly one final selected task the
/// ordinary process-exit route while all earlier tasks use `SYS_exit`.
#[derive(Clone, Copy, Eq, PartialEq)]
enum SelectedRuntimeTaskState {
    Active,
    ExitCommitted,
}

impl SelectedRuntimeTaskState {
    const ACTIVE: u8 = 0;
    const EXIT_COMMITTED: u8 = 1;

    #[inline]
    const fn encode(self) -> u8 {
        match self {
            Self::Active => Self::ACTIVE,
            Self::ExitCommitted => Self::EXIT_COMMITTED,
        }
    }
}

impl SelectedWorkerLifecycleState {
    const JOINABLE: u8 = 0;
    const JOIN_CLAIMED: u8 = 1;
    const DETACHED: u8 = 2;
    const DETACHED_RECLAIMING: u8 = 3;

    #[inline]
    const fn encode(self) -> u8 {
        match self {
            Self::Joinable => Self::JOINABLE,
            Self::JoinClaimed => Self::JOIN_CLAIMED,
            Self::Detached => Self::DETACHED,
            Self::DetachedReclaiming => Self::DETACHED_RECLAIMING,
        }
    }
}

/// Actual usable stack bounds after allocation and the clone alignment rule.
///
/// `top - size` excludes the private lower guard. TLS/control mappings have
/// separate owners and are never included in this application stack range.
#[derive(Clone, Copy)]
pub(super) struct SelectedThreadStackBounds {
    pub(super) top: usize,
    pub(super) size: usize,
    pub(super) guard_size: usize,
}

/// A registry-protected value snapshot for the GNU live-attribute query.
///
/// Only the original kernel-stack task has `stack == None`; its stack grows
/// independently of pthread creation and uses musl's auxv/mremap probe. A
/// fork-adopted worker retains its actual inherited stack bounds instead.
#[derive(Clone, Copy)]
pub(super) struct SelectedThreadAttributes {
    pub(super) stack: Option<SelectedThreadStackBounds>,
    pub(super) detached: bool,
}

// Protected by SELECTED_WORKER_REGISTRY_LOCK. Only the sole fork child changes
// this process-lifetime snapshot when it adopts a worker as its initial task.
static mut INITIAL_THREAD_ATTRIBUTES: SelectedThreadAttributes = SelectedThreadAttributes {
    stack: None,
    detached: false,
};

/// One opaque pthread handle for the admitted lifecycle.
///
/// The handle has no public Rust representation. C observes it only through
/// its opaque `pthread_t` pointer and may not retain it after a successful
/// join, exactly when this leaf unmaps the backing storage.
#[repr(C)]
struct ThreadControl {
    // Linux writes this word on parent clone return, then clears/wakes it at
    // child exit through CLONE_CHILD_CLEARTID. It therefore must retain the
    // exact four-byte futex representation for the mapping's full lifetime.
    child_tid: AtomicI32,
    // Parent initializes every non-atomic callback/control field, then makes
    // the record visible with this release flag before clone. The child first
    // acquires it, rather than treating clone as a Rust memory-ordering edge.
    start_ready: AtomicU8,
    // Native Rust allocator attachment is a child-to-parent creation
    // handshake. The callback stays closed until the child reports Attached.
    #[cfg(feature = "native-mimalloc-shadow")]
    native_mimalloc_attach: AtomicI32,
    // This is the exact descriptor in the selected allocator image's TLS,
    // never a reconstructed owner or a libc-local copy. The child publishes
    // it after this control is linked and before it can enter native source
    // state. The registry visitor holds the worker-list lock while borrowing
    // this pointer, so clear-child-tid reclamation cannot unmap either the
    // control record or the descriptor's TLS image during a visit.
    #[cfg(feature = "native-mimalloc-shadow")]
    native_allocator_descriptor: AtomicPtr<NativeAllocatorThreadDescriptor>,
    #[cfg(crabc_x86_owned_runtime)]
    startup_signal_mask: Option<u64>,
    #[cfg(crabc_x86_owned_runtime)]
    scheduler_control: AtomicI32,
    // A linked detached record begins with a zero child-TID before clone has
    // installed the kernel clear-child-tid ownership. It therefore remains
    // reaper-ineligible until the parent has completed the clone result and
    // published the opaque handle to its caller. This closes both the
    // pre-clone `Detached + child_tid == 0` ambiguity and a fast child's exit
    // before the creating caller receives its handle.
    creator_handoff_pending: AtomicU8,
    // A pthread_cancel caller that found this control under the registry lock
    // may need to wake its mapped condition barrier after that lock is
    // released. This count pins the control mapping for exactly that tiny
    // post-lock syscall interval; join/detached reclamation waits for zero
    // before unmapping. It is not a worker quota or lifecycle state.
    cancellation_wake_leases: AtomicUsize,
    // This is the worker's logical task-list state, not its join/detach
    // ownership. A worker marks ExitCommitted while the registry lock is
    // held, after cleanup/TSD/result publication but before it reaches
    // SYS_exit. The one transition that observes no other Active task owns
    // ordinary process exit through the selected static or dynamic startup
    // owner; loader-owned TLS mappings retain their independent lifetime.
    task_state: AtomicU8,
    // A joiner or detacher makes the sole state transition out of Joinable
    // while the registry lock still proves this control mapping is live.
    // Detached workers retain their live registry entry until a later
    // external reaper has observed the kernel's clear-child-tid write.
    lifecycle: AtomicU8,
    // A selected child publishes its callback result and its typed result tag
    // before `finished`. The tag prevents cross-mode explicit exits from
    // being decoded as the other API's public result representation.
    result: AtomicUsize,
    result_kind: AtomicU8,
    // This release/acquire handoff makes result visibility explicit rather
    // than relying on the kernel clear-tid write to synchronize a different
    // user-space atomic object.
    finished: AtomicU8,
    // Musl's per-thread killlock prevents a caller from targeting a recycled
    // Linux TID while this worker commits to retirement. The syscall-
    // cancellation owner blocks all caller signals before it takes this
    // target lock; an exiting worker clears `worker_tid` under it after
    // the static task-list decision and before its non-final Linux exit. It is neither the registry lock nor a public pthread lock.
    signal_target_lock: AtomicU8,
    // A target syscall starts with a registry-protected lookup, then retains
    // this mapping lease while it acquires `signal_target_lock` and issues its
    // raw `tgkill`. Registry withdrawal closes new leases; reclamation drains
    // existing ones before it can unmap this control record. This is distinct
    // from the condition-wait barrier lease above.
    signal_target_leases: AtomicUsize,
    // The selected child publishes its kernel task ID before the callback can
    // call pthread_exit. Matching it alongside `%fs:0` prevents a foreign
    // thread from impersonating a live worker merely by installing its TLS
    // base.
    worker_tid: AtomicI32,
    // Once join withdraws this mapping from the registry, a retry after an
    // allocator descriptor that was not ready must not republish it. The
    // retired mapping is still safe to reclaim because pthread_exit can no
    // longer find it.
    registry_retired: AtomicU8,
    // Static Initial TLS v1 maps the complete final-executable image
    // separately from this control allocation. Only one reclamation may unmap
    // it.
    tls_released: AtomicU8,
    // A private worker stack has a lower guard, and its mapping also holds
    // this control page and the worker's initial TLS block above the usable
    // stack, released last as one unit. A caller-owned stack (null
    // mapping/zero length) is never unmapped by this lifecycle owner and its
    // control has its own mapping.
    stack_released: AtomicU8,
    stack_mapping: *mut u8,
    stack_mapping_size: usize,
    // Immutable usable bounds are distinct from the mapping span reclaimed
    // by join: caller-provided stacks have bounds but no owned mapping.
    stack_bounds: SelectedThreadStackBounds,
    control_mapping: *mut u8,
    tls_block: static_tls::StaticInitialTlsBlock,
    // Musl's current-thread robust-list record stays in the same private
    // control mapping as this worker's cancellation/TSD state. It remains
    // valid through selected exit's owner-death walk and the later
    // clear-child-tid join/detached reclamation proof.
    robust_list: pthread_mutex::SelectedRobustList,
    // The selected pthread-only condition cancellation point cannot expose a
    // stack waiter to a concurrent pthread_cancel caller. This durable node
    // stays inside the control mapping that already outlives task exit until
    // join/detach reclamation. C11 workers retain ordinary stack waiters.
    condition_waiter: pthread_cond::SelectedPthreadConditionWaiter,
    // Each control allocation contributes its own intrusive list node. The
    // registry lock owns every link update, so this removes the former
    // artifact-only fixed worker ceiling without an allocator or side table.
    registry_previous: *mut ThreadControl,
    registry_next: *mut ThreadControl,
    // The next control whose thread pointer falls into the same bucket.
    registry_bucket_next: *mut ThreadControl,
    // The next detached control that has committed to exit and waits for a
    // reaper, and whether this control is on that list.
    reap_next: *mut ThreadControl,
    reap_queued: bool,
    cancellation: pthread_cancel::SelectedWorkerCancellation,
    start: SelectedWorkerStart,
    argument: *mut c_void,
    // The selected TSD leaf owns its values in this private worker mapping,
    // not in the Static Initial TLS v1 `%fs:0` self word. The mapping remains
    // live through the destructor phase and clear-child-tid handoff. The
    // creation path zeroes this table in place after the record write so the
    // control initializer never stages a second copy of the whole table.
    tsd: core::mem::MaybeUninit<pthread_tsd::SelectedTsdValues>,
}

#[cfg(feature = "native-mimalloc-shadow")]
const NATIVE_MIMALLOC_ATTACH_PENDING: i32 = 0;
#[cfg(feature = "native-mimalloc-shadow")]
const NATIVE_MIMALLOC_ATTACH_ATTACHED: i32 = 1;
#[cfg(feature = "native-mimalloc-shadow")]
const NATIVE_MIMALLOC_ATTACH_REJECTED: i32 = 2;
#[cfg(feature = "native-mimalloc-shadow")]
const NATIVE_MIMALLOC_ATTACH_FATAL: i32 = 3;

// This is an external audit witness because the reclaimed control page is no
// longer readable after its final munmap. It counts only descriptor-bearing
// workers whose TLS, stack and control storage all released successfully.
#[cfg(any(
    feature = "native-mimalloc-shadow-test-audit",
    all(feature = "native-mimalloc-shadow", feature = "x86-owned-allocator-lifecycle-test-audit"),
))]
static NATIVE_MIMALLOC_RECLAIMED_WORKER_DESCRIPTOR_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Descriptor-bearing workers whose TLS, stack and control storage all
/// released, for the installed lifecycle audit. A scalar only.
#[cfg(all(feature = "native-mimalloc-shadow", feature = "x86-owned-allocator-lifecycle-test-audit"))]
pub(super) fn native_mimalloc_reclaimed_worker_descriptor_count() -> usize {
    NATIVE_MIMALLOC_RECLAIMED_WORKER_DESCRIPTOR_COUNT.load(Ordering::Acquire)
}

#[cfg(feature = "native-mimalloc-shadow")]
#[derive(Clone, Copy, Eq, PartialEq)]
enum NativeMimallocAttachWait {
    Attached,
    Rejected,
    Fatal,
}

// The head changes only while the registry lock is held. It is atomic solely
// to avoid `static mut`; it does not make lock-free traversal permissible.
static SELECTED_WORKER_REGISTRY_HEAD: AtomicUsize = AtomicUsize::new(0);

// Every linked control is also on the chain that its thread pointer selects,
// so a handle lookup doesn't read every other thread's control page. Changed
// and read only while the registry lock is held.
const SELECTED_WORKER_BUCKET_BITS: u32 = 9;
static SELECTED_WORKER_BUCKETS: [AtomicUsize; 1 << SELECTED_WORKER_BUCKET_BITS] =
    [const { AtomicUsize::new(0) }; 1 << SELECTED_WORKER_BUCKET_BITS];

// Detached controls whose task has committed to exit, newest first. The
// reaper reads only these. Changed and read only under the registry lock.
static SELECTED_DETACHED_EXITED_HEAD: AtomicUsize = AtomicUsize::new(0);

// The lock covers every registry mutation and the complete scan-to-publish
// interval. It is deliberately held only for bounded local atomics: never
// across clone, callback execution, futex wait, exit, munmap, or another
// syscall, except that raw fork keeps a shared hold across its one syscall.
// Signal-handler/reentrant pthread_exit behavior is outside this private
// artifact because a signal interrupting a holder could otherwise deadlock
// here.
//
// Exclusive holders own `SELECTED_WORKER_REGISTRY_WRITER`; the low bits count
// shared holders. Only the raw-fork snapshot and signal-target lookup hold it
// shared. Neither mutates the list, so a pthread_kill need not wait for
// another task's fork syscall. Musl gets the same independence from its
// separate per-thread kill lock and thread-list lock.
//
// A caller that cannot acquire the lock sleeps on a private futex rather than
// spinning, so a holder preempted on the waiter's own CPU (for example by a
// higher-priority SCHED_FIFO task) can run and release it. The waiters bit is
// set before sleeping and every release that could unblock a sleeper clears
// the whole word or the last shared hold and wakes all sleepers; each woken
// caller re-evaluates and re-marks the word if it must sleep again.
static SELECTED_WORKER_REGISTRY_LOCK: AtomicU32 = AtomicU32::new(0);
const SELECTED_WORKER_REGISTRY_WRITER: u32 = 1 << 31;
const SELECTED_WORKER_REGISTRY_WAITERS: u32 = 1 << 30;
const SELECTED_WORKER_REGISTRY_SHARED_MASK: u32 = SELECTED_WORKER_REGISTRY_WAITERS - 1;

// The bootstrapped initial task is not backed by a worker control mapping,
// but participates in the same locked last-thread transition in both owned
// products. The static TLS or dynamic loader owner retains its mapping for
// process lifetime, including after this initial Linux task has exited.
static SELECTED_INITIAL_THREAD_TASK_STATE: AtomicU8 =
    AtomicU8::new(SelectedRuntimeTaskState::ACTIVE);

// Musl's initial thread is joinable like any other: its `detach_state`
// futex leaves `DT_JOINABLE` for `DT_EXITED` immediately before a non-final
// pthread_exit reaches SYS_exit, and pthread_join waits on that word. The
// initial task has no worker control, so its join/detach state lives here:
// the exit word is 1 until that same point, and a single ownership word
// admits either one joiner or a detach. The result carries the pthread_exit
// or thrd_exit value.
static SELECTED_INITIAL_THREAD_RUNNING: AtomicI32 = AtomicI32::new(1);
static SELECTED_INITIAL_THREAD_JOIN_OWNERSHIP: AtomicU8 = AtomicU8::new(0);
const INITIAL_THREAD_JOINABLE: u8 = 0;
const INITIAL_THREAD_JOIN_CLAIMED: u8 = 1;
const INITIAL_THREAD_DETACHED: u8 = 2;
static SELECTED_INITIAL_THREAD_RESULT: AtomicUsize = AtomicUsize::new(0);
static SELECTED_INITIAL_THREAD_RESULT_KIND: AtomicU8 = AtomicU8::new(0);
const FUTEX_WAKE: i64 = 1;

const _: () = {
    assert!(size_of::<AtomicI32>() == size_of::<c_int>());
    assert!(align_of::<AtomicI32>() == align_of::<c_int>());
    assert!(size_of::<usize>() >= size_of::<c_int>());
    assert!(size_of::<ThreadControl>() <= CONTROL_REGION_SIZE);
    assert!(CONTROL_REGION_SIZE == MIN_PAGE_SIZE);
};

unsafe extern "C" {
    fn __crabc_x86_pthread_clone(
        function: unsafe extern "C" fn(*mut c_void) -> c_int,
        stack: *mut u8,
        flags: i32,
        argument: *mut c_void,
        parent_tid: *mut c_int,
        tls: *mut c_void,
        child_tid: *mut c_int,
    ) -> i64;
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    r#"
    .text
    .global __crabc_x86_pthread_clone
    .hidden __crabc_x86_pthread_clone
    .type __crabc_x86_pthread_clone,@function
__crabc_x86_pthread_clone:
    // Fixed musl 1.2.6 x86_64 clone.s algorithm, under a private symbol.
    xor eax, eax
    mov al, 56
    mov r11, rdi
    // SysV inputs are fn=rdi, stack=rsi, flags=rdx, arg=rcx, ptid=r8,
    // tls=r9, ctid=[rsp+8]. Linux clone then receives
    // flags=rdi, stack=rsi, ptid=rdx, ctid=r10, tls=r8.
    mov rdi, rdx
    mov rdx, r8
    mov r8, r9
    mov r10, qword ptr [rsp + 8]
    mov r9, r11
    and rsi, -16
    sub rsi, 8
    mov qword ptr [rsi], rcx
    syscall
    test eax, eax
    jne 1f
    xor ebp, ebp
    pop rdi
    call r9
    mov edi, eax
    xor eax, eax
    mov al, 60
    syscall
    hlt
1:
    ret
    .size __crabc_x86_pthread_clone, .-__crabc_x86_pthread_clone
    .section .note.GNU-stack,"",@progbits
"#
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    r#"
    .text
    .global __crabc_x86_pthread_clone
    .hidden __crabc_x86_pthread_clone
    .type __crabc_x86_pthread_clone,%function
__crabc_x86_pthread_clone:
    // musl 1.2.6 src/thread/aarch64/clone.s
    and x1, x1, #-16
    stp x0, x3, [x1, #-16]!
    uxtw x0, w2
    mov x2, x4
    mov x3, x5
    mov x4, x6
    mov x8, #220
    svc #0
    cbz x0, 1f
    ret
1:
    mov x29, 0
    ldp x1, x0, [sp], #16
    blr x1
    mov x8, #93
    svc #0
    brk #0
    .size __crabc_x86_pthread_clone, .-__crabc_x86_pthread_clone
    .section .note.GNU-stack,"",%progbits
"#
);

#[inline]
fn is_linux_error(result: i64) -> bool {
    result < 0 && result >= -LINUX_ERRNO_MAX
}

#[inline]
fn positive_linux_error(result: i64) -> c_int {
    result.wrapping_neg() as c_int
}

/// Read this task's Linux TID for selected-worker identity validation.
///
/// Linux 5.10 `gettid` has no arguments and returns a positive `pid_t` for a
/// live task. Treating an unexpected kernel-error result as no identity keeps
/// a foreign or incomplete worker on pthread_exit's raw exit path.
#[inline(always)]
fn current_linux_thread_id() -> Option<c_int> {
    let result: i64;
    // SAFETY: SYS_gettid has no arguments and its Linux/x86-64 result is read
    // only as the bounded private worker identity described above. Keeping the
    // instruction adjacent to that identity check avoids relying on a generic
    // raw-syscall wrapper's cross-item inlining in pthread_exit's audited
    // foreign-thread rejection path.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") raw_syscall::SYS_GETTID => result,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: gettid takes no arguments.
    unsafe { result = raw_syscall::syscall0(raw_syscall::SYS_GETTID) };
    if is_linux_error(result) || result <= 0 || result > i64::from(c_int::MAX) {
        return None;
    }
    Some(result as c_int)
}

/// Read the current process's Linux thread-group identifier for a targeted
/// signal transaction.
///
/// Linux's `getpid` result is the `tgid` accepted by `tgkill`. Keep this raw
/// scalar observation beside the worker target-lifetime seam: it neither
/// reads the process-global C ABI state nor exposes a public process API.
#[inline(always)]
fn current_linux_thread_group_id() -> Option<c_int> {
    let result = unsafe { raw_syscall::syscall0(raw_syscall::SYS_GETPID) };
    if is_linux_error(result) || result <= 0 || result > i64::from(c_int::MAX) {
        return None;
    }
    Some(result as c_int)
}

/// Sticky process history of first thread creation. It prevents repeated
/// expedited private membarrier registration and tells signal installation
/// whether internal thread signals still need their pre-thread unmask. A fork
/// child inherits this history, including the kernel's membarrier registration.
#[cfg(crabc_x86_owned_runtime)]
static PROCESS_BECAME_THREADED: AtomicU8 = AtomicU8::new(0);

/// Whether first thread creation has started in this process lineage.
#[cfg(crabc_x86_owned_runtime)]
pub(super) fn process_became_threaded() -> bool {
    PROCESS_BECAME_THREADED.load(Ordering::Acquire) != 0
}

/// Acquire the bounded registry lock exclusively, for any mutation or
/// scan-to-publish decision, without entering a broader pthread lock.
///
/// A claimed writer bit stops new shared holders before the writer waits for
/// existing ones, so a stream of signal lookups cannot starve a mutation.
fn lock_selected_worker_registry() {
    loop {
        let state = SELECTED_WORKER_REGISTRY_LOCK.load(Ordering::Relaxed);
        if state & SELECTED_WORKER_REGISTRY_WRITER == 0 {
            if SELECTED_WORKER_REGISTRY_LOCK
                .compare_exchange_weak(
                    state,
                    state | SELECTED_WORKER_REGISTRY_WRITER,
                    Ordering::Acquire,
                    Ordering::Relaxed,
                )
                .is_ok()
            {
                break;
            }
        } else {
            sleep_on_selected_worker_registry(state);
        }
    }
    loop {
        let state = SELECTED_WORKER_REGISTRY_LOCK.load(Ordering::Acquire);
        if state & SELECTED_WORKER_REGISTRY_SHARED_MASK == 0 {
            break;
        }
        sleep_on_selected_worker_registry(state);
    }
}

/// Sleep until the registry word changes from the observed `state`.
///
/// The waiters bit is set by compare-exchange from the observed word before the
/// futex wait, and the wait expects that exact marked word. A release that
/// changes the word between those steps makes the wait return immediately, so
/// no wake is lost. Spurious wakes, `EINTR`, and `EAGAIN` all return to the
/// caller's re-evaluation loop.
fn sleep_on_selected_worker_registry(state: u32) {
    let marked = state | SELECTED_WORKER_REGISTRY_WAITERS;
    if state & SELECTED_WORKER_REGISTRY_WAITERS == 0
        && SELECTED_WORKER_REGISTRY_LOCK
            .compare_exchange(state, marked, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
    {
        return;
    }
    // SAFETY: the static lock word is four-byte aligned and lives for the
    // process; the kernel only compares it with `marked` and queues the task.
    let _ = unsafe {
        raw_syscall::syscall4(
            raw_syscall::SYS_FUTEX,
            core::ptr::addr_of!(SELECTED_WORKER_REGISTRY_LOCK) as usize as i64,
            FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
            marked as i64,
            0,
        )
    };
}

/// Wake every task sleeping on the registry word.
fn wake_selected_worker_registry() {
    // SAFETY: as in `sleep_on_selected_worker_registry`.
    let _ = unsafe {
        raw_syscall::syscall3(
            raw_syscall::SYS_FUTEX,
            core::ptr::addr_of!(SELECTED_WORKER_REGISTRY_LOCK) as usize as i64,
            FUTEX_WAKE | FUTEX_PRIVATE_FLAG,
            c_int::MAX as i64,
        )
    };
}

/// Release the bounded registry lock after its local identity operation.
fn unlock_selected_worker_registry() {
    if SELECTED_WORKER_REGISTRY_LOCK.swap(0, Ordering::Release) & SELECTED_WORKER_REGISTRY_WAITERS != 0 {
        wake_selected_worker_registry();
    }
}

/// Hold the registry shared: every mutation is excluded, other shared
/// holders are not. The caller only reads links and updates per-control
/// atomics that a list mutator never reinitializes while the control is linked.
fn lock_selected_worker_registry_shared() {
    loop {
        let state = SELECTED_WORKER_REGISTRY_LOCK.load(Ordering::Relaxed);
        if state & SELECTED_WORKER_REGISTRY_WRITER == 0 {
            if SELECTED_WORKER_REGISTRY_LOCK
                .compare_exchange_weak(state, state + 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return;
            }
        } else {
            sleep_on_selected_worker_registry(state);
        }
    }
}

/// Release one shared registry hold.
fn unlock_selected_worker_registry_shared() {
    let previous = SELECTED_WORKER_REGISTRY_LOCK.fetch_sub(1, Ordering::Release);
    if previous & SELECTED_WORKER_REGISTRY_WAITERS != 0
        && previous & SELECTED_WORKER_REGISTRY_SHARED_MASK == 1
    {
        wake_selected_worker_registry();
    }
}

/// Acquire one worker's private source-shaped kill/exit exclusion lock.
///
/// The caller must not hold the selected-worker registry lock. A cancellation
/// requester blocks all signals before this spin acquisition; an exiting
/// worker has disabled cancellation and blocked application signals before it
/// begins the matching retirement transition. Those two admission rules avoid
/// an asynchronously abandoned target lock without turning this into a public
/// signal or pthread synchronization primitive.
#[inline]
unsafe fn lock_selected_worker_signal_target(control: *mut ThreadControl) {
    while unsafe {
        (*control)
            .signal_target_lock
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
    }
    .is_err()
    {
        while unsafe { (*control).signal_target_lock.load(Ordering::Relaxed) } != 0 {
            core::hint::spin_loop();
        }
    }
}

/// Release one worker's private target kill/exit exclusion lock.
#[inline]
unsafe fn unlock_selected_worker_signal_target(control: *mut ThreadControl) {
    unsafe { (*control).signal_target_lock.store(0, Ordering::Release) };
}

#[inline]
fn current_is_selected_initial_thread() -> bool {
    static_tls::is_initial_thread_pointer(pthread_identity::current_thread_pointer())
}

/// Enter ordinary process exit after the unique final-task transition.
///
/// The pthread registry owns only logical task accounting. The selected
/// startup owner retains atexit/executable/loader finalization and stdio
/// ordering; loader TLS is never released merely because its initial task
/// retired while another worker remained alive.
#[inline(always)]
unsafe fn exit_selected_final_runtime_task() -> ! {
    #[cfg(crabc_x86_dynamic_runtime)]
    unsafe { super::owned_dynamic_runtime::exit(0) }
    #[cfg(not(crabc_x86_dynamic_runtime))]
    unsafe { super::static_startup::exit(0) }
}

/// Mark the selected initial task committed to exit and report whether it is
/// the unique final task.
///
/// Kernel `child_tid` values cannot make this decision: two workers can both
/// see the other's still-positive TID and each take `SYS_exit`. The logical
/// task-state store and the following scan occur under one list lock, so only
/// the transition that commits the final Active task returns true.
///
/// Owned builds commit under musl's thread-list lock, which the caller's
/// application-signal block admits. As in musl, a non-final task keeps that
/// lock through its remaining retirement and releases it only immediately
/// before `SYS_exit` ([`release_thread_list_for_task_exit`]), so a
/// `__synccall` rendezvous never meets a task that can vanish under it.
fn selected_initial_thread_is_final_runtime_task() -> bool {
    #[cfg(crabc_x86_owned_runtime)]
    unsafe { super::owned_synccall::lock_thread_list() };
    lock_selected_worker_registry();
    SELECTED_INITIAL_THREAD_TASK_STATE.store(
        SelectedRuntimeTaskState::EXIT_COMMITTED,
        Ordering::Release,
    );
    let mut control = SELECTED_WORKER_REGISTRY_HEAD.load(Ordering::Acquire) as *mut ThreadControl;
    let mut another_active_task = false;
    while !control.is_null() {
        // SAFETY: the list lock retains this control mapping through the
        // task-state observation. A linked pre-clone control begins Active,
        // so a creating selected worker cannot be lost from this decision.
        if unsafe { (*control).task_state.load(Ordering::Acquire) }
            == SelectedRuntimeTaskState::ACTIVE
        {
            another_active_task = true;
            break;
        }
        control = unsafe { (*control).registry_next };
    }
    unlock_selected_worker_registry();
    #[cfg(crabc_x86_owned_runtime)]
    if !another_active_task {
        unsafe { super::owned_synccall::unlock_thread_list() };
    }
    !another_active_task
}

/// Commit one selected worker to exit and report whether it is the unique
/// final task.
///
/// The commit follows user cleanup, selected TSD destructors, and result
/// publication. It is therefore the selected analogue of musl's locked
/// thread-list unlink point, but keeps the control mapped for join/detach
/// reclamation. Once committed, a task cannot be counted as another thread's
/// live sibling even if Linux has not yet cleared its child-TID word.
///
/// Owned builds hold the thread-list lock exactly as for the initial task.
fn selected_worker_is_final_runtime_task(control: *mut ThreadControl) -> bool {
    #[cfg(crabc_x86_owned_runtime)]
    unsafe { super::owned_synccall::lock_thread_list() };
    lock_selected_worker_registry();
    // SAFETY: current-worker identity retains this linked control mapping
    // until its calling task invokes SYS_exit.
    unsafe { commit_selected_worker_exit_locked(control) };
    if SELECTED_INITIAL_THREAD_TASK_STATE.load(Ordering::Acquire)
        == SelectedRuntimeTaskState::ACTIVE
    {
        unlock_selected_worker_registry();
        return false;
    }
    let mut cursor = SELECTED_WORKER_REGISTRY_HEAD.load(Ordering::Acquire) as *mut ThreadControl;
    let mut another_active_task = false;
    while !cursor.is_null() {
        if cursor != control
            // SAFETY: list membership keeps this control live while the
            // transition observes its logical task state under the same lock.
            && unsafe { (*cursor).task_state.load(Ordering::Acquire) }
                == SelectedRuntimeTaskState::ACTIVE
        {
            another_active_task = true;
            break;
        }
        // SAFETY: cursor remains linked/mapped through this locked traversal.
        cursor = unsafe { (*cursor).registry_next };
    }
    unlock_selected_worker_registry();
    #[cfg(crabc_x86_owned_runtime)]
    if !another_active_task {
        unsafe { super::owned_synccall::unlock_thread_list() };
    }
    !another_active_task
}

/// Release the thread-list lock a non-final task kept from its exit commit,
/// as the last step before its `SYS_exit`.
///
/// Musl's kernel releases the lock through the exiting thread's
/// clear-child-TID address; here that word belongs to join/reclamation, so
/// the task releases the lock itself. It runs no further code but the exit
/// instruction, and a rendezvous does not signal a committed task.
#[inline(always)]
fn release_thread_list_for_task_exit() {
    #[cfg(crabc_x86_owned_runtime)]
    unsafe { super::owned_synccall::unlock_thread_list() };
}

/// Whether any selected worker control remains linked.
///
/// The current atfork boundary consumes this as a conservative admission
/// predicate. A creator links its fully initialized control before clone, so
/// every possible child-visible worker has a list node; before that point no
/// child exists and a concurrent parent-side fork needs no stale reservation.
pub(super) fn has_live_selected_workers() -> bool {
    lock_selected_worker_registry();
    let live = SELECTED_WORKER_REGISTRY_HEAD.load(Ordering::Acquire) != 0;
    unlock_selected_worker_registry();
    live
}

/// The calling owned task's recorded Linux TID, musl's `__pthread_self()->tid`.
///
/// The thread pointer alone selects the record, so a raw-fork, vfork, or
/// foreign task that runs with a copied owned `%fs` reports the original
/// task's TID; `__synccall` compares it with `gettid` exactly as musl does.
#[cfg(crabc_x86_owned_runtime)]
pub(super) fn current_runtime_task_linux_id() -> Option<c_int> {
    let current = pthread_identity::current_thread_pointer() as usize;
    if current == 0 {
        return None;
    }
    if current == INITIAL_SIGNAL_TARGET_TP.load(Ordering::Acquire) {
        let tid = INITIAL_SIGNAL_TARGET_TID.load(Ordering::Acquire);
        return (tid > 0).then_some(tid);
    }
    lock_selected_worker_registry_shared();
    let tid = selected_worker_by_thread_pointer_locked(current).map(|control| {
        // SAFETY: registry membership keeps the control mapped here.
        let tid = unsafe { (*control).worker_tid.load(Ordering::Acquire) };
        if tid == -1 { unsafe { (*control).child_tid.load(Ordering::Acquire) } } else { tid }
    });
    unlock_selected_worker_registry_shared();
    tid.filter(|tid| *tid > 0)
}

/// Copy the Linux TID of every other live task into `targets`, the initial
/// task first and then in registry order (musl's `td->next` walk), and
/// return how many there are, which may exceed `targets.len()`.
///
/// The caller's thread-list lock keeps this set exact and stable: creation
/// and exit commitment both need that lock, so a second call returns the
/// same set. The registry lock is held only for this copy. A rendezvous must
/// not take it again once it has caught any task, because a caught task may
/// hold it while it waits in its handler.
///
/// # Safety-relevant contract
///
/// The caller holds the thread-list lock with all signals blocked.
#[cfg(crabc_x86_owned_runtime)]
pub(super) fn collect_other_live_runtime_tasks(self_tid: c_int, targets: &mut [c_int]) -> usize {
    let mut count = 0_usize;
    let mut record = |tid: c_int| {
        if let Some(slot) = targets.get_mut(count) {
            *slot = tid;
        }
        count += 1;
    };
    let initial = INITIAL_SIGNAL_TARGET_TID.load(Ordering::Acquire);
    if initial > 0
        && initial != self_tid
        && SELECTED_INITIAL_THREAD_TASK_STATE.load(Ordering::Acquire) == SelectedRuntimeTaskState::ACTIVE
    {
        record(initial);
    }
    lock_selected_worker_registry_shared();
    let mut control = SELECTED_WORKER_REGISTRY_HEAD.load(Ordering::Acquire) as *mut ThreadControl;
    while !control.is_null() {
        // SAFETY: registry membership keeps every traversed control live.
        let (state, worker, child) = unsafe {
            (
                (*control).task_state.load(Ordering::Acquire),
                (*control).worker_tid.load(Ordering::Acquire),
                (*control).child_tid.load(Ordering::Acquire),
            )
        };
        let tid = if worker == -1 { child } else { worker };
        if state == SelectedRuntimeTaskState::ACTIVE && tid > 0 && tid != self_tid {
            record(tid);
        }
        control = unsafe { (*control).registry_next };
    }
    unlock_selected_worker_registry_shared();
    count
}

/// Musl needs loader callback exclusion only while another task can own it.
/// Read logical task state under the registry lock, then release this snapshot
/// before acquiring the outer loader transaction. With no other live task,
/// no sibling can race a new creation after this observation.
#[cfg(any(
    crabc_x86_dynamic_runtime,
    all(crabc_owned_mimalloc_lifecycle, not(feature = "native-mimalloc-shadow")),
))]
pub(super) fn fork_has_other_runtime_tasks() -> bool {
    let current = pthread_identity::current_thread_pointer() as usize;
    lock_selected_worker_registry();
    let mut other = current != INITIAL_SIGNAL_TARGET_TP.load(Ordering::Acquire)
        && SELECTED_INITIAL_THREAD_TASK_STATE.load(Ordering::Acquire) == SelectedRuntimeTaskState::ACTIVE;
    let mut node = SELECTED_WORKER_REGISTRY_HEAD.load(Ordering::Acquire) as *mut ThreadControl;
    while !other && !node.is_null() {
        other = unsafe { (*node).tls_block.thread_pointer() } as usize != current
            && unsafe { (*node).task_state.load(Ordering::Acquire) } == SelectedRuntimeTaskState::ACTIVE;
        node = unsafe { (*node).registry_next };
    }
    unlock_selected_worker_registry();
    other
}

/// Lock the selected worker list for one raw-fork transaction.
///
/// The caller must pair this with exactly one parent or child completion. The
/// shared hold serializes list publication/withdrawal with the fork snapshot,
/// but is never held across user callbacks, allocation, clone, join wait, or
/// any operation other than the one raw fork syscall. It deliberately admits
/// concurrent signal-target lookups: like musl's thread-list lock, it must
/// not make another task's pthread_kill wait for this fork. The sole child
/// discards the copied lock word with the rest of the inherited registry.
pub(super) fn pthread_fork_prepare() {
    // Musl's fork takes its thread-list lock at this point, with application
    // signals blocked, so no `__synccall` rendezvous spans the copy.
    #[cfg(crabc_x86_owned_runtime)]
    unsafe { super::owned_synccall::lock_thread_list() };
    lock_selected_worker_registry_shared();
}

/// Release the parent-side selected-worker fork transaction.
pub(super) unsafe fn pthread_fork_parent() {
    unlock_selected_worker_registry_shared();
    #[cfg(crabc_x86_owned_runtime)]
    unsafe { super::owned_synccall::unlock_thread_list() };
}

/// Install the child's clear-child-TID address inside the all-signal-blocked
/// process-lock transaction, matching musl _Fork::__post_Fork before it unlocks
/// __abort_lock. The copied word has process lifetime in the sole child.
pub(super) unsafe fn register_fork_child_kernel_tid() -> c_int {
    static FORK_CHILD_TID: AtomicI32 = AtomicI32::new(0);
    let tid = unsafe { raw_syscall::syscall1(
        raw_syscall::SYS_SET_TID_ADDRESS, core::ptr::addr_of!(FORK_CHILD_TID) as i64,
    ) } as c_int;
    FORK_CHILD_TID.store(tid, Ordering::Release);
    tid
}

/// Re-root selected worker state in the post-fork child.
///
/// The child retains only its calling task. Every inherited selected worker
/// control represents either a vanished sibling or (when the caller was a
/// worker) the now-main task whose active mapping must not be reclaimed. Make
/// all old handles unreachable without unmapping any inherited live stack/TLS
/// range; the static TLS/TSD owners separately adopt the caller's identity
/// and values before this reset. Future child workers start a fresh list.
pub(super) unsafe fn pthread_fork_child(child_tid: c_int) {
    let thread_pointer = pthread_identity::current_thread_pointer();
    let inherited_worker = selected_worker_by_thread_pointer_locked(thread_pointer as usize);
    unsafe { adopt_process_child(child_tid, inherited_worker) };
}

/// The final selected-worker registry/task reset for one sole process child.
///
/// All caller identity, robust-list, and signal-target repair already happened
/// before this value is returned.  A full dynamic `fork` may hold it only
/// across the paired loader child completion, so the loader can withdraw its
/// inherited worker-token registry before libc makes its copied worker list
/// unreachable. `_Fork`, static `fork`, and clone complete it immediately.
#[must_use]
pub(super) struct DeferredProcessChildRegistryReset(());

impl DeferredProcessChildRegistryReset {
    /// # Safety
    ///
    /// The caller is the sole child and consumes this capability exactly once.
    /// It is valid without a copied registry lock for the established `_Fork`
    /// and clone paths; the full dynamic `fork` caller additionally completes
    /// its paired loader child repair before consuming it.
    pub(super) unsafe fn complete(self) {
        SELECTED_WORKER_REGISTRY_HEAD.store(0, Ordering::Release);
        for bucket in &SELECTED_WORKER_BUCKETS {
            bucket.store(0, Ordering::Relaxed);
        }
        SELECTED_DETACHED_EXITED_HEAD.store(0, Ordering::Release);
        SELECTED_INITIAL_THREAD_TASK_STATE.store(SelectedRuntimeTaskState::ACTIVE, Ordering::Release);
        SELECTED_INITIAL_THREAD_RUNNING.store(1, Ordering::Release);
        SELECTED_WORKER_REGISTRY_LOCK.store(0, Ordering::Release);
        // Musl `__post_Fork`: the copied thread-list lock has no owner here.
        #[cfg(crabc_x86_owned_runtime)]
        super::owned_synccall::reset_thread_list_after_fork();
    }
}

// A sole child may forget the inherited registry without reading its links.
// A fork caller supplies its locked lookup; clone supplies only its own pinned
// control, so unrelated partially updated links are never traversed. The
// returned reset is deliberately separate from the robust/signal repairs: the
// active dynamic full-fork path must let the loader re-root inherited worker
// TLS before it drops the libc selected-worker registry.
unsafe fn prepare_process_child(
    child_tid: c_int,
    inherited_worker: Option<*mut ThreadControl>,
) -> DeferredProcessChildRegistryReset {
    let thread_pointer = pthread_identity::current_thread_pointer();
    // The surviving task becomes the child's initial task. A detached caller
    // stays detached, while a vanished joiner's claim cannot cross fork.
    let caller_detached = if let Some(control) = inherited_worker {
        (unsafe { (*control).lifecycle.load(Ordering::Acquire) })
            == SelectedWorkerLifecycleState::Detached.encode()
    } else {
        SELECTED_INITIAL_THREAD_JOIN_OWNERSHIP.load(Ordering::Acquire)
            == INITIAL_THREAD_DETACHED
    };
    SELECTED_INITIAL_THREAD_JOIN_OWNERSHIP.store(
        if caller_detached { INITIAL_THREAD_DETACHED } else { INITIAL_THREAD_JOINABLE },
        Ordering::Release,
    );
    if let Some(control) = inherited_worker {
        // SAFETY: fork's locked lookup or clone's caller-owned snapshot
        // retains this mapped control through sole-child adoption.
        unsafe {
            core::ptr::write(
                core::ptr::addr_of_mut!(INITIAL_THREAD_ATTRIBUTES),
                selected_worker_attributes_locked(control),
            );
        }
    }
    let inherited_worker_list = inherited_worker.map(|control| {
        // SAFETY: the copied registry lock keeps this inherited control
        // mapped until this function clears the child list head.
        unsafe { core::ptr::addr_of_mut!((*control).robust_list) }
    });
    if let Some(list) = inherited_worker_list {
        // SAFETY: retain the fork caller's linked robust nodes in its still
        // mapped control record, but force a fresh child kernel registration
        // before its next process-shared robust transition.
        unsafe { pthread_mutex::adopt_selected_initial_robust_list_after_fork(list) };
    } else {
        // SAFETY: a bootstrapped main keeps its process-lifetime list record;
        // musl `_Fork` clears only copied registration/pending state.
        unsafe { pthread_mutex::reset_selected_initial_robust_list_after_fork() };
    }
    INITIAL_SIGNAL_TARGET_LOCK.store(0, Ordering::Relaxed);
    INITIAL_SIGNAL_TARGET_TP.store(thread_pointer as usize, Ordering::Relaxed);
    INITIAL_SIGNAL_TARGET_CANCELLATION.store(
        pthread_identity::current_selected_cancellation_state() as usize,
        Ordering::Relaxed,
    );
    INITIAL_SIGNAL_TARGET_TID.store(child_tid, Ordering::Release);
    DeferredProcessChildRegistryReset(())
}

unsafe fn adopt_process_child(child_tid: c_int, inherited_worker: Option<*mut ThreadControl>) {
    let reset = unsafe { prepare_process_child(child_tid, inherited_worker) };
    unsafe { reset.complete() };
}

/// The calling task's control is pinned by its own execution, independently
/// of the mutable worker registry. The cancellation cache is installed before
/// user entry and removed only at retirement. This owned-only snapshot lets
/// clone and _Fork perform musl's minimal __post_Fork without taking a list lock
/// that could already be held by an interrupted thread.
#[cfg(crabc_x86_owned_runtime)]
#[derive(Clone, Copy)]
pub(super) struct ProcessChildCaller(Option<*mut ThreadControl>);

/// # Safety
/// The caller is an initialized owned task with all signals blocked. Its
/// control remains live through the raw process transition and sole-child adoption.
#[cfg(crabc_x86_owned_runtime)]
pub(super) unsafe fn capture_process_child_caller() -> ProcessChildCaller {
    let pointer = pthread_identity::current_thread_pointer();
    // Match by thread pointer alone, as musl's `__pthread_self`: a caller in a
    // raw-fork image keeps the inherited initial `%fs` but has a new TID.
    if static_tls::is_inherited_initial_thread_pointer(pointer) {
        ProcessChildCaller(None)
    } else {
        let cancellation = pthread_identity::current_selected_cancellation_state();
        // SAFETY: every owned non-main caller has its live control's embedded
        // cancellation state in fs:32. Its own execution pins that mapping.
        ProcessChildCaller(Some(unsafe { cancellation.cast::<u8>().sub(
            core::mem::offset_of!(ThreadControl, cancellation),
        ) as *mut ThreadControl }))
    }
}

/// Prepare one sole child through the identity, TSD, robust-list, and signal
/// repairs that must precede abort-lock/AIO completion. The returned value
/// defers only selected-worker registry/task reset for a paired loader repair.
///
/// # Safety
/// Call once in a sole process child, with every signal still blocked and the
/// copied caller control mapped, before restoring signals or callbacks.
#[cfg(crabc_x86_owned_runtime)]
pub(super) unsafe fn prepare_process_child_caller(
    caller: ProcessChildCaller,
) -> DeferredProcessChildRegistryReset {
    let tid = unsafe { register_fork_child_kernel_tid() };
    let values = caller.0.map(|control| unsafe { core::ptr::addr_of!((*control).tsd).cast::<pthread_tsd::SelectedTsdValues>() });
    unsafe { pthread_tsd::adopt_process_child_values(values) };
    if !static_tls::adopt_current_thread_after_fork() {
        super::immediate_termination::_Exit(127);
    }
    unsafe { prepare_process_child(tid, caller.0) }
}

/// Preserve the established immediate-completion path for `_Fork`, static
/// `fork`, and clone callers. Full dynamic `fork` uses the paired preparation
/// and completion functions around its loader child repair instead.
///
/// # Safety
///
/// The caller meets [`prepare_process_child_caller`]'s sole-child conditions.
#[cfg(crabc_x86_owned_runtime)]
pub(super) unsafe fn adopt_process_child_caller(caller: ProcessChildCaller) {
    let reset = unsafe { prepare_process_child_caller(caller) };
    unsafe { reset.complete() };
}

/// Return an inherited worker's TSD table during a child fork reset.
///
/// This intentionally omits normal Linux-TID/child-TID validation: fork gave
/// the sole child task a new TID, and the caller holds the copied list lock
/// until it has copied this table into child-main state and unlinked every old
/// worker control.
pub(super) fn current_selected_worker_tsd_values_after_fork(
    thread_pointer: *mut u8,
) -> Option<*const pthread_tsd::SelectedTsdValues> {
    if thread_pointer.is_null() {
        return None;
    }
    let control = selected_worker_by_thread_pointer_locked(thread_pointer as usize)?;
    // SAFETY: the fork coordinator owns the list lock, and this linked control
    // remains mapped until it clears the head in `pthread_fork_child`.
    Some(unsafe { core::ptr::addr_of!((*control).tsd).cast::<pthread_tsd::SelectedTsdValues>() })
}

/// Link a fully initialized selected control before the child can run.
///
/// The control's release flag follows every non-atomic initialization write.
/// The intrusive node stays linked until join or detached reaping has observed
/// the kernel clear-child-tid handoff and is ready to release its mappings.
fn publish_selected_worker(control: *mut ThreadControl) {
    lock_selected_worker_registry();
    let previous_head = SELECTED_WORKER_REGISTRY_HEAD.load(Ordering::Relaxed) as *mut ThreadControl;
    // SAFETY: `control` is a fresh private mapping and every linked mapping
    // remains live while it is reachable from this lock-protected list.
    unsafe {
        (*control).registry_previous = core::ptr::null_mut();
        (*control).registry_next = previous_head;
        if !previous_head.is_null() {
            (*previous_head).registry_previous = control;
        }
        let bucket = selected_worker_bucket((*control).tls_block.thread_pointer() as usize);
        (*control).registry_bucket_next = bucket.load(Ordering::Relaxed) as *mut ThreadControl;
        bucket.store(control as usize, Ordering::Release);
    }
    SELECTED_WORKER_REGISTRY_HEAD.store(control as usize, Ordering::Release);
    unlock_selected_worker_registry();
}

/// Select the chain for one opaque thread pointer.
///
/// Worker mappings differ by whole pages, so the product's high bits spread
/// thread pointers that share their low bits.
fn selected_worker_bucket(thread_pointer: usize) -> &'static AtomicUsize {
    let hash = (thread_pointer as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    &SELECTED_WORKER_BUCKETS[(hash >> (u64::BITS - SELECTED_WORKER_BUCKET_BITS)) as usize]
}

/// Commit one linked worker to exit, and leave a detached one to the reaper.
///
/// # Safety
///
/// The caller holds the registry lock, and `control` is linked.
unsafe fn commit_selected_worker_exit_locked(control: *mut ThreadControl) {
    // SAFETY: the caller's lock and list membership keep the control mapped.
    unsafe {
        (*control)
            .task_state
            .store(SelectedRuntimeTaskState::EXIT_COMMITTED, Ordering::Release);
        queue_exited_detached_worker_locked(control);
    }
}

/// Put a detached worker that has committed to exit on the reaper's list.
///
/// Its exit commit and its detach both call this under the registry lock, so
/// whichever comes second queues it.
///
/// # Safety
///
/// The caller holds the registry lock, and `control` is linked.
unsafe fn queue_exited_detached_worker_locked(control: *mut ThreadControl) {
    // SAFETY: as in the caller's contract. Only holders of the registry lock
    // touch the reaper's links.
    unsafe {
        if (*control).reap_queued
            || (*control).lifecycle.load(Ordering::Acquire)
                != SelectedWorkerLifecycleState::Detached.encode()
            || (*control).task_state.load(Ordering::Acquire)
                != SelectedRuntimeTaskState::EXIT_COMMITTED
        {
            return;
        }
        (*control).reap_queued = true;
        (*control).reap_next = SELECTED_DETACHED_EXITED_HEAD.load(Ordering::Relaxed) as *mut ThreadControl;
    }
    SELECTED_DETACHED_EXITED_HEAD.store(control as usize, Ordering::Release);
}

/// Take a control off the reaper's list before it leaves the registry.
///
/// # Safety
///
/// The caller holds the registry lock, and `control` is linked.
unsafe fn dequeue_exited_detached_worker_locked(control: *mut ThreadControl) {
    // SAFETY: every queued control is still linked, so the lock keeps the
    // whole list mapped.
    unsafe {
        if !(*control).reap_queued {
            return;
        }
        let mut previous: *mut ThreadControl = core::ptr::null_mut();
        let mut cursor = SELECTED_DETACHED_EXITED_HEAD.load(Ordering::Acquire) as *mut ThreadControl;
        while cursor != control {
            previous = cursor;
            cursor = (*cursor).reap_next;
        }
        if previous.is_null() {
            SELECTED_DETACHED_EXITED_HEAD.store((*control).reap_next as usize, Ordering::Release);
        } else {
            (*previous).reap_next = (*control).reap_next;
        }
        (*control).reap_next = core::ptr::null_mut();
        (*control).reap_queued = false;
    }
}

/// Remove a known linked selected control while the registry lock is held.
///
/// A successful removal proves no registry scanner can retain this mapping
/// beyond the lock. The caller may then reclaim it after its separate kernel
/// child-TID lifetime proof. A missing node is retained fail-closed.
fn release_selected_worker_locked(control: *mut ThreadControl) -> bool {
    // SAFETY: every caller owns this control's lifecycle, so it is mapped
    // whether or not it is still linked.
    let bucket = selected_worker_bucket(unsafe { (*control).tls_block.thread_pointer() as usize });
    let mut bucket_previous: *mut ThreadControl = core::ptr::null_mut();
    let mut cursor = bucket.load(Ordering::Acquire) as *mut ThreadControl;
    while !cursor.is_null() {
        if cursor == control {
            // SAFETY: the lock keeps every traversed control mapped. The
            // predecessor/successor fields are changed only in this function
            // or `publish_selected_worker`, under the same lock.
            unsafe {
                dequeue_exited_detached_worker_locked(control);
                let bucket_next = (*control).registry_bucket_next;
                if bucket_previous.is_null() {
                    bucket.store(bucket_next as usize, Ordering::Release);
                } else {
                    (*bucket_previous).registry_bucket_next = bucket_next;
                }
                (*control).registry_bucket_next = core::ptr::null_mut();
                let previous = (*control).registry_previous;
                let next = (*control).registry_next;
                if previous.is_null() {
                    SELECTED_WORKER_REGISTRY_HEAD.store(next as usize, Ordering::Release);
                } else {
                    (*previous).registry_next = next;
                }
                if !next.is_null() {
                    (*next).registry_previous = previous;
                }
                (*control).registry_previous = core::ptr::null_mut();
                (*control).registry_next = core::ptr::null_mut();
            }
            return true;
        }
        // SAFETY: cursor is a still-linked mapping for the lock duration.
        bucket_previous = cursor;
        cursor = unsafe { (*cursor).registry_bucket_next };
    }
    false
}

/// Find a selected worker by its opaque x86 Variant-II thread pointer.
///
/// The caller holds the registry lock and must not retain the result after it
/// releases that lock unless it has independently claimed the lifecycle or is
/// the currently running worker with a positive child-TID.
fn selected_worker_by_thread_pointer_locked(thread_pointer: usize) -> Option<*mut ThreadControl> {
    let mut control = selected_worker_bucket(thread_pointer).load(Ordering::Acquire) as *mut ThreadControl;
    while !control.is_null() {
        // SAFETY: list membership under the lock proves the control mapping is
        // live; the TLS block's opaque token exposes only its thread pointer.
        if unsafe { (*control).tls_block.thread_pointer() as usize } == thread_pointer {
            return Some(control);
        }
        control = unsafe { (*control).registry_bucket_next };
    }
    None
}

/// Copy a linked worker's immutable stack bounds and current detach state.
/// The caller holds the registry lock, which serializes detach and withdrawal.
unsafe fn selected_worker_attributes_locked(control: *mut ThreadControl) -> SelectedThreadAttributes {
    let lifecycle = unsafe { (*control).lifecycle.load(Ordering::Acquire) };
    SelectedThreadAttributes {
        stack: Some(unsafe { (*control).stack_bounds }),
        detached: lifecycle == SelectedWorkerLifecycleState::DETACHED
            || lifecycle == SelectedWorkerLifecycleState::DETACHED_RECLAIMING,
    }
}

/// Observe owned pthread metadata without retaining a mapped-control pointer.
///
/// Registry withdrawal and detach serialize with this copy. The returned
/// integers describe a snapshot, not a lease permitting later stack access.
/// The caller must still own the public handle lifetime while using it.
pub(super) fn selected_thread_attributes(thread: *mut c_void) -> Option<SelectedThreadAttributes> {
    if thread.is_null() {
        return None;
    }
    // A signal handler can reenter the registry, and asynchronous cancellation
    // can exit without unwinding. Neither may interrupt this snapshot lock.
    // Owned builds leave only SIGSYNCCALL deliverable, whose handler does
    // neither: this wait may be for a holder that a rendezvous has caught.
    let mut saved_mask = 0_u64;
    #[cfg(not(crabc_x86_owned_runtime))]
    unsafe { super::signal_execution::block_all_signals(&mut saved_mask) };
    #[cfg(crabc_x86_owned_runtime)]
    unsafe {
        let blocked = !(1_u64 << (super::owned_synccall::SIGSYNCCALL - 1));
        raw_syscall::syscall4(
            raw_syscall::SYS_RT_SIGPROCMASK,
            0, // SIG_BLOCK
            core::ptr::addr_of!(blocked) as i64,
            core::ptr::addr_of_mut!(saved_mask) as i64,
            8,
        );
    }
    lock_selected_worker_registry();
    let attributes = if thread as usize == INITIAL_SIGNAL_TARGET_TP.load(Ordering::Acquire) {
        // SAFETY: this process-lifetime value is written only by the sole
        // fork child under the same copied registry lock.
        Some(unsafe { core::ptr::read(core::ptr::addr_of!(INITIAL_THREAD_ATTRIBUTES)) })
    } else {
        selected_worker_by_thread_pointer_locked(thread as usize)
            .map(|control| unsafe { selected_worker_attributes_locked(control) })
    };
    unlock_selected_worker_registry();
    unsafe { super::signal_execution::restore_application_signals(&saved_mask) };
    attributes
}

/// Mark one live selected pthread worker for deferred cancellation.
///
/// The registry lock covers handle validation, pending-bit update, active
/// condition-barrier lookup, and any wake-lease increment. The paired
/// condition waiter withdraws its barrier under this same lock and drains all
/// pre-withdrawal leases before it resets that mapped storage. No signal is
/// sent: this artifact observes a request at explicit `pthread_testcancel` or
/// the one selected private condition point.
pub(super) fn request_selected_pthread_cancellation(thread: *mut c_void) -> bool {
    if thread.is_null() {
        return false;
    }
    lock_selected_worker_registry();
    let mut wake = None;
    let requested = selected_worker_by_thread_pointer_locked(thread as usize)
        .filter(|control| unsafe { matches!((**control).start, SelectedWorkerStart::Pthread(_)) })
        .map(|control| {
            // SAFETY: list membership holds this control mapping live for the
            // pending store, and only a pthread-mode record is selected. A
            // non-null returned barrier is inside this same mapping; pin it
            // before the lock is released so a completed join/detached reaper
            // cannot unmap it before the post-lock futex wake below.
            let barrier = unsafe { pthread_cancel::mark_selected_worker_pending(&(*control).cancellation) };
            if let Some(barrier) = barrier {
                if !barrier.is_null() {
                    unsafe {
                        (*control)
                            .cancellation_wake_leases
                            .fetch_add(1, Ordering::AcqRel)
                    };
                    wake = Some((control, barrier));
                }
                true
            } else {
                false
            }
        })
        .unwrap_or(false);
    unlock_selected_worker_registry();
    if let Some((control, barrier)) = wake {
        // SAFETY: the registry-protected lease keeps this control-mapped
        // barrier valid until the matching decrement. The helper changes the
        // word before waking, so the target cannot lose a request that lands
        // immediately before its futex sleep.
        unsafe { pthread_cond::wake_selected_pthread_condition_waiter(barrier) };
        // SAFETY: the same lease proves the control remains mapped for this
        // final bounded atomic decrement; reclaimers wait for it to reach zero
        // before they release any mapping from this record.
        unsafe {
            (*control)
                .cancellation_wake_leases
                .fetch_sub(1, Ordering::Release)
        };
    }
    requested
}

/// Execute one signal transaction while the target's Linux TID cannot retire.
///
/// Lookup pins the mapping under the registry lock, then drops that lock before
/// acquiring the target kill lock. The callback may update pending state and
/// issue raw `tgkill`; it must not retain the cancellation pointer, invoke user
/// code, or enter another lifecycle transaction. `None` rejects an unknown
/// handle; `Some(0)` accepts an already retired target without invoking the
/// callback. A target that has not entered its trampoline uses the kernel's
/// parent-written child TID until the worker publishes its identity.
///
/// # Safety
/// The caller must block all signals through this entire call, including the
/// lease decrement, so asynchronous cancellation cannot abandon either lock
/// or the mapping lease. The callback must return normally.
pub(super) unsafe fn with_selected_pthread_signal_target(
    thread: *mut c_void,
    callback: impl FnOnce(c_int, c_int, *const pthread_cancel::SelectedWorkerCancellation) -> c_int,
) -> Option<c_int> {
    if thread.is_null() {
        return None;
    }
    let tgid = current_linux_thread_group_id()?;
    if thread as usize == INITIAL_SIGNAL_TARGET_TP.load(Ordering::Acquire) {
        while INITIAL_SIGNAL_TARGET_LOCK.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed).is_err() {
            core::hint::spin_loop();
        }
        let tid = INITIAL_SIGNAL_TARGET_TID.load(Ordering::Acquire);
        let result = if tid > 0 {
            callback(tgid, tid, INITIAL_SIGNAL_TARGET_CANCELLATION.load(Ordering::Acquire) as *const _)
        } else { 0 };
        INITIAL_SIGNAL_TARGET_LOCK.store(0, Ordering::Release);
        return Some(result);
    }
    // A shared hold still excludes withdrawal, so the lease below is taken
    // before any reclaimer can start draining leases for this control.
    lock_selected_worker_registry_shared();
    let control = selected_worker_by_thread_pointer_locked(thread as usize);
    if let Some(control) = control {
        unsafe { (*control).signal_target_leases.fetch_add(1, Ordering::AcqRel) };
    }
    unlock_selected_worker_registry_shared();
    let control = control?;
    // SAFETY: this lease survives withdrawal and pins the target lock and
    // cancellation state until the final decrement below.
    unsafe { lock_selected_worker_signal_target(control) };
    let mut tid = unsafe { (*control).worker_tid.load(Ordering::Acquire) };
    if tid == -1 {
        tid = unsafe { (*control).child_tid.load(Ordering::Acquire) };
    }
    let result = if tid > 0 {
        callback(tgid, tid, unsafe { core::ptr::addr_of!((*control).cancellation) })
    } else { 0 };
    unsafe {
        unlock_selected_worker_signal_target(control);
        (*control).signal_target_leases.fetch_sub(1, Ordering::Release);
    }
    Some(result)
}

/// Withdraw the current target TID before the task can reach Linux exit.
/// Cancellation is disabled and application signals are blocked by the caller.
///
/// # Safety
///
/// `control` is the calling worker's own record, and the caller has already
/// blocked the application signals (both exit paths do so for their locked
/// final-task decision and keep them blocked through `SYS_exit`). That is
/// musl's `killlock` discipline: only an application handler could re-enter
/// `pthread_kill` against this task and spin on the lock held here, and the
/// runtime's own signals 32-34 cannot be given such handlers. So no further
/// mask change is needed around this short critical section.
unsafe fn retire_selected_worker_signal_target(control: *mut ThreadControl) {
    unsafe {
        lock_selected_worker_signal_target(control);
        (*control).worker_tid.store(0, Ordering::Release);
        unlock_selected_worker_signal_target(control);
    }
}

unsafe fn retire_initial_signal_target() {
    while INITIAL_SIGNAL_TARGET_LOCK.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
    INITIAL_SIGNAL_TARGET_TID.store(0, Ordering::Release);
    INITIAL_SIGNAL_TARGET_LOCK.store(0, Ordering::Release);
}

/// Resolve one live selected-worker handle to Linux's parent-written TID.
///
/// This is a scalar handoff for the pthread-affinity sibling, not a general
/// thread-list query. The list lock proves the matched mapping is live only
/// while its child-TID word is copied.
pub(super) fn selected_worker_linux_thread_id(thread: *mut c_void) -> Option<c_int> {
    if thread.is_null() {
        return None;
    }
    lock_selected_worker_registry();
    let thread_id = selected_worker_by_thread_pointer_locked(thread as usize).and_then(|control| {
        // SAFETY: lock-protected membership keeps the mapped control live.
        let child_tid = unsafe { (*control).child_tid.load(Ordering::Acquire) };
        (child_tid > 0).then_some(child_tid)
    });
    unlock_selected_worker_registry();
    thread_id
}

/// Withdraw a selected-worker list node without touching its mapping.
fn release_selected_worker(control: *mut ThreadControl) -> bool {
    lock_selected_worker_registry();
    let released = release_selected_worker_locked(control);
    unlock_selected_worker_registry();
    released
}

/// One borrowed view of the existing selected-worker registry for the native
/// allocator's terminal/fork admission. It owns no list, control record, TLS
/// mapping, epoch, or allocator state. The allocator can only inspect opaque
/// descriptors while this view pins their containing control mappings.
#[cfg(feature = "native-mimalloc-shadow")]
struct SelectedWorkerNativeAllocatorRegistry;

// SAFETY: [`with_selected_native_allocator_pinned_registry`] holds
// `SELECTED_WORKER_REGISTRY_LOCK` throughout the synchronous callback. That
// lock pins every linked `ThreadControl`; list withdrawal is required before
// its TLS/control mappings can be reclaimed. Each child stores its descriptor
// before registration/allocator entry, and the process descriptor is
// separately process-lifetime. An ordinary `visit_descriptors` pass is an
// internal synchronous atomic scan. After the allocator's separately proved
// terminal epoch has committed and drained that scan, a second synchronous
// pass may project and transfer its exact source-owner fields under this same
// pin. Neither pass may allocate, invoke a user callback, issue a syscall, or
// acquire an outer/source lock while the worker-list lock is held.
#[cfg(feature = "native-mimalloc-shadow")]
unsafe impl NativeAllocatorPinnedThreadRegistry for SelectedWorkerNativeAllocatorRegistry {
    fn visit_descriptors(
        &self,
        visitor: &mut dyn FnMut(NonNull<NativeAllocatorThreadDescriptor>),
    ) {
        visit_selected_native_allocator_descriptors(visitor);
    }
}

// SAFETY: only the sole child of a prepared `fork` names this view, between
// the raw syscall and its registry reset. The surviving caller still owns the
// copied worker-list lock, so the unchanged copied list and every linked
// control mapping stay in place; the visit never reacquires that lock. It is
// the same atomic-only traversal as the pinned view and allocates nothing.
#[cfg(feature = "native-mimalloc-shadow")]
unsafe impl NativeAllocatorChildRetainedThreadRegistry for SelectedWorkerNativeAllocatorRegistry {
    fn visit_descriptors(
        &self,
        visitor: &mut dyn FnMut(NonNull<NativeAllocatorThreadDescriptor>),
    ) {
        visit_selected_native_allocator_descriptors(visitor);
    }
}

/// The initial descriptor followed by each linked worker's descriptor. The
/// caller holds the worker-list lock (or, in the sole fork child, its copy).
#[cfg(feature = "native-mimalloc-shadow")]
fn visit_selected_native_allocator_descriptors(
    visitor: &mut dyn FnMut(NonNull<NativeAllocatorThreadDescriptor>),
) {
    // The allocator publishes this only from selected process
    // initialization. It has no `ThreadControl`, is not reclaimable, and
    // appears exactly once ahead of every linked worker descriptor.
    if let Some(initial) = native_allocator_initial_thread_descriptor() {
        visitor(initial);
    }
    let mut control = SELECTED_WORKER_REGISTRY_HEAD.load(Ordering::Acquire)
        as *mut ThreadControl;
    while !control.is_null() {
        // SAFETY: membership under this lock pins `control`; an acquire
        // observes the child's descriptor store before its registration
        // release. A null value means this pre-clone/early child has not
        // registered and cannot have entered source state.
        let descriptor = unsafe {
            (*control).native_allocator_descriptor.load(Ordering::Acquire)
        };
        if let Some(descriptor) = NonNull::new(descriptor) {
            visitor(descriptor);
        }
        // SAFETY: the lock keeps the intrusive next link and successor
        // mapping valid for this bounded atomic-only traversal.
        control = unsafe { (*control).registry_next };
    }
}

/// Drain and preflight every native allocator owner for one prepared `fork`.
///
/// This is the source-aware counterpart of `_Fork`'s unprepared raw copy. It
/// borrows the worker-list lock that [`pthread_fork_prepare`] already holds
/// rather than taking a second pin: that lock stays held across the raw
/// syscall and into the child, which is the lifetime the returned interval
/// needs. The hold is shared, which still excludes every list mutation;
/// concurrent shared holders are signal-target lookups, which only take
/// per-control leases and never touch allocator descriptors. Refusal reopens
/// the exact epoch and issues no syscall.
///
/// # Safety
/// The caller is the full `fork` path after public prepare hooks and every
/// outer libc fork lock, holds the worker-list lock through
/// [`pthread_fork_prepare`], has all signals blocked, and is outside every
/// allocator operation. Between success and parent/child completion the only
/// permitted operation is the raw fork syscall: nothing may allocate.
#[cfg(feature = "native-mimalloc-shadow")]
pub(super) unsafe fn begin_prepared_fork_native_allocator_quiescence(
) -> Result<NativeAllocatorForkQuiescence<'static>, NativeAllocatorQuiescenceError> {
    static REGISTRY: SelectedWorkerNativeAllocatorRegistry = SelectedWorkerNativeAllocatorRegistry;
    // SAFETY: the held worker-list lock is the documented registry pin; the
    // caller supplies the outer lock order and no-allocation interval.
    unsafe { begin_native_allocator_source_fork_quiescence(&REGISTRY) }
}

/// Repair every vanished native allocator owner in the sole prepared-fork
/// child and reopen allocation. `false` means the child must fail-stop:
/// entry stays permanently closed with the exact residual owner retained.
///
/// # Safety
/// Call first in the child, immediately after the raw syscall returned zero:
/// before caller adoption, registry reset, lock completion, signal restore,
/// hooks or any allocation. The copied worker-list lock and every inherited
/// control/TLS mapping are unchanged. Repair acquires no libc lock and emits
/// no foreign output, so the copied fork locks this task owns cannot block it.
#[cfg(feature = "native-mimalloc-shadow")]
pub(super) unsafe fn repair_prepared_fork_native_allocator_child(
    interval: NativeAllocatorForkQuiescence<'static>,
) -> bool {
    // SAFETY: the caller supplies the sole-child ordering above; the copied
    // registry view is the same graph the parent pinned before the copy.
    match unsafe { interval.into_child_repair().into_unlocked_continuation() } {
        Ok(continuation) => unsafe {
            continuation.repair_source_owners(&SelectedWorkerNativeAllocatorRegistry)
        }.is_ok(),
        Err(_) => false,
    }
}

/// Lend the complete selected native descriptor graph to one allocator-owned
/// operation. This does not create a second registry or pin: the existing
/// worker-list lock keeps every linked TLS/control mapping live for the whole
/// callback, including a minimal exact source-owner transfer after a future
/// admission guard has drained the descriptor visitor.
///
/// # Safety
/// `operation` may call only allocator-internal synchronous code. Its first
/// [`NativeAllocatorPinnedThreadRegistry::visit_descriptors`] pass is an
/// atomic admission scan. This bridge does not linearize worker registration
/// against terminal closure: a future writer must first obtain the
/// process-owned guarded admission that does so, and this bridge cannot itself
/// prove terminal or fork quiescence. Only after that guard has committed the
/// epoch and drained the scan may a second synchronous visitor pass project,
/// validate, and transfer the exact source-owner fields while the pin remains
/// live. It must then release this pin before acquiring Heap/meta locks or
/// releasing OS arena/PageMap state. Neither pass may allocate, invoke user
/// code, wait on a syscall, acquire an outer/source lock, or let a
/// visitor/capability escape this callback or unwind: the selected x86
/// products use `panic=abort`, so an abort cannot leave this lock live in a
/// continuing process. The caller supplies the established native terminal/fork
/// lock ordering.
#[cfg(feature = "native-mimalloc-shadow")]
pub(super) unsafe fn with_selected_native_allocator_pinned_registry<R>(
    operation: impl FnOnce(&dyn NativeAllocatorPinnedThreadRegistry) -> R,
) -> R {
    lock_selected_worker_registry();
    let registry = SelectedWorkerNativeAllocatorRegistry;
    let result = operation(&registry);
    unlock_selected_worker_registry();
    result
}

/// Test-only scalar proof that every selected native worker exposes its exact
/// allocator-owned descriptor while it is linked, alongside the one initial
/// process descriptor. It exposes neither descriptor addresses nor ownership
/// fields and is absent from ordinary selected-native products.
#[cfg(feature = "native-mimalloc-shadow-test-audit")]
#[no_mangle]
pub extern "C" fn __crabc_x86_native_mimalloc_registered_thread_descriptor_count_test_audit() -> usize {
    let mut count = 0_usize;
    // SAFETY: this audit invokes only the trait's local synchronous counter;
    // it allocates nothing and neither calls C nor retains a descriptor.
    unsafe {
        with_selected_native_allocator_pinned_registry(|registry| {
            registry.visit_descriptors(&mut |_| count += 1);
        });
    }
    count
}

/// Test-only witness that the final control-mapping release completed for a
/// descriptor-bearing worker. This is deliberately a count rather than an
/// address: the relevant TLS/control pages have already been unmapped.
#[cfg(feature = "native-mimalloc-shadow-test-audit")]
#[no_mangle]
pub extern "C" fn __crabc_x86_native_mimalloc_reclaimed_worker_descriptor_count_test_audit() -> usize {
    NATIVE_MIMALLOC_RECLAIMED_WORKER_DESCRIPTOR_COUNT.load(Ordering::Acquire)
}

/// Claim the one selected worker named by its public x86 `pthread_t` value.
///
/// A lifecycle claim under the list lock gives the caller sole ownership until
/// it either releases that claim or completes reclamation, so a withdrawn
/// mapping can never be returned by a stale handle lookup.
fn claim_selected_worker_by_thread_pointer(
    thread: *mut c_void,
    claimed_state: SelectedWorkerLifecycleState,
) -> Option<*mut ThreadControl> {
    if thread.is_null() {
        return None;
    }
    debug_assert!(matches!(
        claimed_state,
        SelectedWorkerLifecycleState::JoinClaimed | SelectedWorkerLifecycleState::Detached
    ));
    lock_selected_worker_registry();
    let claimed = selected_worker_by_thread_pointer_locked(thread as usize).and_then(|control| {
        // SAFETY: the list lock prevents withdrawal/reclamation through this
        // state transition.
        unsafe {
            (*control)
                .lifecycle
                .compare_exchange(
                    SelectedWorkerLifecycleState::Joinable.encode(),
                    claimed_state.encode(),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .ok()?;
            queue_exited_detached_worker_locked(control);
        }
        Some(control)
    });
    unlock_selected_worker_registry();
    claimed
}

/// Release a join claim before the worker has been withdrawn from the list.
unsafe fn release_join_claim(control: *mut ThreadControl) {
    // SAFETY: the joining caller still owns a linked control on every error
    // path reaching this helper.
    let _ = unsafe {
        (*control).lifecycle.compare_exchange(
            SelectedWorkerLifecycleState::JoinClaimed.encode(),
            SelectedWorkerLifecycleState::Joinable.encode(),
            Ordering::Release,
            Ordering::Relaxed,
        )
    };
}

/// Wait for the creator to finish publishing the opaque handle.
///
/// A child can disclose its own `pthread_self()` before `pthread_create`
/// returns. Another selected worker may then claim that handle and observe its
/// clear-child-tid before the creating parent writes its output slot. Keep the
/// linked control unreclaimable through that complete creator handoff.
#[inline]
unsafe fn wait_for_creator_handoff(control: *mut ThreadControl) {
    // SAFETY: a join claim keeps this control linked/mapped. The creator's
    // release follows the C output-store that made the public handle usable.
    while unsafe { (*control).creator_handoff_pending.load(Ordering::Acquire) } != 0 {
        core::hint::spin_loop();
    }
}

/// Wait for post-registry cancellation barrier wakes to finish.
///
/// A join claim or detached-reclamation withdrawal already prevents any new
/// caller from taking a lease. An earlier canceller may still be between its
/// registry unlock and futex wake, so no control/TLS/stack mapping may be
/// released until that short lease drains.
#[inline]
unsafe fn wait_for_cancellation_wake_leases(control: *mut ThreadControl) {
    while unsafe {
        (*control)
            .cancellation_wake_leases
            .load(Ordering::Acquire)
    } != 0
    {
        core::hint::spin_loop();
    }
}

/// Claim one exited detached worker while its control mapping remains linked.
fn claim_finished_detached_selected_worker() -> Option<*mut ThreadControl> {
    lock_selected_worker_registry();
    let mut control = SELECTED_DETACHED_EXITED_HEAD.load(Ordering::Acquire) as *mut ThreadControl;
    let mut claimed = None;
    while !control.is_null() {
        // SAFETY: list membership keeps this mapping live for the complete
        // state/clear-child-tid/withdraw transaction below.
        let detached = unsafe {
            (*control).lifecycle.load(Ordering::Acquire)
                == SelectedWorkerLifecycleState::Detached.encode()
        };
        if detached
            && unsafe { (*control).creator_handoff_pending.load(Ordering::Acquire) } == 0
            && unsafe { (*control).child_tid.load(Ordering::Acquire) } == 0
        {
            let claimed_reclamation = unsafe {
                (*control).lifecycle.compare_exchange(
                    SelectedWorkerLifecycleState::Detached.encode(),
                    SelectedWorkerLifecycleState::DetachedReclaiming.encode(),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
            };
            if claimed_reclamation.is_ok() {
                // `CLONE_CHILD_CLEARTID` cannot restore a nonzero TID. Keep a
                // second observation adjacent to withdrawal so a future clone
                // change cannot free a stack still used by its child.
                if unsafe { (*control).creator_handoff_pending.load(Ordering::Acquire) } == 0
                    && unsafe { (*control).child_tid.load(Ordering::Acquire) } == 0
                    && release_selected_worker_locked(control)
                {
                    unsafe { (*control).registry_retired.store(1, Ordering::Release) };
                    claimed = Some(control);
                    break;
                }
                let _ = unsafe {
                    (*control).lifecycle.compare_exchange(
                        SelectedWorkerLifecycleState::DetachedReclaiming.encode(),
                        SelectedWorkerLifecycleState::Detached.encode(),
                        Ordering::Release,
                        Ordering::Relaxed,
                    )
                };
            }
        }
        control = unsafe { (*control).reap_next };
    }
    unlock_selected_worker_registry();
    claimed
}

/// Release mappings for a registry-withdrawn completed selected worker.
///
/// # Safety
///
/// `control` must remain mapped, be withdrawn from the registry, and have a
/// zero `child_tid` observed after `CLONE_CHILD_CLEARTID`. The caller must not
/// access it afterwards.
///
/// Linux refuses an unmap that would split a mapping when the process is at
/// its mapping limit. Like musl's `pthread_join`, this ignores a refusal: the
/// range stays mapped and unreachable, and the thread is joined all the same.
#[inline(always)]
unsafe fn reclaim_withdrawn_selected_worker(control: *mut ThreadControl) -> Result<(), c_int> {
    // SAFETY: registry withdrawal admits no new wake lease, and an existing
    // one can still dereference only this control-mapped barrier. Drain it
    // before releasing any mapping that might otherwise invalidate that wake.
    unsafe { wait_for_cancellation_wake_leases(control) };
    // Registry withdrawal closes new target leases before any mapping unmap.
    while unsafe { (*control).signal_target_leases.load(Ordering::Acquire) } != 0 {
        core::hint::spin_loop();
    }

    // The current allocator image owns this TLS descriptor. A clone failure
    // and scheduler-aborted child leave the field null because neither can
    // reach descriptor publication. Otherwise only `Ready`, observed after
    // clear-child-tid and list withdrawal, permits libc to release TLS and
    // then its control mapping. A terminal writer can retain source fields
    // through the descriptor, so PendingTerminal/Retained deliberately leave
    // the withdrawn mappings intact for that terminal owner instead of
    // creating a dangling foreign TLS pointer.
    #[cfg(feature = "native-mimalloc-shadow")]
    if let Some(descriptor) = NonNull::new(unsafe {
        (*control).native_allocator_descriptor.load(Ordering::Acquire)
    }) {
        match unsafe { native_allocator_descriptor_retirement(descriptor) } {
            NativeAllocatorDescriptorRetirement::Ready => {}
            NativeAllocatorDescriptorRetirement::PendingTerminal
            | NativeAllocatorDescriptorRetirement::Retained => return Err(EBUSY),
        }
    }

    // SAFETY: the caller proves the record remains mapped for this first read.
    let tls_block = unsafe { (*control).tls_block };
    if unsafe { (*control).tls_released.load(Ordering::Acquire) } == 0 {
        // The caller's zero child-TID observation and prior registry
        // withdrawal prove that neither the worker nor pthread_exit's scan can
        // retain the private Static Initial TLS v1 mapping.
        let _ = unsafe { static_tls::release_thread(tls_block) };
        unsafe { (*control).tls_released.store(1, Ordering::Release) };
    }
    let stack_mapping = unsafe { (*control).stack_mapping };
    let stack_mapping_size = unsafe { (*control).stack_mapping_size };
    let control_mapping = unsafe { (*control).control_mapping };
    // An owned stack's mapping also holds this control page and the worker's
    // initial TLS block (see allocate_selected_worker_stack); the whole
    // guard/stack/TLS/control span is released last as one unit.
    let control_in_stack = !stack_mapping.is_null()
        && control_mapping == stack_mapping.wrapping_add(stack_mapping_size - CONTROL_REGION_SIZE);
    if unsafe { (*control).stack_released.load(Ordering::Acquire) } == 0 {
        // A caller stack remains caller-owned even after the worker has
        // stopped. Private stacks are unmapped only after the same clear-tid
        // and registry-withdrawal proof that released the TLS block above.
        if !stack_mapping.is_null() && !control_in_stack {
            let _ = unsafe { unmap_worker(stack_mapping, stack_mapping_size) };
        }
        unsafe { (*control).stack_released.store(1, Ordering::Release) };
    }
    #[cfg(any(
        feature = "native-mimalloc-shadow-test-audit",
        all(feature = "native-mimalloc-shadow", feature = "x86-owned-allocator-lifecycle-test-audit"),
    ))]
    let reclaimed_native_descriptor = unsafe {
        !(*control)
            .native_allocator_descriptor
            .load(Ordering::Acquire)
            .is_null()
    };
    let _ = if control_in_stack {
        unsafe { unmap_worker(stack_mapping, stack_mapping_size) }
    } else {
        unsafe { unmap_worker(control_mapping, CONTROL_REGION_SIZE) }
    };
    #[cfg(any(
        feature = "native-mimalloc-shadow-test-audit",
        all(feature = "native-mimalloc-shadow", feature = "x86-owned-allocator-lifecycle-test-audit"),
    ))]
    if reclaimed_native_descriptor {
        NATIVE_MIMALLOC_RECLAIMED_WORKER_DESCRIPTOR_COUNT.fetch_add(1, Ordering::Release);
    }
    Ok(())
}

/// Reap every detached selected worker whose kernel lifetime has ended.
///
/// This deliberately runs only at later selected lifecycle boundaries. It
/// gives `pthread_detach`/`thrd_detach` their prompt ownership transition
/// without asking an exiting worker to unmap the stack and TLS mapping it is
/// still using.
fn reap_finished_detached_selected_workers() {
    while let Some(control) = claim_finished_detached_selected_worker() {
        // SAFETY: the claim withdrew this zero-child-TID control record under
        // the registry lock, so no selected worker can retain it now.
        let _ = unsafe { reclaim_withdrawn_selected_worker(control) };
    }
}

/// Resolve the current admitted selected worker's private control record.
///
/// As musl's `__pthread_self()`, the `%fs:0` thread pointer selects the
/// caller: no gettid is issued, so TSD, robust-mutex and cancellation paths
/// stay syscall-free. The worker must have published its TID and still be
/// live (its kernel child-TID word equals it). A raw task that copies a
/// worker's owned TLS base is indistinguishable from that worker, exactly as
/// under musl, and may use only the async-signal-safe subset. A positive
/// child-TID prevents join or detached reaping from withdrawing this current
/// mapping before it exits.
#[inline(always)]
fn current_selected_worker_control() -> Option<*mut ThreadControl> {
    #[cfg(crabc_x86_owned_runtime)]
    {
        if static_tls::is_initial_thread_pointer(pthread_identity::current_thread_pointer()) {
            return None;
        }
        let cancellation = pthread_identity::current_selected_cancellation_state();
        if cancellation.is_null() {
            return None;
        }
        // SAFETY: an owned worker's FS+32 word is null or names the
        // cancellation state inside its own control, which stays mapped until
        // the task exits.
        let control = unsafe {
            cancellation.cast::<u8>().sub(core::mem::offset_of!(ThreadControl, cancellation))
                as *mut ThreadControl
        };
        // SAFETY: as above.
        return unsafe { selected_worker_is_live(control) }.then_some(control);
    }
    #[cfg(not(crabc_x86_owned_runtime))]
    {
        let thread_pointer = pthread_identity::current_thread_pointer() as usize;
        if thread_pointer == 0 {
            return None;
        }
        lock_selected_worker_registry();
        let current = current_selected_worker_control_locked(thread_pointer);
        unlock_selected_worker_registry();
        current
    }
}

/// Whether a worker has published its Linux TID and still runs.
///
/// # Safety
///
/// The control is mapped for the call.
unsafe fn selected_worker_is_live(control: *mut ThreadControl) -> bool {
    unsafe {
        let worker_tid = (*control).worker_tid.load(Ordering::Acquire);
        worker_tid > 0 && (*control).child_tid.load(Ordering::Acquire) == worker_tid
    }
}

/// Resolve one current selected control while the caller owns the registry.
///
/// Keeping the `%fs:0`/published-TID/live-child-TID proof in this helper lets
/// a condition waiter withdraw its published barrier in the same critical
/// section as a canceller's target lookup and wake-lease increment.
fn current_selected_worker_control_locked(thread_pointer: usize) -> Option<*mut ThreadControl> {
    selected_worker_by_thread_pointer_locked(thread_pointer).filter(|control| {
        // SAFETY: lock-protected membership makes this identity observation
        // valid; the positive child-TID retains the current mapping after the
        // lock is released.
        unsafe { selected_worker_is_live(*control) }
    })
}

/// Whether the current task is one selected worker that may enter fork.
///
/// This preserves the normal `%fs:0`/Linux-TID/live-child-TID identity check;
/// it is not a general thread admission query. The fork coordinator rechecks
/// and locks the list before raw fork, then uses its separate post-fork helper
/// because Linux assigns the child caller a new TID.
pub(super) fn is_current_selected_worker() -> bool {
    current_selected_worker_control().is_some()
}

/// Return the current selected pthread worker's embedded cancellation state.
pub(super) fn current_selected_pthread_worker_cancellation(
) -> Option<*const pthread_cancel::SelectedWorkerCancellation> {
    let control = current_selected_worker_control()?;
    // SAFETY: current-worker resolution keeps the control mapping live until
    // this task exits; C11 controls are intentionally not cancellation-aware.
    matches!(unsafe { (*control).start }, SelectedWorkerStart::Pthread(_))
        .then(|| unsafe { core::ptr::addr_of!((*control).cancellation) })
}

/// Return the current selected pthread worker's durable condition waiter.
///
/// The pointer is private to the condition cancellation transaction. Current
/// identity validation keeps this control mapping live until the worker exits;
/// the registry keeps it mapped after that exit until join/detach reclamation.
/// C11 workers intentionally return no waiter because their C11 condition
/// path is not a pthread cancellation point.
pub(super) fn current_selected_pthread_condition_waiter(
) -> Option<*const pthread_cond::SelectedPthreadConditionWaiter> {
    let control = current_selected_worker_control()?;
    matches!(unsafe { (*control).start }, SelectedWorkerStart::Pthread(_))
        .then(|| unsafe { core::ptr::addr_of!((*control).condition_waiter) })
}

/// Withdraw and drain the current selected pthread condition waiter's wake
/// leases before its control-mapped storage can be initialized for another
/// wait.
///
/// `pthread_cancel` takes the same registry lock around its active-barrier
/// load and lease increment. Once this function clears publication under that
/// lock, no new stale-barrier lease can begin; only then is it safe to wait
/// outside the lock for all earlier cancellers to finish their CAS/wake.
pub(super) fn withdraw_current_selected_pthread_condition_waiter(barrier: *mut c_int) {
    let thread_pointer = pthread_identity::current_thread_pointer() as usize;
    if thread_pointer == 0 {
        return;
    }

    lock_selected_worker_registry();
    let control = current_selected_worker_control_locked(thread_pointer).filter(|control| {
        // SAFETY: the registry lock keeps this matching control mapped for
        // its start-mode observation and atomic active-barrier withdrawal.
        unsafe { matches!((**control).start, SelectedWorkerStart::Pthread(_)) }
    });
    let withdrew = control
        .map(|control| {
            // SAFETY: the control remains linked and mapped under the held
            // registry lock. This is serialized with every cancellation
            // target lookup, active-barrier load, and lease increment.
            unsafe {
                pthread_cancel::withdraw_selected_pthread_condition_waiter(
                    &(*control).cancellation,
                    barrier,
                )
            }
        })
        .unwrap_or(false);
    unlock_selected_worker_registry();

    if let Some(control) = control {
        // SAFETY: withdrawal closed new leases before the lock release; every
        // earlier lease retains this control mapping until its wake completes.
        // Draining outside the registry lock lets those cancellers complete
        // their post-lock syscall/decrement without lock inversion.
        unsafe { wait_for_cancellation_wake_leases(control) };
        let _ = withdrew;
        debug_assert!(withdrew, "current selected condition waiter lost its active barrier");
    }
}

/// Return the current selected worker's bounded TSD table.
///
/// The selected TSD leaf may use this pointer only during the active current
/// worker call. Its caller never owns or exposes the opaque `ThreadControl`.
pub(super) fn current_selected_worker_tsd_values(
) -> Option<*const pthread_tsd::SelectedTsdValues> {
    let control = current_selected_worker_control()?;
    // SAFETY: the registry lookup pins the current worker through task exit.
    Some(unsafe { core::ptr::addr_of!((*control).tsd).cast::<pthread_tsd::SelectedTsdValues>() })
}

/// # Safety
/// The caller must use an owned worker TLS block.
pub(super) unsafe fn current_owned_worker_tsd_values(
) -> Option<*const pthread_tsd::SelectedTsdValues> {
    let cancellation = pthread_identity::current_selected_cancellation_state();
    if cancellation.is_null() {
        return None;
    }
    // SAFETY: the current owned worker publishes its embedded cancellation
    // state before callbacks and retains its control until the task exits.
    let control = unsafe {
        cancellation.cast::<u8>().sub(core::mem::offset_of!(ThreadControl, cancellation))
            as *const ThreadControl
    };
    // SAFETY: the current worker pins its own control mapping until task exit.
    Some(unsafe { core::ptr::addr_of!((*control).tsd).cast::<pthread_tsd::SelectedTsdValues>() })
}

/// Return the current selected worker's task-local robust-list record.
///
/// The caller may use the raw record only during the current task's robust
/// mutex transition. The same `%fs:0`, Linux-TID, and positive child-TID
/// proof that guards selected TSD state prevents a copied worker TLS base
/// from gaining a list pointer after task-ID reuse.
pub(super) fn current_selected_worker_robust_list(
) -> Option<*mut pthread_mutex::SelectedRobustList> {
    let control = current_selected_worker_control()?;
    // SAFETY: current-worker identity retains this control mapping until the
    // task exits; robust mutex operations retain no pointer after their
    // immediate link/unlink/owner-death transition.
    Some(unsafe { core::ptr::addr_of_mut!((*control).robust_list) })
}

/// Return a Linux task ID only for the bootstrapped selected initial task or
/// a fully validated selected worker.
///
/// The robust-mutex owner word carries this exact TID. Foreign tasks do not
/// receive it merely by calling a public mutex entry, which keeps their
/// caller-owned list links outside this selected lifecycle.
pub(super) fn current_selected_runtime_thread_id() -> Option<c_int> {
    if static_tls::is_initial_thread_pointer(pthread_identity::current_thread_pointer()) {
        // Owned startup and every process-child adoption record the initial
        // task's TID (musl's `self->tid`); the bare roster asks the kernel.
        #[cfg(crabc_x86_owned_runtime)]
        {
            let tid = INITIAL_SIGNAL_TARGET_TID.load(Ordering::Acquire);
            if tid > 0 {
                return Some(tid);
            }
        }
        return current_linux_thread_id();
    }
    // SAFETY: current-worker resolution keeps the control mapped and proved
    // its published TID positive.
    current_selected_worker_control().map(|control| unsafe { (*control).worker_tid.load(Ordering::Acquire) })
}

/// Clear one key in every still-registry-published selected worker.
///
/// The TSD leaf calls this while holding its private metadata lock. This
/// helper then takes the selected-worker registry lock, preserving the one
/// TSD -> registry lock order. It invokes no user code and never retains a
/// control pointer beyond the scan.
pub(super) fn clear_selected_worker_tsd_key(key: usize) {
    lock_selected_worker_registry();
    let mut control = SELECTED_WORKER_REGISTRY_HEAD.load(Ordering::Acquire) as *mut ThreadControl;
    while !control.is_null() {
        // SAFETY: a linked control stays mapped under this lock. The TSD
        // metadata lock excludes a concurrent selected set/get for this key.
        unsafe { (*control).tsd.assume_init_mut().clear_key(key) };
        control = unsafe { (*control).registry_next };
    }
    unlock_selected_worker_registry();
}

/// Publish one result only for one already-validated selected worker.
///
/// A C11 worker may exit only through thrd_exit, and a pthread worker only
/// through pthread_exit. Do not let an accidental cross-mode API call make
/// thrd_join decode a raw pointer (or pthread_join publish a sign-extended C11
/// result) as if it had the selected public representation.
unsafe fn publish_selected_worker_result(
    control: *mut ThreadControl,
    result: SelectedWorkerResult,
) {
    // SAFETY: current-worker resolution or worker_entry proves this control
    // mapping remains live until the current task invokes SYS_exit.
    let expected_kind = unsafe { (*control).start.result_kind() };
    let published = if result.kind() == expected_kind {
        result
    } else {
        SelectedWorkerResult::Invalid
    };
    unsafe { publish_worker_result(control, published) };
}

/// One selected worker's stack handoff and owned-map reclamation record.
///
/// The bounds' `top` is passed to clone. `mapping`/`mapping_size`
/// are null/zero for a caller-owned stack and otherwise retain the exact
/// private guard-plus-stack map that a later join or reaper must release.
/// That mapping also holds the initial TLS block and the control page, as
/// musl's thread stack mapping holds its TLS/pthread record.
#[derive(Clone, Copy)]
struct SelectedWorkerStack {
    bounds: SelectedThreadStackBounds,
    mapping: *mut u8,
    mapping_size: usize,
    // Reserved span above the usable stack where the TLS owner materializes
    // this worker's Variant-II block; null for a caller-owned stack.
    tls_region: *mut u8,
    tls_size: usize,
    // For an owned stack, the control page directly above the TLS span in
    // the same mapping (null for a caller stack, which needs its own).
    control: *mut u8,
}

pub(super) fn worker_page_size() -> Option<usize> {
    #[cfg(target_arch = "x86_64")]
    let page_size = MIN_PAGE_SIZE;
    #[cfg(target_arch = "aarch64")]
    let page_size = super::auxv_observation::initial_page_size()?;
    (page_size >= MIN_PAGE_SIZE && page_size.is_power_of_two() && page_size <= isize::MAX as usize / 2)
        .then_some(page_size)
}

/// Map one private range without translating `errno`.
unsafe fn map_private_range(length: usize, protection: i64) -> *mut u8 {
    // SAFETY: this fixed anonymous mapping has no caller pointers. The raw
    // syscall result stays private so pthread_create can return a positive
    // error without mutating the creator's C errno slot.
    let result = unsafe {
        raw_syscall::syscall6(
            raw_syscall::SYS_MMAP,
            0,
            length as i64,
            protection,
            MAP_PRIVATE_ANONYMOUS,
            -1,
            0,
        )
    };
    if is_linux_error(result) || result == 0 {
        core::ptr::null_mut()
    } else {
        result as usize as *mut u8
    }
}

/// Materialize a selected private guarded stack or admit one caller stack.
///
/// This preserves musl's creation choices relevant to an initialized attr
/// record: a caller stack receives no private guard/map ownership; an owned
/// stack rounds both its requested stack and its guard to the Linux page
/// boundary before only the stack portion becomes read/write, and reserves the
/// page-rounded initial-TLS span plus the control page above it in that same
/// mapping. A caller stack keeps its separate exact TLS block.
unsafe fn allocate_selected_worker_stack(
    attributes: super::pthread_attr::SelectedWorkerAttributes,
    tls_size: usize,
    page_size: usize,
) -> Option<SelectedWorkerStack> {
    if let Some(requested_top) = attributes.caller_stack_top {
        let stack_base = requested_top.checked_sub(attributes.stack_size)?;
        let stack_top = requested_top & !0xf;
        let stack_size = stack_top.checked_sub(stack_base)?;
        if stack_top == 0 || stack_size == 0 {
            return None;
        }
        return Some(SelectedWorkerStack {
            bounds: SelectedThreadStackBounds { top: stack_top, size: stack_size, guard_size: 0 },
            mapping: core::ptr::null_mut(),
            mapping_size: 0,
            tls_region: core::ptr::null_mut(),
            tls_size: 0,
            control: core::ptr::null_mut(),
        });
    }
    let geometry = super::worker_stack_geometry::WorkerStackGeometry::new(
        page_size, attributes.guard_size, attributes.stack_size, tls_size, CONTROL_REGION_SIZE,
    )?;
    let guard_size = geometry.guard_size;
    let stack_size = geometry.stack_size;
    let tls_size = geometry.tls_size;
    // Like musl's one guard/stack/TLS/pthread mapping, the TLS block and the
    // control page sit directly above the usable stack in the same mapping:
    // one mmap and one mprotect per owned stack instead of separate private
    // mappings. The usable bounds below still end at the stack top.
    let mapping_size = geometry.mapping_size;
    // SAFETY: this lifecycle owns the newly mapped anonymous range until a
    // failed create or later join/reaper releases it.
    let mapping = unsafe { map_private_range(mapping_size, PROT_NONE) };
    if mapping.is_null() {
        return None;
    }
    // SAFETY: the upper portion belongs to the private map just made above;
    // the lower rounded guard remains PROT_NONE for the worker lifetime.
    let protection_result = unsafe {
        raw_syscall::syscall3(
            raw_syscall::SYS_MPROTECT,
            mapping.add(guard_size) as usize as i64,
            (stack_size + tls_size + CONTROL_REGION_SIZE) as i64,
            PROT_READ_WRITE,
        )
    };
    if is_linux_error(protection_result) {
        let _ = unsafe { unmap_worker(mapping, mapping_size) };
        return None;
    }
    // `mapping_size` has already checked the sum, so the stack top is one
    // byte past the owned writable stack, the TLS span starts there, and the
    // control page starts one TLS reservation above it. The clone assembly
    // realigns the top before reserving its one callback argument word.
    let stack_top = unsafe { mapping.add(guard_size + stack_size) };
    Some(SelectedWorkerStack {
        bounds: SelectedThreadStackBounds { top: stack_top as usize, size: stack_size, guard_size },
        mapping,
        mapping_size,
        tls_region: stack_top,
        tls_size,
        control: unsafe { stack_top.add(tls_size) },
    })
}

/// Release one completed worker mapping without translating `errno`.
#[inline(always)]
unsafe fn unmap_worker(mapping: *mut u8, mapping_size: usize) -> i64 {
    // SAFETY: the caller proves that no child can still access this exact
    // range, through a zero child TID after CLONE_CHILD_CLEARTID.
    let result: i64;
    // SAFETY: this is the direct Linux x86-64 munmap register contract. Keep
    // it at the selected lifecycle release boundary so join/reaper auditing
    // cannot depend on cross-item inlining of the generic syscall wrapper.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") raw_syscall::SYS_MUNMAP => result,
            in("rdi") mapping as usize as i64,
            in("rsi") mapping_size as i64,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: the caller supplies the exact no-longer-used mapping.
    unsafe { result = raw_syscall::syscall2(raw_syscall::SYS_MUNMAP, mapping as usize as i64, mapping_size as i64) };
    result
}

/// Publish one selected worker result before the child exits.
///
/// The release makes the callback's writes and result visible to the joiner's
/// acquire of `finished`; Linux's clear-child-tid write remains solely the
/// lifetime/reclamation notification.
unsafe fn publish_worker_result(control: *mut ThreadControl, result: SelectedWorkerResult) {
    // SAFETY: the selected worker is the sole result publisher, and its mapping
    // remains live until pthread_join observes the clear-child-tid transition.
    unsafe {
        (*control).result.store(result.encode(), Ordering::Relaxed);
        (*control)
            .result_kind
            .store(result.kind().encode(), Ordering::Relaxed);
        (*control).finished.store(1, Ordering::Release);
    }
}

/// End precisely the current Linux task after a selected worker publication.
///
/// Keep this x86 syscall at the selected lifecycle boundary rather than
/// depending on cross-item code generation to inline the generic raw-syscall
/// helper. A worker must leave no reachable continuation after it has exposed
/// its result and cleanup/TSD teardown, and the direct instruction preserves
/// that auditable `pthread_exit`/`thrd_exit` boundary in both installed modes.
#[inline(always)]
unsafe fn exit_selected_linux_task() -> ! {
    // SAFETY: SYS_exit terminates exactly the calling Linux task and cannot
    // return. The selected lifecycle requires this only after the result
    // publication described by its caller.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rax") raw_syscall::SYS_EXIT,
            in("rdi") 0_i64,
            options(noreturn, nostack),
        )
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: exit terminates the current task without returning.
    unsafe { raw_syscall::syscall_noreturn1(raw_syscall::SYS_EXIT, 0) }
}

/// Attach the native allocator before a selected worker can run user code.
///
/// This release/wake publishes only the child result. The parent retains the
/// control and TLS mappings until it observes the result and, on rejection,
/// the kernel's clear-child-tid lifecycle confirms the child has stopped.
#[cfg(feature = "native-mimalloc-shadow")]
unsafe fn attach_selected_worker_native_mimalloc(control: *mut ThreadControl) -> bool {
    // The control was linked before clone, and `worker_entry` acquired the
    // creator's complete initialization publication before this child can
    // store its actual allocator-TLS descriptor. Publishing under the same
    // lock used by the pinned visitor excludes a terminal scan's null record
    // from racing this store. Registration stays outside the lock: it is the
    // final no-source-entry boundary, so a just-closed terminal epoch rejects
    // this child before allocator attachment or any user callback starts.
    let descriptor = current_native_allocator_thread_descriptor();
    lock_selected_worker_registry();
    unsafe {
        (*control)
            .native_allocator_descriptor
            .store(descriptor.as_ptr(), Ordering::Release);
    }
    unlock_selected_worker_registry();
    let result = if unsafe { register_current_native_allocator_worker_descriptor(descriptor) } {
        super::native_mimalloc_lifecycle::attach_selected_worker()
    } else {
        super::native_mimalloc_lifecycle::SelectedWorkerNativeAttach::Rejected
    };
    let state = match result {
        super::native_mimalloc_lifecycle::SelectedWorkerNativeAttach::Attached => {
            NATIVE_MIMALLOC_ATTACH_ATTACHED
        }
        super::native_mimalloc_lifecycle::SelectedWorkerNativeAttach::Rejected => {
            NATIVE_MIMALLOC_ATTACH_REJECTED
        }
        super::native_mimalloc_lifecycle::SelectedWorkerNativeAttach::Fatal => {
            NATIVE_MIMALLOC_ATTACH_FATAL
        }
    };
    unsafe {
        (*control).native_mimalloc_attach.store(state, Ordering::Release);
        raw_syscall::syscall3(
            raw_syscall::SYS_FUTEX,
            core::ptr::addr_of!((*control).native_mimalloc_attach) as i64,
            129,
            1,
        );
    }
    match result {
        super::native_mimalloc_lifecycle::SelectedWorkerNativeAttach::Attached => true,
        super::native_mimalloc_lifecycle::SelectedWorkerNativeAttach::Rejected => false,
        super::native_mimalloc_lifecycle::SelectedWorkerNativeAttach::Fatal => {
            // The native runtime may retain an attachment/admission in this
            // compiler-TLS image. Do not return toward clone/TLS cleanup.
            super::immediate_termination::_Exit(134)
        }
    }
}

/// Wait for the child-side native attachment preceding callback admission.
///
/// The child is the sole writer of a terminal state. This is a narrow create
/// handoff, not allocator locking or a second pthread lifecycle registry.
#[cfg(feature = "native-mimalloc-shadow")]
unsafe fn selected_worker_native_mimalloc_attached(
    control: *mut ThreadControl,
) -> NativeMimallocAttachWait {
    loop {
        let observed = unsafe { (*control).native_mimalloc_attach.load(Ordering::Acquire) };
        match observed {
            NATIVE_MIMALLOC_ATTACH_ATTACHED => return NativeMimallocAttachWait::Attached,
            NATIVE_MIMALLOC_ATTACH_REJECTED => return NativeMimallocAttachWait::Rejected,
            NATIVE_MIMALLOC_ATTACH_FATAL => return NativeMimallocAttachWait::Fatal,
            NATIVE_MIMALLOC_ATTACH_PENDING => unsafe {
                raw_syscall::syscall6(
                    raw_syscall::SYS_FUTEX,
                    core::ptr::addr_of!((*control).native_mimalloc_attach) as i64,
                    128,
                    NATIVE_MIMALLOC_ATTACH_PENDING as i64,
                    0,
                    0,
                    0,
                );
            },
            _ => return NativeMimallocAttachWait::Fatal,
        }
    }
}

/// Commit a worker that ends before its callback to exit, under the
/// thread-list lock, so a later `__synccall` does not signal a task that is
/// about to vanish. Only the clone tail's `SYS_exit` follows the release.
///
/// Such a child may still run with every other signal blocked. It sets
/// exactly that mask, so `SIGSYNCCALL` is certainly deliverable: taking the
/// lock while that signal is blocked could deadlock against a rendezvous
/// that is waiting for it.
#[cfg(crabc_x86_owned_runtime)]
fn commit_unstarted_worker_exit(control: *mut ThreadControl) {
    let mask = !(1_u64 << (super::owned_synccall::SIGSYNCCALL - 1));
    unsafe {
        raw_syscall::syscall4(
            raw_syscall::SYS_RT_SIGPROCMASK,
            2, // SIG_SETMASK
            core::ptr::addr_of!(mask) as usize as i64,
            0,
            8,
        );
        super::owned_synccall::lock_thread_list();
        lock_selected_worker_registry();
        commit_selected_worker_exit_locked(control);
        unlock_selected_worker_registry();
        super::owned_synccall::unlock_thread_list();
    }
}

/// Run the one selected C callback, then publish its result before exit.
unsafe extern "C" fn worker_entry(opaque: *mut c_void) -> c_int {
    let control = opaque.cast::<ThreadControl>();
    // SAFETY: pthread_create performed the matching release after every
    // non-atomic record field was initialized and before this child exists.
    while unsafe { (*control).start_ready.load(Ordering::Acquire) } == 0 {
        core::hint::spin_loop();
    }
    // Musl pthread_create.c::start: 1 is parent setup pending, 2 means
    // child waiting, 0 admits the callback, and 3 aborts creation. Preserve
    // the compare-exchange/wake protocol so a preempted creator does not make
    // the child busy-wait. The existing child_tid supplies the kernel exit
    // acknowledgement instead of redirecting clear-child-tid into control.
    #[cfg(crabc_x86_owned_runtime)]
    unsafe {
        let state = &(*control).scheduler_control;
        if state.load(Ordering::Acquire) != 0 {
            if state.compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                while state.load(Ordering::Acquire) == 2 {
                    raw_syscall::syscall6(raw_syscall::SYS_FUTEX,
                        state as *const AtomicI32 as i64, 128, 2, 0, 0, 0);
                }
            }
            if state.load(Ordering::Acquire) != 0 {
                commit_unstarted_worker_exit(control);
                return 0;
            }
        }
    }
    // CLONE_PARENT_SETTID stored this task's TID in the shared child-TID word
    // before Linux first scheduled the child, so no gettid is needed.
    let parent_written = unsafe { (*control).child_tid.load(Ordering::Acquire) };
    let Some(worker_tid) = (parent_written > 0).then_some(parent_written).or_else(current_linux_thread_id) else {
        // This cannot occur for Linux 5.10 SYS_gettid, but completing the
        // admitted result handoff avoids leaving a joiner to spin forever if
        // a hostile syscall filter violates that kernel precondition.
        unsafe { publish_worker_result(control, SelectedWorkerResult::Invalid) };
        #[cfg(crabc_x86_owned_runtime)]
        commit_unstarted_worker_exit(control);
        return 0;
    };
    // SAFETY: this child owns initialization before it calls user code; the
    // selected pthread_exit path acquires the release below before it uses
    // this identity to validate the callback's current task.
    unsafe { (*control).worker_tid.store(worker_tid, Ordering::Release) };
    // SAFETY: this selected worker's fully initialized cancellation state is
    // embedded in the control mapping. It remains mapped through task exit
    // until join/detached reclamation, and the x86 TLS owner supplied the
    // aligned FS+32 opaque cache before this callback can receive SIGCANCEL.
    unsafe {
        pthread_identity::publish_current_selected_cancellation_state(
            core::ptr::addr_of!((*control).cancellation),
        )
    };
    #[cfg(feature = "native-mimalloc-shadow")]
    if !unsafe { attach_selected_worker_native_mimalloc(control) } {
        // The parent observes this terminal rejection before it exposes the
        // pthread handle. No callback, user cleanup, or TSD destructor can
        // exist on this path, so the clone tail may end the child directly.
        #[cfg(crabc_x86_owned_runtime)]
        commit_unstarted_worker_exit(control);
        return 0;
    }
    // Musl pthread_create.c::start clears SIGCANCEL (33, not SIGTIMER
    // 32) in the inherited mask; start_c11 instead retains the blocked
    // application mask. Publish FS+32 first: restoring can deliver signals
    // immediately, before the callback.
    #[cfg(crabc_x86_owned_runtime)]
    let startup_mask = unsafe { (*control).startup_signal_mask };
    #[cfg(not(crabc_x86_owned_runtime))]
    let startup_mask: Option<u64> = None;
    let startup_mask_word = startup_mask.unwrap_or(1_u64 << 32);
    let _ = unsafe {
        raw_syscall::syscall4(
            raw_syscall::SYS_RT_SIGPROCMASK,
            if startup_mask.is_some() { 2 } else { 1 }, // SETMASK or UNBLOCK
            core::ptr::addr_of!(startup_mask_word) as usize as i64,
            0,
            8,
        )
    };
    // SAFETY: pthread_create initialized this private record before clone;
    // the child owns the callback invocation and parent only reads result
    // after `finished` is published and the child has exited.
    let result = unsafe { (*control).start.invoke((*control).argument) };
    #[cfg(not(crabc_x86_dynamic_runtime))]
    if current_is_selected_initial_thread() {
        // This callback called fork and became the static child main task.
        // Its inherited worker control was intentionally unlinked in the
        // child, so a normal trampoline return must become the child main
        // task's pthread_exit transition. That path retains any worker the
        // child created after fork; directly calling ordinary exit here would
        // terminate it before its final-task/atexit transition.
        unsafe { exit_selected_worker(result) }
    }
    // SAFETY: this current worker owns its control/TSD mapping until the
    // assembly tail calls SYS_exit. Destructors must finish before its result
    // becomes join-observable.
    #[cfg(feature = "native-mimalloc-shadow")]
    let native_finish;
    unsafe {
        // A normal callback return commits this task to retirement too. Disable
        // its selected cancellation state before any later exit transition;
        // the helper leaves C11 state untouched.
        pthread_cancel::disable_current_selected_pthread_cancellation_for_exit();
        pthread_tsd::run_selected_worker_tsd_destructors(core::ptr::addr_of!((*control).tsd).cast::<pthread_tsd::SelectedTsdValues>());
        #[cfg(feature = "owned-bitmap-allocator")]
        crabc_allocator::abi::thread_exit();
        #[cfg(feature = "native-mimalloc-shadow")]
        {
            native_finish =
                super::native_mimalloc_lifecycle::finish_selected_worker_after_user_destructors();
        }
        pthread_mutex::mark_current_selected_robust_mutexes_owner_dead();
        publish_selected_worker_result(control, result);
    }
    {
        let mut saved_signal_mask = 0_u64;
        // SAFETY: this is musl's application-signal exclusion around the
        // locked final-task decision. Earlier cleanup/TSD/result work is
        // already complete, and a non-final worker leaves with this mask
        // blocked through SYS_exit just as musl does.
        unsafe { super::signal_execution::block_application_signals(&mut saved_signal_mask) };
        if selected_worker_is_final_runtime_task(control) {
            // SAFETY: a final ordinary process exit must restore the caller's
            // prior application mask before it runs atexit callbacks.
            unsafe { super::signal_execution::restore_application_signals(&saved_signal_mask) };
            // SAFETY: the initial selected task already called pthread_exit
            // and this locked task-state transition is uniquely final.
            #[cfg(feature = "native-mimalloc-shadow")]
            if native_finish
                == super::native_mimalloc_lifecycle::SelectedWorkerNativeFinish::Finished
            {
                unsafe {
                    super::native_mimalloc_lifecycle::reinitialize_selected_final_worker_for_ordinary_exit()
                }
            };
            unsafe { exit_selected_final_runtime_task() }
        }
    }
    #[cfg(feature = "native-mimalloc-shadow")]
    if native_finish
        == super::native_mimalloc_lifecycle::SelectedWorkerNativeFinish::ProcessDoneFinalTaskDecisionPending
    {
        // SAFETY: libc's locked task decision just proved this worker is not
        // final. Only now may its Rust wrapper leave before ELF TLS release;
        // the source TLD/Theap/PageMap image remains retained after process
        // shutdown disabled the automatic pthread destructor.
        unsafe {
            super::native_mimalloc_lifecycle::retain_selected_nonfinal_worker_after_process_done()
        };
    }
    // Normal callback return retires loader diagnostics just like explicit
    // pthread_exit. This only transfers the buffer to the loader's atomic
    // retired list; it allocates and frees nothing after native owner finish.
    // The final task exited above, retaining its diagnostic for exit callbacks.
    unsafe { release_dlerror_buffer() };
    unsafe { retire_selected_worker_signal_target(control) };
    // SAFETY: a non-final worker has completed its selected state users and
    // returns only to the private clone tail that ends this Linux task.
    // Mark explicit FILE locks before retiring their FS+32 list owner.
    #[cfg(crabc_x86_owned_runtime)]
    unsafe { pthread_cancel::orphan_current_stdio_locks() };
    unsafe { pthread_identity::clear_current_selected_cancellation_state() };
    // The private clone tail issues SYS_exit directly after this return.
    release_thread_list_for_task_exit();
    0
}

/// Create one selected x86 pthread worker with Static Initial TLS v1.
///
/// `thread` must designate writable `pthread_t` storage; `start` must be a
/// valid pthread callback and `argument` must remain valid until that function
/// stops reading it. Null `attributes` selects the current default stack/guard
/// sizes (initially 128 KiB/8 KiB). An initialized record may select a guarded
/// private stack, a caller-owned stack, or detached-at-create. Owned explicit
/// scheduling completes before callback admission; setup failure reclaims the
/// child before returning its scheduler error. Frozen private builds retain
/// `ENOTSUP` for explicit scheduling. The C11 sibling calls
/// [`create_selected_worker`] with its own typed callback mode instead of
/// reaching this C ABI through an incompatible cast.
///
/// # Safety
///
/// This C ABI boundary cannot validate the output pointer, callback code, or
/// callback argument lifetime. A callback must return normally or call the
/// selected-worker pthread_exit path; other thread-exit behavior remains
/// outside this bounded lifecycle.
#[export_name = "__pthread_create"]
pub unsafe extern "C" fn pthread_create(
    thread: *mut *mut c_void,
    attributes: *const c_void,
    start: Option<PthreadStartRoutine>,
    argument: *mut c_void,
) -> c_int {
    // Preserve the existing invalid-input precedence: a missing output slot
    // or callback is EINVAL even when the caller also supplies an invalid or
    // unsupported attribute record.
    if thread.is_null() || start.is_none() {
        return EINVAL;
    }
    // The allocator's automatic process initialization must run on the process
    // main thread. A worker that wins the first allocation would otherwise be
    // recorded as the main thread and free the static main theap when it
    // exits. Claim the one-shot here, before the first worker can allocate.
    #[cfg(all(
        crabc_owned_mimalloc_lifecycle,
        not(feature = "native-mimalloc-shadow"),
    ))]
    if current_is_selected_initial_thread() {
        // SAFETY: the initial thread runs before any selected worker exists;
        // the lifecycle owner serializes the complete upstream sequence.
        unsafe { super::allocator_mimalloc_lifecycle::initialize() };
    }
    let attributes = if attributes.is_null() {
        super::pthread_attr::selected_worker_default_attributes()
    } else {
        // SAFETY: pthread_create's C boundary requires an initialized,
        // readable pthread_attr_t whenever the pointer is non-null. The attr
        // owner keeps its exact public-layout decode separate from this clone
        // lifecycle owner.
        unsafe { super::pthread_attr::selected_worker_attributes(attributes) }
    };
    #[cfg(not(crabc_x86_owned_runtime))]
    if attributes.scheduler_requested {
        return ENOTSUP;
    }
    let start = match start {
        Some(start) => start,
        None => return EINVAL,
    };
    // SAFETY: the public C boundary validated only the nullable callback; the
    // common selected-worker seam retains the output-pointer and lifetime
    // obligations documented above.
    unsafe {
        create_selected_worker_with_attributes(
            thread,
            SelectedWorkerStart::Pthread(start),
            argument,
            attributes,
        )
    }
}

/// Create one selected default-attribute worker for the pthread or C11 leaf.
///
/// This is the one private allocator/clone path shared by the two typed C ABI
/// boundaries.  Its `SelectedWorkerStart` enum preserves the callback ABI
/// through the child trampoline: `Pthread` has a pointer result and `C11` has
/// a signed `int` result.  It returns a POSIX pthread-style positive errno
/// only so each public boundary can apply its own documented status mapping;
/// it never changes the creator's `errno`.
///
/// # Safety
///
/// `thread` must designate writable opaque-handle storage. The typed callback
/// and its argument must remain valid until the callback stops using them. The
/// caller must execute after the private Static Initial TLS v1 bootstrap has
/// retained the final executable template. Each live worker owns one mapped
/// control-list node; no artifact-only numeric worker ceiling remains. This
/// is not a general pthread or C11 creation primitive.
pub(super) unsafe fn create_selected_worker(
    thread: *mut *mut c_void,
    start: SelectedWorkerStart,
    argument: *mut c_void,
) -> c_int {
    // C11 has no public pthread_attr_t input. Use the same musl-shaped owned
    // default stack/guard policy as a null pthread attribute pointer.
    let attributes = super::pthread_attr::selected_worker_default_attributes();
    unsafe { create_selected_worker_with_attributes(thread, start, argument, attributes) }
}

/// Create one selected worker after its public attribute record was decoded.
///
/// The caller must retain the ordinary selected-worker output/callback
/// obligations and pass a decoded initialized attribute record. Owned explicit
/// scheduling uses musl's child-control handshake. This helper keeps stack ownership and
/// detached-at-create state in the same registry transaction as TLS/control
/// allocation and clone publication.
unsafe fn create_selected_worker_with_attributes(
    thread: *mut *mut c_void,
    start: SelectedWorkerStart,
    argument: *mut c_void,
    attributes: super::pthread_attr::SelectedWorkerAttributes,
) -> c_int {
    if thread.is_null() {
        return EINVAL;
    }
    #[cfg(not(crabc_x86_owned_runtime))]
    if attributes.scheduler_requested {
        return ENOTSUP;
    }
    if !static_tls::is_ready() {
        return ENOTSUP;
    }
    // Musl first unblocks SIGPT_SET (SIGCANCEL 33 and SIGSYNCCALL 34,
    // excluding SIGTIMER 32), then initializes membarrier before threading.
    #[cfg(crabc_x86_owned_runtime)]
    if PROCESS_BECAME_THREADED.swap(1, Ordering::Relaxed) == 0 {
        let internal_thread_signals = 3_u64 << 32;
        // SAFETY: the kernel reads exactly eight initialized bytes from this live stack value.
        let _ = unsafe {
            raw_syscall::syscall4(
                raw_syscall::SYS_RT_SIGPROCMASK,
                1,
                core::ptr::addr_of!(internal_thread_signals) as usize as i64,
                0,
                8,
            )
        };
        super::membarrier::register_private_expedited();
    }
    // A detached child cannot release its active stack/TLS mappings itself.
    // Reap only here at a later lifecycle boundary, after the kernel's
    // clear-child-tid write proves any selected detached child has stopped
    // using them. Each remaining live control carries its own list node.
    reap_finished_detached_selected_workers();
    // Musl includes `libc.tls_size` in the one stack mapping it maps for a
    // default-attribute thread. Query this process's immutable initial
    // population once, round it to the page boundary, and reserve that exact
    // span above the usable stack so the TLS owner writes only inside the
    // worker's own mapping. An application-provided stack cannot be extended;
    // those workers keep their separate TLS block, as musl does for a stack
    // whose remaining space cannot hold TLS.
    let owned_stack = attributes.caller_stack_top.is_none();
    let Some(page_size) = worker_page_size() else {
        return EAGAIN;
    };
    let tls_size = if owned_stack {
        let Some(requested) = static_tls::worker_allocation_size() else {
            return EAGAIN;
        };
        requested
    } else {
        0
    };
    let worker_stack = match unsafe { allocate_selected_worker_stack(attributes, tls_size, page_size) } {
        Some(stack) => stack,
        None => return EAGAIN,
    };
    let tls_block = if owned_stack {
        match unsafe { static_tls::allocate_thread_in(worker_stack.tls_region, worker_stack.tls_size) } {
            Some(block) => block,
            None => {
                let _ = unsafe { unmap_worker(worker_stack.mapping, worker_stack.mapping_size) };
                return EAGAIN;
            }
        }
    } else {
        match unsafe { static_tls::allocate_thread() } {
            Some(block) => block,
            // The retained template stays immutable after `is_ready`; a later
            // failure therefore means allocation pressure, not an unselected
            // TLS fallback or an attempt to derive an errno-only image.
            None => return EAGAIN,
        }
    };
    // An owned stack carries its control page; a caller stack needs one.
    let control_mapping = if worker_stack.control.is_null() {
        let mapping = unsafe { map_private_range(CONTROL_REGION_SIZE, PROT_READ_WRITE) };
        if mapping.is_null() {
            let _ = unsafe { static_tls::release_thread(tls_block) };
            return EAGAIN;
        }
        mapping
    } else {
        worker_stack.control
    };

    let control = control_mapping.cast::<ThreadControl>();

    // SAFETY: the control is one private page-aligned zeroed page, either its
    // own mapping or the fresh top page of the owned stack mapping; a caller
    // stack is caller-owned as documented by pthread_attr_setstack. Static Initial TLS v1 already
    // copied the final executable's exact initialized and TBSS TLS image and
    // wrote its minimal Variant-II self word before this record becomes
    // visible.
    unsafe {
        core::ptr::write(
            control,
            ThreadControl {
                child_tid: AtomicI32::new(0),
                start_ready: AtomicU8::new(0),
                #[cfg(feature = "native-mimalloc-shadow")]
                native_mimalloc_attach: AtomicI32::new(NATIVE_MIMALLOC_ATTACH_PENDING),
                #[cfg(feature = "native-mimalloc-shadow")]
                native_allocator_descriptor: AtomicPtr::new(core::ptr::null_mut()),
                #[cfg(crabc_x86_owned_runtime)]
                startup_signal_mask: None,
                #[cfg(crabc_x86_owned_runtime)]
                scheduler_control: AtomicI32::new(if attributes.scheduler_requested { 1 } else { 0 }),
                creator_handoff_pending: AtomicU8::new(1),
                cancellation_wake_leases: AtomicUsize::new(0),
                task_state: AtomicU8::new(SelectedRuntimeTaskState::ACTIVE),
                lifecycle: AtomicU8::new(
                    if attributes.detached {
                        SelectedWorkerLifecycleState::Detached
                    } else {
                        SelectedWorkerLifecycleState::Joinable
                    }
                    .encode(),
                ),
                result: AtomicUsize::new(0),
                result_kind: AtomicU8::new(SelectedWorkerResultKind::NONE),
                finished: AtomicU8::new(0),
                signal_target_lock: AtomicU8::new(0),
                signal_target_leases: AtomicUsize::new(0),
                worker_tid: AtomicI32::new(-1),
                registry_retired: AtomicU8::new(0),
                tls_released: AtomicU8::new(0),
                stack_released: AtomicU8::new(worker_stack.mapping.is_null() as u8),
                stack_mapping: worker_stack.mapping,
                stack_mapping_size: worker_stack.mapping_size,
                stack_bounds: worker_stack.bounds,
                control_mapping,
                tls_block,
                tsd: core::mem::MaybeUninit::uninit(),
                robust_list: pthread_mutex::SelectedRobustList::empty(),
                condition_waiter: pthread_cond::SelectedPthreadConditionWaiter::new(),
                registry_previous: core::ptr::null_mut(),
                registry_next: core::ptr::null_mut(),
                registry_bucket_next: core::ptr::null_mut(),
                reap_next: core::ptr::null_mut(),
                reap_queued: false,
                cancellation: pthread_cancel::SelectedWorkerCancellation::new(matches!(
                    start,
                    SelectedWorkerStart::Pthread(_)
                )),
                start,
                argument,
            },
        );
        core::ptr::write_bytes(
            core::ptr::addr_of_mut!((*control).tsd).cast::<u8>(),
            0,
            core::mem::size_of::<pthread_tsd::SelectedTsdValues>(),
        );
        // The self-referential robust-list sentinel must be established only
        // after this control has its final mapping address, before the child
        // can observe `start_ready` or any C callback can acquire a mutex.
        pthread_mutex::initialize_selected_robust_list(core::ptr::addr_of_mut!(
            (*control).robust_list
        ));
    }
    let child_tid = unsafe { core::ptr::addr_of_mut!((*control).child_tid).cast::<c_int>() };
    // Musl pthread_create.c blocks application signals before publishing its
    // thread list and cloning. A queued handler must not run in the new task
    // until worker_entry has published worker_tid and its FS+32 cancellation
    // identity: fork and other current-thread operations depend on both.
    // This runtime also holds SIGCANCEL until that cache is ready. Preserve
    // the existing all-signal setup interval for explicit scheduling/C11 and
    // the frozen private leaf's cancellation-only mask.
    //
    // Owned creation never blocks SIGSYNCCALL, in the creator or the child,
    // just as musl blocks only application signals here. The child can wait
    // before its callback (for the scheduler handoff or, with the native
    // allocator, for the registry lock during attach) and the creator can
    // wait for a refused child to exit; a `__synccall` rendezvous may have
    // already caught the holder of what they wait for, and waits in turn for
    // them. Its handler needs no FS+32 or worker identity.
    let creation_signal_mask = if cfg!(crabc_x86_owned_runtime) {
        if attributes.scheduler_requested || !matches!(start, SelectedWorkerStart::Pthread(_)) {
            #[cfg(crabc_x86_owned_runtime)]
            let all = !(1_u64 << (super::owned_synccall::SIGSYNCCALL - 1));
            #[cfg(not(crabc_x86_owned_runtime))]
            let all = u64::MAX;
            all
        } else { 0xffff_fffc_7fff_ffff | (1_u64 << 32) }
    } else { 1_u64 << 32 };
    let mut creator_signal_mask = 0_u64;
    // One SIG_BLOCK installs the whole creation mask and saves the creator's
    // mask, as musl's one `__block_app_sigs` does. In the owned runtimes the
    // creation mask contains musl's application set and always leaves
    // SIGSYNCCALL deliverable, so the thread-list lock taken next (between
    // publication and clone, so `__synccall` never meets a linked control
    // without a live task) is still acquired with application signals blocked
    // and a pending rendezvous still reachable.
    let _ = unsafe {
        raw_syscall::syscall4(
            raw_syscall::SYS_RT_SIGPROCMASK,
            0, // SIG_BLOCK
            core::ptr::addr_of!(creation_signal_mask) as usize as i64,
            core::ptr::addr_of_mut!(creator_signal_mask) as usize as i64,
            8,
        )
    };
    #[cfg(crabc_x86_owned_runtime)]
    unsafe { super::owned_synccall::lock_thread_list() };
    // SAFETY: the private clone seam uses musl's exact x86 argument shuffle.
    // The selected stack is either caller-owned or the writable upper portion
    // of a private guarded map; the separate control and v1 blocks retain the
    // live record and full fresh final-image TLS copy.
    #[cfg(crabc_x86_owned_runtime)]
    {
        // Musl start_c11 never restores the application mask blocked around
        // clone; unlike pthread start, it also leaves inherited internal bits
        // unchanged. Both modes still consume only default stack/guard sizes
        // when invoked by thrd_create (no scheduler selector is synthesized).
        let mask = if !matches!(start, SelectedWorkerStart::Pthread(_)) {
            Some(creator_signal_mask | 0xffff_fffc_7fff_ffff)
        } else {
            Some(creator_signal_mask & !(1_u64 << 32))
        };
        unsafe { (*control).startup_signal_mask = mask };
    }
    publish_selected_worker(control);
    // Publish after the final startup-mask write. The child's acquire must
    // cover every non-atomic field, rather than relying on clone as a Rust
    // memory-ordering edge.
    unsafe { (*control).start_ready.store(1, Ordering::Release) };
    let clone_result = unsafe {
        __crabc_x86_pthread_clone(
            worker_entry,
            worker_stack.bounds.top as *mut u8,
            PTHREAD_CLONE_FLAGS,
            control.cast(),
            child_tid,
            tls_block.thread_pointer().cast(),
            child_tid,
        )
    };
    // A failed clone's control is withdrawn before the thread-list lock is
    // released, so no rendezvous can meet it.
    let clone_failure_withdrawn =
        is_linux_error(clone_result).then(|| release_selected_worker(control));
    #[cfg(crabc_x86_owned_runtime)]
    unsafe { super::owned_synccall::unlock_thread_list() };
    #[cfg(crabc_x86_owned_runtime)]
    let scheduler_result = if clone_result >= 0 && attributes.scheduler_requested {
        let result = unsafe { raw_syscall::syscall3(
            raw_syscall::SYS_SCHED_SETSCHEDULER, clone_result, attributes.sched_policy as i64,
            core::ptr::addr_of!(attributes.sched_priority) as i64,
        ) };
        unsafe {
            if (*control).scheduler_control.swap(if result < 0 { 3 } else { 0 }, Ordering::AcqRel) == 2 {
                raw_syscall::syscall3(raw_syscall::SYS_FUTEX,
                    core::ptr::addr_of!((*control).scheduler_control) as i64, 129, 1);
            }
        }
        if result < 0 {
            // The child has no user-visible handle and creator_handoff_pending
            // excludes detached reaping. Wait for Linux to stop using its stack
            // and TLS, then withdraw before draining leases and unmapping.
            loop {
                let tid = unsafe { (*control).child_tid.load(Ordering::Acquire) };
                if tid == 0 { break; }
                unsafe { raw_syscall::syscall6(raw_syscall::SYS_FUTEX,
                    child_tid as i64, 0, tid as i64, 0, 0, 0); }
            }
            if release_selected_worker(control) {
                let _ = unsafe { reclaim_withdrawn_selected_worker(control) };
            }
        }
        result
    } else { 0 };
    // SAFETY: paired restoration is required on success and clone failure.
    unsafe { super::signal_execution::restore_application_signals(&creator_signal_mask) };
    #[cfg(crabc_x86_owned_runtime)]
    if scheduler_result < 0 { return (-scheduler_result) as c_int; }
    if let Some(withdrawn) = clone_failure_withdrawn {
        if !withdrawn {
            // The private list can still expose `control` to the selected
            // pthread_exit scanner.  Fail closed by retaining both mappings
            // rather than unmapping a pointer that a failed withdrawal left
            // published. This impossible-under-contract corruption path leaks
            // one private control allocation but cannot manufacture a
            // dangling list pointer.
            return EAGAIN;
        }
        // An embedded TLS block and the loader's exact-token registry node
        // live inside the owned stack mapping. Release TLS first; a failed
        // loader release leaves that mapping mapped so no reachable node or
        // TLS pointer names freed storage. A caller-owned stack keeps its
        // separate TLS mapping, which this release owns.
        let tls_release = unsafe { static_tls::release_thread(tls_block) };
        if is_linux_error(tls_release) {
            return EAGAIN;
        }
        if !worker_stack.mapping.is_null() {
            let _ = unsafe { unmap_worker(worker_stack.mapping, worker_stack.mapping_size) };
        }
        if worker_stack.control.is_null() {
            let _ = unsafe { unmap_worker(control_mapping, CONTROL_REGION_SIZE) };
        }
        // Musl intentionally translates every clone failure to EAGAIN.
        return EAGAIN;
    }

    #[cfg(feature = "native-mimalloc-shadow")]
    match unsafe { selected_worker_native_mimalloc_attached(control) } {
        NativeMimallocAttachWait::Attached => {}
        NativeMimallocAttachWait::Fatal => {
            // A retained/contradictory child owner must not reach parent-side
            // TLS reclamation. The child already took the same fail-stop route
            // after publishing this wake state; this closes the observation
            // race without interpreting it as recoverable EAGAIN.
            super::immediate_termination::_Exit(134);
        }
        NativeMimallocAttachWait::Rejected => {
            // The child published a terminal attachment rejection before it
            // could reach user code. Wait for clear-child-tid before
            // withdrawing the registry node and unmapping its full
            // TLS/control/stack ownership; no failed native attach can escape
            // as a joinable pthread handle.
            loop {
                let tid = unsafe { (*control).child_tid.load(Ordering::Acquire) };
                if tid == 0 {
                    break;
                }
                unsafe {
                    raw_syscall::syscall6(
                        raw_syscall::SYS_FUTEX,
                        child_tid as i64,
                        0,
                        tid as i64,
                        0,
                        0,
                        0,
                    );
                }
            }
            if release_selected_worker(control) {
                let _ = unsafe { reclaim_withdrawn_selected_worker(control) };
            }
            return EAGAIN;
        }
    }

    // SAFETY: clone succeeded, so the selected child's complete Static Initial
    // TLS v1 TP stays live until the one admitted join reclaims it. On x86
    // musl this TP is the opaque pthread_t returned by pthread_self, and the
    // C header's pthread_equal macro therefore requires it to be the same
    // creator-visible handle rather than this private control-record address.
    // Write it before opening detached reaping: a fast child may already have
    // reached the kernel clear-child-tid edge, but no concurrent reaper may
    // withdraw its list node until this complete creator handoff is visible.
    unsafe { core::ptr::write(thread, tls_block.thread_pointer().cast()) };
    unsafe {
        (*control)
            .creator_handoff_pending
            .store(0, Ordering::Release)
    };
    0
}

/// musl pthread_exit's `__dl_thread_cleanup` for a task that is not the
/// last: hand its `dlerror` buffer to the next loader error. The final task
/// instead keeps it through ordinary process exit.
///
/// # Safety
/// The calling task is past user cleanup and TSD destruction and exits next.
#[inline(always)]
unsafe fn release_dlerror_buffer() {
    #[cfg(any(crabc_x86_dynamic_runtime, crabc_owned_static_sysroot))]
    unsafe { super::fixed_graph_dlfcn::thread_cleanup() };
}

/// Exit a selected worker and publish its typed result for its admitted joiner.
///
/// This is valid only when called by a callback created through this leaf's
/// selected pthread_create path. It invokes the selected cleanup and worker-
/// TSD destructor phases, but intentionally omits the rest of musl's
/// detach/thread-list state machine. Outside that worker contract, it still
/// performs Linux thread exit but claims no broader pthread behavior.
///
/// # Safety
///
/// The selected callback must not use any object after this call. Its typed
/// result must remain valid until its joining caller consumes it.
#[inline(always)]
unsafe fn exit_selected_worker(result: SelectedWorkerResult) -> ! {
    if current_is_selected_initial_thread() {
        // SAFETY: selected pthread-exit disables cancellation before any
        // cleanup/TSD or final-task transition. The current implementation
        // retains no C11 cancellation state.
        unsafe {
            pthread_cancel::disable_current_selected_pthread_cancellation_for_exit();
            pthread_cancel::run_current_selected_thread_cleanup_handlers();
        }
        // SAFETY: this is the bootstrapped task's process-lifetime TSD
        // table. Destructors run before the musl-shaped list/last-thread
        // decision, so they may still use selected lifecycle operations.
        unsafe { pthread_tsd::run_selected_main_tsd_destructors() };
        #[cfg(feature = "owned-bitmap-allocator")]
        crabc_allocator::abi::thread_exit();
        // SAFETY: robust owner death follows user cleanup/TSD destruction
        // while this selected initial task still owns its linked list and all
        // held caller mutexes remain live under the C pthread contract.
        unsafe { pthread_mutex::mark_current_selected_robust_mutexes_owner_dead() };
        let mut saved_signal_mask = 0_u64;
        // SAFETY: match musl's block-before-thread-list-transition rule. A
        // signal handler cannot enter a competing selected lifecycle path
        // after this task begins its final-task decision.
        unsafe { super::signal_execution::block_application_signals(&mut saved_signal_mask) };
        if selected_initial_thread_is_final_runtime_task() {
            // SAFETY: restore before ordinary exit invokes application atexit
            // callbacks, exactly as musl restores after its one-thread check.
            unsafe { super::signal_execution::restore_application_signals(&saved_signal_mask) };
            // SAFETY: no selected worker remains after the locked logical
            // task-state transition, so pthread_exit is ordinary process exit.
            unsafe { exit_selected_final_runtime_task() }
        }
        unsafe { release_dlerror_buffer() };
        unsafe { retire_initial_signal_target() };
        // SAFETY: only a non-final initial task reaches this point. Its
        // cancellation state is disabled and no ordinary-exit callback will
        // run; orphan explicit FILE locks before retiring their FS+32 owner.
        #[cfg(crabc_x86_owned_runtime)]
        unsafe { pthread_cancel::orphan_current_stdio_locks() };
        unsafe { pthread_identity::clear_current_selected_cancellation_state() };
        release_thread_list_for_task_exit();
        publish_selected_initial_thread_exit(result);
        // SAFETY: another selected worker remains. End only this initial task;
        // the final worker takes the ordinary process-exit path above.
        unsafe { exit_selected_linux_task() }
    }
    let committed = current_selected_worker_control();
    if let Some(control) = committed {
        // SAFETY: the matched current selected worker remains live until this
        // path invokes SYS_exit. Preserve musl's cleanup-before-TSD-before-
        // result ordering without holding the worker-registry lock across user
        // destructors.
        #[cfg(feature = "native-mimalloc-shadow")]
        let native_finish;
        unsafe {
            // Cancellation delivery remains pthread-only. Both typed exits
            // drain cleanup before TSD: C11 call_once also registers rollback
            // records that thrd_exit must run before destructors can retry.
            // Result-kind validation remains in the shared publisher.
            if result.kind() == SelectedWorkerResultKind::Pthread {
                pthread_cancel::disable_current_selected_pthread_cancellation_for_exit();
            }
            pthread_cancel::run_current_selected_thread_cleanup_handlers();
            pthread_tsd::run_selected_worker_tsd_destructors(core::ptr::addr_of!((*control).tsd).cast::<pthread_tsd::SelectedTsdValues>());
            #[cfg(feature = "owned-bitmap-allocator")]
            crabc_allocator::abi::thread_exit();
            #[cfg(feature = "native-mimalloc-shadow")]
            {
                native_finish =
                    super::native_mimalloc_lifecycle::finish_selected_worker_after_user_destructors();
            }
            pthread_mutex::mark_current_selected_robust_mutexes_owner_dead();
            publish_selected_worker_result(control, result);
        }
        {
            let mut saved_signal_mask = 0_u64;
            // SAFETY: no user cleanup remains. Block application signals
            // before the locked logical withdrawal, leaving them blocked for
            // the non-final SYS_exit path.
            unsafe { super::signal_execution::block_application_signals(&mut saved_signal_mask) };
            if selected_worker_is_final_runtime_task(control) {
                // SAFETY: only the unique final task restores this mask before
                // ordinary process exit and its atexit callbacks.
                unsafe { super::signal_execution::restore_application_signals(&saved_signal_mask) };
                #[cfg(feature = "native-mimalloc-shadow")]
                if native_finish
                    == super::native_mimalloc_lifecycle::SelectedWorkerNativeFinish::Finished
                {
                    unsafe {
                        super::native_mimalloc_lifecycle::reinitialize_selected_final_worker_for_ordinary_exit()
                    }
                };
                unsafe { exit_selected_final_runtime_task() }
            }
        }
        #[cfg(feature = "native-mimalloc-shadow")]
        if native_finish
            == super::native_mimalloc_lifecycle::SelectedWorkerNativeFinish::ProcessDoneFinalTaskDecisionPending
        {
            // SAFETY: the locked registry proved another selected task
            // remains, so the source-retained nonfinal boundary may now
            // discard only Rust TLS bookkeeping before SYS_exit.
            unsafe {
                super::native_mimalloc_lifecycle::retain_selected_nonfinal_worker_after_process_done()
            };
        }
        unsafe { release_dlerror_buffer() };
        unsafe { retire_selected_worker_signal_target(control) };
    }
    // SAFETY: a selected non-final worker reaches only the immediate Linux
    // task exit below after cancellation is disabled for pthread-mode exits
    // and cleanup/TSD users have completed. FILE retirement still needs the
    // current FS+32 list even though its signal target is already retired.
    #[cfg(crabc_x86_owned_runtime)]
    unsafe { pthread_cancel::orphan_current_stdio_locks() };
    unsafe { pthread_identity::clear_current_selected_cancellation_state() };
    if committed.is_some() {
        release_thread_list_for_task_exit();
    }
    // SAFETY: Linux SYS_exit terminates precisely the calling task and does
    // not return. The CLONE_CHILD_CLEARTID lifecycle attached during clone
    // clears/wakes the joiner's shared child-TID word after this exit.
    unsafe { exit_selected_linux_task() }
}

/// End one selected pthread-mode worker with its opaque pointer result.
///
/// This tags the result as pthread before the shared publisher checks that the
/// current control record was created in pthread mode.
#[inline(always)]
pub(super) unsafe fn exit_selected_pthread_worker(result: *mut c_void) -> ! {
    // SAFETY: the caller owns the selected pthread-mode exit boundary.
    unsafe { exit_selected_worker(SelectedWorkerResult::Pthread(result as usize)) }
}

/// End one selected C11-mode worker with its signed `int` result.
///
/// This preserves the C11 tag all the way through the shared registry
/// publication. If called from a pthread-mode control record, the publisher
/// records `Invalid` instead of allowing pthread_join to expose a C11 result
/// as a pointer.
#[inline(always)]
pub(super) unsafe fn exit_selected_c11_worker(result: c_int) -> ! {
    // SAFETY: the caller owns the selected C11-mode exit boundary.
    unsafe { exit_selected_worker(SelectedWorkerResult::C11(result)) }
}

/// Exit a selected pthread worker and publish its pointer result for its joiner.
///
/// This is valid only when called by a callback created through this leaf's
/// selected pthread_create path. It invokes the selected cleanup and worker-
/// TSD destructor phases, but intentionally omits the rest of musl's
/// detach/thread-list state machine. Outside that worker contract, it still
/// performs Linux thread exit but claims no broader pthread behavior.
///
/// # Safety
///
/// The selected callback must not use any object after this call. Its result
/// must remain valid until its joining caller consumes it.
#[export_name = "__pthread_exit"]
#[inline(never)]
pub unsafe extern "C" fn pthread_exit(result: *mut c_void) -> ! {
    // SAFETY: this exported pthread boundary retains the selected worker-only
    // exit contract documented above.
    unsafe { exit_selected_pthread_worker(result) }
}

/// Join one selected worker and return its private pointer-sized result.
///
/// Both the pthread and C11 leaves invoke this ownership/reclamation boundary,
/// then decode the returned word according to their own typed result contract.
/// `thread` must be the still-live opaque TP returned by
/// [`create_selected_worker`]. No caller may use it after `Ok`, because the
/// full TLS and private control mappings have then been released.
///
/// # Safety
///
/// The opaque handle must name one selected live worker. The caller must not
/// concurrently join the same handle; broader pthread/C11 joining semantics
/// remain deliberately outside this module.
#[inline(always)]
pub(super) unsafe fn join_selected_worker(
    thread: *mut c_void,
) -> Result<SelectedWorkerJoinResult, c_int> {
    // SAFETY: the C11 and ordinary pthread leaves retain their existing
    // selected-worker ownership contract through the untimed route.
    unsafe { join_selected_worker_with_wait(thread, SelectedWorkerJoinWait::Blocking) }
}

/// One selected-worker wait policy after a lifecycle claim.
///
/// The public timed GNU join route retains the raw caller deadline until the
/// worker has not already reached the clear-child-TID edge. That keeps its
/// deadline-read ordering separate from ordinary `pthread_join` and the C11
/// sibling, which always use the null-timeout futex route.
#[derive(Clone, Copy)]
enum SelectedWorkerJoinWait {
    Blocking,
    Timed(*const RawTimespec),
}

/// Join one selected worker after choosing its source-shaped wait policy.
///
/// Timed joins and ordinary joins share the lifecycle claim, cancellation
/// cleanup, result publication, registry withdrawal, and mapping reclamation
/// transaction. Only the wait syscall's deadline conversion differs.
#[inline(always)]
unsafe fn join_selected_worker_with_wait(
    thread: *mut c_void,
    wait: SelectedWorkerJoinWait,
) -> Result<SelectedWorkerJoinResult, c_int> {
    #[cfg(crabc_x86_owned_runtime)]
    unsafe {
        pthread_cancel::pthread_testcancel();
        let mut original_state = 0;
        pthread_cancel::pthread_setcancelstate(JOIN_CANCEL_DISABLE, &mut original_state);
        let mut cleanup = core::mem::MaybeUninit::<pthread_cancel::CleanupNode>::uninit();
        let mut registered = false;
        let result = join_selected_worker_inner(
            thread,
            wait,
            cleanup.as_mut_ptr(),
            &mut registered,
            original_state,
        );
        pthread_cancel::pthread_setcancelstate(JOIN_CANCEL_DISABLE, core::ptr::null_mut());
        if registered { pthread_cancel::_pthread_cleanup_pop(cleanup.as_mut_ptr(), 0); }
        pthread_cancel::pthread_setcancelstate(original_state, core::ptr::null_mut());
        return result;
    }
    #[cfg(not(crabc_x86_owned_runtime))]
    unsafe { join_selected_worker_inner(thread, wait) }
}

#[cfg(crabc_x86_owned_runtime)]
const JOIN_CANCEL_ENABLE: c_int = 0;
#[cfg(crabc_x86_owned_runtime)]
const JOIN_CANCEL_DISABLE: c_int = 1;

/// Cancellation abandons Rust frames; explicitly restore the target before
/// invoking the joining task's outer user cleanup handlers. The target stays
/// linked and mapped throughout the cancellable wait.
#[cfg(crabc_x86_owned_runtime)]
unsafe extern "C" fn cancel_selected_worker_join(argument: *mut c_void) {
    unsafe { release_join_claim(argument.cast::<ThreadControl>()) };
}

/// Wait once through musl's `__timedwait_cp` shape for a selected child-TID.
///
/// The GNU deadline is absolute `CLOCK_REALTIME`, while Linux `FUTEX_WAIT`
/// accepts a relative timeout. The child-TID futex stays shared because the
/// kernel's `CLONE_CHILD_CLEARTID` wake has that key; this helper deliberately
/// does not route through the public `clock_gettime` C ABI or write `errno`.
/// It retains `__timedwait_cp`'s error normalization: only deadline validation,
/// expiration, interruption, and masked cancellation remain observable by the
/// surrounding timed-join loop.
///
/// # Safety
///
/// `control` remains linked through the caller's join claim, `child_tid` is
/// its current nonzero clear-child-TID value, and `absolute_timeout`, when
/// non-null, names readable native x86-64 `struct timespec` storage.
#[inline(always)]
unsafe fn timed_selected_worker_futex_wait(
    control: *mut ThreadControl,
    child_tid: c_int,
    absolute_timeout: *const RawTimespec,
) -> c_int {
    // SAFETY: the claimed control keeps this exact child-TID word mapped.
    unsafe {
        timed_selected_futex_wait(
            core::ptr::addr_of_mut!((*control).child_tid).cast::<c_int>(),
            child_tid,
            absolute_timeout,
        )
    }
}

/// [`timed_selected_worker_futex_wait`] over any shared futex word; a null
/// deadline is the untimed cancellable wait.
///
/// # Safety
///
/// `word` stays mapped for the call, and `absolute_timeout`, when non-null,
/// names readable native x86-64 `struct timespec` storage.
#[inline(always)]
unsafe fn timed_selected_futex_wait(
    word: *mut c_int,
    expected: c_int,
    absolute_timeout: *const RawTimespec,
) -> c_int {
    let mut relative_timeout = RawTimespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let timeout = if absolute_timeout.is_null() {
        core::ptr::null()
    } else {
        // SAFETY: raw copying preserves musl's deferred foreign-storage read
        // and avoids manufacturing a Rust reference to caller C memory.
        let absolute = unsafe { core::ptr::read(absolute_timeout) };
        if absolute.tv_nsec < 0 || absolute.tv_nsec >= NANOS_PER_SECOND {
            return EINVAL;
        }
        let mut now = RawTimespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: Linux writes only the complete local x86 timespec. This is
        // intentionally an ordinary raw observation, not a cancellation point.
        let clock_result = unsafe {
            raw_syscall::syscall2(
                raw_syscall::SYS_CLOCK_GETTIME,
                i64::from(CLOCK_REALTIME),
                core::ptr::addr_of_mut!(now) as usize as i64,
            )
        };
        if is_linux_error(clock_result) {
            return EINVAL;
        }
        relative_timeout.tv_sec = absolute.tv_sec.wrapping_sub(now.tv_sec);
        relative_timeout.tv_nsec = absolute.tv_nsec.wrapping_sub(now.tv_nsec);
        if relative_timeout.tv_nsec < 0 {
            relative_timeout.tv_sec = relative_timeout.tv_sec.wrapping_sub(1);
            relative_timeout.tv_nsec += NANOS_PER_SECOND;
        }
        if relative_timeout.tv_sec < 0 {
            return ETIMEDOUT;
        }
        core::ptr::addr_of!(relative_timeout)
    };

    // SAFETY: the caller keeps this exact futex word mapped, while the
    // local relative timeout remains live for the syscall duration.
    #[cfg(crabc_x86_owned_runtime)]
    let result = unsafe {
        pthread_cancel::syscall_cp(
            raw_syscall::SYS_FUTEX,
            word as usize as i64,
            FUTEX_WAIT,
            i64::from(expected),
            timeout as usize as i64,
            0,
            0,
        )
    };
    #[cfg(not(crabc_x86_owned_runtime))]
    let result = unsafe {
        raw_syscall::syscall4(
            raw_syscall::SYS_FUTEX,
            word as usize as i64,
            FUTEX_WAIT,
            i64::from(expected),
            timeout as usize as i64,
        )
    };
    if !is_linux_error(result) {
        return 0;
    }
    let error = positive_linux_error(result);
    if error == EINTR || error == ETIMEDOUT || error == ECANCELED {
        error
    } else {
        0
    }
}

/// Publish the non-final initial task's result, then leave its joinable state
/// and wake a joiner, as musl's pthread_exit stores `DT_EXITED` and wakes its
/// `detach_state` futex just before SYS_exit. Nothing after this touches
/// state a joiner may observe.
fn publish_selected_initial_thread_exit(result: SelectedWorkerResult) {
    SELECTED_INITIAL_THREAD_RESULT.store(result.encode(), Ordering::Relaxed);
    SELECTED_INITIAL_THREAD_RESULT_KIND.store(result.kind().encode(), Ordering::Relaxed);
    SELECTED_INITIAL_THREAD_RUNNING.store(0, Ordering::Release);
    // SAFETY: the static word stays mapped for the process lifetime.
    unsafe {
        raw_syscall::syscall3(
            raw_syscall::SYS_FUTEX,
            SELECTED_INITIAL_THREAD_RUNNING.as_ptr() as usize as i64,
            FUTEX_WAKE,
            i64::from(c_int::MAX),
        )
    };
}

/// Cancellation of a joiner waiting for the initial thread leaves it joinable.
#[cfg(crabc_x86_owned_runtime)]
unsafe extern "C" fn cancel_selected_initial_thread_join(_argument: *mut c_void) {
    SELECTED_INITIAL_THREAD_JOIN_OWNERSHIP.store(INITIAL_THREAD_JOINABLE, Ordering::Release);
}

/// Join the initial thread: claim it, wait on its exit word with the same
/// cancellable (or GNU-timed) futex shape as a worker join, and return its
/// exit result. The initial task's stack and TLS stay mapped for the process
/// lifetime, so nothing is reclaimed.
#[inline(always)]
unsafe fn join_selected_initial_thread(
    wait: SelectedWorkerJoinWait,
    #[cfg(crabc_x86_owned_runtime)] cleanup: *mut pthread_cancel::CleanupNode,
    #[cfg(crabc_x86_owned_runtime)] registered: &mut bool,
    #[cfg(crabc_x86_owned_runtime)] original_state: c_int,
) -> Result<SelectedWorkerJoinResult, c_int> {
    if current_is_selected_initial_thread() {
        return Err(EDEADLK);
    }
    if SELECTED_INITIAL_THREAD_JOIN_OWNERSHIP
        .compare_exchange(INITIAL_THREAD_JOINABLE, INITIAL_THREAD_JOIN_CLAIMED, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err(EINVAL);
    }
    #[cfg(crabc_x86_owned_runtime)]
    unsafe {
        pthread_cancel::_pthread_cleanup_push(cleanup, Some(cancel_selected_initial_thread_join), core::ptr::null_mut());
        *registered = true;
        if original_state == JOIN_CANCEL_ENABLE { pthread_cancel::pthread_setcancelstate(JOIN_CANCEL_ENABLE, core::ptr::null_mut()); }
    }
    let word = SELECTED_INITIAL_THREAD_RUNNING.as_ptr();
    while SELECTED_INITIAL_THREAD_RUNNING.load(Ordering::Acquire) != 0 {
        let absolute_timeout = match wait {
            SelectedWorkerJoinWait::Blocking => core::ptr::null(),
            SelectedWorkerJoinWait::Timed(absolute_timeout) => absolute_timeout,
        };
        // SAFETY: the static word stays mapped; a null deadline blocks.
        let error = unsafe { timed_selected_futex_wait(word, 1, absolute_timeout) };
        if matches!(wait, SelectedWorkerJoinWait::Timed(_)) && (error == ETIMEDOUT || error == EINVAL) {
            #[cfg(crabc_x86_owned_runtime)]
            unsafe { pthread_cancel::pthread_setcancelstate(JOIN_CANCEL_DISABLE, core::ptr::null_mut()); }
            SELECTED_INITIAL_THREAD_JOIN_OWNERSHIP.store(INITIAL_THREAD_JOINABLE, Ordering::Release);
            return Err(error);
        }
    }
    #[cfg(crabc_x86_owned_runtime)]
    unsafe { pthread_cancel::pthread_setcancelstate(JOIN_CANCEL_DISABLE, core::ptr::null_mut()); }
    let kind = match SELECTED_INITIAL_THREAD_RESULT_KIND.load(Ordering::Relaxed) {
        SelectedWorkerResultKind::PTHREAD => SelectedWorkerResultKind::Pthread,
        SelectedWorkerResultKind::C11_TAG => SelectedWorkerResultKind::C11,
        _ => SelectedWorkerResultKind::Invalid,
    };
    Ok(SelectedWorkerJoinResult {
        encoded_result: SELECTED_INITIAL_THREAD_RESULT.load(Ordering::Relaxed),
        kind,
    })
}

#[inline(always)]
unsafe fn join_selected_worker_inner(
    thread: *mut c_void,
    wait: SelectedWorkerJoinWait,
    #[cfg(crabc_x86_owned_runtime)] cleanup: *mut pthread_cancel::CleanupNode,
    #[cfg(crabc_x86_owned_runtime)] registered: &mut bool,
    #[cfg(crabc_x86_owned_runtime)] original_state: c_int,
) -> Result<SelectedWorkerJoinResult, c_int> {
    if thread.is_null() {
        return Err(EINVAL);
    }
    if static_tls::is_initial_thread_pointer(thread.cast()) {
        // SAFETY: forwarded join cleanup storage and cancellation state.
        return unsafe {
            join_selected_initial_thread(
                wait,
                #[cfg(crabc_x86_owned_runtime)] cleanup,
                #[cfg(crabc_x86_owned_runtime)] registered,
                #[cfg(crabc_x86_owned_runtime)] original_state,
            )
        };
    }
    // A later join boundary may reclaim already-finished detached workers,
    // but never touches a joinable worker or the handle this caller is about
    // to claim.
    reap_finished_detached_selected_workers();
    let Some(control) = claim_selected_worker_by_thread_pointer(
        thread,
        SelectedWorkerLifecycleState::JoinClaimed,
    ) else {
        return Err(EINVAL);
    };

    #[cfg(crabc_x86_owned_runtime)]
    unsafe {
        pthread_cancel::_pthread_cleanup_push(cleanup, Some(cancel_selected_worker_join), control.cast());
        *registered = true;
        // Musl pthread_join keeps DISABLE and MASKED callers disabled while
        // waiting, and restores their original state on return.
        if original_state == JOIN_CANCEL_ENABLE { pthread_cancel::pthread_setcancelstate(JOIN_CANCEL_ENABLE, core::ptr::null_mut()); }
    }

    // SAFETY: the lifecycle claim keeps this linked control mapped. Do not
    // reclaim a fast child that disclosed pthread_self() to another worker
    // before its creating parent has written the caller-visible handle.
    unsafe { wait_for_creator_handoff(control) };

    loop {
        // SAFETY: the handle remains mapped until this joining caller either
        // releases its claim on an error or successfully unmaps it below.
        let child_tid = unsafe { (*control).child_tid.load(Ordering::Acquire) };
        if child_tid == 0 {
            break;
        }
        if child_tid < 0 {
            #[cfg(crabc_x86_owned_runtime)]
            unsafe { pthread_cancel::pthread_setcancelstate(JOIN_CANCEL_DISABLE, core::ptr::null_mut()); }
            unsafe { release_join_claim(control) };
            return Err(EINVAL);
        }
        if let SelectedWorkerJoinWait::Timed(absolute_timeout) = wait {
            let timed_wait = unsafe {
                timed_selected_worker_futex_wait(control, child_tid, absolute_timeout)
            };
            if timed_wait == ETIMEDOUT || timed_wait == EINVAL {
                #[cfg(crabc_x86_owned_runtime)]
                unsafe { pthread_cancel::pthread_setcancelstate(JOIN_CANCEL_DISABLE, core::ptr::null_mut()); }
                unsafe { release_join_claim(control) };
                return Err(timed_wait);
            }
            // `__timedwait_cp` leaves EINTR and ECANCELED visible, but
            // `__pthread_timedjoin_np` retries both until the target exits or
            // the absolute timeout/validation branch wins.
            continue;
        }
        // CLONE_CHILD_CLEARTID wakes this shared (not FUTEX_PRIVATE) word as
        // the last kernel action on normal child exit. EAGAIN and EINTR only
        // request another load; no C errno translation is selected here.
        #[cfg(crabc_x86_owned_runtime)]
        let wait_result = unsafe {
            pthread_cancel::syscall_cp(raw_syscall::SYS_FUTEX,
                core::ptr::addr_of_mut!((*control).child_tid) as usize as i64,
                FUTEX_WAIT, i64::from(child_tid), 0, 0, 0)
        };
        #[cfg(not(crabc_x86_owned_runtime))]
        let wait_result: i64;
        // SAFETY: the shared child-TID word, expected value, and null timeout
        // satisfy Linux FUTEX_WAIT. Keeping this syscall at the selected join
        // boundary gives the lifecycle's wait-before-reclaim proof a direct
        // machine-code witness rather than depending on generic-wrapper
        // inlining after the worker attribute path grew.
        #[cfg(all(not(crabc_x86_owned_runtime), target_arch = "x86_64"))]
        unsafe {
            core::arch::asm!(
                "syscall",
                inlateout("rax") raw_syscall::SYS_FUTEX => wait_result,
                in("rdi") core::ptr::addr_of_mut!((*control).child_tid).cast::<c_int>()
                    as usize as i64,
                in("rsi") FUTEX_WAIT,
                in("rdx") i64::from(child_tid),
                in("r10") 0_i64,
                lateout("rcx") _,
                lateout("r11") _,
                options(nostack),
            );
        }
        #[cfg(all(not(crabc_x86_owned_runtime), target_arch = "aarch64"))]
        // SAFETY: the child-TID word is live, and the null timeout and expected value satisfy FUTEX_WAIT.
        unsafe {
            wait_result = raw_syscall::syscall4(raw_syscall::SYS_FUTEX,
                core::ptr::addr_of_mut!((*control).child_tid) as i64,
                FUTEX_WAIT, i64::from(child_tid), 0);
        }
        if is_linux_error(wait_result) {
            let error = positive_linux_error(wait_result);
            if error == EAGAIN || error == EINTR {
                continue;
            }
            #[cfg(crabc_x86_owned_runtime)]
            unsafe { pthread_cancel::pthread_setcancelstate(JOIN_CANCEL_DISABLE, core::ptr::null_mut()); }
            unsafe { release_join_claim(control) };
            return Err(error);
        }
    }

    // From this point the target may be withdrawn and unmapped: cancellation
    // must not run the claim cleanup against retired storage.
    #[cfg(crabc_x86_owned_runtime)]
    unsafe { pthread_cancel::pthread_setcancelstate(JOIN_CANCEL_DISABLE, core::ptr::null_mut()); }

    // A normal returning worker publishes `finished` after its result before
    // its assembly tail invokes exit. The acquire pairs with that release;
    // it avoids treating the kernel's clear-tid write as a Rust memory-order
    // edge for the separate result word.
    while unsafe { (*control).finished.load(Ordering::Acquire) } == 0 {
        core::hint::spin_loop();
    }
    let registry_retired = unsafe { (*control).registry_retired.load(Ordering::Acquire) };
    if registry_retired == 0 {
        // Withdraw under the same lock used by pthread_exit's complete
        // scan-to-publish interval. No raw registry pointer can survive this
        // call into the following munmap.
        if !release_selected_worker(control) {
            #[cfg(crabc_x86_owned_runtime)]
            unsafe { pthread_cancel::pthread_setcancelstate(JOIN_CANCEL_DISABLE, core::ptr::null_mut()); }
            unsafe { release_join_claim(control) };
            return Err(EINVAL);
        }
        unsafe { (*control).registry_retired.store(1, Ordering::Release) };
    }

    let worker_result = unsafe { (*control).result.load(Ordering::Relaxed) };
    let worker_result_kind =
        SelectedWorkerResultKind::decode(unsafe { (*control).result_kind.load(Ordering::Relaxed) });
    // The zero child-TID observation plus registry withdrawal above prove that
    // neither a running worker nor the selected pthread_exit scan can retain
    // either private mapping. Only a native allocator descriptor that is not
    // ready yet reports an error here.
    if let Err(error) = unsafe { reclaim_withdrawn_selected_worker(control) } {
        return Err(error);
    }
    Ok(SelectedWorkerJoinResult {
        encoded_result: worker_result,
        kind: worker_result_kind,
    })
}

/// Detach one selected worker without waiting for its callback to finish.
///
/// The state transition is result-representation-neutral, so the typed C11
/// sibling shares this seam without any function-pointer or result cast. A
/// successful call makes `thread` non-joinable immediately. It deliberately
/// performs no syscall or reclamation itself: the worker can still be using
/// its stack and Static Initial TLS v1 mapping. A later selected create/join
/// boundary reaps it only after `CLONE_CHILD_CLEARTID` has cleared the child
/// TID. This is a private bounded lifecycle, not a claim of general pthread
/// detached-thread semantics.
///
/// # Safety
///
/// `thread` must be the opaque TP returned by one selected pthread or C11
/// create call. The caller must not concurrently use that handle for another
/// ownership operation. Following a successful detach, it no longer denotes
/// an admitted joinable lifecycle handle. The candidate fixture's one-winner
/// ownership races exercise this private registry's fail-closed lifetime
/// boundary only; they do not select a concurrent public pthread/C11 contract.
#[inline(always)]
pub(super) unsafe fn detach_selected_worker(thread: *mut c_void) -> c_int {
    if thread.is_null() {
        return EINVAL;
    }
    if static_tls::is_initial_thread_pointer(thread.cast()) {
        // The process-lifetime initial TLS remains mapped after a non-final
        // exit, so detachment can claim either a running or exited main task.
        return if SELECTED_INITIAL_THREAD_JOIN_OWNERSHIP
            .compare_exchange(
                INITIAL_THREAD_JOINABLE,
                INITIAL_THREAD_DETACHED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            0
        } else {
            EINVAL
        };
    }
    let Some(_) = claim_selected_worker_by_thread_pointer(
        thread,
        SelectedWorkerLifecycleState::Detached,
    ) else {
        return EINVAL;
    };
    0
}

/// Detach one selected static pthread/C11 worker.
///
/// This boundary has the same private selected-worker requirements as
/// [`pthread_create`]. Detached-at-create records already own the detached
/// state, so this function admits only a still-joinable selected handle; it
/// never accepts an arbitrary system pthread handle. It reports a positive
/// errno and never writes the calling thread's `errno` slot.
///
/// # Safety
///
/// `thread` must be one selected opaque thread handle. After a successful
/// return it is no longer valid for an admitted join operation.
#[export_name = "__pthread_detach"]
#[inline(never)]
pub unsafe extern "C" fn pthread_detach(thread: *mut c_void) -> c_int {
    // SAFETY: this C boundary preserves the selected opaque-handle ownership
    // contract documented above.
    unsafe { detach_selected_worker(thread) }
}

/// Join one normal-returning or selected-explicit-exit worker from [`pthread_create`].
///
/// `thread` must be the still-live opaque TP result of this leaf's
/// `pthread_create`; `result` may be null or writable pointer-result storage.
/// No caller may use `thread` after a successful return because its full TLS
/// and private control mappings have been released.
///
/// # Safety
///
/// The opaque handle and optional result storage must meet those lifetime and
/// alignment requirements. The caller must not concurrently join the same
/// handle; such broader pthread behavior is deliberately outside this module.
#[export_name = "__pthread_join"]
pub unsafe extern "C" fn pthread_join(thread: *mut c_void, result: *mut *mut c_void) -> c_int {
    let worker_result = match unsafe { join_selected_worker(thread) } {
        Ok(worker_result) if worker_result.kind == SelectedWorkerResultKind::Pthread => {
            worker_result.encoded_result
        }
        Ok(_) => return EINVAL,
        Err(error) => return error,
    };
    if !result.is_null() {
        // SAFETY: the caller gave writable pointer-result storage and the
        // local value survives the just-completed worker mapping release.
        unsafe { core::ptr::write(result, worker_result as *mut c_void) };
    }
    0
}

/// Check whether one selected target has crossed its nonblocking join edge.
///
/// Musl's `pthread_tryjoin_np` checks `detach_state` before it calls the
/// cancellable join path. Our lifecycle state represents that ownership edge,
/// while `child_tid` represents the separate running/exited edge. Keep both
/// reads under the registry lock so a completed target is handed to the common
/// reclamation path only while its control mapping is still linked.
#[cfg(crabc_x86_owned_runtime)]
fn selected_worker_tryjoin_preflight(thread: *mut c_void) -> Result<(), c_int> {
    if thread.is_null() {
        return Err(EINVAL);
    }
    if static_tls::is_initial_thread_pointer(thread.cast()) {
        // Musl's initial thread stays `DT_JOINABLE` until its non-final exit
        // publishes `DT_EXITED`; only then does tryjoin enter the join.
        return if SELECTED_INITIAL_THREAD_RUNNING.load(Ordering::Acquire) != 0 {
            Err(EBUSY)
        } else {
            Ok(())
        };
    }
    lock_selected_worker_registry();
    let result = selected_worker_by_thread_pointer_locked(thread as usize)
        .map(|control| {
            // SAFETY: registry membership keeps this control record mapped
            // for the complete lifecycle/child-TID snapshot.
            let lifecycle = unsafe { (*control).lifecycle.load(Ordering::Acquire) };
            let creator_handoff_pending = unsafe {
                (*control).creator_handoff_pending.load(Ordering::Acquire)
            };
            let child_tid = unsafe { (*control).child_tid.load(Ordering::Acquire) };
            if lifecycle != SelectedWorkerLifecycleState::Joinable.encode() {
                Err(EINVAL)
            } else if creator_handoff_pending != 0 || child_tid > 0 {
                // This is the source `DT_JOINABLE` fast outcome: do not
                // enter `__pthread_join`, and therefore do not testcancel.
                Err(EBUSY)
            } else if child_tid == 0 {
                Ok(())
            } else {
                Err(EINVAL)
            }
        })
        .unwrap_or(Err(EINVAL));
    unlock_selected_worker_registry();
    result
}

// Musl publishes the GNU join-mode names as weak aliases. Keep each selected
// strong internal body hidden and give the public spelling the same ELF
// address: a Rust forwarding wrapper would change both pointer identity and
// normal archive override behavior.
#[cfg(crabc_x86_owned_runtime)]
core::arch::global_asm!(
    ".hidden __pthread_tryjoin_np",
    ".weak pthread_tryjoin_np",
    ".set pthread_tryjoin_np, __pthread_tryjoin_np",
    ".hidden __pthread_timedjoin_np",
    ".weak pthread_timedjoin_np",
    ".set pthread_timedjoin_np, __pthread_timedjoin_np",
);

/// Attempt to join one selected pthread worker without waiting.
///
/// This GNU entry preserves musl's two-phase behavior: a still-running
/// joinable target reports `EBUSY` before any cancellation point, while an
/// exited target takes the ordinary `pthread_join` cancellation/reclamation
/// transaction. Error and busy paths leave the target and optional result
/// storage unchanged and never publish C `errno`.
///
/// # Safety
///
/// `thread` must be an opaque selected pthread handle. `result`, when
/// non-null, must designate aligned writable pointer storage for a successful
/// result handoff. The caller must not concurrently take another selected
/// lifecycle ownership operation on the same handle.
#[cfg(crabc_x86_owned_runtime)]
#[no_mangle]
pub unsafe extern "C" fn __pthread_tryjoin_np(
    thread: *mut c_void,
    result: *mut *mut c_void,
) -> c_int {
    if let Err(error) = selected_worker_tryjoin_preflight(thread) {
        return error;
    }
    let worker_result = match unsafe {
        join_selected_worker_with_wait(thread, SelectedWorkerJoinWait::Blocking)
    } {
        Ok(worker_result) if worker_result.kind == SelectedWorkerResultKind::Pthread => {
            worker_result.encoded_result
        }
        Ok(_) => return EINVAL,
        Err(error) => return error,
    };
    if !result.is_null() {
        // SAFETY: the caller supplied writable result storage; the encoded
        // value was copied before its selected worker mappings were released.
        unsafe { core::ptr::write(result, worker_result as *mut c_void) };
    }
    0
}

/// Join one selected pthread worker before an absolute realtime deadline.
///
/// This GNU entry is the selected owned translation of musl
/// `__pthread_timedjoin_np`: it tests deferred cancellation before it reads
/// the deadline, waits through the shared clear-child-TID futex at a relative
/// `CLOCK_REALTIME` timeout, and leaves the lifecycle/result storage untouched
/// on `ETIMEDOUT` or `EINVAL`. A target already past clear-child-TID succeeds
/// without reading an invalid deadline, as in the source loop.
///
/// # Safety
///
/// `thread` must be an opaque selected pthread handle. `result`, when
/// non-null, must designate aligned writable pointer storage. `absolute_time`,
/// when non-null and reached by the wait loop, must point to aligned readable
/// native x86-64 `struct timespec` storage. The caller must not concurrently
/// take another selected lifecycle ownership operation on `thread`.
#[cfg(crabc_x86_owned_runtime)]
#[no_mangle]
pub unsafe extern "C" fn __pthread_timedjoin_np(
    thread: *mut c_void,
    result: *mut *mut c_void,
    absolute_time: *const c_void,
) -> c_int {
    let worker_result = match unsafe {
        join_selected_worker_with_wait(
            thread,
            SelectedWorkerJoinWait::Timed(absolute_time.cast::<RawTimespec>()),
        )
    } {
        Ok(worker_result) if worker_result.kind == SelectedWorkerResultKind::Pthread => {
            worker_result.encoded_result
        }
        Ok(_) => return EINVAL,
        Err(error) => return error,
    };
    if !result.is_null() {
        // SAFETY: the caller supplied writable result storage; the encoded
        // value was copied before its selected worker mappings were released.
        unsafe { core::ptr::write(result, worker_result as *mut c_void) };
    }
    0
}
