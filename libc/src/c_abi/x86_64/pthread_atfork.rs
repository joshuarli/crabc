//! Private Linux/x86-64 owned `pthread_atfork` and `fork` composition.
//!
//! This leaf admits one owned process transition: the bootstrapped task or
//! one selected static/dynamic TLS worker may register ordinary
//! `pthread_atfork` triples, then call `fork`. Owned products allocate one
//! process-lifetime record per registration; the frozen private archive keeps
//! its no-allocation 32-record table. Prepare hooks run in
//! reverse registration order before the internal signal/list transaction;
//! parent and child hooks run forward after that transaction has restored a
//! callable state. A failed fork follows musl's parent path, so it still runs
//! parent hooks with the raw Linux error already visible through selected TLS.
//!
//! Translation provenance is pinned musl 1.2.6 release commit
//! `9fa28ece75d8a2191de7c5bb53bed224c5947417`, under musl's MIT license:
//!
//! - `src/thread/pthread_atfork.c` supplies the registration and
//!   reverse-prepare/forward-parent-or-child hook ordering.
//! - `src/process/fork.c` supplies the prepare -> raw fork -> parent/child
//!   handler transition, including the parent-handler route on raw failure.
//! - `src/process/_Fork.c::__post_Fork` supplies child TID/robust repair;
//!   `ldso/dynlink.c::__ldso_atfork` supplies outer loader lock ordering.
//!
//! Musl grows an allocated handler list and coordinates all of its complete
//! pthread runtime around fork. The owned callback registry follows its
//! newest-first list insertion and prepare traversal, then follows reverse
//! links for parent/child completion. Allocation uses the existing internal
//! owned allocator before the registry lock, matching `__libc_malloc` rather
//! than application malloc interposition. Nodes have process lifetime and
//! allocation failure returns `ENOMEM` without changing the list. The private
//! table still reports `ENOMEM` at 32 records. Both forms retain the selected
//! application-signal block/restore pair and TSD/worker-list/TLS child reset;
//! owned products add named-semaphore, stdio/syslog/timezone, and inner
//! process-creation locks.
//! The owned dynamic adapter adds the loader's graph/callback transaction and
//! surviving TLS-root adoption around those same libc owners. With the native
//! allocator selected, full `fork` then drains every allocator owner as the
//! last step before the syscall and repairs vanished owners first in the
//! child, so child hooks and the child may allocate normally; with the C
//! allocator it waits instead until no thread is inside an allocator lock
//! (allocator_fork_gate.rs). `_Fork` and clone take the unprepared allocator
//! image. Foreign threads, AIO, and
//! arbitrary application locks remain excluded. No user callback may recurse
//! into `fork`, `pthread_atfork`, `exit`, `atexit`, or `__funcs_on_exit`;
//! callbacks must return normally. Dynamic fork preserves the surviving FS
//! image and loader-owned runtime TLS view, while translating constructor
//! visitors and rejecting closures held by vanished constructor owners.

#[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"), target_endian = "little")))]
compile_error!("x86 pthread-atfork leaf requires little-endian Linux/x86-64");

use core::ffi::c_int;
use core::sync::atomic::{AtomicBool, Ordering};
#[cfg(not(crabc_x86_owned_runtime))]
use core::sync::atomic::AtomicUsize;
#[cfg(crabc_x86_owned_runtime)]
use core::sync::atomic::AtomicPtr;

use super::c_status;
// musl atexit.c's registry lock, owned by whichever startup composition
// includes `process_exit.rs`.
#[cfg(all(crabc_x86_owned_runtime, not(crabc_x86_dynamic_runtime)))]
use crate::x86_64_static_c_abi::static_startup::process_exit as ordinary_exit_registry;
#[cfg(all(crabc_x86_owned_runtime, crabc_x86_dynamic_runtime))]
use crate::x86_64_static_c_abi::owned_dynamic_runtime::process_exit as ordinary_exit_registry;
use super::{
    pthread_create_join, pthread_identity, pthread_tsd,
    signal_execution, static_tls,
};
#[cfg(feature = "native-mimalloc-shadow")]
use crabc_mimalloc::__crabc_runtime::{
    begin_native_allocator_raw_fork_copy, NativeAllocatorForkQuiescence,
    NativeAllocatorRawForkCopyGuard,
};

// The C allocator's fork phases (allocator_fork_gate.rs). As with musl's
// `weak_alias(dummy, __malloc_atfork)`, a statically linked program without the
// allocator forks with an inert body instead of extracting it.
#[cfg(all(crabc_owned_mimalloc_lifecycle, not(feature = "native-mimalloc-shadow")))]
unsafe extern "C" {
    fn __crabc_allocator_atfork(phase: c_int);
}
#[cfg(all(
    crabc_owned_mimalloc_lifecycle, not(feature = "native-mimalloc-shadow"),
    crabc_owned_static_sysroot, not(crabc_x86_dynamic_runtime),
))]
core::arch::global_asm!(
    ".text",
    ".p2align 4",
    "crabc_x86_allocator_atfork_dummy:",
    "ret",
    ".hidden __crabc_allocator_atfork",
    ".weak __crabc_allocator_atfork",
    ".set __crabc_allocator_atfork, crabc_x86_allocator_atfork_dummy",
);

#[cfg(not(crabc_x86_owned_runtime))]
const ATFORK_CAPACITY: usize = 32;
const ENOMEM: c_int = 12;
const EAGAIN: i64 = 11;

type AtforkHook = unsafe extern "C" fn();

/// Perform only the selected Linux x86-64 `fork=57` transition.
///
/// The public `fork` boundary holds the private atfork registry lock across
/// this exact instruction. Keeping the syscall adjacent to that state change
/// prevents the process-transition proof from depending on generic raw-
/// syscall wrapper inlining after lifecycle composition changes elsewhere.
#[inline(always)]
unsafe fn raw_selected_fork() -> i64 {
    #[cfg(target_arch = "x86_64")]
    {
    let result: i64;
    // SAFETY: SYS_fork has no argument registers. Linux returns the child's
    // PID in the parent, zero in the child, or one negative errno value.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") 57_i64 => result,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    result
    }
    #[cfg(target_arch = "aarch64")]
    {
    // musl 1.2.6 src/process/_Fork.c uses clone(SIGCHLD, 0) when
    // the architecture lacks fork. Linux ignores the remaining arguments.
    // SAFETY: no stack or pointer arguments are passed to this fork-like clone.
    unsafe { super::raw_syscall::syscall2(super::raw_syscall::SYS_CLONE, 17, 0) }
    }
}

// Musl's `src/thread/pthread_atfork.c` object: the handler list, its lock,
// `__fork_handler` and `pthread_atfork`. `fork` reaches the handler walk only
// through the public symbol, so a program that defines its own
// `pthread_atfork` replaces this registry without linking it.
static_archive_member! { pthread_atfork_source {
    core::arch::global_asm!(".hidden __fork_handler");
    #[cfg(not(crabc_x86_owned_runtime))]
    #[derive(Clone, Copy)]
    struct AtforkRegistration {
        prepare: Option<AtforkHook>,
        parent: Option<AtforkHook>,
        child: Option<AtforkHook>,
    }

    #[cfg(not(crabc_x86_owned_runtime))]
    impl AtforkRegistration {
        const EMPTY: Self = Self {
            prepare: None,
            parent: None,
            child: None,
        };
    }

    // Both registry representations retain this lock across raw fork. Owned
    // allocation finishes before acquiring it; all links are published and read
    // while held. Retain the existing paired lock even for an empty registry so
    // a concurrent first registration cannot cross an unprotected fork snapshot.
    static ATFORK_LOCK: AtomicBool = AtomicBool::new(false);
    #[cfg(not(crabc_x86_owned_runtime))]
    static ATFORK_COUNT: AtomicUsize = AtomicUsize::new(0);
    #[cfg(not(crabc_x86_owned_runtime))]
    static mut ATFORK_REGISTRATIONS: [AtforkRegistration; ATFORK_CAPACITY] =
        [AtforkRegistration::EMPTY; ATFORK_CAPACITY];

    // Musl's atfork_funcs record: callbacks followed by previous/next links.
    // While the lock is held, HEAD also acts as the source's traversal cursor:
    // prepare leaves it at the oldest node, completion returns it to the newest.
    // Nodes are never freed because pthread_atfork has no deregistration API.
    #[cfg(crabc_x86_owned_runtime)]
    #[repr(C)]
    struct AtforkNode {
        prepare: Option<AtforkHook>,
        parent: Option<AtforkHook>,
        child: Option<AtforkHook>,
        previous: *mut AtforkNode,
        next: *mut AtforkNode,
    }

    #[cfg(crabc_x86_owned_runtime)]
    static OWNED_ATFORK_HEAD: AtomicPtr<AtforkNode> = AtomicPtr::new(core::ptr::null_mut());

    #[inline]
    unsafe fn lock_registry() {
        while ATFORK_LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
    }

    #[inline]
    fn unlock_registry() {
        ATFORK_LOCK.store(false, Ordering::Release);
    }

    #[cfg(not(crabc_x86_owned_runtime))]
    #[inline]
    unsafe fn registrations() -> *mut AtforkRegistration {
        core::ptr::addr_of_mut!(ATFORK_REGISTRATIONS).cast::<AtforkRegistration>()
    }

    /// Dispatch the frozen private callback table around one raw process transition.
    ///
    /// `who < 0` acquires the registry lock and runs prepare callbacks in
    /// reverse registration order. `who == 0` runs parent callbacks forward;
    /// `who > 0` runs child callbacks forward. Both post-fork paths release the
    /// copied lock. This is the private `__fork_handler` shape used by musl's
    /// `fork`; callers must preserve its paired prepare/post transition and never
    /// invoke it reentrantly from a callback.
    #[cfg(not(crabc_x86_owned_runtime))]
    #[inline(never)]
    #[no_mangle]
    pub unsafe extern "C" fn __fork_handler(who: c_int) {
        if who < 0 {
            unsafe { lock_registry() };
            let count = ATFORK_COUNT.load(Ordering::Acquire);
            let registrations = unsafe { registrations() };
            let mut index = count;
            while index != 0 {
                index -= 1;
                let callback = unsafe { (*registrations.add(index)).prepare };
                if let Some(callback) = callback {
                    unsafe { callback() };
                }
            }
            return;
        }

        let count = ATFORK_COUNT.load(Ordering::Acquire);
        let registrations = unsafe { registrations() };
        for index in 0..count {
            let callback = if who == 0 {
                unsafe { (*registrations.add(index)).parent }
            } else {
                unsafe { (*registrations.add(index)).child }
            };
            if let Some(callback) = callback {
                unsafe { callback() };
            }
        }
        unlock_registry();
    }

    /// Dispatch musl's allocated atfork list through its paired cursor reversal.
    ///
    /// # Safety
    /// A negative prepare call must have exactly one parent (zero) or child
    /// (positive) completion. Callbacks return normally and never reenter the
    /// registry while this task retains its lock.
    #[cfg(crabc_x86_owned_runtime)]
    #[inline(never)]
    #[no_mangle]
    pub unsafe extern "C" fn __fork_handler(who: c_int) {
        if who < 0 {
            unsafe { lock_registry() };
            let mut node = OWNED_ATFORK_HEAD.load(Ordering::Relaxed);
            while !node.is_null() {
                if let Some(prepare) = unsafe { (*node).prepare } {
                    unsafe { prepare() };
                }
                OWNED_ATFORK_HEAD.store(node, Ordering::Relaxed);
                node = unsafe { (*node).next };
            }
            return;
        }
        let mut node = OWNED_ATFORK_HEAD.load(Ordering::Relaxed);
        while !node.is_null() {
            let callback = if who == 0 { unsafe { (*node).parent } }
                else { unsafe { (*node).child } };
            if let Some(callback) = callback { unsafe { callback() }; }
            OWNED_ATFORK_HEAD.store(node, Ordering::Relaxed);
            node = unsafe { (*node).previous };
        }
        unlock_registry();
    }

    /// Register one callback triple in the frozen private fixed-capacity table.
    ///
    /// Registration is private to this static process image.  Each optional
    /// callback must remain executable until every admitted `fork` that can read
    /// it has completed.  The callbacks must return normally and must not call
    /// this leaf recursively while its registry lock is held.
    #[cfg(not(crabc_x86_owned_runtime))]
    #[no_mangle]
    pub unsafe extern "C" fn pthread_atfork(
        prepare: Option<AtforkHook>,
        parent: Option<AtforkHook>,
        child: Option<AtforkHook>,
    ) -> c_int {
        unsafe { lock_registry() };
        let count = ATFORK_COUNT.load(Ordering::Relaxed);
        if count == ATFORK_CAPACITY {
            unlock_registry();
            return ENOMEM;
        }

        let registrations = unsafe { registrations() };
        unsafe {
            *registrations.add(count) = AtforkRegistration {
                prepare,
                parent,
                child,
            };
        }
        ATFORK_COUNT.store(count + 1, Ordering::Release);
        unlock_registry();
        0
    }

    /// Register an owned atfork triple in a process-lifetime allocated record.
    ///
    /// Allocation precedes locking, as in musl `pthread_atfork.c`, so failure
    /// returns `ENOMEM` before any list mutation and allocation cannot reenter
    /// while the atfork lock is held. The existing internal allocator supplies
    /// storage; this registry introduces neither an allocator nor a capacity.
    ///
    /// # Safety
    /// Each non-null callback stays executable for every later fork that can
    /// reach it, returns normally, and does not reenter this locked registry.
    #[cfg(crabc_x86_owned_runtime)]
    #[no_mangle]
    pub unsafe extern "C" fn pthread_atfork(
        prepare: Option<AtforkHook>,
        parent: Option<AtforkHook>,
        child: Option<AtforkHook>,
    ) -> c_int {
        let node = unsafe {
            crate::x86_64_static_c_abi::allocator::allocate_internal(core::mem::size_of::<AtforkNode>())
        }.cast::<AtforkNode>();
        if node.is_null() { return ENOMEM; }
        unsafe { lock_registry() };
        let head = OWNED_ATFORK_HEAD.load(Ordering::Relaxed);
        // SAFETY: allocation returned aligned unique storage. The lock excludes
        // every list mutator until this fully initialized node becomes its head.
        unsafe {
            node.write(AtforkNode { prepare, parent, child,
                previous: core::ptr::null_mut(), next: head });
            if !head.is_null() { (*head).previous = node; }
        }
        OWNED_ATFORK_HEAD.store(node, Ordering::Relaxed);
        unlock_registry();
        0
    }
}}

// Musl's `src/process/fork.c` object.
static_archive_member! { fork_source {
    /// Static-archive fallback for musl's private loader-atfork hook.
    ///
    /// Musl 1.2.6 `src/process/fork.c` publishes its inert `dummy(int)` through
    /// `weak_alias(dummy, __ldso_atfork)`.  A dynamically linked musl process
    /// instead gets the loader-owned locking body from `ldso/dynlink.c`, so a
    /// static archive consumer must retain this hidden weak spelling for
    /// a stronger loader or application definition to replace.
    ///
    /// This selected static runtime has no mutable loader lock graph.  Keep the
    /// fallback inert and do not route `fork` through it: doing so would falsely
    /// claim musl's dynamic-loader fork coordination.  The symbol is only the
    /// exact static archive-binding boundary, not loader admission, mapping,
    /// finalization, or a general atfork protocol.
    #[inline(never)]
    #[no_mangle]
    #[linkage = "weak"]
    pub unsafe extern "C" fn __ldso_atfork(_who: c_int) {}
    core::arch::global_asm!(".hidden __ldso_atfork");

    // musl fork.c `weak_alias(dummy, __fork_handler)`: in the installed static
    // archive, a program that never links pthread_atfork.c's member forks
    // with this inert handler walk.
    #[cfg(all(crabc_owned_static_sysroot, not(crabc_x86_dynamic_runtime)))]
    core::arch::global_asm!(
        ".text",
        ".p2align 4",
        "crabc_x86_fork_handler_dummy:",
        "ret",
        ".hidden __fork_handler",
        ".weak __fork_handler",
        ".set __fork_handler, crabc_x86_fork_handler_dummy",
    );

    /// Fork one selected owned task through Linux `fork=57`.
    ///
    /// Registered user callbacks run newest-first before internal locks. The
    /// paired internal transaction then blocks application signals, holds the
    /// selected worker list across the raw fork, and in a child transfers the
    /// calling worker's TSD/TLS identity into child-main state before dropping all
    /// inherited worker handles. The parent retains its untouched list. A raw
    /// Linux error follows the same parent completion path before this wrapper
    /// writes selected `errno` and returns `-1`.
    ///
    /// The caller is the owned initial task or one selected worker. The dynamic
    /// adapter first retains graph/callback ownership, then both linkage modes
    /// follow musl's key -> quick-exit -> atexit -> gettext -> locale -> BSD-random ->
    /// named-IPC -> stdio -> syslog -> timezone -> thread-list -> process-creation order. Parent/error completion releases that ownership
    /// before user hooks.
    /// The child keeps its FS image, adopts TSD/cleanup/robust/main-task state and
    /// then lets the loader re-root TLS/constructor ownership before any hook.
    #[no_mangle]
    pub unsafe extern "C" fn fork() -> c_int {
        let thread_pointer = pthread_identity::current_thread_pointer();
        let prepared_image = static_tls::is_initial_thread_pointer(thread_pointer)
            || pthread_create_join::is_current_selected_worker();
        #[cfg(crabc_x86_owned_runtime)]
        if !prepared_image && !is_raw_fork_image_caller(thread_pointer) {
            return c_status(-EAGAIN);
        }
        #[cfg(not(crabc_x86_owned_runtime))]
        if !prepared_image {
            return c_status(-EAGAIN);
        }
        unsafe { __fork_handler(-1) };
        let mut saved_signal_mask = 0_u64;
        // SAFETY: this private fork transaction restores the exact one-word mask
        // on every parent, child, and raw-error completion path below.
        unsafe { signal_execution::block_application_signals(&mut saved_signal_mask) };
        // Allocator setup needs the pthread-key lock taken below, so another
        // task must not be able to start it once this fork holds that lock.
        #[cfg(all(crabc_owned_mimalloc_lifecycle, not(feature = "native-mimalloc-shadow")))]
        if prepared_image && pthread_create_join::fork_has_other_runtime_tasks() {
            unsafe { __crabc_allocator_atfork(-2) };
        }
        #[cfg(crabc_x86_dynamic_runtime)]
        let loader_callback_lock = pthread_create_join::fork_has_other_runtime_tasks();
        #[cfg(crabc_x86_dynamic_runtime)]
        let Some(loader_fork) = (unsafe { static_tls::prepare_fork(loader_callback_lock) }) else {
            let _ = c_status(-EAGAIN);
            unsafe {
                signal_execution::restore_application_signals(&saved_signal_mask);
                __fork_handler(0);
            }
            return c_status(-EAGAIN);
        };
        // Musl's private pthread-key owner precedes the thread-list lock. Holding
        // it through raw fork makes the copied key metadata and caller values one
        // coherent child snapshot rather than clearing an inherited partial lock.
        pthread_tsd::pthread_fork_prepare();
        #[cfg(crabc_x86_owned_runtime)]
        unsafe { crate::x86_64_static_c_abi::owned_aio::atfork(-1) };
        #[cfg(crabc_x86_owned_runtime)]
        unsafe {
            // Musl `fork.c` locks __at_quick_exit_lockptr after pthread-key
            // metadata, then __atexit_lockptr, __gettext_lockptr,
            // __locale_lockptr and __random_lockptr, before named IPC and stdio.
            crate::x86_64_static_c_abi::owned_quick_exit::pthread_fork_prepare();
            ordinary_exit_registry::pthread_fork_prepare();
            crate::x86_64_static_c_abi::gettext_catalog::pthread_fork_prepare();
            crate::x86_64_static_c_abi::locale_multibyte::pthread_fork_prepare();
            crate::x86_64_static_c_abi::bsd_random::pthread_fork_prepare();
            crate::x86_64_static_c_abi::owned_named_ipc::pthread_fork_prepare();
            crate::x86_64_static_c_abi::stdio_standard::pthread_fork_prepare();
            crate::x86_64_static_c_abi::owned_syslog::pthread_fork_prepare();
            crate::x86_64_static_c_abi::owned_timezone::pthread_fork_prepare();
        }
        pthread_create_join::pthread_fork_prepare();
        #[cfg(all(crabc_x86_owned_runtime, crabc_x86_dynamic_runtime))]
        let (result, deferred_child_registry_reset) = unsafe {
            fork_without_handlers_deferred_registry_reset(prepared_image)
        };
        #[cfg(all(crabc_x86_owned_runtime, not(crabc_x86_dynamic_runtime)))]
        let result = unsafe { fork_without_handlers(prepared_image) };
        #[cfg(not(crabc_x86_owned_runtime))]
        let result = unsafe { raw_selected_fork() };
        // Parent hooks observe the kernel error, even though the raw syscall
        // does not set C errno. The return path restores it if a hook changed it.
        let _ = c_status(result);
        if result == 0 {
            #[cfg(not(crabc_x86_owned_runtime))]
            let child_tid = unsafe { pthread_create_join::register_fork_child_kernel_tid() };
            // SAFETY: the copied list lock retains the inherited caller control
            // while this first child-only TSD transfer runs. It also clears the
            // copied TSD lock, whose parent owner cannot exist in this child.
            #[cfg(not(crabc_x86_owned_runtime))]
            if !unsafe { pthread_tsd::adopt_current_values_after_fork() }
                || !static_tls::adopt_current_thread_after_fork()
            {
                crate::x86_64_static_c_abi::immediate_termination::_Exit(127)
            }
            // SAFETY: the child now has its caller's main TSD/TLS identity. Drop
            // inherited worker handles and the copied list lock before callbacks.
            #[cfg(not(crabc_x86_owned_runtime))]
            unsafe { pthread_create_join::pthread_fork_child(child_tid) };
            #[cfg(crabc_x86_owned_runtime)]
            unsafe {
                // `fork.c` completes its private atfork locks forward: the copied
                // quick-exit guard, then named IPC/stdio-family state.
                crate::x86_64_static_c_abi::owned_quick_exit::pthread_fork_child();
                ordinary_exit_registry::pthread_fork_child();
                crate::x86_64_static_c_abi::gettext_catalog::pthread_fork_child();
                crate::x86_64_static_c_abi::locale_multibyte::pthread_fork_child();
                crate::x86_64_static_c_abi::bsd_random::pthread_fork_child();
                crate::x86_64_static_c_abi::owned_named_ipc::pthread_fork_child();
                crate::x86_64_static_c_abi::stdio_standard::pthread_fork_child();
                crate::x86_64_static_c_abi::owned_syslog::pthread_fork_child();
                crate::x86_64_static_c_abi::owned_timezone::pthread_fork_child();
                // The inner transaction already preserved caller TSD before
                // changing main identity. Complete only the outer key lock here,
                // after owned locks and before the loader, as in musl fork.c.
                pthread_tsd::pthread_fork_child();
            }
            #[cfg(crabc_x86_dynamic_runtime)]
            unsafe {
                // The inner transaction already repaired only caller identity,
                // TSD, robust-list, and signal targets. Re-root loader ownership
                // while the copied selected-worker registry remains locked, then
                // make that libc registry unreachable in the sole child.
                loader_fork.complete(true);
                let Some(reset) = deferred_child_registry_reset else {
                    crate::x86_64_static_c_abi::immediate_termination::_Exit(127)
                };
                reset.complete();
            }
        } else {
            // SAFETY: this completes the parent side of the exact list-lock pair
            // on both a successful parent return and a raw fork failure.
            unsafe { pthread_create_join::pthread_fork_parent() };
            #[cfg(crabc_x86_owned_runtime)]
            unsafe {
                // `fork.c` completes its private atfork locks forward before user
                // parent callbacks: quick-exit, then named IPC/stdio.
                crate::x86_64_static_c_abi::owned_quick_exit::pthread_fork_parent();
                ordinary_exit_registry::pthread_fork_parent();
                crate::x86_64_static_c_abi::gettext_catalog::pthread_fork_parent();
                crate::x86_64_static_c_abi::locale_multibyte::pthread_fork_parent();
                crate::x86_64_static_c_abi::bsd_random::pthread_fork_parent();
                crate::x86_64_static_c_abi::owned_named_ipc::pthread_fork_parent();
                crate::x86_64_static_c_abi::stdio_standard::pthread_fork_parent();
                crate::x86_64_static_c_abi::owned_syslog::pthread_fork_parent();
                crate::x86_64_static_c_abi::owned_timezone::pthread_fork_parent();
            }
            // SAFETY: this is the matching outer key-metadata completion after
            // every parent-side raw fork result.
            #[cfg(crabc_x86_owned_runtime)]
            unsafe { crate::x86_64_static_c_abi::owned_aio::atfork(0) };
            unsafe { pthread_tsd::pthread_fork_parent() };
            #[cfg(crabc_x86_dynamic_runtime)]
            unsafe { loader_fork.complete(false) };
        }
        // SAFETY: this restores the caller's saved application mask after all
        // child or parent internal state has reached a callable form.
        unsafe { signal_execution::restore_application_signals(&saved_signal_mask) };
        unsafe { __fork_handler(if result == 0 { 1 } else { 0 }) };
        c_status(result)
    }
}}

// Musl's `src/aio/aio.c` object.
#[cfg(not(crabc_x86_owned_runtime))]
static_archive_member! { aio_source {
    /// Static-archive fallback for musl's private AIO-atfork hook.
    ///
    /// Musl 1.2.6 `src/process/fork.c` exposes its inert `dummy(int)` through
    /// `weak_alias(dummy, __aio_atfork)`. Its separate `src/aio/aio.c` object
    /// supplies the strong AIO lock-and-task-coordination body only when that
    /// optional AIO support is linked. Preserve the weak static binding next to
    /// the selected `fork` owner so a stronger application or runtime spelling
    /// can replace it.
    ///
    /// The owned fork and _Fork transitions call this exact seam in source
    /// order. The fallback selects no queues, cancellation or descriptor
    /// coordination; those require the future strong owned AIO implementation.
    #[cfg(not(crabc_x86_owned_runtime))]
    #[inline(never)]
    #[no_mangle]
    #[linkage = "weak"]
    pub unsafe extern "C" fn __aio_atfork(_who: c_int) {}
}}

/// How the native allocator crosses one raw process copy.
///
/// `_Fork` takes an unprepared image: one ordinary epoch entry keeps terminal
/// transfer from racing the copy, and the child repairs no vanished owner, so
/// a multithreaded caller's child keeps only POSIX's async-signal-safe
/// operations. Full `fork` instead drains and preflights every allocator
/// owner under its held worker-list lock, then repairs every vanished owner
/// in the child before anything can allocate, so all ordinary allocation
/// works in the child and in its child hooks. Both are allocation-free.
#[cfg(feature = "native-mimalloc-shadow")]
enum NativeAllocatorCopy {
    Unprepared(NativeAllocatorRawForkCopyGuard),
    Prepared(NativeAllocatorForkQuiescence<'static>),
}

#[cfg(feature = "native-mimalloc-shadow")]
impl NativeAllocatorCopy {
    /// Refusal (a closing terminal writer, or a prepared owner that is
    /// retained or inside a foreign diagnostic/deferred-free callback) means
    /// the caller must complete its paired locks and report `EAGAIN` without
    /// issuing the syscall.
    ///
    /// # Safety
    /// All signals are blocked and the process lock is held. `prepared`
    /// requires the full `fork` lock sequence, including the worker-list lock.
    unsafe fn begin(prepared: bool) -> Option<Self> {
        if prepared {
            unsafe { pthread_create_join::begin_prepared_fork_native_allocator_quiescence() }
                .ok().map(Self::Prepared)
        } else {
            unsafe { begin_native_allocator_raw_fork_copy() }.ok().map(Self::Unprepared)
        }
    }

    /// Reopen allocation in the parent (including raw syscall failure)
    /// before any parent lock is released or hook runs.
    fn complete_parent(self) {
        match self {
            Self::Unprepared(copy) => copy.complete_parent(),
            // Reopening an exact closed generation fails only once the epoch
            // counter is exhausted; the allocator then stays sealed and later
            // allocation reports ENOMEM rather than resuming unrepaired.
            Self::Prepared(interval) => { let _ = unsafe { interval.resume_parent() }; }
        }
    }

    /// Completes the copy in the sole child. Call first after the syscall
    /// returns zero, while the copied caller control and worker registry are
    /// unchanged. `false` requires immediate fail-stop.
    unsafe fn complete_child(self) -> bool {
        match self {
            // Drop the copied admission while its current descriptor is still
            // mapped: caller adoption may discard copied TLS/list roots.
            Self::Unprepared(copy) => unsafe { copy.complete_child() }.is_ok(),
            Self::Prepared(interval) => unsafe {
                pthread_create_join::repair_prepared_fork_native_allocator_child(interval)
            },
        }
    }
}

/// Musl 1.2.6 `src/process/_Fork.c`: all-signal/abort-lock transaction.
/// The captured control belongs to this executing task, so child adoption
/// never waits on or traverses a possibly interrupted worker registry. The
/// child keeps its FS image and copies only caller-owned TSD representation;
/// copied key, loader and application locks are not repaired here.
///
/// `prepared_allocator` is true only for full `fork` from a prepared image,
/// whose caller already holds the worker-list lock, and selects the native
/// allocator's prepared copy and child repair. `_Fork` and a full `fork` in a
/// raw-fork image pass false: that child repairs no allocator owner (see
/// [`NativeAllocatorCopy`] and [`is_raw_fork_image_caller`]).
#[cfg(crabc_x86_owned_runtime)]
unsafe fn fork_without_handlers(
    #[allow(unused_variables)]
    prepared_allocator: bool,
) -> i64 {
    let mut saved = 0_u64;
    unsafe { signal_execution::block_all_signals(&mut saved) };
    let caller = unsafe { pthread_create_join::capture_process_child_caller() };
    unsafe { super::owned_process_lock::pthread_fork_prepare() };
    // The allocator copy interval is the last step before the syscall.
    // Refusal is a synthetic raw-fork error: complete the source
    // abort-lock/signal pair and let a full `fork` take its unchanged outer
    // parent-handler route. Do not call the syscall after refusal.
    #[cfg(feature = "native-mimalloc-shadow")]
    let Some(allocator_copy) = (unsafe { NativeAllocatorCopy::begin(prepared_allocator) }) else {
        unsafe {
            super::owned_process_lock::pthread_fork_parent();
            signal_execution::restore_application_signals(&saved);
        }
        return -EAGAIN;
    };
    // Last before the copy: the owners of every lock above may allocate.
    #[cfg(all(crabc_owned_mimalloc_lifecycle, not(feature = "native-mimalloc-shadow")))]
    if prepared_allocator {
        unsafe { __crabc_allocator_atfork(-1) };
    }
    #[cfg(feature = "owned-bitmap-allocator")]
    if prepared_allocator {
        // SAFETY: the full fork path holds the worker list and blocks signals until after the copy.
        unsafe { crabc_allocator::abi::before_fork() };
    }
    let result = unsafe { raw_selected_fork() };
    #[cfg(feature = "owned-bitmap-allocator")]
    if prepared_allocator {
        // SAFETY: release on both sides and on error before child repair or callbacks.
        unsafe {
            if result == 0 {
                crabc_allocator::abi::after_fork_child();
            } else {
                crabc_allocator::abi::after_fork_parent();
            }
        }
    }
    if result == 0 {
        #[cfg(all(crabc_owned_mimalloc_lifecycle, not(feature = "native-mimalloc-shadow")))]
        unsafe { __crabc_allocator_atfork(1) };
        // Complete the allocator copy first, while the copied caller control
        // and worker registry are unchanged: `adopt_process_child_caller`
        // may discard copied TLS/list roots. Failure may not continue.
        #[cfg(feature = "native-mimalloc-shadow")]
        if !unsafe { allocator_copy.complete_child() } {
            unsafe { super::immediate_termination::_Exit(127) }
        }
        unsafe {
            pthread_create_join::adopt_process_child_caller(caller);
            super::owned_process_lock::pthread_fork_child();
            // Source __post_Fork calls AIO after thread repair and abort
            // unlock, before restoring the nested all-signal mask.
            super::owned_aio::atfork(1);
        }
    } else {
        #[cfg(all(crabc_owned_mimalloc_lifecycle, not(feature = "native-mimalloc-shadow")))]
        unsafe { __crabc_allocator_atfork(0) };
        #[cfg(feature = "native-mimalloc-shadow")]
        allocator_copy.complete_parent();
        unsafe { super::owned_process_lock::pthread_fork_parent() };
    }
    unsafe { signal_execution::restore_application_signals(&saved) };
    result
}

/// Dynamic full `fork` keeps the same inner signal/abort/AIO transaction as
/// `_Fork`, but returns exactly one private registry-reset capability to its
/// already-prepared loader transaction. The child still repairs its TID, TSD,
/// main pointer, robust list, and signal target before abort unlock and AIO;
/// only the selected-worker registry/task reset waits for loader completion.
#[cfg(all(crabc_x86_owned_runtime, crabc_x86_dynamic_runtime))]
unsafe fn fork_without_handlers_deferred_registry_reset(
    #[allow(unused_variables)]
    prepared_allocator: bool,
) -> (i64, Option<pthread_create_join::DeferredProcessChildRegistryReset>) {
    let mut saved = 0_u64;
    unsafe { signal_execution::block_all_signals(&mut saved) };
    let caller = unsafe { pthread_create_join::capture_process_child_caller() };
    unsafe { super::owned_process_lock::pthread_fork_prepare() };
    // Full `fork` holds the worker-list lock, so it takes the prepared
    // allocator copy unless its caller runs in a raw-fork image (see
    // [`is_raw_fork_image_caller`]). The full dynamic parent/error route
    // below owns loader and atfork completion after this inner
    // process-lock/signal pair has been restored.
    #[cfg(feature = "native-mimalloc-shadow")]
    let Some(allocator_copy) = (unsafe { NativeAllocatorCopy::begin(prepared_allocator) }) else {
        unsafe {
            super::owned_process_lock::pthread_fork_parent();
            signal_execution::restore_application_signals(&saved);
        }
        return (-EAGAIN, None);
    };
    // Last before the copy: the owners of every lock above may allocate.
    #[cfg(all(crabc_owned_mimalloc_lifecycle, not(feature = "native-mimalloc-shadow")))]
    if prepared_allocator {
        unsafe { __crabc_allocator_atfork(-1) };
    }
    #[cfg(feature = "owned-bitmap-allocator")]
    if prepared_allocator {
        // SAFETY: the full fork path holds the worker list and blocks signals through the copy.
        unsafe { crabc_allocator::abi::before_fork() };
    }
    let result = unsafe { raw_selected_fork() };
    #[cfg(feature = "owned-bitmap-allocator")]
    if prepared_allocator {
        if result == 0 {
            // SAFETY: this child completes the allocator transaction before caller repair.
            unsafe { crabc_allocator::abi::after_fork_child() };
        } else {
            // SAFETY: both parent and syscall failure complete the acquired transaction.
            unsafe { crabc_allocator::abi::after_fork_parent() };
        }
    }
    let mut deferred = None;
    if result == 0 {
        #[cfg(all(crabc_owned_mimalloc_lifecycle, not(feature = "native-mimalloc-shadow")))]
        unsafe { __crabc_allocator_atfork(1) };
        #[cfg(feature = "native-mimalloc-shadow")]
        if !unsafe { allocator_copy.complete_child() } {
            unsafe { super::immediate_termination::_Exit(127) }
        }
        unsafe {
            deferred = Some(pthread_create_join::prepare_process_child_caller(caller));
            super::owned_process_lock::pthread_fork_child();
            // Source __post_Fork calls AIO after thread repair and abort
            // unlock, before restoring the nested all-signal mask.
            super::owned_aio::atfork(1);
        }
    } else {
        #[cfg(all(crabc_owned_mimalloc_lifecycle, not(feature = "native-mimalloc-shadow")))]
        unsafe { __crabc_allocator_atfork(0) };
        #[cfg(feature = "native-mimalloc-shadow")]
        allocator_copy.complete_parent();
        unsafe { super::owned_process_lock::pthread_fork_parent() };
    }
    unsafe { signal_execution::restore_application_signals(&saved) };
    (result, deferred)
}

// Musl's `src/process/_Fork.c` object.
#[cfg(crabc_x86_owned_runtime)]
static_archive_member! { _Fork_source {
    /// Fork the initialized owned task without invoking pthread_atfork handlers.
    ///
    /// This is musl's minimal async-signal-safe process transition. It preserves
    /// caller TLS and identity but does not make copied allocator, loader, key or
    /// application locks callable. A multithreaded parent's child uses permitted
    /// async-signal-safe operations through exec or immediate `_Exit`.
    ///
    /// # Safety
    /// The caller executes on an initialized owned main or pthread task. In the
    /// child it must obey the post-fork async-signal-safe execution restrictions.
    #[cfg(crabc_x86_owned_runtime)]
    #[no_mangle]
    pub unsafe extern "C" fn _Fork() -> c_int {
        c_status(unsafe { fork_without_handlers(false) })
    }
}}

/// Whether an otherwise unadmitted `fork` caller is the sole task of a
/// process image copied by a raw `syscall(SYS_fork)` (or `clone` without
/// `CLONE_VM`) from an owned task.
///
/// Musl's `fork` identifies its caller only by the thread pointer, so it
/// succeeds in such an image. Here the normal admission additionally matches
/// the recorded Linux TID, which the raw child no longer has. The raw image
/// is recognized instead by an owned `%fs` identity (the inherited initial
/// thread pointer, or a worker's published cancellation cache) on a
/// thread-group leader: a foreign `CLONE_THREAD` task that copied an owned
/// TLS base is never its group's leader, so it stays rejected.
///
/// A raw image was never prepared: no libc lock transaction or allocator
/// quiescence surrounded its copy, and vanished parent threads were never
/// repaired. Its `fork` therefore still takes the unprepared allocator copy
/// ([`NativeAllocatorCopy::Unprepared`] under the native allocator) rather
/// than claiming the prepared-fork child contract; the libc child identity,
/// TSD, robust-list and registry repair is the same as for a prepared caller.
#[cfg(crabc_x86_owned_runtime)]
fn is_raw_fork_image_caller(thread_pointer: *mut u8) -> bool {
    if thread_pointer.is_null() {
        return false;
    }
    // SAFETY: getpid/gettid take no arguments and only report identities.
    let (process, task) = unsafe {
        (
            super::raw_syscall::syscall0(super::raw_syscall::SYS_GETPID),
            super::raw_syscall::syscall0(super::raw_syscall::SYS_GETTID),
        )
    };
    process > 0
        && process == task
        && (static_tls::is_inherited_initial_thread_pointer(thread_pointer)
            || !pthread_identity::current_selected_cancellation_state().is_null())
}

