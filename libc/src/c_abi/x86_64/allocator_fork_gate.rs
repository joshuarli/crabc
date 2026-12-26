//! Fork coordination for the locks of the pinned C mimalloc backend.
//!
//! Upstream mimalloc v3.5.0 does nothing at fork. Its arena, page-map, heap
//! and one-time locks are ordinary mutexes, so a child forked while another
//! thread holds one inherits it locked forever, and the child's next slow
//! allocation never returns. Musl's `fork` holds its allocator lock across the
//! copy (`src/process/fork.c`, `__malloc_atfork`; `src/malloc/mallocng/glue.h`),
//! so its child may allocate. This module gives the C backend that contract
//! without a source change: the product builders compile it with
//! `-Dpthread_mutex_lock=__crabc_allocator_mutex_lock` and likewise for
//! trylock and unlock, which reach nothing but upstream's `mi_lock_t`.
//!
//! One word counts the lock operations in progress, including waiters. A
//! prepared `fork` closes the word only while that count is zero, copies the
//! process, and opens it again, so no thread is copied in the middle of a
//! one-time initialization either. While `fork` waits for zero, a thread that
//! is outside the allocator waits at the gate, and one that is already inside
//! passes, because it may need a second lock to finish. The wait is therefore
//! as long as the operations already begun, however many threads allocate.
//!
//! A thread stopped at the gate holds no allocator lock and none of libc's fork
//! locks, which `fork` owns by then. It may hold a stream's lock. Upstream takes
//! that of stderr inside a lock only to print a message, which it does only
//! when `MIMALLOC_SHOW_ERRORS` or `MIMALLOC_VERBOSE` asks for it; a thread that
//! allocates while it holds stderr can already deadlock with that without a
//! fork.
//!
//! The gate is the last thing `fork` acquires, because the owners of libc's
//! other fork locks may allocate while they hold them. Two allocator paths need
//! such a lock in turn: one-time setup creates a pthread key, and process
//! teardown deletes it. `fork` therefore finishes the setup before it takes its
//! first lock, and teardown retires the gate.
//!
//! Not covered: `_Fork` and raw process copies keep POSIX's
//! async-signal-safe-only child, as does a `fork` from a signal handler that
//! interrupted this same thread inside an allocator lock. Memory owned by the
//! vanished threads stays valid but is not reused. Upstream also clears one
//! abandoned-page bit for a few instructions without a lock; a copy taken
//! exactly there can still leave a later free of that page waiting.

use core::cell::Cell;
use core::ffi::{c_int, c_void};
use core::sync::atomic::{compiler_fence, AtomicU32, Ordering};

use super::{allocator_mimalloc_lifecycle, raw_syscall as sys};

/// A prepared fork is copying the process.
const CLOSED: u32 = 1 << 31;
/// A fork waits for the count to reach zero; only nested operations may enter.
const DRAINING: u32 = 1 << 30;
/// Process teardown has begun; no later fork may wait for the allocator.
const RETIRED: u32 = 1 << 29;
const COUNT: u32 = RETIRED - 1;
/// A count no real set of threads reaches or cancels.
const INTERRUPTED: u32 = 1 << 24;

const FUTEX_WAIT_PRIVATE: i64 = 128;
const FUTEX_WAKE_PRIVATE: i64 = 129;

static GATE: AtomicU32 = AtomicU32::new(0);

// How many allocator lock operations this thread is inside. Raised before the
// shared count and lowered after it, so a signal handler that interrupted this
// thread inside the allocator always sees it.
#[thread_local]
static DEPTH: Cell<u32> = Cell::new(0);

unsafe extern "C" {
    fn pthread_mutex_lock(mutex: *mut c_void) -> c_int;
    fn pthread_mutex_trylock(mutex: *mut c_void) -> c_int;
    fn pthread_mutex_unlock(mutex: *mut c_void) -> c_int;
}

core::arch::global_asm!(
    ".hidden __crabc_allocator_mutex_lock",
    ".hidden __crabc_allocator_mutex_trylock",
    ".hidden __crabc_allocator_mutex_unlock",
    ".hidden __crabc_allocator_atfork",
);

fn wait(observed: u32) {
    // SAFETY: the word is static, and a changed value returns immediately.
    unsafe { sys::syscall4(sys::SYS_FUTEX, GATE.as_ptr() as i64, FUTEX_WAIT_PRIVATE, i64::from(observed as i32), 0) };
}

fn wake_all() {
    // SAFETY: waking takes only the static word's address.
    unsafe { sys::syscall3(sys::SYS_FUTEX, GATE.as_ptr() as i64, FUTEX_WAKE_PRIVATE, i64::from(i32::MAX)) };
}

/// Whether a thread that found `observed` waits before it may count itself.
fn stopped(observed: u32, nested: bool) -> bool {
    observed & CLOSED != 0 || (!nested && observed & (DRAINING | RETIRED) == DRAINING)
}

fn enter() {
    let nested = DEPTH.get() != 0;
    enter_thread();
    let mut observed = GATE.load(Ordering::Relaxed);
    loop {
        if stopped(observed, nested) {
            wait(observed);
            observed = GATE.load(Ordering::Relaxed);
            continue;
        }
        match GATE.compare_exchange_weak(observed, observed + 1, Ordering::Acquire, Ordering::Relaxed) {
            Ok(_) => return,
            Err(current) => observed = current,
        }
    }
}

fn leave() {
    let previous = GATE.fetch_sub(1, Ordering::Release);
    if previous & DRAINING != 0 && previous & COUNT == 1 {
        wake_all();
    }
    leave_thread();
}

/// Mark this thread as inside the allocator for [`atfork`]'s own-thread check.
pub(super) fn enter_thread() {
    DEPTH.set(DEPTH.get() + 1);
    compiler_fence(Ordering::SeqCst);
}

/// Undo one [`enter_thread`].
pub(super) fn leave_thread() {
    compiler_fence(Ordering::SeqCst);
    DEPTH.set(DEPTH.get() - 1);
}

/// Stop later forks from waiting for the allocator, and release one that is.
///
/// Process teardown runs under an upstream one-time lock and deletes a pthread
/// key, whose lock a concurrent `fork` holds while it waits here.
pub(super) fn retire() {
    GATE.fetch_or(RETIRED, Ordering::Relaxed);
    wake_all();
}

/// Close the gate once no allocator lock operation is in progress.
fn close() {
    // A handler that interrupted this thread inside the allocator would wait
    // for itself. Its child keeps only async-signal-safe operations.
    if DEPTH.get() != 0 {
        return;
    }
    let mut observed = GATE.load(Ordering::Relaxed);
    while observed & RETIRED == 0 {
        if observed & COUNT == 0 {
            match GATE.compare_exchange_weak(observed, CLOSED, Ordering::Acquire, Ordering::Relaxed) {
                Ok(_) => return,
                Err(current) => observed = current,
            }
        } else if observed & DRAINING == 0 {
            observed = GATE.fetch_or(DRAINING, Ordering::Relaxed) | DRAINING;
        } else {
            wait(observed);
            observed = GATE.load(Ordering::Relaxed);
        }
    }
    // Teardown began first: let the threads stopped above continue.
    GATE.fetch_and(!DRAINING, Ordering::Relaxed);
    wake_all();
}

/// `fork`'s allocator phases, in the spirit of musl's `__malloc_atfork`.
///
/// -2: finish one-time setup before `fork` takes any lock, when other threads
/// could start it. -1: close the gate, last before the copy. 0: open it in the
/// parent, also after a failed or unprepared copy. 1: repair the child.
///
/// # Safety
/// Only the fork owner calls this. Phases -1 to 1 run with every signal
/// blocked and the process-creation lock held, so there is one copy at a time.
#[no_mangle]
pub unsafe extern "C" fn __crabc_allocator_atfork(phase: c_int) {
    match phase {
        -2 => {
            if DEPTH.get() == 0 {
                // SAFETY: this is an ordinary one-shot entry outside the allocator.
                unsafe { allocator_mimalloc_lifecycle::initialize() };
            }
        }
        -1 => close(),
        0 => {
            // An unprepared copy never closed the gate, and nothing else can.
            if GATE.load(Ordering::Relaxed) & CLOSED != 0 {
                GATE.fetch_and(!CLOSED, Ordering::Release);
                wake_all();
            }
        }
        // Only this thread survived. Counts of vanished threads would make a
        // later fork in the child wait forever.
        _ if DEPTH.get() == 0 => GATE.store(0, Ordering::Relaxed),
        // A handler forked in the middle of an allocator operation, whose part
        // in the count is unknown. Keep the count away from zero and let no
        // later fork wait for it.
        _ => GATE.store(RETIRED | INTERRUPTED, Ordering::Relaxed),
    }
}

/// # Safety
/// `mutex` is a live upstream `mi_lock_t`.
#[no_mangle]
pub unsafe extern "C" fn __crabc_allocator_mutex_lock(mutex: *mut c_void) -> c_int {
    enter();
    let result = unsafe { pthread_mutex_lock(mutex) };
    if result != 0 {
        leave();
    }
    result
}

/// # Safety
/// `mutex` is a live upstream `mi_lock_t`.
#[no_mangle]
pub unsafe extern "C" fn __crabc_allocator_mutex_trylock(mutex: *mut c_void) -> c_int {
    enter();
    let result = unsafe { pthread_mutex_trylock(mutex) };
    if result != 0 {
        leave();
    }
    result
}

/// # Safety
/// The caller holds `mutex` through one of the two functions above.
#[no_mangle]
pub unsafe extern "C" fn __crabc_allocator_mutex_unlock(mutex: *mut c_void) -> c_int {
    let result = unsafe { pthread_mutex_unlock(mutex) };
    leave();
    result
}
