//! Internal C calling convention. All symbols remain Rust-mangled.
//! Call initialize with AT_PAGESZ after static TLS setup and before any use.

use core::ffi::{c_int, c_void};
use crate::block::{self, EINVAL, ENOMEM};
use crate::{os, thread};

const NATURAL: usize = 16;

/// Allocate at least one byte at fundamental C alignment, returning null on failure.
pub extern "C" fn malloc(size: usize) -> *mut c_void {
    block::allocate::<false>(None, size.max(1), NATURAL)
}

/// Allocate a zeroed array, returning null and setting ENOMEM on overflow or exhaustion.
pub extern "C" fn calloc(count: usize, size: usize) -> *mut c_void {
    match count.checked_mul(size) {
        Some(total) => block::allocate::<true>(None, total.max(1), NATURAL),
        None => block::fail(ENOMEM),
    }
}

/// # Safety
/// Pass null or transfer exclusive ownership of a live block from this allocator.
pub unsafe extern "C" fn free(p: *mut c_void) {
    // SAFETY: the caller releases this block.
    unsafe { block::free(p) }
}

/// # Safety
/// Pass null or a live block from this allocator, exclusively owned by the caller.
/// Success consumes the old block. Failure leaves it live and unchanged.
pub unsafe extern "C" fn realloc(p: *mut c_void, size: usize) -> *mut c_void {
    // SAFETY: the caller owns the block and the requested alignment is a power of two.
    unsafe { block::reallocate(None, p, size.max(1), NATURAL) }
}

/// # Safety
/// The ownership and failure contract is the same as for realloc.
pub unsafe extern "C" fn reallocarray(p: *mut c_void, count: usize, size: usize) -> *mut c_void {
    match count.checked_mul(size) {
        // SAFETY: the caller provides the realloc contract.
        Some(total) => unsafe { realloc(p, total) },
        None => block::fail(ENOMEM),
    }
}

/// # Safety
/// Pass null or a live block from this allocator, kept live for this call.
pub unsafe extern "C" fn malloc_usable_size(p: *const c_void) -> usize {
    // SAFETY: the caller keeps the block live.
    unsafe { block::usable_size(p) }
}

/// Accept zero as natural alignment and arbitrary sizes, as in the existing libc boundary.
pub extern "C" fn aligned_alloc(align: usize, size: usize) -> *mut c_void {
    if align != 0 && !align.is_power_of_two() {
        return block::fail(EINVAL);
    }
    if align >= (1usize << 31) * NATURAL || size.checked_add(align).is_none() {
        return block::fail(ENOMEM);
    }
    block::allocate::<false>(None, size.max(1), align.max(NATURAL))
}

/// # Safety
/// A non-null out pointer must be aligned, exclusively owned and writable for one pointer.
pub unsafe extern "C" fn posix_memalign(out: *mut *mut c_void, align: usize, size: usize) -> c_int {
    if out.is_null() || align < size_of::<*mut c_void>() {
        return EINVAL;
    }
    let p = aligned_alloc(align, size);
    if p.is_null() {
        return if align.is_power_of_two() { ENOMEM } else { EINVAL };
    }
    // SAFETY: the caller provided one writable pointer, written only on success.
    unsafe { out.write(p) };
    0
}

/// Give free pages back to the kernel when this thread goes idle.
pub extern "C" fn thread_idle() {
    crate::scavenger::sweep_this_thread();
}

/// Release the current thread's heap record after its last allocation.
pub extern "C" fn thread_exit() {
    let current = os::tls::get();
    if current.is_started() {
        current.end();
    }
}

/// # Safety
/// Exclude simultaneous fork calls. Follow this call with after_fork_child in the child
/// and with after_fork_parent in the parent, also if fork failed.
/// Initialize first. Do not allocate or invoke foreign callbacks between these two calls.
pub unsafe extern "C" fn before_fork() {
    thread::fork::prepare();
}

/// # Safety
/// Must follow before_fork in the same thread and process, including on fork failure.
pub unsafe extern "C" fn after_fork_parent() {
    thread::fork::parent();
}

/// Lets the child reuse the pages of the threads that it did not inherit, once it frees in them.
///
/// # Safety
/// Must follow before_fork in the only thread of the child.
pub unsafe extern "C" fn after_fork_child() {
    thread::fork::child();
}
