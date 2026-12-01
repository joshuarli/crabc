use core::ffi::{c_int, c_void};

use super::errno;

core::arch::global_asm!(
    ".hidden __crabc_mallocng_malloc",
    ".hidden __crabc_mallocng_calloc",
    ".hidden __crabc_mallocng_free",
    ".hidden __crabc_mallocng_initialize",
    ".hidden __crabc_mallocng_fork",
);

unsafe extern "C" {
    fn __crabc_mallocng_malloc(size: usize) -> *mut c_void;
    fn __crabc_mallocng_calloc(count: usize, size: usize) -> *mut c_void;
    fn __crabc_mallocng_free(pointer: *mut c_void);
    fn __crabc_mallocng_initialize(auxv: *const usize);
    fn __crabc_mallocng_fork(who: c_int);
}

/// # Safety
/// The initial task has owned TLS and `auxv` is the validated kernel vector.
pub(super) unsafe fn initialize(auxv: *const usize) {
    // SAFETY: the caller has initialized owned TLS.
    let saved = unsafe { errno::get_errno() };
    // SAFETY: the caller supplies the validated initial auxiliary vector.
    unsafe { __crabc_mallocng_initialize(auxv) };
    // SAFETY: owned TLS belongs to this task.
    unsafe { errno::set_errno(saved) };
}

/// # Safety
/// A prepare call is paired with exactly one parent or child completion.
pub(super) unsafe fn fork(who: c_int) {
    // SAFETY: the caller maintains the paired fork transaction.
    unsafe { __crabc_mallocng_fork(who) };
}

/// # Safety
/// The caller has initialized owned TLS and allocator state.
pub(super) unsafe fn allocate_internal(size: usize) -> *mut c_void {
    // SAFETY: the caller has initialized owned TLS.
    let saved = unsafe { errno::get_errno() };
    // SAFETY: allocator initialization and TLS are complete.
    let pointer = unsafe { __crabc_mallocng_malloc(size) };
    // SAFETY: owned TLS belongs to this task.
    unsafe { errno::set_errno(if pointer.is_null() { 12 } else { saved }) };
    pointer
}

/// # Safety
/// The caller has initialized owned TLS and allocator state.
pub(super) unsafe fn allocate_zeroed_internal(size: usize) -> *mut c_void {
    // SAFETY: the caller has initialized owned TLS.
    let saved = unsafe { errno::get_errno() };
    // SAFETY: allocator initialization and TLS are complete.
    let pointer = unsafe { __crabc_mallocng_calloc(1, size) };
    // SAFETY: owned TLS belongs to this task.
    unsafe { errno::set_errno(if pointer.is_null() { 12 } else { saved }) };
    pointer
}

/// # Safety
/// The pointer is null or a live allocation from this allocator.
pub(super) unsafe fn deallocate_internal(pointer: *mut c_void) {
    // SAFETY: the caller has initialized owned TLS.
    let saved = unsafe { errno::get_errno() };
    // SAFETY: the caller provides a null or live allocator-owned pointer.
    unsafe { __crabc_mallocng_free(pointer) };
    // SAFETY: owned TLS belongs to this task.
    unsafe { errno::set_errno(saved) };
}
