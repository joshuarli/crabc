//! Internal allocation entry points, retained as Rust functions for the donor tests.
// `inline(never)`: LTO would copy the fast paths into their callers, which adds megabytes.

#[cfg(test)]
use core::ffi::c_int;
use core::ffi::c_void;
#[cfg(test)]
use core::ptr;

#[cfg(test)]
use crate::arena::{self, Traits};
use crate::block::{self, EINVAL, Target};
#[cfg(test)]
use crate::heap::MAIN;
#[cfg(test)]
use crate::page::Page;
#[cfg(test)]
use crate::report::{Misuse, misuse};
#[cfg(test)]
use crate::thread;
#[cfg(test)]
use crate::scavenger;

#[cfg(test)]
pub use crate::arena::Arena;
#[cfg(test)]
pub use crate::heap::Heap;

/// A block of more than 8 bytes is aligned to this without asking.
pub const MI_MAX_ALIGN_SIZE: usize = 16;

pub mod inlined {
    use super::*;

    #[inline(always)]
    pub fn malloc(size: usize) -> *mut c_void {
        block::allocate::<false>(None, size, 1)
    }

    #[inline(always)]
    pub unsafe fn free(p: *mut c_void) {
        // SAFETY: caller contract.
        unsafe { block::free(p) }
    }

    /// Ignores a block of another allocator.
    #[inline(always)]
    #[cfg(test)]
    pub unsafe fn free_unless_foreign(p: *mut c_void) {
        // SAFETY: caller contract.
        unsafe { block::free_unless_foreign(p) }
    }
}

#[inline(always)]
pub(crate) fn must_use_aligned_alloc(size: usize, align: usize) -> bool {
    align > MI_MAX_ALIGN_SIZE || (align > 8 && size <= 8)
}

/// Takes the shorter path of `mi_malloc` where that aligns enough.
#[inline(always)]
pub fn mi_malloc_auto_align(size: usize, align: usize) -> *mut c_void {
    match must_use_aligned_alloc(size, align) {
        true => mi_malloc_aligned(size, align),
        false => mi_malloc(size),
    }
}

#[inline(always)]
pub fn mi_zalloc_auto_align(size: usize, align: usize) -> *mut c_void {
    match must_use_aligned_alloc(size, align) {
        true => mi_zalloc_aligned(size, align),
        false => mi_zalloc(size),
    }
}

#[inline(always)]
#[cfg(test)]
pub fn mi_heap_malloc_auto_align(heap: &'static Heap, size: usize, align: usize) -> *mut c_void {
    match must_use_aligned_alloc(size, align) {
        true => mi_heap_malloc_aligned(heap, size, align),
        false => mi_heap_malloc(heap, size),
    }
}

#[inline(always)]
fn allocate_aligned<const ZERO: bool>(heap: Target, size: usize, align: usize) -> *mut c_void {
    match align.is_power_of_two() {
        true => block::allocate::<ZERO>(heap, size, align),
        false => block::fail(EINVAL),
    }
}

#[inline(always)]
unsafe fn reallocate_aligned(
    heap: Target,
    p: *mut c_void,
    size: usize,
    align: usize,
) -> *mut c_void {
    match align.is_power_of_two() {
        // SAFETY: caller contract.
        true => unsafe { block::reallocate(heap, p, size, align) },
        false => block::fail(EINVAL),
    }
}

#[inline(never)]
pub fn mi_malloc(size: usize) -> *mut c_void {
    inlined::malloc(size)
}

#[inline(never)]
pub fn mi_zalloc(size: usize) -> *mut c_void {
    block::allocate::<true>(None, size, 1)
}

#[cfg(test)]
pub fn mi_calloc(count: usize, size: usize) -> *mut c_void {
    mi_zalloc(count.saturating_mul(size))
}

#[inline(never)]
pub fn mi_malloc_aligned(size: usize, align: usize) -> *mut c_void {
    allocate_aligned::<false>(None, size, align)
}

#[inline(never)]
pub fn mi_zalloc_aligned(size: usize, align: usize) -> *mut c_void {
    allocate_aligned::<true>(None, size, align)
}

#[inline(never)]
pub unsafe fn mi_free(p: *mut c_void) {
    // SAFETY: caller contract.
    unsafe { inlined::free(p) }
}

/// Ends the process if the block is shorter than `size` or not aligned to `align`.
#[cfg(test)]
pub unsafe fn mi_free_size_aligned(p: *mut c_void, size: usize, align: usize) {
    // SAFETY: caller contract.
    unsafe {
        if !p.is_null() && (size > mi_usable_size(p) || !p.addr().is_multiple_of(align)) {
            misuse(Misuse::WrongSize, p.addr());
        }
        mi_free(p);
    }
}

#[inline(never)]
pub unsafe fn mi_realloc(p: *mut c_void, size: usize) -> *mut c_void {
    // SAFETY: caller contract.
    unsafe { block::reallocate(None, p, size, 1) }
}

#[inline(never)]
pub unsafe fn mi_realloc_aligned(p: *mut c_void, size: usize, align: usize) -> *mut c_void {
    // SAFETY: caller contract.
    unsafe { reallocate_aligned(None, p, size, align) }
}

/// `p` if it has room for `size` bytes without moving, or else null.
#[cfg(test)]
pub unsafe fn mi_expand(p: *mut c_void, size: usize) -> *mut c_void {
    // SAFETY: caller contract.
    match !p.is_null() && unsafe { block::expand(p, size) } {
        true => ptr::with_exposed_provenance_mut(p.addr()),
        false => ptr::null_mut(),
    }
}

#[inline(never)]
pub unsafe fn mi_usable_size(p: *const c_void) -> usize {
    // SAFETY: caller contract.
    unsafe { block::usable_size(p) }
}

/// The size of the block that a request for `size` bytes gets.
pub fn mi_good_size(size: usize) -> usize {
    block::good_size(size)
}

/// Never dereferences `p`.
#[inline(never)]
#[cfg(test)]
pub fn mi_is_in_heap_region(p: *const c_void) -> bool {
    Page::containing(p.addr()).is_some()
        || arena::containing(p.addr()).is_some_and(|it| it.is_in_use(p.addr()))
}

#[cfg(test)]
pub fn mi_heap_new() -> Option<&'static Heap> {
    Heap::new(None)
}

#[cfg(test)]
pub fn mi_heap_new_in_arena(arena: Option<&'static Arena>) -> Option<&'static Heap> {
    Heap::new(arena)
}

/// The heap of `mi_malloc`.
#[cfg(test)]
pub fn mi_heap_main() -> &'static Heap {
    &MAIN
}

/// # Safety
/// Neither the heap nor any of its blocks may be used again.
#[cfg(test)]
pub unsafe fn mi_heap_destroy(heap: &'static Heap) {
    // SAFETY: caller contract.
    unsafe { heap.destroy() }
}

#[inline(never)]
#[cfg(test)]
pub fn mi_heap_malloc(heap: &'static Heap, size: usize) -> *mut c_void {
    block::allocate::<false>(Some(heap), size, 1)
}

#[inline(never)]
#[cfg(test)]
pub fn mi_heap_malloc_aligned(
    heap: &'static Heap,
    size: usize,
    align: usize,
) -> *mut c_void {
    allocate_aligned::<false>(Some(heap), size, align)
}

#[inline(never)]
#[cfg(test)]
pub fn mi_heap_zalloc_aligned(heap: &'static Heap, size: usize, align: usize) -> *mut c_void {
    allocate_aligned::<true>(Some(heap), size, align)
}

#[cfg(test)]
pub unsafe fn mi_heap_realloc(
    heap: &'static Heap,
    p: *mut c_void,
    size: usize,
) -> *mut c_void {
    // SAFETY: caller contract.
    unsafe { mi_heap_realloc_aligned(heap, p, size, 1) }
}

/// The result is in `heap`, whichever heap `p` is in.
#[inline(never)]
#[cfg(test)]
pub unsafe fn mi_heap_realloc_aligned(
    heap: &'static Heap,
    p: *mut c_void,
    size: usize,
    align: usize,
) -> *mut c_void {
    // SAFETY: caller contract.
    unsafe { reallocate_aligned(Some(heap), p, size, align) }
}

/// The size of all its live blocks. Looks at every page.
#[cfg(test)]
pub fn mi_heap_allocated_bytes(heap: &'static Heap) -> usize {
    let mut total = 0;
    heap.for_each_page(&mut |page| total += page.allocated_bytes());
    total
}

/// Releases the calling thread's empty pages. With `force`, gives the system all free slices at once.
#[cfg(test)]
pub fn mi_heap_collect(heap: &'static Heap, force: bool) {
    heap.collect(force);
    match force {
        true => arena::purge(true),
        false => scavenger::purge_if_due(),
    }
}

#[cfg(test)]
pub fn mi_collect(force: bool) {
    mi_heap_collect(&MAIN, force);
}

/// # Safety
/// The range must be private anonymous memory that stays mapped, is as the arguments say and is used by nothing else.
#[cfg(test)]
pub unsafe fn mi_manage_os_memory_ex(
    start: *mut c_void,
    size: usize,
    is_committed: bool,
    is_pinned: bool,
    is_zero: bool,
    _numa_node: c_int,
    is_exclusive: bool,
    out: &mut Option<&'static Arena>,
) -> bool {
    thread::init_process();
    let traits = Traits {
        is_committed,
        is_pinned,
        is_zero,
        is_exclusive,
    };
    // SAFETY: caller contract.
    *out = unsafe { Arena::adopt(start.expose_provenance(), size, traits) };
    out.is_some()
}

/// Gives the system the free memory in the calling thread's pages.
#[cfg(test)]
pub fn mi_on_thread_idle() {
    scavenger::sweep_this_thread();
}
