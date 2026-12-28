use core::ptr::{self, with_exposed_provenance_mut as at};
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use crabc_core::{io, mm, rand, thread, time};

use super::Purged;
use crate::options::Opt;

unsafe extern "C" {
    safe fn __errno_location() -> *mut i32;
}

pub(crate) fn set_errno(value: i32) {
    // SAFETY: the hosting runtime provides writable errno for the calling thread.
    unsafe { __errno_location().write(value) };
}

static PAGE_SIZE: AtomicUsize = AtomicUsize::new(0);

/// Publish the Linux page size. Reject unsupported sizes or conflicting initialization.
///
/// # Safety
/// Supply the kernel's AT_PAGESZ before starting any allocator users, with static TLS active.
pub unsafe fn initialize(size: usize) -> bool {
    if !matches!(size, 4096 | 16384 | 65536) {
        return false;
    }
    match PAGE_SIZE.compare_exchange(0, size, Ordering::Release, Ordering::Relaxed) {
        Ok(_) => true,
        Err(current) => current == size,
    }
}

pub(crate) fn ready() -> bool {
    cfg!(test) || PAGE_SIZE.load(Ordering::Acquire) != 0
}

pub(crate) fn page_size() -> usize {
    let page = PAGE_SIZE.load(Ordering::Acquire);
    #[cfg(test)]
    if page == 0 {
        unsafe extern "C" {
            safe fn getauxval(key: usize) -> usize;
        }
        return getauxval(6);
    }
    assert_ne!(page, 0, "allocator requires AT_PAGESZ");
    page
}

pub(crate) fn thread_id() -> u32 {
    thread::gettid() as u32
}

const READ_WRITE: u32 = 3;
const PRIVATE_ANONYMOUS: u32 = 0x22;
const NORESERVE: u32 = 0x4000;

fn map(hint: usize, size: usize, protection: u32, flags: u32) -> Option<usize> {
    // SAFETY: anonymous, non-fixed mappings use no file and cannot replace other memory.
    let p = unsafe {
        mm::mmap_raw(ptr::without_provenance_mut(hint), size, protection, PRIVATE_ANONYMOUS | flags, -1, 0)
    }.ok()?;
    if p.is_null() {
        // SAFETY: no pointer to the mapping has escaped.
        unsafe { release(0, size) };
        return None;
    }
    Some(p.expose_provenance())
}

pub(crate) fn reserve(hint: usize, size: usize, commit: bool) -> Option<usize> {
    let start = map(hint, size, if commit { READ_WRITE } else { 0 }, NORESERVE)?;
    if !Opt::AllowThp.is_on() {
        avoid_huge_pages(start, size);
    }
    Some(start)
}

pub(crate) fn reserve_aligned(size: usize, align: usize) -> Option<usize> {
    let padding = align.saturating_sub(page_size());
    let mapped = reserve(0, size.checked_add(padding)?, true)?;
    let start = mapped.next_multiple_of(align);
    // SAFETY: both ends are unused parts of this new mapping.
    unsafe {
        release(mapped, start - mapped);
        release(start + size, mapped + padding - start);
    }
    Some(start)
}

pub(crate) fn reserve_large(size: usize, page_size: usize) -> Option<usize> {
    const HUGETLB: u32 = 0x40000;
    map(0, size, READ_WRITE, HUGETLB | (page_size.ilog2() << 26))
}

pub(crate) unsafe fn release(start: usize, size: usize) {
    if size != 0 {
        // SAFETY: the caller relinquishes the entire range.
        let _ = unsafe { mm::munmap_raw(at(start), size) };
    }
}

pub(crate) unsafe fn commit(start: usize, size: usize, _may_wait: bool) -> bool {
    // SAFETY: the caller owns this reservation.
    unsafe { mm::mprotect_raw(at(start), size, READ_WRITE) }.is_ok()
}

pub(crate) unsafe fn protect(start: usize, size: usize) -> bool {
    // SAFETY: the caller owns and no longer accesses the range.
    unsafe { mm::mprotect_raw(at(start), size, 0) }.is_ok()
}

pub(crate) fn avoid_huge_pages(start: usize, size: usize) {
    // SAFETY: MADV_NOHUGEPAGE preserves contents.
    let _ = unsafe { mm::madvise_raw(at(start), size, 15) };
}

pub(crate) fn prefer_huge_pages(start: usize, size: usize) {
    // SAFETY: MADV_HUGEPAGE preserves contents.
    let _ = unsafe { mm::madvise_raw(at(start), size, 14) };
}

pub(crate) fn populate(start: usize, size: usize) {
    // SAFETY: MADV_POPULATE_WRITE preserves contents.
    let _ = unsafe { mm::madvise_raw(at(start), size, 23) };
}

pub(crate) unsafe fn discard(start: usize, size: usize) -> Purged {
    // SAFETY: the caller relinquishes the contents of this private anonymous mapping.
    if unsafe { mm::madvise_raw(at(start), size, 4) }.is_ok() {
        Purged::Zeroed
    } else {
        Purged::Undefined
    }
}

pub(crate) unsafe fn purge(start: usize, size: usize, at_once: bool) -> Purged {
    // SAFETY: the caller relinquishes the contents. MADV_FREE can retain old bytes.
    unsafe {
        if !at_once && mm::madvise_raw(at(start), size, 8).is_ok() {
            Purged::Undefined
        } else {
            discard(start, size)
        }
    }
}

pub(crate) fn now() -> u64 {
    time::clock_gettime(1).map_or(0, |t| t.tv_sec as u64 * 1000 + t.tv_nsec as u64 / 1_000_000)
}

pub(crate) fn wait(word: &AtomicU32, expected: u32) {
    // SAFETY: aligned atomic stays live through the call. Callers recheck on every return.
    let _ = unsafe { thread::futex_wait(word.as_ptr(), expected, true, ptr::null()) };
}

pub(crate) fn wake(word: &AtomicU32) {
    // SAFETY: this aligned atomic stays live through the call.
    let _ = unsafe { thread::futex_wake(word.as_ptr(), 1, true) };
}

pub(crate) fn random() -> u64 {
    let mut bytes = [0; 8];
    // SAFETY: the buffer is writable for the entire request. GRND_NONBLOCK avoids early boot waits.
    match unsafe { rand::getrandom_raw(bytes.as_mut_ptr(), bytes.len(), 1) } {
        Ok(8) => u64::from_ne_bytes(bytes),
        _ => super::weak_random(),
    }
}

pub(crate) fn write_to_stderr(mut bytes: &[u8]) {
    while let Ok(n @ 1..) = io::write(2, bytes) {
        bytes = &bytes[n..];
    }
}
