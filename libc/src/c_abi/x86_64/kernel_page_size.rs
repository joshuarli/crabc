//! Startup-published kernel page size for configuration leaves.
//!
//! Static and dynamic startup publish the validated `AT_PAGESZ` value here
//! before constructors. Configuration leaves read it without
//! depending on the auxiliary-vector observation object.

use core::sync::atomic::{AtomicUsize, Ordering};

static KERNEL_PAGE_SIZE: AtomicUsize = AtomicUsize::new(0);

pub(super) fn publish_kernel_page_size(size: usize) {
    KERNEL_PAGE_SIZE.store(size, Ordering::Release);
}

pub(super) fn kernel_page_size() -> Option<usize> {
    match KERNEL_PAGE_SIZE.load(Ordering::Acquire) {
        0 => None,
        size => Some(size),
    }
}
