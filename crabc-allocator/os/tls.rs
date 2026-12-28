//! The calling thread's record, or `NOT_STARTED`.

use crate::thread::{NOT_STARTED, Thread};

#[thread_local]
static CURRENT: core::cell::Cell<&'static Thread> = core::cell::Cell::new(&NOT_STARTED);

#[inline(always)]
pub(crate) fn get() -> &'static Thread {
    CURRENT.get()
}

pub(crate) fn set(thread: &'static Thread) {
    CURRENT.set(thread);
}
