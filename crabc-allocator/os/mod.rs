//! System calls. No call may allocate while a lock is held.

pub(crate) mod tls;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::*;

/// What memory holds after the system took it back.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purged {
    #[cfg(unix)]
    Zeroed,
    Undefined,
}

/// For when the system has no random bytes to give: the clock, and where the stack is.
fn weak_random() -> u64 {
    let local = 0u8;
    crate::bits::mix(now() ^ crate::bits::mix((&raw const local).addr() as u64))
}

pub(crate) mod asan {
    #[cfg(bun_asan)]
    unsafe extern "C" {
        safe fn __asan_poison_memory_region(start: usize, size: usize);
        safe fn __asan_unpoison_memory_region(start: usize, size: usize);
    }

    #[inline(always)]
    pub(crate) fn poison(_start: usize, _size: usize) {
        #[cfg(bun_asan)]
        __asan_poison_memory_region(_start, _size);
    }

    #[inline(always)]
    pub(crate) fn unpoison(_start: usize, _size: usize) {
        #[cfg(bun_asan)]
        __asan_unpoison_memory_region(_start, _size);
    }
}
