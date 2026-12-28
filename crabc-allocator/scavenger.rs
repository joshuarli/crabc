//! Opportunistic purge on release without spawning an allocator thread.
use core::sync::atomic::Ordering::SeqCst;
use core::sync::atomic::{AtomicU64, AtomicUsize};

use crate::cell::Plain;
use crate::options::Opt;
use crate::{arena, os, sweep};

static PURGE_AT: AtomicU64 = AtomicU64::new(0);

pub(crate) fn schedule_purge() {
    #[cold]
    fn schedule() {
        let delay = (Opt::PurgeDelay.amount()).saturating_mul(Opt::ArenaPurgeMult.amount());
        // One pass ages a free slice, and the next purges it.
        let at = os::now().saturating_add((delay / 2).max(1) as u64);
        let _ = PURGE_AT.compare_exchange(0, at, SeqCst, SeqCst);
    }
    if PURGE_AT.load(SeqCst) == 0 && Opt::PurgeDelay.get() >= 0 {
        schedule();
    }
}

/// For a process that went idle. The delay is for memory that is about to be used again.
fn purge_at_once() {
    if PURGE_AT.swap(0, SeqCst) != 0 {
        arena::purge(true);
    }
}

pub(crate) fn purge_if_due() {
    let at = PURGE_AT.load(SeqCst);
    if at != 0 && at <= os::now() && PURGE_AT.compare_exchange(at, 0, SeqCst, SeqCst).is_ok() {
        arena::purge(false);
    }
}

/// Without the scavenger's thread, the threads that free look at the clock now and then.
#[inline]
pub(crate) fn did_release(slices: usize) {
    static SINCE_LAST_LOOK: AtomicUsize = AtomicUsize::new(0);
    let slices = SINCE_LAST_LOOK.get() + slices;
    SINCE_LAST_LOOK.set(if slices < 16 { slices } else { 0 });
    if slices >= 16 {
        purge_if_due();
    }
}

pub(crate) fn sweep_this_thread() {
    let thread = os::tls::get();
    if thread.is_started() {
        let busy = os::now() < thread.next_epoch_at.get() + sweep::interval();
        sweep::run(thread, false, &|| false);
        if busy {
            purge_if_due();
        } else {
            purge_at_once();
        }
    }
}
