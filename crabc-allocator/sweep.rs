//! Gives the system the free parts of an idle thread's pages.

use crate::arena::Home;
use crate::cell::Plain;
use crate::class::SLAB_CLASSES;
use crate::list::List;
use crate::options::Opt;
use crate::page::Page;
use crate::shard::Shard;
use crate::thread::Thread;
use crate::{orphans, os};

pub(crate) fn interval() -> u64 {
    Opt::PurgeHolesMinInterval.get().clamp(0, 3_600_000) as u64
}

struct Sweep {
    thread: &'static Thread,
    /// Leaves the slabs that were allocated from in this epoch, too.
    is_busy: bool,
    /// Otherwise nobody reads the thread's inbox while it sleeps.
    is_parked: bool,
    ends_epoch: bool,
    left_something: bool,
}

/// On `thread`, or while it is kept from running. Returns false if a later sweep would give back more.
pub(crate) fn run(thread: &'static Thread, is_busy: bool, should_stop: &dyn Fn() -> bool) -> bool {
    let now = os::now();
    let mut sweep = Sweep {
        thread,
        is_busy,
        is_parked: !core::ptr::eq(thread, os::tls::get()),
        ends_epoch: now >= thread.next_epoch_at.get(),
        left_something: false,
    };
    let _guard = thread.lock.lock();
    thread.read_inbox_with_lock();
    thread.heavy_classes.set(0);
    for shard in thread.shards().take_while(|_| !should_stop()) {
        shard.retire_cursors();
        let pages = shard.pages_to_sweep().take_while(|_| !should_stop());
        pages.for_each(|page| sweep.page(shard, page));
        let is_due = |page: &Page| has_changed(page) && !sweep.keeps_orphan(page);
        orphans::for_each(shard.heap(), should_stop, is_due, punch_holes);
    }
    thread.spares.release_all();
    thread.homes.iter().for_each(Home::leave);
    if sweep.ends_epoch {
        thread.next_epoch_at.set(now + interval());
    }
    !sweep.left_something
}

fn has_changed(page: &Page) -> bool {
    !page.is_swept.get() || page.has_remote.get()
}

/// For a page that the caller holds, or that is in a shard of the thread being swept.
#[expect(unsafe_code)]
fn punch_holes(page: &'static Page) {
    page.is_swept.set(true);
    if Opt::PurgeHoles.is_on() && Opt::PurgeDelay.get() >= 0 {
        // SAFETY: only its thread or its holder allocates in a page or releases it.
        unsafe { page.punch_holes() };
    }
}

impl Sweep {
    fn page(&mut self, shard: &Shard, page: &'static Page) {
        let must_leave = !self.is_parked && page.destination().is_some();
        if !must_leave && (!has_changed(page) || self.keeps(page)) {
            return;
        }
        if must_leave || page.destination().is_none_or(|it| it.0 == List::FULL) {
            return orphans::abandon_for_now(shard.remove(page), self.thread.number.get());
        }
        punch_holes(page);
        // The next local free files the page, which clears `is_swept`.
        page.countdown().set(1);
        if page.has_remote.get() {
            shard.file(page);
        }
    }

    /// Ages the page.
    fn is_too_recent(&self, page: &Page) -> bool {
        let age = page.age.get();
        page.age.set(age.saturating_add(self.ends_epoch.into()));
        age == 0 && (page.class() > SLAB_CLASSES || self.is_busy) && interval() > 0
    }

    fn keeps_orphan(&mut self, page: &Page) -> bool {
        let is_kept = self.is_too_recent(page);
        self.left_something |= is_kept && orphans::was_left_by(page, self.thread);
        is_kept
    }

    fn keeps(&mut self, page: &Page) -> bool {
        let is_kept = self.is_too_recent(page);
        self.left_something |= is_kept;
        is_kept
    }
}
