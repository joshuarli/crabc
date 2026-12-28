//! Helpers shared by the allocator test programs.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::Ordering::AcqRel;
use core::sync::atomic::AtomicPtr;
use std::thread;

use crate::capi::*;
use std::prelude::rust_2024::*;

pub(crate) const KIB: usize = 1024;
pub(crate) const MIB: usize = 1024 * KIB;
/// One of each kind: slabs of many and of few blocks, the three classes of runs, and huge.
pub(crate) const SIZES: [usize; 7] = [8, 200, 9 * KIB, 20 * KIB, 100 * KIB, 300 * KIB, 600 * KIB];

pub(crate) struct Random(pub(crate) u64);

impl Random {
    pub(crate) fn below(&mut self, limit: usize) -> usize {
        self.0 = (self.0.wrapping_mul(6364136223846793005)).wrapping_add(1442695040888963407);
        (self.0 >> 33) as usize % limit
    }

    /// Mostly small.
    pub(crate) fn size(&mut self) -> usize {
        let largest_shift =
            [8, 8, 10, 12, 14, 15, 18, 21][self.below(if cfg!(miri) { 6 } else { 8 })];
        let shift = 1 + self.below(largest_shift);
        self.below(1 << shift)
    }
}

/// A block that says how long it is, and has a pattern that any overlap or lost page breaks.
pub(crate) struct Block(pub(crate) *mut u8);

// SAFETY: it is the only pointer to its block.
unsafe impl Send for Block {}

impl Block {
    pub(crate) const HEADER: usize = size_of::<usize>();

    pub(crate) fn offsets(size: usize) -> impl Iterator<Item = usize> {
        (Block::HEADER..size).step_by(if cfg!(miri) { 4096 } else { 504 })
    }

    pub(crate) fn mark(p: *mut c_void, size: usize) -> Block {
        assert!(!p.is_null());
        let p = p.cast::<u8>();
        // SAFETY: the block has `size` bytes.
        unsafe {
            assert!(mi_usable_size(p.cast()) >= size);
            p.cast::<usize>().write_unaligned(size);
            Block::offsets(size).for_each(|at| p.add(at).write(size as u8 | 1));
            p.add(size - 1).write(size as u8 | 1);
        }
        Block(p)
    }

    pub(crate) fn new(heap: &'static Heap, random: &mut Random) -> Block {
        let size = Block::HEADER + 1 + random.size();
        let align = 1 << random.below(18).saturating_sub(random.below(32));
        let is_zeroed = random.below(4) == 0;
        let p = match is_zeroed {
            true => mi_heap_zalloc_aligned(heap, size, align),
            false => mi_heap_malloc_auto_align(heap, size, align),
        };
        assert!(p.addr().is_multiple_of(align.max(16)));
        // SAFETY: the block has `size` bytes, which are initialized if it is zeroed.
        let is_zero = |at| unsafe { *p.cast::<u8>().add(at) } == 0;
        assert!(!is_zeroed || Block::offsets(size).chain([0, size - 1]).all(is_zero));
        Block::mark(p, size)
    }

    /// Checks the first `limit` bytes.
    pub(crate) fn check(&self, limit: usize) {
        // SAFETY: `mark` wrote these.
        unsafe {
            let size = self.0.cast::<usize>().read_unaligned();
            let offsets = Block::offsets(size).chain([size - 1]);
            assert!(
                offsets
                    .take_while(|&at| at < limit)
                    .all(|at| *self.0.add(at) == size as u8 | 1)
            );
        }
    }

    pub(crate) fn reallocate(self, heap: &'static Heap, random: &mut Random) -> Block {
        self.check(usize::MAX);
        // SAFETY: the block is live.
        unsafe {
            let size = match random.below(2) {
                0 => random.size(),
                _ => (mi_usable_size(self.0.cast()) * (2 + random.below(12)) / 8).min(4 * MIB),
            } + Block::HEADER
                + 1;
            let p = mi_heap_realloc(heap, self.0.cast(), size);
            Block(p.cast()).check(size);
            Block::mark(p, size)
        }
    }

    pub(crate) fn free(self) {
        self.check(usize::MAX);
        free(self.0.cast());
    }
}

pub(crate) fn free(p: *mut c_void) {
    // SAFETY: the tests that do not pass a live block are about what happens then. This form can unwind.
    unsafe { inlined::free(p) }
}

/// `STRESS=100` runs 100 times as long.
pub(crate) fn steps() -> usize {
    let factor = option_env!("STRESS").map_or(1, |it| it.parse().unwrap());
    factor * if cfg!(miri) { 120 } else { 40_000 }
}

pub(crate) fn idle(random: &mut Random) {
    match random.below(if cfg!(miri) { 100 } else { 2000 }) {
        0 => mi_on_thread_idle(),
        1 => mi_collect(false),
        2 => mi_collect(true),
        _ => {}
    }
}

/// Replaces blocks in `slots`, now at random and now a stretch at a time.
pub(crate) fn exchange(heap: &'static Heap, slots: &[AtomicPtr<u8>], seed: u64, steps: usize) {
    let mut random = Random(seed);
    let (mut index, mut stretch, mut same) = (0, 0, 0);
    for _ in 0..steps {
        if stretch == 0 {
            index = random.below(slots.len());
            stretch =
                1 + random.below(slots.len() / 2) * usize::from(random.below(slots.len() / 8) == 0);
            same = random.below(1 << 30) as u64;
        }
        (index, stretch) = ((index + 1) % slots.len(), stretch - 1);
        let new = if same.is_multiple_of(3) {
            ptr::null_mut()
        } else {
            Block::new(heap, &mut Random(same)).0
        };
        let old = Block(slots[index].swap(new, AcqRel));
        match random.below(8) {
            _ if old.0.is_null() => {}
            0 => old.reallocate(heap, &mut random).free(),
            _ => old.free(),
        }
        idle(&mut random);
    }
}

pub(crate) fn slots() -> Vec<AtomicPtr<u8>> {
    (0..if cfg!(miri) { 32 } else { 3000 })
        .map(|_| AtomicPtr::default())
        .collect()
}

pub(crate) fn free_all(slots: Vec<AtomicPtr<u8>>) {
    let blocks = slots.into_iter().map(AtomicPtr::into_inner);
    blocks
        .filter(|p| !p.is_null())
        .for_each(|p| Block(p).free());
}

/// Threads come and go, so their pages become orphans and are adopted.
pub(crate) fn exchange_on_threads(heap: &'static Heap, slots: &[AtomicPtr<u8>]) {
    let generations = if cfg!(miri) { 2 } else { 8 };
    let lane = |lane: u64| {
        for generation in 0..generations {
            let body = || {
                exchange(
                    heap,
                    slots,
                    lane * 100 + generation as u64,
                    steps() / generations,
                );
                crate::abi::thread_exit();
            };
            thread::scope(|scope| scope.spawn(body).join().unwrap());
        }
    };
    thread::scope(|scope| {
        for index in 0..if cfg!(miri) { 3 } else { 6 } {
            scope.spawn(move || lane(index));
        }
    });
}
