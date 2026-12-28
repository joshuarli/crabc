//! Run with `RUSTFLAGS=--cfg=bun_debug` or `--cfg=bun_hardened` too: those builds check more.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::Ordering::{AcqRel, Relaxed};
use core::sync::atomic::AtomicPtr;
use std::thread;

use crate::capi::*;
use std::prelude::rust_2024::*;

mod support;
use support::*;

fn with_heap(arena: Option<&'static Arena>, body: impl FnOnce(&'static Heap)) {
    let heap = mi_heap_new_in_arena(arena).unwrap();
    body(heap);
    // SAFETY: `body` keeps none of its blocks.
    unsafe { mi_heap_destroy(heap) };
}

fn exclusive_arena(size: usize) -> (&'static Arena, core::ops::Range<usize>) {
    let memory = vec![0xaau8; size + 64 * KIB - 1].leak().as_mut_ptr_range();
    let mut arena = None;
    // SAFETY: the memory is leaked, and pinned so that it is never purged.
    assert!(unsafe {
        mi_manage_os_memory_ex(
            memory.start.cast(),
            size + 64 * KIB - 1,
            true,
            true,
            false,
            -1,
            true,
            &mut arena,
        )
    });
    (arena.unwrap(), memory.start.addr()..memory.end.addr())
}

/// Whether all of it can be allocated as one block.
fn is_all_free(arena: &'static Arena, size: usize) -> bool {
    let mut is_free = false;
    with_heap(Some(arena), |heap| {
        is_free = !mi_heap_malloc(heap, size - 4 * KIB).is_null()
    });
    is_free
}

#[test]
fn one_thread_keeps_blocks_intact() {
    let slots = slots();
    exchange(mi_heap_main(), &slots, 1, steps());
    free_all(slots);
}

#[test]
fn threads_free_each_others_blocks_in_the_main_heap() {
    let slots = slots();
    exchange_on_threads(mi_heap_main(), &slots);
    free_all(slots);
}

#[test]
fn threads_free_each_others_blocks_in_a_heap() {
    with_heap(None, |heap| {
        let slots = slots();
        exchange_on_threads(heap, &slots);
        assert_ne!(mi_heap_allocated_bytes(heap), 0);
        free_all(slots);
        assert_eq!(mi_heap_allocated_bytes(heap), 0);
    });
}

/// A batch is long enough for its records and bitmaps to go back to the system.
#[test]
#[cfg(not(miri))]
fn threads_free_each_others_batches_and_purge() {
    let shared = AtomicPtr::new(Box::into_raw(Box::<Vec<Block>>::default()));
    let replace = |new| {
        // SAFETY: it holds a box until the last call, and the swap gave that to this thread alone.
        let old = unsafe { Box::from_raw(shared.swap(new, AcqRel)) };
        old.into_iter().for_each(Block::free);
    };
    let lane = &|seed| {
        let mut random = Random(seed);
        for _ in 0..steps() / 2000 {
            let size = [2000, 9000, 30_000, 200_000, 700_000][random.below(5)];
            let batch = (0..12 * MIB / size).map(|_| Block::mark(mi_malloc(size), 1000));
            replace(Box::into_raw(Box::new(batch.collect())));
            mi_collect(true);
        }
        crate::abi::thread_exit();
    };
    thread::scope(|scope| (0..4).for_each(|seed| drop(scope.spawn(move || lane(seed)))));
    replace(ptr::null_mut());
}

#[test]
fn freeing_the_blocks_of_ended_threads_releases_every_page() {
    let size = if cfg!(miri) { 2 * MIB } else { 256 * MIB };
    let (arena, _) = exclusive_arena(size);
    with_heap(Some(arena), |heap| {
        let slots = slots();
        let lane = |seed| {
            let mut random = Random(seed);
            for _ in 0..steps() {
                let size = [64, 700, 4000, 16000, 20000][random.below(5)];
                let new = Block::mark(mi_heap_malloc(heap, size), size);
                free(slots[random.below(slots.len())].swap(new.0, AcqRel).cast());
            }
            crate::abi::thread_exit();
        };
        let empty =
            |slots: &[AtomicPtr<u8>]| slots.iter().for_each(|it| free(it.load(Relaxed).cast()));
        thread::scope(|scope| {
            [1, 2, 3]
                .map(|seed| scope.spawn(move || lane(seed)))
                .map(|it| it.join().unwrap())
        });
        thread::scope(|scope| {
            slots
                .chunks(slots.len() / 4)
                .for_each(|part| drop(scope.spawn(|| { empty(part); crate::abi::thread_exit(); })))
        });
        assert!(is_all_free(arena, size));
    });
}

#[test]
fn a_heap_can_be_destroyed_while_its_threads_go_on_or_end() {
    let size = 8 * MIB;
    let (arena, _) = exclusive_arena(size);
    for round in 0..steps() / 200 + 1 {
        let heap = mi_heap_new_in_arena(Some(arena)).unwrap();
        let barrier = &std::sync::Barrier::new(4);
        let work = move |seed| {
            let mut random = Random(seed);
            SIZES
                .iter()
                .for_each(|&size| _ = Block::mark(mi_heap_malloc(heap, size + 1), size + 1));
            barrier.wait();
            (0..random.below(3)).for_each(|_| mi_on_thread_idle());
            crate::abi::thread_exit();
        };
        thread::scope(|scope| {
            (0..3).for_each(|index| drop(scope.spawn(move || work(round as u64 * 3 + index))));
            barrier.wait();
            // SAFETY: the threads are done with it.
            unsafe { mi_heap_destroy(heap) };
            assert!(is_all_free(arena, size));
        });
    }
}

#[test]
fn an_exclusive_arena_is_all_that_its_heap_gets_and_nobody_elses() {
    let (arena, range) = exclusive_arena(MIB);
    for (size, align) in [
        (16 * KIB, 16 * KIB),
        (40 * KIB, 1),
        (100, 256 * KIB),
        (600 * KIB, 1),
    ] {
        with_heap(Some(arena), |heap| {
            let blocks = core::iter::repeat_with(|| mi_heap_zalloc_aligned(heap, size, align));
            let count = blocks.take_while(|p| !p.is_null()).fold(0, |count, p| {
                assert!(range.contains(&p.addr()) && p.addr() + size <= range.end);
                assert!(p.addr().is_multiple_of(align));
                // SAFETY: the block is zeroed. The arena's memory was not.
                assert_eq!(unsafe { *p.cast::<u8>().add(size - 1) }, 0);
                count + 1
            });
            assert!(count * size.max(align) >= MIB / 2);
        });
        let other = mi_malloc_aligned(size, align);
        assert!(!range.contains(&other.addr()));
        free(other);
    }
}

#[test]
fn an_allocation_that_fails_is_tried_again_after_a_collection() {
    let (arena, _) = exclusive_arena(64 * KIB);
    with_heap(Some(arena), |heap| {
        // Its page stays current, and has the only slice.
        free(mi_heap_malloc(heap, 8));
        assert!(!mi_heap_malloc(heap, 1000).is_null());
    });
}

#[test]
fn one_large_block_of_a_slab_is_reused_after_another_thread_freed_it() {
    with_heap(None, |heap| {
        let allocate = |_| mi_heap_malloc(heap, 16_000);
        let blocks: Vec<_> = (0..64).map(allocate).collect();
        let freed: Vec<_> = (blocks.iter().step_by(4).copied().map(AtomicPtr::new)).collect();
        thread::scope(|scope| {
            scope.spawn(|| {
                freed.iter().for_each(|p| free(p.load(Relaxed)));
                crate::abi::thread_exit();
            });
        });
        let was_freed = |p: &*mut c_void| freed.iter().any(|it| it.load(Relaxed) == *p);
        assert!((0..16).map(allocate).filter(was_freed).count() > 8);
    });
}

#[test]
fn every_alignment_is_honored() {
    for align in (0..=if cfg!(miri) { 18 } else { 26 }).map(|shift| 1usize << shift) {
        for size in [0, 1, align - 1, align, align + 1] {
            let blocks = [(); 2].map(|()| mi_malloc_auto_align(size, align));
            assert!(blocks[0] != blocks[1]);
            assert!(
                blocks
                    .iter()
                    .all(|p| !p.is_null() && p.addr().is_multiple_of(align))
            );
            blocks.into_iter().for_each(free);
        }
    }
    assert!(mi_malloc_aligned(8, 0).is_null());
    assert!(mi_malloc_aligned(8, 24).is_null());
}

#[test]
fn an_impossible_size_fails_and_leaves_the_block() {
    for size in [1 << 50, isize::MAX as usize, usize::MAX - 4095, usize::MAX] {
        assert!(mi_malloc(size).is_null());
        assert!(mi_zalloc_aligned(size, 4096).is_null());
        assert!(mi_good_size(size) >= size);
        for old in SIZES {
            let block = Block::mark(mi_malloc(old + 1), old + 1);
            // SAFETY: the block is live.
            unsafe {
                assert!(mi_realloc(block.0.cast(), size).is_null());
                assert!(mi_expand(block.0.cast(), size).is_null());
            }
            block.free();
        }
    }
    assert!(mi_malloc_aligned(1, 1 << 63).is_null());
    assert!(mi_calloc(1 << 32, 1 << 32).is_null());
    #[cfg(unix)]
    assert_eq!(
        std::io::Error::last_os_error().kind(),
        std::io::ErrorKind::OutOfMemory
    );
}

#[test]
fn reallocating_moves_a_block_to_the_heap_that_is_asked() {
    for size in SIZES {
        with_heap(None, |heap| {
            // SAFETY: the block is live.
            let p = unsafe { mi_realloc(mi_heap_malloc(heap, size), size) };
            assert_eq!(mi_heap_allocated_bytes(heap), 0);
            // SAFETY: the block is live.
            unsafe { mi_heap_realloc(heap, p, size) };
            assert!(mi_heap_allocated_bytes(heap) >= size);
        });
    }
}

#[test]
fn a_huge_block_grows_and_shrinks_where_it_is() {
    let (arena, _) = exclusive_arena(4 * MIB);
    with_heap(Some(arena), |heap| {
        let p = mi_heap_malloc(heap, 2 * MIB);
        // SAFETY: the block is live.
        unsafe {
            assert_eq!(mi_heap_realloc(heap, p, 3 * MIB), p);
            assert!(mi_heap_malloc(heap, 2 * MIB).is_null());
            assert_eq!(mi_heap_realloc(heap, p, MIB), p);
            assert!(!mi_heap_malloc(heap, 2 * MIB).is_null());
        }
    });
}

#[test]
fn knows_its_own_memory() {
    let other = Box::new(0u8);
    assert!(!mi_is_in_heap_region(ptr::from_ref(&*other).cast()));
    assert!(!mi_is_in_heap_region(ptr::null()));
    assert!(!mi_is_in_heap_region(ptr::without_provenance(usize::MAX)));
    for size in SIZES {
        let p = mi_malloc(size);
        assert!(mi_is_in_heap_region(p) && mi_is_in_heap_region(p.wrapping_byte_add(size - 1)));
        free(p);
    }
}

mod misuse {
    use super::*;

    const NOT_LIVE: &str = "malloc: double free or use of a freed block";
    const NOT_A_BLOCK: &str = "malloc: pointer is not the start of an allocated block";

    fn message_of(body: impl FnOnce()) -> String {
        let panic = std::panic::catch_unwind(core::panic::AssertUnwindSafe(body)).unwrap_err();
        *panic.downcast().unwrap()
    }

    /// No other test reuses what is freed here.
    fn for_each_size(body: impl Fn(&'static Heap, usize)) {
        let (arena, _) = exclusive_arena(4 * MIB);
        SIZES
            .into_iter()
            .for_each(|size| with_heap(Some(arena), |heap| body(heap, size)));
        // The fast paths are for slabs outside an exclusive arena. Such a page stays its heap's current one.
        for size in SIZES.into_iter().filter(|&it| it < 16 * KIB) {
            with_heap(None, |heap| body(heap, size));
        }
    }

    fn on_another_thread<T: Send>(p: *mut c_void, body: fn(*mut c_void) -> T) -> T {
        let p = AtomicPtr::new(p);
        thread::scope(|scope| {
            scope.spawn(|| {
                let result = body(p.into_inner());
                crate::abi::thread_exit();
                result
            }).join().unwrap()
        })
    }

    #[test]
    fn double_free() {
        for (is_first_remote, is_second_remote) in [(false, false), (false, true), (true, true)] {
            for_each_size(|heap, size| {
                let p = mi_heap_malloc(heap, size);
                if is_first_remote {
                    on_another_thread(p, free)
                } else {
                    free(p)
                }
                let again = |p| message_of(|| free(p));
                let message = if is_second_remote {
                    on_another_thread(p, again)
                } else {
                    again(p)
                };
                assert_eq!(
                    message,
                    if size > 512 * KIB {
                        NOT_A_BLOCK
                    } else {
                        NOT_LIVE
                    }
                );
            });
        }
    }

    /// The fast path does not look at what other threads freed, so this shows before the block is handed out again.
    #[test]
    fn double_free_first_by_another_thread() {
        let heap = mi_heap_new().unwrap();
        let p = mi_heap_malloc(heap, 200);
        on_another_thread(p, free);
        let message = message_of(|| {
            free(p);
            (0..1000).for_each(|_| assert!(mi_heap_zalloc_aligned(heap, 200, 1) != p));
        });
        assert_eq!(message, NOT_LIVE);
    }

    #[test]
    fn use_of_a_freed_block() {
        for free in [free, |p| on_another_thread(p, free)] {
            for_each_size(|heap, size| {
                let p = mi_heap_malloc(heap, size);
                free(p);
                // SAFETY: it does not get as far as the block.
                let reallocate = || _ = unsafe { mi_heap_realloc_aligned(heap, p, size, 1) };
                assert_eq!(
                    message_of(reallocate),
                    if size > 512 * KIB {
                        NOT_A_BLOCK
                    } else {
                        NOT_LIVE
                    }
                );
            });
        }
    }

    #[test]
    fn pointer_into_a_block() {
        for_each_size(|heap, size| {
            let p = mi_heap_malloc(heap, size);
            for offset in [1, 8, 16, 4 * KIB, 16 * KIB, 64 * KIB]
                .into_iter()
                .filter(|&it| it < size)
            {
                let message = message_of(|| free(p.wrapping_byte_add(offset)));
                assert!(message == NOT_A_BLOCK || message == NOT_LIVE);
            }
            free(p);
        });
    }

    #[test]
    fn pointer_to_other_memory() {
        let (mut local, p) = (0u64, mi_malloc(16));
        // The last two have the low bits of a live block.
        for other in [
            (&raw mut local).cast(),
            p.wrapping_byte_add(1 << 46),
            p.wrapping_byte_add(1 << 63),
        ] {
            assert_eq!(message_of(|| free(other)), NOT_A_BLOCK);
        }
        free(p);
    }

    #[test]
    fn the_c_librarys_free_only_ignores_other_memory() {
        // SAFETY: as in `free`.
        let free = |p| unsafe { inlined::free_unless_foreign(p) };
        free(ptr::from_mut(&mut 0u64).cast());
        free(ptr::null_mut());
        for_each_size(|heap, size| {
            let p = mi_heap_malloc(heap, size);
            assert_eq!(message_of(|| free(p.wrapping_byte_add(1))), NOT_A_BLOCK);
            free(p);
            assert!([NOT_LIVE, NOT_A_BLOCK].contains(&&*message_of(|| free(p))));
        });
    }

    #[test]
    fn wrong_size() {
        let p = mi_malloc(100);
        // SAFETY: the block is live.
        let message = message_of(|| unsafe { mi_free_size_aligned(p, 1000, 1) });
        assert_eq!(
            message,
            "malloc: block freed with a size or alignment it does not have"
        );
        free(p);
    }

    #[test]
    #[cfg(not(bun_asan))]
    fn writing_to_freed_blocks_does_not_steer_the_allocator() {
        with_heap(None, |heap| {
            let allocate = || {
                (0..200)
                    .map(|_| mi_heap_malloc(heap, 48))
                    .collect::<Vec<_>>()
            };
            for p in allocate() {
                free(p);
                // SAFETY: the page is still the heap's current one.
                unsafe { p.write_bytes(0x41, 48) };
            }
            let mut blocks = allocate();
            blocks.sort();
            blocks.dedup();
            assert_eq!(blocks.len(), 200);
            blocks.into_iter().for_each(free);
        });
    }

    #[test]
    #[cfg(all(bun_debug, not(bun_asan)))]
    fn overflow_by_one_byte() {
        for_each_size(|heap, size| {
            let p = mi_heap_malloc(heap, size);
            // SAFETY: the byte is in the block, after what was asked for.
            unsafe { p.byte_add(size).write_bytes(0, 1) };
            assert_eq!(
                message_of(|| free(p)),
                "malloc: write past the end of a block"
            );
        });
    }

    #[test]
    #[cfg(bun_hardened)]
    fn a_hardened_build_shuffles_and_wipes() {
        with_heap(None, |heap| {
            let blocks = [(); 40].map(|()| mi_heap_zalloc_aligned(heap, 48, 1));
            assert!(!blocks.is_sorted());
            free(blocks[0]);
            // SAFETY: the page is still the heap's current one.
            assert_eq!(unsafe { *blocks[0].cast::<[u8; 48]>() }, [0xdf; 48]);
        });
    }
}
