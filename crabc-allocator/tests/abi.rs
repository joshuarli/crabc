use core::ptr::{null_mut, dangling_mut};
use crabc_allocator::{abi::*, initialize};

unsafe extern "C" {
    safe fn getauxval(key: usize) -> usize;
    safe fn __errno_location() -> *mut i32;
}

const ENOMEM: i32 = 12;
const EINVAL: i32 = 22;
const SENTINEL: i32 = 77;

fn start() {
    // SAFETY: the hosted process has initialized static TLS and AT_PAGESZ.
    assert!(unsafe { initialize(getauxval(6)) });
    // SAFETY: errno belongs to this thread.
    unsafe { __errno_location().write(SENTINEL) };
}

fn errno() -> i32 {
    // SAFETY: the test runtime supplies this thread's errno.
    unsafe { __errno_location().read() }
}

#[test]
fn zero_small_and_large_requests_are_freeable_and_naturally_aligned() {
    start();
    // SAFETY: every successful result is exclusively owned until freed here.
    unsafe {
        free(null_mut());
        assert_eq!(malloc_usable_size(null_mut()), 0);
        for size in [0, 1, 8, 17, 4097, 32 << 10, 768 << 10] {
            let a = malloc(size);
            let b = calloc(1, size);
            let c = realloc(null_mut(), size);
            assert!(a != b && a != c && b != c);
            for p in [a, b, c] {
                assert!(!p.is_null());
                assert_eq!(p.addr() % 16, 0);
                assert!(malloc_usable_size(p) >= size);
                if p == b {
                    assert!(core::slice::from_raw_parts(p.cast::<u8>(), size).iter().all(|&x| x == 0));
                }
                p.write_bytes(0xa5, size);
                free(p);
            }
        }
        let empty = calloc(0, usize::MAX);
        assert!(!empty.is_null());
        free(empty);
    }
    thread_idle();
    thread_exit();
    assert_eq!(errno(), SENTINEL);
}

#[test]
fn growth_shrink_zero_and_failed_resize_preserve_ownership() {
    start();
    // SAFETY: failures leave p live. Each success transfers ownership to the new pointer.
    unsafe {
        let p = malloc(73);
        assert!(!p.is_null());
        p.write_bytes(0x5a, 73);
        assert!(reallocarray(p, usize::MAX / 2 + 1, 2).is_null());
        assert_eq!(errno(), ENOMEM);
        assert!(realloc(p, 1 << 50).is_null());
        assert!(calloc(1 << 32, 1 << 32).is_null());
        assert_eq!(errno(), ENOMEM);
        let q = reallocarray(p, 4097, 256);
        assert!(!q.is_null());
        assert!(core::slice::from_raw_parts(q.cast::<u8>(), 73).iter().all(|&x| x == 0x5a));
        let r = realloc(q, 1);
        assert!(!r.is_null());
        assert_eq!(r.addr() % 16, 0);
        assert_eq!(r.cast::<u8>().read(), 0x5a);
        let empty = realloc(r, 0);
        assert!(!empty.is_null());
        free(empty);
    }
    thread_exit();
    assert_eq!(errno(), ENOMEM);
}

#[test]
fn alignment_failures_preserve_the_output_slot() {
    start();
    let marker = dangling_mut();
    let mut slot = marker;
    // SAFETY: slot is writable for one pointer. Only successful calls transfer ownership.
    unsafe {
        assert_eq!(posix_memalign(&raw mut slot, 4, 8), EINVAL);
        assert_eq!(errno(), SENTINEL);
        assert_eq!(posix_memalign(&raw mut slot, 24, 8), EINVAL);
        assert_eq!(errno(), EINVAL);
        assert_eq!(slot, marker);
        assert_eq!(posix_memalign(&raw mut slot, 1 << 35, 8), ENOMEM);
        assert_eq!(errno(), ENOMEM);
        assert_eq!(slot, marker);
        assert!(aligned_alloc(4096, usize::MAX).is_null());
        for alignment in [0, 1, 8, 16, 4096, 1 << 20] {
            let p = aligned_alloc(alignment, 13);
            assert!(!p.is_null());
            assert_eq!(p.addr() % alignment.max(16), 0);
            free(p);
        }
        assert_eq!(posix_memalign(&raw mut slot, 4096, 7), 0);
        assert!(!slot.is_null());
        assert_eq!(slot.addr() % 4096, 0);
        free(slot);
    }
    thread_exit();
}

#[test]
fn live_blocks_survive_worker_exit_and_remote_release() {
    start();
    let addresses: Vec<_> = (0..8).map(|_| std::thread::spawn(|| {
        let p = malloc(321);
        assert!(!p.is_null());
        // SAFETY: only this worker owns the block until it joins.
        unsafe { p.write_bytes(42, 321) };
        thread_exit();
        p.expose_provenance()
    })).collect();
    for worker in addresses {
        let p = core::ptr::with_exposed_provenance_mut::<u8>(worker.join().unwrap());
        // SAFETY: the worker transferred a live block of 321 bytes at join.
        unsafe {
            assert_eq!(*p.add(320), 42);
            free(p.cast());
        }
    }
    thread_exit();
    assert_eq!(errno(), SENTINEL);
}
