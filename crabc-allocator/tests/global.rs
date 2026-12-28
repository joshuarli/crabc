use std::alloc::{GlobalAlloc, Layout};

use crabc_allocator::{Global, abi, initialize};

static ALLOC: Global = Global;

#[test]
fn aligned_zeroed_allocation_survives_worker_exit() {
    unsafe extern "C" { safe fn getauxval(key: usize) -> usize; }
    // SAFETY: hosted process, static TLS is active and AT_PAGESZ is kernel-provided.
    assert!(unsafe { initialize(getauxval(6)) });
    let layout = Layout::from_size_align(257, 128).unwrap();
    let address = std::thread::spawn(move || {
        // SAFETY: the layout is nonzero. Ownership transfers to the joining thread.
        unsafe {
            let ptr = ALLOC.alloc_zeroed(layout);
            assert!(!ptr.is_null());
            assert_eq!(ptr.addr() % layout.align(), 0);
            assert!(std::slice::from_raw_parts(ptr, layout.size()).iter().all(|&byte| byte == 0));
            ptr.write_bytes(0x5a, layout.size());
            abi::thread_exit();
            ptr.expose_provenance()
        }
    }).join().unwrap();

    let large = Layout::from_size_align(4097, layout.align()).unwrap();
    // SAFETY: the worker returned ownership of this live allocation.
    unsafe {
        let ptr = ALLOC.realloc(std::ptr::with_exposed_provenance_mut(address), layout, large.size());
        assert!(!ptr.is_null());
        assert_eq!(ptr.addr() % large.align(), 0);
        assert!(std::slice::from_raw_parts(ptr, layout.size()).iter().all(|&byte| byte == 0x5a));
        ALLOC.dealloc(ptr, large);
        abi::thread_exit();
    }
}
