//! Dedicated single-thread process with no harness worker or other allocator users.
use crabc_allocator::{abi::*, initialize};
use crabc_core::process::{exit_immediately, fork_raw, wait4_raw};

unsafe extern "C" {
    safe fn getauxval(key: usize) -> usize;
}

fn main() {
    assert!(malloc(64).is_null());
    // SAFETY: AT_PAGESZ comes directly from the kernel and hosted static TLS is active.
    assert!(unsafe { initialize(getauxval(6)) });
    let p = calloc(1, 64);
    assert!(!p.is_null());
    // SAFETY: the only thread brackets the raw fork and runs no callbacks between hooks.
    unsafe { before_fork() };
    let result = fork_raw();
    // SAFETY: the same thread pairs the hooks on all three paths.
    unsafe { if matches!(result, Ok(0)) { after_fork_child() } else { after_fork_parent() } };
    let pid = result.unwrap();
    if pid == 0 {
        // SAFETY: the child inherited a private copy of the live allocation.
        unsafe {
            p.cast::<u8>().write(42);
            let q = realloc(p, 1 << 20);
            if q.is_null() || q.cast::<u8>().read() != 42 {
                exit_immediately(1);
            }
            free(q);
        }
        exit_immediately(0);
    }
    let mut status = -1;
    // SAFETY: status is writable and this process owns the child.
    assert_eq!(unsafe { wait4_raw(pid, &raw mut status, 0) }.unwrap(), pid);
    assert_eq!(status, 0);
    // SAFETY: the parent still owns the original block.
    unsafe {
        assert_eq!(p.cast::<u8>().read(), 0);
        free(p);
    }
    thread_exit();
}
