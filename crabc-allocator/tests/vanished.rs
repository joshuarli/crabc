//! A child reuses the memory of the threads that it did not inherit.
use crabc_allocator::{abi::*, initialize};
use crabc_core::process::{exit_immediately, fork_raw, wait4_raw};
use std::sync::mpsc::channel;
use std::thread;

unsafe extern "C" {
    safe fn getauxval(key: usize) -> usize;
}

const SLICE: usize = 64 << 10;
/// Blocks that share a slab, and blocks that share a page of runs.
const SHAPES: [(usize, usize); 2] = [(3000, 4096), (40_000, 512)];

fn allocate() -> Vec<usize> {
    let blocks = SHAPES.iter().flat_map(|&(size, count)| std::iter::repeat_n(size, count));
    blocks.map(|size| malloc(size).addr()).collect()
}

fn slices(blocks: &[usize]) -> Vec<usize> {
    let mut slices: Vec<_> = blocks.iter().map(|it| it / SLICE).collect();
    slices.sort_unstable();
    slices.dedup();
    slices
}

fn main() {
    // SAFETY: AT_PAGESZ comes directly from the kernel and hosted static TLS is active.
    assert!(unsafe { initialize(getauxval(6)) });
    let (give, blocks) = channel();
    let (keep_alive, end) = channel::<()>();
    let worker = thread::spawn(move || {
        // Pages that a thread fills belong to no thread. It takes them back as it frees in them.
        let (kept, freed): (Vec<_>, Vec<_>) = allocate().into_iter().enumerate().partition(|it| it.0 % 2 == 0);
        for (_, block) in freed {
            // SAFETY: the block is live and used by nobody else.
            unsafe { free(core::ptr::with_exposed_provenance_mut(block)) };
        }
        give.send(kept.into_iter().map(|it| it.1).collect::<Vec<_>>()).unwrap();
        _ = end.recv();
        thread_exit();
    });
    let blocks = blocks.recv().unwrap();
    assert!(blocks.iter().all(|&it| it != 0));
    let old = slices(&blocks);

    // SAFETY: this is the only thread that forks, and it runs no callbacks between the hooks.
    unsafe { before_fork() };
    let result = fork_raw();
    // SAFETY: the same thread pairs the hooks on all three paths.
    unsafe { if matches!(result, Ok(0)) { after_fork_child() } else { after_fork_parent() } };
    let pid = result.unwrap();
    if pid == 0 {
        for &block in &blocks {
            // SAFETY: the child inherited a private copy of each live block.
            unsafe { free(core::ptr::with_exposed_provenance_mut(block)) };
        }
        let new = slices(&allocate());
        let reused = new.iter().filter(|it| old.binary_search(it).is_ok()).count();
        let is_reused = new.first() != Some(&0) && reused * 10 >= old.len() * 9;
        exit_immediately(if is_reused { 0 } else { 1 });
    }
    let mut status = -1;
    // SAFETY: status is writable and this process owns the child.
    assert_eq!(unsafe { wait4_raw(pid, &raw mut status, 0) }.unwrap(), pid);
    assert_eq!(status, 0);
    drop(keep_alive);
    worker.join().unwrap();
}
