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
const COUNT: usize = SHAPES[0].1 + SHAPES[1].1;
const INHERITED: u8 = 0xa5;
const NEW: u8 = 0x5a;

struct Block {
    address: usize,
    size: usize,
}

impl Block {
    fn new(size: usize, fill: u8) -> Self {
        let block = malloc(size);
        if block.is_null() {
            exit_immediately(2);
        }
        // SAFETY: the block is live, has this size and is used by nobody else.
        unsafe { block.cast::<u8>().write_bytes(fill, size) };
        Self { address: block.expose_provenance(), size }
    }

    fn has_only(&self, fill: u8) -> bool {
        let start = core::ptr::with_exposed_provenance::<u8>(self.address);
        // SAFETY: `new` filled the block, and nobody writes to it while this reads.
        unsafe { core::slice::from_raw_parts(start, self.size) }.iter().all(|&it| it == fill)
    }

    fn free(&self) {
        // SAFETY: each caller frees a live block of its process once.
        unsafe { free(core::ptr::with_exposed_provenance_mut(self.address)) };
    }
}

fn allocate(blocks: &mut Vec<Block>, fill: u8) {
    for (size, count) in SHAPES {
        blocks.extend((0..count).map(|_| Block::new(size, fill)));
    }
}

/// Does not allocate when `slices` has the capacity.
fn slices(blocks: &[Block], slices: &mut Vec<usize>) {
    slices.extend(blocks.iter().map(|it| it.address / SLICE));
    slices.sort_unstable();
    slices.dedup();
}

/// The hosted allocator is not usable here, because the worker may have held its lock.
fn child(inherited: &[Block], old: &[usize], new: &mut Vec<Block>, new_slices: &mut Vec<usize>) -> i32 {
    inherited.iter().step_by(2).for_each(Block::free);
    allocate(new, NEW);
    let rest = inherited.iter().skip(1).step_by(2);
    if !rest.clone().all(|it| it.has_only(INHERITED)) || !new.iter().all(|it| it.has_only(NEW)) {
        return 3;
    }
    rest.for_each(Block::free);
    slices(new, new_slices);
    let reused = new_slices.iter().filter(|it| old.binary_search(it).is_ok()).count();
    i32::from(reused * 10 < old.len() * 9)
}

fn main() {
    // SAFETY: AT_PAGESZ comes directly from the kernel and hosted static TLS is active.
    assert!(unsafe { initialize(getauxval(6)) });
    let (give, blocks) = channel();
    let (keep_alive, end) = channel::<()>();
    let worker = thread::spawn(move || {
        let mut blocks = Vec::with_capacity(COUNT);
        allocate(&mut blocks, INHERITED);
        // Pages that a thread fills belong to no thread. It takes them back as it frees in them.
        let mut index = 0;
        blocks.retain(|it| {
            index += 1;
            let is_kept = index % 2 == 1;
            if !is_kept {
                it.free();
            }
            is_kept
        });
        give.send(blocks).unwrap();
        _ = end.recv();
        thread_exit();
    });
    let inherited = blocks.recv().unwrap();
    let mut old = Vec::new();
    slices(&inherited, &mut old);
    let (mut new, mut new_slices) = (Vec::with_capacity(COUNT), Vec::with_capacity(COUNT));

    // SAFETY: this is the only thread that forks, and it runs no callbacks between the hooks.
    unsafe { before_fork() };
    let result = fork_raw();
    // SAFETY: the same thread pairs the hooks on all three paths.
    unsafe { if matches!(result, Ok(0)) { after_fork_child() } else { after_fork_parent() } };
    let pid = result.unwrap();
    if pid == 0 {
        exit_immediately(child(&inherited, &old, &mut new, &mut new_slices));
    }
    let mut status = -1;
    // SAFETY: status is writable and this process owns the child.
    assert_eq!(unsafe { wait4_raw(pid, &raw mut status, 0) }.unwrap(), pid);
    assert_eq!(status, 0);
    drop(keep_alive);
    worker.join().unwrap();
}
