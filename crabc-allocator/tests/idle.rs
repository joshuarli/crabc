use core::time::Duration;
use crabc_allocator::{abi::*, initialize};

unsafe extern "C" {
    safe fn getauxval(key: usize) -> usize;
}

fn private_kib() -> usize {
    let kib = |line: &str| line.split_whitespace().nth(1)?.parse::<usize>().ok();
    std::fs::read_to_string("/proc/self/smaps_rollup")
        .unwrap()
        .lines()
        .filter(|line| line.starts_with("Private_"))
        .filter_map(kib)
        .sum()
}

fn go_idle() {
    for _ in 0..2 {
        thread_idle();
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Every pause is long enough to give memory back, so a thread that needed large buffers before earlier pauses keeps none.
#[test]
fn a_thread_that_goes_idle_again_and_again_keeps_no_large_buffers() {
    // SAFETY: the hosted process has initialized static TLS and AT_PAGESZ.
    assert!(unsafe { initialize(getauxval(6)) });
    go_idle();
    let before = private_kib();
    for _ in 0..4 {
        let blocks: Vec<_> = (0..34).map(|_| malloc(300 << 10)).collect();
        for &block in &blocks {
            assert!(!block.is_null());
            // SAFETY: the block is this long and is freed once.
            unsafe {
                block.write_bytes(0xa5, 300 << 10);
                free(block);
            }
        }
        go_idle();
    }
    let kept = private_kib().saturating_sub(before);
    assert!(kept < 1 << 10, "{kept} KiB are kept");
}
