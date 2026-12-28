use std::backtrace::Backtrace;
use std::panic::{catch_unwind, set_hook};
use std::sync::atomic::{AtomicUsize, Ordering};

static HOOK_CALLS: AtomicUsize = AtomicUsize::new(0);

#[inline(never)]
fn recovery_leaf() -> String {
    std::hint::black_box(Backtrace::force_capture().to_string())
}

#[inline(never)]
fn recovery_middle() -> String {
    std::hint::black_box(recovery_leaf())
}

#[inline(never)]
fn recovery_panic() {
    panic!("static recovery")
}

fn main() {
    let frames = recovery_middle();
    let position = |name| frames.find(name).unwrap_or_else(|| panic!("no {name} frame in:\n{frames}"));
    assert!(position("recovery_leaf") < position("recovery_middle"));
    assert!(position("recovery_middle") < position("static_backtrace::main"));

    set_hook(Box::new(|_| {
        let frames = Backtrace::force_capture().to_string();
        HOOK_CALLS.fetch_add(usize::from(frames.contains("recovery_panic")), Ordering::Relaxed);
    }));
    assert!(catch_unwind(recovery_panic).is_err());
    assert!(std::thread::spawn(recovery_panic).join().is_err());
    assert_eq!(HOOK_CALLS.load(Ordering::Relaxed), 2);
    println!("backtrace named frames, panic hook, main thread, worker thread");
}
