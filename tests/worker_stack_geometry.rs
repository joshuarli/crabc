#[path = "../libc/src/c_abi/x86_64/worker_stack_geometry.rs"]
mod worker_stack_geometry;

use worker_stack_geometry::WorkerStackGeometry;

#[test]
fn guards_and_tls_follow_kernel_page_size() {
    for page_size in [4096, 16384] {
        let geometry = WorkerStackGeometry::new(page_size, 8192, 128 * 1024, 512, 4096).unwrap();
        assert_eq!(geometry.guard_size, if page_size == 4096 { 8192 } else { 16384 });
        assert_eq!(geometry.stack_size, 128 * 1024);
        assert_eq!(geometry.tls_size, page_size);
        assert_eq!(geometry.guard_size % page_size, 0);
        assert_eq!((geometry.guard_size + geometry.stack_size + geometry.tls_size) % page_size, 0);
        assert_eq!(geometry.mapping_size, geometry.guard_size + geometry.stack_size + geometry.tls_size + 4096);
        let zero_guard = WorkerStackGeometry::new(page_size, 0, 128 * 1024 + 1, page_size + 1, 4096).unwrap();
        assert_eq!(zero_guard.guard_size, 0);
        assert_eq!(zero_guard.stack_size, 128 * 1024 + page_size);
        assert_eq!(zero_guard.tls_size, 2 * page_size);
    }
}

#[test]
fn rejects_invalid_geometry_and_overflow() {
    assert!(WorkerStackGeometry::new(0, 8192, 128 * 1024, 512, 4096).is_none());
    assert!(WorkerStackGeometry::new(6000, 8192, 128 * 1024, 512, 4096).is_none());
    assert!(WorkerStackGeometry::new(4096, 8192, 128 * 1024, 0, 4096).is_none());
    assert!(WorkerStackGeometry::new(4096, usize::MAX, 128 * 1024, 512, 4096).is_none());
}
