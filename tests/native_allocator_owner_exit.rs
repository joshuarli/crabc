#[path = "common/mod.rs"]
mod test_support;

use std::process::{Command, Output};

fn compile_fixture(binary: &std::path::Path, candidate: bool, fixture_name: &str) {
    let root = std::path::Path::new(test_support::REPOSITORY_ROOT);
    let fixture = root.join("tests/fixtures").join(fixture_name);
    let mut command = if candidate {
        Command::new(test_support::crabc_cc())
    } else {
        Command::new("musl-gcc")
    };
    command.args(["-fPIE", "-pie", "-fno-builtin"]);
    if candidate {
        command.args([
            "-I",
            root.join("include").to_str().unwrap(),
            "-L",
            root.join("target/debug").to_str().unwrap(),
            "-Wl,--allow-shlib-undefined",
        ]);
    }
    command.arg(&fixture).args(["-lc", "-o"]).arg(binary);
    let status = command
        .status()
        .expect("failed to compile the native allocator owner-exit fixture");
    assert!(status.success(), "native allocator owner-exit fixture compilation failed");
}

fn run(binary: &std::path::Path, candidate: bool) -> Output {
    let root = std::path::Path::new(test_support::REPOSITORY_ROOT);
    let mut command = Command::new(binary);
    if candidate {
        command.env("LD_LIBRARY_PATH", root.join("target/debug"));
    }
    command
        .output()
        .expect("failed to run the native allocator owner-exit fixture")
}

#[test]
fn native_allocator_owner_exit_matches_pinned_musl() {
    let reference = test_support::TempArtifact::new("native-allocator-owner-exit-reference");
    let candidate = test_support::TempArtifact::new("native-allocator-owner-exit-candidate");
    compile_fixture(&reference, false, "native_allocator_owner_exit_test.c");
    compile_fixture(&candidate, true, "native_allocator_owner_exit_test.c");

    let reference_output = run(&reference, false);
    let candidate_output = run(&candidate, true);
    assert!(
        reference_output.status.success(),
        "pinned musl fixture failed with {:?}: {}",
        reference_output.status.code(),
        String::from_utf8_lossy(&reference_output.stderr),
    );
    assert_eq!(reference_output.stdout, b"native allocator owner exit ok\n");
    assert_eq!(
        candidate_output.status,
        reference_output.status,
        "crabc exit status differs; stderr: {}",
        String::from_utf8_lossy(&candidate_output.stderr),
    );
    assert_eq!(candidate_output.stdout, reference_output.stdout);
    assert_eq!(candidate_output.stderr, reference_output.stderr);
}

#[test]
fn native_allocator_four_tsd_passes_preserve_joined_clients() {
    let reference = test_support::TempArtifact::new("native-allocator-tsd-rearm-reference");
    let candidate = test_support::TempArtifact::new("native-allocator-tsd-rearm-candidate");
    compile_fixture(&reference, false, "native_allocator_tsd_rearm_test.c");
    compile_fixture(&candidate, true, "native_allocator_tsd_rearm_test.c");

    let reference_output = run(&reference, false);
    let candidate_output = run(&candidate, true);
    assert!(
        reference_output.status.success(),
        "pinned musl TSD rearm fixture failed: {}",
        String::from_utf8_lossy(&reference_output.stderr),
    );
    assert_eq!(reference_output.stdout, b"native allocator TSD rearm ok\n");
    assert_eq!(
        candidate_output.status,
        reference_output.status,
        "crabc TSD rearm status differs; stderr: {}",
        String::from_utf8_lossy(&candidate_output.stderr),
    );
    assert_eq!(candidate_output.stdout, reference_output.stdout);
    assert_eq!(candidate_output.stderr, reference_output.stderr);
}

#[test]
fn native_allocator_create_refusal_preserves_live_clients_through_cancelled_tsd() {
    let reference = test_support::TempArtifact::new("native-allocator-worker-refusal-reference");
    let candidate = test_support::TempArtifact::new("native-allocator-worker-refusal-candidate");
    compile_fixture(&reference, false, "native_allocator_worker_refusal_test.c");
    compile_fixture(&candidate, true, "native_allocator_worker_refusal_test.c");

    let reference_output = run(&reference, false);
    let candidate_output = run(&candidate, true);
    assert!(
        reference_output.status.success(),
        "pinned musl worker refusal fixture failed: {}",
        String::from_utf8_lossy(&reference_output.stderr),
    );
    assert_eq!(reference_output.stdout, b"native allocator worker refusal ok\n");
    assert_eq!(
        candidate_output.status,
        reference_output.status,
        "crabc worker refusal status differs; stderr: {}",
        String::from_utf8_lossy(&candidate_output.stderr),
    );
    assert_eq!(candidate_output.stdout, reference_output.stdout);
    assert_eq!(candidate_output.stderr, reference_output.stderr);
}
