#!/usr/bin/env python3
"""Boundary contracts for the private native x86-64 allocator launcher."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
RUNNER = ROOT / "compat/allocator/run-x86_64.sh"
ROOT_DISPATCHER = ROOT / "scripts/dev.sh"
sys.path.insert(0, str(ROOT / "compat/allocator"))
import x86_64_m6_upstream_heap_stress as heap_stress


class X86AllocatorWorkspaceTests(unittest.TestCase):
    """Execute the real launcher with inert Docker in a disposable checkout."""

    def setUp(self) -> None:
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(self.temporary.cleanup)
        self.fixture = Path(self.temporary.name)
        self.checkout = self.fixture / "checkout"
        self.launcher = self.checkout / "compat/allocator/run-x86_64.sh"
        self.launcher.parent.mkdir(parents=True)
        self.launcher.write_text(RUNNER.read_text())
        (self.checkout / "rust-toolchain.toml").write_text((ROOT / "rust-toolchain.toml").read_text())
        core_module = self.checkout / "compat/x86_64/core_image.py"
        core_module.parent.mkdir(parents=True)
        core_module.write_text((ROOT / "compat/x86_64/core_image.py").read_text())
        (core_module.parent / "native_arch.py").write_text((ROOT / "compat/x86_64/native_arch.py").read_text())
        self.boundary = self.checkout / ".work/allocator-x86_64"
        self.capture = self.fixture / "docker-args"
        self.bin = self.fixture / "bin"
        self.bin.mkdir()
        docker = self.bin / "docker"
        docker.write_text('''#!/usr/bin/env bash
set -eu
printf '%s\\n' "$1" >> "$DOCKER_CAPTURE.calls"
if [ "$1" = info ]; then
    printf '%s\\n' "${DOCKER_ARCH:-x86_64}"
elif [ "$1" = image ]; then
    if [ "${3:-}" = --format ]; then
        if [ "${4:-}" = '{{.Id}}' ] || [ "${4:-}" = '{{with .Descriptor}}{{.Digest}}{{else}}{{.Id}}{{end}}' ]; then
            if [[ "${5:-}" = sha256:* ]]; then
                printf '%s\\n' "$5"
            else
            printf 'sha256:4444444444444444444444444444444444444444444444444444444444444444\\n'
            fi
        else
            printf 'linux/amd64\\n'
        fi
    fi
elif [ "$1" = run ]; then
    if [[ " $* " == *' --entrypoint /bin/sh '* ]]; then
        printf '%s\\0' "$@" > "$DOCKER_CAPTURE.authentication"
        exit "${DOCKER_AUTHENTICATION_STATUS:-0}"
    fi
    printf '%s\\0' "$@" > "$DOCKER_CAPTURE"
fi
''')
        docker.chmod(0o755)
        uname = self.bin / "uname"
        uname.write_text("#!/bin/sh\nprintf 'x86_64\\n'\n")
        uname.chmod(0o755)

    def launch(self, *arguments: str, work: str | None = None,
               cpu_limit: str | None = None, cargo_build_jobs: str | None = None,
               allocator_pythonpath: bool = False):
        env = os.environ.copy()
        env.pop("CRABC_ALLOCATOR_X86_64_WORK_DIR", None)
        env.pop("CRABC_ALLOCATOR_X86_64_CPU_LIMIT", None)
        env.pop("CARGO_BUILD_JOBS", None)
        if allocator_pythonpath:
            pythonpath = [str(ROOT / "compat/allocator")]
            if env.get("PYTHONPATH"):
                pythonpath.append(env["PYTHONPATH"])
            env["PYTHONPATH"] = os.pathsep.join(pythonpath)
        if work is not None:
            env["CRABC_ALLOCATOR_X86_64_WORK_DIR"] = work
        if cpu_limit is not None:
            env["CRABC_ALLOCATOR_X86_64_CPU_LIMIT"] = cpu_limit
        if cargo_build_jobs is not None:
            env["CARGO_BUILD_JOBS"] = cargo_build_jobs
        env.update(PATH=f"{self.bin}:{env['PATH']}", DOCKER_CAPTURE=str(self.capture))
        return subprocess.run(
            ["bash", str(self.launcher), *arguments], cwd=self.checkout,
            env=env, text=True, capture_output=True,
        )

    def test_refuses_host_and_docker_architecture_mismatch(self):
        (self.bin / "uname").write_text("#!/bin/sh\nprintf 'aarch64\\n'\n")
        result = self.launch("image")
        self.assertEqual(result.returncode, 2)
        self.assertIn("refuses emulation", result.stderr)
        self.assertEqual(Path(str(self.capture) + ".calls").read_text(), "info\n")

    def test_native_commands_bind_all_mutable_state_to_the_checkout(self):
        for command in (("allocator", "--quick"), ("allocator-m1",), ("allocator-m2",), ("allocator-init-recursion",), ("allocator-initialization-tld",), ("allocator-unit",),
                        ("allocator-release-evidence",), ("allocator-perf", "--smoke")):
            with self.subTest(command=command):
                result = self.launch(*command)
                self.assertEqual(result.returncode, 0, result.stderr)
                args = self.capture.read_bytes().split(b"\0")
                for source, target in (
                    ("", "/workspace/.work/allocator-x86_64"),
                    ("target", "/workspace/target"),
                    ("reports", "/workspace/compat/reports"),
                    ("allocator-cache", "/workspace/compat/allocator/.cache"),
                    ("tmp", "/tmp"),
                ):
                    self.assertIn(f"{self.boundary / source}:{target}".encode(), args)
                for name, suffix in (("CARGO_HOME", "/cargo"), ("TMPDIR", "/tmp"),
                                     ("CRABC_WORK_DIR", "")):
                    self.assertIn(f"{name}=/workspace/.work/allocator-x86_64{suffix}".encode(), args)
                self.assertNotIn(b"CARGO_HOME=/opt/cargo", args)
                self.assertFalse(any(arg.endswith(b":/opt/cargo") for arg in args))

    def test_accepts_a_physical_descendant_override(self):
        work = self.boundary / "worker with spaces"
        result = self.launch("allocator", "--quick", work=str(work))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{work}:/workspace/.work/allocator-x86_64".encode(),
                      self.capture.read_bytes().split(b"\0"))

    def test_evidence_runs_record_and_execute_the_same_resolved_image(self):
        for command in (("allocator-m7", "--arena-print"), ("allocator-m7", "--gate", "m7.statistics"),
                        ("allocator-unit",)):
            with self.subTest(command=command):
                result = self.launch(*command)
                self.assertEqual(result.returncode, 0, result.stderr)
                args = self.capture.read_bytes().split(b"\0")
                identity = b"sha256:4444444444444444444444444444444444444444444444444444444444444444"
                self.assertIn(b"CRABC_ALLOCATOR_EVIDENCE_IMAGE_ID=" + identity, args)
                self.assertIn(identity, args)
                self.assertNotIn(b"crabc-allocator-evidence:x86_64", args)

    def test_allocator_image_authentication_is_immutable_and_has_no_mutable_inputs(self):
        result = self.launch("allocator-unit")
        self.assertEqual(result.returncode, 0, result.stderr)
        authentication = Path(str(self.capture) + ".authentication").read_bytes().split(b"\0")
        self.assertIn(b"--read-only", authentication)
        self.assertEqual(authentication[authentication.index(b"--network") + 1], b"none")
        self.assertNotIn(b"--volume", authentication)
        identity = b"sha256:4444444444444444444444444444444444444444444444444444444444444444"
        self.assertIn(identity, authentication)
        self.assertIn(identity, self.capture.read_bytes().split(b"\0"))

    def test_unauthenticated_allocator_image_never_executes_a_producer(self):
        os.environ["DOCKER_AUTHENTICATION_STATUS"] = "1"
        self.addCleanup(os.environ.pop, "DOCKER_AUTHENTICATION_STATUS", None)
        result = self.launch("allocator-unit")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("allocator image authentication failed", result.stderr)
        self.assertFalse(self.capture.exists())

    def test_allocator_unit_selects_one_exact_test_inside_the_pinned_container(self):
        name = "os::tests::native_large_page_retry_suppression"
        result = self.launch("allocator-unit", "--filter", name)
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self.capture.read_bytes().split(b"\0")
        self.assertEqual(args[-4:-1], [
            b"python3", b"compat/allocator/run_unit_x86_64.py", name.encode(),
        ])
        self.assertIn(f"{self.boundary / 'target'}:/workspace/target".encode(), args)

    def test_public_theap_dispatches_only_release_or_debug_leaf(self):
        for arguments in ((), ("--debug",)):
            with self.subTest(arguments=arguments):
                result = self.launch("allocator-public-theap", *arguments)
                self.assertEqual(result.returncode, 0, result.stderr)
                args = self.capture.read_bytes().split(b"\0")
                index = args.index(b"python3")
                self.assertEqual(args[index:index + 2], [
                    b"python3", b"compat/allocator/x86_64_m6_public_theap.py",
                ])
                self.assertEqual(b"--debug" in args, bool(arguments))

        self.capture.unlink(missing_ok=True)
        rejected = self.launch("allocator-public-theap", "--profile", "secure-1")
        self.assertEqual(rejected.returncode, 2)
        self.assertIn("unknown public Theap profile", rejected.stderr)
        self.assertFalse(self.capture.exists())

    def test_allocator_containers_disable_core_dumps(self):
        result = self.launch("allocator-unit")
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self.capture.read_bytes().split(b"\0")
        limit = args.index(b"--ulimit")
        self.assertEqual(args[limit + 1], b"core=0:0")

    def test_allocator_containers_allow_the_locked_arena_fixture(self):
        for command in ("allocator-m1", "allocator-unit"):
            with self.subTest(command=command):
                result = self.launch(command)
                self.assertEqual(result.returncode, 0, result.stderr)
                args = self.capture.read_bytes().split(b"\0")
                self.assertIn(b"memlock=67108864:67108864", args)

    def test_m3_queue_reorder_mode_reaches_its_existing_receiver(self):
        result = self.launch("allocator-m3", "--queue-reorder-only")
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self.capture.read_bytes().split(b"\0")
        self.assertEqual(args[-4:-1], [
            b"python3", b"compat/allocator/m3_x86_64.py", b"--queue-reorder-only",
        ])

        rejected = self.launch("allocator-m3", "--queue-reorder-only", "--miri-only")
        self.assertEqual(rejected.returncode, 2)

    def test_destruction_differential_commands_are_closed_and_run_their_pinned_differential(self):
        for command, runner in (
            ("allocator-heap-destroy", b"compat/allocator/heap_destroy.py"),
            ("allocator-subprocess-lifecycle", b"compat/allocator/subprocess_lifecycle.py"),
            ("allocator-heap-lifecycle", b"compat/allocator/heap_lifecycle.py"),
        ):
            with self.subTest(command=command):
                result = self.launch(command)
                self.assertEqual(result.returncode, 0, result.stderr)
                args = self.capture.read_bytes().split(b"\0")
                self.assertEqual(args[-3:-1], [b"python3", runner])

                rejected = self.launch(command, "unexpected")
                self.assertEqual(rejected.returncode, 2)
                expected_error = (
                    "allocator-heap-lifecycle accepts only --faults"
                    if command == "allocator-heap-lifecycle"
                    else f"{command} takes no arguments"
                )
                self.assertIn(expected_error, rejected.stderr)

    def test_m6_gate_command_is_closed(self):
        for arguments, expected in (
            ((), [b"python3", b"compat/allocator/m6_gate.py", b"--qualification-profile", b"full"]),
            (("--check",), [b"python3", b"compat/allocator/m6_gate.py", b"--check", b"--qualification-profile", b"full"]),
            (("--reader-tests",), [b"python3", b"compat/allocator/tests/test_m6_gate.py"]),
        ):
            with self.subTest(arguments=arguments):
                result = self.launch("allocator-m6", *arguments)
                self.assertEqual(result.returncode, 0, result.stderr)
                args = self.capture.read_bytes().split(b"\0")
                self.assertEqual(args[-1 - len(expected):-1], expected)

        rejected = self.launch("allocator-m6", "--full")
        self.assertEqual(rejected.returncode, 2)
        self.assertIn("allocator-m6 accepts only --check or --reader-tests", rejected.stderr)

    def test_container_dispatch_disables_python_bytecode_writes(self):
        result = self.launch("allocator-m1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"PYTHONDONTWRITEBYTECODE=1", self.capture.read_bytes().split(b"\0"))

    def test_m9_physical_readers_use_allocator_image_and_only_retained_is_read_only(self):
        import sys

        sys.path.insert(0, str(ROOT / "compat/x86_64"))
        import core_image

        for arguments in ((), ("--report", "receipt.json")):
            with self.subTest(arguments=arguments):
                result = self.launch("allocator-m9", *arguments)
                self.assertEqual(result.returncode, 0, result.stderr)
                args = self.capture.read_bytes().split(b"\0")
                self.assertEqual(args[args.index(b"python3") - 1], b"sha256:" + b"4" * 64)
                self.assertNotIn(b"--read-only", args)
        result = self.launch("allocator-m9", "--profile", "baseline", "--validate-retained")
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self.capture.read_bytes().split(b"\0")
        self.assertEqual(args[args.index(b"python3") - 1], b"sha256:" + b"4" * 64)
        self.assertIn(b"--read-only", args)
        self.assertIn(b"--validate-retained", args)
        for option in ("--check", "--reader-tests"):
            with self.subTest(option=option):
                result = self.launch("allocator-m9", option)
                self.assertEqual(result.returncode, 0, result.stderr)
                args = self.capture.read_bytes().split(b"\0")
                self.assertEqual(args[args.index(b"python3") - 1], b"sha256:4444444444444444444444444444444444444444444444444444444444444444")

    def test_m10_qualified_check_uses_core_environment_and_rejects_work_override(self):
        import sys
        sys.path.insert(0, str(ROOT / "compat/x86_64"))
        import core_image
        result = self.launch("allocator-m10", "--profile", "baseline", "--check")
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self.capture.read_bytes().split(b"\0")
        self.assertEqual(args[args.index(b"python3") - 1], core_image.CORE_IMAGE_ID.encode())
        for item in (b"CRABC_WORK_DIR=/workspace/.work/x86_64", b"CARGO_HOME=/workspace/.work/x86_64/cargo",
                     b"RUSTUP_HOME=/opt/rustup", b"PATH=/opt/cargo/bin:/usr/local/bin:/usr/bin:/bin"):
            self.assertIn(item, args)
        self.assertIn(b"--user", args)
        self.assertIn(str(self.boundary).encode() + b"/allocator-cache:/workspace/.work/x86_64/allocator-cache:ro", args)
        result = self.launch("allocator-m10", "--profile", "baseline", "--check", work=str(self.boundary / "nested"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("canonical allocator work directory", result.stderr)

    def test_opt_in_allocator_budget_forwards_cargo_and_caps_the_container(self):
        result = self.launch(
            "allocator-unit", "--filter", "os::tests::native_large_page_retry_suppression",
            cpu_limit="2", cargo_build_jobs="2",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self.capture.read_bytes().split(b"\0")
        self.assertIn(b"--cpus", args)
        self.assertEqual(args[args.index(b"--cpus") + 1], b"2")
        self.assertIn(b"CARGO_BUILD_JOBS=2", args)

    def test_allocator_budget_rejects_invalid_limits_before_docker(self):
        for cpu_limit, cargo_build_jobs in (
            ("0", None), ("-1", None), ("1.5", None), ("workers", None),
            (None, "0"), (None, "-1"), (None, "1.5"), (None, "workers"),
        ):
            with self.subTest(cpu_limit=cpu_limit, cargo_build_jobs=cargo_build_jobs):
                result = self.launch(
                    "allocator-unit", "--filter", "os::tests::native_large_page_retry_suppression",
                    cpu_limit=cpu_limit, cargo_build_jobs=cargo_build_jobs,
                )
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(self.capture.with_suffix(".calls").exists())

    def test_huge_numa_qualification_uses_only_ipc_lock_and_the_resolved_image_id(self):
        result = self.launch("allocator-huge-numa-qualification")
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self.capture.read_bytes().split(b"\0")
        self.assertIn(b"--cap-add=IPC_LOCK", args)
        self.assertIn(b"CRABC_ALLOCATOR_EVIDENCE_IMAGE_ID=sha256:4444444444444444444444444444444444444444444444444444444444444444", args)
        self.assertIn(b"sha256:4444444444444444444444444444444444444444444444444444444444444444", args)
        self.assertEqual(args[-3:-1], [
            b"python3", b"compat/allocator/x86_64_huge_numa_qualification.py",
        ])
        self.assertNotIn(b"--security-opt", args)

    def test_huge_numa_reader_tests_keep_the_default_container_capabilities(self):
        result = self.launch("allocator-huge-numa-qualification", "--reader-tests")
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self.capture.read_bytes().split(b"\0")
        self.assertNotIn(b"--cap-add=IPC_LOCK", args)
        self.assertIn(b"CRABC_ALLOCATOR_EVIDENCE_IMAGE_ID=sha256:4444444444444444444444444444444444444444444444444444444444444444", args)
        self.assertEqual(args[-3:-1], [
            b"python3", b"compat/allocator/tests/test_x86_64_huge_numa_qualification.py",
        ])

    def test_allocator_unit_rejects_ambiguous_filters_before_docker(self):
        for arguments in (("--filter",), ("--filter", ""), ("--filter", "os"),
                          ("--filter", "os::"), ("--filter", "../test"),
                          ("--filter", "--ignored"), ("--filter", "os::test", "--ignored")):
            with self.subTest(arguments=arguments):
                result = self.launch("allocator-unit", *arguments)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(self.capture.with_suffix(".calls").exists())

    def test_rejects_external_named_traversal_and_mount_syntax_before_docker(self):
        for work in (str(self.fixture / "outside"), "named-volume", "../outside",
                     str(self.boundary / "../escape"), str(self.boundary) + ":/override"):
            with self.subTest(work=work):
                result = self.launch("allocator", "--quick", work=work)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(self.capture.with_suffix(".calls").exists())

    def test_rejects_symlink_escapes_before_docker_or_directory_creation(self):
        outside = self.fixture / "outside"
        outside.mkdir()
        for suffix in (".work", ".work/allocator-x86_64",
                       ".work/allocator-x86_64/target", ".work/allocator-x86_64/cargo",
                       ".work/allocator-x86_64/tmp", ".work/allocator-x86_64/reports",
                       ".work/allocator-x86_64/allocator-cache"):
            with self.subTest(suffix=suffix):
                link = self.checkout / suffix
                link.parent.mkdir(parents=True, exist_ok=True)
                link.symlink_to(outside, target_is_directory=True)
                result = self.launch("allocator", "--quick")
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(self.capture.with_suffix(".calls").exists())
                self.assertEqual(list(outside.iterdir()), [])
                link.unlink()

    def test_linked_worktree_mounts_actual_readonly_git_metadata_without_git_env(self):
        repository = self.fixture / "repository"
        repository.mkdir()
        subprocess.run(
            ["git", "init", "--initial-branch=main", str(repository)],
            check=True,
            text=True,
            capture_output=True,
        )
        for key, value in (("user.email", "allocator@example.invalid"), ("user.name", "Allocator")):
            subprocess.run(
                ["git", "-C", str(repository), "config", key, value],
                check=True,
                text=True,
                capture_output=True,
            )
        (repository / "README").write_text("linked-worktree fixture\n", encoding="utf-8")
        subprocess.run(
            ["git", "-C", str(repository), "add", "README"],
            check=True,
            text=True,
            capture_output=True,
        )
        subprocess.run(
            ["git", "-C", str(repository), "commit", "-m", "fixture"],
            check=True,
            text=True,
            capture_output=True,
        )
        linked = self.fixture / "linked-worktree"
        subprocess.run(
            ["git", "-C", str(repository), "worktree", "add", "-b", "linked", str(linked)],
            check=True,
            text=True,
            capture_output=True,
        )
        launcher = linked / "compat/allocator/run-x86_64.sh"
        launcher.parent.mkdir(parents=True)
        launcher.write_text(RUNNER.read_text(encoding="utf-8"), encoding="utf-8")
        (linked / "rust-toolchain.toml").write_text((ROOT / "rust-toolchain.toml").read_text())
        native = linked / "compat/x86_64"
        native.mkdir(parents=True)
        for name in ("native_arch.py", "core_image.py"):
            (native / name).write_text((ROOT / "compat/x86_64" / name).read_text())
        environment = os.environ.copy()
        environment.update(PATH=f"{self.bin}:{environment['PATH']}", DOCKER_CAPTURE=str(self.capture))
        result = subprocess.run(
            ["bash", str(launcher), "allocator", "--quick"],
            cwd=linked,
            env=environment,
            text=True,
            capture_output=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        arguments = self.capture.read_bytes().split(b"\0")
        common = subprocess.run(
            ["git", "-C", str(linked), "rev-parse", "--path-format=absolute", "--git-common-dir"],
            check=True,
            text=True,
            capture_output=True,
        ).stdout.strip()
        self.assertIn(f"{common}:{common}:ro".encode(), arguments)
        self.assertIn(f"{linked}:{linked}:ro".encode(), arguments)
        self.assertNotIn(b"GIT_DIR=", arguments)
        self.assertNotIn(b"GIT_WORK_TREE=", arguments)

    def test_help_and_invalid_commands_create_no_workspace_or_docker_state(self):
        for args, expected in ((("--help",), 0), (("shell",), 2),
                               (("allocator", "--full"), 2)):
            result = self.launch(*args)
            self.assertEqual(result.returncode, expected, result.stderr)
        self.assertFalse((self.checkout / ".work").exists())
        self.assertFalse(self.capture.with_suffix(".calls").exists())

    def test_upstream_heap_stress_forwards_every_admitted_case(self):
        for case in heap_stress.MATRIX:
            with self.subTest(case=case):
                result = self.launch(
                    "allocator-upstream-heap-stress", "--case", *(str(value) for value in case),
                    allocator_pythonpath=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                arguments = self.capture.read_bytes().split(b"\0")[:-1]
                self.assertEqual(
                    arguments[-6:],
                    [b"python3", b"compat/allocator/x86_64_m6_upstream_heap_stress.py",
                     b"--case", *(str(value).encode() for value in case)],
                )

    def test_upstream_heap_stress_without_a_case_keeps_the_full_matrix(self):
        result = self.launch("allocator-upstream-heap-stress", allocator_pythonpath=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        arguments = self.capture.read_bytes().split(b"\0")[:-1]
        self.assertEqual(
            arguments[-2:],
            [b"python3", b"compat/allocator/x86_64_m6_upstream_heap_stress.py"],
        )

    def test_m1_clock_fallback_dispatches_offline_command_without_arguments(self):
        help_result = self.launch("--help")
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        self.assertIn("allocator-m1-clock-fallback", help_result.stdout)
        self.assertFalse(self.capture.with_suffix(".calls").exists())

        result = self.launch("allocator-m1-clock-fallback")
        self.assertEqual(result.returncode, 0, result.stderr)
        arguments = self.capture.read_bytes().split(b"\0")[:-1]
        self.assertEqual(
            arguments[-3:],
            [b"python3", b"compat/allocator/m1_clock_fallback_x86_64.py", b"--offline"],
        )

        self.capture.unlink(missing_ok=True)
        self.capture.with_suffix(".calls").unlink(missing_ok=True)
        rejected = self.launch("allocator-m1-clock-fallback", "unexpected")
        self.assertEqual(rejected.returncode, 2)
        self.assertIn("allocator-m1-clock-fallback takes no arguments", rejected.stderr)
        self.assertFalse(self.capture.with_suffix(".calls").exists())

    def test_upstream_heap_stress_rejects_invalid_cases_before_docker(self):
        invalid_arguments = (
            ("--case",),
            ("--case", "4", "1"),
            ("--case", "4", "1", "8", "extra"),
            ("--case", "4", "x", "8"),
            ("--case", "4", "2", "8"),
            ("--unknown",),
        )
        for arguments in invalid_arguments:
            with self.subTest(arguments=arguments):
                result = self.launch("allocator-upstream-heap-stress", *arguments,
                                     allocator_pythonpath=True)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(self.capture.with_suffix(".calls").exists())
                self.assertFalse((self.checkout / ".work").exists())

    def test_cold_arena_prefix_retry_dispatches_closed_offline_command(self):
        help_result = self.launch("--help")
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        self.assertIn("allocator-cold-arena-prefix-retry", help_result.stdout)
        self.assertFalse(self.capture.with_suffix(".calls").exists())

        result = self.launch("allocator-cold-arena-prefix-retry")
        self.assertEqual(result.returncode, 0, result.stderr)
        arguments = self.capture.read_bytes().split(b"\0")[:-1]
        self.assertEqual(
            arguments[-3:],
            [b"python3", b"compat/allocator/x86_64_cold_arena_prefix_retry.py", b"--offline"],
        )

        self.capture.unlink(missing_ok=True)
        self.capture.with_suffix(".calls").unlink(missing_ok=True)
        rejected = self.launch("allocator-cold-arena-prefix-retry", "unexpected")
        self.assertEqual(rejected.returncode, 2)
        self.assertIn("allocator-cold-arena-prefix-retry takes no arguments", rejected.stderr)
        self.assertFalse(self.capture.with_suffix(".calls").exists())

    def test_m7_configuration_differential_dispatches_closed_secure_profiles(self):
        help_result = self.launch("--help")
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        self.assertIn(
            "allocator-m7 --configuration-differential --configuration-profile secure-1|secure-3|secure-5 [--replay]",
            help_result.stdout,
        )
        selections = (
            ("secure-1", ("--configuration-differential", "--configuration-profile", "secure-1")),
            ("secure-3", ("--configuration-profile", "secure-3", "--configuration-differential")),
            ("secure-5", ("--configuration-differential", "--configuration-profile", "secure-5")),
        )
        for profile, arguments in selections:
            with self.subTest(profile=profile):
                result = self.launch("allocator-m7", *arguments)
                self.assertEqual(result.returncode, 0, result.stderr)
                dispatched = self.capture.read_bytes().split(b"\0")[:-1]
                self.assertEqual(
                    dispatched[-6:],
                    [b"python3", b"compat/allocator/x86_64_m7_gate.py", b"--offline",
                     b"--configuration-differential", b"--configuration-profile", profile.encode()],
                )

    def test_m7_configuration_replay_uses_the_existing_runner_mode(self):
        result = self.launch(
            "allocator-m7", "--configuration-differential", "--configuration-profile", "secure-3",
            "--replay",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        dispatched = self.capture.read_bytes().split(b"\0")[:-1]
        self.assertEqual(
            dispatched[-5:],
            [b"python3", b"compat/allocator/x86_64_m7_gate.py", b"--configuration-replay",
             b"--configuration-profile", b"secure-3"],
        )

    def test_m7_configuration_differential_rejects_invalid_profiles_before_docker(self):
        invalid_selections = (
            ("--configuration-differential", "--configuration-profile", "secure-2"),
            ("--configuration-differential", "--configuration-profile", "secure-4"),
            ("--configuration-differential", "--configuration-profile", "debug-1"),
            ("--configuration-differential", "--configuration-profile", "guarded-secure-1"),
            ("--configuration-differential", "--configuration-profile", "secure-2", "--replay"),
            ("--configuration-differential", "--configuration-profile", "secure-1", "unknown"),
            ("--configuration-differential", "--configuration-profile"),
            ("--configuration-differential",),
            ("--configuration-profile", "secure-1"),
        )
        for arguments in invalid_selections:
            with self.subTest(arguments=arguments):
                self.capture.unlink(missing_ok=True)
                self.capture.with_suffix(".calls").unlink(missing_ok=True)
                result = self.launch("allocator-m7", *arguments)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(self.capture.with_suffix(".calls").exists())
                self.assertFalse((self.checkout / ".work").exists())


class X86_64RunnerBoundaryTests(unittest.TestCase):
    def run_launcher(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory(dir=ROOT / ".work/tmp") as directory:
            uname = Path(directory) / "uname"
            uname.write_text("#!/bin/sh\nprintf 'x86_64\\n'\n")
            uname.chmod(0o755)
            env = os.environ.copy()
            env["PATH"] = f"{directory}:{env['PATH']}"
            return subprocess.run(
                [str(RUNNER), *arguments],
                cwd=ROOT,
                env=env,
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

    def test_script_is_valid_and_exposes_only_private_allocator_commands(self) -> None:
        syntax = subprocess.run(
            ["bash", "-n", str(RUNNER)],
            cwd=ROOT,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

    def test_m1_command_is_closed(self) -> None:
        result = self.run_launcher("allocator-m1", "unexpected")
        self.assertEqual(result.returncode, 2)
        self.assertIn("allocator-m1 takes no arguments", result.stderr)

    def test_m2_command_is_closed(self) -> None:
        result = self.run_launcher("allocator-m2", "unexpected")
        self.assertEqual(result.returncode, 2)
        self.assertIn("allocator-m2 takes no arguments", result.stderr)

    def test_init_recursion_command_is_closed(self) -> None:
        result = self.run_launcher("allocator-init-recursion", "unexpected")
        self.assertEqual(result.returncode, 2)
        self.assertIn("allocator-init-recursion takes no arguments", result.stderr)

    def test_initialization_tld_command_is_closed(self) -> None:
        result = self.run_launcher("allocator-initialization-tld", "unexpected")
        self.assertEqual(result.returncode, 2)
        self.assertIn("allocator-initialization-tld accepts only --reader-tests", result.stderr)

    def test_cmake_modes_command_is_closed(self) -> None:
        result = self.run_launcher("allocator-cmake-modes", "unexpected")
        self.assertEqual(result.returncode, 2)
        self.assertIn("allocator-cmake-modes takes no arguments", result.stderr)

    def test_live_owner_full_medium_remote_release_command_is_closed(
        self,
    ) -> None:
        result = self.run_launcher(
            "allocator-live-owner-full-medium-remote-release", "unexpected"
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-live-owner-full-medium-remote-release takes no arguments",
            result.stderr,
        )

    def test_live_owner_full_medium_one_remote_unfull_reuse_command_is_closed(
        self,
    ) -> None:
        result = self.run_launcher(
            "allocator-live-owner-full-medium-one-remote-unfull-reuse", "unexpected"
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-live-owner-full-medium-one-remote-unfull-reuse takes no arguments",
            result.stderr,
        )

    def test_mapped_adoption_command_is_closed(self) -> None:
        result = self.run_launcher("allocator-mapped-adoption", "unexpected")
        self.assertEqual(result.returncode, 2)
        self.assertIn("allocator-mapped-adoption takes no arguments", result.stderr)

    def test_regular_mapped_reclaim_command_is_closed(self) -> None:
        result = self.run_launcher("allocator-regular-mapped-reclaim", "unexpected")
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-regular-mapped-reclaim takes no arguments",
            result.stderr,
        )

    def test_direct_small_allocation_adoption_command_is_closed(
        self,
    ) -> None:
        result = self.run_launcher(
            "allocator-direct-small-allocation-adoption", "unexpected"
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-direct-small-allocation-adoption takes no arguments",
            result.stderr,
        )

    def test_on_demand_command_is_closed(self) -> None:

        result = self.run_launcher("allocator-on-demand", "unexpected")
        self.assertEqual(result.returncode, 2)
        self.assertIn("allocator-on-demand takes no arguments", result.stderr)

    def test_direct_on_demand_command_is_closed(self) -> None:

        result = self.run_launcher("allocator-direct-on-demand", "unexpected")
        self.assertEqual(result.returncode, 2)
        self.assertIn("allocator-direct-on-demand takes no arguments", result.stderr)

    def test_aligned_overalloc_realloc_command_is_closed(self) -> None:
        result = self.run_launcher("allocator-aligned-overalloc-realloc", "unexpected")
        self.assertEqual(result.returncode, 2)
        self.assertIn("allocator-aligned-overalloc-realloc takes no arguments", result.stderr)

    def test_regular_small_command_is_closed(self) -> None:

        result = self.run_launcher("allocator-regular-small", "unexpected")
        self.assertEqual(result.returncode, 2)
        self.assertIn("allocator-regular-small takes no arguments", result.stderr)

    def test_direct_small_full_retire_command_is_closed(
        self,
    ) -> None:

        result = self.run_launcher("allocator-direct-small-full-retire", "unexpected")
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-direct-small-full-retire takes no arguments",
            result.stderr,
        )

    def test_medium_full_retire_command_is_closed(self) -> None:
        result = self.run_launcher("allocator-medium-full-retire", "unexpected")
        self.assertEqual(result.returncode, 2)
        self.assertIn("allocator-medium-full-retire takes no arguments", result.stderr)

    def test_full_non_direct_small_force_collect_post_exit_command_is_closed(
        self,
    ) -> None:
        result = self.run_launcher(
            "allocator-full-non-direct-small-force-collect-post-exit", "unexpected"
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-full-non-direct-small-force-collect-post-exit takes no arguments",
            result.stderr,
        )

    def test_full_direct_small_force_collect_post_exit_command_is_closed(
        self,
    ) -> None:
        result = self.run_launcher(
            "allocator-full-direct-small-force-collect-post-exit", "unexpected"
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-full-direct-small-force-collect-post-exit takes no arguments",
            result.stderr,
        )

    def test_dynamic_full_medium_one_remote_force_collect_to_mapped_command_is_closed(
        self,
    ) -> None:
        result = self.run_launcher(
            "allocator-dynamic-full-medium-one-remote-force-collect-to-mapped", "unexpected"
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-dynamic-full-medium-one-remote-force-collect-to-mapped takes no arguments",
            result.stderr,
        )

    def test_dynamic_full_medium_unmapped_reabandon_command_is_closed(
        self,
    ) -> None:
        result = self.run_launcher(
            "allocator-dynamic-full-medium-unmapped-reabandon", "unexpected"
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-dynamic-full-medium-unmapped-reabandon takes no arguments",
            result.stderr,
        )

    def test_dynamic_full_direct_small_one_remote_force_collect_to_mapped_command_is_closed(
        self,
    ) -> None:
        result = self.run_launcher(
            "allocator-dynamic-full-direct-small-one-remote-force-collect-to-mapped",
            "unexpected",
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-dynamic-full-direct-small-one-remote-force-collect-to-mapped takes no arguments",
            result.stderr,
        )

    def test_dynamic_full_direct_small_unmapped_reabandon_command_is_closed(
        self,
    ) -> None:
        result = self.run_launcher(
            "allocator-dynamic-full-direct-small-unmapped-reabandon",
            "unexpected",
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-dynamic-full-direct-small-unmapped-reabandon takes no arguments",
            result.stderr,
        )

    def test_dynamic_full_non_direct_small_one_remote_force_collect_to_mapped_command_is_closed(
        self,
    ) -> None:
        result = self.run_launcher(
            "allocator-dynamic-full-non-direct-small-one-remote-force-collect-to-mapped",
            "unexpected",
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-dynamic-full-non-direct-small-one-remote-force-collect-to-mapped takes no arguments",
            result.stderr,
        )

    def test_dynamic_full_non_direct_small_unmapped_reabandon_command_is_closed(
        self,
    ) -> None:
        result = self.run_launcher(
            "allocator-dynamic-full-non-direct-small-unmapped-reabandon",
            "unexpected",
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-dynamic-full-non-direct-small-unmapped-reabandon takes no arguments",
            result.stderr,
        )

    def test_later_thread_exit_full_direct_small_pages_command_is_closed(
        self,
    ) -> None:
        result = self.run_launcher(
            "allocator-later-thread-exit-full-direct-small-pages",
            "unexpected",
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-later-thread-exit-full-direct-small-pages takes no arguments",
            result.stderr,
        )

    def test_dynamic_full_large_one_remote_force_collect_to_mapped_command_is_closed(
        self,
    ) -> None:
        result = self.run_launcher(
            "allocator-dynamic-full-large-one-remote-force-collect-to-mapped", "unexpected"
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-dynamic-full-large-one-remote-force-collect-to-mapped takes no arguments",
            result.stderr,
        )

    def test_dynamic_full_large_unmapped_reabandon_command_is_closed(
        self,
    ) -> None:
        result = self.run_launcher(
            "allocator-dynamic-full-large-unmapped-reabandon", "unexpected"
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-dynamic-full-large-unmapped-reabandon takes no arguments",
            result.stderr,
        )

    def test_dynamic_full_large_homogeneous_aggregate_command_is_closed(
        self,
    ) -> None:
        result = self.run_launcher(
            "allocator-dynamic-full-large-homogeneous-aggregate", "unexpected"
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-dynamic-full-large-homogeneous-aggregate takes no arguments",
            result.stderr,
        )

    def test_dynamic_full_medium_homogeneous_aggregate_command_is_closed(
        self,
    ) -> None:
        result = self.run_launcher(
            "allocator-dynamic-full-medium-homogeneous-aggregate", "unexpected"
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-dynamic-full-medium-homogeneous-aggregate takes no arguments",
            result.stderr,
        )

    def test_dynamic_full_singleton_homogeneous_aggregate_command_is_closed(
        self,
    ) -> None:
        result = self.run_launcher(
            "allocator-dynamic-full-singleton-homogeneous-aggregate", "unexpected"
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-dynamic-full-singleton-homogeneous-aggregate takes no arguments",
            result.stderr,
        )

    def test_dynamic_full_non_direct_small_homogeneous_aggregate_command_is_closed(
        self,
    ) -> None:
        result = self.run_launcher(
            "allocator-dynamic-full-non-direct-small-homogeneous-aggregate", "unexpected"
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-dynamic-full-non-direct-small-homogeneous-aggregate takes no arguments",
            result.stderr,
        )

    def test_dynamic_nonfull_regular_pages_distinct_bin_aggregate_command_is_closed(
        self,
    ) -> None:
        result = self.run_launcher(
            "allocator-dynamic-nonfull-regular-pages-distinct-bin-aggregate",
            "unexpected",
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-dynamic-nonfull-regular-pages-distinct-bin-aggregate takes no arguments",
            result.stderr,
        )

    def test_automatic_pthread_destructor_command_is_closed(
        self,
    ) -> None:
        result = self.run_launcher("allocator-automatic-pthread-destructor", "unexpected")
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-automatic-pthread-destructor takes no arguments",
            result.stderr,
        )

    def test_cancellation_pthread_destructor_command_is_closed(
        self,
    ) -> None:
        result = self.run_launcher("allocator-cancellation-pthread-destructor", "unexpected")
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-cancellation-pthread-destructor takes no arguments",
            result.stderr,
        )

    def test_process_done_pthread_key_command_is_closed(
        self,
    ) -> None:
        result = self.run_launcher("allocator-process-done-pthread-key", "unexpected")
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-process-done-pthread-key takes no arguments",
            result.stderr,
        )

    def test_dynamic_os_aligned_singleton_command_is_closed(
        self,
    ) -> None:
        result = self.run_launcher("allocator-dynamic-os-aligned-singleton", "unexpected")
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-dynamic-os-aligned-singleton takes no arguments",
            result.stderr,
        )

    def test_dynamic_arena_singleton_post_exit_command_is_closed(
        self,
    ) -> None:
        result = self.run_launcher("allocator-dynamic-arena-singleton-post-exit", "unexpected")
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-dynamic-arena-singleton-post-exit takes no arguments",
            result.stderr,
        )

    def test_deferred_free_callback_command_is_closed(
        self,
    ) -> None:
        result = self.run_launcher("allocator-deferred-free-callback", "unexpected")
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "allocator-deferred-free-callback takes no arguments",
            result.stderr,
        )

    def test_help_and_unsupported_command_do_not_need_docker(self) -> None:
        help_result = self.run_launcher("--help")
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        self.assertIn("Private native Linux/x86-64", help_result.stdout)
        self.assertIn("does not provide x86 crabc runtime", help_result.stdout)

        unsupported = self.run_launcher("build")
        self.assertEqual(unsupported.returncode, 2)
        self.assertIn("Usage:", unsupported.stderr)

    def test_root_dispatcher_remains_aarch64_only(self) -> None:
        self.assertFalse((ROOT / "scripts/dev-amd64.sh").exists())


if __name__ == "__main__":
    unittest.main()
