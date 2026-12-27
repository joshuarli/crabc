#!/usr/bin/env python3
"""Executable process-isolation contracts for the static consumer matrix."""

from __future__ import annotations

import json
import hashlib
import os
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

TEST_ENVIRONMENT = "linux-x86_64"


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "compat/x86_64"))
from native_arch import native_arch
HELPER = ROOT / "compat" / "x86_64" / "owned_static_consumer_matrix.py"
RUNNER = ROOT / "compat" / "x86_64" / "run_owned_static_sysroot.sh"
SCRATCH_ROOT = ROOT / ".work" / native_arch()["work_name"] / "owned-static-consumer-matrix-tests"


class OwnedStaticConsumerMatrixTests(unittest.TestCase):
    """Exercise the helper through child processes, never source-text matching."""

    def setUp(self) -> None:
        SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
        self.fixture_root = Path(
            tempfile.mkdtemp(prefix="consumer-matrix-", dir=SCRATCH_ROOT)
        )
        self.state_root = self.fixture_root / "state"
        self.state_root.mkdir()
        self.addCleanup(self.remove_fixture_root)

    def remove_fixture_root(self) -> None:
        try:
            resolved = self.fixture_root.resolve(strict=True)
        except FileNotFoundError:
            return
        scratch = SCRATCH_ROOT.resolve(strict=True)
        if (
            not self.fixture_root.is_symlink()
            and resolved == self.fixture_root
            and resolved.is_relative_to(scratch)
        ):
            shutil.rmtree(resolved, ignore_errors=True)

    def write_child(self, name: str, body: str) -> list[str]:
        path = self.fixture_root / name
        path.write_text(body, encoding="utf-8")
        return [sys.executable, str(path)]

    def write_manifest(self, jobs: list[dict[str, object]]) -> Path:
        manifest = self.state_root / "jobs.json"
        manifest.write_text(
            json.dumps({"schema": 1, "jobs": jobs}, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        return manifest

    def command(
        self,
        manifest: Path,
        logs: Path,
        *,
        workers: int | None = None,
        timeout: float = 20.0,
        state_root: Path | None = None,
    ) -> list[str]:
        command = [
            sys.executable,
            str(HELPER),
            "--state-root",
            str(self.state_root if state_root is None else state_root),
            "--manifest",
            str(manifest),
            "--log-directory",
            str(logs),
            "--timeout",
            str(timeout),
        ]
        if workers is not None:
            command.extend(("--workers", str(workers)))
        return command

    def invoke(
        self,
        manifest: Path,
        logs: Path,
        *,
        workers: int | None = None,
        timeout: float = 20.0,
        state_root: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        environment = dict(os.environ)
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            self.command(
                manifest,
                logs,
                workers=workers,
                timeout=timeout,
                state_root=state_root,
            ),
            cwd=ROOT,
            env=environment,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=90,
        )

    def summary(self, logs: Path) -> dict[str, object]:
        return json.loads((logs / "summary.json").read_text(encoding="utf-8"))

    def assert_stopped(self, pid: int, message: str) -> None:
        try:
            pid_fd = os.pidfd_open(pid)
        except ProcessLookupError:
            return
        try:
            exited = select.poll()
            exited.register(pid_fd, select.POLLIN)
            self.assertTrue(exited.poll(20_000), message)
        finally:
            os.close(pid_fd)
        try:
            state = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8").rsplit(")", 1)[1].split()[0]
        except (FileNotFoundError, ProcessLookupError):
            return
        self.assertIn(state, {"Z", "X"}, message)

    def wait_for(self, path: Path, message: str) -> None:
        deadline = time.monotonic() + 60
        while not path.exists():
            if time.monotonic() >= deadline:
                self.fail(message)
            time.sleep(0.02)

    def test_failure_is_aggregated_and_later_jobs_still_run(self) -> None:
        failure_marker = self.state_root / "failure-ran"
        success_marker = self.state_root / "success-ran"
        failure = self.write_child(
            "failure.py",
            """\
from pathlib import Path
import sys

Path(sys.argv[1]).write_text("failure", encoding="utf-8")
print("failure-output", flush=True)
raise SystemExit(17)
""",
        )
        success = self.write_child(
            "success.py",
            """\
from pathlib import Path
import sys

Path(sys.argv[1]).write_text("success", encoding="utf-8")
print("success-output", flush=True)
""",
        )
        manifest = self.write_manifest(
            [
                {"name": "failure", "argv": [*failure, str(failure_marker)]},
                {"name": "success", "argv": [*success, str(success_marker)]},
            ]
        )
        logs = self.state_root / "failure-logs"

        result = self.invoke(manifest, logs, workers=1)

        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertTrue(failure_marker.is_file())
        self.assertTrue(success_marker.is_file())
        summary = self.summary(logs)
        self.assertEqual(
            [record["status"] for record in summary["jobs"]], ["failed", "passed"]
        )
        self.assertEqual(summary["jobs"][0]["exit_code"], 17)
        self.assertIn("failure-output", (logs / "failure.log").read_text(encoding="utf-8"))
        self.assertIn("success-output", (logs / "success.log").read_text(encoding="utf-8"))

    def test_timeout_kills_the_whole_owned_process_group(self) -> None:
        child_pid = self.state_root / "timeout-child-pid"
        ready = self.state_root / "timeout-child-ready"
        timeout = self.write_child(
            "timeout.py",
            """\
from pathlib import Path
import subprocess
import sys
import time

child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
Path(sys.argv[1]).write_text(str(child.pid), encoding="utf-8")
Path(sys.argv[2]).touch()
time.sleep(60)
""",
        )
        manifest = self.write_manifest(
            [{"name": "timeout", "argv": [*timeout, str(child_pid), str(ready)]}]
        )
        # A busy machine may need longer to start both programs.
        for limit in (2.0, 20.0):
            logs = self.state_root / f"timeout-logs-{limit}"
            started = time.monotonic()
            result = self.invoke(manifest, logs, workers=1, timeout=limit)
            elapsed = time.monotonic() - started
            if ready.is_file():
                break

        self.assertLess(elapsed, 50.0, "the matrix waited for programs that sleep 60 seconds")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(self.summary(logs)["jobs"][0]["status"], "timeout")
        self.assertTrue(ready.is_file(), "matrix timed out before the child process group became ready")
        self.assert_stopped(
            int(child_pid.read_text(encoding="utf-8")),
            "timeout left an owned child process running",
        )

    def test_clean_leader_exit_with_a_descendant_fails_closed(self) -> None:
        child_pid = self.state_root / "leak-child-pid"
        leak = self.write_child(
            "leak.py",
            """\
from pathlib import Path
import subprocess
import sys

child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
Path(sys.argv[1]).write_text(str(child.pid), encoding="utf-8")
""",
        )
        manifest = self.write_manifest(
            [{"name": "leak", "argv": [*leak, str(child_pid)]}]
        )
        logs = self.state_root / "leak-logs"

        result = self.invoke(manifest, logs, workers=1)

        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(
            self.summary(logs)["jobs"][0]["status"], "process-group-leak"
        )
        self.assert_stopped(
            int(child_pid.read_text(encoding="utf-8")),
            "clean leader exit left an owned descendant running",
        )

    def test_interrupt_cancels_all_active_job_groups_before_returning(self) -> None:
        ready = self.state_root / "cancel-ready"
        child_pid = self.state_root / "cancel-child-pid"
        sleeper = self.write_child(
            "sleeper.py",
            """\
from pathlib import Path
import subprocess
import sys
import time

child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
Path(sys.argv[1]).write_text(str(child.pid), encoding="utf-8")
Path(sys.argv[2]).write_text("ready", encoding="utf-8")
time.sleep(60)
""",
        )
        manifest = self.write_manifest(
            [{"name": "sleeper", "argv": [*sleeper, str(child_pid), str(ready)]}]
        )
        logs = self.state_root / "cancel-logs"
        environment = dict(os.environ)
        environment["PYTHONDONTWRITEBYTECODE"] = "1"

        matrix = subprocess.Popen(
            self.command(manifest, logs, workers=1, timeout=30),
            cwd=ROOT,
            env=environment,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.addCleanup(self.stop_matrix, matrix)
        self.wait_for(ready, "matrix did not start its owned child")
        matrix.send_signal(signal.SIGTERM)
        stdout, stderr = matrix.communicate(timeout=25)

        self.assertEqual(matrix.returncode, 128 + signal.SIGTERM, stdout + stderr)
        self.assertEqual(self.summary(logs)["interrupted_by"], signal.SIGTERM)
        self.assert_stopped(
            int(child_pid.read_text(encoding="utf-8")),
            "interrupt returned before cancelling the owned descendant",
        )

    def stop_matrix(self, matrix: subprocess.Popen[str]) -> None:
        if matrix.poll() is None:
            matrix.kill()
        try:
            matrix.communicate(timeout=60)
        except subprocess.TimeoutExpired:
            matrix.kill()
            matrix.communicate()

    def test_parallel_jobs_keep_logs_and_file_outputs_private(self) -> None:
        rendezvous = self.state_root / "rendezvous"
        left = self.state_root / "left"
        right = self.state_root / "right"
        left.mkdir()
        right.mkdir()
        program = self.write_child(
            "isolated.py",
            """\
from pathlib import Path
import sys
import time

name = sys.argv[1]
private = Path(sys.argv[2])
rendezvous = Path(sys.argv[3])
rendezvous.mkdir(exist_ok=True)
(private / "value").write_text(name, encoding="utf-8")
(rendezvous / (name + ".ready")).write_text("ready", encoding="utf-8")
deadline = time.monotonic() + 3.0
while len(list(rendezvous.glob("*.ready"))) < 2:
    if time.monotonic() >= deadline:
        raise SystemExit("parallel rendezvous timed out")
    time.sleep(0.01)
print("isolated-output:" + name, flush=True)
""",
        )
        manifest = self.write_manifest(
            [
                {"name": "left", "argv": [*program, "left", str(left), str(rendezvous)]},
                {"name": "right", "argv": [*program, "right", str(right), str(rendezvous)]},
            ]
        )
        logs = self.state_root / "isolation-logs"

        result = self.invoke(manifest, logs, workers=2)

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((left / "value").read_text(encoding="utf-8"), "left")
        self.assertEqual((right / "value").read_text(encoding="utf-8"), "right")
        left_log = (logs / "left.log").read_text(encoding="utf-8")
        right_log = (logs / "right.log").read_text(encoding="utf-8")
        self.assertIn("isolated-output:left", left_log)
        self.assertNotIn("isolated-output:right", left_log)
        self.assertIn("isolated-output:right", right_log)
        self.assertNotIn("isolated-output:left", right_log)
        log_mode = (logs / "left.log").stat().st_mode
        self.assertTrue(log_mode & stat.S_IRGRP)
        self.assertFalse(log_mode & stat.S_IROTH)
        summary = self.summary(logs)
        self.assertEqual(summary["workers"], 2)
        self.assertEqual([record["status"] for record in summary["jobs"]], ["passed", "passed"])

    def test_default_worker_count_and_cap_are_enforced(self) -> None:
        success = self.write_child("one.py", "print('one', flush=True)\n")
        manifest = self.write_manifest([{"name": "one", "argv": success}])
        logs = self.state_root / "default-logs"

        default = self.invoke(manifest, logs, workers=None)

        self.assertEqual(default.returncode, 0, default.stdout + default.stderr)
        self.assertEqual(self.summary(logs)["workers"], 4)
        rejected = self.invoke(
            manifest,
            self.state_root / "rejected-logs",
            workers=9,
        )
        self.assertEqual(rejected.returncode, 2, rejected.stdout + rejected.stderr)
        self.assertFalse((self.state_root / "rejected-logs").exists())

    def test_symlinked_log_directory_is_rejected_before_a_job_can_escape(self) -> None:
        marker = self.fixture_root / "job-ran"
        outside = self.fixture_root / "outside-state-root"
        outside.mkdir()
        escaped_logs = self.state_root / "escaped-logs"
        escaped_logs.symlink_to(outside, target_is_directory=True)
        success = self.write_child(
            "escape.py",
            "from pathlib import Path\nimport sys\nPath(sys.argv[1]).write_text('ran')\n",
        )
        manifest = self.write_manifest(
            [{"name": "escape", "argv": [*success, str(marker)]}]
        )

        result = self.invoke(manifest, escaped_logs, workers=1)

        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertFalse(marker.exists())
        self.assertEqual(list(outside.iterdir()), [])

    def test_external_physical_state_root_is_rejected_before_a_job_starts(self) -> None:
        marker = self.fixture_root / "external-state-job-ran"
        success = self.write_child(
            "external-state.py",
            "from pathlib import Path\nimport sys\nPath(sys.argv[1]).write_text('ran')\n",
        )
        manifest = self.write_manifest(
            [{"name": "external-state", "argv": [*success, str(marker)]}]
        )
        logs = self.state_root / "external-state-logs"

        result = self.invoke(manifest, logs, workers=1, state_root=ROOT)

        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertFalse(marker.exists())
        self.assertFalse(logs.exists())

    def test_boolean_manifest_schema_is_rejected_before_a_job_starts(self) -> None:
        marker = self.fixture_root / "boolean-schema-job-ran"
        success = self.write_child(
            "boolean-schema.py",
            "from pathlib import Path\nimport sys\nPath(sys.argv[1]).write_text('ran')\n",
        )
        manifest = self.state_root / "boolean-schema.json"
        manifest.write_text(
            json.dumps(
                {
                    "schema": True,
                    "jobs": [{"name": "boolean-schema", "argv": [*success, str(marker)]}],
                }
            )
            + "\n",
            encoding="utf-8",
        )
        logs = self.state_root / "boolean-schema-logs"

        result = self.invoke(manifest, logs, workers=1)

        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertFalse(marker.exists())
        self.assertFalse(logs.exists())

    def test_serial_comparison_is_an_explicit_four_worker_opt_in(self) -> None:
        environment = dict(os.environ)
        environment.update(
            {
                "CRABC_X86_64_OWNED_STATIC_CONSUMER_WORKERS": "1",
                "CRABC_X86_64_OWNED_STATIC_CONSUMER_BENCHMARK": "1",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
        )

        result = subprocess.run(
            ["bash", str(RUNNER)],
            cwd=ROOT,
            env=environment,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=90,
        )

        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(
            "CRABC_X86_64_OWNED_STATIC_CONSUMER_BENCHMARK=1 requires 4 workers",
            result.stderr,
        )


class InstalledStaticTlsConsumerTests(unittest.TestCase):
    """Run the real installed driver and final audit before TLS/thread execution."""

    @classmethod
    def setUpClass(cls) -> None:
        supplied = os.environ.get("CRABC_X86_64_STATIC_TLS_TEST_SYSROOT")
        if not supplied:
            raise unittest.SkipTest("requires an owned installed static sysroot in the pinned image")
        cls.sysroot = Path(supplied)
        if not cls.sysroot.is_absolute() or not (cls.sysroot / "bin/crabc-cc").is_file():
            raise AssertionError("static TLS regression requires an absolute installed owned driver")
        SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
        cls.work = Path(tempfile.mkdtemp(prefix="installed-tls-", dir=SCRATCH_ROOT))

    def test_static_and_static_pie_audit_then_execute_thread_tls(self) -> None:
        for mode, name in (("-static", "et-exec"), ("-static-pie", "static-pie")):
            with self.subTest(mode=mode):
                result = subprocess.run(
                    ["bash", str(RUNNER), "--consumer-job", str(self.sysroot), mode,
                     str(self.work / name), "installed TLS regression", "pthread"],
                    cwd=ROOT, text=True, capture_output=True, timeout=300, check=False,
                )
                (self.work / (name + ".stdout")).write_text(result.stdout)
                (self.work / (name + ".stderr")).write_text(result.stderr)
                (self.work / (name + ".status")).write_text(str(result.returncode) + "\n")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                candidate = self.work / name / "candidate"
                proof = json.loads(Path(str(candidate) + ".undefined-bindings.json").read_text())
                self.assertEqual(proof["image_sha256"], hashlib.sha256(candidate.read_bytes()).hexdigest())
                self.assertEqual(proof["required_bindings"], [])

    def test_pthread_signal_completion_matches_pinned_fixture(self) -> None:
        for mode, name in (("-static", "signal-et-exec"), ("-static-pie", "signal-static-pie")):
            with self.subTest(mode=mode):
                result = subprocess.run(
                    ["bash", str(RUNNER), "--consumer-job", str(self.sysroot), mode,
                     str(self.work / name), "installed signal regression", "pthread-signal"],
                    cwd=ROOT, text=True, capture_output=True, timeout=300, check=False,
                )
                (self.work / (name + ".stdout")).write_text(result.stdout)
                (self.work / (name + ".stderr")).write_text(result.stderr)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_final_shell_audit_rejects_real_undefined_weak_call(self) -> None:
        fixture = self.work / "required-binding"
        fixture.mkdir()
        (fixture / "tmp").mkdir()
        source = fixture / "weak.c"
        source.write_text(
            "__thread int initialized = 1;\n"
            "__thread int zero;\n"
            "extern int optional_unprovided(void) __attribute__((weak));\n"
            "int retained_call(void) { zero = initialized; return optional_unprovided(); }\n"
            "void __udivti3(void) {}\n"
            "void *const anchor __attribute__((section(\".data.rel.ro\"))) = retained_call;\n"
        )
        start = fixture / "start.S"
        start.write_text(
            ".text\n.globl _start\n.type _start,@function\n"
            "_start: mov $60,%eax\nxor %edi,%edi\nsyscall\n"
            ".size _start,.-_start\n.section .note.GNU-stack,\"\",@progbits\n"
        )
        commands = []

        def run(argv: list[str]) -> subprocess.CompletedProcess[str]:
            result = subprocess.run(argv, cwd=ROOT, text=True, capture_output=True, check=False,
                                    env={**os.environ, "TMPDIR": str(fixture / "tmp")})
            commands.append({"argv": argv, "status": result.returncode,
                             "stdout": result.stdout, "stderr": result.stderr})
            (fixture / "commands.json").write_text(json.dumps(commands, indent=2) + "\n")
            return result

        for path in (source, start):
            result = run(["gcc", "-fPIC", "-fasynchronous-unwind-tables", "-c", str(path),
                          "-o", str(path.with_suffix(".o"))])
            self.assertEqual(result.returncode, 0, result.stderr)
        toolchain = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip())
        linker = toolchain / "lib/rustlib/x86_64-unknown-linux-musl/bin/gcc-ld/ld.lld"
        for mode, name in (("-static", "et-exec"), ("-static-pie", "static-pie")):
            with self.subTest(mode=mode):
                candidate = fixture / name
                result = run([str(linker), "-static", *(["-pie"] if mode == "-static-pie" else []),
                              "--no-dynamic-linker", "--no-undefined", "--emit-relocs", "--eh-frame-hdr",
                              "-z", "relro", "-e", "_start", str(source.with_suffix(".o")),
                              str(start.with_suffix(".o")), "-o", str(candidate)])
                self.assertEqual(result.returncode, 0, result.stderr)
                evidence = []
                for option, label in (("-hW", "header"), ("-lW", "programs"), ("-dW", "dynamic"),
                                      ("-sW", "symbols"), ("-rW", "relocations")):
                    result = run(["readelf", option, str(candidate)])
                    self.assertEqual(result.returncode, 0, result.stderr)
                    path = fixture / (name + "." + label)
                    path.write_text(result.stdout)
                    evidence.append(str(path))
                result = run(["bash", "-c", 'source "$1" --definitions; '
                              'assert_final_static_image "$2" "$3" "$4" "$5" "$6" "$7" "$8" 1',
                              "audit-regression", str(RUNNER), str(candidate), mode, *evidence])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("candidate retains unresolved runtime bindings", result.stderr)
                proof = json.loads(Path(str(candidate) + ".undefined-bindings.json").read_text())
                self.assertEqual(proof["image_sha256"], hashlib.sha256(candidate.read_bytes()).hexdigest())
                self.assertIn("optional_unprovided", [row["symbol"]["name"] for row in proof["required_bindings"]])


if __name__ == "__main__":
    unittest.main()
