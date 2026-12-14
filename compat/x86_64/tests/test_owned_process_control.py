#!/usr/bin/env python3
"""Installed POSIX process-control evidence stays source-bound."""

from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import tomllib
import unittest

TEST_ENVIRONMENT = "image"


ROOT = Path(__file__).resolve().parents[3]
CARGO = ROOT / "libc" / "Cargo.toml"
COVERAGE = ROOT / "compat" / "crabc-rs" / "coverage.toml"
STATIC_ROOT = ROOT / "libc" / "src" / "c_abi" / "x86_64" / "static_c_abi.rs"
PROCESS_EXEC = ROOT / "libc" / "src" / "c_abi" / "x86_64" / "process_exec.rs"
PROCESS_CONTEXT = ROOT / "libc" / "src" / "c_abi" / "x86_64" / "process_context.rs"
PROCESS_RESOURCES = ROOT / "libc" / "src" / "c_abi" / "x86_64" / "process_resources.rs"
CHILD_REAPING = ROOT / "libc" / "src" / "c_abi" / "x86_64" / "child_reaping.rs"
WAIT_EXTENSIONS = ROOT / "libc" / "src" / "c_abi" / "x86_64" / "wait_extensions.rs"
QUALIFICATION = ROOT / "compat" / "x86_64" / "owned_dynamic_qualification.py"
RUNNER = ROOT / "compat" / "x86_64" / "run_owned_process_control.sh"
PROBE = ROOT / "compat" / "x86_64" / "owned_process_control_probe.c"
DISPATCHER = ROOT / "scripts" / "dev-x86_64.sh"


class OwnedProcessControlTests(unittest.TestCase):
    def test_owned_runtime_selects_the_residual_provider_leaves(self) -> None:
        cargo = CARGO.read_text(encoding="utf-8")
        self.assertNotIn("x86-process-exec", cargo)

        static_root = STATIC_ROOT.read_text(encoding="utf-8")
        for module in (
            "process_exec.rs",
            "process_exec_env.rs",
            "process_exec_path.rs",
            "process_exec_variadic.rs",
            "process_exec_execl.rs",
            "process_exec_execle.rs",
            "process_exec_execlp.rs",
            "process_context.rs",
            "child_reaping.rs",
            "wait_extensions.rs",
            "process_resources.rs",
            "posix_spawnattr_init.rs",
            "posix_spawnattr_destroy.rs",
            "posix_spawnattr_getflags.rs",
            "posix_spawnattr_getpgroup.rs",
            "posix_spawnattr_getschedparam.rs",
            "posix_spawnattr_getschedpolicy.rs",
            "posix_spawnattr_signal_fields.rs",
            "posix_spawnattr_setpgroup.rs",
            "posix_spawnattr_setschedparam.rs",
            "posix_spawnattr_setschedpolicy.rs",
        ):
            self.assertIn(f'#[path = "{module}"]', static_root)

    def test_source_mapping_keeps_fexecve_and_cancellation_boundaries_explicit(self) -> None:
        process_exec = PROCESS_EXEC.read_text(encoding="utf-8")
        self.assertIn("src/process/execve.c", process_exec)
        self.assertIn("src/process/fexecve.c", process_exec)
        self.assertIn("execveat", process_exec)
        self.assertIn("AT_EMPTY_PATH", process_exec)

        self.assertIn("src/unistd/nice.c", PROCESS_RESOURCES.read_text(encoding="utf-8"))
        context = PROCESS_CONTEXT.read_text(encoding="utf-8")
        for source in ("src/unistd/setpgid.c", "src/unistd/setpgrp.c", "src/unistd/setsid.c"):
            self.assertIn(source, context)

        reaping = CHILD_REAPING.read_text(encoding="utf-8")
        for source in ("src/process/wait.c", "src/process/waitpid.c", "src/process/waitid.c", "syscall_cp"):
            self.assertIn(source, reaping)

        extensions = WAIT_EXTENSIONS.read_text(encoding="utf-8")
        self.assertIn("src/linux/wait3.c", extensions)
        self.assertIn("src/linux/wait4.c", extensions)
        self.assertIn("cancellation-point syscall route", extensions)

    def test_runner_binds_one_object_and_records_the_one_intentional_difference(self) -> None:
        runner = RUNNER.read_text(encoding="utf-8")
        for required in (
            "PROCESS_CONTROL_SYMBOLS",
            "assert_static_symbols",
            "assert_static_receipt_and_elf",
            "assert_dynamic_symbols",
            "assert_dynamic_receipt_and_elf",
            '"$work/workload.o"',
            "static static-pie",
            "kernel direct",
            "fexecve-seccomp=9",
            "fexecve-seccomp=38",
            "manifest_sha256",
            "one workload object",
        ):
            self.assertIn(required, runner)

    def test_static_links_bind_the_object_to_the_sealed_runtime_receipt(self) -> None:
        runner = RUNNER.read_text(encoding="utf-8")
        for required in (
            "--link-receipt",
            "assert_static_receipt_and_elf",
            "assert_static_receipt_tampering_rejected",
            "assert_static_manifest_tampering_rejected",
            "manifest/runtime identity",
            "runtime or workload input receipt drifted",
            "output identity drifted",
            "manifest/runtime identity drifted: libc",
            "owned_link_contract",
            "input_receipts",
        ):
            self.assertIn(required, runner)

        # The manifest mutation must be tested only after both receipt paths
        # have been rebound to the copied product and that copy has passed.
        self.assertIn(
            "forged_trace.write_bytes(rebind(source_trace.read_bytes()))",
            runner,
        )
        self.assertIn(
            "field.replace(str(source_product), str(forged_product))",
            runner,
        )
        self.assertLess(
            runner.index('assert_static_receipt_and_elf "$forged_product"'),
            runner.index("PY_MANIFEST"),
        )

    def test_runner_symbols_are_exactly_the_frozen_control_roster(self) -> None:
        coverage = tomllib.loads(COVERAGE.read_text(encoding="utf-8"))
        control = next(
            row["symbols"] for row in coverage["capability"] if row["id"] == "process.control"
        )
        runner = RUNNER.read_text(encoding="utf-8")
        match = re.search(r"^readonly PROCESS_CONTROL_SYMBOLS='([^']*)'$", runner, re.MULTILINE)
        self.assertIsNotNone(match)
        items = match.group(1).split() if match else []
        self.assertEqual(len(items), len(set(items)))
        self.assertEqual(frozenset(items), frozenset(control))

    def test_qualification_and_dispatcher_register_the_runner(self) -> None:
        self.assertIn(
            '"process-control": ("run_owned_process_control.sh", None)',
            QUALIFICATION.read_text(encoding="utf-8"),
        )
        dispatcher = DISPATCHER.read_text(encoding="utf-8")
        self.assertIn("owned-process-control [--static-sysroot STATIC_SYSROOT] [DYNAMIC_SYSROOT]", dispatcher)
        self.assertIn("run_owned_process_control.sh", dispatcher)

    def test_supplied_product_escape_is_rejected_before_building(self) -> None:
        scratch_root = ROOT / ".work/x86_64/tmp"
        scratch_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch_root) as temporary:
            result = subprocess.run(
                ["bash", str(RUNNER), str(ROOT)],
                env={**os.environ, "TMPDIR": temporary},
                text=True,
                capture_output=True,
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            "process-control product must be a checkout .work directory",
            result.stderr,
        )
        self.assertNotIn("evidence:", result.stdout)

    def test_static_replay_parser_rejects_invalid_arguments_before_output(self) -> None:
        scratch_root = ROOT / ".work/x86_64/tmp"
        scratch_root.mkdir(parents=True, exist_ok=True)
        cases = (
            ["--static-sysroot"],
            ["--static-sysroot", ""],
            [""],
            ["--static-sysroot", "--unknown"],
            ["--static-sysroot", "-x"],
            ["--unknown"],
            ["-x"],
            ["--static-sysroot", str(ROOT), "--static-sysroot", str(ROOT)],
            [str(ROOT), str(ROOT)],
            [str(ROOT), ""],
            ["--static-sysroot", str(ROOT), ""],
        )
        with tempfile.TemporaryDirectory(dir=scratch_root) as temporary:
            for arguments in cases:
                with self.subTest(arguments=arguments):
                    result = subprocess.run(
                        ["bash", str(RUNNER), *arguments], cwd=ROOT,
                        env={**os.environ, "TMPDIR": temporary},
                        capture_output=True, text=True,
                    )
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertEqual(result.stdout, "")
                    self.assertEqual(result.stderr,
                        f"usage: {RUNNER} [--static-sysroot STATIC_SYSROOT] [DYNAMIC_SYSROOT]\n")
                    self.assertEqual(list(Path(temporary).iterdir()), [])

    def test_static_replay_rejects_ambient_or_incomplete_products_before_building(self) -> None:
        scratch_root = ROOT / ".work/x86_64/tmp"
        scratch_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch_root) as temporary:
            incomplete = Path(temporary) / "incomplete"
            incomplete.mkdir()
            for product in (ROOT, incomplete):
                with self.subTest(product=product):
                    result = subprocess.run(
                        ["bash", str(RUNNER), "--static-sysroot", str(product)], cwd=ROOT,
                        env={**os.environ, "TMPDIR": temporary}, capture_output=True, text=True,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, "")
                    self.assertEqual(list(Path(temporary).iterdir()), [incomplete])

    def test_supplied_static_selection_preserves_existing_dynamic_only_route(self) -> None:
        runner = RUNNER.read_text(encoding="utf-8")
        for required in (
            "dynamic_was_supplied=0",
            'elif [ "$dynamic_was_supplied" -eq 0 ]; then',
            'static_product="$provided_static"',
            '"$static_product/bin/crabc-cc" "-$mode"',
            'assert_static_receipt_and_elf "$static_product"',
            'assert_static_receipt_tampering_rejected "$static_product"',
            'assert_static_manifest_tampering_rejected "$static_product"',
        ):
            self.assertIn(required, runner)

    def test_process_capture_retains_actual_status_and_failure_behavior(self) -> None:
        runner = RUNNER.read_text(encoding="utf-8")
        match = re.search(r"^run_in_root\(\) \{\n.*?^\}", runner, re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(match)
        scratch_root = ROOT / ".work/x86_64/tmp"
        scratch_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch_root) as temporary:
            work = Path(temporary)
            for status in (0, 7, 124):
                with self.subTest(status=status):
                    child = work / f"chroot-{status}"
                    child.write_text(f"#!/bin/sh\nprintf 'raw stdout\\n'\nprintf 'raw stderr\\n' >&2\nexit {status}\n")
                    child.chmod(0o755)
                    output = work / f"result-{status}.stdout"
                    body = ("set -euo pipefail\nCHROOT=$1\n" + match.group(0)
                            + '\nrun_in_root "$2" "$3" /consumer\n')
                    result = subprocess.run(
                        ["bash", "-c", body, "process-capture", str(child), str(work), str(output)],
                        cwd=ROOT, capture_output=True, text=True,
                    )
                    self.assertEqual(result.returncode, status)
                    self.assertEqual(output.read_text(), "raw stdout\n")
                    self.assertEqual(output.with_suffix(".stderr").read_text(), "raw stderr\n")
                    self.assertEqual(output.with_suffix(".status").read_text(), f"{status}\n")

    def test_raw_fork_worker_waits_for_creator_locks_to_be_released(self) -> None:
        scratch = ROOT / ".work/x86_64/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix="process-control-creator-", dir=scratch))
        control = work / "creator.c"
        control.write_text(r"""#define _GNU_SOURCE
#include <sched.h>
#include <unistd.h>

extern int __real___clone(int (*)(void *), void *, int, void *, int *, void *, int *);

int __wrap___clone(int (*entry)(void *), void *stack, int flags, void *argument,
    int *parent_tid, void *tls, int *child_tid)
{
    int result = __real___clone(entry, stack, flags, argument, parent_tid, tls, child_tid);
    if (result > 0 && (flags & CLONE_THREAD)) {
        static const char marker[] = "creator-before-unlock\n";
        (void)write(2, marker, sizeof marker - 1);
        (void)usleep(500000);
    }
    return result;
}
""", encoding="utf-8")
        root = work / "root"
        root.mkdir()
        consumer = root / "consumer"
        compiled = subprocess.run(
            ["/usr/local/bin/crabc-x86_64-musl-gcc", "-std=c11", "-fno-builtin",
             '-DCRABC_PROCESS_CONTROL_EXECUTABLE="/consumer"', str(PROBE), str(control),
             "-static", "-fno-pie", "-no-pie", "-pthread", "-Wl,--wrap=__clone",
             "-o", str(consumer)],
            capture_output=True,
        )
        (work / "compile.stdout").write_bytes(compiled.stdout)
        (work / "compile.stderr").write_bytes(compiled.stderr)
        self.assertEqual(compiled.returncode, 0, compiled.stderr.decode(errors="replace"))
        chroot = shutil.which("chroot")
        self.assertIsNotNone(chroot, "native process-control test requires chroot")
        timed_out = False
        with (work / "stdout").open("wb") as stdout, (work / "stderr").open("wb") as stderr:
            process = subprocess.Popen(
                [chroot, str(root), "/consumer"],
                env={"PATH": "/", "EXEC_TOKEN": "parent", "LC_ALL": "C"},
                stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                start_new_session=True,
            )
            try:
                status = process.wait(timeout=40)
            except subprocess.TimeoutExpired:
                timed_out = True
                os.killpg(process.pid, signal.SIGKILL)
                status = process.wait(timeout=5)
        (work / "status").write_text(f"{status}\n", encoding="utf-8")
        output = (work / "stdout").read_bytes()
        error = (work / "stderr").read_bytes()
        self.assertFalse(timed_out, f"raw-fork worker inherited creator locks; evidence: {work}; {error!r}")
        self.assertEqual(status, 0, f"{work}: {output!r}; {error!r}")
        self.assertEqual(output, b"owned-process-control-ok fexecve-seccomp=9\n")
        self.assertEqual(error, b"creator-before-unlock\n")


class StaticProcessReceiptTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = ROOT / ".work/x86_64/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        temporary = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.product = self.work / "product"
        self.library = self.product / "usr/lib"
        self.library.mkdir(parents=True)
        for name in ("crt1.o", "rcrt1.o", "crti.o", "crtn.o", "libc.a", "libcrabc-builtins.a"):
            (self.library / name).write_text(name)
        manifest = self.product / "share/crabc/manifest.json"
        manifest.parent.mkdir(parents=True)
        manifest.write_text(json.dumps({
            "format": "crabc-x86-64-owned-static-sysroot-v1",
            "target": "x86_64-unknown-linux-musl",
            "installed": {"files": {
                path.relative_to(self.product).as_posix(): self.digest(path)
                for path in self.library.iterdir()
            }},
        }))
        self.object = self.work / "workload.o"
        self.object.write_text("owned workload")
        self.consumer = self.work / "consumer"
        self.consumer.write_text("owned consumer")
        self.linker = self.work / "mold"
        self.linker.write_text("resolved linker")
        self.receipt = self.work / "consumer.receipt.json"
        self.receipt.with_suffix(".map").write_text("owned link map")
        Path(str(self.consumer) + ".segments").write_text("LOAD")
        Path(str(self.consumer) + ".dynamic").write_text("no dynamic section")
        runner = RUNNER.read_text(encoding="utf-8")
        self.checker = runner.split("<<'PY_STATIC'\n", 1)[1].split("\nPY_STATIC", 1)[0]

    @staticmethod
    def digest(path: Path) -> str:
        return sha256(path.read_bytes()).hexdigest()

    def make_receipt(self, mode: str, *, extract_builtins: bool = False) -> dict:
        pie = mode == "static-pie"
        entry = "rcrt1.o" if pie else "crt1.o"
        runtime = list(zip(
            ("crt-entry", "crt-prologue", "libc", "builtins", "crt-epilogue"),
            (self.library / name for name in
             (entry, "crti.o", "libc.a", "libcrabc-builtins.a", "crtn.o")),
        ))
        self.trace = ["trace: " + str(self.library / entry),
                      "trace: " + str(self.library / "crti.o"),
                      "trace: " + str(self.object),
                      "trace: " + str(self.library / "libc.a") + "(runtime.o)",
                      "trace: " + str(self.library / "crtn.o")]
        if extract_builtins:
            self.trace.append("trace: " + str(self.library / "libcrabc-builtins.a") + "(helper.o)")
        Path(str(self.consumer) + ".header").write_text(
            "Type: " + ("DYN" if pie else "EXEC") + " (owned)\n"
            "Machine: Advanced Micro Devices X86-64\n"
        )
        return {
            "schema": 1,
            "format": "crabc-x86-64-sealed-static-driver-v1",
            "target": "x86_64-unknown-linux-musl",
            "mode": {"id": "static-pie" if pie else "static-et-exec",
                     "elf_type": "ET_DYN" if pie else "ET_EXEC",
                     "crt_object": entry, "interpreter": "absent"},
            "input_receipts": [
                {"role": role, "path": path.relative_to(self.product).as_posix(),
                 "sha256": self.digest(path)} for role, path in runtime
            ] + [{"role": "application", "path": str(self.object),
                  "sha256": self.digest(self.object)}],
            "resolved_linker": {"path": str(self.linker), "sha256": self.digest(self.linker)},
            "owned_link_contract": [
                "mold", "-static", *(["-pie"] if pie else []),
                "--no-dynamic-linker", "--no-undefined", "--eh-frame-hdr", "--gc-sections",
                "-z", "relro", "-z", "now", "-e", "_start", str(self.library / entry),
                str(self.library / "crti.o"), "<application-objects>",
                str(self.library / "libc.a"), str(self.library / "libcrabc-builtins.a"),
                str(self.library / "crtn.o"), "-o", "<output>",
            ],
            "output": {"path": str(self.consumer), "sha256": self.digest(self.consumer)},
        }

    def audit(self, mode: str, record: dict) -> subprocess.CompletedProcess:
        self.receipt.with_suffix(".trace").write_text("\n".join(self.trace) + "\n")
        for field, suffix in (("map", ".map"), ("trace", ".trace")):
            sidecar = self.receipt.with_suffix(suffix)
            record[field] = {"path": sidecar.name, "sha256": self.digest(sidecar)}
        self.receipt.write_text(json.dumps(record))
        return subprocess.run(
            [sys.executable, "-B", "-", str(self.product), str(self.consumer), mode,
             str(self.object), str(self.receipt), str(self.linker), str(ROOT)],
            input=self.checker, capture_output=True, text=True, cwd=ROOT,
        )

    def test_unused_builtins_archive_remains_declared_without_extraction(self) -> None:
        for mode in ("static", "static-pie"):
            for extracted in (False, True):
                with self.subTest(mode=mode, extracted=extracted):
                    result = self.audit(mode, self.make_receipt(mode, extract_builtins=extracted))
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_trace_requires_libc_and_every_direct_input(self) -> None:
        for mode in ("static", "static-pie"):
            for index in range(5):
                with self.subTest(mode=mode, omitted=index):
                    record = self.make_receipt(mode)
                    del self.trace[index]
                    result = self.audit(mode, record)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("trace omitted an owned or workload input", result.stderr)

    def test_trace_rejects_an_undeclared_input(self) -> None:
        record = self.make_receipt("static")
        self.trace.append(str(self.work / "unexpected.a") + "(helper.o)")
        result = self.audit("static", record)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("trace escaped the owned inputs", result.stderr)

    def test_static_receipt_rejects_an_unexpected_linker(self) -> None:
        record = self.make_receipt("static")
        record["resolved_linker"]["path"] = str(self.work / "ld.lld")
        result = self.audit("static", record)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("resolved linker identity drifted", result.stderr)

    def test_unused_builtins_still_requires_exact_declaration_and_hash(self) -> None:
        for mutation in ("missing-record", "hash", "vector"):
            with self.subTest(mutation=mutation):
                record = self.make_receipt("static")
                if mutation == "missing-record":
                    del record["input_receipts"][3]
                elif mutation == "hash":
                    record["input_receipts"][3]["sha256"] = "0" * 64
                else:
                    record["owned_link_contract"].remove(str(self.library / "libcrabc-builtins.a"))
                result = self.audit("static", record)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("receipt drifted" if mutation != "vector" else "link contract drifted",
                              result.stderr)


if __name__ == "__main__":
    unittest.main()
