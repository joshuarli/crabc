#!/usr/bin/env python3
"""Contract tests for the owned-product differential aggregate."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]
RUNNER = ROOT / "compat/x86_64/run_owned_differential.sh"
HELPER = ROOT / "compat/x86_64/owned_differential_evidence.py"
DIFFERENTIAL_RUNNER = ROOT / "compat/differential/run.py"


def load_helper():
    specification = importlib.util.spec_from_file_location("owned_differential_evidence", HELPER)
    if specification is None or specification.loader is None:
        raise RuntimeError("cannot load owned differential evidence helper")
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


def load_differential_runner():
    specification = importlib.util.spec_from_file_location("differential_runner", DIFFERENTIAL_RUNNER)
    if specification is None or specification.loader is None:
        raise RuntimeError("cannot load frozen differential runner")
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


class OwnedDifferentialTests(unittest.TestCase):
    def temporary_directory(self):
        scratch = ROOT / ".work/x86_64/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        return tempfile.TemporaryDirectory(prefix="owned-differential-test.", dir=scratch)

    def test_parser_requires_exactly_one_dynamic_product_before_running_tools(self) -> None:
        with self.temporary_directory() as temporary:
            tools = Path(temporary) / "tools"
            tools.mkdir()
            python = tools / "python3"
            python.write_text("#!/bin/sh\nexit 79\n", encoding="utf-8")
            python.chmod(0o755)
            environment = {**os.environ, "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}"}
            for arguments in (
                (),
                ("--static-sysroot",),
                ("--static-sysroot", ""),
                ("--static-sysroot", "-not-a-product"),
                ("-x",),
                ("first", "second"),
                ("--static-sysroot", "first", "--static-sysroot", "second", "dynamic"),
            ):
                with self.subTest(arguments=arguments):
                    result = subprocess.run(
                        ["bash", str(RUNNER), *arguments], cwd=ROOT, env=environment,
                        capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertEqual(result.stdout, "")
                    self.assertEqual(
                        result.stderr,
                        "usage: "
                        f"{RUNNER} [--static-sysroot STATIC_SYSROOT] DYNAMIC_SYSROOT\n",
                    )

    def test_frozen_case_roster_and_direct_headers_are_explicit(self) -> None:
        helper = load_helper()
        differential = load_differential_runner()
        self.assertEqual(
            helper.CASES,
            ("foundational", "string-memory", "allocator", "fd-filesystem", "stdio-fdopen"),
        )
        self.assertEqual(helper.CASES, differential.CASES)
        self.assertEqual(
            helper.REQUIRED_HEADERS["fd-filesystem"],
            ("errno.h", "fcntl.h", "stdio.h", "string.h", "sys/stat.h", "unistd.h"),
        )
        for case in helper.CASES:
            with self.subTest(case=case):
                self.assertTrue((ROOT / "compat/differential/tests" / f"{case}.c").is_file())

    def test_raw_comparison_keeps_status_streams_and_errno_distinct(self) -> None:
        helper = load_helper()
        with self.temporary_directory() as temporary:
            root = Path(temporary)
            reference = helper.RawObservation(
                status_path=root / "reference.status",
                stdout_path=root / "reference.stdout",
                stderr_path=root / "reference.stderr",
            )
            candidate = helper.RawObservation(
                status_path=root / "candidate.status",
                stdout_path=root / "candidate.stdout",
                stderr_path=root / "candidate.stderr",
            )
            for observation in (reference, candidate):
                observation.status_path.write_text("0\n", encoding="ascii")
                observation.stdout_path.write_bytes(b"foundational: errno=34 len=5 value-ok\n")
                observation.stderr_path.write_bytes(b"foundational: stderr\n")

            passed = helper.compare_observations("foundational", "musl", reference, "candidate", candidate)
            self.assertTrue(passed["passed"])
            self.assertEqual(passed["reference"]["errno"], 34)
            self.assertEqual(passed["candidate"]["errno"], 34)

            candidate.stdout_path.write_bytes(b"foundational: errno=0 len=5 value-ok\n")
            errno_drift = helper.compare_observations(
                "foundational", "musl", reference, "candidate", candidate,
            )
            self.assertFalse(errno_drift["passed"])
            self.assertIn("stdout differs", errno_drift["differences"])
            self.assertIn("errno differs", errno_drift["differences"])

            candidate.stdout_path.write_bytes(b"foundational: errno=34 len=5 value-ok\n")
            candidate.stderr_path.write_bytes(b"candidate diagnostic\n")
            stderr_drift = helper.compare_observations(
                "foundational", "musl", reference, "candidate", candidate,
            )
            self.assertFalse(stderr_drift["passed"])
            self.assertEqual(stderr_drift["differences"], ["stderr differs"])

            candidate.stderr_path.write_bytes(b"foundational: stderr\n")
            reference.status_path.write_text("7\n", encoding="ascii")
            candidate.status_path.write_text("7\n", encoding="ascii")
            failed_together = helper.compare_observations(
                "foundational", "musl", reference, "candidate", candidate,
            )
            self.assertFalse(failed_together["passed"])
            self.assertIn("pinned musl reference status is 7", failed_together["differences"])
            self.assertIn("candidate status is 7", failed_together["differences"])

    def test_summary_matrix_requires_all_five_dynamic_four_entry_comparisons(self) -> None:
        helper = load_helper()
        dynamic = helper.frozen_matrix(False)
        full = helper.frozen_matrix(True)

        self.assertEqual(len(dynamic["observations"]), 20)
        self.assertEqual(len(full["observations"]), 30)
        self.assertEqual(len(dynamic["links"]), 15)
        self.assertEqual(len(full["links"]), 25)
        self.assertEqual(len(dynamic["copies"]), 95)
        self.assertEqual(len(full["copies"]), 125)
        for case in helper.CASES:
            with self.subTest(case=case):
                labels = [
                    item["label"] for item in dynamic["observations"] if item["case"] == case
                ]
                self.assertEqual(
                    labels,
                    [
                        "dynamic-pie-kernel",
                        "dynamic-pie-direct",
                        "dynamic-non-pie-kernel",
                        "dynamic-non-pie-direct",
                    ],
                )

    def test_observation_validator_recomputes_retained_zero_status_raw_files(self) -> None:
        helper = load_helper()
        with self.temporary_directory() as temporary:
            work = Path(temporary)
            executions = work / "executions"
            observations = work / "observations"
            executions.mkdir()
            observations.mkdir()
            for label in ("musl", "dynamic-pie-kernel"):
                (executions / f"foundational-{label}.status").write_text("0\n", encoding="ascii")
                (executions / f"foundational-{label}.stdout").write_bytes(
                    b"foundational: errno=34 len=5 value-ok\n"
                )
                (executions / f"foundational-{label}.stderr").write_bytes(b"foundational: stderr\n")
            reference, candidate = helper.observation_paths(work, "foundational", "dynamic-pie-kernel")
            record = helper.compare_observations(
                "foundational", "musl", reference, "dynamic-pie-kernel", candidate,
            )
            record_path = observations / "foundational-dynamic-pie-kernel.json"
            record_path.write_text(json.dumps(record), encoding="utf-8")
            helper.validate_observation_record(work, "foundational", "dynamic-pie-kernel", record_path)

            (executions / "foundational-dynamic-pie-kernel.status").write_text("7\n", encoding="ascii")
            with self.assertRaisesRegex(helper.EvidenceError, "zero-status passing result"):
                helper.validate_observation_record(work, "foundational", "dynamic-pie-kernel", record_path)

    def test_dependency_audit_rejects_ambient_headers(self) -> None:
        helper = load_helper()
        with self.temporary_directory() as temporary:
            root = Path(temporary)
            source = root / "workload.c"
            headers = root / "installed-headers"
            header = headers / "stdio.h"
            headers.mkdir()
            source.write_text("#include <stdio.h>\n", encoding="utf-8")
            header.write_text("/* installed */\n", encoding="utf-8")
            record = f"workload.o: {source} {header} /usr/include/stdio.h\n"
            with self.assertRaisesRegex(helper.EvidenceError, "escapes installed headers"):
                helper.dependency_paths_text(record, source, headers)

    def test_file_copy_identity_rejects_mode_drift(self) -> None:
        helper = load_helper()
        with self.temporary_directory() as temporary:
            root = Path(temporary)
            source = root / "source"
            copied = root / "copied"
            source.write_bytes(b"candidate\n")
            source.chmod(0o755)
            copied.write_bytes(source.read_bytes())
            copied.chmod(0o755)
            identity = helper.file_copy_identity(source, copied)
            self.assertEqual(identity["source"]["sha256"], identity["copy"]["sha256"])
            copied.chmod(0o644)
            with self.assertRaisesRegex(helper.EvidenceError, "mode differs"):
                helper.file_copy_identity(source, copied)

    def test_file_execution_root_is_attested_before_and_after_the_run(self) -> None:
        helper = load_helper()
        with self.temporary_directory() as temporary:
            root = Path(temporary)
            source = root / "source"
            execution_root = root / "execution-root"
            source.write_bytes(b"candidate\n")
            source.chmod(0o755)
            execution_root.mkdir()
            consumer = execution_root / "consumer"
            consumer.write_bytes(source.read_bytes())
            consumer.chmod(0o755)
            temporary_root = execution_root / "tmp"
            temporary_root.mkdir()
            temporary_root.chmod(0o1777)
            before = helper.file_root_identity(source, execution_root)
            self.assertEqual(before["tmp"]["mode"], "1777")
            temporary_root.chmod(0o3777)
            with self.assertRaisesRegex(helper.EvidenceError, "tmp mode differs"):
                helper.file_root_identity(source, execution_root)
            temporary_root.chmod(0o1777)
            (temporary_root / "left-behind").write_text("unexpected\n", encoding="utf-8")
            with self.assertRaisesRegex(helper.EvidenceError, "tmp is not empty"):
                helper.file_root_identity(source, execution_root)

    def test_runtime_copy_entries_compare_bytes_without_following_final_links(self) -> None:
        helper = load_helper()
        with self.temporary_directory() as temporary:
            root = Path(temporary)
            source = root / "source"
            copied = root / "copied"
            for tree in (source, copied):
                (tree / "usr/lib").mkdir(parents=True)
                (tree / "usr/lib/libc.so").write_bytes(b"payload\n")
            entries = helper.tree_entries(copied, "copied tree")
            self.assertEqual(list(entries), ["usr", "usr/lib", "usr/lib/libc.so"])
            helper.require_same_entry(source / "usr/lib/libc.so", entries["usr/lib/libc.so"], "usr/lib/libc.so")
            (copied / "usr/lib/libc.so").write_bytes(b"payloaD\n")
            with self.assertRaisesRegex(helper.EvidenceError, "entry bytes differ: usr/lib/libc.so"):
                helper.require_same_entry(source / "usr/lib/libc.so", copied / "usr/lib/libc.so", "usr/lib/libc.so")
            outside = root / "outside"
            outside.write_bytes(b"payload\n")
            link = copied / "usr/lib/link"
            link.symlink_to(outside)
            with self.assertRaisesRegex(helper.EvidenceError, "traverses a symlink"):
                helper.tree_file_digest(link)
            fifo = copied / "fifo"
            os.mkfifo(fifo)
            with self.assertRaisesRegex(helper.EvidenceError, "not a physical regular file"):
                helper.tree_file_digest(fifo)

    def test_served_commands_answer_exactly_like_separate_helper_processes(self) -> None:
        with self.temporary_directory() as directory:
            root = Path(directory)
            for side, status, stdout in (("reference", "0\n", b"foundational: errno=2 x\n"),
                                         ("same", "0\n", b"foundational: errno=2 x\n"),
                                         ("other", "1\n", b"foundational: errno=3 x\n")):
                (root / f"{side}.status").write_text(status)
                (root / f"{side}.stdout").write_bytes(stdout)
                (root / f"{side}.stderr").write_bytes(b"")
            (root / "site").mkdir()
            (root / "site/sitecustomize.py").write_text(
                "import json, os\n"
                "if os.environ.get('INJECT_UNEXPECTED_ERROR'):\n"
                "    def dump(*arguments, **keywords):\n"
                "        raise RuntimeError('injected unexpected error')\n"
                "    json.dump = dump\n"
            )

            def compare(record: Path, candidate: str = "same") -> list[str]:
                return ["compare", "--case", "foundational", "--reference-label", "musl",
                        "--reference-status", str(root / "reference.status"),
                        "--reference-stdout", str(root / "reference.stdout"),
                        "--reference-stderr", str(root / "reference.stderr"),
                        "--candidate-label", "dynamic-pie-kernel",
                        "--candidate-status", str(root / f"{candidate}.status"),
                        "--candidate-stdout", str(root / f"{candidate}.stdout"),
                        "--candidate-stderr", str(root / f"{candidate}.stderr"),
                        "--record", str(record)]

            def requests(records: Path) -> list[list[str]]:
                records.mkdir()
                return [
                    compare(records / "pass.json"),
                    compare(records / "fail.json", "other"),
                    compare(records / "pass.json"),
                    compare(records / "absent/record.json")[:-2],
                    compare(records / "unexpected.json"),
                    ["record-file-copy", "--source", str(root / "same.stdout"), "--copy",
                     str(root / "other.stdout"), "--record", str(records / "copy.json")],
                ]

            environment = {**os.environ, "PYTHONPATH": str(root / "site")}
            unexpected = {**environment, "INJECT_UNEXPECTED_ERROR": "1"}
            direct = []
            for index, arguments in enumerate(requests(root / "direct")):
                with (root / "direct.out").open("w+b") as stdout, (root / "direct.err").open("w+b") as stderr:
                    completed = subprocess.run(
                        ["python3", "-B", str(HELPER), *arguments], cwd=ROOT, stdin=subprocess.DEVNULL,
                        stdout=stdout, stderr=stderr, env=unexpected if index == 4 else environment, check=False,
                    )
                    stdout.seek(0)
                    stderr.seek(0)
                    direct.append((completed.returncode, stdout.read(), stderr.read()))

            served = []
            for index, arguments in enumerate(requests(root / "served")):
                request_read, request_write = os.pipe()
                reply_read, reply_write = os.pipe()
                with (root / "served.out").open("w+b") as stdout, (root / "served.err").open("w+b") as stderr:
                    process = subprocess.Popen(
                        ["python3", "-B", str(HELPER), "serve", "--requests", str(request_read),
                         "--replies", str(reply_write)], cwd=ROOT, stdin=subprocess.DEVNULL, stdout=stdout,
                        stderr=stderr, pass_fds=(request_read, reply_write),
                        env=unexpected if index == 4 else environment,
                    )
                    os.close(request_read)
                    os.close(reply_write)
                    with os.fdopen(request_write, "wb") as request, os.fdopen(reply_read, "rb") as reply:
                        request.write(b"".join(field.encode() + b"\0" for field in [str(len(arguments)), *arguments]))
                        request.flush()
                        status = int(reply.readline())
                    self.assertEqual(process.wait(timeout=60), 0)
                    stdout.seek(0)
                    stderr.seek(0)
                    served.append((status, stdout.read(), stderr.read()))

            normalized = [(status, out.replace(b"/served/", b"/direct/"), err.replace(b"/served/", b"/direct/"))
                          for status, out, err in served]
            self.assertEqual(normalized, direct)
            self.assertEqual([status for status, _, _ in direct], [0, 1, 1, 2, 1, 1])
            self.assertIn(b"RuntimeError: injected unexpected error", direct[4][2])
            for name in ("pass.json", "fail.json"):
                self.assertEqual((root / "served" / name).read_bytes(), (root / "direct" / name).read_bytes())

    def test_one_server_answers_requests_in_order_and_stops_at_end_of_input(self) -> None:
        with self.temporary_directory() as directory:
            root = Path(directory)
            (root / "a").write_bytes(b"payload\n")
            (root / "b").write_bytes(b"payload\n")
            records = [root / f"copy-{index}.json" for index in range(3)]
            fields: list[str] = []
            for record in records:
                arguments = ["record-file-copy", "--source", str(root / "a"), "--copy", str(root / "b"),
                             "--record", str(record)]
                fields.extend([str(len(arguments)), *arguments])
            fields.extend(["1", "validate-summary"])
            request_read, request_write = os.pipe()
            reply_read, reply_write = os.pipe()
            process = subprocess.Popen(
                ["python3", "-B", str(HELPER), "serve", "--requests", str(request_read), "--replies", str(reply_write)],
                cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                pass_fds=(request_read, reply_write),
            )
            os.close(request_read)
            os.close(reply_write)
            with os.fdopen(request_write, "wb") as request:
                request.write(b"".join(field.encode() + b"\0" for field in fields))
            with os.fdopen(reply_read, "rb") as reply:
                answers = reply.read()
            _, stderr = process.communicate(timeout=60)
            self.assertEqual(answers, b"0\n0\n0\n")
            self.assertEqual(process.returncode, 1)
            self.assertIn(b"does not serve this command", stderr)
            self.assertTrue(all(record.is_file() for record in records))

    def test_runner_is_a_consumer_only_non_promoting_component(self) -> None:
        runner = RUNNER.read_text(encoding="utf-8")
        for required in (
            "provided_dynamic", "--static-sysroot", "record-compile", "record-oracle-link",
            "validate-link", "record-product-copy", "attest-file-root", "attest-dynamic-root",
            "--phase pre", "--phase post", "compare", "summarize", "--static-replayed",
            "chmod g-s \"$root/tmp\"", "--dynamic-$mode", "static-pie", "chroot",
        ):
            self.assertIn(required, runner)
        self.assertNotIn("build_x86_64_owned_dynamic_sysroot.py", runner)
        self.assertNotIn("build_x86_64_owned_sysroot.py", runner)


if __name__ == "__main__":
    unittest.main()
