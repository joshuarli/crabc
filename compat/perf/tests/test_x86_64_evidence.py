"""Focused raw-to-derived regressions for native x86 C-performance evidence."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import select
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[3]
WORK_ROOT = ROOT / ".work/x86_64"
WORK_ROOT.mkdir(parents=True, exist_ok=True)
MODULE = ROOT / "compat/perf/x86_64_evidence.py"
SPEC = importlib.util.spec_from_file_location("crabc_perf_x86_evidence", MODULE)
assert SPEC is not None and SPEC.loader is not None
evidence = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = evidence
SPEC.loader.exec_module(evidence)


RESOURCE_FIELDS = (
    "user_cpu_ns", "system_cpu_ns", "max_rss_kib", "minor_faults", "major_faults",
    "voluntary_context_switches", "involuntary_context_switches",
)


def identity(path: Path) -> dict[str, object]:
    return evidence.container_file_identity(ROOT, evidence.SOURCE_MOUNT, path)


def resources(value: int) -> dict[str, int]:
    return {name: value for name in RESOURCE_FIELDS}


class InstructionTrialTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(dir=WORK_ROOT)
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.command = [evidence.FIXED_PERF, "stat", "-x,", "-e", "instructions:u",
                        "/workspace/launcher", "/workspace/musl", "/workspace/stdout",
                        "/workspace/stderr", "/workspace/result.json", "1000", "/app/bin/workload", "startup", "1"]
        self.write_command(self.command)
        self.result = {
            "schema": evidence.TIMING_LAUNCHER_SCHEMA, "child_pid": 101,
            "wait_status": 0, "timed_out": False, "elapsed_wall_ns": 27009,
            "resources": resources(0),
        }
        self.write_result()
        (self.directory / "stdout").write_bytes(b"ok\n")
        (self.directory / "stderr").write_bytes(b"")
        self.counter = self.directory / "perf.stderr"
        self.counter.write_text("1234567,,instructions:u,1000000,100.00,,,\n", encoding="utf-8")

    def write_command(self, argv: list[str]) -> None:
        (self.directory / "perf.command.json").write_text(
            json.dumps({"argv": argv, "returncode": 0}), encoding="utf-8",
        )

    def write_result(self) -> None:
        (self.directory / "result.json").write_text(json.dumps(self.result), encoding="utf-8")

    def test_replay_uses_the_raw_instruction_count(self) -> None:
        self.assertEqual(evidence.replay_instruction_trial(self.directory, self.command, b"ok\n"), 1234567)

    def test_startup_upper_charges_wrapper_variation_against_the_candidate(self) -> None:
        values = {"ref_runs": [1100, 1100, 1100], "cand_runs": [1201, 1201, 1201],
                  "wrapper_runs": {"musl": [99, 100, 101], "crabc": [99, 100, 101]}}
        self.assertGreater(evidence.startup_instruction_upper(values), 1.10)
        values["wrapper_runs"]["musl"] = [1100, 1100, 1100]
        self.assertIsNone(evidence.startup_instruction_upper(values))

    def test_span_fixture_digest_matches_staged_aligned_and_unaligned_bytes(self) -> None:
        contract = evidence._performance_contract(str(ROOT.resolve()))
        for offset in (0, 3):
            path = self.directory / f"span-{offset}"
            contract.stage_cache_span_source(path, span_bytes=32, offset=offset)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), evidence.span_fixture_digest(32, offset))
        self.assertEqual(hashlib.sha256(bytes(3 + 32 + 16)).hexdigest(),
                         evidence.span_fixture_digest(32, 0, destination=True))

    def test_format_fixture_final_bytes_follow_the_last_iteration(self) -> None:
        self.assertEqual(evidence.format_parse_final_bytes(1), b"-257 100 f0 alpha tail")
        self.assertEqual(evidence.format_parse_final_bytes(2), b"-256 107 f1 bravo tail")
        self.assertEqual(evidence.format_parse_final_bytes(2**32 + 1), b"-257 100 f0 alpha tail")

    def test_matched_reference_requires_the_pinned_image_artifacts_and_compiler(self) -> None:
        record = {"artifacts": dict(evidence.MATCHED_REFERENCE_ARTIFACTS),
                  "clang_version": "Alpine clang version 23.1.5\n",
                  "rustc_version": evidence.MATCHED_REFERENCE_RUSTC}
        self.assertEqual(evidence.verify_matched_reference(record, evidence.MATCHED_REFERENCE_IMAGE), "matched-llvm-23")
        with self.assertRaisesRegex(evidence.EvidenceError, "image differs"):
            evidence.verify_matched_reference(record, "sha256:" + "0" * 64)
        record["artifacts"][f"{evidence.MATCHED_MUSL_ROOT}/lib/libc.so"] = "0" * 64
        with self.assertRaisesRegex(evidence.EvidenceError, "artifacts differ"):
            evidence.verify_matched_reference(record, evidence.MATCHED_REFERENCE_IMAGE)

    def test_matched_reference_link_uses_its_own_crt_and_libc(self) -> None:
        root = evidence.MATCHED_MUSL_ROOT
        command = evidence.matched_musl_link_command(
            root, "workload", False, ["-Wl,-z,now"], [], ["/workspace/workload.o"], [], "/workspace/workload")
        self.assertEqual(command, [
            "/usr/bin/clang", "-nostdlib", "-pie", f"-Wl,--dynamic-linker,{root}/lib/ld-musl-x86_64.so.1",
            f"{root}/lib/Scrt1.o", f"{root}/lib/crti.o", "-Wl,-z,now", "/workspace/workload.o",
            f"-L{root}/lib", "-lc", f"{root}/lib/crtn.o", "-o", "/workspace/workload",
        ])

    def test_instruction_strategies_cover_the_canonical_workload_roster(self) -> None:
        canonical = set(evidence.canonical_workload_invocations(ROOT))
        covered = (set(evidence.collector_loop_rows(ROOT)) | {"startup", "startup_constructor_destructor"}
                   | evidence.COLLECTOR_ONESHOT_ROWS | evidence.COLLECTOR_WORKLOAD_ONESHOT_ROWS
                   | evidence.COLLECTOR_FIXED_PAIRED_ROWS)
        self.assertEqual(covered, canonical)

    def test_rejects_mismatched_invocation_and_failed_child(self) -> None:
        self.write_command([*self.command[:-1], "2"])
        with self.assertRaisesRegex(evidence.EvidenceError, "selected command"):
            evidence.replay_instruction_trial(self.directory, self.command, b"ok\n")
        self.write_command(self.command)
        self.result["wait_status"] = 1 << 8
        self.write_result()
        with self.assertRaisesRegex(evidence.EvidenceError, "exit successfully"):
            evidence.replay_instruction_trial(self.directory, self.command, b"ok\n")

    def test_rejects_invalid_counter_observations(self) -> None:
        for raw, reason in (
            ("<not counted>,,instructions:u,0,0.00,,,", "counter is unavailable"),
            ("120,,instructions:u,10000,70.00,,,", "positive and unmultiplexed"),
            ("120,,instructions:u,0,100.00,,,", "positive and unmultiplexed"),
            ("120,,instructions:u", "one instructions:u count"),
            ("120,,instructions,10000,100.00,,,", "one instructions:u count"),
            ("120,,instructions:u,10000,100.00,,,\n121,,instructions:u,10000,100.00,,,", "one instructions:u count"),
        ):
            with self.subTest(raw=raw):
                self.counter.write_text(raw, encoding="utf-8")
                with self.assertRaisesRegex(evidence.EvidenceError, reason):
                    evidence.replay_instruction_trial(self.directory, self.command, b"ok\n")

    def test_replays_exact_trial_roster_and_rejects_changed_workload(self) -> None:
        launcher = self.directory / "launcher"
        launcher.write_bytes(b"launcher")
        lane = self.directory / "lane"
        lane.mkdir()
        roster = self.directory / "roster"
        for index in range(2):
            trial = roster / f"trial-{index}"
            trial.mkdir(parents=True)
            for name in ("stdout", "stderr", "result.json", "perf.stderr"):
                shutil.copyfile(self.directory / name, trial / name)
            record = lambda path: evidence._recorded_path(ROOT, evidence.SOURCE_MOUNT, str(path))
            command = [evidence.FIXED_PERF, "stat", "-x,", "-e", "instructions:u", record(launcher), record(lane),
                       *(record(trial / name) for name in ("stdout", "stderr", "result.json")),
                       "1000", "/app/bin/workload", "startup", "1"]
            (trial / "perf.command.json").write_text(json.dumps({"argv": command, "returncode": 0}))
        replay = lambda args, count: evidence.replay_instruction_trials(
            ROOT, launcher, lane, roster, "1000", "/app/bin/workload", args, b"ok\n", count,
        )
        self.assertEqual(replay(["startup", "1"], 2), [1234567, 1234567])
        with self.assertRaisesRegex(evidence.EvidenceError, "selected command"):
            replay(["startup", "2"], 2)
        with self.assertRaisesRegex(evidence.EvidenceError, "trial roster differs"):
            replay(["startup", "1"], 3)
        (roster / "trial-2").mkdir()
        with self.assertRaisesRegex(evidence.EvidenceError, "trial roster differs"):
            replay(["startup", "1"], 2)
        with self.assertRaisesRegex(evidence.EvidenceError, "trial 2 is incomplete"):
            replay(["startup", "1"], 3)

    def test_startup_replay_uses_raw_calibration_and_workload_trials(self) -> None:
        launcher = self.directory / "launcher"
        launcher.write_bytes(b"launcher")
        lanes = {name: self.directory / name for name in ("musl", "crabc")}
        calibration = {name: self.directory / f"calibration-{name}" for name in lanes}
        workload = self.directory / "workload"
        record = lambda path: evidence._recorded_path(ROOT, evidence.SOURCE_MOUNT, str(path))
        for name, lane in lanes.items():
            lane.mkdir()
            for output, binary, arguments, stdout, counter in (
                (calibration[name], "/app/bin/counts-nop", [], b"", 100),
                (workload / f"{name}-perf", "/app/bin/workload", ["startup", "1"], b"ok\n",
                 1100 if name == "musl" else 1200),
            ):
                for index in range(3):
                    trial = output / f"trial-{index}"
                    trial.mkdir(parents=True)
                    shutil.copyfile(self.directory / "result.json", trial / "result.json")
                    (trial / "stdout").write_bytes(stdout)
                    (trial / "stderr").write_bytes(b"")
                    (trial / "perf.stderr").write_text(f"{counter},,instructions:u,1000,100.00,,,\n")
                    command = [evidence.FIXED_PERF, "stat", "-x,", "-e", "instructions:u", record(launcher), record(lane),
                               *(record(trial / item) for item in ("stdout", "stderr", "result.json")),
                               "1000", binary, *arguments]
                    (trial / "perf.command.json").write_text(json.dumps({"argv": command, "returncode": 0}))
        invocations = {name: ("/app/bin/workload", ["startup", "1"]) for name in lanes}
        result = evidence.replay_startup_instructions(
            ROOT, launcher, lanes, workload, calibration, "1000", invocations, b"ok\n")
        self.assertEqual(result["startup"], {"ref": 1000, "cand": 1100, "wrapper": {"musl": 100, "crabc": 100}})
        self.assertEqual(result["ratio_insn"], 1.1)
        self.assertEqual(evidence.replay_loop_probe(
            ROOT, launcher, lanes["musl"], workload / "musl-perf", calibration["musl"], "1000",
            "/app/bin/workload", ["startup", "1"], 10, b"ok\n"), 10_000)
        (calibration["musl"] / "trial-0" / "perf.stderr").write_text("<not counted>,,instructions:u,0,0.00\n")
        with self.assertRaisesRegex(evidence.EvidenceError, "counter is unavailable"):
            evidence.replay_startup_instructions(
                ROOT, launcher, lanes, workload, calibration, "1000", invocations, b"ok\n")

    def test_loop_replay_uses_raw_trials_for_each_canonical_iteration(self) -> None:
        launcher = self.directory / "launcher"
        launcher.write_bytes(b"launcher")
        lanes = {name: self.directory / name for name in ("musl", "crabc")}
        workload = self.directory / "workload"
        record = lambda path: evidence._recorded_path(ROOT, evidence.SOURCE_MOUNT, str(path))
        invocations = {}
        for name, lane in lanes.items():
            lane.mkdir()
            invocations[name] = []
            for n in (10, 20, 30):
                arguments = ["getpid", str(n)]
                invocations[name].append((n, "/app/bin/workload", arguments))
                for index in range(3):
                    trial = workload / f"{name}-n{n}-perf" / f"trial-{index}"
                    trial.mkdir(parents=True)
                    shutil.copyfile(self.directory / "result.json", trial / "result.json")
                    (trial / "stdout").write_bytes(b"ok\n")
                    (trial / "stderr").write_bytes(b"")
                    counter = 100 + n * (10 if name == "musl" else 11)
                    (trial / "perf.stderr").write_text(f"{counter},,instructions:u,1000,100.00,,,\n")
                    command = [evidence.FIXED_PERF, "stat", "-x,", "-e", "instructions:u", record(launcher), record(lane),
                               *(record(trial / item) for item in ("stdout", "stderr", "result.json")),
                               "1000", "/app/bin/workload", *arguments]
                    (trial / "perf.command.json").write_text(json.dumps({"argv": command, "returncode": 0}))
        result = evidence.replay_loop_instructions(ROOT, launcher, lanes, workload, "1000", invocations, b"ok\n")
        self.assertEqual(result["per_op"], {"ref": 10.0, "cand": 11.0})
        self.assertEqual(result["ratio_insn"], 1.1)
        invocations["crabc"][1] = (20, "/app/bin/workload", ["getpid", "21"])
        with self.assertRaisesRegex(evidence.EvidenceError, "selected command"):
            evidence.replay_loop_instructions(ROOT, launcher, lanes, workload, "1000", invocations, b"ok\n")

    def test_paired_replay_requires_the_entire_seeded_roster(self) -> None:
        launcher = self.directory / "launcher"
        launcher.write_bytes(b"launcher")
        lanes = {name: self.directory / name for name in ("musl", "crabc")}
        paired = self.directory / "paired"
        record = lambda path: evidence._recorded_path(ROOT, evidence.SOURCE_MOUNT, str(path))
        for lane in lanes.values():
            lane.mkdir()
        contract = evidence._performance_contract(str(ROOT.resolve()))
        plan = contract.paired_sample_plan(evidence.FULL_SAMPLE_COUNT, 123)
        for name, index in plan:
            trial = paired / f"{name}-{index}" / "trial-0"
            trial.mkdir(parents=True)
            shutil.copyfile(self.directory / "result.json", trial / "result.json")
            (trial / "stdout").write_bytes(b"ok\n")
            (trial / "stderr").write_bytes(b"")
            (trial / "perf.stderr").write_text(f"{1000 + index},,instructions:u,1000,100.00,,,\n")
            command = [evidence.FIXED_PERF, "stat", "-x,", "-e", "instructions:u", record(launcher), record(lanes[name]),
                       *(record(trial / item) for item in ("stdout", "stderr", "result.json")),
                       "1000", "/app/bin/workload", "stress"]
            (trial / "perf.command.json").write_text(json.dumps({"argv": command, "returncode": 0}))
        invocations = {name: [(None, "/app/bin/workload", ["stress"])] for name in lanes}
        result = evidence.replay_paired_instruction_trials(ROOT, launcher, lanes, paired, "1000", invocations, b"ok\n", 123)
        self.assertEqual(result["musl"][0], list(range(1000, 1000 + evidence.FULL_SAMPLE_COUNT)))
        shutil.rmtree(paired / "crabc-0")
        with self.assertRaisesRegex(evidence.EvidenceError, "paired instruction roster differs"):
            evidence.replay_paired_instruction_trials(ROOT, launcher, lanes, paired, "1000", invocations, b"ok\n", 123)


class StartupAttemptReplayTests(unittest.TestCase):
    def test_peer_binding_rejects_wrong_affinity_and_reused_context(self) -> None:
        contract = evidence._performance_contract(str(ROOT.resolve()))
        row = next(item for item in evidence.performance_profile.performance_rows(ROOT, contract.WORKLOADS)
                   if item.name == "loopback_tcp_ipv4_4k")
        with tempfile.TemporaryDirectory(dir=WORK_ROOT) as temporary:
            directory = Path(temporary)
            lane = directory / "lane"
            lane.mkdir()
            trial = directory / "trial"
            trial.mkdir()
            root_record = evidence._recorded_path(ROOT, evidence.SOURCE_MOUNT, str(lane))
            peer = {"affinity": {"peer_cpu": 1, "allowed_affinity": [0, 1]},
                    "row": {"id": row.name, "mode": row.fixture_mode,
                            "client_iterations": row.iterations, "operations": row.operations},
                    "client": {"execution_root": lane.relative_to(ROOT).as_posix()},
                    "record_file": (trial / "peer/peer-context.json").relative_to(ROOT).as_posix()}
            host = {"peer_cpu": 1, "benchmark_cpu": 0, "allowed_affinity_before_pin": [0, 1]}
            seen: set[str] = set()
            with patch.object(evidence.peers, "validate_context", return_value=peer):
                evidence._verify_peer_context(ROOT, {}, row=row, root_record=root_record, host=host,
                                              invocation_directory=trial, label="peer", seen_records=seen)
                with self.assertRaisesRegex(evidence.EvidenceError, "reused"):
                    evidence._verify_peer_context(ROOT, {}, row=row, root_record=root_record, host=host,
                                                  invocation_directory=trial, label="peer", seen_records=seen)
                peer["affinity"]["peer_cpu"] = 0
                with self.assertRaisesRegex(evidence.EvidenceError, "affinity"):
                    evidence._verify_peer_context(ROOT, {}, row=row, root_record=root_record, host=host,
                                                  invocation_directory=trial, label="peer", seen_records=set())

    def test_attempt_replays_startup_and_rejects_substituted_runtime(self) -> None:
        for row_name, artifact in (("startup", "workload"), ("startup_constructor_destructor", "constructor"),
                                   ("clock_gettime_realtime", "x86_64_clock_allocator_workload"),
                                   ("loopback_tcp_ipv4_4k", "x86_64_network_workload")):
            with self.subTest(row=row_name):
                self.check_attempt(row_name, artifact)

    def check_attempt(self, row_name: str, artifact: str) -> None:
        with tempfile.TemporaryDirectory(dir=WORK_ROOT) as temporary:
            attempt_dir = Path(temporary)
            group = artifact if artifact in evidence.COLLECTOR_SUPPLEMENTAL_ARTIFACTS else None
            network = artifact == "x86_64_network_workload"
            directory = "instructions" if row_name == "startup" else (
                "instructions-constructor" if group is None else f"instructions-{artifact}")
            arguments = evidence.canonical_workload_invocations(ROOT)[row_name]["arguments"]
            work = attempt_dir / directory
            build = work / "build"
            build.mkdir(parents=True)
            launcher = attempt_dir / "launcher"
            launcher.write_bytes(b"launcher")
            source = build / "counts-nop.c"
            source.write_text(evidence.COUNTS_NOP_SOURCE)
            nop = build / "counts-nop"
            nop.write_bytes(b"nop executable")
            candidate = attempt_dir / "candidate"
            candidate.write_bytes(b"candidate executable")
            matched = build / "musl/bin" / artifact
            matched.parent.mkdir(parents=True)
            matched.write_bytes(b"matched executable")
            obj = attempt_dir / "workload.o"
            obj.write_bytes(b"object")
            raw = attempt_dir / "compile.stdout"
            raw.write_bytes(b"")
            libc = b"matched libc fixture"
            artifacts = dict(evidence.MATCHED_REFERENCE_ARTIFACTS)
            artifacts[f"{evidence.MATCHED_MUSL_ROOT}/lib/libc.so"] = hashlib.sha256(libc).hexdigest()
            lanes = {name: work / "execution/roots" / name for name in ("musl", "crabc")}
            product = attempt_dir / "product-libc"
            product.write_bytes(b"product libc")
            product_loader = attempt_dir / "product-loader"
            product_loader.write_bytes(b"candidate loader")
            for name, lane in lanes.items():
                (lane / "app/bin").mkdir(parents=True)
                shutil.copyfile(nop, lane / "app/bin/counts-nop")
                shutil.copyfile(matched if name == "musl" else candidate, lane / "app/bin" / artifact)
                (lane / "lib").mkdir()
                (lane / "usr/lib").mkdir(parents=True)
                fixture = lane / evidence.IO_FIXTURE_FILE.lstrip("/")
                fixture.parent.mkdir(parents=True, exist_ok=True)
                fixture.write_bytes(bytes(range(256)) * 16)
                if name == "musl":
                    for path in (lane / "lib/libc.so", lane / "lib/ld-musl-x86_64.so.1", lane / "usr/lib/libc.so"):
                        path.write_bytes(libc)
                    alias_dir = lane / "opt/musl-clang-1.2.6/lib"
                    alias_dir.mkdir(parents=True)
                    (alias_dir / "libc.so").symlink_to("../../../lib/libc.so")
                    (alias_dir / "ld-musl-x86_64.so.1").symlink_to("../../../lib/ld-musl-x86_64.so.1")
                else:
                    shutil.copyfile(product, lane / "usr/lib/libc.so")
                    shutil.copyfile(product_loader, lane / "lib/ld-crabc-x86_64.so.1")
                    (lane / "lib/ld-musl-x86_64.so.1").symlink_to("ld-crabc-x86_64.so.1")
            result = {"schema": evidence.TIMING_LAUNCHER_SCHEMA, "child_pid": 101, "wait_status": 0,
                      "timed_out": False, "elapsed_wall_ns": 1000, "resources": resources(0)}
            for name, lane in lanes.items():
                for directory, binary, args, stdout, count in (
                    (work / f"counts-nop-{name}", "/app/bin/counts-nop", [], b"", 100),
                    (work / f"counts/{row_name}/{name}-perf", f"/app/bin/{artifact}", arguments, b"ok\n", 1100),
                ):
                    for index in range(3):
                        trial = directory / f"trial-{index}"
                        trial.mkdir(parents=True)
                        (trial / "stdout").write_bytes(stdout)
                        (trial / "stderr").write_bytes(b"")
                        (trial / "result.json").write_text(json.dumps(result))
                        (trial / "perf.stderr").write_text(f"{count},,instructions:u,1000,100.00,,,\n")
                        command = [evidence.FIXED_PERF, "stat", "-x,", "-e", "instructions:u",
                                   identity(launcher)["path"], identity(lane / "app/bin" / artifact)["path"].removesuffix(f"/app/bin/{artifact}"),
                                   *(identity(trial / item)["path"] for item in ("stdout", "stderr", "result.json")),
                                   "1000", binary, *args]
                        (trial / "perf.command.json").write_text(json.dumps({"argv": command, "returncode": 0}))
            reference = {"artifacts": artifacts, "clang_version": "Alpine clang version 23.1.5\n",
                         "rustc_version": evidence.MATCHED_REFERENCE_RUSTC}
            flags = ["-Wl,--hash-style=sysv", "-Wl,-z,relro", "-Wl,-z,now", "-Wl,-z,noexecstack", "-Wl,-z,text",
                     "-Wl,--enable-new-dtags", f"-Wl,-rpath,{evidence.APP_RUNPATH}", "-Wl,--no-as-needed"]
            roots = {name: {"root": evidence._recorded_path(ROOT, evidence.SOURCE_MOUNT, str(lane)),
                            "inventory": evidence.inventory_tree(lane)} for name, lane in lanes.items()}
            instructions = None if network else evidence.replay_startup_instructions(
                ROOT, launcher, lanes, work / "counts" / row_name, {name: work / f"counts-nop-{name}" for name in lanes},
                "1000", {name: (f"/app/bin/{artifact}", arguments) for name in lanes}, b"ok\n")
            record = {
                "status": "complete", "reference": reference, "timeout_ms": "1000",
                "link": {"output": identity(matched), "command": evidence.matched_musl_link_command(
                    evidence.MATCHED_MUSL_ROOT, artifact, False, flags, ["-pthread"] if group and not network else [],
                    [identity(obj)["path"]], [], identity(matched)["path"]), "raw": {}},
                "nop_source": identity(source), "nop_binary": identity(nop),
                "nop_compile": {"command": [evidence.FIXED_MUSL_COMPILER, "-O2", "-static", "-nostdlib", "-fno-pic",
                                            identity(source)["path"], "-o", identity(nop)["path"]],
                                "stdout": identity(raw), "stderr": identity(raw)},
                "roots": roots, "instructions": instructions,
            }
            field = "instruction_startup" if row_name == "startup" else "instruction_constructor"
            if group:
                record["loops"] = {row_name: {"status": "unavailable", "reason": "fixture"}}
            if network:
                for name in lanes:
                    shutil.rmtree(work / "counts" / row_name / f"{name}-perf")
            measurement = {"instruction_groups": {group: record}, "selected_workloads": [row_name]} if group else {field: record}
            object_name = f"supplemental:{artifact}" if group else artifact
            attempt = {"measurement": measurement, "attempt": {"docker_image_id": evidence.MATCHED_REFERENCE_IMAGE},
                       "build": {"objects": {object_name: {"object": identity(obj)}},
                                 "links": {artifact: {"candidate": {"output": identity(candidate)}}},
                                 "harness": {"timing_launcher": {"output": identity(launcher)}}},
                       "product": {"before": {"payload": {"usr/lib/libc.so": identity(product),
                                                          "lib/ld-crabc-x86_64.so.1": identity(product_loader)}}},
                       "tools": {"before": {"host": {"environment": {
                           "CRABC_PERF_CONTAINER_POLICY": evidence.INSTRUCTION_CONTAINER_POLICY}}}}}
            work_dir = evidence._recorded_path(ROOT, evidence.SOURCE_MOUNT, str(attempt_dir))
            with patch.object(evidence, "MATCHED_REFERENCE_ARTIFACTS", artifacts), \
                 patch.object(evidence, "_verify_readelf_record"):
                checked = evidence.replay_attempt_startup_instructions(ROOT, attempt, work_dir, 1, row_name=row_name, group=group)
                self.assertEqual(checked["status"], "fail" if network else "pass")
                runner = __import__("run_x86_64")
                state = SimpleNamespace(root=ROOT, work=attempt_dir, product=attempt_dir,
                                        musl_cc=Path(evidence.FIXED_MUSL_COMPILER), objects={object_name: object()},
                                        candidate={artifact: object()}, timing_launcher=SimpleNamespace(output=launcher))
                provider = SimpleNamespace(output=matched, command=record["link"]["command"], raw={})

                def calibrate(built: object, *_args: object) -> dict[str, int]:
                    built.counts_nop_compile = record["nop_compile"]
                    return {"musl": 100, "crabc": 100}

                with patch.object(runner.evidence, "MATCHED_REFERENCE_ARTIFACTS", artifacts), \
                     patch.object(Path, "mkdir"), \
                     patch.object(runner, "capture_matched_reference", return_value=reference), \
                     patch.object(runner, "musl_link", return_value=provider), \
                     patch.object(runner, "assert_provider_dynamic"), \
                     patch.object(runner, "stage_lane", side_effect=lambda _work, _state, *, name, **_kwargs: SimpleNamespace(root=lanes[name])), \
                     patch.object(runner, "counts_calibrate_wrapper", side_effect=calibrate), \
                     patch.object(runner, "counts_trial"), \
                     patch.object(runner, "collect_loop_instructions", return_value={"status": "unavailable", "reason": "fixture"}), \
                     patch.object(runner, "supplemental_link_flags", return_value=() if network else ("-pthread",)), \
                     patch.object(runner, "normalize_retained_tree"), \
                     patch.object(runner, "virtual_binary", return_value=f"/app/bin/{artifact}"), \
                     patch.object(runner, "virtual_arguments", return_value=arguments):
                    row = SimpleNamespace(name=row_name, timed_artifact=artifact, legacy=group is None,
                                          requires_loopback_peer=network, requires_hermetic_resolver_files=False)
                    produced = runner.collect_startup_instructions(
                        state, row, 1.0, evidence.MATCHED_REFERENCE_IMAGE, loop_rows=[row] if group else ())
                if group:
                    attempt["measurement"]["instruction_groups"][group] = produced
                else:
                    attempt["measurement"][field] = produced
                self.assertEqual(evidence.replay_attempt_startup_instructions(ROOT, attempt, work_dir, 1, row_name=row_name, group=group)["status"], "fail" if network else "pass")
                if network:
                    peer_dir = work / "counts" / row_name
                    contract = evidence._performance_contract(str(ROOT.resolve()))
                    with patch.object(evidence, "FULL_SAMPLE_COUNT", 2), patch.object(runner.evidence, "FULL_SAMPLE_COUNT", 2):
                        plan = contract.paired_sample_plan(2, evidence.INSTRUCTION_SAMPLE_SEED)
                        targets = [("musl", 3333, peer_dir / "probe", 3)]
                        targets.extend((name, n, peer_dir / "paired" / f"{name}-{index}-n{n}", 1)
                                       for name, index in plan for n in (3333, 6666, 9999))
                        for name, n, output, repeats in targets:
                            for trial_index in range(repeats):
                                trial = output / f"trial-{trial_index}"
                                trial.mkdir(parents=True)
                                (trial / "stdout").write_bytes(b"ok\n")
                                (trial / "stderr").write_bytes(b"")
                                (trial / "result.json").write_text(json.dumps(result))
                                (trial / "perf.stderr").write_text(f"{100 + n * 1000},,instructions:u,1000,100.00,,,\n")
                                (trial / "peer").mkdir()
                                (trial / "peer/peer-context.json").write_text("{}")
                                command = [evidence.FIXED_PERF, "stat", "-x,", "-e", "instructions:u",
                                           identity(launcher)["path"], roots[name]["root"],
                                           *(identity(trial / item)["path"] for item in ("stdout", "stderr", "result.json")),
                                           "1000", f"/app/bin/{artifact}", "loopback_tcp_ipv4", str(n), "127.0.0.1", "39041"]
                                (trial / "perf.command.json").write_text(json.dumps({"argv": command, "returncode": 0}))
                        peer_row = next(item for item in runner.performance_rows(ROOT) if item.name == row_name)
                        lane_records = {name: SimpleNamespace(root=path) for name, path in lanes.items()}
                        host = {"benchmark_cpu": 0, "peer_cpu": 1, "allowed_affinity_before_pin": [0, 1]}
                        with patch.object(runner, "counts_trial", return_value=[3_333_100] * 3), \
                             patch.object(runner, "virtual_binary", return_value=f"/app/bin/{artifact}"), \
                             patch.object(runner, "virtual_arguments", side_effect=lambda item, _lane: [
                                 "loopback_tcp_ipv4", str(item.iterations), "127.0.0.1", "39041"]):
                            produced["loops"][row_name] = runner.collect_loop_instructions(
                                ROOT, state.timing_launcher, lane_records, peer_row, peer_dir, 1.0,
                                {"musl": 100, "crabc": 100}, host=host)
                        attempt["tools"]["before"]["host"].update(host)
                        with patch.object(evidence, "_verify_peer_context") as verify_peer:
                            checked = evidence.replay_attempt_startup_instructions(ROOT, attempt, work_dir, 1, group=group)
                            self.assertEqual(checked["loops"][row_name]["status"], "pass")
                            self.assertEqual(verify_peer.call_count, 3 + 2 * 2 * 3)
                            missing = peer_dir / "probe/trial-0/peer/peer-context.json"
                            missing.unlink()
                            with self.assertRaises(evidence.EvidenceError):
                                evidence.replay_attempt_startup_instructions(ROOT, attempt, work_dir, 1, group=group)
                            missing.write_text("{}")
                    produced["loops"][row_name] = {"status": "unavailable", "reason": "fixture"}
                    shutil.rmtree(peer_dir)
                if group and not network:
                    group_dir = work / "counts" / row_name
                    for name, lane in lanes.items():
                        targets = [(n, group_dir / f"{name}-n{n}-perf") for n in (200000, 400000, 600000)]
                        if name == "musl":
                            targets.append((200000, group_dir / "probe"))
                        for n, output in targets:
                            for index in range(3):
                                trial = output / f"trial-{index}"
                                trial.mkdir(parents=True)
                                (trial / "stdout").write_bytes(b"ok\n")
                                (trial / "stderr").write_bytes(b"")
                                (trial / "result.json").write_text(json.dumps(result))
                                (trial / "perf.stderr").write_text(f"{100 + n * (10 if name == 'musl' else 11)},,instructions:u,1000,100.00,,,\n")
                                command = [evidence.FIXED_PERF, "stat", "-x,", "-e", "instructions:u",
                                           identity(launcher)["path"], roots[name]["root"],
                                           *(identity(trial / item)["path"] for item in ("stdout", "stderr", "result.json")),
                                           "1000", f"/app/bin/{artifact}", "clock_gettime", str(n), "0"]
                                (trial / "perf.command.json").write_text(json.dumps({"argv": command, "returncode": 0}))
                    group_row = next(item for item in runner.performance_rows(ROOT) if item.name == row_name)
                    lane_records = {name: SimpleNamespace(root=path) for name, path in lanes.items()}
                    with patch.object(runner, "counts_trial", return_value=[2_000_100] * 3), \
                         patch.object(runner, "virtual_binary", return_value=f"/app/bin/{artifact}"), \
                         patch.object(runner, "virtual_arguments", side_effect=lambda item, _lane: ["clock_gettime", str(item.iterations), "0"]):
                        produced["loops"][row_name] = runner.collect_loop_instructions(
                            ROOT, state.timing_launcher, lane_records, group_row, group_dir, 1.0, {"musl": 100, "crabc": 100})
                    self.assertEqual(evidence.replay_attempt_startup_instructions(
                        ROOT, attempt, work_dir, 1, group=group)["loops"][row_name]["status"], "pass")
                    shot_name = "allocator_live_32m"
                    shot_dir = work / "counts" / shot_name
                    shot_args = evidence.canonical_workload_invocations(ROOT)[shot_name]["arguments"]
                    for name, lane in lanes.items():
                        for index in range(3):
                            trial = shot_dir / f"{name}-perf" / f"trial-{index}"
                            trial.mkdir(parents=True)
                            (trial / "stdout").write_bytes(b"ok\n")
                            (trial / "stderr").write_bytes(b"")
                            (trial / "result.json").write_text(json.dumps(result))
                            (trial / "perf.stderr").write_text("1100,,instructions:u,1000,100.00,,,\n")
                            command = [evidence.FIXED_PERF, "stat", "-x,", "-e", "instructions:u",
                                       identity(launcher)["path"], roots[name]["root"],
                                       *(identity(trial / item)["path"] for item in ("stdout", "stderr", "result.json")),
                                       "1000", f"/app/bin/{artifact}", *shot_args]
                            (trial / "perf.command.json").write_text(json.dumps({"argv": command, "returncode": 0}))
                    shot_values = evidence.replay_startup_instructions(
                        ROOT, launcher, lanes, shot_dir, {name: work / f"counts-nop-{name}" for name in lanes},
                        "1000", {name: (f"/app/bin/{artifact}", shot_args) for name in lanes}, b"ok\n")
                    produced["one_shots"][shot_name] = {"status": "complete", "instructions": copy.deepcopy(shot_values)}
                    attempt["measurement"]["selected_workloads"].append(shot_name)
                    self.assertEqual(evidence.replay_attempt_startup_instructions(
                        ROOT, attempt, work_dir, 1, group=group)["one_shots"][shot_name]["status"], "pass")
                    produced["one_shots"][shot_name]["instructions"]["ratio_insn"] = 0.5
                    with self.assertRaisesRegex(evidence.EvidenceError, "one-shot instructions differ"):
                        evidence.replay_attempt_startup_instructions(ROOT, attempt, work_dir, 1, group=group)
                    del produced["one_shots"][shot_name]
                    attempt["measurement"]["selected_workloads"].remove(shot_name)
                with patch.object(evidence, "_x86_module", return_value=SimpleNamespace(CORE_IMAGE_ID="sha256:" + "0" * 64)):
                    with self.assertRaisesRegex(evidence.EvidenceError, "current core image pin"):
                        evidence.replay_attempt_startup_instructions(ROOT, attempt, work_dir, 1, row_name=row_name, group=group)
                if row_name == "startup":
                    loop_dir = work / "counts/getpid"
                    for name, lane in lanes.items():
                        targets = [(n, loop_dir / f"{name}-n{n}-perf") for n in (200000, 400000, 600000)]
                        if name == "musl":
                            targets.append((200000, loop_dir / "probe"))
                        for n, output in targets:
                            for index in range(3):
                                trial = output / f"trial-{index}"
                                trial.mkdir(parents=True)
                                (trial / "stdout").write_bytes(b"ok\n")
                                (trial / "stderr").write_bytes(b"")
                                (trial / "result.json").write_text(json.dumps(result))
                                (trial / "perf.stderr").write_text(f"{100 + n * (10 if name == 'musl' else 11)},,instructions:u,1000,100.00,,,\n")
                                command = [evidence.FIXED_PERF, "stat", "-x,", "-e", "instructions:u",
                                           identity(launcher)["path"], roots[name]["root"],
                                           *(identity(trial / item)["path"] for item in ("stdout", "stderr", "result.json")),
                                           "1000", "/app/bin/workload", "getpid", str(n)]
                                (trial / "perf.command.json").write_text(json.dumps({"argv": command, "returncode": 0}))
                    loop_row = next(item for item in runner.performance_rows(ROOT) if item.name == "getpid")
                    lane_records = {name: SimpleNamespace(root=path) for name, path in lanes.items()}
                    with patch.object(runner, "counts_trial", return_value=[2_000_100] * 3), \
                         patch.object(runner, "virtual_binary", return_value="/app/bin/workload"), \
                         patch.object(runner, "virtual_arguments", side_effect=lambda item, _lane: ["getpid", str(item.iterations)]):
                        loop = runner.collect_loop_instructions(ROOT, state.timing_launcher, lane_records, loop_row,
                                                                loop_dir, 1.0, {"musl": 100, "crabc": 100})
                    produced["loops"] = {"getpid": loop}
                    attempt["measurement"]["selected_workloads"] = ["startup", "getpid"]
                    checked = evidence.replay_attempt_startup_instructions(ROOT, attempt, work_dir, 1)
                    self.assertEqual(checked["loops"]["getpid"]["status"], "pass")
                    loop["n1"] += 1
                    with self.assertRaisesRegex(evidence.EvidenceError, "probe size differs"):
                        evidence.replay_attempt_startup_instructions(ROOT, attempt, work_dir, 1)
                    loop["n1"] -= 1
                    matrix_name = "memcpy_64_unaligned"
                    matrix_dir = work / "counts" / matrix_name
                    for name, lane in lanes.items():
                        targets = [(n, matrix_dir / f"{name}-n{n}-perf") for n in (2000000, 4000000, 6000000)]
                        if name == "musl":
                            targets.append((2000000, matrix_dir / "probe"))
                        for n, output in targets:
                            for index in range(3):
                                trial = output / f"trial-{index}"
                                trial.mkdir(parents=True)
                                (trial / "stdout").write_bytes(b"ok\n")
                                (trial / "stderr").write_bytes(b"")
                                (trial / "result.json").write_text(json.dumps(result))
                                (trial / "perf.stderr").write_text(f"{100 + n * (10 if name == 'musl' else 11)},,instructions:u,1000,100.00,,,\n")
                                command = [evidence.FIXED_PERF, "stat", "-x,", "-e", "instructions:u",
                                           identity(launcher)["path"], roots[name]["root"],
                                           *(identity(trial / item)["path"] for item in ("stdout", "stderr", "result.json")),
                                           "1000", "/app/bin/workload", "memcpy_matrix", str(n), "64", "1", "3"]
                                (trial / "perf.command.json").write_text(json.dumps({"argv": command, "returncode": 0}))
                    matrix_row = next(item for item in runner.performance_rows(ROOT) if item.name == matrix_name)
                    with patch.object(runner, "counts_trial", return_value=[20_000_100] * 3), \
                         patch.object(runner, "virtual_binary", return_value="/app/bin/workload"), \
                         patch.object(runner, "virtual_arguments", side_effect=lambda item, _lane: ["memcpy_matrix", str(item.iterations), "64", "1", "3"]):
                        produced["loops"][matrix_name] = runner.collect_loop_instructions(
                            ROOT, state.timing_launcher, lane_records, matrix_row, matrix_dir, 1.0, {"musl": 100, "crabc": 100})
                    attempt["measurement"]["selected_workloads"].append(matrix_name)
                    self.assertEqual(evidence.replay_attempt_startup_instructions(ROOT, attempt, work_dir, 1)["loops"][matrix_name]["status"], "pass")
                    matrix_command = matrix_dir / "musl-n2000000-perf/trial-0/perf.command.json"
                    saved_command = matrix_command.read_text()
                    matrix_command.write_text(saved_command.replace('"64"', '"65"'))
                    with self.assertRaisesRegex(evidence.EvidenceError, "selected command"):
                        evidence.replay_attempt_startup_instructions(ROOT, attempt, work_dir, 1)
                    matrix_command.write_text(saved_command)
                    file_name = "fd_file_4k"
                    file_dir = work / "counts" / file_name
                    for name, lane in lanes.items():
                        targets = [(n, file_dir / f"{name}-n{n}-perf") for n in (5000, 10000, 15000)]
                        if name == "musl":
                            targets.append((5000, file_dir / "probe"))
                        for n, output in targets:
                            for index in range(3):
                                trial = output / f"trial-{index}"
                                trial.mkdir(parents=True)
                                (trial / "stdout").write_bytes(b"ok\n")
                                (trial / "stderr").write_bytes(b"")
                                (trial / "result.json").write_text(json.dumps(result))
                                (trial / "perf.stderr").write_text(f"{100 + n * (200 if name == 'musl' else 220)},,instructions:u,1000,100.00,,,\n")
                                command = [evidence.FIXED_PERF, "stat", "-x,", "-e", "instructions:u",
                                           identity(launcher)["path"], roots[name]["root"],
                                           *(identity(trial / item)["path"] for item in ("stdout", "stderr", "result.json")),
                                           "1000", "/app/bin/workload", file_name, str(n), evidence.IO_FIXTURE_FILE]
                                (trial / "perf.command.json").write_text(json.dumps({"argv": command, "returncode": 0}))
                    file_row = next(item for item in runner.performance_rows(ROOT) if item.name == file_name)
                    with patch.object(runner, "counts_trial", return_value=[1_000_100] * 3), \
                         patch.object(runner, "virtual_binary", return_value="/app/bin/workload"), \
                         patch.object(runner, "virtual_arguments", side_effect=lambda item, _lane: [file_name, str(item.iterations), evidence.IO_FIXTURE_FILE]):
                        produced["loops"][file_name] = runner.collect_loop_instructions(
                            ROOT, state.timing_launcher, lane_records, file_row, file_dir, 1.0, {"musl": 100, "crabc": 100})
                    attempt["measurement"]["selected_workloads"].append(file_name)
                    self.assertEqual(evidence.replay_attempt_startup_instructions(ROOT, attempt, work_dir, 1)["loops"][file_name]["status"], "pass")
                    fixture = lanes["musl"] / evidence.IO_FIXTURE_FILE.lstrip("/")
                    saved_fixture = fixture.read_bytes()
                    fixture.write_bytes(b"changed")
                    with self.assertRaisesRegex(evidence.EvidenceError, "inventory changed"):
                        evidence.replay_attempt_startup_instructions(ROOT, attempt, work_dir, 1)
                    fixture.write_bytes(saved_fixture)
                    format_name = "stdio_format_parse"
                    format_dir = work / "counts" / format_name
                    for name, lane in lanes.items():
                        (lane / evidence.FORMAT_PARSE_FILE.lstrip("/")).write_bytes(evidence.format_parse_final_bytes(3000))
                        roots[name]["inventory"] = evidence.inventory_tree(lane)
                        produced["roots"][name]["inventory"] = roots[name]["inventory"]
                        targets = [(n, format_dir / f"{name}-n{n}-perf") for n in (1000, 2000, 3000)]
                        if name == "musl":
                            targets.append((1000, format_dir / "probe"))
                        for n, output in targets:
                            for index in range(3):
                                trial = output / f"trial-{index}"
                                trial.mkdir(parents=True)
                                (trial / "stdout").write_bytes(b"ok\n")
                                (trial / "stderr").write_bytes(b"")
                                (trial / "result.json").write_text(json.dumps(result))
                                (trial / "perf.stderr").write_text(f"{100 + n * (1000 if name == 'musl' else 1100)},,instructions:u,1000,100.00,,,\n")
                                command = [evidence.FIXED_PERF, "stat", "-x,", "-e", "instructions:u",
                                           identity(launcher)["path"], roots[name]["root"],
                                           *(identity(trial / item)["path"] for item in ("stdout", "stderr", "result.json")),
                                           "1000", "/app/bin/workload", format_name, str(n), evidence.FORMAT_PARSE_FILE]
                                (trial / "perf.command.json").write_text(json.dumps({"argv": command, "returncode": 0}))
                    format_row = next(item for item in runner.performance_rows(ROOT) if item.name == format_name)
                    with patch.object(runner, "counts_trial", return_value=[1_000_100] * 3), \
                         patch.object(runner, "virtual_binary", return_value="/app/bin/workload"), \
                         patch.object(runner, "virtual_arguments", side_effect=lambda item, _lane: [format_name, str(item.iterations), evidence.FORMAT_PARSE_FILE]):
                        produced["loops"][format_name] = runner.collect_loop_instructions(
                            ROOT, state.timing_launcher, lane_records, format_row, format_dir, 1.0, {"musl": 100, "crabc": 100})
                    attempt["measurement"]["selected_workloads"].append(format_name)
                    self.assertEqual(evidence.replay_attempt_startup_instructions(ROOT, attempt, work_dir, 1)["loops"][format_name]["status"], "pass")
                    output_path = lanes["musl"] / evidence.FORMAT_PARSE_FILE.lstrip("/")
                    output_path.write_bytes(b"substituted")
                    produced["roots"]["musl"]["inventory"] = evidence.inventory_tree(lanes["musl"])
                    with self.assertRaisesRegex(evidence.EvidenceError, "format instruction output differs"):
                        evidence.replay_attempt_startup_instructions(ROOT, attempt, work_dir, 1)
                    output_path.write_bytes(evidence.format_parse_final_bytes(3000))
                    produced["roots"]["musl"]["inventory"] = evidence.inventory_tree(lanes["musl"])
                    dso = "libsymbols_1.so"
                    dso_obj = attempt_dir / "symbols_1.o"
                    dso_obj.write_bytes(b"symbol object")
                    matched_dso = build / "musl/lib" / dso
                    matched_dso.parent.mkdir(parents=True)
                    matched_dso.write_bytes(b"matched symbols")
                    candidate_dso = attempt_dir / "candidate-symbols.so"
                    candidate_dso.write_bytes(b"candidate symbols")
                    for name, lane in lanes.items():
                        (lane / "app/lib").mkdir()
                        shutil.copyfile(matched_dso if name == "musl" else candidate_dso, lane / "app/lib" / dso)
                        produced["roots"][name]["inventory"] = evidence.inventory_tree(lane)
                    attempt["build"]["objects"]["symbols_1"] = {"object": identity(dso_obj)}
                    attempt["build"]["links"][dso] = {"candidate": {"output": identity(candidate_dso)}}
                    produced["additional_links"][dso] = {"output": identity(matched_dso),
                        "command": evidence.matched_musl_link_command(evidence.MATCHED_MUSL_ROOT, dso, True, flags, [],
                                                                       [identity(dso_obj)["path"]], [], identity(matched_dso)["path"]),
                        "raw": {}}
                    dlsym_name = "dlsym_1"
                    dlsym_dir = work / "counts" / dlsym_name
                    for name, lane in lanes.items():
                        targets = [(n, dlsym_dir / f"{name}-n{n}-perf") for n in (100000, 200000, 300000)]
                        if name == "musl":
                            targets.append((100000, dlsym_dir / "probe"))
                        for n, output in targets:
                            for index in range(3):
                                trial = output / f"trial-{index}"
                                trial.mkdir(parents=True)
                                (trial / "stdout").write_bytes(b"ok\n")
                                (trial / "stderr").write_bytes(b"")
                                (trial / "result.json").write_text(json.dumps(result))
                                (trial / "perf.stderr").write_text(f"{100 + n * (10 if name == 'musl' else 11)},,instructions:u,1000,100.00,,,\n")
                                command = [evidence.FIXED_PERF, "stat", "-x,", "-e", "instructions:u",
                                           identity(launcher)["path"], roots[name]["root"],
                                           *(identity(trial / item)["path"] for item in ("stdout", "stderr", "result.json")),
                                           "1000", "/app/bin/workload", dlsym_name, str(n), f"/app/lib/{dso}", "bench_symbol_0"]
                                (trial / "perf.command.json").write_text(json.dumps({"argv": command, "returncode": 0}))
                    dlsym_row = next(item for item in runner.performance_rows(ROOT) if item.name == dlsym_name)
                    with patch.object(runner, "counts_trial", return_value=[1_000_100] * 3), \
                         patch.object(runner, "virtual_binary", return_value="/app/bin/workload"), \
                         patch.object(runner, "virtual_arguments", side_effect=lambda item, _lane: [dlsym_name, str(item.iterations), f"/app/lib/{dso}", "bench_symbol_0"]):
                        produced["loops"][dlsym_name] = runner.collect_loop_instructions(
                            ROOT, state.timing_launcher, lane_records, dlsym_row, dlsym_dir, 1.0, {"musl": 100, "crabc": 100})
                    attempt["measurement"]["selected_workloads"].append(dlsym_name)
                    self.assertEqual(evidence.replay_attempt_startup_instructions(ROOT, attempt, work_dir, 1)["loops"][dlsym_name]["status"], "pass")
                    state.objects["symbols_1"] = object()
                    state.candidate[dso] = object()
                    dso_provider = SimpleNamespace(output=matched_dso, command=produced["additional_links"][dso]["command"], raw={})
                    selected_rows = [item for item in runner.performance_rows(ROOT)
                                     if item.name in produced["loops"]]
                    with patch.object(runner.evidence, "MATCHED_REFERENCE_ARTIFACTS", artifacts), \
                         patch.object(Path, "mkdir"), \
                         patch.object(runner, "capture_matched_reference", return_value=reference), \
                         patch.object(runner, "musl_link", side_effect=lambda _state, name, *_args, **_kwargs: dso_provider if name == dso else provider), \
                         patch.object(runner, "assert_provider_dynamic"), \
                         patch.object(runner, "stage_lane", side_effect=lambda _work, _state, *, name, **_kwargs: SimpleNamespace(root=lanes[name])), \
                         patch.object(runner, "counts_calibrate_wrapper", side_effect=calibrate), \
                         patch.object(runner, "counts_trial"), \
                         patch.object(runner, "collect_loop_instructions", side_effect=lambda _root, _launcher, _lanes, item, *_args, **_kwargs: produced["loops"][item.name]), \
                         patch.object(runner, "normalize_retained_tree"), \
                         patch.object(runner, "virtual_binary", return_value="/app/bin/workload"), \
                         patch.object(runner, "virtual_arguments", return_value=["startup", "1"]):
                        reproduced = runner.collect_startup_instructions(
                            state, SimpleNamespace(name="startup", timed_artifact="workload", legacy=True,
                                                   requires_loopback_peer=False, requires_hermetic_resolver_files=False),
                            1.0, evidence.MATCHED_REFERENCE_IMAGE, loop_rows=selected_rows)
                    attempt["measurement"][field] = reproduced
                    self.assertEqual(evidence.replay_attempt_startup_instructions(ROOT, attempt, work_dir, 1)["loops"][dlsym_name]["status"], "pass")
                    attempt["measurement"][field] = produced
                    (lanes["crabc"] / "app/lib" / dso).write_bytes(b"substituted symbols")
                    produced["roots"]["crabc"]["inventory"] = evidence.inventory_tree(lanes["crabc"])
                    with self.assertRaisesRegex(evidence.EvidenceError, "staged libsymbols_1.so differs"):
                        evidence.replay_attempt_startup_instructions(ROOT, attempt, work_dir, 1)
                    shutil.copyfile(candidate_dso, lanes["crabc"] / "app/lib" / dso)
                    produced["roots"]["crabc"]["inventory"] = evidence.inventory_tree(lanes["crabc"])
                    leaves = ("libbench_graph_leaf_left.so", "libbench_graph_leaf_right.so")
                    middles = ("libbench_graph_mid_left.so", "libbench_graph_mid_right.so")
                    extras = [*leaves, *middles, "libbench_graph_root.so", "graph",
                              *(f"libbench_tls_growth_{index}.so" for index in range(8))]
                    for extra_name in extras:
                        object_name = evidence._expected_link_object(extra_name)
                        extra_obj = attempt_dir / (object_name.replace(":", "-") + ".o")
                        extra_obj.write_bytes(object_name.encode())
                        attempt["build"]["objects"][object_name] = {"object": identity(extra_obj)}
                        shared = extra_name.endswith(".so")
                        matched_extra = build / ("musl/lib" if shared else "musl/bin") / extra_name
                        matched_extra.write_bytes(("matched " + extra_name).encode())
                        candidate_extra = attempt_dir / ("candidate-" + extra_name)
                        candidate_extra.write_bytes(("candidate " + extra_name).encode())
                        attempt["build"]["links"][extra_name] = {"candidate": {"output": identity(candidate_extra)}}
                        direct = [needed for needed in evidence.GRAPH_NEEDED.get(extra_name, []) if needed != "libc.so"]
                        closure = list(leaves) if extra_name == "libbench_graph_root.so" else (
                            [*leaves, *middles] if extra_name == "graph" else [])
                        extra_flags = [*flags, *(f"-Wl,-rpath-link,{directory}" for directory in sorted({
                            str(Path(produced["additional_links"][item]["output"]["path"]).parent) for item in closure}) )]
                        produced["additional_links"][extra_name] = {"output": identity(matched_extra),
                            "command": evidence.matched_musl_link_command(
                                evidence.MATCHED_MUSL_ROOT, extra_name, shared, extra_flags, [], [identity(extra_obj)["path"]],
                                [produced["additional_links"][item]["output"]["path"] for item in direct], identity(matched_extra)["path"]),
                            "raw": {}}
                        for name, lane in lanes.items():
                            shutil.copyfile(matched_extra if name == "musl" else candidate_extra,
                                            lane / ("app/lib" if shared else "app/bin") / extra_name)
                    for name, lane in lanes.items():
                        produced["roots"][name]["inventory"] = evidence.inventory_tree(lane)
                    for shot_name in ("startup_dependency_graph", "dlopen_graph"):
                        shot = evidence.canonical_workload_invocations(ROOT)[shot_name]
                        shot_dir = work / "counts" / shot_name
                        for name, lane in lanes.items():
                            for index in range(3):
                                trial = shot_dir / f"{name}-perf" / f"trial-{index}"
                                trial.mkdir(parents=True)
                                (trial / "stdout").write_bytes(b"ok\n")
                                (trial / "stderr").write_bytes(b"")
                                (trial / "result.json").write_text(json.dumps(result))
                                (trial / "perf.stderr").write_text("1100,,instructions:u,1000,100.00,,,\n")
                                command = [evidence.FIXED_PERF, "stat", "-x,", "-e", "instructions:u",
                                           identity(launcher)["path"], roots[name]["root"],
                                           *(identity(trial / item)["path"] for item in ("stdout", "stderr", "result.json")),
                                           "1000", shot["binary"], *shot["arguments"]]
                                (trial / "perf.command.json").write_text(json.dumps({"argv": command, "returncode": 0}))
                        values = evidence.replay_startup_instructions(
                            ROOT, launcher, lanes, shot_dir, {name: work / f"counts-nop-{name}" for name in lanes},
                            "1000", {name: (shot["binary"], shot["arguments"]) for name in lanes}, b"ok\n")
                        produced["one_shots"][shot_name] = {"status": "complete", "instructions": values}
                        attempt["measurement"]["selected_workloads"].append(shot_name)
                    fixed_name = "loader_dynamic_tls_growth"
                    fixed_dir = work / "counts" / fixed_name / "paired"
                    contract = evidence._performance_contract(str(ROOT.resolve()))
                    with patch.object(evidence, "FULL_SAMPLE_COUNT", 2), patch.object(runner.evidence, "FULL_SAMPLE_COUNT", 2):
                        plan = contract.paired_sample_plan(2, evidence.INSTRUCTION_SAMPLE_SEED)
                        for name, sample in plan:
                            trial = fixed_dir / f"{name}-{sample}" / "trial-0"
                            trial.mkdir(parents=True)
                            (trial / "stdout").write_bytes(b"ok\n")
                            (trial / "stderr").write_bytes(b"")
                            (trial / "result.json").write_text(json.dumps(result))
                            (trial / "perf.stderr").write_text("1100,,instructions:u,1000,100.00,,,\n")
                            command = [evidence.FIXED_PERF, "stat", "-x,", "-e", "instructions:u",
                                       identity(launcher)["path"], roots[name]["root"],
                                       *(identity(trial / item)["path"] for item in ("stdout", "stderr", "result.json")),
                                       "1000", "/app/bin/workload", fixed_name, "8", "/app/lib"]
                            (trial / "perf.command.json").write_text(json.dumps({"argv": command, "returncode": 0}))
                        produced["fixed_pairs"][fixed_name] = {"status": "complete", "instructions": {
                            "ref_runs": [1100] * 2, "cand_runs": [1100] * 2,
                            "sample_plan": [{"lane": name, "sample_index": sample} for name, sample in plan]}}
                        attempt["measurement"]["selected_workloads"].append(fixed_name)
                        checked = evidence.replay_attempt_startup_instructions(ROOT, attempt, work_dir, 1)
                        self.assertTrue(all(checked["one_shots"][name]["status"] == "pass"
                                            for name in ("startup_dependency_graph", "dlopen_graph")))
                        self.assertEqual(checked["fixed_pairs"][fixed_name]["status"], "pass")
                        for extra_name in extras:
                            state.objects[evidence._expected_link_object(extra_name)] = object()
                            state.candidate[extra_name] = object()
                        providers = {name: SimpleNamespace(
                            output=ROOT / Path(extra["output"]["path"]).relative_to(evidence.SOURCE_MOUNT),
                            command=extra["command"], raw={}) for name, extra in produced["additional_links"].items()}
                        providers["workload"] = provider

                        def link_owned(built: object, name: str, *_args: object, **_kwargs: object) -> object:
                            built.musl[name] = providers[name]
                            return providers[name]

                        rows_by_name = {item.name: item for item in runner.performance_rows(ROOT)}
                        canonical_rows = evidence.canonical_workload_invocations(ROOT)
                        with patch.object(runner.evidence, "MATCHED_REFERENCE_ARTIFACTS", artifacts), \
                             patch.object(Path, "mkdir"), \
                             patch.object(runner, "capture_matched_reference", return_value=reference), \
                             patch.object(runner, "musl_link", side_effect=link_owned), \
                             patch.object(runner, "assert_provider_dynamic"), \
                             patch.object(runner, "stage_lane", side_effect=lambda _work, _state, *, name, **_kwargs: SimpleNamespace(root=lanes[name])), \
                             patch.object(runner, "counts_calibrate_wrapper", side_effect=calibrate), \
                             patch.object(runner, "counts_trial"), \
                             patch.object(runner, "collect_loop_instructions", side_effect=lambda _root, _launcher, _lanes, item, *_args, **_kwargs: produced["loops"][item.name]), \
                             patch.object(runner, "normalize_retained_tree"), \
                             patch.object(runner, "virtual_binary", side_effect=lambda item, _lane: canonical_rows[item.name]["binary"]), \
                             patch.object(runner, "virtual_arguments", side_effect=lambda item, _lane: canonical_rows[item.name]["arguments"]):
                            generated = runner.collect_startup_instructions(
                                state, rows_by_name["startup"], 1.0, evidence.MATCHED_REFERENCE_IMAGE,
                                loop_rows=[rows_by_name[name] for name in produced["loops"]],
                                one_shot_rows=[rows_by_name[name] for name in ("startup_dependency_graph", "dlopen_graph")],
                                fixed_paired_rows=[rows_by_name[fixed_name]])
                        attempt["measurement"][field] = generated
                        self.assertEqual(evidence.replay_attempt_startup_instructions(
                            ROOT, attempt, work_dir, 1)["fixed_pairs"][fixed_name]["status"], "pass")
                        attempt["measurement"][field] = produced
                        produced["fixed_pairs"][fixed_name]["instructions"]["sample_plan"].reverse()
                        with self.assertRaisesRegex(evidence.EvidenceError, "fixed instructions differ"):
                            evidence.replay_attempt_startup_instructions(ROOT, attempt, work_dir, 1)
                        produced["fixed_pairs"][fixed_name]["instructions"]["sample_plan"].reverse()
                    for shot_name in ("startup_dependency_graph", "dlopen_graph"):
                        del produced["one_shots"][shot_name]
                        attempt["measurement"]["selected_workloads"].remove(shot_name)
                    del produced["fixed_pairs"][fixed_name]
                    attempt["measurement"]["selected_workloads"].remove(fixed_name)
                    for extra_name in extras:
                        del produced["additional_links"][extra_name]
                        for name, lane in lanes.items():
                            (lane / ("app/lib" if extra_name.endswith(".so") else "app/bin") / extra_name).unlink()
                    for name, lane in lanes.items():
                        produced["roots"][name]["inventory"] = evidence.inventory_tree(lane)
                    paired_name = "pthread_mutex_cond_ping_pong"
                    paired_dir = work / "counts" / paired_name
                    contract = evidence._performance_contract(str(ROOT.resolve()))
                    with patch.object(evidence, "FULL_SAMPLE_COUNT", 2), patch.object(runner.evidence, "FULL_SAMPLE_COUNT", 2):
                        plan = contract.paired_sample_plan(2, evidence.INSTRUCTION_SAMPLE_SEED)
                        targets = [("musl", 10000, paired_dir / "probe", 3)]
                        targets.extend((name, n, paired_dir / "paired" / f"{name}-{index}-n{n}", 1)
                                       for name, index in plan for n in (10000, 20000, 30000))
                        for name, n, output, repeats in targets:
                            for trial_index in range(repeats):
                                trial = output / f"trial-{trial_index}"
                                trial.mkdir(parents=True)
                                (trial / "stdout").write_bytes(b"ok\n")
                                (trial / "stderr").write_bytes(b"")
                                (trial / "result.json").write_text(json.dumps(result))
                                (trial / "perf.stderr").write_text(f"{100 + n * 100},,instructions:u,1000,100.00,,,\n")
                                command = [evidence.FIXED_PERF, "stat", "-x,", "-e", "instructions:u",
                                           identity(launcher)["path"], roots[name]["root"],
                                           *(identity(trial / item)["path"] for item in ("stdout", "stderr", "result.json")),
                                           "1000", "/app/bin/workload", paired_name, str(n)]
                                (trial / "perf.command.json").write_text(json.dumps({"argv": command, "returncode": 0}))
                        paired_row = next(item for item in runner.performance_rows(ROOT) if item.name == paired_name)
                        with patch.object(runner, "counts_trial", return_value=[1_000_100] * 3), \
                             patch.object(runner, "virtual_binary", return_value="/app/bin/workload"), \
                             patch.object(runner, "virtual_arguments", side_effect=lambda item, _lane: [paired_name, str(item.iterations)]):
                            produced["loops"][paired_name] = runner.collect_loop_instructions(
                                ROOT, state.timing_launcher, lane_records, paired_row, paired_dir, 1.0, {"musl": 100, "crabc": 100})
                        attempt["measurement"]["selected_workloads"].append(paired_name)
                        self.assertEqual(evidence.replay_attempt_startup_instructions(
                            ROOT, attempt, work_dir, 1)["loops"][paired_name]["status"], "pass")
                        produced["loops"][paired_name]["instructions"]["sample_plan"].reverse()
                        with self.assertRaisesRegex(evidence.EvidenceError, "paired instructions differ"):
                            evidence.replay_attempt_startup_instructions(ROOT, attempt, work_dir, 1)
                        produced["loops"][paired_name]["instructions"]["sample_plan"].reverse()
                    del produced["loops"][paired_name]
                    attempt["measurement"]["selected_workloads"].remove(paired_name)
                    span_name = "memcpy_128m_unaligned"
                    span_dir = work / "counts" / span_name
                    contract = evidence._performance_contract(str(ROOT.resolve()))
                    for name, lane in lanes.items():
                        for filename, offset in (("span-aligned.bin", 0), ("span-unaligned.bin", 3)):
                            contract.stage_cache_span_source(lane / "app/input" / filename, span_bytes=32, offset=offset)
                        (lane / "app/input/span-destination.bin").write_bytes(bytes(3 + 32 + 16))
                        roots[name]["inventory"] = evidence.inventory_tree(lane)
                        produced["roots"][name]["inventory"] = roots[name]["inventory"]
                        targets = [(n, span_dir / f"{name}-n{n}-perf") for n in (4, 8, 12)]
                        if name == "musl":
                            targets.append((4, span_dir / "probe"))
                        for n, output in targets:
                            for index in range(3):
                                trial = output / f"trial-{index}"
                                trial.mkdir(parents=True)
                                (trial / "stdout").write_bytes(b"ok\n")
                                (trial / "stderr").write_bytes(b"")
                                (trial / "result.json").write_text(json.dumps(result))
                                (trial / "perf.stderr").write_text(f"{100 + n * (250000 if name == 'musl' else 275000)},,instructions:u,1000,100.00,,,\n")
                                args = ["span_matrix", str(n), "memcpy", "134217728", "3",
                                        "/app/input/span-unaligned.bin", "/app/input/span-destination.bin"]
                                command = [evidence.FIXED_PERF, "stat", "-x,", "-e", "instructions:u",
                                           identity(launcher)["path"], roots[name]["root"],
                                           *(identity(trial / item)["path"] for item in ("stdout", "stderr", "result.json")),
                                           "1000", "/app/bin/workload", *args]
                                (trial / "perf.command.json").write_text(json.dumps({"argv": command, "returncode": 0}))
                    span_row = next(item for item in runner.performance_rows(ROOT) if item.name == span_name)
                    with patch.object(runner, "counts_trial", return_value=[1_000_100] * 3), \
                         patch.object(runner, "virtual_binary", return_value="/app/bin/workload"), \
                         patch.object(runner, "virtual_arguments", side_effect=lambda item, _lane: [
                             "span_matrix", str(item.iterations), "memcpy", "134217728", "3",
                             "/app/input/span-unaligned.bin", "/app/input/span-destination.bin"]):
                        produced["loops"][span_name] = runner.collect_loop_instructions(
                            ROOT, state.timing_launcher, lane_records, span_row, span_dir, 1.0, {"musl": 100, "crabc": 100})
                    attempt["measurement"]["selected_workloads"].append(span_name)
                    with patch.object(contract, "CACHE_SPAN_BYTES", 32):
                        self.assertEqual(evidence.replay_attempt_startup_instructions(
                            ROOT, attempt, work_dir, 1)["loops"][span_name]["status"], "pass")
                        source_path = lanes["musl"] / "app/input/span-unaligned.bin"
                        source_path.write_bytes(b"altered")
                        with self.assertRaisesRegex(evidence.EvidenceError, "inventory changed"):
                            evidence.replay_attempt_startup_instructions(ROOT, attempt, work_dir, 1)
                        contract.stage_cache_span_source(source_path, span_bytes=32, offset=3)
                    del produced["loops"][span_name]
                    attempt["measurement"]["selected_workloads"].remove(span_name)
                    for name, lane in lanes.items():
                        for filename in ("span-aligned.bin", "span-unaligned.bin", "span-destination.bin"):
                            (lane / "app/input" / filename).unlink()
                        roots[name]["inventory"] = evidence.inventory_tree(lane)
                        produced["roots"][name]["inventory"] = roots[name]["inventory"]
                attempt["tools"]["before"]["host"]["environment"]["CRABC_PERF_CONTAINER_POLICY"] = evidence.PERFORMANCE_CONTAINER_POLICY
                with self.assertRaisesRegex(evidence.EvidenceError, "instruction container authority"):
                    evidence.replay_attempt_startup_instructions(ROOT, attempt, work_dir, 1, row_name=row_name, group=group)
                attempt["tools"]["before"]["host"]["environment"]["CRABC_PERF_CONTAINER_POLICY"] = evidence.INSTRUCTION_CONTAINER_POLICY
                if not network:
                    wrapper_counter = work / "counts-nop-musl/trial-0/perf.stderr"
                    saved_wrapper = wrapper_counter.read_bytes()
                    wrapper_counter.write_text("101,,instructions:u,1000,100.00,,,\n")
                    saved_instructions = produced["instructions"]
                    produced["instructions"] = evidence.replay_startup_instructions(
                        ROOT, launcher, lanes, work / "counts" / row_name,
                        {name: work / f"counts-nop-{name}" for name in lanes}, "1000",
                        {name: (f"/app/bin/{artifact}", arguments) for name in lanes}, b"ok\n")
                    bounded = evidence.replay_attempt_startup_instructions(ROOT, attempt, work_dir, 1, row_name=row_name, group=group)
                    self.assertEqual(bounded["status"], "pass")
                    self.assertGreater(bounded["instructions"]["ratio_insn"], produced["instructions"]["ratio_insn"])
                    wrapper_counter.write_bytes(saved_wrapper)
                    produced["instructions"] = saved_instructions
                    counter = work / "counts" / row_name / "crabc-perf/trial-0/perf.stderr"
                    saved_counter = counter.read_bytes()
                    counter.write_text("1200,,instructions:u,1000,100.00,,,\n")
                    with self.assertRaisesRegex(evidence.EvidenceError, "startup instructions differ"):
                        evidence.replay_attempt_startup_instructions(ROOT, attempt, work_dir, 1, row_name=row_name, group=group)
                    counter.write_bytes(saved_counter)
                (lanes["musl"] / "lib/libc.so").write_bytes(b"substituted runtime")
                with self.assertRaises(evidence.EvidenceError):
                    evidence.replay_attempt_startup_instructions(ROOT, attempt, work_dir, 1, row_name=row_name, group=group)


class ObjectCompileClosureTests(unittest.TestCase):
    def test_object_reader_accepts_exact_compile_and_rejects_unsealed_trailing_input(self) -> None:
        with tempfile.TemporaryDirectory(dir=WORK_ROOT) as temporary:
            directory = Path(temporary)
            source = directory / "workload.c"
            output = directory / "workload.o"
            proof_path = directory / "same-object.json"
            stdout, stderr = directory / "compile.stdout", directory / "compile.stderr"
            stdout.write_bytes(b"")
            stderr.write_bytes(b"")
            source.write_bytes(b"int workload(void) { return 1; }\n")
            output.write_bytes(b"retained object fixture\n")
            source_record, output_record = identity(source), identity(output)
            driver = "/workspace/product/bin/crabc-cc-dynamic"
            command = [driver, "--dynamic-pie", *evidence.FIXED_COMPILE_FLAGS,
                       "--application-quote-include-dir", "/workspace/compat/perf/fixtures",
                       "-c", source_record["path"], "-o", output_record["path"]]
            proof = {"objects": {"workload": output_record["sha256"]},
                     "inputs": {"io_fixture": hashlib.sha256(bytes(range(256)) * 16).hexdigest()}}
            proof_path.write_text(json.dumps(proof), encoding="utf-8")
            attempt = {
                "source": {"before": {"source:workload": source_record}},
                "tools": {"before": {"candidate_driver": {"path": driver}}},
                "build": {
                    "objects": {"workload": {"source": source_record, "object": output_record,
                        "mode": "--dynamic-pie", "compile_command": command,
                        "raw": {"stdout": identity(stdout), "stderr": identity(stderr)}}},
                    "links": {}, "harness": {}, "same_object_input_proof": proof,
                    "same_object_input_proof_file": identity(proof_path),
                    "companion_same_object_input_proof": None,
                },
            }
            # Isolate the object receipt boundary from unrelated link and
            # supervisor fixtures; real retained file seals still replay.
            with patch.object(evidence, "FULL_OBJECT_NAMES", {"workload"}), \
                 patch.object(evidence, "FULL_LINK_NAMES", set()), \
                 patch.object(evidence, "_verify_timing_launcher_harness"):
                evidence._verify_attempt_build(ROOT, attempt, 1)
                for suffix in (["-include", "/unsealed/header.h"], ["-O0"], ["extra.c"]):
                    with self.subTest(suffix=suffix):
                        altered = copy.deepcopy(attempt)
                        altered["build"]["objects"]["workload"]["compile_command"].extend(suffix)
                        with self.assertRaisesRegex(evidence.EvidenceError, "compile command differs"):
                            evidence._verify_attempt_build(ROOT, altered, 1)


class CanonicalProfileInvocationTests(unittest.TestCase):
    def test_host_reader_reconstructs_all_114_timed_invocations(self) -> None:
        invocations = evidence.canonical_workload_invocations(ROOT)
        self.assertEqual(len(invocations), 114)
        self.assertEqual(
            invocations["allocator_live_32m"],
            {
                "binary": "/app/bin/x86_64_clock_allocator_workload",
                "arguments": ["live", "1", "128", "262144"],
                "fixture_mode": "live",
                "iterations_per_process": 1,
                "operations_per_process": 128,
            },
        )
        self.assertEqual(
            invocations["resolver_dns_tcp"]["arguments"],
            ["resolver_dns_tcp", "1000", "tc.example.test.", "80", "198.51.100.45"],
        )
        self.assertEqual(
            invocations["memmem_guard63"]["binary"],
            "/app/bin/x86_64_primitive_boundary_workload",
        )

    def test_rewriting_file_row_does_not_share_the_read_fixture(self) -> None:
        """No row's input may depend on whether a rewriting row ran first.

        ``stdio_format_parse`` recreates its file with ``w+``; the 4-KiB
        descriptor/stdio rows require the intact ``0..255`` pattern.  Observers
        run every row before the timed samples, so a shared path made those
        rows fail by order alone.
        """

        invocations = evidence.canonical_workload_invocations(ROOT)
        read_rows = ("fd_file_4k", "stdio_file_4k")
        read_paths = {invocations[name]["arguments"][-1] for name in read_rows}
        self.assertEqual(read_paths, {evidence.IO_FIXTURE_FILE})
        self.assertEqual(invocations["stdio_format_parse"]["arguments"][-1], evidence.FORMAT_PARSE_FILE)
        self.assertNotEqual(evidence.FORMAT_PARSE_FILE, evidence.IO_FIXTURE_FILE)

    def test_full_build_roster_keeps_timed_and_memory_artifacts_distinct(self) -> None:
        """All 114 rows use 28 fixed provider outputs, never 114 rebuilds."""

        self.assertEqual(len(evidence.FULL_LINK_NAMES), 28)
        self.assertEqual(len(evidence.FULL_OBJECT_NAMES), 28)
        self.assertIn("x86_64_clock_allocator_workload", evidence.FULL_LINK_NAMES)
        self.assertIn("x86_64_memory_observer_clock_allocator", evidence.FULL_LINK_NAMES)
        self.assertIn("x86_64_memory_observer_graph", evidence.GRAPH_LINK_NAMES)
        self.assertEqual(
            evidence._expected_link_object("x86_64_memory_observer_network"),
            "memory_observer:x86_64_memory_observer_network",
        )
        self.assertEqual(
            evidence._expected_link_flags(ROOT, "x86_64_memory_observer_clock_allocator"),
            ["-pthread"],
        )
        self.assertIn("x86_64-profile.toml", evidence.FULL_HEADER_PATHS)
        self.assertIn("diagnostic_marker.h", evidence.FULL_HEADER_PATHS)


class RawTraceReplayTests(unittest.TestCase):
    def test_loader_open_classification_requires_exact_file_and_descriptor_lifecycle(self) -> None:
        contract = evidence._performance_contract(str(ROOT.resolve()))
        invocation = evidence.canonical_workload_invocations(ROOT)["dlsym_1"]
        argv = ", ".join(json.dumps(item) for item in [invocation["binary"], *invocation["arguments"]])
        execve = f'100 execve("{invocation["binary"]}", [{argv}], 0x123) = 0\n'
        begin = '100 write(97, "CRABC_PERF_BEGIN", 16) = 16\n'
        end = '100 write(97, "CRABC_PERF_END", 14) = 14\n'
        path = "/app/lib/libsymbols_1.so"
        suffix = ('100 fstat(3, {st_mode=S_IFREG|0755, st_size=6840, ...}) = 0\n'
                  '100 read(3, "\\177ELFdata", 960) = 960\n'
                  '100 mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, 3, 0) = 0x1000\n'
                  '100 close(3) = 0\n')
        ref_open = f'100 open("{path}", O_RDONLY|O_LARGEFILE|O_CLOEXEC) = 3\n100 fcntl(3, F_SETFD, FD_CLOEXEC) = 0\n'
        cand_open = f'100 openat(AT_FDCWD, "{path}", O_RDONLY|O_CLOEXEC) = 3\n'
        reference = execve + begin + ref_open + suffix + end + "100 exit_group(0) = ?\n"
        candidate = execve + begin + cand_open + suffix + end + "100 exit_group(0) = ?\n"

        def compare(ref: str, cand: str, operations: int = 100000) -> dict[str, Any]:
            def diagnostic(raw: str) -> dict[str, Any]:
                return {
                    "marked_region": evidence.replay_marker_region(raw, 97, contract.DIAGNOSTIC_MARKER_BEGIN, contract.DIAGNOSTIC_MARKER_END),
                    "whole_process": evidence.replay_whole_process_after_execve(raw, invocation["binary"], invocation["arguments"],
                                                                                97, contract.DIAGNOSTIC_MARKER_BEGIN, contract.DIAGNOSTIC_MARKER_END),
                }
            return evidence.scorecard_syscall_gate(diagnostic(ref), diagnostic(cand), operations=operations,
                                                   traces={"musl": ref, "crabc": cand}, row_name="dlsym_1", invocation=invocation)

        valid = compare(reference, candidate)
        self.assertEqual(valid["status"], "pass")
        self.assertEqual(valid["marked_region"]["total_calls"]["reference"], 6)
        self.assertEqual(valid["marked_region"]["total_calls"]["candidate"], 5)
        self.assertEqual(valid["marked_region"]["differences"]["openat"], {
            "reference": {"calls": 0, "errors": 0}, "candidate": {"calls": 1, "errors": 0}})
        for changed in (
            candidate.replace(cand_open, cand_open.replace(path, "/app/lib/other.so")),
            candidate.replace("O_RDONLY|O_CLOEXEC", "O_RDWR|O_CLOEXEC"),
            candidate.replace("AT_FDCWD", "4"),
            candidate.replace("close(3) = 0", "close(4) = 0"),
            candidate.replace("fstat(3,", "fstat(4,"),
            candidate.replace("read(3,", "read(4,"),
            candidate.replace("960) = 960", "960) = 0"),
            candidate.replace("MAP_PRIVATE, 3, 0", "MAP_PRIVATE, 4, 0"),
            candidate.replace("close(3) = 0", "close(3) = -1 EBADF (Bad file descriptor)"),
            candidate.replace("100 close(3) = 0", "101 close(3) = 0"),
            candidate.replace(cand_open + suffix, (cand_open + suffix).replace("100 ", "101 ")),
            candidate.replace(end, "100 fcntl(3, F_SETFD, FD_CLOEXEC) = 0\n" + end),
            candidate.replace(end, "100 getpid() = 100\n" + end),
            candidate.replace(end, "100 getpid() = 100\n100 getpid() = 100\n" + end),
            candidate.replace(end, cand_open + suffix + end),
            candidate.replace(begin, cand_open + suffix + begin),
        ):
            with self.subTest(trace=changed):
                self.assertEqual(compare(reference, changed)["status"], "fail")
        self.assertEqual(compare(reference, candidate, operations=1)["status"], "fail")
        self.assertEqual(compare(reference, candidate.replace("MAP_PRIVATE, 3, 0", "MAP_SHARED, 3, 0"))["status"], "pass")

    def test_graph_loader_classification_requires_the_whole_exact_dependency_set(self) -> None:
        contract = evidence._performance_contract(str(ROOT.resolve()))
        invocation = evidence.canonical_workload_invocations(ROOT)["dlopen_graph"]
        argv = ", ".join(json.dumps(item) for item in [invocation["binary"], *invocation["arguments"]])
        prefix = f'100 execve("{invocation["binary"]}", [{argv}], 0x123) = 0\n100 write(97, "CRABC_PERF_BEGIN", 16) = 16\n'
        suffix = '100 write(97, "CRABC_PERF_END", 14) = 14\n100 exit_group(0) = ?\n'
        paths = ["/app/lib/libbench_graph_root.so", "/app/lib/libbench_graph_mid_left.so",
                 "/app/lib/libbench_graph_mid_right.so", "/app/lib/libbench_graph_leaf_left.so",
                 "/app/lib/libbench_graph_leaf_right.so"]
        def raw(lane: str, selected: list[str]) -> str:
            result = prefix
            for path in selected:
                if lane == "musl":
                    result += f'100 open("{path}", O_RDONLY|O_LARGEFILE|O_CLOEXEC) = 3\n100 fcntl(3, F_SETFD, FD_CLOEXEC) = 0\n'
                else:
                    result += f'100 openat(AT_FDCWD, "{path}", O_RDONLY|O_CLOEXEC) = 3\n'
                result += ('100 fstat(3, {st_mode=S_IFREG|0755, st_size=6840, ...}) = 0\n'
                           '100 read(3, "\\177ELFdata", 960) = 960\n'
                           '100 mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, 3, 0) = 0x1000\n'
                           '100 close(3) = 0\n')
            return result + suffix
        def compare(candidate_paths: list[str]) -> dict[str, Any]:
            traces = {"musl": raw("musl", paths), "crabc": raw("crabc", candidate_paths)}
            def diagnostic(trace: str) -> dict[str, Any]:
                return {
                    "marked_region": evidence.replay_marker_region(trace, 97, contract.DIAGNOSTIC_MARKER_BEGIN, contract.DIAGNOSTIC_MARKER_END),
                    "whole_process": evidence.replay_whole_process_after_execve(
                        trace, invocation["binary"], invocation["arguments"], 97,
                        contract.DIAGNOSTIC_MARKER_BEGIN, contract.DIAGNOSTIC_MARKER_END),
                }
            return evidence.scorecard_syscall_gate(diagnostic(traces["musl"]), diagnostic(traces["crabc"]),
                                                   operations=1, traces=traces, row_name="dlopen_graph", invocation=invocation)
        self.assertEqual(compare(paths)["status"], "pass")
        self.assertEqual(compare(paths[:-1])["status"], "fail")
        self.assertEqual(compare([*paths[:-1], "/app/lib/other.so"])["status"], "fail")
        self.assertEqual(compare([*paths, paths[-1]])["status"], "fail")

    def test_scorecard_classifies_only_the_exact_reference_startup_heap(self) -> None:
        execve = '100 execve("/app/bin/workload", ["/app/bin/workload", "startup", "1"], []) = 0\n'
        heap = (
            "100 brk(NULL) = 0x8000\n"
            "100 brk(0xa000) = 0xa000\n"
            "100 mmap(0x8000, 4096, PROT_NONE, MAP_PRIVATE|MAP_FIXED|MAP_ANONYMOUS, -1, 0) = 0x8000\n"
        )
        begin, end = "CRABC_PERF_BEGIN", "CRABC_PERF_END"
        markers = f'100 write(97, "{begin}", {len(begin)}) = {len(begin)}\n'
        markers += f'100 write(97, "{end}", {len(end)}) = {len(end)}\n'

        def compare(reference_heap: str, candidate_after_markers: str = "") -> dict[str, Any]:
            traces = {"musl": execve + reference_heap + markers, "crabc": execve + markers + candidate_after_markers}
            diagnostics = {
                name: {
                    "whole_process": evidence.replay_whole_process_after_execve(
                        raw, "/app/bin/workload", ["startup", "1"], 97, begin, end,
                    ),
                    "marked_region": evidence.replay_marker_region(raw, 97, begin, end),
                }
                for name, raw in traces.items()
            }
            return evidence.scorecard_syscall_gate(diagnostics["musl"], diagnostics["crabc"], operations=1, traces=traces)

        gate = compare(heap)
        self.assertEqual(gate["status"], "pass")
        self.assertEqual(set(gate["whole_process"]["classifications"]), {"brk", "mmap"})
        self.assertEqual(gate["whole_process"]["total_calls"]["reference"], 4)
        self.assertEqual(gate["whole_process"]["total_calls"]["candidate"], 1)
        for invalid in (heap.replace("PROT_NONE", "PROT_READ"), heap.replace("100 ", "101 ")):
            with self.subTest(trace=invalid):
                self.assertEqual(compare(invalid)["status"], "fail")
        excess = compare(heap, "100 getpid() = 100\n" * 4)
        self.assertIn("whole_process: total calls: candidate 5 exceeds R=4", excess["violations"])

    def test_scorecard_gate_requires_whole_process_and_classifies_every_difference(self) -> None:
        """A zero marked main cannot conceal startup/loader syscall drift."""

        reference = {
            "marked_region": {"calls": {}},
            "whole_process": {"calls": {"openat": {"calls": 10, "errors": 0}}},
        }
        candidate = {
            "marked_region": {"calls": {}},
            "whole_process": {"calls": {"openat": {"calls": 41, "errors": 0}}},
        }
        gate = evidence.scorecard_syscall_gate(reference, candidate, operations=1)
        self.assertEqual(gate["marked_region"]["status"], "pass")
        self.assertEqual(gate["whole_process"]["status"], "fail")
        self.assertEqual(gate["status"], "fail")
        self.assertEqual(gate["whole_process"]["total_calls"]["release_gate"], "fail")
        self.assertTrue(any("whole_process: total calls: candidate 41 exceeds R=10" == item for item in gate["violations"]))

        # A candidate can match R with a redistributed total and still cannot
        # pass until a workload-contract owner classifies the nonzero
        # lifecycle difference.
        candidate["whole_process"]["calls"]["openat"]["calls"] = 9
        candidate["whole_process"]["calls"]["close"] = {"calls": 1, "errors": 0}
        unresolved = evidence.scorecard_syscall_gate(reference, candidate, operations=1)
        self.assertEqual(unresolved["whole_process"]["status"], "fail")
        self.assertEqual(unresolved["whole_process"]["total_calls"]["release_gate"], "pass")
        self.assertTrue(any("unclassified" in item for item in unresolved["violations"]))

        # Per-name redistribution is visible for review but does not replace
        # the scorecard's total-call R rule with a stricter per-name rule.
        reference["whole_process"]["calls"] = {
            "openat": {"calls": 8, "errors": 0}, "close": {"calls": 2, "errors": 0},
        }
        candidate["whole_process"]["calls"] = {
            "openat": {"calls": 3, "errors": 0}, "close": {"calls": 7, "errors": 0},
        }
        redistributed = evidence.scorecard_syscall_gate(reference, candidate, operations=1)
        self.assertEqual(redistributed["whole_process"]["total_calls"], {
            "reference": 10, "candidate": 10, "threshold_numerator": 1,
            "threshold_denominator": 1, "rule": "at-most-R", "release_gate": "pass",
        })
        self.assertEqual(redistributed["status"], "fail")
        self.assertTrue(any("unclassified" in item for item in redistributed["violations"]))

    def test_whole_process_begins_at_selected_execve_not_python_prelude(self) -> None:
        begin = "CRABC_PERF_BEGIN"
        end = "CRABC_PERF_END"
        trace = "\n".join((
            'openat(AT_FDCWD, "/workspace/python-prelude", O_RDONLY) = 3',
            'execve("/app/bin/workload", ["/app/bin/workload", "clock_gettime", "7"], 0x1 /* 5 vars */) = 0',
            f'write(97, "{begin}", {len(begin)}) = {len(begin)}',
            'getpid() = 42',
            f'write(97, "{end}", {len(end)}) = {len(end)}',
            'close(3) = 0',
            '',
        ))
        summary = evidence.replay_whole_process_after_execve(
            trace, "/app/bin/workload", ["clock_gettime", "7"], 97, begin, end
        )
        self.assertEqual(summary["status"], "ok")
        self.assertEqual(summary["boundary_trace_line"], 2)
        self.assertNotIn("openat", summary["calls"])
        self.assertEqual(summary["calls"]["execve"], {"calls": 1, "errors": 0})
        self.assertEqual(summary["calls"]["getpid"], {"calls": 1, "errors": 0})
        self.assertEqual(summary["calls"]["close"], {"calls": 1, "errors": 0})

    def test_raw_trace_rejects_forged_marked_region(self) -> None:
        with tempfile.TemporaryDirectory(dir=WORK_ROOT) as temporary:
            directory = Path(temporary)
            begin = "CRABC_PERF_BEGIN"
            end = "CRABC_PERF_END"
            trace = directory / "trace.raw"
            trace.write_text("\n".join((
                'execve("/app/bin/workload", ["/app/bin/workload", "mode"], 0x1 /* 5 vars */) = 0',
                f'write(97, "{begin}", {len(begin)}) = {len(begin)}',
                'getpid() = 1',
                f'write(97, "{end}", {len(end)}) = {len(end)}',
                '',
            )), encoding="utf-8")
            stdout = directory / "stdout"; stdout.write_bytes(b"ok\n")
            stderr = directory / "stderr"; stderr.write_bytes(b"")
            markers = directory / "markers"; markers.write_bytes(b"")
            strace_stdout = directory / "strace.stdout"; strace_stdout.write_bytes(b"")
            strace_stderr = directory / "strace.stderr"; strace_stderr.write_bytes(b"")
            invocation = {
                "binary": "/app/bin/workload", "arguments": ["mode"],
                "fixture_mode": "test", "iterations_per_process": 1,
            }
            marked = evidence.replay_marker_region(trace.read_text(), 97, begin, end)
            whole = evidence.replay_whole_process_after_execve(trace.read_text(), "/app/bin/workload", ["mode"], 97, begin, end)
            diagnostic = {
                "status": "ok", "diagnostic": True, "timing": False,
                "child": {"kind": "exit", "code": 0}, "resources": resources(1),
                "trace": identity(trace), "stdout": identity(stdout), "stderr": identity(stderr),
                "markers": identity(markers), "strace_stdout": identity(strace_stdout), "strace_stderr": identity(strace_stderr),
                "trace_sha256": hashlib.sha256(trace.read_bytes()).hexdigest(),
                "whole_process": whole, "marked_region": marked,
                "workload_execve": {"path": "/app/bin/workload", "argv": ["/app/bin/workload", "mode"]},
                "successful_workload_execve_trace_lines": [whole["boundary_trace_line"]],
                "marker_writes_excluded_from_whole_process": True,
            }
            evidence._verify_diagnostic(ROOT, diagnostic, invocation, "trace")
            forged = copy.deepcopy(diagnostic)
            forged["marked_region"]["calls"]["getpid"]["calls"] = 99
            with self.assertRaisesRegex(evidence.EvidenceError, "marked syscall region"):
                evidence._verify_diagnostic(ROOT, forged, invocation, "trace")

    def test_raw_trace_rejects_lane_swapped_preexec_chroot(self) -> None:
        """The selected client trace must enter the matching sealed lane root."""

        with tempfile.TemporaryDirectory(dir=WORK_ROOT) as temporary:
            directory = Path(temporary)
            begin = "CRABC_PERF_BEGIN"
            end = "CRABC_PERF_END"
            musl_root = "/workspace/.work/x86_64/roots/musl"
            crabc_root = "/workspace/.work/x86_64/roots/crabc"
            trace = directory / "trace.raw"
            trace.write_text("\n".join((
                f'chroot("{crabc_root}") = 0',
                'execve("/app/bin/workload", ["/app/bin/workload", "mode"], 0x1 /* 5 vars */) = 0',
                f'write(97, "{begin}", {len(begin)}) = {len(begin)}',
                'getpid() = 1',
                f'write(97, "{end}", {len(end)}) = {len(end)}',
                '',
            )), encoding="utf-8")
            stdout = directory / "stdout"; stdout.write_bytes(b"ok\n")
            stderr = directory / "stderr"; stderr.write_bytes(b"")
            markers = directory / "markers"; markers.write_bytes(b"")
            strace_stdout = directory / "strace.stdout"; strace_stdout.write_bytes(b"")
            strace_stderr = directory / "strace.stderr"; strace_stderr.write_bytes(b"")
            invocation = {
                "binary": "/app/bin/workload", "arguments": ["mode"],
                "fixture_mode": "test", "iterations_per_process": 1,
            }
            marked = evidence.replay_marker_region(trace.read_text(), 97, begin, end)
            whole = evidence.replay_whole_process_after_execve(
                trace.read_text(), "/app/bin/workload", ["mode"], 97, begin, end,
            )
            diagnostic = {
                "status": "ok", "diagnostic": True, "timing": False,
                "child": {"kind": "exit", "code": 0}, "resources": resources(1),
                "trace": identity(trace), "stdout": identity(stdout), "stderr": identity(stderr),
                "markers": identity(markers), "strace_stdout": identity(strace_stdout), "strace_stderr": identity(strace_stderr),
                "trace_sha256": hashlib.sha256(trace.read_bytes()).hexdigest(),
                "whole_process": whole, "marked_region": marked,
                "workload_execve": {"path": "/app/bin/workload", "argv": ["/app/bin/workload", "mode"]},
                "successful_workload_execve_trace_lines": [whole["boundary_trace_line"]],
                "marker_writes_excluded_from_whole_process": True,
                "peer": None,
            }
            rows = evidence.performance_profile.performance_rows(
                ROOT, evidence._performance_contract(str(ROOT.resolve())).WORKLOADS,
            )
            row = next(item for item in rows if item.name == "startup")
            with self.assertRaisesRegex(evidence.EvidenceError, "chroot"):
                evidence._verify_diagnostic(
                    ROOT, diagnostic, invocation, "lane-trace", row=row,
                    root_record=musl_root, host={}, seen_peers=set(),
                )


class RawMemoryReplayTests(unittest.TestCase):
    def test_raw_smaps_rejects_forged_pss(self) -> None:
        with tempfile.TemporaryDirectory(dir=WORK_ROOT) as temporary:
            directory = Path(temporary)
            status = directory / "status"
            rollup = directory / "smaps_rollup"
            smaps = directory / "smaps"
            status.write_text("Pid:\t123\nVmRSS:\t      12 kB\nVmHWM:\t      12 kB\nVmSize:\t      24 kB\n", encoding="utf-8")
            rollup.write_text("Rss:                12 kB\nPss:                 9 kB\nPrivate_Clean:       1 kB\nPrivate_Dirty:       8 kB\n", encoding="utf-8")
            smaps.write_text(
                "00400000-00401000 r--p 00000000 00:00 0 /workspace/.work/x86_64/mapped\n"
                "Rss:                   12 kB\nPss:                    9 kB\n"
                "Private_Clean:          1 kB\nPrivate_Dirty:          8 kB\n",
                encoding="utf-8",
            )
            snapshot = {
                "vmrss_kib": 12, "vmhwm_kib": 12, "vmsize_kib": 24,
                "rss_kib": 12, "pss_kib": 9, "private_clean_kib": 1, "private_dirty_kib": 8,
                "mapping_attribution": evidence._performance_contract(str(ROOT.resolve())).smaps_mapping_summary(smaps.read_text()),
                "raw": {"status": identity(status), "smaps_rollup": identity(rollup), "smaps": identity(smaps)},
            }
            evidence._verify_memory_snapshot(ROOT, snapshot, "memory", expected_pid=123)
            forged = copy.deepcopy(snapshot)
            forged["pss_kib"] = 10
            with self.assertRaisesRegex(evidence.EvidenceError, "disagrees"):
                evidence._verify_memory_snapshot(ROOT, forged, "memory")
            with self.assertRaisesRegex(evidence.EvidenceError, "status PID"):
                evidence._verify_memory_snapshot(ROOT, snapshot, "memory", expected_pid=124)

    def test_raw_cgroup_peak_rejects_a_forged_after_exit_value(self) -> None:
        """The post-ready increase must come from retained cgroup bytes."""

        with tempfile.TemporaryDirectory(dir=WORK_ROOT) as temporary:
            directory = Path(temporary)
            stdout = directory / "stdout"; stdout.write_bytes(b"ok\n")
            stderr = directory / "stderr"; stderr.write_bytes(b"")
            before_peak = directory / "memory-peak-before"; before_peak.write_text("4096\n", encoding="ascii")
            after_peak = directory / "memory-peak-after"; after_peak.write_text("8192\n", encoding="ascii")
            before_stat = directory / "memory-stat-before"; before_stat.write_text("anon 4096\n", encoding="ascii")
            after_stat = directory / "memory-stat-after"; after_stat.write_text("anon 8192\n", encoding="ascii")
            raw = {
                "memory_peak_before_ready": identity(before_peak),
                "memory_peak_after_exit": identity(after_peak),
                "memory_stat_before_continue": identity(before_stat),
                "memory_stat_after_exit": identity(after_stat),
            }
            result = {
                "status": "ok", "mode": "allocator_after_ready", "live_allocation_bytes": 128 * 262144,
                "memory": {"raw": {}},
                "cgroup_memory": {
                    "status": "ok", "memory_peak_before_ready_bytes": 4096,
                    "memory_peak_after_exit_bytes": 8192,
                    "memory_stat": {"before_continue": {"anon": 4096}, "after_exit": {"anon": 8192}},
                    "raw": raw,
                    "attribution_limit": "memory.peak can include warm file-cache charges; it is retained as cgroup high-water and is never reset, subtracted, or read from Docker's parent cgroup",
                },
                "migration": {
                    "pid": 123, "root": "/workspace/.work/x86_64/root", "executable": "/usr/bin/python3",
                    "expected_executable": "/usr/bin/python3", "threads": 1,
                    "probe": "/workspace/.work/x86_64/probe", "event": "syscall-entry-execve",
                    "syscall": {
                        "api": "PTRACE_GET_SYSCALL_INFO", "entry": True, "architecture": "x86_64", "number": 59,
                        "path": "/app/bin/workload",
                        "argv": ["/app/bin/workload", "allocator_after_ready", "128", "262144", "97", "98"],
                    },
                },
                "child": {"kind": "exit", "code": 0}, "resources": resources(0),
                "stdout": identity(stdout), "stderr": identity(stderr),
                "stdout_sha256": hashlib.sha256(stdout.read_bytes()).hexdigest(),
                "stderr_sha256": hashlib.sha256(stderr.read_bytes()).hexdigest(), "mappings": None,
            }
            owned_probe = "/workspace/.work/x86_64/probe"
            evidence._verify_memory_probe(
                ROOT, result, "post-ready", live=False,
                expected_root=result["migration"]["root"], owned_probe_leaves=[owned_probe],
            )
            forged = copy.deepcopy(result)
            forged["cgroup_memory"]["memory_peak_after_exit_bytes"] = 9000
            with self.assertRaisesRegex(evidence.EvidenceError, "peak values"):
                evidence._verify_memory_probe(
                    ROOT, forged, "post-ready", live=False,
                    expected_root=result["migration"]["root"], owned_probe_leaves=[owned_probe],
                )
            foreign_root = copy.deepcopy(result)
            foreign_root["migration"]["root"] = "/workspace/.work/x86_64/foreign-root"
            with self.assertRaisesRegex(evidence.EvidenceError, "matching sealed execution root"):
                evidence._verify_memory_probe(
                    ROOT, foreign_root, "post-ready", live=False,
                    expected_root=result["migration"]["root"], owned_probe_leaves=[owned_probe],
                )
            foreign_probe = copy.deepcopy(result)
            foreign_probe["migration"]["probe"] = "/workspace/.work/x86_64/foreign-probe"
            with self.assertRaisesRegex(evidence.EvidenceError, "owned cleaned cgroup leaf"):
                evidence._verify_memory_probe(
                    ROOT, foreign_probe, "post-ready", live=False,
                    expected_root=result["migration"]["root"], owned_probe_leaves=[owned_probe],
                )

    def test_probe_assignment_rejects_reused_cgroup_leaf(self) -> None:
        mount = "/workspace/.work/x86_64/cgroup2-private"
        probes = {
            (lane, phase): f"{mount}/probe-{lane}-{phase}"
            for lane in ("musl", "crabc") for phase in ("live", "after-ready")
        }
        memory = {
            lane: {
                "migration": {"probe": probes[(lane, "live")]},
                "cgroup_memory": {"after_ready_self_test": {"migration": {"probe": probes[(lane, "after-ready")]}}},
            }
            for lane in ("musl", "crabc")
        }
        evidence._verify_probe_assignment(memory, {}, (), list(probes.values()), mount)
        reused = copy.deepcopy(memory)
        reused["crabc"]["cgroup_memory"]["after_ready_self_test"]["migration"]["probe"] = probes[("crabc", "live")]
        with self.assertRaisesRegex(evidence.EvidenceError, "lane/phase"):
            evidence._verify_probe_assignment(reused, {}, (), list(probes.values()), mount)
        swapped = copy.deepcopy(memory)
        swapped["musl"]["migration"]["probe"] = probes[("crabc", "live")]
        with self.assertRaisesRegex(evidence.EvidenceError, "lane/phase"):
            evidence._verify_probe_assignment(swapped, {}, (), list(probes.values()), mount)


class ObservedMappingReplayTests(unittest.TestCase):
    def test_observer_maps_replay_in_recorded_mount_before_host_translation(self) -> None:
        """Container `/workspace` maps remain valid when host replay relocates them."""

        with tempfile.TemporaryDirectory(dir=WORK_ROOT) as temporary:
            directory = Path(temporary)
            root = directory / "execution/roots/musl"
            mapped = root / "app/bin/observer"
            mapped.parent.mkdir(parents=True)
            mapped.write_bytes(b"observer")
            root_record = evidence._recorded_path(ROOT, evidence.SOURCE_MOUNT, str(root))
            mapped_record = f"{root_record}/app/bin/observer"
            raw = directory / "maps.raw"
            raw.write_text(
                f"00400000-00401000 r-xp 00000000 00:00 0 {mapped_record}\n",
                encoding="utf-8",
            )
            mappings = {"raw": identity(raw), "paths": [mapped_record]}
            evidence._verify_observer_mapping(ROOT, mappings, root, root_record, "mapping")


class RawElfReplayTests(unittest.TestCase):
    @staticmethod
    def _minimal_dynamic_dso() -> bytes:
        """A bounded ET_DYN image with the same facts as its readelf fixture."""

        dynamic_offset = 0x200
        strings_offset = 0x300
        strings = b"\0libc.so\0/app/lib:/usr/lib\0"
        data = bytearray(0x400)
        data[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HHIQQQIHHHHHH", data, 16,
                         3, 62, 1, 0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
        struct.pack_into("<IIQQQQQQ", data, 64,
                         1, 5, 0, 0, 0, len(data), len(data), 0x1000)
        struct.pack_into("<IIQQQQQQ", data, 64 + 56,
                         2, 4, dynamic_offset, dynamic_offset, dynamic_offset, 6 * 16, 6 * 16, 8)
        entries = (
            (5, strings_offset), (10, len(strings)), (1, 1), (29, 9), (4, 0x380), (0, 0),
        )
        for index, entry in enumerate(entries):
            struct.pack_into("<qQ", data, dynamic_offset + index * 16, *entry)
        data[strings_offset:strings_offset + len(strings)] = strings
        return bytes(data)

    def _stream(self, directory: Path, name: str, contents: str) -> dict[str, object]:
        output = directory / f"{name}.out"
        stderr = directory / f"{name}.err"
        output.write_text(contents, encoding="utf-8")
        stderr.write_text("", encoding="utf-8")
        arguments = {
            "header": ["-hW"], "program_headers": ["-lW"], "dynamic": ["-dW"], "dynamic_symbols": ["--dyn-syms", "-W"],
        }[name]
        return {
            "command": [evidence.FIXED_READELF, *arguments, self.output_record["path"]],
            "status": {"kind": "exit", "code": 0}, "output": identity(output), "stderr": identity(stderr),
        }

    def test_swapped_dynamic_raw_cannot_validate_another_output(self) -> None:
        with tempfile.TemporaryDirectory(dir=WORK_ROOT) as temporary:
            directory = Path(temporary)
            binary = directory / "libsymbols_1.so"; binary.write_bytes(self._minimal_dynamic_dso())
            self.output_record = identity(binary)
            header = "Class:                             ELF64\nData:                              2's complement, little endian\nType:                              DYN (Shared object file)\nMachine:                           Advanced Micro Devices X86-64\n"
            dynamic = " 0x0000000000000001 (NEEDED)             Shared library: [libc.so]\n 0x000000000000001d (RUNPATH)            Library runpath: [/app/lib:/usr/lib]\n 0x0000000000000004 (HASH)               0x0\n"
            raw = {
                "header": self._stream(directory, "header", header),
                "program_headers": self._stream(directory, "program_headers", "Program Headers:\n"),
                "dynamic": self._stream(directory, "dynamic", dynamic),
                "dynamic_symbols": self._stream(directory, "dynamic_symbols", "Symbol table '.dynsym' contains 1 entry:\n"),
            }
            for name in ("link.stdout", "link.stderr"):
                path = directory / name; path.write_bytes(b"")
                raw["link_" + name.split(".")[1]] = identity(path)
            evidence._verify_readelf_record(ROOT, raw, self.output_record, provider="musl", name="libsymbols_1.so", index=1)
            foreign = directory / "foreign-dynamic.out"
            foreign.write_text(" 0x0000000000000001 (NEEDED)             Shared library: [other.so]\n", encoding="utf-8")
            forged = copy.deepcopy(raw)
            forged["dynamic"]["output"] = identity(foreign)
            with self.assertRaisesRegex(evidence.EvidenceError, "dynamic"):
                evidence._verify_readelf_record(ROOT, forged, self.output_record, provider="musl", name="libsymbols_1.so", index=1)
            binary.write_bytes(b"not an ELF")
            replaced = identity(binary)
            with self.assertRaisesRegex(evidence.EvidenceError, "physical ELF output"):
                evidence._verify_readelf_record(ROOT, raw, replaced, provider="musl", name="libsymbols_1.so", index=1)


class DynamicReceiptReplayTests(unittest.TestCase):
    def test_direct_receipt_rejects_a_changed_dso_identity(self) -> None:
        """Schema-2 links bind their direct input bytes, not just a receipt hash."""

        with tempfile.TemporaryDirectory(dir=WORK_ROOT) as temporary:
            directory = Path(temporary)
            product = directory / "product"
            manifest = product / "share/crabc/manifest.json"
            manifest.parent.mkdir(parents=True)
            manifest.write_text("{}\n", encoding="utf-8")
            output = directory / "workload"; output.write_bytes(b"elf-output")
            dso = directory / "libbench.so"; dso.write_bytes(b"application-dso")
            dynamic = directory / "dynamic.raw"
            dynamic.write_text(
                " 0x0000000000000001 (NEEDED)             Shared library: [libbench.so]\n"
                " 0x0000000000000001 (NEEDED)             Shared library: [libc.so]\n"
                " 0x000000000000001d (RUNPATH)            Library runpath: [/app/lib:/usr/lib]\n"
                " 0x0000000000000004 (HASH)               0x0\n", encoding="utf-8",
            )
            dso_hash = hashlib.sha256(dso.read_bytes()).hexdigest()
            receipt = directory / "workload.crabc-link.json"
            record = {
                "schema": 2, "format": "crabc-x86-64-owned-dynamic-sysroot-v1", "mode": "pie", "binding": "now",
                "runtime_imports": [], "application_runpath": "/app/lib:/usr/lib", "application_rpath": None,
                "application_search_kind": "runpath", "application_hash_style": "sysv",
                "output_path": str(output), "output_sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
                "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
                "application_dsos": {"libbench.so": dso_hash}, "owned_runtime_inputs": [],
                "input_receipts": [{"path": str(dso), "sha256": dso_hash}],
                "resolved_linker": {"path": "/usr/bin/ld.lld", "sha256": "a" * 64},
                "link_command": ["/usr/bin/ld.lld", str(dso)], "link_trace": [f"trace: {dso}"], "campaign_complete": False,
            }
            receipt.write_text(__import__("json").dumps(record), encoding="utf-8")
            search = type("Search", (), {"schema": 2, "kind": "runpath", "path": "/app/lib:/usr/lib", "hash_style": "sysv"})()
            contract = type("Contract", (), {"validate": staticmethod(lambda *args, **kwargs: search)})()
            with patch.object(evidence, "_receipt_contract", return_value=contract):
                evidence.validate_dynamic_direct_receipt(
                    checkout=ROOT, product=product, receipt_path=receipt, output=output, dynamic_raw=dynamic,
                    expected_direct=[dso], expected_mode="pie", expected_search_path="/app/lib:/usr/lib",
                )
                self.assertEqual(__import__("json").loads(receipt.read_text(encoding="utf-8"))["link_trace"], record["link_trace"])
                record["application_dsos"] = {"libbench.so": "b" * 64}
                receipt.write_text(__import__("json").dumps(record), encoding="utf-8")
                with self.assertRaisesRegex(evidence.EvidenceError, "DSO roster"):
                    evidence.validate_dynamic_direct_receipt(
                        checkout=ROOT, product=product, receipt_path=receipt, output=output, dynamic_raw=dynamic,
                        expected_direct=[dso], expected_mode="pie", expected_search_path="/app/lib:/usr/lib",
                    )

    def test_graph_receipt_counts_mold_direct_trace_and_preserves_raw_archive_trace(self) -> None:
        with tempfile.TemporaryDirectory(dir=WORK_ROOT) as temporary:
            directory = Path(temporary)
            product = directory / "product"
            library = product / "usr/lib"
            library.mkdir(parents=True)
            manifest = product / "share/crabc/manifest.json"
            manifest.parent.mkdir(parents=True)
            manifest.write_text("{}\n", encoding="utf-8")
            output = directory / "workload"
            output.write_bytes(b"elf-output")
            direct = directory / "libbench-root.so"
            direct.write_bytes(b"direct dso")
            transitive = directory / "libbench-leaf.so"
            transitive.write_bytes(b"transitive dso")
            archive = library / "libcrabc-builtins.a"
            archive.write_bytes(b"owned archive")
            dynamic = directory / "dynamic.raw"
            dynamic.write_text(
                " 0x0000000000000001 (NEEDED)             Shared library: [libbench-root.so]\n"
                " 0x0000000000000001 (NEEDED)             Shared library: [libc.so]\n"
                " 0x000000000000001d (RUNPATH)            Library runpath: [/app/lib:/usr/lib]\n"
                " 0x0000000000000004 (HASH)               0x0\n", encoding="utf-8",
            )
            direct_hash = hashlib.sha256(direct.read_bytes()).hexdigest()
            transitive_hash = hashlib.sha256(transitive.read_bytes()).hexdigest()
            dependencies = {
                "libbench-root.so": ["libbench-leaf.so", "libc.so"],
                "libbench-leaf.so": ["libc.so"],
            }
            closure = (
                SimpleNamespace(name="libbench-root.so", path=str(direct), sha256=direct_hash,
                                role="direct", needed=tuple(dependencies["libbench-root.so"])),
                SimpleNamespace(name="libbench-leaf.so", path=str(transitive), sha256=transitive_hash,
                                role="transitive", needed=tuple(dependencies["libbench-leaf.so"])),
            )
            search = SimpleNamespace(
                schema=3, kind="runpath", path="/app/lib:/usr/lib", hash_style="sysv",
                application_dso_closure=closure,
            )
            contract = type("Contract", (), {"validate": staticmethod(lambda *args, **kwargs: search)})()
            raw_trace = [f"trace: {direct}", f"trace: {archive}(builtins.o)"]
            receipt = directory / "workload.crabc-link.json"
            record = {
                "schema": 3, "format": "crabc-x86-64-owned-dynamic-sysroot-v1", "mode": "pie", "binding": "now",
                "runtime_imports": [], "application_runpath": "/app/lib:/usr/lib", "application_rpath": None,
                "application_search_kind": "runpath", "application_hash_style": "sysv",
                "output_path": str(output), "output_sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
                "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
                "application_dsos": {"libbench-root.so": direct_hash, "libbench-leaf.so": transitive_hash},
                "application_dso_roles": {"libbench-root.so": "direct", "libbench-leaf.so": "transitive"},
                "application_dso_needed": dependencies, "owned_runtime_inputs": [],
                "input_receipts": [
                    {"role": "direct-application-dso", "name": "libbench-root.so", "path": str(direct), "sha256": direct_hash},
                    {"role": "transitive-application-dso", "name": "libbench-leaf.so", "path": str(transitive), "sha256": transitive_hash},
                    {"role": "linker-input", "path": str(archive), "sha256": hashlib.sha256(archive.read_bytes()).hexdigest()},
                ],
                "resolved_linker": {"path": "/usr/bin/ld.mold", "sha256": "a" * 64},
                "link_command": ["/usr/bin/ld.mold", str(direct), str(archive)],
                "link_trace": raw_trace, "campaign_complete": False,
            }
            receipt.write_text(json.dumps(record), encoding="utf-8")
            with patch.object(evidence, "_receipt_contract", return_value=contract):
                result = evidence.validate_dynamic_graph_receipt(
                    checkout=ROOT, product=product, receipt_path=receipt, output=output, dynamic_raw=dynamic,
                    expected_direct=["libbench-root.so"], expected_needed=dependencies,
                    expected_search_path="/app/lib:/usr/lib",
                )
            self.assertEqual(result["direct_dsos"], ["libbench-root.so"])
            self.assertEqual(json.loads(receipt.read_text(encoding="utf-8"))["link_trace"], raw_trace)


class ImageToolManifestTests(unittest.TestCase):
    def test_retained_manifest_must_bind_the_selected_external_hashes(self) -> None:
        with tempfile.TemporaryDirectory(dir=WORK_ROOT) as temporary:
            directory = Path(temporary)
            raw = directory / "image-tools.manifest"
            hashes = {
                evidence.FIXED_MUSL_COMPILER: "a" * 64,
                evidence.FIXED_READELF: "b" * 64,
                evidence.FIXED_STRACE: "c" * 64,
                evidence.FIXED_MUSL_LOADER: "d" * 64,
                evidence.FIXED_MUSL_LIBC: "e" * 64,
            }
            raw.write_text(
                f"format={evidence.IMAGE_TOOL_MANIFEST_FORMAT}\n"
                + "".join(f"{path} {digest}\n" for path, digest in hashes.items()), encoding="ascii",
            )
            record = {
                "raw": identity(raw), "format": evidence.IMAGE_TOOL_MANIFEST_FORMAT, "tools": hashes,
            }
            tools = {
                "musl_compiler": {"sha256": hashes[evidence.FIXED_MUSL_COMPILER]},
                "readelf": {"sha256": hashes[evidence.FIXED_READELF]},
                "strace": {"sha256": hashes[evidence.FIXED_STRACE]},
                "musl_loader": {"sha256": hashes[evidence.FIXED_MUSL_LOADER]},
                "musl_libc": {"sha256": hashes[evidence.FIXED_MUSL_LIBC]},
            }
            evidence._verify_image_tool_manifest(ROOT, record, index=1, tools=tools)
            forged = copy.deepcopy(record)
            forged["tools"][evidence.FIXED_STRACE] = "f" * 64
            with self.assertRaisesRegex(evidence.EvidenceError, "manifest record"):
                evidence._verify_image_tool_manifest(ROOT, forged, index=1, tools=tools)


class CpuDiagnosticReplayTests(unittest.TestCase):
    def test_raw_cpu_model_and_frequency_telemetry_replay_independently(self) -> None:
        """Frequency drift stays diagnostic, while replay still needs raw bytes."""

        with tempfile.TemporaryDirectory(dir=WORK_ROOT) as temporary:
            raw = Path(temporary) / "cpuinfo.raw"
            raw.write_bytes(
                b"processor\t: 0\n"
                b"model name\t: Example x86 CPU\n"
                b"cpu MHz\t\t: 3200.000\n"
                b"bogomips\t: 6400.00\n"
            )
            record = {"raw": identity(raw), **evidence.cpuinfo_diagnostics(raw.read_bytes())}
            self.assertEqual(
                evidence._verify_cpuinfo_diagnostic(ROOT, record, "before"),
                {"model_names": ["Example x86 CPU"], "cpu_mhz": ["3200.000"], "bogomips": ["6400.00"]},
            )
            forged = copy.deepcopy(record)
            forged["cpu_mhz"] = ["800.000"]
            with self.assertRaisesRegex(evidence.EvidenceError, "differs from raw"):
                evidence._verify_cpuinfo_diagnostic(ROOT, forged, "before")

    def test_stable_cpu_identity_replays_both_raw_captures(self) -> None:
        """Volatile frequency drift is allowed; a changed CPU identity is not."""

        with tempfile.TemporaryDirectory(dir=WORK_ROOT) as temporary:
            directory = Path(temporary)
            before = directory / "cpuinfo.before"
            after = directory / "cpuinfo.after"
            before.write_bytes(
                b"processor\t: 0\n"
                b"model name\t: Example x86 CPU\n"
                b"cpu MHz\t\t: 3200.000\n"
                b"bogomips\t: 6400.00\n"
            )
            after.write_bytes(
                b"processor\t: 0\n"
                b"model name\t: Example x86 CPU\n"
                b"cpu MHz\t\t: 800.000\n"
                b"bogomips\t: 1600.00\n"
            )
            diagnostics = {
                "before": {"raw": identity(before), **evidence.cpuinfo_diagnostics(before.read_bytes())},
                "after": {"raw": identity(after), **evidence.cpuinfo_diagnostics(after.read_bytes())},
            }
            host = {"cpuinfo_sha256": evidence.cpuinfo_identity_sha256(before.read_bytes()),
                    "benchmark_cpu": 0, "allowed_affinity_before_pin": [0]}
            evidence._verify_stable_cpuinfo_identity(ROOT, host, diagnostics, index=1)
            after.write_bytes(after.read_bytes().replace(b"Example x86 CPU", b"Other x86 CPU"))
            diagnostics["after"] = {"raw": identity(after), **evidence.cpuinfo_diagnostics(after.read_bytes())}
            with self.assertRaisesRegex(evidence.EvidenceError, "stable CPU identity"):
                evidence._verify_stable_cpuinfo_identity(ROOT, host, diagnostics, index=1)


def _row_workload(*, cpu_upper: float, marked: tuple[int, int], whole: tuple[int, int]) -> dict[str, object]:
    """Build one already-replayed timed row from raw-shaped call totals."""

    def diagnostic(calls: int) -> dict[str, object]:
        return {"calls": {"getpid": {"calls": calls, "errors": 0}} if calls else {}}

    gate = evidence.scorecard_syscall_gate(
        {"marked_region": diagnostic(marked[0]), "whole_process": diagnostic(whole[0])},
        {"marked_region": diagnostic(marked[1]), "whole_process": diagnostic(whole[1])},
        operations=10,
    )
    summary = {
        key: {"min": 1, "median": 2, "p95": 3, "max": 4}
        for key in (
            "elapsed_wall_ns", "resources.user_cpu_ns", "resources.system_cpu_ns", "resources.max_rss_kib",
            "resources.minor_faults", "resources.major_faults", "resources.voluntary_context_switches",
            "resources.involuntary_context_switches",
        )
    }
    return {
        "musl": {"summary": summary},
        "crabc": {"summary": summary},
        "comparison": {
            "cpu": {
                "median_ratio": cpu_upper - 0.01, "one_sided_95_upper": cpu_upper,
                "resamples": evidence.CPU_RESAMPLES, "seed": 1,
                "release_bound": 1.00, "target_bound": 0.90,
                "release_gate": "pass" if cpu_upper <= 1.00 else "fail",
            },
            "syscall_gate": gate,
        },
    }


def _row_observer(*, pss: tuple[int, int], peak: tuple[int, int]) -> dict[str, object]:
    return {"comparison": {
        "status": "ok",
        "pss_max_kib": evidence._memory_metric(*pss),
        "memory_peak_after_exit_bytes": evidence._memory_metric(*peak),
    }}


PASSING_ROW = {"cpu_upper": 0.85, "marked": (10, 10), "whole": (20, 20)}
PASSING_MEMORY = {"pss": (1000, 800), "peak": (1 << 20, 900_000)}


class ScorecardDerivationTests(unittest.TestCase):
    def test_attempt_row_requires_cpu_and_both_syscall_scopes(self) -> None:
        row = evidence.row_scorecard(_row_workload(**PASSING_ROW), _row_observer(**PASSING_MEMORY))
        self.assertEqual(row["gate"], "pass")
        self.assertEqual(row["syscalls"]["whole_process"], {"reference": 20, "candidate": 20, "gate": "pass"})

        failing = {
            "cpu": (_row_workload(**{**PASSING_ROW, "cpu_upper": 1.02}), _row_observer(**PASSING_MEMORY)),
            "marked syscalls": (_row_workload(**{**PASSING_ROW, "marked": (0, 1)}), _row_observer(**PASSING_MEMORY)),
            "whole-process syscalls above R": (_row_workload(**{**PASSING_ROW, "whole": (20, 41)}), _row_observer(**PASSING_MEMORY)),
            # No native classification owner exists, so an in-bound difference
            # is still an explicit unresolved failure.
            "unclassified whole-process difference": (
                _row_workload(**{**PASSING_ROW, "whole": (20, 30)}), _row_observer(**PASSING_MEMORY),
            ),
        }
        for label, (workload, observer) in failing.items():
            with self.subTest(label):
                self.assertEqual(evidence.row_scorecard(workload, observer)["gate"], "fail")

    def test_collector_memory_upper_bounds_gate_pss_and_peak_with_target_only_reported(self) -> None:
        def collector_row(pss: tuple[int, int], peak: tuple[int, int]) -> dict[str, object]:
            return evidence.row_scorecard(
                _row_workload(**PASSING_ROW),
                _row_observer(pss=pss, peak=peak),
            )

        def collect(pss: tuple[tuple[int, int], ...], peak: tuple[tuple[int, int], ...]) -> dict[str, object]:
            attempts = [
                {"getpid": collector_row(pss[index], peak[index])}
                for index in range(evidence.COLLECTOR_ATTEMPTS)
            ]
            return evidence.collector_scorecard(attempts)

        passing_pss = ((100, 95),) * evidence.COLLECTOR_ATTEMPTS
        passing_peak = ((1000, 950),) * evidence.COLLECTOR_ATTEMPTS
        passed = collect(passing_pss, passing_peak)["rows"]["getpid"]
        self.assertEqual(passed["gate"], "pass")
        for metric_name in ("pss_kib", "memory_peak_bytes"):
            metric = passed["memory"][metric_name]
            self.assertEqual(metric["median_ratio"], 0.95)
            self.assertEqual(metric["one_sided_95_upper"], 0.95)
            self.assertEqual(metric["resamples"], evidence.CPU_RESAMPLES)
            self.assertEqual(metric["release_bound"], 1.00)
            self.assertEqual(metric["target_bound"], 0.90)
            self.assertEqual(metric["release_gate"], "pass")

        rejected_pss = collect(((100, 102),) * evidence.COLLECTOR_ATTEMPTS, passing_peak)
        self.assertEqual(rejected_pss["rows"]["getpid"]["memory"]["pss_kib"]["release_gate"], "fail")
        self.assertEqual(rejected_pss["failing_rows"], ["getpid"])
        rejected_peak = collect(passing_pss, ((1000, 1020),) * evidence.COLLECTOR_ATTEMPTS)
        self.assertEqual(rejected_peak["rows"]["getpid"]["memory"]["memory_peak_bytes"]["release_gate"], "fail")
        self.assertEqual(rejected_peak["failing_rows"], ["getpid"])

        noisy_pss = collect(((100, 95), (100, 95), (100, 102)), passing_peak)
        pss_bounds = noisy_pss["rows"]["getpid"]["memory"]["pss_kib"]
        self.assertEqual(pss_bounds["median_ratio"], 0.95)
        self.assertEqual(pss_bounds["one_sided_95_upper"], 1.02)
        self.assertEqual(pss_bounds["release_gate"], "fail")
        noisy_peak = collect(passing_pss, ((1000, 950), (1000, 950), (1000, 1020)))
        peak_bounds = noisy_peak["rows"]["getpid"]["memory"]["memory_peak_bytes"]
        self.assertEqual(peak_bounds["median_ratio"], 0.95)
        self.assertEqual(peak_bounds["one_sided_95_upper"], 1.02)
        self.assertEqual(peak_bounds["release_gate"], "fail")

    def test_collector_memory_bootstrap_refuses_zero_and_replays_fixed_seeds(self) -> None:
        workload = _row_workload(**PASSING_ROW)
        pss_and_peak = ((100, 95),) * evidence.COLLECTOR_ATTEMPTS
        attempts = [
            {"getpid": evidence.row_scorecard(workload, _row_observer(pss=pair, peak=pair))}
            for pair in pss_and_peak
        ]
        first = evidence.collector_scorecard(attempts)
        second = evidence.collector_scorecard(attempts)
        self.assertEqual(first, second)

        zero_reference = [dict(attempt) for attempt in attempts]
        zero_reference[1] = {"getpid": evidence.row_scorecard(
            workload, _row_observer(pss=(0, 0), peak=(100, 95)),
        )}
        rejected = evidence.collector_scorecard(zero_reference)
        self.assertEqual(rejected["rows"]["getpid"]["memory"]["pss_kib"]["release_gate"], "reference-zero")
        self.assertEqual(rejected["rows"]["getpid"]["gate"], "fail")
        zero_peak = [
            {"getpid": evidence.row_scorecard(
                workload,
                _row_observer(pss=(100, 95), peak=(0, 0) if index == 1 else (100, 95)),
            )}
            for index in range(evidence.COLLECTOR_ATTEMPTS)
        ]
        rejected_peak = evidence.collector_scorecard(zero_peak)
        self.assertEqual(
            rejected_peak["rows"]["getpid"]["memory"]["memory_peak_bytes"]["release_gate"],
            "reference-zero",
        )

    def test_collector_memory_bootstrap_refuses_nonpositive_candidate_samples(self) -> None:
        workload = _row_workload(**PASSING_ROW)
        attempts = [
            {"getpid": evidence.row_scorecard(
                workload,
                _row_observer(pss=(100, 95), peak=(1000, 950)),
            )}
            for _ in range(evidence.COLLECTOR_ATTEMPTS - 1)
        ]
        attempts.append({"getpid": evidence.row_scorecard(
            workload,
            _row_observer(pss=(100, 0), peak=(1000, 950)),
        )})
        with self.assertRaisesRegex(evidence.EvidenceError, "candidate pss_kib samples must be positive"):
            evidence.collector_scorecard(attempts)

    def test_cpu_gate_allows_regression_to_one_but_reports_the_point_nine_target(self) -> None:
        row = evidence.row_scorecard(
            _row_workload(**{**PASSING_ROW, "cpu_upper": 0.95}),
            _row_observer(**PASSING_MEMORY),
        )
        self.assertEqual(row["gate"], "pass")
        self.assertEqual(row["cpu"]["release_bound"], 1.00)
        self.assertEqual(row["cpu"]["target_bound"], 0.90)

        rejected = evidence.row_scorecard(
            _row_workload(**{**PASSING_ROW, "cpu_upper": 1.02}),
            _row_observer(**PASSING_MEMORY),
        )
        self.assertEqual(rejected["cpu"]["gate"], "fail")

    def test_one_failed_attempt_fails_the_row_without_compensation(self) -> None:
        passing = evidence.row_scorecard(_row_workload(**PASSING_ROW), _row_observer(**PASSING_MEMORY))
        failed = evidence.row_scorecard(
            _row_workload(**{**PASSING_ROW, "cpu_upper": 1.2}), _row_observer(**PASSING_MEMORY),
        )
        scorecard = evidence.collector_scorecard([
            {"startup": passing, "getpid": passing},
            {"startup": passing, "getpid": failed},
            {"startup": passing, "getpid": passing},
        ])
        self.assertEqual(scorecard["failing_rows"], ["getpid"])
        self.assertEqual(scorecard["passing_rows"], 1)
        self.assertEqual([item["gate"] for item in scorecard["rows"]["getpid"]["attempts"]], ["pass", "fail", "pass"])
        with self.assertRaisesRegex(evidence.EvidenceError, "ordered workload roster"):
            evidence.collector_scorecard([{"startup": passing}, {"getpid": passing}, {"startup": passing}])

    def test_release_blockers_name_every_unmet_condition(self) -> None:
        canonical = list(evidence.canonical_workload_invocations(ROOT))
        available = {"status": "available", "owner": evidence.CORRECTNESS_OWNER, "unmet": []}
        validated = {"status": "validated-product-prerequisite"}
        quiet = {"status": "uncontended", "evidence": {"attempts": []}}
        self.assertEqual(evidence.release_blockers(
            admission=available, dynamic_product=validated, budget=evidence.FULL_BUDGET, attempts=3,
            workloads=canonical, canonical_workloads=canonical, failing_rows=[], uncontended_host=quiet,
        ), [])
        blockers = evidence.release_blockers(
            admission={"status": "unavailable", "owner": evidence.CORRECTNESS_OWNER, "unmet": ["a: planned"]},
            dynamic_product={"status": "unavailable"}, budget=evidence.SMOKE_BUDGET, attempts=1,
            workloads=canonical[1:], canonical_workloads=canonical, failing_rows=["getpid"],
            uncontended_host={"status": "contended", "evidence": {}},
        )
        self.assertEqual(len(blockers), 7)
        self.assertIn("contended", blockers[6])
        self.assertIn("a: planned", blockers[0])
        self.assertIn("owned-dynamic-qualification", blockers[1])
        self.assertIn("implementation-smoke", blockers[2])
        self.assertIn("1 attempt(s)", blockers[3])
        self.assertIn(canonical[0], blockers[4])
        self.assertIn("getpid", blockers[5])


class HostLoadTests(unittest.TestCase):
    def test_host_load_policy_fails_closed_on_load_or_runnable_tasks(self) -> None:
        stat = b"cpu  1 2\ncpu0 1 2\ncpu1 1 2\nprocs_running %d\n"
        quiet = evidence.host_load_facts(b"1.00 0.5 0.2 1/300 99\n", stat % 2)
        self.assertEqual((quiet["load_average"], quiet["procs_running"], quiet["online_cpus"]), ([1.0, 0.5, 0.2], 2, 2))
        self.assertTrue(quiet["uncontended"])
        self.assertFalse(evidence.host_load_facts(b"1.01 0.5 0.2 1/300 99\n", stat % 1)["uncontended"])
        self.assertFalse(evidence.host_load_facts(b"0.10 0.5 0.2 3/300 99\n", stat % 3)["uncontended"])
        with self.assertRaisesRegex(evidence.EvidenceError, "procs_running"):
            evidence.host_load_facts(b"0.10 0.5 0.2 1/300 99\n", b"cpu0 1 2\n")
        self.assertEqual(evidence.uncontended_host_record([])["status"], "contended")


class CorrectnessAdmissionTests(unittest.TestCase):
    def test_missing_current_source_receipt_names_every_correctness_gate(self) -> None:
        manifest = evidence._x86_module(ROOT, "generate_qualification_manifest")
        with tempfile.TemporaryDirectory(dir=WORK_ROOT) as temporary, \
                patch.object(manifest, "host_receipt_directory", return_value=Path(temporary).resolve() / "no-receipts"):
            admission = evidence.correctness_admission(ROOT)
        chain = manifest.CHAIN
        predecessors = chain[:-1]
        self.assertEqual(admission["status"], "unavailable")
        self.assertEqual(admission["owner"], evidence.CORRECTNESS_OWNER)
        self.assertEqual([item.split(":")[0] for item in admission["unmet"]], list(predecessors))
        self.assertIsNone(admission["receipt"])
        self.assertIsNone(admission["source"])
        self.assertEqual(admission["qualified_gates"], [])

    def test_host_uses_tracked_pinned_receipt_reader_and_parses_only_its_json(self) -> None:
        expected = {"outcome": "passed", "qualified_gates": ["compat.abi-differential"]}
        process = Mock()
        process.pid = 2741
        process.returncode = 0
        process.communicate.return_value = (json.dumps(expected, separators=(",", ":")).encode(), b"")
        receipt_path = WORK_ROOT / "qualification-receipts/receipt.json"
        with patch.dict(os.environ, {"BASH_ENV": "/untrusted/shell-startup"}), patch.object(
            evidence.subprocess, "Popen", return_value=process
        ) as spawn:
            self.assertEqual(evidence._run_pinned_receipt_validator(ROOT, receipt_path), expected)
        command, = spawn.call_args.args
        self.assertEqual(command, [
            str(ROOT / "scripts/dev-x86_64.sh"), "qualification-manifest",
            "--validate-receipt", str(receipt_path), "--json",
        ])
        self.assertEqual(spawn.call_args.kwargs["cwd"], ROOT)
        self.assertEqual(spawn.call_args.kwargs["stdin"], subprocess.DEVNULL)
        self.assertEqual(spawn.call_args.kwargs["stdout"], subprocess.PIPE)
        self.assertEqual(spawn.call_args.kwargs["stderr"], subprocess.PIPE)
        self.assertTrue(spawn.call_args.kwargs["start_new_session"])
        self.assertNotIn("BASH_ENV", spawn.call_args.kwargs["env"])
        process.communicate.assert_called_once_with(timeout=120)

    def test_host_rejects_a_nonzero_pinned_receipt_validation(self) -> None:
        process = Mock()
        process.pid = 2742
        process.returncode = 1
        process.communicate.return_value = (b"", b"inputs drifted")
        with patch.object(evidence.subprocess, "Popen", return_value=process):
            with self.assertRaisesRegex(evidence.EvidenceError, "pinned qualification receipt reader refused"):
                evidence._run_pinned_receipt_validator(ROOT, WORK_ROOT / "receipt.json")

    def test_verified_receipt_loader_rejects_symlinked_components(self) -> None:
        for component in ("file", "directory"):
            with self.subTest(component=component), tempfile.TemporaryDirectory(dir=WORK_ROOT) as temporary:
                checkout = Path(temporary)
                outside = checkout / "outside"
                outside.mkdir()
                (outside / "receipt.json").write_text('{"outcome":"passed"}', encoding="utf-8")
                if component == "file":
                    receipt_root = checkout / ".work/x86_64/qualification-receipts"
                    receipt_root.mkdir(parents=True, exist_ok=True)
                    receipt_path = receipt_root / "receipt.json"
                    receipt_path.symlink_to(outside / "receipt.json")
                else:
                    (checkout / ".work").symlink_to(outside, target_is_directory=True)
                    receipt_path = checkout / ".work/x86_64/qualification-receipts/receipt.json"
                with self.assertRaisesRegex(
                    evidence.EvidenceError,
                    "not a regular file|non-directory|no-follow|safely read",
                ):
                    evidence._read_physical_receipt(checkout, receipt_path)

    def test_host_timeout_stops_dispatcher_and_docker_client_group(self) -> None:
        process = Mock()
        process.pid = 2743
        process.returncode = None
        process.communicate.side_effect = [
            subprocess.TimeoutExpired("qualification-manifest", timeout=120),
            subprocess.TimeoutExpired("qualification-manifest", timeout=5),
            (b"", b""),
        ]
        with patch.object(evidence.subprocess, "Popen", return_value=process), patch.object(
            evidence.os, "killpg"
        ) as kill_group:
            with self.assertRaisesRegex(evidence.EvidenceError, "validation timed out"):
                evidence._run_pinned_receipt_validator(ROOT, WORK_ROOT / "receipt.json")
        self.assertEqual(
            [call.args for call in kill_group.call_args_list],
            [(2743, signal.SIGTERM), (2743, signal.SIGKILL)],
        )

    def test_host_cancellation_stops_dispatcher_and_docker_client_group(self) -> None:
        process = Mock()
        process.pid = 2744
        process.communicate.side_effect = [KeyboardInterrupt(), (b"", b"")]
        with patch.object(evidence.subprocess, "Popen", return_value=process), patch.object(
            evidence.os, "killpg"
        ) as kill_group:
            with self.assertRaises(KeyboardInterrupt):
                evidence._run_pinned_receipt_validator(ROOT, WORK_ROOT / "receipt.json")
        kill_group.assert_called_once_with(2744, signal.SIGTERM)

    def test_host_spawn_return_cancellation_stops_and_reaps_reader_group(self) -> None:
        process = Mock()
        process.pid = 2745
        process.communicate.return_value = (b"", b"")
        previous = signal.getsignal(signal.SIGINT)

        def spawn(*args: object, **kwargs: object) -> Mock:
            # The child already exists, but its handle has not reached the owner.
            signal.raise_signal(signal.SIGINT)
            return process

        with patch.object(evidence.subprocess, "Popen", side_effect=spawn), patch.object(
            evidence.os, "killpg"
        ) as kill_group:
            with self.assertRaises(KeyboardInterrupt):
                evidence._run_pinned_receipt_validator(ROOT, WORK_ROOT / "receipt.json")
        kill_group.assert_called_once_with(2745, signal.SIGTERM)
        process.communicate.assert_called_once_with(timeout=5)
        self.assertIs(signal.getsignal(signal.SIGINT), previous)

    def test_host_spawn_failure_restores_interrupt_handler_without_group_cleanup(self) -> None:
        previous = signal.getsignal(signal.SIGINT)
        failure = OSError("reader could not spawn")
        with patch.object(evidence.subprocess, "Popen", side_effect=failure), patch.object(
            evidence.os, "killpg"
        ) as kill_group:
            with self.assertRaises(OSError) as caught:
                evidence._run_pinned_receipt_validator(ROOT, WORK_ROOT / "receipt.json")
        self.assertIs(caught.exception, failure)
        kill_group.assert_not_called()
        self.assertIs(signal.getsignal(signal.SIGINT), previous)

    def test_host_spawn_return_interrupt_reaps_a_real_child(self) -> None:
        real_spawn = subprocess.Popen
        children: list[subprocess.Popen[bytes]] = []

        def spawn(*args: object, **kwargs: object) -> subprocess.Popen[bytes]:
            child = real_spawn(
                [sys.executable, "-B", "-c", "import signal; signal.pause()"],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True,
            )
            children.append(child)
            signal.raise_signal(signal.SIGINT)
            return child

        try:
            with patch.object(evidence.subprocess, "Popen", side_effect=spawn):
                with self.assertRaises(KeyboardInterrupt):
                    evidence._run_pinned_receipt_validator(ROOT, WORK_ROOT / "receipt.json")
            self.assertEqual(len(children), 1)
            self.assertEqual(children[0].returncode, -signal.SIGTERM)
            self.assertTrue(children[0].stdout.closed)
            self.assertTrue(children[0].stderr.closed)
        finally:
            for child in children:
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                child.communicate()

    def test_host_spawn_cancellation_preserves_primary_error_when_cleanup_fails(self) -> None:
        process = Mock()
        process.pid = 2746

        def spawn(*args: object, **kwargs: object) -> Mock:
            signal.raise_signal(signal.SIGINT)
            return process

        with patch.object(evidence.subprocess, "Popen", side_effect=spawn), patch.object(
            evidence.os, "killpg", side_effect=OSError("group cleanup failed")
        ):
            with self.assertRaises(KeyboardInterrupt) as caught:
                evidence._run_pinned_receipt_validator(ROOT, WORK_ROOT / "receipt.json")
        self.assertTrue(any("group cleanup failed" in note for note in caught.exception.__notes__))

    def test_host_repeated_interrupt_finishes_cleanup_and_preserves_primary_error(self) -> None:
        child_code = (
            "import signal\n"
            # Blocked, so a SIGTERM that comes before the wait isn't lost.
            "signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})\n"
            "print('ready', flush=True)\n"
            "signal.sigwait({signal.SIGTERM})\n"
            "print('term', flush=True)\n"
            "while True: signal.pause()\n"
        )
        for primary in (KeyboardInterrupt(), OSError("reader failed"),
                        subprocess.TimeoutExpired("qualification-manifest", timeout=120)):
            with self.subTest(primary=type(primary).__name__):
                child = subprocess.Popen(
                    [sys.executable, "-B", "-c", child_code],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    start_new_session=True,
                )
                communicate = child.communicate
                previous = signal.getsignal(signal.SIGINT)
                calls = 0

                def interrupted_communication(*args: object, **kwargs: object) -> tuple[bytes, bytes]:
                    nonlocal calls
                    calls += 1
                    if calls == 1:
                        raise primary
                    if calls == 2:
                        self.assertTrue(select.select([child.stdout], [], [], 5)[0])
                        self.assertEqual(child.stdout.readline(), b"term\n")
                        self.assertIsNone(child.poll())
                        signal.raise_signal(signal.SIGINT)
                        # Exercise escalation without waiting out the grace period.
                        raise subprocess.TimeoutExpired("qualification-manifest", timeout=5)
                    signal.raise_signal(signal.SIGINT)
                    result = communicate(*args, **kwargs)
                    signal.raise_signal(signal.SIGINT)
                    return result

                try:
                    self.assertTrue(select.select([child.stdout], [], [], 5)[0])
                    self.assertEqual(child.stdout.readline(), b"ready\n")
                    with patch.object(evidence.subprocess, "Popen", return_value=child), patch.object(
                        child, "communicate", side_effect=interrupted_communication
                    ):
                        with self.assertRaises(BaseException) as caught:
                            evidence._run_pinned_receipt_validator(ROOT, WORK_ROOT / "receipt.json")
                    self.assertEqual(child.returncode, -signal.SIGKILL)
                    if isinstance(primary, subprocess.TimeoutExpired):
                        self.assertIsInstance(caught.exception, evidence.EvidenceError)
                        self.assertIs(caught.exception.__cause__, primary)
                    else:
                        self.assertIs(caught.exception, primary)
                    self.assertTrue(child.stdout.closed)
                    self.assertTrue(child.stderr.closed)
                    self.assertIs(signal.getsignal(signal.SIGINT), previous)
                finally:
                    if child.poll() is None:
                        os.killpg(child.pid, signal.SIGKILL)
                    communicate()

    def test_host_cleanup_interrupt_cannot_replace_primary_error_or_cleanup_note(self) -> None:
        primary = OSError("reader failed")
        process = Mock()
        process.pid = 2747
        process.communicate.side_effect = primary
        previous = signal.getsignal(signal.SIGINT)

        def cleanup_failure(*args: object) -> None:
            signal.raise_signal(signal.SIGINT)
            raise OSError("group cleanup failed")

        with patch.object(evidence.subprocess, "Popen", return_value=process), patch.object(
            evidence.os, "killpg", side_effect=cleanup_failure
        ):
            with self.assertRaises(OSError) as caught:
                evidence._run_pinned_receipt_validator(ROOT, WORK_ROOT / "receipt.json")
        self.assertIs(caught.exception, primary)
        self.assertTrue(any("group cleanup failed" in note for note in primary.__notes__))
        self.assertIs(signal.getsignal(signal.SIGINT), previous)

    def test_manifest_declarations_cannot_claim_execution_admission(self) -> None:
        owner = evidence._x86_module(ROOT, "generate_qualification_manifest")
        contract = owner.load_contract()
        completed = copy.deepcopy(contract)
        completed["incomplete_gates"] = []
        with patch.object(owner, "load_contract", return_value=completed):
            admission = evidence.correctness_admission(ROOT)
        self.assertEqual(admission["status"], "unavailable")
        self.assertEqual(admission["qualified_gates"], [])


class CollectorCompositionTests(unittest.TestCase):
    def test_collector_replays_attempt_host_identity_scorecard_and_release(self) -> None:
        """Each retained attempt must bind its raw host identity before release replay."""

        with tempfile.TemporaryDirectory(dir=WORK_ROOT) as temporary:
            directory = Path(temporary)
            source_revision = "a" * 40
            source_digest = "b" * 64
            driver = directory / "product" / "crabc-cc-dynamic"
            driver.parent.mkdir()
            driver.write_bytes(b"candidate driver fixture\n")
            product = {"manifest": {"sha256": "c" * 64}, "driver": identity(driver)}
            dynamic = {"status": "unavailable", "reason": "no validated owned-dynamic-qualification receipt was supplied"}
            admission = evidence.correctness_admission(ROOT)

            def recorded(path: Path) -> str:
                return "/workspace/" + path.relative_to(ROOT).as_posix()

            requests: list[dict[str, object]] = []
            for index in range(1, evidence.COLLECTOR_ATTEMPTS + 1):
                work = directory / f"attempt-{index}"
                work.mkdir()
                report = work / "report.json"
                requests.append({
                    "index": index, "work_dir": recorded(work), "report": recorded(report),
                    "predecessor_report": None if index == 1 else requests[index - 2]["report"],
                })
            roster = {
                "schema": evidence.ROSTER_SCHEMA, "kind": evidence.ROSTER_KIND, "status": "planned",
                "source_mount": evidence.SOURCE_MOUNT, "source_revision": source_revision,
                "source_sha256": source_digest, "product": product,
                "dynamic_product_qualification": dynamic, "correctness_admission": admission,
                "budget": evidence.SMOKE_BUDGET, "attempts": requests,
            }
            roster_path = directory / "attempt-roster.json"
            roster_path.write_text(json.dumps(roster), encoding="utf-8")
            attempt_paths: list[Path] = []
            image_id = "sha256:" + "d" * 64
            cache = directory / "sysfs" / "cpu0" / "cache" / "index0"
            cache.mkdir(parents=True)
            for name, value in {
                "level": "1\n", "coherency_line_size": "64\n", "type": "Data\n",
                "size": "32K\n", "shared_cpu_list": "0-1\n",
            }.items():
                (cache / name).write_text(value, encoding="ascii")
            contract = evidence._performance_contract(str(ROOT.resolve()))
            def cache_topology_for(raw: Path, source: Path) -> dict[str, object]:
                topology = contract.benchmark_cpu_cache_topology(0, source)
                retained = raw / "raw" / "host" / "cache-sysfs"
                retained.mkdir(parents=True, exist_ok=True)
                source_cache = source / "cpu0" / "cache"
                files: dict[str, object] = {}
                if source_cache.is_dir():
                    shutil.copytree(source_cache, retained / "cpu0" / "cache")
                    for path in sorted((retained / "cpu0" / "cache").rglob("*")):
                        if path.is_file():
                            files[path.relative_to(retained / "cpu0" / "cache").as_posix()] = identity(path)
                topology["raw_sysfs"] = {
                    "root": recorded(retained), "available": source_cache.is_dir(), "files": files,
                }
                return topology
            def governor_for(raw: Path, selected: str | None,
                             available: str | None) -> dict[str, object]:
                retained = raw / "raw" / "host" / "governor-sysfs"
                if retained.exists():
                    shutil.rmtree(retained)
                retained.mkdir(parents=True)
                files: dict[str, object] = {}
                for name, value in (
                    ("scaling_governor", selected),
                    ("scaling_available_governors", available),
                ):
                    if value is not None:
                        path = retained / "cpu0" / "cpufreq" / name
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_text(value + "\n", encoding="utf-8")
                        files[name] = identity(path)
                return {
                    "scaling_governor": selected,
                    "scaling_available_governors": available,
                    "raw_sysfs": {"root": recorded(retained), "files": files},
                }
            external_paths = {
                "musl_compiler": evidence.FIXED_MUSL_COMPILER,
                "readelf": evidence.FIXED_READELF,
                "strace": evidence.FIXED_STRACE,
                "musl_loader": evidence.FIXED_MUSL_LOADER,
                "musl_libc": evidence.FIXED_MUSL_LIBC,
            }

            def attempt_tools(index: int) -> dict[str, object]:
                raw = directory / f"attempt-{index}"
                cache_topology = cache_topology_for(raw, directory / "sysfs")
                governor = governor_for(raw, "performance", "performance")
                cpuinfo = raw / "cpuinfo.raw"
                cpuinfo.write_bytes(b"processor: 0\nmodel name: Example CPU\n\n"
                                    b"processor: 1\nmodel name: Example CPU\n")
                diagnostic = {"raw": identity(cpuinfo), **evidence.cpuinfo_diagnostics(cpuinfo.read_bytes())}
                hashes = {path: format(offset + 1, "x") * 64
                          for offset, path in enumerate(external_paths.values())}
                manifest = raw / "image-tools.manifest"
                manifest.write_text(
                    f"format={evidence.IMAGE_TOOL_MANIFEST_FORMAT}\n"
                    + "".join(f"{path} {digest}\n" for path, digest in hashes.items()), encoding="ascii")
                snapshot = {
                    "candidate_driver": product["driver"],
                    **{name: {"path": path, "sha256": hashes[path], "mode": 0o755, "bytes": 1}
                       for name, path in external_paths.items()},
                    "image_tool_manifest": {
                        "raw": identity(manifest), "format": evidence.IMAGE_TOOL_MANIFEST_FORMAT,
                        "tools": hashes,
                    },
                    "host": {
                        "system": "Linux", "machine": "x86_64", "kernel_release": "5.10.0-test",
                        "cpuinfo_sha256": evidence.cpuinfo_identity_sha256(cpuinfo.read_bytes()),
                        "benchmark_cpu": 0, "allowed_affinity_before_pin": [0, 1], "peer_cpu": 1,
                        "affinity": [0], "cache_topology": cache_topology,
                        "governor": governor,
                        "environment": {"CRABC_PERF_CONTAINER_POLICY": evidence.PERFORMANCE_CONTAINER_POLICY},
                        "docker_image_id": image_id,
                    },
                }
                return {
                    "before": snapshot, "after": copy.deepcopy(snapshot),
                    "host_cpuinfo_diagnostics": {"before": diagnostic, "after": copy.deepcopy(diagnostic)},
                    "compile_policy": {
                        "flags": list(evidence.FIXED_COMPILE_FLAGS), "pie": "installed driver --dynamic-pie",
                        "pic": "installed driver --dynamic-shared-object", "headers": "installed product usr/include",
                    },
                    "link_policy": {
                        "binding": "now", "hash_style": "sysv", "runpath": evidence.APP_RUNPATH,
                        "candidate": "installed bin/crabc-cc-dynamic", "reference": evidence.FIXED_MUSL_COMPILER,
                    },
                }

            def host_load(index: int, when: str, load: str) -> dict[str, object]:
                raw = directory / f"attempt-{index}" / f"load-{when}"
                raw.mkdir()
                (raw / "loadavg.raw").write_bytes(f"{load} 0.20 0.10 1/180 4242\n".encode())
                (raw / "stat.raw").write_bytes(b"cpu  1 2 3\ncpu0 1 2 3\ncpu1 1 2 3\nprocs_running 1\n")
                return {"loadavg": identity(raw / "loadavg.raw"), "stat": identity(raw / "stat.raw"),
                        "facts": evidence.host_load_facts((raw / "loadavg.raw").read_bytes(), (raw / "stat.raw").read_bytes())}

            for index, request in enumerate(requests, start=1):
                attempt_path = directory / f"attempt-{index}" / "report.json"
                prior = None if index == 1 else identity(attempt_paths[index - 2])
                attempt = {
                    "schema": evidence.SCHEMA, "kind": evidence.KIND, "status": evidence.SMOKE_BUDGET,
                    "source_mount": evidence.SOURCE_MOUNT,
                    "attempt": {
                        "index": index, "docker_image_id": image_id, "invocation_nonce": f"nonce-{index:012d}",
                        "clean_revision": True, "source_revision": source_revision,
                        "roster": {"status": "bound", "plan": identity(roster_path), "request": request, "predecessor": prior},
                    },
                    "source": {}, "product": {"before": product, "after": copy.deepcopy(product)},
                    "tools": attempt_tools(index), "build": {}, "execution": {},
                    # The second attempt ends on a busy host: the collection
                    # must record it as contended and block release.
                    "host_load": {"before": host_load(index, "before", "0.05"),
                                  "after": host_load(index, "after", "3.50" if index == 2 else "0.05")},
                    "measurement": {"attempt-marker": index},
                    "release": {"qualified": False, "reason": evidence.RELEASE_QUALIFICATION_REASON},
                }
                attempt_path.write_text(json.dumps(attempt), encoding="utf-8")
                attempt_paths.append(attempt_path)
            collector = {
                "attempt_roster": identity(roster_path), "dynamic_product_qualification": dynamic,
                "correctness_admission": admission, "budget": evidence.SMOKE_BUDGET,
                "attempt_count": evidence.COLLECTOR_ATTEMPTS,
                "source": {"anything": {}}, "source_revision": source_revision,
                "source_sha256": source_digest, "product": product,
            }
            report = {
                "schema": evidence.SCHEMA, "kind": evidence.KIND, "status": evidence.SMOKE_BUDGET,
                "source_mount": evidence.SOURCE_MOUNT, "collector": collector,
                "attempts": [{"index": index, "report": identity(path)} for index, path in enumerate(attempt_paths, start=1)],
                "uncontended_host": {}, "scorecard": {}, "release": {},
            }
            broken_roster = copy.deepcopy(roster)
            broken_roster["attempts"][1]["predecessor_report"] = None
            roster_path.write_text(json.dumps(broken_roster), encoding="utf-8")
            with self.assertRaisesRegex(evidence.EvidenceError, "predecessor"):
                evidence._verify_collector_roster(ROOT, roster_path, collector)
            roster_path.write_text(json.dumps(roster), encoding="utf-8")
            passing = evidence.row_scorecard(_row_workload(**PASSING_ROW), _row_observer(**PASSING_MEMORY))
            failing = evidence.row_scorecard(
                _row_workload(**{**PASSING_ROW, "whole": (11, 81)}), _row_observer(**PASSING_MEMORY),
            )
            replayed: list[tuple[int, str, str]] = []

            def measurement_replay(_checkout: Path, attempt: dict[str, object], _workloads: object, *, full: bool, budget: str) -> list[str]:
                self.assertTrue(full)
                replayed.append((attempt["measurement"]["attempt-marker"], budget, attempt["attempt"]["roster"]["request"]["work_dir"]))
                return []

            def scorecards(measurement: dict[str, object]) -> dict[str, object]:
                return {"startup": copy.deepcopy(passing),
                        "getpid": copy.deepcopy(failing if measurement["attempt-marker"] == 2 else passing)}

            with patch.object(evidence, "verify_dynamic_product_identity", return_value=directory / "product"), \
                 patch.object(evidence, "verify_file_seal"), \
                 patch.object(evidence, "_verify_attempt_source"), \
                 patch.object(evidence, "_verify_attempt_build"), \
                 patch.object(evidence, "_verify_attempt_execution"), \
                 patch.object(evidence, "validate_measurement_attempt", side_effect=measurement_replay), \
                 patch.object(evidence, "attempt_scorecard", side_effect=scorecards):
                scorecard, release, host = evidence.replay_collection(ROOT, report)
                self.assertEqual(host["status"], "contended")
                self.assertEqual([item["after"]["uncontended"] for item in host["evidence"]["attempts"]],
                                 [True, False, True])
                self.assertTrue(any("measuring host was contended" in item for item in release["blockers"]))
                self.assertEqual([entry[:2] for entry in replayed],
                                 [(1, evidence.SMOKE_BUDGET), (2, evidence.SMOKE_BUDGET), (3, evidence.SMOKE_BUDGET)])
                self.assertEqual([entry[2] for entry in replayed], [request["work_dir"] for request in requests])
                self.assertEqual(scorecard["budget"], evidence.SMOKE_BUDGET)
                self.assertEqual(scorecard["failing_rows"], ["getpid"])
                self.assertFalse(release["qualified"])
                self.assertIn(
                    "2 of 2 rows lack passing matched-LLVM instruction evidence: startup, getpid",
                    release["blockers"],
                )
                with patch.object(evidence, "replay_attempt_startup_instructions", side_effect=lambda _root, _attempt, _work, index, *, row_name: {
                    "status": "pass", "reference_label": "matched-llvm-23",
                    "instructions": {"ratio_insn": 1.0 + index / 100},
                } if row_name == "startup" else None):
                    measured, measured_release, _host = evidence.replay_collection(ROOT, report)
                self.assertEqual(measured["rows"]["startup"]["instructions"]["ratio_insn"], 1.03)
                self.assertIn("1 of 2 rows lack passing matched-LLVM instruction evidence: getpid",
                              measured_release["blockers"])
                def measured_attempt(_root: Path, _attempt: object, _work: str, index: int, *, row_name: str) -> object:
                    if row_name != "startup":
                        return None
                    loop_ratio = 1.12 if index == 2 else 1.0
                    return {"status": "pass", "reference_label": "matched-llvm-23", "instructions": {"ratio_insn": 1.0},
                            "loops": {"getpid": {"status": "fail" if index == 2 else "pass",
                                                  "reference_label": "matched-llvm-23", "instructions": {"ratio_insn": loop_ratio}}}}
                with patch.object(evidence, "replay_attempt_startup_instructions", side_effect=measured_attempt):
                    measured, measured_release, _host = evidence.replay_collection(ROOT, report)
                self.assertEqual(measured["rows"]["getpid"]["instructions"]["ratio_insn"], 1.12)
                self.assertEqual(measured["rows"]["getpid"]["status"], "fail")
                self.assertIn("1 of 2 rows lack passing matched-LLVM instruction evidence: getpid",
                              measured_release["blockers"])
                self.assertTrue(any("implementation-smoke" in item for item in release["blockers"]))
                self.assertTrue(any(item.startswith("correctness admission") for item in release["blockers"]))

                report_path = directory / "collector.json"
                report_path.write_text(json.dumps({**report, "uncontended_host": host, "scorecard": scorecard, "release": release}), encoding="utf-8")
                checked = evidence.validate_collector_report(ROOT, report_path)
                self.assertTrue(checked.evidence_valid)
                self.assertFalse(checked.release_qualified)
                self.assertEqual(list(checked.blockers), release["blockers"])

                original_last = json.loads(attempt_paths[-1].read_text(encoding="utf-8"))
                forged_cache = directory / "forged-sysfs" / "cpu0" / "cache" / "index0"
                forged_cache.mkdir(parents=True)
                for name, value in {
                    "level": "1\n", "coherency_line_size": "64\n", "type": "Data\n",
                    "size": "512K\n", "shared_cpu_list": "0-1\n",
                }.items():
                    (forged_cache / name).write_text(value, encoding="ascii")
                forged_topology = contract.benchmark_cpu_cache_topology(0, directory / "forged-sysfs")
                forged_cache_report = copy.deepcopy(original_last)
                forged_cache_report["tools"]["before"]["host"]["cache_topology"].update(forged_topology)
                forged_cache_report["tools"]["after"] = copy.deepcopy(forged_cache_report["tools"]["before"])
                attempt_paths[-1].write_text(json.dumps(forged_cache_report), encoding="utf-8")
                forged_cache_collector = {
                    **report, "uncontended_host": host, "scorecard": scorecard, "release": release,
                    "attempts": [*report["attempts"][:-1], {"index": 3, "report": identity(attempt_paths[-1])}],
                }
                report_path.write_text(json.dumps(forged_cache_collector), encoding="utf-8")
                with self.assertRaisesRegex(evidence.EvidenceError, "cache topology differs from retained sysfs"):
                    evidence.validate_collector_report(ROOT, report_path)

                conflicting_work_root = copy.deepcopy(original_last)
                conflicting_work_root["tools"]["before"]["host"]["environment"]["CRABC_WORK_DIR"] = (
                    requests[0]["work_dir"])
                conflicting_work_root["tools"]["after"] = copy.deepcopy(conflicting_work_root["tools"]["before"])
                attempt_paths[-1].write_text(json.dumps(conflicting_work_root), encoding="utf-8")
                work_root_rehashed = {**report, "uncontended_host": host, "scorecard": scorecard, "release": release,
                                      "attempts": [*report["attempts"][:-1],
                                                   {"index": 3, "report": identity(attempt_paths[-1])}]}
                report_path.write_text(json.dumps(work_root_rehashed), encoding="utf-8")
                with self.assertRaisesRegex(evidence.EvidenceError, "environment work root differs"):
                    evidence.validate_collector_report(ROOT, report_path)
                matching_work_root = copy.deepcopy(original_last)
                matching_work_root["tools"]["before"]["host"]["environment"]["CRABC_WORK_DIR"] = (
                    f"{evidence.SOURCE_MOUNT}/.work/x86_64")
                matching_work_root["tools"]["after"] = copy.deepcopy(matching_work_root["tools"]["before"])
                attempt_paths[-1].write_text(json.dumps(matching_work_root), encoding="utf-8")
                work_root_rehashed["attempts"][-1]["report"] = identity(attempt_paths[-1])
                report_path.write_text(json.dumps(work_root_rehashed), encoding="utf-8")
                self.assertTrue(evidence.validate_collector_report(ROOT, report_path).evidence_valid)

                inconsistent_environment = copy.deepcopy(original_last)
                inconsistent_environment["tools"]["before"]["host"]["environment"]["CRABC_PERF_DOCKER_IMAGE_ID"] = (
                    "sha256:" + "f" * 64)
                inconsistent_environment["tools"]["after"] = copy.deepcopy(
                    inconsistent_environment["tools"]["before"])
                attempt_paths[-1].write_text(json.dumps(inconsistent_environment), encoding="utf-8")
                image_rehashed = {**report, "uncontended_host": host, "scorecard": scorecard, "release": release,
                                  "attempts": [*report["attempts"][:-1],
                                               {"index": 3, "report": identity(attempt_paths[-1])}]}
                report_path.write_text(json.dumps(image_rehashed), encoding="utf-8")
                with self.assertRaisesRegex(evidence.EvidenceError, "environment image ID differs"):
                    evidence.validate_collector_report(ROOT, report_path)
                for name, value, expected in (
                    ("CRABC_PERF_DOCKER_IMAGE_ID", image_id, None),
                    ("UNRECORDED_IMAGE_SETTING", "present", "environment record differs"),
                    ("PATH", 7, "environment record differs"),
                ):
                    with self.subTest(environment=name):
                        altered = copy.deepcopy(original_last)
                        altered["tools"]["before"]["host"]["environment"][name] = value
                        altered["tools"]["after"] = copy.deepcopy(altered["tools"]["before"])
                        attempt_paths[-1].write_text(json.dumps(altered), encoding="utf-8")
                        image_rehashed["attempts"][-1]["report"] = identity(attempt_paths[-1])
                        report_path.write_text(json.dumps(image_rehashed), encoding="utf-8")
                        if expected is None:
                            self.assertTrue(evidence.validate_collector_report(ROOT, report_path).evidence_valid)
                        else:
                            with self.assertRaisesRegex(evidence.EvidenceError, expected):
                                evidence.validate_collector_report(ROOT, report_path)

                contradictory_governor = copy.deepcopy(original_last)
                contradictory_governor["tools"]["before"]["host"]["governor"]["scaling_governor"] = "powersave"
                contradictory_governor["tools"]["after"] = copy.deepcopy(contradictory_governor["tools"]["before"])
                attempt_paths[-1].write_text(json.dumps(contradictory_governor), encoding="utf-8")
                governor_rehashed = {**report, "uncontended_host": host, "scorecard": scorecard, "release": release,
                                     "attempts": [*report["attempts"][:-1],
                                                  {"index": 3, "report": identity(attempt_paths[-1])}]}
                report_path.write_text(json.dumps(governor_rehashed), encoding="utf-8")
                with self.assertRaisesRegex(evidence.EvidenceError, "governor is absent from available governors"):
                    evidence.validate_collector_report(ROOT, report_path)
                forged_governor = copy.deepcopy(original_last)
                forged_governor["tools"]["before"]["host"]["governor"].update({
                    "scaling_governor": "powersave",
                    "scaling_available_governors": "performance powersave",
                })
                forged_governor["tools"]["after"] = copy.deepcopy(forged_governor["tools"]["before"])
                attempt_paths[-1].write_text(json.dumps(forged_governor), encoding="utf-8")
                governor_rehashed["attempts"][-1]["report"] = identity(attempt_paths[-1])
                report_path.write_text(json.dumps(governor_rehashed), encoding="utf-8")
                with self.assertRaisesRegex(evidence.EvidenceError, "governor differs from retained sysfs"):
                    evidence.validate_collector_report(ROOT, report_path)
                for selected, available in ((None, None), ("performance", None), (None, "performance powersave")):
                    with self.subTest(governor=(selected, available)):
                        unavailable = copy.deepcopy(original_last)
                        unavailable["tools"]["before"]["host"]["governor"] = governor_for(
                            directory / "attempt-3", selected, available)
                        unavailable["tools"]["after"] = copy.deepcopy(unavailable["tools"]["before"])
                        attempt_paths[-1].write_text(json.dumps(unavailable), encoding="utf-8")
                        governor_rehashed["attempts"][-1]["report"] = identity(attempt_paths[-1])
                        report_path.write_text(json.dumps(governor_rehashed), encoding="utf-8")
                        self.assertTrue(evidence.validate_collector_report(ROOT, report_path).evidence_valid)
                governor_for(directory / "attempt-3", "performance", "performance")
                malformed = copy.deepcopy(original_last)
                malformed["tools"]["before"]["host"]["governor"]["scaling_governor"] = True
                malformed["tools"]["after"] = copy.deepcopy(malformed["tools"]["before"])
                attempt_paths[-1].write_text(json.dumps(malformed), encoding="utf-8")
                governor_rehashed["attempts"][-1]["report"] = identity(attempt_paths[-1])
                report_path.write_text(json.dumps(governor_rehashed), encoding="utf-8")
                with self.assertRaisesRegex(evidence.EvidenceError, "governor observation differs from sysfs text"):
                    evidence.validate_collector_report(ROOT, report_path)

                for change, expected in (("cpu", "cache topology CPU differs"),
                                         ("shared", "cache shared CPU list differs"),
                                         ("classification", "cache size classifications differ")):
                    with self.subTest(change=change):
                        altered = copy.deepcopy(original_last)
                        topology = altered["tools"]["before"]["host"]["cache_topology"]
                        if change == "cpu":
                            topology["cpu"] = 1
                        elif change == "shared":
                            topology["caches"][0]["shared_cpu_list"] = "1"
                        else:
                            topology["scalar_matrix_size_classes"]["64"]["classification"] = (
                                "exceeds-largest-reported-data-cache")
                        altered["tools"]["after"] = copy.deepcopy(altered["tools"]["before"])
                        attempt_paths[-1].write_text(json.dumps(altered), encoding="utf-8")
                        rehashed = {**report, "uncontended_host": host, "scorecard": scorecard, "release": release,
                                    "attempts": [*report["attempts"][:-1],
                                                 {"index": 3, "report": identity(attempt_paths[-1])}]}
                        report_path.write_text(json.dumps(rehashed), encoding="utf-8")
                        with self.assertRaisesRegex(evidence.EvidenceError, expected):
                            evidence.validate_collector_report(ROOT, report_path)
                unsupported = copy.deepcopy(original_last)
                retained_cache = directory / "attempt-3" / "raw" / "host" / "cache-sysfs"
                shutil.rmtree(retained_cache)
                unsupported["tools"]["before"]["host"]["cache_topology"] = cache_topology_for(
                    directory / "attempt-3", directory / "missing-sysfs")
                unsupported["tools"]["before"]["host"]["cache_topology"]["reason"] = (
                    "cache sysfs is unavailable: /sys/devices/system/cpu/cpu0/cache")
                unsupported["tools"]["after"] = copy.deepcopy(unsupported["tools"]["before"])
                attempt_paths[-1].write_text(json.dumps(unsupported), encoding="utf-8")
                rehashed["attempts"][-1]["report"] = identity(attempt_paths[-1])
                report_path.write_text(json.dumps(rehashed), encoding="utf-8")
                self.assertTrue(evidence.validate_collector_report(ROOT, report_path).evidence_valid)
                shutil.copytree(cache.parent, retained_cache / "cpu0" / "cache")
                attempt_paths[-1].write_text(json.dumps(original_last), encoding="utf-8")

                instruction = copy.deepcopy(original_last)
                raw_type = retained_cache / "cpu0" / "cache" / "index0" / "type"
                raw_type.write_text("Instruction\n", encoding="ascii")
                topology = instruction["tools"]["before"]["host"]["cache_topology"]
                topology.clear()
                topology.update({
                    "status": "unsupported", "reason": "no data or unified cache entries",
                    "raw_sysfs": {
                        **original_last["tools"]["before"]["host"]["cache_topology"]["raw_sysfs"],
                        "files": {
                            **original_last["tools"]["before"]["host"]["cache_topology"]["raw_sysfs"]["files"],
                            "index0/type": identity(raw_type),
                        },
                    },
                })
                instruction["tools"]["after"] = copy.deepcopy(instruction["tools"]["before"])
                attempt_paths[-1].write_text(json.dumps(instruction), encoding="utf-8")
                rehashed["attempts"][-1]["report"] = identity(attempt_paths[-1])
                report_path.write_text(json.dumps(rehashed), encoding="utf-8")
                self.assertTrue(evidence.validate_collector_report(ROOT, report_path).evidence_valid)
                raw_type.write_text("Data\n", encoding="ascii")
                attempt_paths[-1].write_text(json.dumps(original_last), encoding="utf-8")

                forged_release = {**report, "uncontended_host": host, "scorecard": scorecard, "release": {"qualified": True, "blockers": []}}
                report_path.write_text(json.dumps(forged_release), encoding="utf-8")
                with self.assertRaisesRegex(evidence.EvidenceError, "release decision"):
                    evidence.validate_collector_report(ROOT, report_path)
                forged_scorecard = copy.deepcopy(scorecard)
                forged_scorecard["failing_rows"] = []
                report_path.write_text(json.dumps({**report, "uncontended_host": host, "scorecard": forged_scorecard, "release": release}), encoding="utf-8")
                with self.assertRaisesRegex(evidence.EvidenceError, "scorecard does not derive"):
                    evidence.validate_collector_report(ROOT, report_path)
                forged_memory = copy.deepcopy(scorecard)
                forged_memory["rows"]["startup"]["memory"]["pss_kib"]["one_sided_95_upper"] = 0.0
                report_path.write_text(json.dumps({**report, "uncontended_host": host, "scorecard": forged_memory, "release": release}), encoding="utf-8")
                with self.assertRaisesRegex(evidence.EvidenceError, "scorecard does not derive"):
                    evidence.validate_collector_report(ROOT, report_path)
                quiet_claim = {**report, "uncontended_host": {**host, "status": "uncontended"},
                               "scorecard": scorecard, "release": release}
                report_path.write_text(json.dumps(quiet_claim), encoding="utf-8")
                with self.assertRaisesRegex(evidence.EvidenceError, "uncontended_host does not derive"):
                    evidence.validate_collector_report(ROOT, report_path)
                full_label = copy.deepcopy(report)
                full_label["status"] = "complete-evidence"
                with self.assertRaisesRegex(evidence.EvidenceError, "budget"):
                    evidence.replay_collection(ROOT, full_label)
                self_admitted = copy.deepcopy(report)
                self_admitted["collector"]["correctness_admission"] = {
                    "status": "available", "owner": evidence.CORRECTNESS_OWNER, "unmet": [],
                }
                with self.assertRaisesRegex(evidence.EvidenceError, "ordered qualification chain"):
                    evidence.replay_collection(ROOT, self_admitted)

                cpuinfo = directory / "attempt-3" / "cpuinfo.raw"
                cpuinfo.write_bytes(b"processor: 1\nmodel name: Example CPU\n")
                last_attempt = json.loads(attempt_paths[-1].read_text(encoding="utf-8"))
                last_attempt["tools"]["host_cpuinfo_diagnostics"] = {
                    when: {"raw": identity(cpuinfo), **evidence.cpuinfo_diagnostics(cpuinfo.read_bytes())}
                    for when in ("before", "after")
                }
                last_attempt["tools"]["before"]["host"]["cpuinfo_sha256"] = (
                    evidence.cpuinfo_identity_sha256(cpuinfo.read_bytes()))
                last_attempt["tools"]["after"] = copy.deepcopy(last_attempt["tools"]["before"])
                attempt_paths[-1].write_text(json.dumps(last_attempt), encoding="utf-8")
                rehashed = {**report, "uncontended_host": host, "scorecard": scorecard, "release": release,
                            "attempts": [*report["attempts"][:-1],
                                         {"index": 3, "report": identity(attempt_paths[-1])}]}
                report_path.write_text(json.dumps(rehashed), encoding="utf-8")
                with self.assertRaisesRegex(evidence.EvidenceError, "selected CPU is absent from retained cpuinfo"):
                    evidence.validate_collector_report(ROOT, report_path)


class DynamicQualificationReplayTests(unittest.TestCase):
    def test_partial_qualification_receipt_cannot_be_a_product_prerequisite(self) -> None:
        with tempfile.TemporaryDirectory(dir=WORK_ROOT) as temporary:
            directory = Path(temporary)
            receipt_path = directory / "qualification.json"
            receipt_path.write_text("{}\n", encoding="utf-8")
            digest = "a" * 64
            products = {name: "b" * 64 for name in ("installed", "second", "extracted")}
            record = {
                "status": "validated-product-prerequisite", "receipt": identity(receipt_path),
                "source_sha256": digest, "products": products,
            }
            product = {"manifest": {"sha256": "b" * 64}}
            owner = type("Owner", (), {
                "validate_receipt": staticmethod(lambda _path: {
                    "schema": "crabc.x86_64-owned-dynamic-qualification/v1",
                    "status": "qualified-pending-review", "source_sha256": digest, "products": products,
                }),
                "ROOT": ROOT,
                "product_source_digest": staticmethod(lambda _root: digest),
            })()
            with patch.object(evidence, "_x86_module", return_value=owner):
                evidence.verify_dynamic_product_prerequisite(ROOT, record, product, digest)
            partial = type("PartialOwner", (), {
                "validate_receipt": staticmethod(lambda _path: {"status": "partial"}),
                "ROOT": ROOT,
                "product_source_digest": staticmethod(lambda _root: digest),
            })()
            with patch.object(evidence, "_x86_module", return_value=partial):
                with self.assertRaisesRegex(evidence.EvidenceError, "not a validated three-product"):
                    evidence.verify_dynamic_product_prerequisite(ROOT, record, product, digest)


class StagedRuntimeReplayTests(unittest.TestCase):
    @staticmethod
    def _origin(path: str, digest: str, *, mode: int = 0o755, size: int = 7) -> dict[str, object]:
        return {"path": path, "sha256": digest, "mode": mode, "bytes": size}

    def test_staged_application_bytes_must_match_provider_link_output(self) -> None:
        output = self._origin("/workspace/build/workload", "a" * 64)
        links = {"workload": {"musl": {"output": output}}}
        inventory = [{"path": "app/bin/workload", "kind": "file", "mode": 0o755, "sha256": "a" * 64, "bytes": 7}]
        evidence._verify_staged_link_inventory(inventory, links, "musl", index=1, lane="musl")
        swapped = copy.deepcopy(inventory)
        swapped[0]["sha256"] = "b" * 64
        with self.assertRaisesRegex(evidence.EvidenceError, "bytes differ"):
            evidence._verify_staged_link_inventory(swapped, links, "musl", index=1, lane="musl")

    def test_staged_candidate_and_musl_runtime_bytes_have_oracles(self) -> None:
        product_libc = self._origin("/workspace/product/lib/libc.so", "a" * 64)
        candidate_inventory = [
            {"path": "lib/libc.so", "kind": "file", "mode": 0o755, "sha256": "a" * 64, "bytes": 7},
            {"path": "lib/ld-musl-x86_64.so.1", "kind": "symlink", "target": "ld-crabc-x86_64.so.1"},
        ]
        evidence._verify_staged_runtime_inventory(
            candidate_inventory, "crabc", {"payload": {"lib/libc.so": product_libc}}, {}, index=1,
        )
        candidate_swapped = copy.deepcopy(candidate_inventory)
        candidate_swapped[0]["sha256"] = "b" * 64
        with self.assertRaisesRegex(evidence.EvidenceError, "runtime oracle"):
            evidence._verify_staged_runtime_inventory(
                candidate_swapped, "crabc", {"payload": {"lib/libc.so": product_libc}}, {}, index=1,
            )

        loader = self._origin(evidence.FIXED_MUSL_LOADER, "c" * 64)
        libc = self._origin(evidence.FIXED_MUSL_LIBC, "d" * 64)
        musl_inventory = [
            {"path": "lib/ld-musl-x86_64.so.1", "kind": "file", "mode": 0o755, "sha256": "c" * 64, "bytes": 7},
            {"path": "lib/libc.so", "kind": "file", "mode": 0o755, "sha256": "d" * 64, "bytes": 7},
            {"path": "usr/lib/libc.so", "kind": "file", "mode": 0o755, "sha256": "d" * 64, "bytes": 7},
            {"path": "opt/musl-1.2.6/lib/ld-musl-x86_64.so.1", "kind": "symlink", "target": "../../../lib/ld-musl-x86_64.so.1"},
            {"path": "opt/musl-1.2.6/lib/libc.so", "kind": "symlink", "target": "../../../lib/libc.so"},
        ]
        evidence._verify_staged_runtime_inventory(
            musl_inventory, "musl", {}, {"musl_loader": loader, "musl_libc": libc}, index=1,
        )
        missing_interpreter = musl_inventory[:-2]
        with self.assertRaisesRegex(evidence.EvidenceError, "canonical runtime alias"):
            evidence._verify_staged_runtime_inventory(
                missing_interpreter, "musl", {}, {"musl_loader": loader, "musl_libc": libc}, index=1,
            )


class SourceRosterReplayTests(unittest.TestCase):
    def test_full_source_roster_rejects_a_foreign_sealed_c_source(self) -> None:
        with tempfile.TemporaryDirectory(dir=WORK_ROOT) as temporary:
            directory = Path(temporary)
            work = directory / "attempt"
            generated = work / "build/generated"
            generated.mkdir(parents=True)
            before: dict[str, dict[str, object]] = {}
            for name, relative in evidence.FULL_SOURCE_PATHS.items():
                before[f"source:{name}"] = identity(ROOT / relative)
            for header, relative in evidence.FULL_HEADER_PATHS.items():
                before[f"header:{header}"] = identity(ROOT / relative)
            for name in ("symbols_1", "symbols_1024", *(f"graph:{entry}" for entry in evidence.GRAPH_SOURCES)):
                path = generated / f"{name.removeprefix('graph:')}.c"
                path.write_text(evidence.generated_source_contents(name), encoding="utf-8")
                before[f"source:{name}"] = identity(path)
            revision = "a" * 40
            digest = "b" * 64
            work_dir = "/workspace/" + work.relative_to(ROOT).as_posix()
            attempt = {
                "source": {
                    "before": before, "after": copy.deepcopy(before),
                    "source_sha256_before": digest, "source_sha256_after": digest,
                },
                "attempt": {"source_revision": revision},
            }
            evidence._verify_attempt_source(
                ROOT, attempt, index=1, collector_revision=revision, collector_digest=digest, work_dir=work_dir,
            )
            with self.assertRaisesRegex(evidence.EvidenceError, "generated source path"):
                evidence._verify_attempt_source(
                    ROOT, attempt, index=1, collector_revision=revision, collector_digest=digest,
                    work_dir=work_dir + "-elsewhere",
                )
            foreign = directory / "foreign.c"
            foreign.write_text("int foreign(void) { return 0; }\n", encoding="utf-8")
            forged = copy.deepcopy(attempt)
            forged["source"]["before"]["source:workload"] = identity(foreign)
            forged["source"]["after"] = copy.deepcopy(forged["source"]["before"])
            with self.assertRaisesRegex(evidence.EvidenceError, "fixed source path"):
                evidence._verify_attempt_source(
                    ROOT, forged, index=1, collector_revision=revision, collector_digest=digest, work_dir=work_dir,
                )


class SamplePlanReplayTests(unittest.TestCase):
    def _sample(self, stdout: dict[str, object], stderr: dict[str, object], *, index: int | None = None, order: int | None = None, warmup: int | None = None, cpu: int = 100) -> dict[str, object]:
        sample: dict[str, object] = {
            "elapsed_wall_ns": cpu, "status": {"kind": "exit", "code": 0}, "resources": resources(cpu),
            "stdout": stdout, "stderr": stderr, "stdout_matches": True, "stderr_bytes": 0,
            "stdout_sha256": stdout["sha256"], "stderr_sha256": stderr["sha256"],
        }
        if index is not None:
            sample["sample_index"] = index
        if order is not None:
            sample["execution_order"] = order
        if warmup is not None:
            sample["warmup_index"] = warmup
        return sample

    def test_wrong_sample_order_and_bootstrap_claim_reject(self) -> None:
        with tempfile.TemporaryDirectory(dir=WORK_ROOT) as temporary:
            directory = Path(temporary)
            ok = directory / "ok"; ok.write_bytes(b"ok\n")
            empty = directory / "empty"; empty.write_bytes(b"")
            stdout, stderr = identity(ok), identity(empty)
            name = "startup"
            invocation = evidence.canonical_workload_invocations(ROOT)[name]
            contract = evidence._performance_contract(str(ROOT.resolve()))
            seed = 917
            plan = contract.paired_sample_plan(evidence.FULL_SAMPLE_COUNT, seed)
            orders = {(lane, index): order for order, (lane, index) in enumerate(plan)}
            lanes: dict[str, dict[str, object]] = {}
            for lane, cpu in (("musl", 100), ("crabc", 90)):
                samples = [self._sample(stdout, stderr, index=index, order=orders[(lane, index)], cpu=cpu)
                           for index in range(evidence.FULL_SAMPLE_COUNT)]
                warmups = [self._sample(stdout, stderr, warmup=index, cpu=cpu)
                           for index in range(evidence.FULL_WARMUP_COUNT)]
                lanes[lane] = {
                    "status": "ok", "iterations_per_process": invocation["iterations_per_process"],
                    "operations_per_process": invocation["operations_per_process"],
                    "warmup_processes": evidence.FULL_WARMUP_COUNT, "warmups": warmups,
                    "sample_count": evidence.FULL_SAMPLE_COUNT, "samples": samples,
                    "summary": contract.summarize_samples(samples),
                    "syscalls": {"marked_region": {"calls": {}}, "whole_process": {"calls": {}}},
                }
            reference = [200 for _ in range(evidence.FULL_SAMPLE_COUNT)]
            candidate = [180 for _ in range(evidence.FULL_SAMPLE_COUNT)]
            cpu = contract.bootstrap_cpu_ratio(reference, candidate, seed=seed, resamples=evidence.CPU_RESAMPLES)
            comparison = {
                "status": "ok", "seed": seed,
                "sample_plan": [{"lane": lane, "sample_index": index} for lane, index in plan],
                "cpu": {
                    **cpu,
                    **evidence.cpu_gate_fields(cpu["one_sided_95_upper"]),
                },
                "syscall_gate": evidence.scorecard_syscall_gate(
                    {"marked_region": {"calls": {}}, "whole_process": {"calls": {}}},
                    {"marked_region": {"calls": {}}, "whole_process": {"calls": {}}},
                    operations=invocation["operations_per_process"],
                ),
            }
            mapping = {"raw": identity(empty), "paths": []}
            report = {
                "measurement": {
                    "selected_workloads": [name], "samples": evidence.FULL_SAMPLE_COUNT,
                    "warmup": evidence.FULL_WARMUP_COUNT, "seed": seed,
                    "cgroup_setup": {"private_mount_command": ["mount", "-t", "cgroup2", "none", "/workspace/.work/x86_64/cgroup"]},
                    "cgroup_cleanup": {"owned_leaves": []},
                    "memory": {
                        "musl": {"mappings": mapping, "cgroup_memory": {"after_ready_self_test": {}}},
                        "crabc": {"mappings": mapping, "cgroup_memory": {"after_ready_self_test": {}}},
                    },
                    "memory_observers": {},
                    "workloads": {name: {"invocation": invocation, **lanes, "comparison": comparison}},
                },
                "execution": {"roots": {
                    "musl": {"root": "/workspace/.work/x86_64/musl-root", "observed_mappings": mapping},
                    "crabc": {"root": "/workspace/.work/x86_64/crabc-root", "observed_mappings": mapping},
                }},
            }
            with patch.object(evidence, "_verify_cgroup_lifecycle"), \
                 patch.object(evidence, "_verify_diagnostic"), \
                 patch.object(evidence, "_verify_memory_probe"), \
                 patch.object(evidence, "_verify_probe_assignment"):
                self.assertEqual(evidence.validate_measurement_attempt(ROOT, report, [name], full=False), [])
                bad_order = copy.deepcopy(report)
                bad_order["measurement"]["workloads"][name]["crabc"]["samples"][1]["execution_order"] = 0
                self.assertTrue(evidence.validate_measurement_attempt(ROOT, bad_order, [name], full=False))
                bad_bootstrap = copy.deepcopy(report)
                bad_bootstrap["measurement"]["workloads"][name]["comparison"]["cpu"]["one_sided_95_upper"] = 0.01
                self.assertTrue(evidence.validate_measurement_attempt(ROOT, bad_bootstrap, [name], full=False))
                bad_cpu_bound = copy.deepcopy(report)
                bad_cpu_bound["measurement"]["workloads"][name]["comparison"]["cpu"]["release_bound"] = 0.90
                self.assertTrue(evidence.validate_measurement_attempt(ROOT, bad_cpu_bound, [name], full=False))
                bad_operations = copy.deepcopy(report)
                bad_operations["measurement"]["workloads"][name]["crabc"]["operations_per_process"] = 2
                self.assertTrue(evidence.validate_measurement_attempt(ROOT, bad_operations, [name], full=False))
                extra = copy.deepcopy(report)
                extra["measurement"]["workloads"]["cheap-substitute"] = copy.deepcopy(extra["measurement"]["workloads"][name])
                self.assertTrue(evidence.validate_measurement_attempt(ROOT, extra, [name], full=False))


class TimingLauncherArtifactReplayTests(unittest.TestCase):
    def test_timing_launcher_raw_artifacts_cannot_be_reused(self) -> None:
        """One raw launcher result and streams prove only one fresh client."""

        with tempfile.TemporaryDirectory(dir=WORK_ROOT) as temporary:
            directory = Path(temporary)
            invocation_directory = directory / "raw/execution/sample-musl-startup-0"
            invocation_directory.mkdir(parents=True)
            launcher_binary = directory / "launcher"; launcher_binary.write_bytes(b"launcher")
            stdout = invocation_directory / "stdout"; stdout.write_bytes(b"ok\n")
            stderr = invocation_directory / "stderr"; stderr.write_bytes(b"")
            launcher_stdout = invocation_directory / "timing-launcher.stdout"; launcher_stdout.write_bytes(b"")
            launcher_stderr = invocation_directory / "timing-launcher.stderr"; launcher_stderr.write_bytes(b"")
            raw_result = invocation_directory / "timing-launcher-result.json"
            raw_result.write_text(json.dumps({
                "schema": evidence.TIMING_LAUNCHER_SCHEMA, "child_pid": 77, "wait_status": 0,
                "timed_out": False, "elapsed_wall_ns": 11, "resources": resources(1),
            }), encoding="utf-8")
            root_record = "/workspace/.work/x86_64/staged-root"
            invocation = {"binary": "/app/bin/workload", "arguments": ["mode"]}
            sample = {
                "elapsed_wall_ns": 11, "status": {"kind": "exit", "code": 0}, "resources": resources(1),
                "stdout": identity(stdout), "stderr": identity(stderr),
            }
            launcher = {
                "command": [
                    identity(launcher_binary)["path"], root_record, sample["stdout"]["path"],
                    sample["stderr"]["path"], identity(raw_result)["path"], "1000",
                    invocation["binary"], *invocation["arguments"],
                ],
                "status": {"kind": "exit", "code": 0},
                "stdout": identity(launcher_stdout), "stderr": identity(launcher_stderr),
                "result": identity(raw_result),
            }
            seen: set[str] = set()
            evidence._verify_timing_launcher_sample(
                ROOT, sample, launcher, launcher_output=identity(launcher_binary),
                root_record=root_record, invocation=invocation, label="first",
                invocation_directory=invocation_directory, seen_artifacts=seen,
            )
            with self.assertRaisesRegex(evidence.EvidenceError, "reused"):
                evidence._verify_timing_launcher_sample(
                    ROOT, sample, launcher, launcher_output=identity(launcher_binary),
                    root_record=root_record, invocation=invocation, label="second",
                    invocation_directory=invocation_directory, seen_artifacts=seen,
                )


if __name__ == "__main__":
    unittest.main()
