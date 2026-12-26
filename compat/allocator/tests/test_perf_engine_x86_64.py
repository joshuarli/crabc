"""Reader and fixture contracts for the native x86-64 engine performance runner.

These tests exercise the runner's pure manifest, fixture-grammar, statistics,
link-map, and summary logic, plus compiled fixtures with a libc-malloc stub.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import sys
import tempfile
import os
import struct
import unittest
from pathlib import Path
from unittest.mock import patch

TEST_ENVIRONMENT = "linux-x86_64"


MODULE = Path(__file__).resolve().parents[1] / "perf_engine_x86_64.py"
SPEC = importlib.util.spec_from_file_location("crabc_allocator_perf_engine_x86_64_test", MODULE)
assert SPEC is not None and SPEC.loader is not None
engine = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = engine
SPEC.loader.exec_module(engine)

C_LINK_MAP = ("Linker script and memory map\n"
              " .text.mi_malloc 0x0000000000401000 0x20 /b/mimalloc-src-alloc.o\n"
              " .rodata.mi_options 0x0000000000402000 0x10 /b/mimalloc-src-options.o\n")
RUST_LINK_MAP = ("Linker script and memory map\n"
                 " .text.engine 0x0000000000401000 0x40 /b/libcrabc_allocator_engine_rust_backend.a(core.o)\n"
                 " .rodata.engine 0x0000000000402000 0x8 /b/libcrabc_allocator_engine_rust_backend.a(core.o)\n")

TEST_EXECUTION = {"execution_mode": "native", "host_architecture": "x86_64", "image_id": "sha256:" + "1" * 64}
TEST_GIT = {"head": "0" * 40, "clean": True, "dirty_paths": []}
TEST_TOOLS = {"rustc": "rustc synthetic", "cargo": "cargo synthetic", "musl-gcc": "gcc synthetic",
              "readelf": "readelf synthetic"}


def test_host(cpus):
    return {"allowed_cpus": list(range(32)), "cpu_model": "synthetic", "kernel_release": "6.1",
            "logical_cpus": 32, "measurement_cpus": list(cpus), "scaling_governors": {"0": "performance"},
            "transparent_hugepage": "always [madvise] never"}


def install_qualification_environment(test, modules):
    """Supply external image/tool/Git/host facts while exercising the actual reader."""
    for module in modules:
        original_tool = module.require_tool
        for name, value in (("git_provenance", lambda: copy.deepcopy(TEST_GIT)),
                            ("tool_versions", lambda: dict(TEST_TOOLS)),
                            ("host_provenance", test_host),
                            ("require_tool", lambda name, original=original_tool:
                             "/usr/bin/musl-gcc" if name == "musl-gcc" else original(name))):
            patcher = patch.object(module, name, value)
            patcher.start()
            test.addCleanup(patcher.stop)
        patcher = patch.object(module.native, "require_native_x86_64", return_value=dict(TEST_EXECUTION))
        patcher.start()
        test.addCleanup(patcher.stop)


def fixture_elf(symbols, *, executable=True, undefined=()):
    """Construct a real x86-64 ELF symbol table without compiling or executing native code."""
    text_offset = 120 if executable else 64
    text_address = 0x400000 + text_offset if executable else 0
    names = b"\0"
    entries = [bytes(24)]
    for symbol in sorted(set(symbols) | set(undefined)):
        offset = len(names)
        names += symbol.encode() + b"\0"
        defined = symbol not in undefined
        entries.append(struct.pack("<IBBHQQ", offset, 0x12, 0, int(defined), text_address if defined else 0, 1))
    section_names = b"\0.text\0.strtab\0.symtab\0.shstrtab\0"
    body = b"\xc3" + names + b"".join(entries) + section_names
    section_offset = (text_offset + len(body) + 7) & ~7
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    header = ident + struct.pack("<HHIQQQIHHHHHH", 2 if executable else 1, 62, 1,
                                text_address, 64 if executable else 0, section_offset, 0, 64,
                                56 if executable else 0, 1 if executable else 0, 64, 5, 4)
    sections = [bytes(64),
                struct.pack("<IIQQQQIIQQ", 1, 1, 6, text_address, text_offset, 1, 0, 0, 1, 0),
                struct.pack("<IIQQQQIIQQ", 7, 3, 0, 0, text_offset + 1, len(names), 0, 0, 1, 0),
                struct.pack("<IIQQQQIIQQ", 15, 2, 0, 0, text_offset + 1 + len(names), 24 * len(entries), 2, 1, 8, 24),
                struct.pack("<IIQQQQIIQQ", 23, 3, 0, 0, text_offset + 1 + len(names) + 24 * len(entries),
                            len(section_names), 0, 0, 1, 0)]
    size = section_offset + 64 * len(sections)
    segment = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, size, size, 4096) if executable else b""
    return header + segment + body + bytes(section_offset - text_offset - len(body)) + b"".join(sections)


TEST_ENGINE_SYMBOLS = frozenset(f"crabc_allocator_engine_{name}" for name in (
    "process_init", "thread_init", "thread_done", "malloc", "calloc", "realloc", "free", "aligned",
    "usable_size", "heap_new", "heap_malloc", "heap_destroy", "subproc_new", "subproc_add_current_thread",
    "subproc_destroy"))
TEST_C_SYMBOLS = frozenset(("mi_malloc", "mi_malloc_aligned", "mi_calloc", "mi_calloc_aligned",
                           "mi_realloc", "mi_free", "mi_usable_size"))
TEST_C_ELF = fixture_elf(TEST_ENGINE_SYMBOLS | TEST_C_SYMBOLS)
TEST_RUST_ELF = fixture_elf(TEST_ENGINE_SYMBOLS)
TEST_RUST_OBJECT = fixture_elf(TEST_ENGINE_SYMBOLS, executable=False)
TEST_FIXTURE_OBJECT = fixture_elf({"main"}, executable=False, undefined=TEST_ENGINE_SYMBOLS)
_member = ("backend.o/".ljust(16) + "0".ljust(12) + "0".ljust(6) + "0".ljust(6)
           + "644".ljust(8) + str(len(TEST_RUST_OBJECT)).ljust(10) + "`\n").encode()
TEST_RUST_ARCHIVE = b"!<arch>\n" + _member + TEST_RUST_OBJECT + (b"\n" if len(TEST_RUST_OBJECT) % 2 else b"")


def proc_snapshot(rss_kib: int, pss_kib: int, *, maps: bool = True) -> dict[str, object]:
    status = (f"VmRSS: {rss_kib} kB\nVmHWM: {rss_kib} kB\nVmSize: {rss_kib * 2} kB\n"
              f"VmPeak: {rss_kib * 2} kB\n")
    rollup = (f"Rss: {rss_kib} kB\nPss: {pss_kib} kB\nPrivate_Clean: 0 kB\n"
              f"Private_Dirty: {pss_kib} kB\n")
    result: dict[str, object] = {"status": engine.parse_status(status),
                                 "smaps_rollup": engine.shared.parse_smaps_rollup(rollup),
                                 "raw": {"status": status, "smaps_rollup": rollup}}
    if maps:
        text = "".join(f"{index * 4096:x}-{(index + 1) * 4096:x} rw-p 00000000 00:00 0\n"
                       for index in range(10))
        result["maps"] = engine.shared.maps_record(text)
        result["raw"]["maps"] = text
    return result


def timed_sample(costs: list[int], cpu_share: float = 1.0, peak_rss_kib: int = 1000,
                 peak_pss_kib: int | None = 900, operations: int = 100) -> dict[str, object]:
    batches = [{"ns": round(cost * operations), "cpu_ns": round(cost * operations * cpu_share), "ops": operations}
               for cost in costs]
    sample: dict[str, object] = {
        "batches": batches,
        "stdout": "".join(f"batch ns={batch['ns']} cpu_ns={batch['cpu_ns']} ops={batch['ops']}\n" for batch in batches)
                  + "ok\n",
        "process": {"status": {"code": 0, "kind": "exit"},
                    "exit_memory": proc_snapshot(peak_rss_kib, peak_pss_kib or 900, maps=False)},
    }
    if peak_pss_kib is not None:
        sample["peak_state"] = proc_snapshot(peak_rss_kib, peak_pss_kib)
    return sample


def architecture_row(manifest: dict, key: str) -> dict:
    name = manifest["architecture_rows"][key]
    return next(row for row in manifest["rows"] if row["name"] == name)


class ManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest = engine.load_manifest()

    def test_architecture_set_selects_the_named_rows_and_no_memory_rows(self) -> None:
        timed, memory = engine.selected_rows(self.manifest, "architecture")
        names = {row["name"] for row in timed}
        self.assertIn(self.manifest["architecture_rows"]["single_thread"], names)
        self.assertIn(self.manifest["architecture_rows"]["four_thread"], names)
        self.assertEqual(memory, [])

    def test_architecture_rows_must_match_their_worker_counts(self) -> None:
        manifest = copy.deepcopy(self.manifest)
        architecture_row(manifest, "four_thread")["params"]["workers"] = 2
        with self.assertRaisesRegex(engine.HarnessError, "4 worker"):
            engine.validate_manifest(manifest)

    def test_architecture_rows_must_measure_one_request_size(self) -> None:
        manifest = copy.deepcopy(self.manifest)
        architecture_row(manifest, "four_thread")["params"]["size"] += 16
        with self.assertRaisesRegex(engine.HarnessError, "one request size"):
            engine.validate_manifest(manifest)

    def test_rejects_an_unknown_workload_or_parameter(self) -> None:
        manifest = copy.deepcopy(self.manifest)
        manifest["rows"][0]["workload"] = "fork_bomb"
        with self.assertRaisesRegex(engine.HarnessError, "unsupported workload"):
            engine.validate_manifest(manifest)
        manifest = copy.deepcopy(self.manifest)
        manifest["rows"][0]["params"]["ready_fd"] = 3
        with self.assertRaisesRegex(engine.HarnessError, "unsupported parameters"):
            engine.validate_manifest(manifest)

    def test_fixture_arguments_scale_batches_and_pin_workers(self) -> None:
        row = {"workload": "local_scaling", "params": {"size": 64, "workers": 2, "batches": 16}}
        self.assertEqual(
            engine.fixture_arguments(row, batch_divisor=4, cpus=[3, 5]),
            ["local_scaling", "batches=4", "size=64", "workers=2", "cpus=3,5"],
        )
        self.assertEqual(engine.expected_batches({"params": {"batches": 2}}, 4), 1)
        self.assertEqual(engine.row_thread_count({"workload": "remote_free", "params": {"workers": 2}}), 4)
        self.assertEqual(engine.row_thread_count({"workload": "alloc_free", "params": {"size": 1}}), 1)


class FixtureGrammarTests(unittest.TestCase):
    def test_accepts_exact_batch_records(self) -> None:
        self.assertEqual(
            engine.parse_timed_output("batch ns=10 cpu_ns=9 ops=2\nbatch ns=12 cpu_ns=12 ops=2\nok\n", expected_batches=2),
            [{"ns": 10, "cpu_ns": 9, "ops": 2}, {"ns": 12, "cpu_ns": 12, "ops": 2}],
        )

    def test_rejects_missing_ok_extra_records_and_wrong_counts(self) -> None:
        with self.assertRaisesRegex(engine.HarnessError, "terminal ok"):
            engine.parse_timed_output("batch ns=10 cpu_ns=10 ops=2\n", expected_batches=1)
        with self.assertRaisesRegex(engine.HarnessError, "unexpected record"):
            engine.parse_timed_output("pointer=0x1234\nok\n", expected_batches=0)
        with self.assertRaisesRegex(engine.HarnessError, "expected 2"):
            engine.parse_timed_output("batch ns=10 cpu_ns=10 ops=2\nok\n", expected_batches=2)
        with self.assertRaisesRegex(engine.HarnessError, "positive"):
            engine.parse_timed_output("batch ns=10 cpu_ns=0 ops=2\nok\n", expected_batches=1)
        with self.assertRaisesRegex(engine.HarnessError, "unexpected record"):
            engine.parse_timed_output("batch ns=10 ops=2\nok\n", expected_batches=1)

    def test_invalid_batch_error_retains_its_original_record(self) -> None:
        for record in ("batch ns=0 cpu_ns=9 ops=2", "batch ns=10 cpu_ns=0 ops=2", "batch ns=10 cpu_ns=9 ops=0"):
            with self.subTest(record=record):
                with self.assertRaisesRegex(engine.HarnessError, "positive") as raised:
                    engine.parse_timed_output(record + "\nok\n", expected_batches=1)
                self.assertIn(record, str(raised.exception))


class StatisticsTests(unittest.TestCase):
    def test_throughput_ratio_is_inverse_cost_with_a_bootstrap_spread(self) -> None:
        c = [timed_sample([10, 10, 11]) for _ in range(5)]
        rust = [timed_sample([40, 40, 44], cpu_share=0.5) for _ in range(5)]
        comparison = engine.throughput_comparison(c, rust, seed=7)
        ratio = comparison["throughput_ratio_rust_over_c"]
        self.assertAlmostEqual(ratio["median"], 0.25)
        self.assertAlmostEqual(comparison["cpu_throughput_ratio_rust_over_c"], 0.5)
        self.assertLessEqual(ratio["bootstrap_5th_percentile"], ratio["median"])
        self.assertGreaterEqual(ratio["bootstrap_95th_percentile"], ratio["median"])

    def test_memory_ratio_is_absent_for_a_zero_reference(self) -> None:
        def sample(value: int) -> dict[str, object]:
            snapshot = {"status": {"vm_hwm_kib": value}, "smaps_rollup": {"pss_kib": value, "rss_kib": value}, "maps": {"mapping_count": value}}
            return {"snapshots": {"live": snapshot, "freed": snapshot}}

        comparison = engine.memory_comparison([sample(100)], [sample(150)], seed=1)
        self.assertAlmostEqual(comparison["peak_rss_kib"]["ratio_rust_over_c"], 1.5)
        self.assertIsNone(engine.memory_comparison([sample(0)], [sample(1)], seed=1)["live_pss_kib"]["ratio_rust_over_c"])


def measured(c_cost: float, rust_cost: float, c_cpu: float | None = None, rust_cpu: float | None = None) -> dict[str, object]:
    c_cpu = c_cost if c_cpu is None else c_cpu
    rust_cpu = rust_cost if rust_cpu is None else rust_cpu
    return {
        "status": "measured",
        "comparison": {
            "median_ns_per_op": {"pinned_c": c_cost, "rust_engine": rust_cost},
            "median_cpu_ns_per_op": {"pinned_c": c_cpu, "rust_engine": rust_cpu},
            "throughput_ratio_rust_over_c": {"median": c_cost / rust_cost},
            "cpu_throughput_ratio_rust_over_c": c_cpu / rust_cpu,
        },
    }


class SummaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest = engine.load_manifest()
        self.names = self.manifest["architecture_rows"]

    def test_architecture_summary_reports_ratios_and_self_scaling_without_a_verdict(self) -> None:
        # Pinned C scales with flat per-call CPU; the Rust lane serializes and
        # pays four times the CPU per call.
        rows = {
            self.names["single_thread"]: measured(10, 40, 10, 40),
            self.names["four_thread"]: measured(2.5, 40, 10, 160),
        }
        summary = engine.architecture_summary(self.manifest, rows)
        self.assertEqual(summary["status"], "measured")
        self.assertAlmostEqual(summary["single_thread_throughput_ratio_rust_over_c"]["median"], 0.25)
        self.assertEqual(summary["four_worker_wall_self_scaling"], {"pinned_c": 4.0, "rust_engine": 1.0})
        self.assertEqual(summary["four_worker_cpu_cost_growth"], {"pinned_c": 1.0, "rust_engine": 4.0})
        self.assertNotIn("verdict", json.dumps(summary))

    def test_unmeasured_architecture_rows_are_reported_as_such(self) -> None:
        rows = {self.names["single_thread"]: measured(10, 20), self.names["four_thread"]: {"status": "unavailable"}}
        self.assertEqual(engine.architecture_summary(self.manifest, rows)["status"], "not-measured")

    def test_matrix_geometric_mean_and_slowest_rows(self) -> None:
        summary = engine.matrix_summary({"a": measured(10, 20), "b": measured(10, 5), "c": {"status": "unavailable"}})
        self.assertAlmostEqual(summary["throughput_ratio_rust_over_c_geometric_mean"], 1.0)
        self.assertEqual(summary["slowest_rows"], ["a", "b"])
        self.assertEqual(summary["measured_rows"], 2)


class MeasurementFailureTests(unittest.TestCase):
    def test_failed_fixture_output_survives_run_cleanup(self) -> None:
        stdout = "batch ns=23585 cpu_ns=0 ops=20480\nok\n"
        stderr = "fixture diagnostic\n"
        outputs: list[str] = []

        def rejected_sample(binary, row, *, scratch, sample_name, **kwargs):
            outputs.append(sample_name)
            (scratch / f"{sample_name}.stdout").write_text(stdout)
            (scratch / f"{sample_name}.stderr").write_text(stderr)
            engine.parse_timed_output(stdout, expected_batches=1)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            reports = root / "reports"
            arguments = engine.parse_arguments(["--set", "architecture", "--label", "retained-failure"])
            with patch.object(engine.shared, "require_native_x86_64", return_value={}), \
                    patch.object(engine.shared, "fetch_archive", return_value=root / "archive"), \
                    patch.object(engine.shared, "safe_extract", return_value=root / "source"), \
                    patch.multiple(
                        engine, REPORT_ROOT=reports, require_tool=lambda name: name,
                        git_provenance=lambda: {}, host_provenance=lambda cpus: {},
                        tool_versions=lambda: {}, input_provenance=lambda *args: {},
                        build_lanes=lambda *args, **kwargs: {
                            "records": {}, "binaries": {lane: root / lane for lane in engine.LANES}},
                        code_size_comparison=lambda records: {},
                        host_record_start=lambda cpus: {"windows": []},
                        contention_window=lambda *args: {}, host_record_finish=lambda evidence: {},
                        uncontended_host_record=lambda evidence: {},
                        qualification_unmet=lambda report: ["fixture row failed"],
                        run_timed_sample=rejected_sample,
                    ):
                with self.assertRaisesRegex(engine.HarnessError, "rows failed:"):
                    engine.run(arguments)
            report = json.loads((reports / "retained-failure.json").read_text())
            self.assertEqual(report["status"], "failed-rows")
            self.assertEqual(len(outputs), len(report["failed_rows"]))
            self.assertGreater(len(outputs), 0)
            retained = reports / "retained-failure.artifacts" / "output"
            for sample_name in outputs:
                self.assertEqual((retained / f"{sample_name}.stdout").read_text(), stdout)
                self.assertEqual((retained / f"{sample_name}.stderr").read_text(), stderr)

    def test_a_failing_fixture_is_recorded_and_later_rows_still_run(self) -> None:
        rows = [
            {"name": "broken", "workload": "alloc_free", "params": {"size": 64, "iterations": 1, "batches": 1}},
            {"name": "unplaceable", "workload": "local_scaling", "params": {"size": 64, "workers": 4096, "batches": 1}},
        ]
        missing = Path("/nonexistent/engine-fixture")
        with tempfile.TemporaryDirectory() as directory:
            results = engine.measure_rows(
                rows, {"pinned_c": missing, "rust_engine": missing}, memory=False,
                mode={"samples": 1, "warmup_processes": 0, "batch_divisor": 1},
                cpu_pool=None, timeout=30.0, scratch=Path(directory), seed=1,
            )
        self.assertEqual(results["broken"]["status"], "failed")
        self.assertIn(results["broken"]["failed_lane"], engine.LANES)
        self.assertIn("fixture exec failure", results["broken"]["reason"])
        self.assertEqual(results["unplaceable"]["status"], "unavailable")


class LinkMapTests(unittest.TestCase):
    def test_attributes_kept_input_sections_by_owner(self) -> None:
        text = "\n".join(
            [
                "Discarded input sections",
                " .text.unused   0x0000000000000000       0x40 /b/mimalloc-src-alloc.o",
                "",
                "Linker script and memory map",
                " .text          0x0000000000401000       0x20 /b/engine-fixture-c.o",
                " .text.mi_malloc",
                "                0x0000000000401020       0x30 /b/mimalloc-src-alloc.o",
                "                0x0000000000401020                mi_malloc",
                " .rodata        0x0000000000402000       0x10 /b/mimalloc-src-options.o",
                " .text          0x0000000000403000      0x100 /usr/lib/libc.a(malloc.o)",
                " .bss           0x0000000000404000        0x8 /b/engine-c-backend.o",
            ]
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "map"
            path.write_text(text, encoding="utf-8")
            totals = engine.link_map_attribution(path, engine.c_lane_owner)
        self.assertEqual(totals["allocator"], {"text": 0x30, "rodata": 0x10, "data": 0x8})
        self.assertEqual(totals["fixture"]["text"], 0x20)
        self.assertEqual(totals["runtime"]["text"], 0x100)

    def test_rust_owner_includes_the_whole_backend_archive(self) -> None:
        self.assertEqual(engine.rust_lane_owner("/b/libcrabc_allocator_engine_rust_backend.a(core-1.o)"), "allocator")
        self.assertEqual(engine.rust_lane_owner("/b/engine-fixture-rust.o"), "fixture")


class CargoMessageTests(unittest.TestCase):
    def test_encoded_flags_cannot_override_the_selected_engine_configuration(self) -> None:
        with patch.dict(os.environ, {"CARGO_ENCODED_RUSTFLAGS": "-Copt-level=0"}):
            with self.assertRaisesRegex(engine.HarnessError, "CARGO_ENCODED_RUSTFLAGS"):
                engine.rust_engine_cargo_command(engine.load_manifest(), engine.ROOT / ".work/target")

    def test_reports_each_library_rlib_once(self) -> None:
        lines = [
            json.dumps({"reason": "compiler-artifact", "target": {"name": "crabc-core"}, "filenames": ["/t/libcrabc_core-1.rlib", "/t/libcrabc_core-1.rmeta"]}),
            json.dumps({"reason": "compiler-artifact", "target": {"name": "crabc_mimalloc"}, "filenames": ["/t/libcrabc_mimalloc.rlib"]}),
            json.dumps({"reason": "build-finished", "success": True}),
            "not json",
        ]
        rlibs = engine.cargo_rlibs("\n".join(lines))
        self.assertEqual(rlibs["crabc_core"], Path("/t/libcrabc_core-1.rlib"))
        self.assertEqual(rlibs["crabc_mimalloc"], Path("/t/libcrabc_mimalloc.rlib"))

    def test_requires_the_engine_rlib(self) -> None:
        with self.assertRaisesRegex(engine.HarnessError, "crabc_mimalloc"):
            engine.cargo_rlibs("")


# ---- qualified full reports ---------------------------------------------------


def idle_window(label: str, cpus: list[int], *, busy_ticks: int = 0, load1: float = 0.0) -> dict[str, object]:
    """A /proc/stat window of 100 ticks per CPU with `busy_ticks` of user time."""

    def stat(after: bool) -> dict[str, object]:
        per_cpu = {str(cpu): [busy_ticks if after else 0, 0, 0, 100 - busy_ticks if after else 0, 0, 0, 0, 0, 0, 0]
                   for cpu in range(32)}
        total = [sum(values[index] for values in per_cpu.values()) for index in range(10)]
        return {"cpus": {"all": total, **per_cpu}, "procs_running": 1}

    return {"label": label, "elapsed_ns": 1_000_000_000, "loadavg": [f"{load1} 0.0 0.0 1/100 7", "0.0 0.0 0.0 1/100 7"],
            "stat_before": stat(False), "stat_after": stat(True), "visible_processes": 2, "active_processes": {}}


def idle_host(cpus: list[int]) -> dict[str, object]:
    frequency = {"cpus": {str(cpu): {"scaling_governor": "performance"} for cpu in cpus}, "boost": "1"}
    cgroup = {"cpu_max": "max 100000", "cpu_stat": {"nr_throttled": 0}}
    return {
        "thresholds": dict(engine.UNCONTENDED_THRESHOLDS), "measurement_cpus": cpus, "clock_ticks_per_second": 100,
        "pid_namespace": "pid:[1]", "frequency_start": frequency, "frequency_end": copy.deepcopy(frequency),
        "cgroup_start": cgroup, "cgroup_end": copy.deepcopy(cgroup),
        "windows": [idle_window("start", cpus), idle_window("row:x", cpus), idle_window("end", cpus)],
    }


def synthetic_report(rust_cost_factor: float = 1.0, peak_hook: bool = True) -> dict[str, object]:
    """A complete --full --set matrix report of the current checkout from synthetic raw samples."""

    manifest = engine.load_manifest()
    mode = manifest["modes"]["full"]
    pin = engine.shared.load_pin()
    cpus = list(range(8))
    report: dict[str, object] = {
        "schema": engine.SCHEMA, "kind": engine.KIND, "label": "synthetic", "mode": "full", "row_set": "matrix",
        "peak_hook": peak_hook, "status": "ok", "failed_rows": [],
        "native_execution_provenance": dict(TEST_EXECUTION),
        "provenance": {
            "git": copy.deepcopy(TEST_GIT),
            "host": test_host(cpus),
            "tools": dict(TEST_TOOLS),
            "inputs": {**engine.sealed_inputs(), "mimalloc": {
                "archive": {"path": "archive", "bytes": 1, "sha256": pin["sha256"]},
                **{key: pin[key] for key in ("version", "tag", "revision")}}},
        },
        "rows": {}, "memory_rows": {},
    }
    fixture_hash = hashlib.sha256(TEST_FIXTURE_OBJECT).hexdigest()
    report["lanes"] = {
        "shared_fixture_object_sha256": fixture_hash,
        "pinned_c": {"executable": {"artifact": {"filename": "engine-fixture-pinned-c", "bytes": len(TEST_C_ELF),
                                                  "sha256": hashlib.sha256(TEST_C_ELF).hexdigest()},
                                    "elf": dict(engine.shared.EXPECTED_ELF), "type": "static-non-pie-exec"},
                     "link_map": {"filename": "engine-fixture-pinned-c.map", "bytes": len(C_LINK_MAP.encode()),
                                  "sha256": hashlib.sha256(C_LINK_MAP.encode()).hexdigest()},
                     "size_attribution_bytes": {"allocator": {"text": 32, "rodata": 16, "data": 0}}},
        "rust_engine": {"executable": {"artifact": {"filename": "engine-fixture-rust-engine", "bytes": len(TEST_RUST_ELF),
                                                     "sha256": hashlib.sha256(TEST_RUST_ELF).hexdigest()},
                                       "elf": dict(engine.shared.EXPECTED_ELF), "type": "static-non-pie-exec"},
                        "link_map": {"filename": "engine-fixture-rust-engine.map", "bytes": len(RUST_LINK_MAP.encode()),
                                     "sha256": hashlib.sha256(RUST_LINK_MAP.encode()).hexdigest()},
                        "size_attribution_bytes": {"allocator": {"text": 64, "rodata": 8, "data": 0}}},
    }
    report["code_size"] = engine.code_size_comparison(report["lanes"])
    timed, memory = engine.selected_rows(manifest, "matrix")
    for index, row in enumerate(timed):
        batches = engine.expected_batches(row, mode["batch_divisor"])
        lanes = {
            lane: [timed_sample([10 * factor + (sample + batch) % 3 for batch in range(batches)],
                                peak_rss_kib=1000 + sample, peak_pss_kib=900 + sample if peak_hook else None,
                                operations=engine.expected_operations(row))
                   for sample in range(mode["samples"])]
            for lane, factor in (("pinned_c", 1), ("rust_engine", rust_cost_factor))
        }
        cpus = list(range(engine.row_thread_count(row)))
        for samples in lanes.values():
            for sample_index, sample in enumerate(samples):
                sample.update(sample_index=sample_index, cpus=cpus,
                              arguments=engine.fixture_arguments(row, batch_divisor=mode["batch_divisor"], cpus=cpus)
                                        + ["ready_fd=3", "control_fd=4"])
        seed = 100 + index
        report["rows"][row["name"]] = {
            "status": "measured", "workload": row["workload"], "params": row["params"], "seed": seed,
            "cpus": cpus, "sample_plan": [{"lane": lane, "sample_index": sample_index}
                                            for lane, sample_index in engine.paired_plan(mode["samples"], seed=seed)],
            "lanes": {lane: {"samples": samples} for lane, samples in lanes.items()},
            "comparison": engine.throughput_comparison(lanes["pinned_c"], lanes["rust_engine"], seed=seed),
        }
    for index, row in enumerate(memory):
        def snapshot(value: int) -> dict[str, object]:
            return proc_snapshot(value, value)

        lanes = {lane: [{"stdout": "ok\n", "process": {"status": {"code": 0, "kind": "exit"}},
                         "snapshots": {"post_init": snapshot(100), "live": snapshot(4000 + sample),
                                       "freed": snapshot(100)}}
                        for sample in range(mode["samples"])] for lane in engine.LANES}
        cpus = list(range(engine.row_thread_count(row)))
        for samples in lanes.values():
            for sample_index, sample in enumerate(samples):
                sample.update(sample_index=sample_index, cpus=cpus,
                              arguments=engine.fixture_arguments(row, batch_divisor=mode["batch_divisor"], cpus=cpus)
                                        + ["ready_fd=3", "control_fd=4"])
        seed = 500 + index
        report["memory_rows"][row["name"]] = {
            "status": "measured", "workload": row["workload"], "params": row["params"], "seed": seed,
            "cpus": cpus, "sample_plan": [{"lane": lane, "sample_index": sample_index}
                                            for lane, sample_index in engine.paired_plan(mode["samples"], seed=seed)],
            "lanes": {lane: {"samples": samples} for lane, samples in lanes.items()},
            "comparison": engine.memory_comparison(lanes["pinned_c"], lanes["rust_engine"], seed=seed),
        }
    report["uncontended_host"] = engine.uncontended_host_record(idle_host(list(range(8))))
    return report


class QualifiedReportTests(unittest.TestCase):
    """The qualified full-report reader over complete synthetic raw reports."""

    def setUp(self) -> None:
        # Fewer bootstrap draws keep the full synthetic matrix fast; the
        # reader recomputes under the same count.
        patcher = patch.object(engine, "BOOTSTRAP_RESAMPLES", 24)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        install_qualification_environment(self, (engine,))
        self.report = synthetic_report()

    def write(self, report: dict[str, object], *, filename="report.json") -> Path:
        path = Path(self.directory.name) / filename
        artifacts = path.with_suffix(".artifacts")
        artifacts.mkdir(exist_ok=True)
        for name, content in (("engine-fixture-c.o", TEST_FIXTURE_OBJECT),
                              ("engine-fixture-rust.o", TEST_FIXTURE_OBJECT),
                              ("engine-fixture-pinned-c", TEST_C_ELF),
                              ("engine-fixture-rust-engine", TEST_RUST_ELF),
                              ("libcrabc_allocator_engine_rust_backend.a", TEST_RUST_ARCHIVE),
                              ("engine-fixture-pinned-c.map", C_LINK_MAP.encode()),
                              ("engine-fixture-rust-engine.map", RUST_LINK_MAP.encode())):
            (artifacts / name).write_bytes(content)
        manifest = engine.load_manifest()
        source = engine.ROOT / ".work/tmp/oracle-source"
        compiler = "/usr/bin/musl-gcc"
        record = lambda command: {"command": command, "status": 0, "stdout": "", "stderr": ""}
        commands, _, _ = engine.c_lane_commands(compiler, manifest, source, artifacts)
        c_lane, rust_lane = report["lanes"]["pinned_c"], report["lanes"]["rust_engine"]
        c_lane.setdefault("build_commands", [record(command) for command in commands])
        target = engine.ROOT / ".work/target/perf-engine"
        command, environment = engine.rust_engine_cargo_command(manifest, target)
        rlib = target / engine.RUST_TARGET / "release/deps/libcrabc_mimalloc-fixture.rlib"
        cargo = record(command)
        cargo.update(rustflags=environment["RUSTFLAGS"], full_stdout=json.dumps({
            "reason": "compiler-artifact", "manifest_path": str(engine.ROOT / "crabc-mimalloc/Cargo.toml"),
            "target": {"name": "crabc_mimalloc", "kind": ["lib"], "src_path": str(engine.ROOT / "crabc-mimalloc/src/lib.rs")},
            "filenames": [str(rlib)],
            "features": ["default"], "profile": {"test": False},
        }))
        rust_lane.setdefault("cargo", [cargo])
        library = artifacts / "libcrabc_allocator_engine_rust_backend.a"
        rustc = record(engine.rust_backend_rustc_command(manifest, {"crabc_mimalloc": rlib}, library))
        rustc["stderr"] = "note: native-static-libs: -lc\n"
        rust_lane.setdefault("rustc", [rustc])
        rust_lane.setdefault("native_static_libraries", ["-lc"])
        rust_lane.setdefault("static_library", engine.artifact_record(library))
        fixture = artifacts / "engine-fixture-rust.o"
        rust_lane.setdefault("fixture_link", [record([
            compiler, *manifest["shared_build"]["fixture_flags"], "-I", str(engine.FIXTURE_ROOT),
            "-c", str(engine.FIXTURE), "-o", str(fixture),
        ]), record([
            compiler, *manifest["shared_build"]["link_flags"], f"-Wl,-Map,{artifacts / 'engine-fixture-rust-engine.map'}",
            str(fixture), str(library), "-lc", "-o", str(artifacts / "engine-fixture-rust-engine"),
        ])])
        for lane in engine.LANES:
            report["lanes"][lane].setdefault("allocation_entries", manifest["lanes"][lane]["allocation_entries"])
        path.write_text(json.dumps(report), encoding="utf-8")
        return path

    def unmet(self, report: dict[str, object]) -> list[str]:
        return engine.inspect_full_report(engine.ROOT, self.write(report))["unmet"]

    def test_a_complete_uncontended_report_returns_the_release_gate_shape(self) -> None:
        validated = engine.validate_qualified_full_report(engine.ROOT, self.write(self.report))
        roster = engine.critical_rows(engine.load_manifest())
        metrics = validated["metrics"]
        self.assertEqual(set(validated), {"identity", "metrics", "critical_rows"})
        self.assertEqual(validated["critical_rows"], roster)
        self.assertEqual(sorted(metrics["throughput"]["critical_lower_95"]), roster)
        self.assertEqual(sorted(metrics["tail_latency"]["critical_p99_upper_95"]), roster)
        self.assertEqual(sorted(metrics["memory"]["critical_peak_upper"]), roster)
        self.assertLess(abs(metrics["throughput"]["suite_geometric_mean_lower_95"] - 1.0), 0.2)
        self.assertIsNotNone(metrics["memory"]["geometric_mean_peak_upper"]["rss"])
        self.assertLess(abs(metrics["memory"]["geometric_mean_peak_upper"]["pss"] - 1.0), 0.1)
        self.assertLess(abs(metrics["memory"]["critical_peak_upper"][roster[0]]["pss"] - 1.0), 0.1)
        self.assertEqual(set(validated["identity"]), {"source", "configuration", "host"})

    def test_qualified_reader_accepts_cargo_primary_and_build_output_layouts(self) -> None:
        path = self.write(self.report)
        lane = self.report["lanes"]["rust_engine"]
        cargo = lane["cargo"][0]
        target = engine.ROOT / ".work/allocator-x86_64/target/perf-engine"
        cargo["command"], _ = engine.rust_engine_cargo_command(engine.load_manifest(), target)
        release = target / engine.RUST_TARGET / "release"
        # Retained Cargo output puts the primary rlib beside deps and emits
        # build-directory metadata in the same event. Only relocate its root.
        event = {
            "reason": "compiler-artifact",
            "package_id": f"path+file://{engine.ROOT}/crabc-mimalloc#0.3.0",
            "manifest_path": str(engine.ROOT / "crabc-mimalloc/Cargo.toml"),
            "target": {
                "kind": ["lib"], "crate_types": ["lib"], "name": "crabc_mimalloc",
                "src_path": str(engine.ROOT / "crabc-mimalloc/src/lib.rs"), "edition": "2021",
                "doc": True, "doctest": True, "test": True,
            },
            "profile": {"opt_level": "3", "debuginfo": 0, "debug_assertions": False,
                        "overflow_checks": False, "test": False},
            "features": ["default"],
            "filenames": [str(release / "libcrabc_mimalloc.rlib"), str(
                release / "build/crabc-mimalloc/179cbc74d64d7564/out/libcrabc_mimalloc-179cbc74d64d7564.rmeta")],
            "executable": None, "fresh": True,
        }
        cargo["full_stdout"] = json.dumps(event)
        self.assertEqual(engine.cargo_rlibs(cargo["full_stdout"]),
                         {"crabc_mimalloc": release / "libcrabc_mimalloc.rlib"})
        lane["rustc"][0]["command"] = engine.rust_backend_rustc_command(
            engine.load_manifest(), engine.cargo_rlibs(cargo["full_stdout"]),
            path.with_suffix(".artifacts") / "libcrabc_allocator_engine_rust_backend.a",
        )
        path.write_text(json.dumps(self.report), encoding="utf-8")
        self.assertEqual(engine.inspect_full_report(engine.ROOT, path)["unmet"], [])

    def test_qualified_reader_rejects_cargo_artifacts_outside_selected_release(self) -> None:
        with tempfile.TemporaryDirectory(dir=engine.ROOT / ".work/tmp") as scratch:
            target = Path(scratch) / "target"
            release = target / engine.RUST_TARGET / "release"
            release.mkdir(parents=True)
            outside = Path(scratch) / "outside"
            outside.mkdir()
            (release / "redirect").symlink_to(outside, target_is_directory=True)
            for candidate in (
                target / engine.RUST_TARGET / "debug/libcrabc_mimalloc.rlib",
                target / engine.RUST_TARGET / "release-other/libcrabc_mimalloc.rlib",
                release / "../release/libcrabc_mimalloc.rlib",
                release / "redirect/libcrabc_mimalloc.rlib",
            ):
                with self.subTest(candidate=str(candidate)):
                    report = copy.deepcopy(self.report)
                    path = self.write(report)
                    lane = report["lanes"]["rust_engine"]
                    cargo = lane["cargo"][0]
                    cargo["command"], _ = engine.rust_engine_cargo_command(engine.load_manifest(), target)
                    event = json.loads(cargo["full_stdout"])
                    event["filenames"] = [str(candidate)]
                    cargo["full_stdout"] = json.dumps(event)
                    lane["rustc"][0]["command"] = engine.rust_backend_rustc_command(
                        engine.load_manifest(), engine.cargo_rlibs(cargo["full_stdout"]),
                        path.with_suffix(".artifacts") / "libcrabc_allocator_engine_rust_backend.a",
                    )
                    path.write_text(json.dumps(report), encoding="utf-8")
                    unmet = engine.inspect_full_report(engine.ROOT, path)["unmet"]
                    self.assertTrue(any("Cargo library artifact escapes" in item for item in unmet), unmet)

    def test_qualified_reader_rejects_current_git_tool_and_image_drift(self) -> None:
        current_git = copy.deepcopy(self.report["provenance"]["git"])
        current_tools = copy.deepcopy(self.report["provenance"]["tools"])
        execution = {"execution_mode": "native", "host_architecture": "x86_64",
                     "image_id": "sha256:" + "1" * 64}
        self.report["native_execution_provenance"] = execution
        with patch.object(engine, "git_provenance", return_value=current_git), \
                patch.object(engine, "tool_versions", return_value=current_tools), \
                patch.object(engine.native, "require_native_x86_64", return_value=execution):
            for field, value, expected in (
                ("git", {**current_git, "head": "9" * 40}, "Git"),
                ("tools", {**current_tools, "rustc": "another compiler"}, "tools"),
            ):
                report = copy.deepcopy(self.report)
                report["provenance"][field] = value
                with self.subTest(field=field):
                    self.assert_named(report, expected)
            report = copy.deepcopy(self.report)
            report["native_execution_provenance"]["image_id"] = "sha256:" + "2" * 64
            self.assert_named(report, "image")

    def test_qualified_reader_joins_contention_and_row_cpu_rosters(self) -> None:
        report = copy.deepcopy(self.report)
        report["uncontended_host"] = engine.uncontended_host_record(idle_host([0]))
        self.assert_named(report, "CPU roster")

    def test_qualified_reader_names_missing_current_image_admission(self) -> None:
        with patch.object(engine.native, "require_native_x86_64",
                          side_effect=engine.native.HarnessError("immutable image identity missing")):
            self.assert_named(copy.deepcopy(self.report), "native image binding: immutable image identity missing")

    def test_qualified_reader_rejects_rehashed_non_elf_product(self) -> None:
        report = copy.deepcopy(self.report)
        path = self.write(report)
        binary = path.with_suffix(".artifacts") / "engine-fixture-rust-engine"
        binary.write_bytes(b"not an ELF executable")
        report["lanes"]["rust_engine"]["executable"]["artifact"] = engine.artifact_record(binary)
        path.write_text(json.dumps(report), encoding="utf-8")
        unmet = engine.inspect_full_report(engine.ROOT, path)["unmet"]
        self.assertTrue(any("ELF" in item for item in unmet), unmet)

    def test_qualified_reader_rejects_rehashed_shared_objects_without_engine_imports(self) -> None:
        report = copy.deepcopy(self.report)
        path = self.write(report)
        content = fixture_elf({"main"}, executable=False)
        for name in ("engine-fixture-c.o", "engine-fixture-rust.o"):
            (path.with_suffix(".artifacts") / name).write_bytes(content)
        report["lanes"]["shared_fixture_object_sha256"] = hashlib.sha256(content).hexdigest()
        path.write_text(json.dumps(report), encoding="utf-8")
        unmet = engine.inspect_full_report(engine.ROOT, path)["unmet"]
        self.assertTrue(any("opaque engine entry imports" in item for item in unmet), unmet)

    def test_qualified_reader_rejects_rehashed_foreign_engine_symbols_and_archive(self) -> None:
        for name, content, expected in (
            ("engine-fixture-rust-engine", fixture_elf(TEST_ENGINE_SYMBOLS | {"mi_malloc"}), "borrows a C"),
            ("engine-fixture-rust-engine", fixture_elf({"main"}), "entry ownership"),
            ("libcrabc_allocator_engine_rust_backend.a", b"not a static archive", "static-library ownership"),
        ):
            with self.subTest(name=name, expected=expected):
                report = copy.deepcopy(self.report)
                path = self.write(report)
                product = path.with_suffix(".artifacts") / name
                product.write_bytes(content)
                lane = report["lanes"]["rust_engine"]
                if name.endswith(".a"):
                    lane["static_library"] = engine.artifact_record(product)
                else:
                    lane["executable"]["artifact"] = engine.artifact_record(product)
                path.write_text(json.dumps(report), encoding="utf-8")
                unmet = engine.inspect_full_report(engine.ROOT, path)["unmet"]
                self.assertTrue(any(expected in item for item in unmet), unmet)

    def test_qualified_reader_rejects_changed_source_build_arguments(self) -> None:
        for field in ("build_commands", "cargo", "rustc", "fixture_link", "artifact_authority"):
            with self.subTest(field=field):
                report = copy.deepcopy(self.report)
                path = self.write(report)
                if field == "artifact_authority":
                    event = json.loads(report["lanes"]["rust_engine"]["cargo"][0]["full_stdout"])
                    event["manifest_path"] = str(engine.ROOT / "foreign/Cargo.toml")
                    report["lanes"]["rust_engine"]["cargo"][0]["full_stdout"] = json.dumps(event)
                else:
                    lane = "pinned_c" if field == "build_commands" else "rust_engine"
                    report["lanes"][lane][field][0]["command"].append("--foreign-build")
                path.write_text(json.dumps(report), encoding="utf-8")
                unmet = engine.inspect_full_report(engine.ROOT, path)["unmet"]
                self.assertTrue(any("source build ownership" in item for item in unmet), unmet)

    def test_qualified_reader_reads_the_current_fixture_bytes(self) -> None:
        fixture = Path(self.directory.name) / "current-fixture.c"
        fixture.write_bytes(engine.FIXTURE.read_bytes())
        with patch.object(engine, "FIXTURE", fixture):
            report = synthetic_report()
            path = self.write(report)
            fixture.write_bytes(fixture.read_bytes() + b"\n")
            unmet = engine.inspect_full_report(engine.ROOT, path)["unmet"]
        self.assertTrue(any("source seal: fixture differs" in item for item in unmet), unmet)

    def test_qualified_reader_rejects_rows_outside_the_idle_cpu_roster(self) -> None:
        report = copy.deepcopy(self.report)
        entry = report["rows"]["local_scaling_1"]
        entry["cpus"] = [31]
        for lane in engine.LANES:
            for sample in entry["lanes"][lane]["samples"]:
                sample["cpus"] = [31]
                sample["arguments"] = engine.fixture_arguments(
                    engine.load_manifest()["rows"][0], batch_divisor=1, cpus=[31],
                ) + ["ready_fd=3", "control_fd=4"]
        self.assert_named(report, "CPU roster is outside contention evidence")

    def test_rejects_forged_size_attribution_and_code_size_with_retained_maps(self) -> None:
        report = copy.deepcopy(self.report)
        report["lanes"]["rust_engine"]["size_attribution_bytes"]["allocator"]["text"] = 1
        report["code_size"]["rust_engine_text_rodata_bytes"] = 9
        report["code_size"]["growth_rust_over_c"] = -0.5
        unmet = self.unmet(report)
        self.assertTrue(any("rust_engine link-map attribution differs" in item for item in unmet), unmet)
        self.assertTrue(any("code_size differs from retained final link maps" in item for item in unmet), unmet)

    def test_rejects_a_rehashed_final_map_with_stale_size_attribution(self) -> None:
        report = copy.deepcopy(self.report)
        path = self.write(report)
        physical = path.with_suffix(".artifacts") / "engine-fixture-rust-engine.map"
        physical.write_text(RUST_LINK_MAP.replace("0x40", "0x10"), encoding="utf-8")
        report["lanes"]["rust_engine"]["link_map"] = engine.artifact_record(physical)
        path.write_text(json.dumps(report), encoding="utf-8")
        unmet = engine.inspect_full_report(engine.ROOT, path)["unmet"]
        self.assertTrue(any("rust_engine link-map attribution differs" in item for item in unmet), unmet)
        self.assertTrue(any("code_size differs from retained final link maps" in item for item in unmet), unmet)

    def test_a_slower_rust_lane_lowers_every_throughput_bound(self) -> None:
        metrics = engine.validate_qualified_full_report(engine.ROOT, self.write(synthetic_report(2.0)))["metrics"]
        self.assertLess(metrics["throughput"]["suite_geometric_mean_lower_95"], 0.6)
        self.assertTrue(all(bound < 0.6 for bound in metrics["throughput"]["critical_lower_95"].values()))
        self.assertTrue(all(bound > 1.5 for bound in metrics["tail_latency"]["critical_p99_upper_95"].values()))

    def test_a_report_without_the_peak_hook_is_named_from_its_evidence(self) -> None:
        report = synthetic_report(peak_hook=False)
        self.assertEqual(self.unmet(report), [engine.PEAK_HOOK_GAP])
        with self.assertRaisesRegex(engine.HarnessError, "no-peak-hook"):
            engine.validate_qualified_full_report(engine.ROOT, self.write(report))
        inspected = engine.inspect_full_report(engine.ROOT, self.write(report))
        self.assertEqual(inspected["coverage"]["alloc_free_64"], ["peak_pss"])
        self.assertIsNone(inspected["metrics"]["memory"]["critical_peak_upper"]["alloc_free_64"]["pss"])
        self.assertEqual(engine.inspect_full_report(engine.ROOT, self.write(self.report))["coverage"], {})

    def test_a_sample_missing_its_peak_state_is_named(self) -> None:
        report = copy.deepcopy(self.report)
        del report["rows"]["churn_8k"]["lanes"]["rust_engine"]["samples"][3]["peak_state"]
        self.assert_named(report, "timed row churn_8k samples lack peak_pss")

    def assert_named(self, report: dict[str, object], expected: str) -> None:
        unmet = self.unmet(report)
        self.assertTrue(any(expected in item for item in unmet), unmet)

    def test_rejects_a_smoke_or_architecture_report(self) -> None:
        report = copy.deepcopy(self.report)
        report["mode"], report["row_set"] = "smoke", "architecture"
        self.assert_named(report, "not --full --set matrix")

    def test_rejects_failed_absent_and_unavailable_rows(self) -> None:
        report = copy.deepcopy(self.report)
        report["status"], report["failed_rows"] = "failed-rows", ["alloc_free_4194304"]
        report["rows"]["alloc_free_4194304"] = {"status": "failed", "reason": "fixture failed: signal 6"}
        del report["rows"]["churn_8k"]
        report["memory_rows"]["memory_churn_8k"] = {"status": "unavailable", "reason": "needs 1 CPU"}
        unmet = self.unmet(report)
        for expected in ("failed rows ['alloc_free_4194304']", "alloc_free_4194304 is failed: fixture failed",
                         "timed row churn_8k is absent", "memory row memory_churn_8k is unavailable"):
            self.assertTrue(any(expected in item for item in unmet), (expected, unmet))

    def test_rejects_a_tampered_raw_sample(self) -> None:
        report = copy.deepcopy(self.report)
        # Every raw Rust sample is edited but the stored comparison is kept.
        for sample in report["rows"]["alloc_free_64"]["lanes"]["rust_engine"]["samples"]:
            for batch in sample["batches"]:
                batch["ns"] *= 3
        self.assert_named(report, "alloc_free_64 comparison differs from a recomputation")

    def test_rejects_a_recomputed_comparison_with_wrong_operation_counts(self) -> None:
        report = copy.deepcopy(self.report)
        entry = report["rows"]["alloc_free_64"]
        for sample in entry["lanes"]["rust_engine"]["samples"]:
            for batch in sample["batches"]:
                batch["ops"] *= 2
            sample["stdout"] = "".join(
                f"batch ns={batch['ns']} cpu_ns={batch['cpu_ns']} ops={batch['ops']}\n"
                for batch in sample["batches"]
            ) + "ok\n"
        c_samples, rust_samples = engine._lane_samples(entry)
        entry["comparison"] = engine.throughput_comparison(c_samples, rust_samples, seed=entry["seed"])
        self.assert_named(report, "alloc_free_64")

    def test_rejects_a_failed_fixture_status_with_unchanged_metrics(self) -> None:
        report = copy.deepcopy(self.report)
        report["rows"]["alloc_free_64"]["lanes"]["rust_engine"]["samples"][0]["process"]["status"] = {
            "kind": "signal", "signal": 11,
        }
        self.assert_named(report, "alloc_free_64")

    def test_rejects_repaired_metrics_when_raw_stdout_or_pairing_differs(self) -> None:
        report = copy.deepcopy(self.report)
        sample = report["rows"]["alloc_free_64"]["lanes"]["rust_engine"]["samples"][0]
        sample["stdout"] = sample["stdout"].replace("ops=40000", "ops=80000")
        sample["arguments"][0] = "calloc_free"
        self.assert_named(report, "alloc_free_64")

    def test_rejects_changed_sample_arguments_and_pair_order(self) -> None:
        report = copy.deepcopy(self.report)
        entry = report["rows"]["alloc_free_64"]
        entry["sample_plan"].reverse()
        entry["lanes"]["rust_engine"]["samples"][0]["arguments"][0] = "calloc_free"
        unmet = self.unmet(report)
        self.assertTrue(any("paired sample schedule" in item for item in unmet), unmet)
        self.assertTrue(any("workload, CPUs, or sample index" in item for item in unmet), unmet)

    def test_rejects_a_changed_physical_fixture_product(self) -> None:
        path = self.write(self.report)
        (path.with_suffix(".artifacts") / "engine-fixture-rust.o").write_bytes(b"different fixture")
        unmet = engine.inspect_full_report(engine.ROOT, path)["unmet"]
        self.assertTrue(any("shared fixture" in item for item in unmet), unmet)

    def test_rejects_a_changed_physical_executable(self) -> None:
        path = self.write(self.report)
        (path.with_suffix(".artifacts") / "engine-fixture-rust-engine").write_bytes(b"different binary")
        unmet = engine.inspect_full_report(engine.ROOT, path)["unmet"]
        self.assertTrue(any("rust_engine executable" in item for item in unmet), unmet)

    def test_rejects_recomputed_memory_metrics_without_matching_proc_input(self) -> None:
        report = copy.deepcopy(self.report)
        entry = report["memory_rows"]["memory_live_64x16m"]
        for sample in entry["lanes"]["rust_engine"]["samples"]:
            sample["snapshots"]["live"]["smaps_rollup"]["pss_kib"] *= 2
        c_samples, rust_samples = engine._lane_samples(entry)
        entry["comparison"] = engine.memory_comparison(c_samples, rust_samples, seed=entry["seed"])
        self.assert_named(report, "memory_live_64x16m")

    def test_rejects_a_short_sample_schedule(self) -> None:
        report = copy.deepcopy(self.report)
        report["rows"]["alloc_free_64"]["lanes"]["pinned_c"]["samples"].pop()
        self.assert_named(report, "lacks the full mode's")

    def test_rejects_a_stale_source_seal_and_a_dirty_tree(self) -> None:
        report = copy.deepcopy(self.report)
        report["provenance"]["inputs"]["fixture"]["sha256"] = "0" * 64
        report["provenance"]["inputs"]["engine_sources"]["sha256"] = "1" * 64
        report["provenance"]["git"] = {"clean": False, "dirty_paths": [" M crabc-mimalloc/src/lib.rs"]}
        unmet = self.unmet(report)
        for expected in ("source seal: fixture differs", "source seal: engine_sources differs", "clean Git tree"):
            self.assertTrue(any(expected in item for item in unmet), (expected, unmet))

    def test_rejects_a_contended_host_with_its_raw_reasons(self) -> None:
        report = copy.deepcopy(self.report)
        evidence = idle_host(list(range(8)))
        evidence["windows"][0] = idle_window("start", list(range(8)), load1=37.3)
        evidence["windows"][1] = idle_window("row:x", list(range(8)), busy_ticks=60)
        report["uncontended_host"] = engine.uncontended_host_record(evidence)
        unmet = self.unmet(report)
        self.assertEqual(report["uncontended_host"]["status"], "contended")
        for expected in ("start 1-minute load average 37.3 > 1.0", "window row:x: host busy fraction 0.6",
                         "window row:x: measurement CPU 0 busy fraction 0.6"):
            self.assertTrue(any(expected in item for item in unmet), (expected, unmet))

    def test_rejects_a_host_status_its_raw_evidence_does_not_support(self) -> None:
        report = copy.deepcopy(self.report)
        report["uncontended_host"]["evidence"]["windows"][0]["loadavg"][0] = "12.0 1.0 1.0 1/10 1"
        self.assert_named(report, "differs from a reclassification")

    def test_rejects_malformed_json_and_a_foreign_reading_root(self) -> None:
        path = Path(self.directory.name) / "broken.json"
        path.write_text("{", encoding="utf-8")
        self.assertIn("unreadable JSON", engine.inspect_full_report(engine.ROOT, path)["unmet"][0])
        with self.assertRaisesRegex(engine.HarnessError, "checkout that owns this reader"):
            engine.validate_qualified_full_report(Path(self.directory.name), path)


class HostClassificationTests(unittest.TestCase):
    def test_an_idle_host_is_uncontended(self) -> None:
        self.assertEqual(engine.classify_host(idle_host([0, 1])), [])
        self.assertEqual(engine.uncontended_host_record(idle_host([0]))["status"], "uncontended")

    def test_names_governor_quota_throttling_and_competing_processes(self) -> None:
        evidence = idle_host([0, 1])
        evidence["frequency_end"]["cpus"]["1"]["scaling_governor"] = "powersave"
        evidence["cgroup_start"]["cpu_max"] = "400000 100000"
        evidence["cgroup_end"]["cpu_stat"]["nr_throttled"] = 3
        evidence["windows"][1]["active_processes"] = {"42": {"comm": "cc1", "ticks_before": 0, "ticks_after": 50}}
        reasons = engine.classify_host(evidence)
        for expected in ("do not share one governor across the run: ['performance', 'powersave']",
                         "CPU quota '400000 100000'",
                         "CPU-throttled 3 time(s)", "process 42 (cc1) used 0.500 CPU"):
            self.assertTrue(any(expected in item for item in reasons), (expected, reasons))

    def test_one_shared_powersave_governor_is_uncontended(self) -> None:
        evidence = idle_host([0, 1])
        for key in ("frequency_start", "frequency_end"):
            for values in evidence[key]["cpus"].values():
                values["scaling_governor"] = "powersave"
        self.assertEqual(engine.classify_host(evidence), [])

    def test_an_unexposed_cpufreq_interface_is_not_disqualifying(self) -> None:
        evidence = idle_host([0])
        evidence["frequency_start"]["cpus"]["0"] = {}
        evidence["frequency_end"]["cpus"]["0"] = {}
        self.assertEqual(engine.classify_host(evidence), [])

    def test_missing_edge_windows_or_other_thresholds_are_named(self) -> None:
        evidence = idle_host([0])
        evidence["windows"] = evidence["windows"][:1]
        self.assertIn("start and end", engine.classify_host(evidence)[0])
        evidence = idle_host([0])
        evidence["thresholds"]["host_busy_max"] = 0.5
        self.assertIn("other thresholds", engine.classify_host(evidence)[0])

    def test_a_live_window_reads_this_host(self) -> None:
        window = engine.contention_window("probe", 0.05)
        self.assertEqual(window["label"], "probe")
        self.assertIn("all", window["stat_after"]["cpus"])


class ExitTraceTests(unittest.TestCase):
    def test_the_exit_stop_reads_the_exec_image_peak(self) -> None:
        binary = Path("/bin/true")
        if not binary.exists():
            self.skipTest("/bin/true is absent")
        with tempfile.TemporaryDirectory() as directory:
            out, err = Path(directory) / "out", Path(directory) / "err"
            cpu = sorted(os.sched_getaffinity(0))[0]
            try:
                pid = engine.spawn(binary, [], cpus=[cpu], stdout_path=out, stderr_path=err, trace_exit=True)
                process, _ = engine.finish_process(pid, 0, 30.0, out, err, traced=True)
            except engine.HarnessError as error:
                if "Operation not permitted" in str(error):
                    self.skipTest(f"ptrace is not permitted here: {error}")
                raise
        self.assertEqual(process["status"], {"code": 0, "kind": "exit"})
        self.assertGreater(process["exit_memory"]["status"]["vm_hwm_kib"], 0)
        self.assertIn("pss_kib", process["exit_memory"]["smaps_rollup"])


class PeakHookABTests(unittest.TestCase):
    def setUp(self) -> None:
        patcher = patch.object(engine, "BOOTSTRAP_RESAMPLES", 24)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_plan_pairs_every_sample_index_adjacently(self) -> None:
        plan = engine.peak_hook_plan(7, seed=3)
        self.assertEqual(len(plan), 14)
        for first, second in zip(plan[::2], plan[1::2]):
            self.assertEqual(first[1], second[1])
            self.assertEqual({first[0], second[0]}, set(engine.PEAK_HOOK_VARIANTS))

    def comparison(self, hook_factor: int) -> dict:
        hook = [timed_sample([10 * hook_factor + (index + batch) % 3 for batch in range(16)]) for index in range(9)]
        no_hook = [timed_sample([10 + (index + batch) % 3 for batch in range(16)], peak_pss_kib=None) for index in range(9)]
        return engine.peak_hook_comparison(hook, no_hook, seed=5)

    def test_identical_samples_are_consistent_with_no_effect(self) -> None:
        comparison = self.comparison(1)
        self.assertEqual(comparison["cost"]["ratio_hook_over_no_hook"]["median"], 1.0)
        self.assertEqual(len(comparison["cost"]["hook_samples"]), 9)
        summary = engine.peak_hook_summary({"r": {"lanes": {lane: {"comparison": comparison} for lane in engine.LANES}}})
        self.assertEqual(summary["rows_whose_90_percent_interval_excludes_1"],
                         {lane: {"cost": [], "batch_p99": []} for lane in engine.LANES})
        self.assertAlmostEqual(summary["median_ratio_geometric_mean"]["pinned_c"]["cost"], 1.0)

    def test_a_perturbed_variant_is_named(self) -> None:
        summary = engine.peak_hook_summary({"r": {"lanes": {"rust_engine": {"comparison": self.comparison(2)}}}})
        self.assertEqual(summary["rows_whose_90_percent_interval_excludes_1"]["rust_engine"]["cost"], ["r"])


# The clock replaces libc's for the fixture. A kernel may charge a whole short
# batch to something else and leave the thread CPU clock where it was, which the
# parser rightly rejects in a measurement. These tests measure nothing, so each
# read of that clock is 1 us after the thread's last one.
STUB_BACKEND = """
#define _GNU_SOURCE
#include <malloc.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include "engine-api.h"
int clock_gettime(clockid_t clock, struct timespec *value) {
  static _Thread_local long reads;
  if (clock != CLOCK_THREAD_CPUTIME_ID) return (int)syscall(SYS_clock_gettime, clock, value);
  reads++;
  value->tv_sec = reads / 1000000;
  value->tv_nsec = reads % 1000000 * 1000;
  return 0;
}
int crabc_allocator_engine_process_init(void) { return 0; }
int crabc_allocator_engine_thread_init(void) { return 0; }
int crabc_allocator_engine_thread_done(void) { return 0; }
void *crabc_allocator_engine_malloc(size_t size) { return malloc(size); }
void crabc_allocator_engine_free(void *block) { free(block); }
void *crabc_allocator_engine_calloc(size_t count, size_t size) { return calloc(count, size); }
void *crabc_allocator_engine_realloc(void *block, size_t size) { return realloc(block, size); }
void *crabc_allocator_engine_aligned(size_t alignment, size_t size) { return aligned_alloc(alignment, size); }
size_t crabc_allocator_engine_usable_size(const void *block) { return malloc_usable_size((void *)block); }
"""


HEAP_STUB = """
#include <stdlib.h>
#include "engine-api.h"
struct node { struct node *next; };
struct crabc_allocator_engine_heap { struct node *blocks; };
struct crabc_allocator_engine_subproc { int members; };
crabc_allocator_engine_heap *crabc_allocator_engine_heap_new(void) { return calloc(1, sizeof(crabc_allocator_engine_heap)); }
void *crabc_allocator_engine_heap_malloc(crabc_allocator_engine_heap *heap, size_t size) {
  struct node *block = malloc(sizeof(struct node) + size);  /* link header, then the client bytes */
  if (block == NULL) return NULL;
  block->next = heap->blocks; heap->blocks = block; return block + 1;
}
void crabc_allocator_engine_heap_destroy(crabc_allocator_engine_heap *heap) {
  while (heap->blocks != NULL) { struct node *next = heap->blocks->next; free(heap->blocks); heap->blocks = next; }
  free(heap);
}
crabc_allocator_engine_subproc *crabc_allocator_engine_subproc_new(void) { return calloc(1, sizeof(crabc_allocator_engine_subproc)); }
int crabc_allocator_engine_subproc_add_current_thread(crabc_allocator_engine_subproc *subproc) { subproc->members++; return 0; }
void crabc_allocator_engine_subproc_destroy(crabc_allocator_engine_subproc *subproc) { free(subproc); }
"""


class FixturePeakHookTests(unittest.TestCase):
    """The real fixture's READY_PEAK pause, linked with a libc-malloc stub backend."""

    @classmethod
    def setUpClass(cls) -> None:
        compiler = next((name for name in ("musl-gcc", "cc", "gcc") if engine.shutil.which(name)), None)
        if compiler is None:
            raise unittest.SkipTest("no C compiler")
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        (root / "stub.c").write_text(STUB_BACKEND, encoding="utf-8")
        (root / "heap-stub.c").write_text(HEAP_STUB, encoding="utf-8")
        cls.binary = root / "fixture"
        cls.heap_binary = root / "heap-fixture"
        for binary, extra in ((cls.binary, []), (cls.heap_binary, [str(root / "heap-stub.c")])):
            completed = engine.subprocess.run(
                [compiler, "-std=gnu11", "-O2", "-pthread", "-I", str(engine.FIXTURE_ROOT), str(engine.FIXTURE),
                 str(root / "stub.c"), *extra, "-o", str(binary)], capture_output=True, text=True)
            if completed.returncode != 0:
                raise AssertionError(completed.stderr)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.directory.cleanup()

    def test_touch_sink_is_private_to_each_worker(self) -> None:
        root = Path(self.directory.name)
        source = root / "worker-sink.c"
        binary = root / "worker-sink"
        source.write_text("""\
#define main engine_fixture_main
#include "engine-fixture.c"
#undef main

struct sample { uint64_t before, after; unsigned first, last; };

static void *sample_touch(void *argument) {
  struct sample *sample = argument;
  unsigned char block[2] = { 0 };
  sample->before = sink;
  touch(block, sizeof block, 0);
  sample->after = sink;
  sample->first = block[0];
  sample->last = block[1];
  return NULL;
}

int main(void) {
  struct sample samples[2] = { 0 };
  for (size_t index = 0; index < 2; index++) {
    pthread_t thread;
    if (pthread_create(&thread, NULL, sample_touch, &samples[index]) != 0) return 1;
    if (pthread_join(thread, NULL) != 0) return 2;
    printf("before=%" PRIu64 " after=%" PRIu64 " first=%u last=%u\\n",
           samples[index].before, samples[index].after,
           samples[index].first, samples[index].last);
  }
  return 0;
}
""", encoding="utf-8")
        compiler = next((name for name in ("musl-gcc", "cc", "gcc") if engine.shutil.which(name)), None)
        if compiler is None:
            self.skipTest("no C compiler")
        built = engine.subprocess.run(
            [compiler, "-std=gnu11", "-O3", "-pthread", "-I", str(engine.FIXTURE_ROOT),
             str(source), str(root / "stub.c"), "-o", str(binary)],
            capture_output=True, text=True)
        self.assertEqual(built.returncode, 0, built.stderr)
        # Joining each worker before the next starts makes the old shared
        # accumulator's interference deterministic without running a data race.
        executed = engine.subprocess.run([str(binary)], capture_output=True, text=True)
        self.assertEqual(executed.returncode, 0, executed.stderr)
        self.assertEqual(executed.stderr, "")
        self.assertEqual(executed.stdout,
                         "before=0 after=90 first=0 last=90\n" * 2)

    def test_destruction_rows_run_with_heap_entries_and_are_unavailable_without(self) -> None:
        for workload in ("heap_destroy", "subproc_destroy"):
            row = {"workload": workload, "params": {"size": 64, "count": 2, "live": 16, "batches": 3}}
            with self.subTest(workload=workload):
                sample = self.run_row(row, peak_hook=True, binary=self.heap_binary)
                self.assertEqual([batch["ops"] for batch in sample["batches"]], [32, 32, 32])
                self.assertIn("peak_state", sample)
                with self.assertRaisesRegex(engine.HarnessError, "backend lacks the heap"):
                    self.run_row(row, peak_hook=False)

    def run_row(self, row: dict, *, peak_hook: bool, binary: Path | None = None) -> dict:
        cpus = sorted(os.sched_getaffinity(0))[: engine.row_thread_count(row)]
        if len(cpus) < engine.row_thread_count(row):
            self.skipTest("too few CPUs")
        with tempfile.TemporaryDirectory() as scratch:
            try:
                return engine.run_timed_sample(binary or self.binary, row, batch_divisor=1, cpus=cpus, timeout=60.0,
                                               scratch=Path(scratch), sample_name="s", peak_hook=peak_hook)
            except engine.HarnessError as error:
                if "Operation not permitted" in str(error):
                    self.skipTest(f"ptrace is not permitted here: {error}")
                raise

    def test_every_timed_driver_pauses_once_at_its_peak_state(self) -> None:
        rows = [
            {"workload": "alloc_batch", "params": {"size": 4096, "count": 256, "iterations": 2, "batches": 2}},
            {"workload": "realloc_grow", "params": {"size": 16, "max_size": 1 << 20, "iterations": 2, "batches": 2}},
            {"workload": "local_scaling", "params": {"size": 64, "workers": 2, "iterations": 100, "batches": 2}},
            {"workload": "churn_scaling", "params": {"live": 256, "max_size": 8192, "iterations": 100,
                                                     "batches": 2, "workers": 2, "seed": 3}},
            {"workload": "remote_free", "params": {"size": 4096, "workers": 1, "iterations": 100, "batches": 2}},
            {"workload": "thread_churn", "params": {"size": 4096, "count": 64, "workers": 2, "batches": 2}},
            {"workload": "usable_size", "params": {"size": 64, "count": 64, "iterations": 2, "batches": 2}},
        ]
        for row in rows:
            with self.subTest(workload=row["workload"]):
                sample = self.run_row(row, peak_hook=True)
                self.assertEqual(len(sample["batches"]), 2)
                self.assertGreater(sample["peak_state"]["smaps_rollup"]["pss_kib"], 0)
                self.assertGreater(sample["process"]["exit_memory"]["status"]["vm_hwm_kib"], 0)
                self.assertNotIn("peak_state", self.run_row(row, peak_hook=False))

    def test_the_ab_run_interleaves_hook_and_no_hook_processes(self) -> None:
        row = {"name": "alloc_batch_small", "workload": "alloc_batch",
               "params": {"size": 64, "count": 64, "iterations": 2, "batches": 2}}
        with tempfile.TemporaryDirectory() as scratch, patch.object(engine, "BOOTSTRAP_RESAMPLES", 8):
            try:
                rows = engine.measure_peak_hook_ab(
                    [row], {lane: self.binary for lane in engine.LANES},
                    mode={"samples": 3, "warmup_processes": 0, "batch_divisor": 1},
                    cpu_pool=None, timeout=60.0, scratch=Path(scratch), seed=9)
            except engine.HarnessError as error:
                if "Operation not permitted" in str(error):
                    self.skipTest(f"ptrace is not permitted here: {error}")
                raise
        lane = rows["alloc_batch_small"]["lanes"]["rust_engine"]
        self.assertEqual(lane["status"], "measured")
        self.assertTrue(all("peak_state" in sample for sample in lane["samples"]["hook"]))
        self.assertTrue(all("peak_state" not in sample for sample in lane["samples"]["no_hook"]))
        self.assertEqual(len(lane["sample_plan"]), 6)

    def test_the_peak_state_holds_the_batch_live_set(self) -> None:
        # The fixture touches each block's first and last byte: two resident
        # pages per 64 KiB block, so 240 more live blocks add about 1.9 MiB.
        def resident(count: int) -> int:
            row = {"workload": "alloc_batch", "params": {"size": 65536, "count": count, "iterations": 1, "batches": 1}}
            return self.run_row(row, peak_hook=True)["peak_state"]["smaps_rollup"]["rss_kib"]

        self.assertGreater(resident(256) - resident(16), 240 * 8 * 9 // 10)


if __name__ == "__main__":
    unittest.main()
