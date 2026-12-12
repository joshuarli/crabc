#!/usr/bin/env python3
"""Host behavior of the native x86 ``consumer.rust-std-lto`` gate runner."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("consumer_rust_std_lto", ROOT / "compat/x86_64/consumer_rust_std_lto.py")
assert SPEC is not None and SPEC.loader is not None
GATE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = GATE
SPEC.loader.exec_module(GATE)
import owned_dynamic_qualification as DYNAMIC_QUALIFICATION
import source_seal as SOURCE_SEAL
WORK = ROOT / ".work/x86_64/consumer-rust-std-lto-tests"


def execution(status: object, stdout: bytes, stderr: bytes = b"") -> dict[str, object]:
    return {"status": status, "stdout": {"sha256": GATE.hashlib.sha256(stdout).hexdigest()},
            "stderr": {"sha256": GATE.hashlib.sha256(stderr).hexdigest()}}


class DebugRouteTests(unittest.TestCase):
    @unittest.skipUnless(Path('/opt/musl-1.2.6/.crabc-oracle').is_file(), 'requires the pinned native image')
    def test_unwind_got_label_requires_the_selected_function_relocation(self):
        WORK.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=WORK) as temporary:
            root = Path(temporary)
            source, obj, executable = (root / name for name in ('probe.s', 'probe.o', 'probe'))
            source.write_text('.text\n.globl _Unwind_Backtrace\n.type _Unwind_Backtrace,@function\n'
                              '_Unwind_Backtrace: ret\n.size _Unwind_Backtrace,.-_Unwind_Backtrace\n'
                              '.globl _start\n.type _start,@function\n'
                              '_start: mov _Unwind_Backtrace@GOTPCREL(%rip),%rax\nret\n.size _start,.-_start\n')
            subprocess.run(['cc', '-c', str(source), '-o', str(obj)], check=True, capture_output=True)
            subprocess.run(['mold', '-pie', '--no-dynamic-linker', '--no-relax', '-e', '_start', str(obj),
                            '-o', str(executable)], check=True, capture_output=True)
            defined = subprocess.check_output(['nm', '--defined-only', str(executable)], text=True)
            self.assertEqual(GATE.owned_cleanup.cleanup._unwind_symbols(executable, defined, GATE.provider_build.UNWIND_ABI),
                             ['_Unwind_Backtrace'])
            with mock.patch.object(GATE.owned_cleanup, 'run_logged', return_value=defined):
                self.assertEqual(GATE.owned_cleanup.binary_unwind_symbols(executable, {}, root / 'nm.log', 'probe'),
                                 ['_Unwind_Backtrace'])
            image = GATE.owned_cleanup.cleanup.Elf(executable)
            label = image.symbol('_Unwind_Backtrace$got', dynamic=False)
            section = image.sections[label['section']]
            data = bytearray(executable.read_bytes())
            data[section[4] + label['value'] - section[3]] ^= 1
            executable.write_bytes(data)
            self.assertIn('_Unwind_Backtrace$got',
                          GATE.owned_cleanup.cleanup._unwind_symbols(executable, defined, GATE.provider_build.UNWIND_ABI))
            subprocess.run(['mold', '-static', '--no-relax', '-e', '_start', str(obj), '-o', str(executable)],
                           check=True, capture_output=True)
            defined = subprocess.check_output(['nm', '--defined-only', str(executable)], text=True)
            self.assertEqual(GATE.owned_cleanup.cleanup._unwind_symbols(executable, defined, GATE.provider_build.UNWIND_ABI),
                             ['_Unwind_Backtrace'])
            image = GATE.owned_cleanup.cleanup.Elf(executable)
            label = image.symbol('_Unwind_Backtrace$got', dynamic=False)
            section = image.sections[label['section']]
            data = bytearray(executable.read_bytes())
            data[section[4] + label['value'] - section[3]] ^= 1
            executable.write_bytes(data)
            self.assertIn('_Unwind_Backtrace$got',
                          GATE.owned_cleanup.cleanup._unwind_symbols(executable, defined, GATE.provider_build.UNWIND_ABI))

    @unittest.skipUnless(Path('/opt/musl-1.2.6/.crabc-oracle').is_file(), 'requires the pinned native image')
    def test_shared_unwind_got_requires_the_selected_dynamic_symbol(self):
        WORK.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=WORK) as temporary:
            root = Path(temporary)
            source, obj, shared = (root / name for name in ('probe.s', 'probe.o', 'probe.so'))
            source.write_text('.text\n.globl _Unwind_Backtrace\n.type _Unwind_Backtrace,@function\n'
                              '_Unwind_Backtrace: ret\n.size _Unwind_Backtrace,.-_Unwind_Backtrace\n'
                              '.globl probe\nprobe: mov _Unwind_Backtrace@GOTPCREL(%rip),%rax\nret\n')
            subprocess.run(['cc', '-c', str(source), '-o', str(obj)], check=True, capture_output=True)
            subprocess.run(['mold', '-shared', '--no-relax', str(obj), '-o', str(shared)],
                           check=True, capture_output=True)
            defined = subprocess.check_output(['nm', '--defined-only', str(shared)], text=True)
            symbols = GATE.owned_cleanup.cleanup._unwind_symbols
            self.assertEqual(symbols(shared, defined, GATE.provider_build.UNWIND_ABI), ['_Unwind_Backtrace'])
            image = GATE.owned_cleanup.cleanup.Elf(shared)
            label = image.symbol('_Unwind_Backtrace$got', dynamic=False)
            section = next(section for section in image.sections if section[1] == 4 and section[2] & 2
                           and any(image.unpack('<Q', section[4] + offset)[0] == label['value']
                                   for offset in range(0, section[5], 24)))
            offset = next(section[4] + offset for offset in range(0, section[5], 24)
                          if image.unpack('<Q', section[4] + offset)[0] == label['value'])
            original = shared.read_bytes()
            for index in (offset + 8, offset + 12):
                data = bytearray(original)
                data[index] ^= 1
                shared.write_bytes(data)
                self.assertIn('_Unwind_Backtrace$got', symbols(shared, defined, GATE.provider_build.UNWIND_ABI))

    def test_facade_bitcode_uses_cargo_artifact_not_rustc_temporary_copy(self):
        WORK.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=WORK) as temporary:
            root = Path(temporary)
            target = root / 'target'
            target.mkdir()
            original = target / 'libcrabc_core-original.rlib'
            original.write_bytes(b'cargo')
            copied = target / 'rustc-temp' / original.name
            copied.parent.mkdir()
            copied.write_bytes(b'temporary')
            cargo = root / 'cargo.jsonl'
            cargo.write_text(json.dumps({'reason': 'compiler-artifact',
                'manifest_path': str(ROOT / 'crabc-core/Cargo.toml'),
                'target': {'name': 'crabc_core', 'kind': ['lib']},
                'filenames': [str(original)]}) + '\n')
            context = SimpleNamespace(tool=lambda name: name)
            def sections(command, description):
                return '.llvmbc' if command[-1] == original else ''
            with mock.patch.object(GATE, 'checked_output', side_effect=sections):
                self.assertTrue(GATE.rlib_bitcode(context, target, 'crabc_core', cargo))
                original.write_bytes(b'changed')
                with mock.patch.object(GATE, 'checked_output', return_value=''):
                    self.assertFalse(GATE.rlib_bitcode(context, target, 'crabc_core', cargo))
                artifact = json.loads(cargo.read_text())
                cargo.write_text(cargo.read_text() * 2)
                self.assertFalse(GATE.rlib_bitcode(context, target, 'crabc_core', cargo))
                foreign = root / original.name
                foreign.write_bytes(b'foreign')
                artifact['filenames'] = [str(foreign)]
                cargo.write_text(json.dumps(artifact) + '\n')
                self.assertFalse(GATE.rlib_bitcode(context, target, 'crabc_core', cargo))

    def test_cargo_link_receipt_binds_the_selected_development_product(self):
        WORK.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=WORK) as temporary:
            root = Path(temporary)
            output = root / 'consumer'
            output.write_bytes(b'linked')
            linker = {'path': '/tool/mold', 'sha256': 'a' * 64}
            fields = ('schema format target mode rust_requested_mode std_origin cargo_profile product '
                      'native_requests unwind_requests provider_archive provider_members_extracted '
                      'application_dsos omitted_compiler_builtins linker_plugin_options link_options '
                      'lto_materialization unused_search_paths application_inputs resolved_linker command resolved_input_trace '
                      'dynamic segments output').split()
            receipt = dict.fromkeys(fields)
            receipt.update(schema=1, format='crabc-owned-rust-cargo-link/v1', target=GATE.TARGET,
                           mode='dynamic', rust_requested_mode='pie', product={'root': '/selected/dynamic'},
                           resolved_linker=linker, application_inputs=[], application_dsos=[],
                           provider_archive=None, lto_materialization=None, link_options=[],
                           command=['--fix-cortex-a53-843419'] if GATE.ARCH == 'aarch64' else [], resolved_input_trace=[],
                           output={'path': str(output), 'sha256': GATE.hashlib.sha256(b'linked').hexdigest()})
            context = SimpleNamespace(toolchain={'native_compiler_tools': {}}, products={
                'development': {'static': {'root': '/selected/static'}, 'dynamic': {'root': '/selected/dynamic'}}})
            with mock.patch.object(GATE, 'validate_compiler_tool_records', return_value={'linker': linker}), \
                 mock.patch.object(GATE.owned_rust_link, 'link_command', return_value=[]), \
                 mock.patch.object(GATE.owned_rust_link, '_product_inputs', return_value=[]), \
                 mock.patch.object(GATE.owned_rust_link, 'validate_trace'):
                GATE._validate_cargo_link_receipt(context, receipt, root / 'receipt', selected_product='development')
                receipt['link_options'] = ['--defsym=malloc=fixture_malloc']
                with self.assertRaisesRegex(GATE.GateError, 'linker options'):
                    GATE._validate_cargo_link_receipt(context, receipt, root / 'receipt', selected_product='development')
                receipt['link_options'] = []
                receipt['product']['root'] = '/other/dynamic'
                with self.assertRaises(GATE.GateError):
                    GATE._validate_cargo_link_receipt(context, receipt, root / 'receipt', selected_product='development')

    @unittest.skipUnless(Path('/opt/musl-1.2.6/.crabc-oracle').is_file(), 'requires the pinned native image')
    def test_owned_cargo_link_inputs_survive_compiler_exit(self):
        WORK.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=WORK) as temporary:
            output = Path(temporary)
            source, linker, arguments = (output / name for name in ('probe.rs', 'linker', 'arguments'))
            source.write_text('fn main() {}\n')
            linker.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$PROBE_ARGUMENTS"\n')
            linker.chmod(0o755)
            context = GATE.Context(output=output, retained=GATE.Retained(output),
                                   toolchain={"target_libdir": "stock"},
                                   provider={"archive": {"path": "provider"}}, cargo_home=output / "cargo",
                                   products={"development": {"static": {"root": "static"}}},
                                   consumer="development", debug=False)
            def compile_probe(_command, *, env, cwd):
                environment = {**env, "PROBE_ARGUMENTS": str(arguments)}
                result = subprocess.run(['rustc', str(source), *shlex.split(env['RUSTFLAGS']),
                                         '-o', str(output / 'probe')], cwd=cwd, env=environment,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                return SimpleNamespace(returncode=1, stdout=b'', stderr=b'')
            with mock.patch.object(GATE, 'LINKER', linker), mock.patch.object(GATE, 'run', side_effect=compile_probe):
                GATE.cargo_consumer(context, output / 'consumer', fixture='rust-std', build_std=False,
                                    flags=('-C', 'target-feature=+crt-static'),
                                    link='owned-static', product='development')
            objects = [Path(line) for line in arguments.read_text().splitlines() if line.endswith('/symbols.o')]
            self.assertEqual(len(objects), 1)
            self.assertTrue(objects[0].is_file())

    def test_debug_cargo_invocation_is_opt0_and_declares_debug_link_roots(self):
        WORK.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=WORK) as temporary:
            output = Path(temporary)
            context = GATE.Context(output=output, retained=GATE.Retained(output),
                                   toolchain={"target_libdir": "stock"},
                                   provider={"archive": {"path": "provider"}}, cargo_home=output / "cargo",
                                   products={"development": {"static": {"root": "static"}}},
                                   consumer="development", debug=True)
            failed = SimpleNamespace(returncode=1, stdout=b"", stderr=b"compile failed")
            with mock.patch.object(GATE, "run", return_value=failed) as run:
                GATE.cargo_consumer(context, output / "consumer", fixture="rust-std", build_std=False,
                                    flags=("-C", "target-feature=+crt-static"),
                                    link="owned-static", product="development")
            command = run.call_args.args[0]
            environment = run.call_args.kwargs["env"]
            self.assertNotIn("--release", command)
            self.assertIn("--offline", command)
            self.assertEqual(environment[GATE.owned_rust_link.CARGO_PROFILE_ENV], "debug")
            self.assertEqual(environment["CARGO_PROFILE_DEV_OPT_LEVEL"], "0")
            self.assertEqual(environment["CARGO_PROFILE_TEST_OPT_LEVEL"], "0")
            self.assertIn("opt-level=0", environment["RUSTFLAGS"])
            self.assertIn("lto=off", environment["RUSTFLAGS"])

    def test_debug_route_requires_development_products_and_excludes_full_rosters(self):
        base = ["run", "--debug", "--provider-vendor", "vendor", "--dependency-vendor", "deps",
                "--output", "output"]
        development = ["--development-static-sysroot", "static", "--development-dynamic-sysroot", "dynamic"]
        args = GATE.parse_arguments(base + development)
        self.assertTrue(args.debug)
        self.assertEqual(args.select, ["rust-std", "rust-std-dependent", "unwind"])
        with self.assertRaises(SystemExit):
            GATE.parse_arguments(base + development + ["--select", "lto"])
        with self.assertRaises(SystemExit):
            GATE.parse_arguments(base + ["--static-preparation", "static", "--dynamic-qualification", "dynamic"])


class ComparisonTests(unittest.TestCase):
    def test_raw_comparison_requires_a_successful_identical_oracle(self) -> None:
        self.assertTrue(GATE.raw_comparison(execution(0, b"a\n"), execution(0, b"a\n"))["passed"])
        failed_oracle = GATE.raw_comparison(execution(1, b"a\n"), execution(1, b"a\n"))
        self.assertFalse(failed_oracle["passed"])
        differs = GATE.raw_comparison(execution(0, b"dns:2\n"), execution(0, b"dns:1\n"))
        self.assertEqual(differs["same"], {"status": True, "stdout": False, "stderr": True})
        self.assertFalse(differs["passed"])


class OwnedLinkConditionTests(unittest.TestCase):
    def build(self, **facts: object) -> dict[str, object]:
        link = {"unwind_requests": ["-lgcc_s"], "provider_members_extracted": ["crabc-unwind.o"]}
        link.update(facts)
        return {"status": "built", "link_facts": link}

    def test_provider_member_must_be_extracted_for_the_unwind_request(self) -> None:
        self.assertEqual(GATE.owned_link_conditions("lane", self.build(), provider={}), [])
        missing = GATE.owned_link_conditions("lane", self.build(provider_members_extracted=[]), provider={})
        self.assertIn("ordinary archive extraction", missing[0])

    def test_std_graph_without_an_unwinder_request_is_not_evidence(self) -> None:
        unmet = GATE.owned_link_conditions("lane", self.build(unwind_requests=[], provider_members_extracted=[]),
                                           provider={})
        self.assertIn("no native unwinder request", unmet[0])

    def test_failed_build_is_named_with_its_compiler_output(self) -> None:
        unmet = GATE.owned_link_conditions("lane", {"status": "build-failed", "stderr_tail": "E0425"}, provider={})
        self.assertIn("E0425", unmet[0])


class LtoExecutionTests(unittest.TestCase):
    def test_static_pie_consumer_runs_without_dynamic_product_files(self) -> None:
        WORK.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=WORK) as temporary:
            output = Path(temporary)
            context = GATE.Context(output=output, retained=GATE.Retained(output), toolchain={}, provider={},
                                   cargo_home=output / "cargo", consumer="primary",
                                   products={"primary": {"static": {"root": str(output / "static")},
                                                         "dynamic": {"root": str(output / "dynamic")}}})
            for name in (f"lib/ld-crabc-{GATE.ARCH}.so.1", "usr/lib/libc.so"):
                artifact = output / "dynamic" / name
                artifact.parent.mkdir(parents=True, exist_ok=True)
                artifact.write_bytes(b"dynamic runtime")

            def execute_root(_context, lane, _binary, *, runtime, product, label):
                lane.mkdir(parents=True)
                return {"runtime_files": GATE.execution_root(lane / f"root-{label}",
                                                            runtime=runtime, product=product)}

            build = {"status": "built", "executable": {"path": str(output / "consumer")},
                     "link_facts": {"input_kinds": ["llvm-bitcode"], "linker_plugin_options": ["lto"],
                                    "resolved_input_trace": "trace: " + str(output / "static/usr/lib/libc.a") + "(code.o)"}}
            with mock.patch.object(GATE, "static_c_lane", return_value={"unmet": []}), \
                    mock.patch.object(GATE, "cargo_consumer", return_value=build), \
                    mock.patch.object(GATE, "owned_link_conditions", return_value=[]), \
                    mock.patch.object(GATE, "inspect_elf", return_value={"problems": []}), \
                    mock.patch.object(GATE, "expected_output", return_value=[]), \
                    mock.patch.object(GATE.os, "mknod", side_effect=lambda path, *_: Path(path).touch()), \
                    mock.patch.object(GATE, "execute", side_effect=execute_root):
                report = GATE.gate_lto(context)
            self.assertEqual(len(report["lanes"]["C"]["execution"]["runtime_files"]), 2)
            self.assertEqual(report["lanes"]["D"]["execution"]["runtime_files"], [])
            self.assertTrue(report["lanes"]["D"]["ir"]["installed_libc_selected"])
            static_root = output / "gates/lto/D/root-run"
            self.assertFalse((static_root / f"lib/ld-crabc-{GATE.ARCH}.so.1").exists())
            self.assertFalse((static_root / "usr/lib/libc.so").exists())


class NativeRouteTests(unittest.TestCase):
    def setUp(self) -> None:
        patch = mock.patch.object(GATE, "ARCH", "x86_64")
        patch.start()
        self.addCleanup(patch.stop)

    DISASSEMBLY = """
0000000000001000 <crabc_rs_native_facade_getpid_witness>:
    1000:\tmov    $0x27,%eax
    1005:\tsyscall
    1007:\tmov    $0x27,%eax
    100c:\tsyscall
    100e:\tret

0000000000001010 <native_facade_direct_route>:
    1010:\tmov    $0x1,%eax
    1015:\tsyscall
    1017:\tret
"""

    def test_direct_syscalls_without_public_edges_prove_the_route(self) -> None:
        route = GATE.inspect_native_route(self.DISASSEMBLY)
        self.assertTrue(route["direct_route_proven"])
        self.assertEqual(route["witness_direct_getpid_syscalls"], 2)

    def test_public_c_or_errno_edges_in_the_witness_fail(self) -> None:
        for callee in ("getpid@plt", "__errno_location"):
            with self.subTest(callee=callee):
                text = self.DISASSEMBLY.replace("    100e:\tret", f"    100e:\tcall   2000 <{callee}>")
                self.assertFalse(GATE.inspect_native_route(text)["direct_route_proven"])

    def test_llvm_objdump_spelling_is_the_same_route(self) -> None:
        llvm = (self.DISASSEMBLY.replace("mov    $0x27,%eax", "movl\t$0x27, %eax")
                .replace("mov    $0x1,%eax", "movl\t$0x1, %eax"))
        self.assertTrue(GATE.inspect_native_route(llvm)["direct_route_proven"])

    def test_absent_anchor_is_not_a_route(self) -> None:
        self.assertFalse(GATE.inspect_native_route("")["direct_route_proven"])

    def test_arm64_witness_requires_direct_syscalls_and_no_public_branch(self) -> None:
        text = """0000000000001000 <crabc_rs_native_facade_getpid_witness>:
    1000: mov w8, #172
    1004: svc #0
0000000000001010 <other>:
    1010: mov x8, #64
    1014: svc #0
"""
        with mock.patch.object(GATE, "ARCH", "aarch64"):
            self.assertTrue(GATE.inspect_native_route(text)["direct_route_proven"])
            self.assertFalse(GATE.inspect_native_route(text.replace("    1004: svc #0", "    1004: bl 2000 <getpid>\n    1008: svc #0"))["direct_route_proven"])
            for callee in ("getpid@plt", "__errno_location"):
                with self.subTest(callee=callee):
                    branch = f"    1004: bl 2000 <{callee}>\n    1008: svc #0"
                    self.assertFalse(GATE.inspect_native_route(text.replace("    1004: svc #0", branch))["direct_route_proven"])
            self.assertFalse(GATE.inspect_native_route("")["direct_route_proven"])
            self.assertFalse(GATE.inspect_native_route(text.replace("mov w8, #172", "mov w8, #171"))["direct_route_proven"])
            self.assertFalse(GATE.inspect_native_route(text.replace("mov x8, #64", "mov x8, #63"))["direct_route_proven"])
            llvm = text.replace("mov w8, #172", "movz w8, #0xac").replace("mov x8, #64", "movz x8, #0x40")
            self.assertTrue(GATE.inspect_native_route(llvm)["direct_route_proven"])


class FixtureVendorTests(unittest.TestCase):
    def test_checked_in_fixture_locks_form_one_consistent_closure(self) -> None:
        closure = GATE.fixture_lock_closure()
        self.assertIn("smol-2.0.2", closure)
        self.assertIn("bitflags-2.13.1", closure)
        self.assertFalse(any(name.startswith("crabc-") for name in closure))


class ProviderRegressionCollectionTests(unittest.TestCase):
    def test_all_reported_controls_retain_their_compiled_and_raw_evidence(self) -> None:
        WORK.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=WORK) as temporary:
            root = Path(temporary)
            output = root / "gate"
            output.mkdir()
            controls = [root / f"control-{index}" for index in range(4)]
            expected = set()
            for control in controls:
                control.mkdir()
                for name, contents in (("receipt.json", b"{}\n"), ("fixture", b"compiled fixture"),
                                       ("execution.log", b"guarded metadata rejected\n")):
                    artifact = control / name
                    artifact.write_bytes(contents)
                    expected.add(str(artifact))
            retained = GATE.Retained(output)
            context = SimpleNamespace(output=output, retained=retained)
            result = GATE.subprocess.CompletedProcess([], 0,
                ("\n".join(map(str, controls)) + "\n").encode(), b"")
            with mock.patch.object(GATE, "PROVIDER_REGRESSIONS", ("frame_bounds.py",)), \
                    mock.patch.object(GATE, "run", return_value=result):
                report = GATE.provider_regressions(context, {"cargo_home": "cargo", "registry_source": "source"})
            self.assertEqual(report["lanes"]["frame_bounds.py"]["unmet"], [])
            self.assertTrue(expected.issubset(retained.files), expected - retained.files.keys())


class ArgumentTests(unittest.TestCase):
    def test_cohort_and_development_products_are_exclusive(self) -> None:
        base = ["run", "--provider-vendor", "p", "--dependency-vendor", "d", "--output", "o"]
        GATE.parse_arguments([*base, "--static-preparation", "s", "--dynamic-qualification", "q"])
        GATE.parse_arguments([*base, "--development-static-sysroot", "s", "--development-dynamic-sysroot", "q"])
        GATE.parse_arguments([*base, "--allocator-evidence", "native-shadow",
                              "--development-static-sysroot", "s", "--development-dynamic-sysroot", "q"])
        for extra in (["--static-preparation", "s"],
                      ["--allocator-evidence", "native-shadow", "--static-preparation", "s",
                       "--dynamic-qualification", "q"],
                      ["--static-preparation", "s", "--dynamic-qualification", "q", "--development-static-sysroot", "x"],
                      []):
            with self.subTest(extra=extra), self.assertRaises(SystemExit), \
                    mock.patch("sys.stderr"):
                GATE.parse_arguments([*base, *extra])


class ReceiptReaderTests(unittest.TestCase):
    """The gate reader rejects every receipt that no longer proves the gate."""

    def setUp(self) -> None:
        WORK.mkdir(parents=True, exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(dir=WORK)
        root = Path(self.temporary.name)
        self.evidence = root / "candidate.stdout"
        self.evidence.write_bytes(b"ok\n")
        provider = root / "provider"
        provider.mkdir()
        archive = provider / "libcrabc-unwind.a"
        archive.write_bytes(b"provider archive\n")
        provenance = provider / "provenance.json"
        provider_record = {"archive": {"name": archive.name, "sha256": GATE.sha256_file(archive)}}
        provenance.write_text(json.dumps(provider_record))
        self.provider = {
            "archive": {"path": str(archive), "sha256": GATE.sha256_file(archive)},
            "provenance": {"path": str(provenance), "sha256": GATE.sha256_file(provenance)},
            "record": provider_record, "defined_unwind_abi": [],
        }
        link_receipt = root / "candidate.crabc-owned-rust-link.json"
        link_receipt.write_text(json.dumps({"provider_archive": self.provider["archive"]}))
        self.product_paths = {}
        self.products = {}
        for label in GATE.UNWIND_PRODUCTS:
            paths = {}
            for mode in ("static", "dynamic"):
                product = root / label / mode
                product.mkdir(parents=True)
                manifest = product / "manifest.json"
                manifest.write_bytes(f"{label} {mode}\n".encode())
                paths[mode] = product
            self.product_paths[label] = paths
            self.products[label] = self.snapshot_product_pair(label, paths["static"], paths["dynamic"])
        self.cohort = {"request": {"static_preparation": "s.json", "dynamic_qualification": "q.json"},
                       "evidence": {"source": "x"}}
        self.record = {
            "schema": GATE.SCHEMA, "gate": GATE.GATE, "source_sha256": "a" * 64, "qualifying": True,
            "cohort": self.cohort, "passed": True, "unmet_conditions": [],
            "toolchain": {"rustc_vv": "test-compiler",
                          "native_compiler_tools": GATE.product_evidence.source_native_compiler_tool_records()}, "provider": self.provider, "products": self.products,
            "gates": {
                gate: {"lanes": {lane: {"unmet": []} for lane in lanes}}
                for gate, lanes in {
                    "rust-std": ("stock-std",),
                    "rust-std-dependent": ("stock-std",),
                    "lto": ("A", "B", "C", "D"),
                    "lto-native-facade": ("control-o3", "fat-lto", "stock-std-fat"),
                }.items()
            },
            "unwind": {label: {"unmet": [], "cross_dso": {
                origin: {"unmet": []} for origin in ("stock-std", "build-std")}}
                for label in GATE.UNWIND_PRODUCTS},
            "provider_regressions": {"lanes": {script: {"unmet": []} for script in GATE.PROVIDER_REGRESSIONS}},
            "retained_files": {str(self.evidence): GATE.sha256_file(self.evidence),
                               str(archive): GATE.sha256_file(archive),
                               str(link_receipt): GATE.sha256_file(link_receipt)},
        }
        oracle_lane = root / "gates/lto/A"
        oracle_lane.mkdir(parents=True)
        self.oracle_inputs = {}
        for name in ("crt-start", "crt-prologue", "crtbegin", "libssp", "libgcc", "libgcc-eh",
                     "pthread", "libc", "crtend", "crt-epilogue"):
            artifact = oracle_lane / name
            artifact.write_bytes(b"!<arch>\n" if name in ("libssp", "libgcc", "libgcc-eh", "pthread", "libc")
                                 else name.encode())
            self.oracle_inputs[name] = artifact
        for filename in ("static.o", "musl-static"):
            (oracle_lane / filename).write_bytes(filename.encode())
        trace = [str(self.oracle_inputs[name]) for name in ("crt-start", "crt-prologue", "crtbegin")]
        trace += [str(oracle_lane / "static.o")]
        trace += [str(self.oracle_inputs[name]) for name in ("crtend", "crt-epilogue")]
        trace_path = oracle_lane / "step1.stdout"
        trace_path.write_text("".join("trace: " + row + "\n" for row in trace))
        identity = lambda artifact: {"path": str(artifact), "sha256": GATE.sha256_file(artifact)}
        steps = [{"command": command, "returncode": 0} for command in GATE._oracle_static_commands(oracle_lane)]
        steps[1]["stdout"] = identity(trace_path)
        self.record["gates"]["lto"]["lanes"]["A"].update({
            "oracle_inputs": {name: identity(artifact) for name, artifact in self.oracle_inputs.items()},
            "object": identity(oracle_lane / "static.o"), "executable": identity(oracle_lane / "musl-static"),
            "steps": steps,
        })
        for artifact in (*self.oracle_inputs.values(), oracle_lane / "static.o", oracle_lane / "musl-static", trace_path):
            self.record["retained_files"][str(artifact)] = GATE.sha256_file(artifact)
        self.record["gates"]["rust-std"]["lanes"]["stock-std"]["candidate_build"] = {
            "link_receipt": {"path": str(link_receipt), "sha256": GATE.sha256_file(link_receipt)}}
        for label in GATE.UNWIND_PRODUCTS:
            cleanup_receipt = root / label / "receipt.json"
            cleanup_receipt.write_text("{}\n")
            digest = GATE.sha256_file(cleanup_receipt)
            self.record["unwind"][label]["receipt"] = {"path": str(cleanup_receipt), "sha256": digest}
            self.record["retained_files"][str(cleanup_receipt)] = digest
        self.receipt = root / "receipt.json"
        qualification = mock.MagicMock()
        qualification.QualificationError = DYNAMIC_QUALIFICATION.QualificationError
        seal = mock.MagicMock()
        seal.product_source_digest.return_value = "a" * 64
        seal.same_evidence.side_effect = SOURCE_SEAL.same_evidence
        self.patches = [
            mock.patch.object(GATE, "_oracle_static_inputs", return_value=self.oracle_inputs),
            mock.patch.dict(sys.modules, {"owned_dynamic_qualification": qualification, "source_seal": seal}),
            mock.patch.object(GATE, "cohort_products",
                              side_effect=lambda *_: (copy.deepcopy(self.cohort), self.product_paths)),
            mock.patch.object(GATE, "product_pair", side_effect=self.snapshot_product_pair),
            mock.patch.object(GATE.owned_cleanup, "provider_snapshot", return_value=copy.deepcopy(self.provider)),
            mock.patch.object(GATE.installed_backtrace, "owned_receipt", return_value={}),
        ]
        for patch in self.patches:
            patch.start()

    def tearDown(self) -> None:
        for patch in reversed(self.patches):
            patch.stop()
        self.temporary.cleanup()

    def validate(self, record: dict[str, object]) -> dict[str, object]:
        self.receipt.unlink(missing_ok=True)
        # The runner writes sorted keys; the reader must not depend on order.
        self.receipt.write_text(json.dumps(record, sort_keys=True))
        return GATE.validate_receipt(GATE.ROOT, self.receipt)

    @staticmethod
    def snapshot_product_pair(label: str, static: Path, dynamic: Path) -> dict[str, object]:
        return {
            "label": label,
            "static": {"root": str(static), "manifest": {"path": str(static / "manifest.json"),
                                                      "sha256": GATE.sha256_file(static / "manifest.json")}},
            "dynamic": {"root": str(dynamic), "manifest": {"path": str(dynamic / "manifest.json"),
                                                         "sha256": GATE.sha256_file(dynamic / "manifest.json")}},
        }

    def test_complete_current_receipt_is_read(self) -> None:
        self.assertTrue(self.validate(self.record)["passed"])

    def test_missing_frozen_consumer_lane_fails_closed(self) -> None:
        record = copy.deepcopy(self.record)
        del record["gates"]["lto"]["lanes"]["D"]
        with self.assertRaisesRegex(GATE.GateError, "lto.*lanes"):
            self.validate(record)

    def test_missing_cross_dso_consumer_fails_closed(self) -> None:
        record = copy.deepcopy(self.record)
        del record["unwind"]["extracted"]["cross_dso"]["build-std"]
        with self.assertRaisesRegex(GATE.GateError, "cross-DSO"):
            self.validate(record)

    def test_cross_dso_failure_fails_even_if_parent_summary_is_empty(self) -> None:
        record = copy.deepcopy(self.record)
        record["unwind"]["primary"]["cross_dso"]["stock-std"]["unmet"] = ["execution failed"]
        with self.assertRaisesRegex(GATE.GateError, "cross-DSO"):
            self.validate(record)

    def test_rehashed_oracle_trace_rejects_a_foreign_archive_member(self) -> None:
        lane = self.receipt.parent / "gates/lto/A"
        trace = lane / "step1.stdout"
        trace.write_text(trace.read_text() + "trace: /foreign/libc.a(member.o)\n")
        self.record["gates"]["lto"]["lanes"]["A"]["steps"][1]["stdout"]["sha256"] = GATE.sha256_file(trace)
        self.record["retained_files"][str(trace)] = GATE.sha256_file(trace)
        with self.assertRaisesRegex(GATE.GateError, "linker trace"):
            self.validate(self.record)

    def test_rehashed_oracle_build_cannot_link_another_object(self) -> None:
        self.record["gates"]["lto"]["lanes"]["A"]["steps"][1]["command"][-4] = "/foreign/object.o"
        with self.assertRaisesRegex(GATE.GateError, "oracle build commands"):
            self.validate(self.record)

    def test_changed_nested_cleanup_evidence_fails_even_when_summary_passes(self) -> None:
        with mock.patch.object(GATE.installed_backtrace, "owned_receipt",
                               side_effect=GATE.owned_cleanup.OwnedCleanupError("stock static stdout changed")):
            with self.assertRaisesRegex(GATE.GateError, "cleanup evidence.*stdout changed"):
                self.validate(self.record)

    def test_cleanup_reader_receives_each_physical_product_pair(self) -> None:
        self.validate(self.record)
        expected = [mock.call(Path(self.record["unwind"][label]["receipt"]["path"]), self.products[label])
                    for label in GATE.UNWIND_PRODUCTS]
        self.assertEqual(GATE.installed_backtrace.owned_receipt.call_args_list, expected)

    def test_current_receipt_accepts_reproduction_cohort_product(self) -> None:
        reproduction = self.receipt.parent / "reproduction"
        self.product_paths["reproduction"] = {}
        for mode in ("static", "dynamic"):
            product = reproduction / mode
            product.mkdir(parents=True)
            (product / "manifest.json").write_bytes(f"reproduction {mode}\n".encode())
            self.product_paths["reproduction"][mode] = product
        self.assertTrue(self.validate(self.record)["passed"])

    def test_rehashed_provider_archive_cannot_replace_selected_archive(self) -> None:
        alternate = self.receipt.parent / "alternate-provider"
        alternate.mkdir()
        substitute = alternate / "libcrabc-unwind.a"
        substitute.write_bytes(b"different provider archive\n")
        provider = copy.deepcopy(self.provider)
        provider["archive"] = {"path": str(substitute), "sha256": GATE.sha256_file(substitute)}
        provider["record"]["archive"]["sha256"] = GATE.sha256_file(substitute)
        provenance = alternate / "provenance.json"
        provenance.write_text(json.dumps(provider["record"]))
        provider["provenance"] = {"path": str(provenance), "sha256": GATE.sha256_file(provenance)}
        record = {**self.record, "provider": provider,
                  "retained_files": {**self.record["retained_files"], str(substitute): GATE.sha256_file(substitute),
                                     str(provenance): GATE.sha256_file(provenance)}}
        with self.assertRaisesRegex(GATE.GateError, "provider"):
            self.validate(record)

    def test_rehashed_canonical_provider_conflicts_with_retained_link_receipt(self) -> None:
        archive = Path(self.provider["archive"]["path"])
        archive.write_bytes(b"different provider archive\n")
        provider = copy.deepcopy(self.provider)
        provider["archive"]["sha256"] = GATE.sha256_file(archive)
        provider["record"]["archive"]["sha256"] = GATE.sha256_file(archive)
        provenance = Path(provider["provenance"]["path"])
        provenance.write_text(json.dumps(provider["record"]))
        provider["provenance"]["sha256"] = GATE.sha256_file(provenance)
        record = {**self.record, "provider": provider,
                  "retained_files": {**self.record["retained_files"], str(archive): GATE.sha256_file(archive)}}
        with mock.patch.object(GATE.owned_cleanup, "provider_snapshot", return_value=copy.deepcopy(provider)):
            with self.assertRaisesRegex(GATE.GateError, "link receipt"):
                self.validate(record)

    def test_rehashed_product_manifest_cannot_replace_cohort_product(self) -> None:
        alternate = self.receipt.parent / "alternate-product"
        alternate.mkdir()
        substitute = alternate / "manifest.json"
        substitute.write_bytes(b"different product\n")
        products = copy.deepcopy(self.products)
        products["primary"]["static"]["root"] = str(alternate)
        products["primary"]["static"]["manifest"] = {"path": str(substitute),
                                                       "sha256": GATE.sha256_file(substitute)}
        record = {**self.record, "products": products,
                  "retained_files": {**self.record["retained_files"], str(substitute): GATE.sha256_file(substitute)}}
        with self.assertRaisesRegex(GATE.GateError, "product"):
            self.validate(record)

    def test_failure_modes_fail_closed(self) -> None:
        cases = {
            "development products": {"qualifying": False},
            "stale source": {"source_sha256": "b" * 64},
            "failed lane": {"gates": {**self.record["gates"],
                                      "lto": {"lanes": {"D": {"unmet": ["lto/D: build-failed"]}}}}},
            "missing frozen gate": {"gates": {gate: self.record["gates"][gate] for gate in GATE.FROZEN_GATES[:-1]}},
            "extracted unwind omitted": {"unwind": {"primary": {"unmet": []}}},
            "failed unwind": {"unwind": {"primary": {"unmet": []}, "extracted": {"unmet": ["cleanup"]}}},
            "no retained evidence": {"retained_files": {}},
            "failed provider regression": {"provider_regressions": {"lanes": {
                script: {"unmet": ["exit 1"] if script == "frame_bounds.py" else []}
                for script in GATE.PROVIDER_REGRESSIONS}}},
        }
        for description, change in cases.items():
            with self.subTest(description), self.assertRaises(GATE.GateError):
                self.validate({**self.record, **change})

    def test_failed_receipt_names_its_unmet_conditions(self) -> None:
        failed = {**self.record, "passed": False, "unmet_conditions": ["lto/D: build-failed"]}
        with self.assertRaisesRegex(GATE.GateError, "did not pass: lto/D: build-failed"):
            self.validate(failed)

    def test_changed_retained_bytes_or_cohort_fail_closed(self) -> None:
        self.evidence.write_bytes(b"changed\n")
        with self.assertRaisesRegex(GATE.GateError, "evidence changed"):
            self.validate(self.record)
        self.evidence.write_bytes(b"ok\n")
        with mock.patch.object(GATE, "cohort_products", return_value=({"request": {}, "evidence": {}}, {})):
            with self.assertRaisesRegex(GATE.GateError, "cohort changed"):
                self.validate(self.record)

    def test_cohort_resumes_across_a_harness_only_commit(self) -> None:
        seal = {"revision": "1" * 40, "content_sha256": "c" * 64}
        record = {**self.record, "cohort": {**self.cohort, "evidence": {"source": seal}}}
        for revision, content, accepted in (("2" * 40, "c" * 64, True), ("2" * 40, "d" * 64, False)):
            recomputed = {**self.cohort, "evidence": {"source": {"revision": revision, "content_sha256": content}}}
            with self.subTest(content=content), \
                    mock.patch.object(GATE, "cohort_products", return_value=(recomputed, self.product_paths)):
                if accepted:
                    self.assertTrue(self.validate(record)["passed"])
                else:
                    with self.assertRaisesRegex(GATE.GateError, "cohort changed"):
                        self.validate(record)

    def test_removed_physical_cohort_fails_as_a_gate_error(self) -> None:
        qualification = self.receipt.parent / "qualification.json"
        qualification.write_text("{}\n")
        cohort = copy.deepcopy(self.cohort)
        cohort["request"]["dynamic_qualification"] = qualification.relative_to(ROOT).as_posix()
        record = {**self.record, "cohort": cohort}

        def read_cohort(*_paths: Path) -> tuple[dict[str, object], dict[str, object]]:
            DYNAMIC_QUALIFICATION.digest(qualification)
            return copy.deepcopy(cohort), self.product_paths

        with mock.patch.object(GATE, "cohort_products", side_effect=read_cohort):
            self.validate(record)
            qualification.unlink()
            with self.assertRaisesRegex(GATE.GateError, "cohort evidence.*missing or unsafe"):
                self.validate(record)

    def test_removed_retained_artifact_fails_closed(self) -> None:
        self.validate(self.record)
        self.evidence.unlink()
        with self.assertRaisesRegex(GATE.GateError, "evidence changed"):
            self.validate(self.record)


if __name__ == "__main__":
    unittest.main()
