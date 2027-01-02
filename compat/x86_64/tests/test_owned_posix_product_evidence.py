#!/usr/bin/env python3
"""Tamper tests for one owned POSIX product link-evidence boundary."""

from __future__ import annotations

import hashlib
import copy
import importlib.util
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from product_fixture import bitmap_provider_archive, bitmap_provider_elf, debug_bitmap_provenance, legacy_provider_elf, requires_debug_dynamic_product

TEST_ENVIRONMENT = "linux-x86_64"


ROOT = Path(__file__).resolve().parents[3]
if str(ROOT / "compat" / "x86_64") not in sys.path:
    sys.path.insert(0, str(ROOT / "compat" / "x86_64"))
MODULE_PATH = ROOT / "compat" / "x86_64" / "owned_posix_product_evidence.py"
SPEC = importlib.util.spec_from_file_location("owned_posix_product_evidence_test", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
evidence = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = evidence
SPEC.loader.exec_module(evidence)
import owned_posix_product_evidence as consumer_evidence

OS_TEST_MODULE_PATH = ROOT / "compat" / "x86_64" / "owned_os_test.py"
OS_TEST_SPEC = importlib.util.spec_from_file_location("owned_os_test_product_mode_test", OS_TEST_MODULE_PATH)
assert OS_TEST_SPEC is not None and OS_TEST_SPEC.loader is not None
os_test = importlib.util.module_from_spec(OS_TEST_SPEC)
sys.modules[OS_TEST_SPEC.name] = os_test
OS_TEST_SPEC.loader.exec_module(os_test)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sealed_elf(linkage: str, interpreter_path: str = evidence.INTERPRETER) -> bytes:
    """Minimal ELF64 byte fixture for the replay reader, never executable."""
    dynamic = linkage in {"pie", "non-pie"}
    elf_type = 3 if linkage in {"static-pie", "pie"} else 2
    interpreter = interpreter_path.encode() + b"\0" if dynamic else b""
    strings = b"\0libc.so\0/usr/lib\0" if dynamic else b""
    dynamic_entries = (
        struct.pack("<qQ", 5, 0x400040)
        + struct.pack("<qQ", 10, len(strings))
        + struct.pack("<qQ", 1, 1)
        + struct.pack("<qQ", 29, len(b"\0libc.so\0"))
        + struct.pack("<qQ", 0, 0)
        if dynamic else b""
    )
    data = bytearray(768)
    data[:16] = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    data[16:64] = struct.pack(
        "<HHIQQQIHHHHHH", elf_type, evidence.NATIVE_ELF_MACHINE, 1, 0, 64 if dynamic else 0,
        0, 0, 64, 56, 3 if dynamic else 0, 0, 0, 0,
    )
    if dynamic:
        data[64:120] = struct.pack("<IIQQQQQQ", 3, 4, 256, 0, 0, len(interpreter), len(interpreter), 1)
        data[120:176] = struct.pack("<IIQQQQQQ", 1, 4, 256, 0x400000, 0, 256, 256, 0x1000)
        data[176:232] = struct.pack("<IIQQQQQQ", 2, 4, 384, 0x400080, 0, len(dynamic_entries), len(dynamic_entries), 8)
        data[256:256 + len(interpreter)] = interpreter
        data[320:320 + len(strings)] = strings
        data[384:384 + len(dynamic_entries)] = dynamic_entries
    return bytes(data)


def sealed_shared_elf(soname: str) -> bytes:
    """Add a real DT_SONAME to the bounded dynamic ELF byte fixture."""
    data = bytearray(sealed_elf("pie"))
    strings = b"\0libc.so\0/usr/lib\0" + soname.encode("ascii") + b"\0"
    data[320:320 + len(strings)] = strings
    struct.pack_into("<Q", data, 408, len(strings))
    struct.pack_into("<qQ", data, 448, 14, len(b"\0libc.so\0/usr/lib\0"))
    struct.pack_into("<qQ", data, 464, 0, 0)
    struct.pack_into("<QQ", data, 208, 96, 96)
    return bytes(data)


def loader_dynamic_elf(*, section_headers: bool = True, post_null: bool = False,
                       flags: int = 0, dynamic_segments: int = 1,
                       string_table_address: int | None = None,
                       ambiguous_string_mapping: bool = False,
                       textrel_tag: bool = False, interpreter: bool = False,
                       self_relocation_only: bool = False,
                       elf_type: int = 3) -> bytes:
    """Build a byte-only ELF whose loader and section metadata may disagree.

    The retained reader must follow the loader-visible ``PT_DYNAMIC`` table.
    When present, the section table deliberately advertises benign facts after
    ``DT_NULL`` so it cannot be used as an alternate authority.
    """
    load_offset, strings_offset, dynamic_offset = 256, 320, 448
    load_address = 0x400000
    strings = b"\0" if self_relocation_only else b"\0libforeign.so\0/bad\0"
    owned_interpreter = evidence.INTERPRETER.encode() + b"\0"
    string_address = load_address + strings_offset - load_offset
    if string_table_address is not None:
        string_address = string_table_address
    entries = [
        (5, string_address),  # DT_STRTAB
        (10, len(strings)),   # DT_STRSZ
    ]
    if self_relocation_only:
        entries.extend(((7, load_address + dynamic_offset - load_offset), (8, 24)))  # DT_RELA, DT_RELASZ
    else:
        rpath_offset = len(b"\0libforeign.so\0")
        entries.extend(((1, 1), (15, rpath_offset)))  # DT_NEEDED, DT_RPATH
    entries.extend(((30, flags), (0, 0)))  # DT_FLAGS, DT_NULL
    if textrel_tag:
        entries.insert(-1, (22, 0))  # DT_TEXTREL
    if post_null:
        rpath_offset = len(b"\0libforeign.so\0")
        entries.extend(((1, 1), (29, rpath_offset), (0, 0)))
    load_size = max(320, dynamic_offset + len(entries) * 16 - load_offset)
    programs = [(1, 4, load_offset, load_address, load_size, load_size, 0x1000)]
    programs.extend((2, 4, dynamic_offset, load_address + dynamic_offset - load_offset,
                     len(entries) * 16, len(entries) * 16, 8) for _ in range(dynamic_segments))
    if ambiguous_string_mapping:
        programs.append((1, 4, load_offset + 1, load_address, 100, 100, 0x1000))
    if interpreter:
        programs.append((3, 4, 1120, 0, len(owned_interpreter), len(owned_interpreter), 1))

    data = bytearray(1200)
    data[:16] = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    section_offset = 928 if section_headers else 0
    data[16:64] = struct.pack(
        "<HHIQQQIHHHHHH", elf_type, 62, 1, 0, 64, section_offset, 0,
        64, 56, len(programs), 64 if section_headers else 0, 2 if section_headers else 0, 0,
    )
    for index, (kind, flags_value, offset, address, size, memory_size, alignment) in enumerate(programs):
        data[64 + index * 56:120 + index * 56] = struct.pack(
            "<IIQQQQQQ", kind, flags_value, offset, address, 0, size, memory_size, alignment
        )
    data[strings_offset:strings_offset + len(strings)] = strings
    for index, entry in enumerate(entries):
        struct.pack_into("<qQ", data, dynamic_offset + index * 16, *entry)
    if interpreter:
        data[1120:1120 + len(owned_interpreter)] = owned_interpreter
    if section_headers:
        fake_strings_offset, fake_dynamic_offset = 672, 736
        fake_strings = b"\0libc.so\0/usr/lib\0"
        data[fake_strings_offset:fake_strings_offset + len(fake_strings)] = fake_strings
        for index, entry in enumerate(((0, 0), (1, 1), (29, len(b"\0libc.so\0")), (0, 0))):
            struct.pack_into("<qQ", data, fake_dynamic_offset + index * 16, *entry)
        data[928:992] = struct.pack(
            "<IIQQQQIIQQ", 0, 3, 0, 0, fake_strings_offset, len(fake_strings), 0, 0, 1, 0
        )
        data[992:1056] = struct.pack(
            "<IIQQQQIIQQ", 0, 6, 0, 0, fake_dynamic_offset, 64, 0, 0, 8, 16
        )
    return bytes(data)


def incongruent_dynamic_elf() -> bytes:
    """Put benign entries at ``p_offset`` and foreign entries at ``p_vaddr``.

    The loader follows the dynamic segment's virtual address through the first
    load segment.  A reader that opens only ``p_offset`` would instead see the
    second, benign table and accept this sectionless artifact.
    """
    data = bytearray(1200)
    load_offset, load_address = 256, 0x400000
    actual_strings = b"\0libforeign.so\0/bad\0"
    benign_offset, benign_address = 640, 0x500000
    benign_strings = b"\0libc.so\0/usr/lib\0"
    actual_dynamic_offset, recorded_dynamic_offset = 448, 736
    dynamic_size = 80
    interpreter = b"/lib/ld-crabc-x86_64.so.1\0"
    programs = (
        (1, 4, load_offset, load_address, 320, 320, 0x1000),
        (1, 4, benign_offset, benign_address, 128, 128, 0x1000),
        (2, 4, recorded_dynamic_offset, load_address + actual_dynamic_offset - load_offset,
         dynamic_size, dynamic_size, 8),
        (3, 4, 1120, 0, len(interpreter), len(interpreter), 1),
    )
    data[:16] = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    data[16:64] = struct.pack(
        "<HHIQQQIHHHHHH", 3, 62, 1, 0, 64, 0, 0, 64, 56, len(programs), 0, 0, 0
    )
    for index, program in enumerate(programs):
        kind, flags, offset, address, size, memory_size, alignment = program
        data[64 + index * 56:120 + index * 56] = struct.pack(
            "<IIQQQQQQ", kind, flags, offset, address, 0, size, memory_size, alignment
        )
    data[320:320 + len(actual_strings)] = actual_strings
    data[672:672 + len(benign_strings)] = benign_strings
    actual_entries = (
        (5, load_address + 320 - load_offset), (10, len(actual_strings)),
        (1, 1), (15, len(b"\0libforeign.so\0")), (0, 0),
    )
    benign_entries = (
        (5, benign_address + 672 - benign_offset), (10, len(benign_strings)),
        (1, 1), (29, len(b"\0libc.so\0")), (0, 0),
    )
    for index, entry in enumerate(actual_entries):
        struct.pack_into("<qQ", data, actual_dynamic_offset + index * 16, *entry)
    for index, entry in enumerate(benign_entries):
        struct.pack_into("<qQ", data, recorded_dynamic_offset + index * 16, *entry)
    data[1120:1120 + len(interpreter)] = interpreter
    return bytes(data)


class SourcePinnedProducerToolsTests(unittest.TestCase):
    def test_dynamic_allocator_record_decodes_and_rejects_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "record.json"
            path.write_text('{"allocator_backend":"bitmap","dependency_graph":{"bitmap_allocator_selected":true,"native_allocator_selected":false}}')
            record = evidence._dynamic_allocator_record(path)
            self.assertIs(record.backend, evidence.AllocatorBackend.BITMAP)
            self.assertIs(record.bitmap_selected, True)
            self.assertIs(record.native_unselected, True)
            path.write_text('{"allocator_backend":"bitmap","allocator_backend":"accepted-' 'c"}')
            with self.assertRaises(evidence.ProductEvidenceError):
                evidence._dynamic_allocator_record(path)

    def test_dynamic_allocator_record_rejects_malformed_fields(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "record.json"
            for field, invalid in (("allocator_backend", "other"), ("allocator_backend", None),
                                   ("allocator_lifecycle_test_audit", 0), ("schema", False),
                                   ("payload_files", []), ("payload_files", {"lib": 1})):
                with self.subTest(field=field, invalid=invalid):
                    path.write_text(json.dumps({field: invalid}))
                    with self.assertRaises(evidence.ProductEvidenceError):
                        evidence._dynamic_allocator_record(path)
            for backend in ("accepted-" "c", "pinned-c-evidence", "native-shadow", "native", "bitmap"):
                path.write_text(json.dumps({"allocator_backend": backend}))
                self.assertEqual(evidence._dynamic_allocator_record(path).backend.value, backend)

    def test_source_tool_manifest_requires_the_current_compiler_identity(self) -> None:
        paths = evidence.native_compiler_tool_paths()
        files = {record["path"]: {"path": record["path"], "sha256": "a" * 64}
                 for record in paths.values()}
        compiler = paths["rustc"]["path"]
        with tempfile.TemporaryDirectory() as temporary:
            manifest = Path(temporary) / "image-inputs.json"
            with mock.patch.object(evidence, "SOURCE_NATIVE_IMAGE_MANIFEST", manifest):
                manifest.write_text(json.dumps({"files": files}))
                current = evidence.source_native_compiler_tool_records()
                self.assertEqual(current["rustc"], {**paths["rustc"], "sha256": "a" * 64})
                missing = {path: record for path, record in files.items() if path != compiler}
                malformed = {**files, compiler: {"path": compiler, "sha256": "invalid"}}
                wrong_path = {**files, compiler: {"path": "/other/rustc", "sha256": "a" * 64}}
                for records in ({}, missing, malformed, wrong_path):
                    with self.subTest(records=records):
                        manifest.write_text(json.dumps({"files": records}))
                        with self.assertRaisesRegex(evidence.ProductEvidenceError, "source-native image manifest omits"):
                            evidence.source_native_compiler_tool_records()

    def test_arm_linker_receipts_require_the_source_pin_without_live_tools(self) -> None:
        expected = {"path": "/usr/bin/mold", "sha256": "a" * 64}
        with mock.patch.object(evidence, "ARCH", "aarch64"), \
             mock.patch.object(evidence.native_build_tools, "MOLD", Path(expected["path"])), \
             mock.patch.object(evidence, "source_native_compiler_tool_records", return_value={"linker": expected}), \
             mock.patch.object(evidence, "_physical_executable", side_effect=AssertionError("live tool accessed")), \
             mock.patch.object(evidence, "_recorded_file", side_effect=AssertionError("live tool accessed")):
            self.assertEqual(evidence._check_linker(expected, ROOT / "receipt"), expected["path"])
            self.assertEqual(evidence._retained_linker(expected, expected), expected["path"])
            forged = {**expected, "sha256": "b" * 64}
            with self.assertRaises(evidence.ProductEvidenceError):
                evidence._check_linker(forged, ROOT / "receipt")
            with self.assertRaises(evidence.ProductEvidenceError):
                evidence._retained_linker(forged, forged)

    def test_retained_tools_use_source_pins_without_live_image_tools(self) -> None:
        for arch in ("x86_64", "aarch64"):
            with self.subTest(arch=arch), \
                 mock.patch.object(evidence, "TARGET", f"{arch}-unknown-linux-musl"), \
                 mock.patch.object(evidence, "SOURCE_NATIVE_IMAGE_MANIFEST", ROOT / "compat/x86_64" / (
                     "owned_resolver_alias_image_inputs_aarch64.json" if arch == "aarch64"
                     else "owned_resolver_alias_image_inputs.json")), \
                 mock.patch.object(evidence.native_build_tools, "CARGO_LINKER", Path(f"/usr/local/bin/crabc-{arch}-mold-gcc")), \
                 mock.patch.object(evidence.native_rustc, "compiler_path", side_effect=AssertionError("live compiler accessed")), \
                 mock.patch.object(evidence, "_physical_executable", side_effect=AssertionError("live tool accessed")):
                expected = evidence.source_native_compiler_tool_records()
                self.assertEqual(evidence.validate_native_compiler_tool_records(expected), expected)
                for name in expected:
                    altered = copy.deepcopy(expected)
                    altered[name]["sha256"] = "0" * 64
                    with self.subTest(tool=name), self.assertRaises(evidence.ProductEvidenceError):
                        evidence.validate_native_compiler_tool_records(altered)


class OwnedPosixProductEvidenceTests(unittest.TestCase):
    """Use files with injected ELF inspections; this is not a native build test."""

    def setUp(self) -> None:
        temporary_root = ROOT / ".work" / evidence.ARCH / "tmp"
        temporary_root.mkdir(parents=True, exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(
            prefix="owned-posix-product-evidence.", dir=temporary_root
        )
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.workload = self.put("workload.o", b"one owned workload object\n")
        self.executable = self.put("consumer", sealed_elf("pie"))
        self.linker = self.put("tools/mold", b"sealed linker bytes\n")
        os.chmod(self.linker, 0o755)
        self.initialize_compiler_tools()
        self.static = self.install_static()
        self.dynamic = self.install_dynamic()

    def initialize_compiler_tools(self) -> None:
        original_mold = evidence.native_build_tools.MOLD
        self.original_mold = original_mold
        evidence.native_build_tools.MOLD = self.linker
        self.addCleanup(setattr, evidence.native_build_tools, "MOLD", original_mold)
        paths = evidence.native_compiler_tool_paths()
        self.compiler_tools = {
            name: {**identity, "sha256": hashlib.sha256(name.encode()).hexdigest()}
            for name, identity in paths.items()
        }
        self.source_tools_patch = mock.patch.object(
            evidence, "source_native_compiler_tool_records", return_value=self.compiler_tools
        )
        self.source_tools_patch.start()
        self.addCleanup(self.source_tools_patch.stop)
        consumer_tools_patch = mock.patch.object(
            consumer_evidence, "source_native_compiler_tool_records", return_value=self.compiler_tools
        )
        consumer_tools_patch.start()
        self.addCleanup(consumer_tools_patch.stop)

    def test_mold_trace_normalization_removes_only_its_known_prefix(self) -> None:
        raw = ["trace: /input/object.o", "trace: trace: /input/archive.a(member.o)", "/input/direct.o"]
        self.assertEqual(evidence.semantic_link_trace(raw), [
            "/input/object.o", "trace: /input/archive.a(member.o)", "/input/direct.o",
        ])

    def test_native_compiler_tool_records_bind_the_known_four_tools(self) -> None:
        tools = copy.deepcopy(self.compiler_tools)
        self.assertEqual(set(tools), {"rustc_wrapper", "linker", "cargo_linker", "rustc"})
        self.assertEqual(evidence.validate_native_compiler_tool_records(tools), tools)
        with mock.patch.object(evidence, "native_compiler_tool_records", return_value=tools):
            self.assertEqual(evidence.validate_current_native_compiler_tool_records(tools), tools)
        command = [tools["rustc_wrapper"]["path"], tools["rustc"]["path"], "--version"]
        self.assertEqual(evidence.validate_native_rustc_command(command, tools), command)
        final_link = [*command, "-C", f"linker={tools['cargo_linker']['path']}"]
        self.assertEqual(evidence.validate_native_rustc_command(final_link, tools), final_link)

    def test_native_compiler_tool_records_reject_wrong_paths_and_hashes(self) -> None:
        for name in ("rustc_wrapper", "linker", "cargo_linker", "rustc"):
            for field in ("path", "sha256"):
                changed = copy.deepcopy(self.compiler_tools)
                changed[name][field] = "/wrong/tool" if field == "path" else "0" * 64
                with self.subTest(tool=name, field=field), self.assertRaisesRegex(
                    evidence.ProductEvidenceError, f"native producer tools omit {name}"
                ):
                    evidence.validate_native_compiler_tool_records(changed)

    def test_native_rustc_argv_rejects_wrong_wrapper_and_inner_compiler(self) -> None:
        tools = self.compiler_tools
        command = [tools["rustc_wrapper"]["path"], tools["rustc"]["path"], "--version"]
        for index in (0, 1):
            changed = list(command)
            changed[index] = "/wrong/compiler"
            with self.subTest(index=index), self.assertRaisesRegex(
                evidence.ProductEvidenceError, "sealed kache/rustc pair"
            ):
                evidence.validate_native_rustc_command(changed, tools)

    def test_native_rustc_argv_rejects_a_non_mold_target_linker(self) -> None:
        tools = self.compiler_tools
        command = [tools["rustc_wrapper"]["path"], tools["rustc"]["path"],
                   "--test", "source.rs", "-C", "linker=/usr/bin/ld.lld"]
        with self.assertRaisesRegex(evidence.ProductEvidenceError, "sealed mold GCC linker"):
            evidence.validate_native_rustc_command(command, tools)

    def test_retained_elf_reader_parses_rehashed_dynamic_metadata_without_a_host_tool(self) -> None:
        path = self.put("shared", sealed_shared_elf("libfixture.so"))
        with mock.patch.object(evidence.subprocess, "run", side_effect=AssertionError("host ELF tool ran")):
            facts = evidence.retained_elf_facts(path, machine_id=evidence.NATIVE_ELF_MACHINE)
        self.assertEqual(
            facts,
            {"type": 3, "machine": evidence.NATIVE_ELF_MACHINE, "interpreters": [evidence.INTERPRETER],
             "dynamic": True, "needed": ["libc.so"], "runpaths": ["/usr/lib"], "rpaths": [],
             "sonames": ["libfixture.so"], "textrel": False},
        )

    def test_retained_elf_reader_defaults_to_the_native_machine(self) -> None:
        native, foreign = (183, 62) if evidence.ARCH == "aarch64" else (62, 183)
        image = bytearray(sealed_shared_elf("libfixture.so"))
        struct.pack_into("<H", image, 18, native)
        self.assertEqual(evidence.retained_elf_facts(self.put("native", bytes(image)))["machine"], native)
        struct.pack_into("<H", image, 18, foreign)
        with self.assertRaisesRegex(evidence.ProductEvidenceError, "architecture or header"):
            evidence.retained_elf_facts(self.put("foreign", bytes(image)))

    def test_retained_elf_reader_uses_pt_dynamic_over_a_forged_dynamic_section(self) -> None:
        path = self.put("forged-section", loader_dynamic_elf(flags=4))
        facts = evidence.retained_elf_facts(path, machine_id=62)
        self.assertEqual(facts["needed"], ["libforeign.so"])
        self.assertEqual(facts["rpaths"], ["/bad"])
        self.assertEqual(facts["runpaths"], [])
        self.assertTrue(facts["dynamic"])
        self.assertTrue(facts["textrel"])
        with self.assertRaisesRegex(evidence.ProductEvidenceError, "DT_TEXTREL"):
            evidence._audit_retained_elf(path, "pie")

    def test_retained_elf_reader_uses_pt_dynamic_without_section_headers(self) -> None:
        path = self.put("sectionless", loader_dynamic_elf(section_headers=False, interpreter=True))
        facts = evidence.retained_elf_facts(path, machine_id=62)
        self.assertEqual(facts["needed"], ["libforeign.so"])
        self.assertEqual(facts["rpaths"], ["/bad"])
        with self.assertRaisesRegex(evidence.ProductEvidenceError, "foreign DT_NEEDED"):
            evidence._audit_retained_elf(path, "pie")

    def test_retained_elf_reader_detects_dt_textrel_and_dt_flags_textrel(self) -> None:
        for name, payload in (
            ("tag", loader_dynamic_elf(textrel_tag=True)),
            ("flags", loader_dynamic_elf(flags=4)),
        ):
            with self.subTest(name=name):
                self.assertTrue(evidence.retained_elf_facts(self.put(name, payload), machine_id=62)["textrel"])

    def test_retained_elf_reader_rejects_nonzero_dynamic_entries_after_dt_null(self) -> None:
        with self.assertRaisesRegex(evidence.ProductEvidenceError, "terminator"):
            evidence.retained_elf_facts(self.put("post-null", loader_dynamic_elf(post_null=True)), machine_id=62)

    def test_retained_elf_reader_rejects_missing_or_duplicate_pt_dynamic(self) -> None:
        for name, count in (("missing", 0), ("duplicate", 2)):
            with self.subTest(name=name):
                path = self.put(name, loader_dynamic_elf(dynamic_segments=count))
                if count == 0:
                    with self.assertRaisesRegex(evidence.ProductEvidenceError, "PT_DYNAMIC segment"):
                        evidence._audit_retained_elf(path, "pie")
                else:
                    with self.assertRaisesRegex(evidence.ProductEvidenceError, "PT_DYNAMIC"):
                        evidence.retained_elf_facts(path, machine_id=62)

    def test_retained_elf_reader_rejects_dynamic_string_tables_without_one_load_mapping(self) -> None:
        cases = {
            "unmappable": loader_dynamic_elf(string_table_address=0xDEADBEEF),
            "ambiguous": loader_dynamic_elf(ambiguous_string_mapping=True),
        }
        for name, payload in cases.items():
            with self.subTest(name=name), self.assertRaisesRegex(evidence.ProductEvidenceError, "string table"):
                evidence.retained_elf_facts(self.put(name, payload), machine_id=62)

    def test_retained_elf_reader_rejects_pt_dynamic_offset_not_mapped_from_its_virtual_address(self) -> None:
        path = self.put("incongruent-dynamic", incongruent_dynamic_elf())
        with self.assertRaisesRegex(evidence.ProductEvidenceError, "PT_DYNAMIC.*mapping"):
            evidence.retained_elf_facts(path, machine_id=62)

    def test_retained_static_pie_allows_self_relocation_dynamic_metadata(self) -> None:
        path = self.put("static-pie-self-relocation", loader_dynamic_elf(self_relocation_only=True))
        self.assertEqual(
            evidence.retained_elf_facts(path, machine_id=62),
            {"type": 3, "machine": 62, "interpreters": [], "dynamic": True,
             "needed": [], "runpaths": [], "rpaths": [], "sonames": [], "textrel": False},
        )
        evidence._audit_retained_elf(path, "static-pie")

    def put(self, relative: str, payload: bytes) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        return path

    def write_json(self, path: Path, value: object) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value, sort_keys=True) + "\n", encoding="utf-8")

    def payload_manifest(self, product: Path) -> dict[str, str]:
        return {
            path.relative_to(product).as_posix(): digest(path)
            for path in sorted(product.rglob("*"))
            if path.is_file() and not path.is_symlink()
        }

    def install_static(self) -> Path:
        product = self.root / "static-product"
        for relative in (
            "bin/crabc-cc",
            "share/crabc/native_runtime_profile.py",
            "usr/include/fixture.h",
            "usr/lib/crt1.o",
            "usr/lib/Scrt1.o",
            "usr/lib/rcrt1.o",
            "usr/lib/crti.o",
            "usr/lib/crtn.o",
            "usr/lib/libc.a",
            "usr/lib/libcrabc-builtins.a",
        ):
            payload = relative.encode()
            if evidence.ARCH == "aarch64" and relative in {"usr/lib/crt1.o", "usr/lib/Scrt1.o", "usr/lib/crti.o", "usr/lib/crtn.o"}:
                payload = bytearray(sealed_elf("static"))
                struct.pack_into("<H", payload, 16, 1)
            self.put(str(product.relative_to(self.root) / relative), payload)
        os.chmod(product / "bin/crabc-cc", 0o755)
        self.write_json(product / "share/crabc/crt.provenance.json", {
            "hardening_profile": "compatibility",
            "objects": {"rcrt1.o": {"sha256": digest(product / "usr/lib/rcrt1.o")}},
        })
        manifest = {
            "schema": 1,
            "format": evidence.STATIC_PRODUCT_FORMAT,
            "target": evidence.TARGET,
            "hardening_profile": "compatibility",
            "producer_tools": self.compiler_tools,
            "installed": {
                "headers": "usr/include",
                "crt_objects": [
                    "usr/lib/crt1.o", "usr/lib/Scrt1.o", "usr/lib/rcrt1.o",
                    "usr/lib/crti.o", "usr/lib/crtn.o",
                ],
                "static_libc": "usr/lib/libc.a",
                "bounded_compiler_helpers": "usr/lib/libcrabc-builtins.a",
                "sealed_static_driver": "bin/crabc-cc",
                "files": self.payload_manifest(product),
            },
            "sealed_static_driver": {
                "format": evidence.STATIC_FORMAT,
                "path": "bin/crabc-cc",
                "status": "planned-owned-static-product-seed-not-family-completion-not-public-support",
                "modes": [
                    {"id": "static-et-exec", "elf_type": "ET_EXEC", "crt_object": "crt1.o"},
                    {"id": "static-pie", "elf_type": "ET_DYN", "crt_object": "rcrt1.o"},
                ],
            },
        }
        self.write_json(product / "share/crabc/manifest.json", manifest)
        return product

    def test_product_validation_scope_expires_and_independent_reader_rejects_mutation(self) -> None:
        with mock.patch.object(evidence, "_validate_static_product_uncached",
                               wraps=evidence._validate_static_product_uncached) as validate:
            with evidence._reuse_product_validations({self.static}):
                evidence._validate_static_product(self.static)
                evidence._validate_static_product(self.static)
                self.assertEqual(validate.call_count, 1)
            payload = self.static / "usr/include/fixture.h"
            original = payload.read_bytes()
            payload.write_bytes(b"X" * len(original))
            with self.assertRaises(evidence.ProductEvidenceError):
                evidence._validate_static_product(self.static)
            self.assertEqual(validate.call_count, 2)
            with evidence._reuse_product_validations({self.static}):
                with self.assertRaises(evidence.ProductEvidenceError):
                    evidence._validate_static_product(self.static)
            self.assertEqual(validate.call_count, 3)

    def test_cached_static_reader_rejects_manifest_mutation(self) -> None:
        manifest = self.static / "share/crabc/manifest.json"
        with evidence._reuse_product_validations({self.static}):
            evidence._validate_static_product(self.static)
            record = json.loads(manifest.read_text())
            record["allocator_backend"] = "bitmap"
            manifest.write_text(json.dumps(record))
            with self.assertRaises(evidence.ProductEvidenceError):
                evidence._validate_static_product(self.static)

    def test_bitmap_provenance_binds_provider_and_archive(self) -> None:
        import crabc_cc_static
        archive = self.static / "usr/lib/libc.a"
        path = self.static / "share/crabc/libc-static.provenance.json"
        receipt = {
            "archive": {"name": "libc.a", "sha256": digest(archive)},
            "allocator_backend": {"implementation": "Crabc Rust bitmap allocator"},
            "allocator_lifecycle_test_audit": False,
            "dependency_graph": {"bitmap_allocator_selected": True, "native_allocator_selected": False},
        }
        self.write_json(path, receipt)
        manifest = {
            "allocator_backend": "bitmap", "build_profile": "release", "allocator_lifecycle_test_audit": False,
            "purity": {"target_runtime_inputs": ["Crabc Rust bitmap allocator in the selected crabc-libc Rust object"]},
            "installed": {"files": {"usr/lib/libc.a": digest(archive),
                                    "share/crabc/libc-static.provenance.json": digest(path)}},
        }
        crabc_cc_static.validate_bitmap_provenance(self.static, manifest, "share/crabc/libc-static.provenance.json")
        manifest["allocator_backend"] = "accepted-" "c"
        with self.assertRaises(crabc_cc_static.DriverError):
            crabc_cc_static.validate_bitmap_provenance(self.static, manifest, "share/crabc/libc-static.provenance.json")
        manifest["allocator_backend"] = "bitmap"
        receipt["dependency_graph"]["native_allocator_selected"] = True
        self.write_json(path, receipt)
        manifest["installed"]["files"]["share/crabc/libc-static.provenance.json"] = digest(path)
        with self.assertRaises(crabc_cc_static.DriverError):
            crabc_cc_static.validate_bitmap_provenance(self.static, manifest, "share/crabc/libc-static.provenance.json")

    def test_bitmap_archive_rejects_both_mimalloc_providers(self) -> None:
        sysroot = Path(evidence.native_compiler_tool_paths()["rustc"]["sysroot"])
        tools = sysroot / "lib/rustlib" / evidence.TARGET / "bin"
        archive = self.root / "bitmap.a"
        source = self.root / "provider.c"
        obj = self.root / "provider.o"
        def add(symbol: str) -> None:
            source.write_text(f"void {symbol}(void) {{}}\n")
            subprocess.run(["cc", "-c", str(source), "-o", str(obj)], check=True)
            subprocess.run([str(tools / "llvm-ar"), "q", str(archive), str(obj)], check=True)
        add("_RNvC15crabc_allocator8provider")
        with mock.patch.object(subprocess, "run", side_effect=AssertionError("host replay executed a tool")):
            evidence._audit_bitmap_symbols(archive)
        original = archive.read_bytes()
        for symbol in ("mi_injected", "_RNv14crabc_mimalloc8injected"):
            with self.subTest(symbol=symbol):
                add(symbol)
                with self.assertRaises(evidence.ProductEvidenceError):
                    evidence._audit_bitmap_symbols(archive)
                archive.write_bytes(original)

    def test_static_product_reader_rejects_a_mismatched_crt_profile(self) -> None:
        path = self.static / "share/crabc/crt.provenance.json"
        manifest_path = self.static / "share/crabc/manifest.json"
        manifest = json.loads(manifest_path.read_text())
        original = json.loads(path.read_text())
        for field in ("profile", "object"):
            with self.subTest(field=field):
                receipt = json.loads(json.dumps(original))
                if field == "profile":
                    receipt["hardening_profile"] = "hardened"
                else:
                    receipt["objects"]["rcrt1.o"]["sha256"] = "b" * 64
                self.write_json(path, receipt)
                manifest["installed"]["files"]["share/crabc/crt.provenance.json"] = digest(path)
                self.write_json(manifest_path, manifest)
                with self.assertRaises(evidence.ProductEvidenceError):
                    evidence._validate_static_product(self.static)

    def test_arm_static_links_do_not_require_a_dynamic_profile(self) -> None:
        receipt = self.put("static-link.json", b"{}")
        manifest = self.static / "share/crabc/manifest.json"
        with (mock.patch.object(evidence, "ARCH", "aarch64"),
              mock.patch.object(evidence, "_validate_static_product", return_value=(manifest, {})),
              mock.patch.object(evidence, "_validate_static_link_mode"),
              mock.patch.object(evidence, "_validate_static_receipt", return_value="digest"),
              mock.patch.object(evidence, "_validate_retained_static_receipt", return_value="digest"),
              mock.patch.object(evidence, "_audit_elf") as audit,
              mock.patch.object(evidence, "_audit_retained_elf") as retained_audit):
            for linkage in ("static", "static-pie"):
                self.assertEqual(evidence.validate_link(self.static, self.workload, self.executable, receipt, linkage)["linkage"], linkage)
                self.assertEqual(evidence.validate_retained_link(self.root, "/workspace", self.static, self.workload,
                                                                  self.executable, receipt, linkage, {})["linkage"], linkage)
            self.assertEqual(audit.call_count, 2)
            self.assertEqual(retained_audit.call_count, 2)

    def test_hardened_static_product_rejects_non_pie_link_evidence(self) -> None:
        path = self.static / "share/crabc/crt.provenance.json"
        crt = json.loads(path.read_text())
        crt["hardening_profile"] = "hardened"
        self.write_json(path, crt)
        manifest_path = self.static / "share/crabc/manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["hardening_profile"] = "hardened"
        manifest["sealed_static_driver"]["modes"] = evidence.NativeRuntimeProfile.HARDENED.static_modes
        manifest["installed"]["files"]["share/crabc/crt.provenance.json"] = digest(path)
        self.write_json(manifest_path, manifest)
        receipt = self.static_receipt("static")
        with self.assertRaises(evidence.ProductEvidenceError):
            evidence.validate_link(self.static, self.workload, self.executable, receipt, "static")
        retained, linker = self.retained_receipt_from(receipt)
        with self.assertRaises(evidence.ProductEvidenceError):
            evidence.validate_retained_link(self.root, "/workspace", self.static, self.workload,
                                            self.executable, retained, "static", linker)
        receipt = self.static_receipt("static-pie")
        evidence.validate_link(self.static, self.workload, self.executable, receipt, "static-pie")

    def install_dynamic(self) -> Path:
        product = self.root / "dynamic-product"
        for relative in (
            "bin/crabc-cc-dynamic",
            "share/crabc/crabc_cc_static.py",
            "share/crabc/native_runtime_profile.py",
            "share/crabc/owned_dynamic_receipt.py",
            "share/crabc/owned_dynamic_elf.py",
            "share/crabc/dynamic-product-state.json",
            "usr/include/fixture.h",
            evidence.INTERPRETER.lstrip("/"),
            "usr/lib/crt1.o",
            "usr/lib/Scrt1.o",
            "usr/lib/crti.o",
            "usr/lib/crtn.o",
            "usr/lib/crabc-dynamic-attach.o",
            "usr/lib/libc.so",
            "usr/lib/libcrabc-builtins.a",
        ):
            payload = relative.encode()
            if relative == "share/crabc/dynamic-product-state.json":
                payload = b'{"allocator_backend": "accepted-' b'c"}'
            if relative == "usr/lib/libc.so":
                payload = legacy_provider_elf()
            if evidence.ARCH == "aarch64" and relative in {"usr/lib/crt1.o", "usr/lib/Scrt1.o", "usr/lib/crti.o", "usr/lib/crtn.o"}:
                payload = bytearray(sealed_elf("static"))
                struct.pack_into("<H", payload, 16, 1)
            self.put(str(product.relative_to(self.root) / relative), payload)
        if evidence.ARCH == "aarch64":
            loader = product / evidence.INTERPRETER.lstrip("/")
            loader.unlink()
            os.link(product / "usr/lib/libc.so", loader)
            for relative in ("share/crabc/crt.commands.json", "share/crabc/crabc_cc_owned_dynamic.py"):
                self.put(str(product.relative_to(self.root) / relative), relative.encode())
        os.chmod(product / "bin/crabc-cc-dynamic", 0o755)
        os.chmod(product / evidence.INTERPRETER.lstrip("/"), 0o755)
        os.chmod(product / "usr/lib/libc.so", 0o755)
        self.write_json(product / "share/crabc/crt.provenance.json", {
            "hardening_profile": "compatibility",
            "objects": {"Scrt1.o": {"sha256": digest(product / "usr/lib/Scrt1.o")}},
            **({"target": evidence.TARGET} if evidence.ARCH == "aarch64" else {}),
        })
        self.write_json(product / "share/crabc/loader.provenance.json", {
            "cargo": {"rustflags": "-C panic=abort"},
            "artifact": {"path": evidence.INTERPRETER.lstrip("/"), "sha256": digest(product / evidence.INTERPRETER.lstrip("/"))},
        })
        alias = product / f"lib/ld-musl-{evidence.ARCH}.so.1"
        alias.symlink_to(f"ld-crabc-{evidence.ARCH}.so.1")
        if evidence.ARCH == "aarch64":
            (product / "lib/libc.musl-aarch64.so.1").symlink_to("../usr/lib/libc.so")
        self.write_json(product / "share/crabc/producer-tools.json", {"schema": 1, **self.compiler_tools})
        manifest = {
            "schema": 1,
            "format": evidence.DYNAMIC_PRODUCT_FORMAT,
            "target": evidence.TARGET,
            "hardening_profile": "compatibility",
            "build_profile": "release",
            "files": self.payload_manifest(product),
            "symlinks": evidence.NativeRuntimeProfile.COMPATIBILITY.aliases_for_architecture(evidence.ARCH),
        }
        self.write_json(product / "share/crabc/manifest.json", manifest)
        return product

    def test_dynamic_product_reader_rejects_a_mismatched_crt_profile(self) -> None:
        path = self.dynamic / "share/crabc/crt.provenance.json"
        receipt = json.loads(path.read_text())
        receipt["hardening_profile"] = "hardened"
        self.write_json(path, receipt)
        self.refresh_dynamic_manifest()
        with self.assertRaises(evidence.ProductEvidenceError):
            evidence._validate_dynamic_product(self.dynamic)

    def test_release_materialization_requires_complete_allocator_pair(self) -> None:
        product = self.dynamic
        state_path = product / "share/crabc/dynamic-product-state.json"
        provenance_path = product / "share/crabc/libc-shared.provenance.json"
        tools_path = product / "share/crabc/producer-tools.json"
        library = product / "usr/lib/libc.so"
        loader = product / evidence.INTERPRETER.lstrip("/")
        state = {"schema": "crabc.x86_64-owned-dynamic-materialization/v1",
                 "allocator_backend": "accepted-" "c", "allocator_lifecycle_test_audit": False}
        provenance = {"allocator_backend": "accepted-" "c", "allocator_lifecycle_test_audit": False}

        def validate(state_record, provenance_record):
            self.write_json(provenance_path, provenance_record)
            state_record = dict(state_record)
            state_record["payload_files"] = {str(path.relative_to(product)): digest(path)
                                             for path in (library, loader, provenance_path, tools_path)}
            self.write_json(state_path, state_record)
            manifest = {"build_profile": "release", "hardening_profile": "compatibility",
                        "files": self.payload_manifest(product)}
            evidence._validate_dynamic_allocator(product, manifest, None)

        validate(state, provenance)
        for key in ("allocator_backend", "allocator_lifecycle_test_audit"):
            for missing in ("state", "provenance", "both"):
                with self.subTest(key=key, missing=missing):
                    state_record, provenance_record = dict(state), dict(provenance)
                    if missing in ("state", "both"):
                        del state_record[key]
                    if missing in ("provenance", "both"):
                        del provenance_record[key]
                    with self.assertRaises(evidence.ProductEvidenceError):
                        validate(state_record, provenance_record)
            for invalid in (None, 0):
                with self.subTest(key=key, invalid=invalid):
                    with self.assertRaises(evidence.ProductEvidenceError):
                        validate(state | {key: invalid}, provenance | {key: invalid})
        validate({"schema": "legacy"}, {})

    def test_bitmap_dynamic_provider_and_cached_inputs_are_bound(self) -> None:
        product = self.dynamic
        state_path = product / "share/crabc/dynamic-product-state.json"
        provenance_path = product / "share/crabc/libc-shared.provenance.json"
        library = product / "usr/lib/libc.so"
        loader = product / evidence.INTERPRETER.lstrip("/")
        loader.write_bytes(library.read_bytes())
        loader_receipt = product / "share/crabc/loader.provenance.json"
        record = json.loads(loader_receipt.read_text())
        record["artifact"]["sha256"] = digest(loader)
        self.write_json(loader_receipt, record)
        tools_path = product / "share/crabc/producer-tools.json"
        tools = json.loads(tools_path.read_text())
        self.write_json(tools_path, tools)
        provenance = {"allocator_backend": "bitmap", "allocator_lifecycle_test_audit": False,
                      "dependency_graph": {"bitmap_allocator_selected": True, "native_allocator_selected": False},
                      "accepted_allocator": None, "allocator_flags": [],
                      "shared_mimalloc_hidden_exports": {"status": "not-selected-bitmap"}}
        self.write_json(provenance_path, provenance)
        state = {"schema": "crabc.x86_64-owned-dynamic-materialization/v1",
                 "allocator_backend": "bitmap", "allocator_lifecycle_test_audit": False,
                 "payload_files": {str(path.relative_to(product)): digest(path)
                                   for path in (library, loader, provenance_path, tools_path)}}
        self.write_json(state_path, state)
        self.refresh_dynamic_manifest()
        with mock.patch.object(evidence, "_audit_dynamic_bitmap_symbols") as audit:
            with evidence._reuse_product_validations({product}):
                evidence._validate_dynamic_product(product)
                evidence._validate_dynamic_product(product)
                self.assertEqual(audit.call_count, 1)
                for path in (library, loader, state_path, provenance_path, tools_path):
                    with self.subTest(path=path):
                        original = path.read_bytes()
                        path.write_bytes(original + b"mutated")
                        with self.assertRaises(evidence.ProductEvidenceError):
                            evidence._validate_dynamic_product(product)
                        path.write_bytes(original)
            del provenance["accepted_allocator"]
            self.write_json(provenance_path, provenance)
            state["payload_files"]["share/crabc/libc-shared.provenance.json"] = digest(provenance_path)
            self.write_json(state_path, state)
            self.refresh_dynamic_manifest()
            with self.assertRaisesRegex(evidence.ProductEvidenceError, "bitmap provider provenance differs"):
                evidence._validate_dynamic_product(product)
            provenance["accepted_allocator"] = None
            provenance["allocator_backend"] = "accepted-" "c"
            self.write_json(provenance_path, provenance)
            state["payload_files"]["share/crabc/libc-shared.provenance.json"] = digest(provenance_path)
            self.write_json(state_path, state)
            self.refresh_dynamic_manifest()
            with self.assertRaises(evidence.ProductEvidenceError):
                evidence._validate_dynamic_product(product)
            provenance["allocator_backend"] = "bitmap"
            self.write_json(provenance_path, provenance)
            state["payload_files"]["share/crabc/libc-shared.provenance.json"] = digest(provenance_path)
            self.write_json(state_path, state)
            self.refresh_dynamic_manifest()
            manifest = json.loads((product / "share/crabc/manifest.json").read_text())
            placements = {}
            for path in (state_path, provenance_path, tools_path):
                relative = path.relative_to(product).as_posix()
                destination = product / "share/crabc/dynamic" / path.name
                destination.parent.mkdir(exist_ok=True)
                path.rename(destination)
                placements[relative] = destination.relative_to(product).as_posix()
            combined = {"products": {"dynamic": {"placements": placements}}}
            evidence._validate_dynamic_allocator(product, manifest, combined)
            destination = product / placements["share/crabc/libc-shared.provenance.json"]
            destination.write_bytes(b"mutated")
            with self.assertRaises(evidence.ProductEvidenceError):
                evidence._validate_dynamic_allocator(product, manifest, combined)

    def test_dynamic_bitmap_symbols_reject_mixed_definitions_and_imports(self) -> None:
        source = self.root / "allocator.c"
        library = self.root / "allocator.so"
        def build(extra: str) -> None:
            source.write_text("void _RNvC15crabc_allocator8provider(void) {}\n" + extra)
            subprocess.run(["cc", "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
        build("")
        with mock.patch.object(subprocess, "run", side_effect=AssertionError("host replay executed a tool")):
            evidence._audit_dynamic_bitmap_symbols(library)
        with self.assertRaises(evidence.ProductEvidenceError):
            evidence._reject_unclaimed_bitmap_symbols(library)
        for extra in ("void mi_injected(void) {}\n",
                      "void _RNv14crabc_mimalloc8injected(void) {}\n",
                      "extern void mi_external(void); void invoke(void) { mi_external(); }\n"):
            with self.subTest(extra=extra):
                build(extra)
                with self.assertRaises(evidence.ProductEvidenceError):
                    evidence._audit_dynamic_bitmap_symbols(library)

    def test_dynamic_c_adapter_is_not_a_rust_bitmap_provider(self) -> None:
        source = self.root / "c-adapter.c"
        library = self.root / "c-adapter.so"
        source.write_text("void __crabc_allocator_mmap(void) {}\n"
                          "void __crabc_allocator_mutex_lock(void) {}\n"
                          "void _RNv21other_crabc_allocator8provider(void) {}\n"
                          "void _RNv115crabc_allocator8provider(void) {}\n"
                          "void _RNv15crabc_allocator8provider(void) {}\n")
        subprocess.run(["cc", "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
        evidence._reject_unclaimed_bitmap_symbols(library)
        with self.assertRaises(evidence.ProductEvidenceError):
            evidence._audit_dynamic_bitmap_symbols(library)

    def test_static_c_adapter_does_not_satisfy_bitmap_provider(self) -> None:
        source = self.root / "static-adapter.c"
        obj = self.root / "static-adapter.o"
        archive = self.root / "static-adapter.a"
        source.write_text("void __crabc_allocator_mmap(void) {}\n"
                          "void _RNv21other_crabc_allocator8provider(void) {}\n")
        subprocess.run(["cc", "-c", str(source), "-o", str(obj)], check=True)
        subprocess.run(["ar", "rcs", str(archive), str(obj)], check=True)
        with self.assertRaises(evidence.ProductEvidenceError):
            evidence._audit_bitmap_symbols(archive)

    def test_allocator_symbol_reader_rejects_truncated_or_stripped_elf(self) -> None:
        data = bytearray(legacy_provider_elf())
        with self.assertRaises(evidence.ProductEvidenceError):
            evidence._allocator_elf_symbols(bytes(data[:32]))
        section_offset = struct.unpack_from("<Q", data, 40)[0]
        section_size, section_count = struct.unpack_from("<HH", data, 58)
        for index in range(section_count):
            kind_offset = section_offset + index * section_size + 4
            if struct.unpack_from("<I", data, kind_offset)[0] == 2:
                struct.pack_into("<I", data, kind_offset, 0)
        with self.assertRaises(evidence.ProductEvidenceError):
            evidence._allocator_elf_symbols(bytes(data))

    def test_legacy_dynamic_without_allocator_records_rejects_unclaimed_bitmap(self) -> None:
        product = self.dynamic
        state = product / "share/crabc/dynamic-product-state.json"
        state.unlink()
        tools_path = product / "share/crabc/producer-tools.json"
        tools = json.loads(tools_path.read_text())
        self.write_json(tools_path, tools)
        source = self.root / "legacy.c"
        library = product / "usr/lib/libc.so"
        def build(symbol: str) -> None:
            source.write_text(f"void {symbol}(void) {{}}\n")
            subprocess.run(["cc", "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
            self.refresh_dynamic_manifest()
        build("legacy_provider")
        evidence._validate_dynamic_product(product)
        provenance = product / "share/crabc/libc-shared.provenance.json"
        for claim in (
            {"allocator_backend": "bitmap"},
            {"dependency_graph": {"bitmap_allocator_selected": True}},
            {"native_allocator": {"path": "crabc-allocator/PROVENANCE.md"}},
            {"shared_mimalloc_hidden_exports": {"status": "not-selected-bitmap"}},
        ):
            with self.subTest(claim=claim):
                self.write_json(provenance, claim)
                self.refresh_dynamic_manifest()
                with self.assertRaisesRegex(evidence.ProductEvidenceError, "bitmap state is missing"):
                    evidence._validate_dynamic_product(product)
        provenance.unlink()
        self.write_json(state, {"allocator_backend": "accepted-" "c", "allocator_lifecycle_test_audit": False})
        self.refresh_dynamic_manifest()
        evidence._validate_dynamic_product(product)
        self.write_json(state, {"allocator_backend": "accepted-" "c", "allocator_lifecycle_test_audit": 0})
        self.refresh_dynamic_manifest()
        with self.assertRaises(evidence.ProductEvidenceError):
            evidence._validate_dynamic_product(product)
        state.unlink()
        build("_RNvC15crabc_allocator8provider")
        with self.assertRaises(evidence.ProductEvidenceError):
            evidence._validate_dynamic_product(product)
        self.write_json(state, {"allocator_backend": "accepted-" "c"})
        self.refresh_dynamic_manifest()
        with self.assertRaises(evidence.ProductEvidenceError):
            evidence._validate_dynamic_product(product)
        state.unlink()
        self.write_json(product / "share/crabc/libc-shared.provenance.json", {"allocator_backend": "accepted-" "c"})
        self.refresh_dynamic_manifest()
        with self.assertRaises(evidence.ProductEvidenceError):
            evidence._validate_dynamic_product(product)

    def test_dynamic_product_reader_rejects_a_mismatched_loader_profile(self) -> None:
        path = self.dynamic / "share/crabc/loader.provenance.json"
        receipt = json.loads(path.read_text())
        receipt["cargo"]["rustflags"] += " --cfg crabc_hardened"
        self.write_json(path, receipt)
        self.refresh_dynamic_manifest()
        with self.assertRaises(evidence.ProductEvidenceError):
            evidence._validate_dynamic_product(self.dynamic)

    def hardened_dynamic_product(self) -> Path:
        product = self.dynamic
        profile = evidence.NativeRuntimeProfile.HARDENED
        old = product / evidence.INTERPRETER.lstrip("/")
        new = product / profile.interpreter.replace("x86_64", evidence.ARCH).lstrip("/")
        old.rename(new)
        (product / f"lib/ld-musl-{evidence.ARCH}.so.1").unlink()
        if evidence.ARCH == "aarch64":
            (product / "lib/libc.musl-aarch64.so.1").unlink()
        crt_path = product / "share/crabc/crt.provenance.json"
        crt = json.loads(crt_path.read_text())
        crt["hardening_profile"] = profile.value
        self.write_json(crt_path, crt)
        loader_path = product / "share/crabc/loader.provenance.json"
        loader = json.loads(loader_path.read_text())
        loader["cargo"]["rustflags"] += " --cfg crabc_hardened"
        loader["artifact"]["path"] = profile.interpreter.replace("x86_64", evidence.ARCH).lstrip("/")
        self.write_json(loader_path, loader)
        manifest_path = product / "share/crabc/manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest.update(hardening_profile=profile.value, symlinks=profile.aliases_for_architecture(evidence.ARCH))
        self.write_json(manifest_path, manifest)
        self.refresh_dynamic_manifest()
        return product

    def test_dynamic_product_reader_accepts_profile_bound_hardened_product(self) -> None:
        product = self.hardened_dynamic_product()
        evidence._validate_dynamic_product(product)

    def test_hardened_dynamic_link_evidence_uses_hardened_interpreter_and_pie(self) -> None:
        product = self.hardened_dynamic_product()
        receipt = self.dynamic_receipt("pie")
        inspection = self.readelf("pie")
        inspection["program"] = inspection["program"].replace(
            evidence.INTERPRETER, evidence.NativeRuntimeProfile.HARDENED.interpreter.replace("x86_64", evidence.ARCH))
        with mock.patch.object(evidence, "_readelf", return_value=inspection):
            evidence.validate_link(product, self.workload, self.executable, receipt, "pie")
        retained, linker = self.retained_receipt_from(receipt)
        evidence.validate_retained_link(self.root, "/workspace", product, self.workload,
                                        self.executable, retained, "pie", linker)
        self.executable.write_bytes(sealed_elf("pie"))
        record = json.loads(receipt.read_text())
        record["output_sha256"] = digest(self.executable)
        self.write_json(receipt, record)
        with mock.patch.object(evidence, "_readelf", return_value=self.readelf("pie")):
            with self.assertRaises(evidence.ProductEvidenceError):
                evidence.validate_link(product, self.workload, self.executable, receipt, "pie")
        retained, linker = self.retained_receipt_from(receipt)
        with self.assertRaises(evidence.ProductEvidenceError):
            evidence.validate_retained_link(self.root, "/workspace", product, self.workload,
                                            self.executable, retained, "pie", linker)
        receipt = self.dynamic_receipt("non-pie")
        with self.assertRaises(evidence.ProductEvidenceError):
            evidence.validate_link(product, self.workload, self.executable, receipt, "non-pie")
        retained, linker = self.retained_receipt_from(receipt)
        with self.assertRaises(evidence.ProductEvidenceError):
            evidence.validate_retained_link(self.root, "/workspace", product, self.workload,
                                            self.executable, retained, "non-pie", linker)

    def refresh_dynamic_manifest(self) -> None:
        manifest_path = self.dynamic / "share/crabc/manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["files"] = {
            relative: value
            for relative, value in self.payload_manifest(self.dynamic).items()
            if relative != "share/crabc/manifest.json"
        }
        self.write_json(manifest_path, manifest)

    def static_receipt(self, linkage: str = "static", *, omitted: tuple[str, ...] = ()) -> Path:
        self.executable.write_bytes(sealed_elf(linkage))
        mode = {
            "static": ("static-et-exec", "ET_EXEC", "crt1.o"),
            "static-pie": ("static-pie", "ET_DYN", "rcrt1.o"),
        }[linkage]
        receipt = self.root / f"{linkage}.receipt.json"
        map_path = receipt.with_suffix(".map")
        trace_path = receipt.with_suffix(".trace")
        map_path.write_bytes(b"owned link map\n")
        runtime = self.static / "usr/lib"
        trace_path.write_text(
            "\n".join(
                line for line in (
                    str(runtime / mode[2]),
                    str(runtime / "crti.o"),
                    str(self.workload),
                    str(runtime / "libc.a") + "(selected.o)",
                    str(runtime / "libcrabc-builtins.a") + "(builtins.o)",
                    str(runtime / "crtn.o"),
                )
                if not any(line.startswith(str(runtime / name)) for name in omitted)
            ) + "\n",
            encoding="utf-8",
        )
        records = [
            ("crt-entry", runtime / mode[2]),
            ("crt-prologue", runtime / "crti.o"),
            ("libc", runtime / "libc.a"),
            ("builtins", runtime / "libcrabc-builtins.a"),
            ("crt-epilogue", runtime / "crtn.o"),
            ("application", self.workload),
        ]
        self.write_json(receipt, {
            "schema": 1,
            "format": evidence.STATIC_FORMAT,
            "target": evidence.TARGET,
            "mode": {"id": mode[0], "elf_type": mode[1], "crt_object": mode[2], "interpreter": "absent"},
            "resolved_linker": (dict(self.compiler_tools["linker"]) if evidence.ARCH == "aarch64" else {"path": str(self.linker), "sha256": digest(self.linker)}),
            "owned_link_contract": self.static_plan(mode[2], linkage == "static-pie"),
            "input_receipts": [
                {"role": role, "path": path.relative_to(self.static).as_posix() if role != "application" else str(path), "sha256": digest(path)}
                for role, path in records
            ],
            "output": {"path": str(self.executable), "sha256": digest(self.executable)},
            "map": {"path": str(map_path), "sha256": digest(map_path)},
            "trace": {"path": str(trace_path), "sha256": digest(trace_path)},
        })
        return receipt

    def test_retained_static_link_uses_product_machine(self) -> None:
        receipt = self.static_receipt()
        manifest = self.static / "share/crabc/manifest.json"
        value = json.loads(manifest.read_text())
        value["target"] = "aarch64-unknown-linux-musl"
        self.write_json(manifest, value)
        image = bytearray(sealed_elf("static"))
        struct.pack_into("<H", image, 18, 183)
        self.executable.write_bytes(image)
        with mock.patch.object(evidence, "_validate_static_product", return_value=(manifest, {})), \
                mock.patch.object(evidence, "_validate_static_link_mode"), \
                mock.patch.object(evidence, "_validate_retained_static_receipt", return_value="a" * 64):
            evidence.validate_retained_link(self.root, "/workspace", self.static, self.workload,
                                            self.executable, receipt, "static", {})
            struct.pack_into("<H", image, 18, 62)
            self.executable.write_bytes(image)
            with self.assertRaisesRegex(evidence.ProductEvidenceError, "architecture or header"):
                evidence.validate_retained_link(self.root, "/workspace", self.static, self.workload,
                                                self.executable, receipt, "static", {})

    def test_arm_static_link_plan_binds_archive_group(self) -> None:
        import crabc_cc_static
        with mock.patch.object(evidence, "ARCH", "aarch64"):
            plan = evidence._static_link_plan(self.static, "static")
            self.assertEqual(plan, crabc_cc_static.owned_link_plan(self.static, crabc_cc_static.STATIC_ET_EXEC,
                                                                   architecture="aarch64"))
            direct, libc, conditional = evidence._declared_static_inputs(plan, str(self.workload))
            self.assertNotIn("--start-group", direct)
            self.assertNotIn("--end-group", direct)
            self.assertEqual(libc, str(self.static / "usr/lib/libc.a"))
            self.assertEqual(conditional, {str(self.static / "usr/lib/libcrabc-builtins.a")})

    def test_arm_non_pie_receipt_binds_attachment_object(self) -> None:
        receipt = self.dynamic_receipt("non-pie")
        record = json.loads(receipt.read_text())
        record["format"] = "crabc-aarch64-owned-dynamic-sysroot-v1"
        record["resolved_linker"] = dict(self.compiler_tools["linker"])
        command = record["link_command"]
        command[command.index("--dynamic-linker") + 1] = "/lib/ld-crabc-aarch64.so.1"
        attach = str(self.dynamic / "usr/lib/crabc-dynamic-attach.o")
        crti = str(self.dynamic / "usr/lib/crti.o")
        attach_index, crti_index = command.index(attach), command.index(crti)
        if attach_index < crti_index:
            command[attach_index], command[crti_index] = crti, attach
        self.write_json(receipt, record)
        manifest = self.dynamic / "share/crabc/manifest.json"
        with mock.patch.object(evidence, "_dynamic_profile", return_value=evidence.NativeRuntimeProfile.COMPATIBILITY), \
                mock.patch.object(evidence, "ARCH", "aarch64"), \
                mock.patch.object(evidence, "DYNAMIC_PRODUCT_FORMAT", "crabc-aarch64-owned-dynamic-sysroot-v1"):
            evidence._validate_dynamic_receipt_for_workloads(self.dynamic, (self.workload,), self.executable,
                                                             receipt, "non-pie", manifest)
            record["owned_runtime_inputs"].remove("usr/lib/crabc-dynamic-attach.o")
            self.write_json(receipt, record)
            with self.assertRaisesRegex(evidence.ProductEvidenceError, "owned runtime roster differs"):
                evidence._validate_dynamic_receipt_for_workloads(self.dynamic, (self.workload,), self.executable,
                                                                 receipt, "non-pie", manifest)

    def static_plan(self, crt: str, pie: bool) -> list[str]:
        library = self.static / "usr/lib"
        return [
            Path(self.linker).name, "-static", *(["-pie"] if pie else []), "--no-dynamic-linker",
            "--no-undefined", "--eh-frame-hdr", "--gc-sections", "-z", "relro", "-z", "now", "-e", "_start",
            str(library / crt), str(library / "crti.o"), "<application-objects>",
            *(["--start-group"] if evidence.ARCH == "aarch64" else []),
            str(library / "libc.a"), str(library / "libcrabc-builtins.a"),
            *(["--end-group"] if evidence.ARCH == "aarch64" else []),
            str(library / "crtn.o"), "-o", "<output>",
        ]

    def dynamic_receipt(self, linkage: str = "pie", *, export_dynamic: bool = False,
                        workloads: tuple[Path, ...] | None = None) -> Path:
        manifest = self.dynamic / "share/crabc/manifest.json"
        profile = evidence.NativeRuntimeProfile(json.loads(manifest.read_text())["hardening_profile"])
        self.executable.write_bytes(sealed_elf(linkage, profile.interpreter.replace("x86_64", evidence.ARCH)))
        mode, entry = {"pie": ("pie", "Scrt1.o"), "non-pie": ("exec", "crt1.o")}[linkage]
        receipt = self.root / f"{linkage}.crabc-link.json"
        runtime = self.dynamic / "usr/lib"
        workload_objects = (self.workload,) if workloads is None else workloads
        direct = [
            runtime / "crti.o", runtime / "libc.so", runtime / "crtn.o",
            runtime / entry,
            *([runtime / "crabc-dynamic-attach.o"] if evidence.ARCH == "x86_64" or linkage == "non-pie" else []),
        ]
        inputs = [*direct, *workload_objects, runtime / "libcrabc-builtins.a"]
        link = [
            (self.compiler_tools["linker"]["path"] if evidence.ARCH == "aarch64" else str(self.linker)), *( ["-pie"] if linkage == "pie" else []), "--hash-style=sysv",
            "--eh-frame-hdr", "-z", "relro", "-z", "now", "-z", "noexecstack", "-z", "text", "--no-undefined",
            "--allow-shlib-undefined", "--enable-new-dtags", "-rpath", "/usr/lib",
            "--exclude-libs=libcrabc-builtins.a",
            *(["--export-dynamic"] if export_dynamic else []),
            *evidence.receipt_contract.EXECUTABLE_WEAK_IMPORT_FLAGS,
            "--dynamic-linker", profile.interpreter.replace("x86_64", evidence.ARCH), str(runtime / entry),
            *([str(runtime / "crabc-dynamic-attach.o")] if evidence.ARCH == "x86_64" else []),
            str(runtime / "crti.o"),
            *([str(runtime / "crabc-dynamic-attach.o")] if evidence.ARCH == "aarch64" and linkage == "non-pie" else []),
            *(str(workload) for workload in workload_objects),
            str(runtime / "libcrabc-builtins.a"), str(runtime / "libc.so"), str(runtime / "crtn.o"),
            "-o", str(self.executable),
        ]
        manifest = self.dynamic / "share/crabc/manifest.json"
        self.write_json(receipt, {
            "schema": 1,
            "format": evidence.DYNAMIC_PRODUCT_FORMAT,
            "mode": mode,
            "binding": "now",
            "runtime_imports": [],
            "application_runpath": "/usr/lib",
            "output_path": str(self.executable),
            "output_sha256": digest(self.executable),
            "manifest_sha256": digest(manifest),
            "application_dsos": {},
            "owned_runtime_inputs": sorted(path.relative_to(self.dynamic).as_posix() for path in [*direct, runtime / "libcrabc-builtins.a"]),
            "input_receipts": [{"path": str(path), "sha256": digest(path)} for path in inputs],
            "resolved_linker": (dict(self.compiler_tools["linker"]) if evidence.ARCH == "aarch64" else {"path": str(self.linker), "sha256": digest(self.linker)}),
            "link_command": link,
            "link_trace": [str(path) for path in [runtime / entry, *([runtime / "crabc-dynamic-attach.o"] if evidence.ARCH == "x86_64" else []), runtime / "crti.o", *([runtime / "crabc-dynamic-attach.o"] if evidence.ARCH == "aarch64" and linkage == "non-pie" else []), *workload_objects, runtime / "libcrabc-builtins.a", runtime / "libc.so", runtime / "crtn.o"]],
            "campaign_complete": False,
        })
        return receipt

    @staticmethod
    def readelf(linkage: str) -> dict[str, str]:
        dynamic = linkage in {"pie", "non-pie"}
        return {
            "header": f"  Machine:                           {'AArch64' if evidence.ARCH == 'aarch64' else 'Advanced Micro Devices X86-64'}\n"
                      + ("  Type:                              DYN (Position-Independent Executable file)\n" if linkage in {"static-pie", "pie"} else "  Type:                              EXEC (Executable file)\n"),
            "program": ("  INTERP         0x000000 0x0000000000000000\n"
                        f"      [Requesting program interpreter: {evidence.INTERPRETER}]\n") if dynamic else "",
            "dynamic": " 0x0000000000000001 (NEEDED)             Shared library: [libc.so]\n 0x000000000000001d (RUNPATH)            Library runpath: [/usr/lib]\n" if dynamic else "",
        }

    def validate(self, linkage: str, receipt: Path | None = None) -> dict[str, str]:
        product = self.static if linkage in {"static", "static-pie"} else self.dynamic
        if receipt is None:
            receipt = self.static_receipt(linkage) if linkage in {"static", "static-pie"} else self.dynamic_receipt(linkage)
        with mock.patch.object(evidence, "_readelf", return_value=self.readelf(linkage)):
            return evidence.validate_link(product, self.workload, self.executable, receipt, linkage)

    def retained_receipt(self, linkage: str, *, export_dynamic: bool = False) -> tuple[Path, dict[str, str]]:
        """Rewrite a native `/workspace` receipt without materializing its linker."""

        receipt = (self.static_receipt(linkage) if linkage in {"static", "static-pie"}
                   else self.dynamic_receipt(linkage, export_dynamic=export_dynamic))
        return self.retained_receipt_from(receipt)

    def retained_receipt_from(self, receipt: Path) -> tuple[Path, dict[str, str]]:
        record = json.loads(receipt.read_text(encoding="utf-8"))
        host = str(self.root)

        def mounted(value: object) -> object:
            if isinstance(value, str):
                return "/workspace" + value[len(host):] if value.startswith(host + "/") else value
            if isinstance(value, list):
                return [mounted(item) for item in value]
            if isinstance(value, dict):
                return {key: mounted(item) for key, item in value.items()}
            return value

        record = mounted(record)
        assert isinstance(record, dict)
        tools = (dict(self.compiler_tools["linker"]) if evidence.ARCH == "aarch64" else
                 {"path": str(evidence.native_build_tools.MOLD), "sha256": digest(self.linker)})
        record["resolved_linker"] = dict(tools)
        if "link_command" in record:
            record["link_command"][0] = tools["path"]
        trace = receipt.with_suffix(".trace")
        if trace.exists():
            trace.write_text(trace.read_text(encoding="utf-8").replace(host + "/", "/workspace/"), encoding="utf-8")
            record["trace"]["sha256"] = digest(trace)
        self.write_json(receipt, record)
        return receipt, tools

    def test_retained_reader_reconstructs_source_mounted_receipt_without_native_linker(self) -> None:
        for linkage in ("static", "static-pie", "pie", "non-pie"):
            with self.subTest(linkage=linkage):
                receipt, linker = self.retained_receipt(linkage)
                product = self.static if linkage in {"static", "static-pie"} else self.dynamic
                with mock.patch.object(
                    evidence.subprocess, "run", side_effect=AssertionError("host replay executed a tool")
                ):
                    identity = evidence.validate_retained_link(
                        self.root, "/workspace", product, self.workload, self.executable,
                        receipt, linkage, linker,
                    )
                self.assertEqual(identity["linkage"], linkage)

    def test_static_trace_follows_the_declared_conditional_helper_archive(self) -> None:
        # The driver declares the compiler-helper archive conditional: LLD
        # traces an archive only when it extracts a member, and a Rust-only
        # native-shadow libc.a references no helper.
        for linkage in ("static", "static-pie"):
            with self.subTest(linkage=linkage):
                receipt = self.static_receipt(linkage, omitted=("libcrabc-builtins.a",))
                self.assertEqual(self.validate(linkage, receipt)["linkage"], linkage)
                receipt = self.static_receipt(linkage, omitted=("libcrabc-builtins.a",))
                retained, linker = self.retained_receipt_from(receipt)
                identity = evidence.validate_retained_link(
                    self.root, "/workspace", self.static, self.workload, self.executable,
                    retained, linkage, linker,
                )
                self.assertEqual(identity["linkage"], linkage)

    def test_static_trace_still_requires_libc_and_every_direct_object(self) -> None:
        for omitted in ("libc.a", "crti.o", "crtn.o", "crt1.o"):
            with self.subTest(omitted=omitted):
                receipt = self.static_receipt("static", omitted=(omitted,))
                with self.assertRaisesRegex(evidence.ProductEvidenceError, "omits an owned input"):
                    self.validate("static", receipt)
                retained, linker = self.retained_receipt_from(self.static_receipt("static", omitted=(omitted,)))
                with self.assertRaisesRegex(evidence.ProductEvidenceError, "omits an owned input"):
                    evidence.validate_retained_link(
                        self.root, "/workspace", self.static, self.workload, self.executable,
                        retained, "static", linker,
                    )

    def test_retained_reader_rejects_changed_source_mount_or_linker(self) -> None:
        receipt, linker = self.retained_receipt("pie")
        with mock.patch.object(evidence, "_readelf", return_value=self.readelf("pie")):
            with self.assertRaisesRegex(evidence.ProductEvidenceError, "source mount"):
                evidence.validate_retained_link(
                    self.root, "/not-workspace", self.dynamic, self.workload, self.executable,
                    receipt, "pie", linker,
                )
            with self.assertRaisesRegex(evidence.ProductEvidenceError, "resolved linker"):
                evidence.validate_retained_link(
                    self.root, "/workspace", self.dynamic, self.workload, self.executable,
                    receipt, "pie", {"path": "/opt/native-tools/other-mold", "sha256": linker["sha256"]},
                )

    def test_export_dynamic_requires_the_explicit_dynamic_link_contract(self) -> None:
        receipt = self.dynamic_receipt(export_dynamic=True)
        with mock.patch.object(evidence, "_readelf", return_value=self.readelf("pie")):
            with self.assertRaisesRegex(evidence.ProductEvidenceError, "link command"):
                evidence.validate_link(self.dynamic, self.workload, self.executable, receipt, "pie")
            with self.assertRaisesRegex(evidence.ProductEvidenceError, "export-dynamic"):
                evidence.validate_link(
                    self.dynamic, self.workload, self.executable, receipt, "pie", export_dynamic=1
                )
            identity = evidence.validate_link(
                self.dynamic, self.workload, self.executable, receipt, "pie", export_dynamic=True
            )
        self.assertEqual(identity["linkage"], "pie")

        retained, linker = self.retained_receipt("pie", export_dynamic=True)
        with mock.patch.object(evidence, "_readelf", return_value=self.readelf("pie")):
            with self.assertRaisesRegex(evidence.ProductEvidenceError, "link command"):
                evidence.validate_retained_link(
                    self.root, "/workspace", self.dynamic, self.workload, self.executable,
                    retained, "pie", linker,
                )
            identity = evidence.validate_retained_link(
                self.root, "/workspace", self.dynamic, self.workload, self.executable,
                retained, "pie", linker, export_dynamic=True,
            )
        self.assertEqual(identity["linkage"], "pie")

    def test_accepts_each_sealed_linkage_and_returns_bound_identity(self) -> None:
        for linkage in ("static", "static-pie", "pie", "non-pie"):
            with self.subTest(linkage=linkage):
                identity = self.validate(linkage)
                self.assertEqual(identity["linkage"], linkage)
                self.assertEqual(identity["workload_sha256"], digest(self.workload))
                self.assertEqual(identity["executable_sha256"], digest(self.executable))

    def test_multi_object_reader_binds_exact_ordered_dynamic_inputs(self) -> None:
        second = self.root / "fixture.o"
        second.write_bytes(b"fixture object")
        workloads = (self.workload, second)
        receipt = self.dynamic_receipt("pie", workloads=workloads)
        with mock.patch.object(evidence, "_readelf", return_value=self.readelf("pie")):
            identity = evidence.validate_multi_object_link(
                self.dynamic, workloads, self.executable, receipt, "pie"
            )
            with self.assertRaisesRegex(evidence.ProductEvidenceError, "wrong input roster"):
                evidence.validate_link(self.dynamic, self.workload, self.executable, receipt, "pie")
            foreign = self.root / "foreign.o"
            foreign.write_bytes(b"foreign object")
            for changed in (
                (second, self.workload), (self.workload,), (self.workload, foreign),
                (self.workload, second, second),
            ):
                with self.subTest(workloads=changed), self.assertRaises(evidence.ProductEvidenceError):
                    evidence.validate_multi_object_link(
                        self.dynamic, changed, self.executable, receipt, "pie"
                    )
        self.assertEqual(identity["workload_sha256s"], [digest(path) for path in workloads])

    def test_dynamic_link_command_keeps_single_path_and_orders_plural_inputs(self) -> None:
        second = self.root / "fixture.o"
        second.write_bytes(b"fixture object")
        linker = "/owned/bin/mold"
        single = evidence._dynamic_link_command(
            self.root, self.workload, self.executable, "pie", linker,
        )
        plural = evidence._dynamic_link_command_for_workloads(
            self.root, (self.workload, second), self.executable, "pie", linker,
        )
        archive = str(self.root / "usr/lib/libcrabc-builtins.a")
        crti = str(self.root / "usr/lib/crti.o")
        workload_args = [str(self.workload), str(second)]
        self.assertEqual(single[single.index(crti) + 1:single.index(archive)], [str(self.workload)])
        self.assertLess(plural.index(str(self.workload)), plural.index(str(second)))
        self.assertEqual(plural[plural.index(crti) + 1:plural.index(archive)], workload_args)
        with self.assertRaisesRegex(evidence.ProductEvidenceError, "single-object"):
            evidence._dynamic_link_command(
                self.root, (self.workload, second), self.executable, "pie", linker,
            )

    def test_multi_object_reader_rejects_ambiguous_inputs_and_linkages(self) -> None:
        second = self.root / "fixture.o"
        second.write_bytes(b"fixture object")
        receipt = self.dynamic_receipt("pie", workloads=(self.workload, second))
        with mock.patch.object(evidence, "_readelf", return_value=self.readelf("pie")):
            for workloads in ((), [self.workload, second], (self.workload, self.workload)):
                with self.subTest(workloads=workloads), self.assertRaises(evidence.ProductEvidenceError):
                    evidence.validate_multi_object_link(
                        self.dynamic, workloads, self.executable, receipt, "pie"
                    )
            with self.assertRaisesRegex(evidence.ProductEvidenceError, "pie or non-pie"):
                evidence.validate_multi_object_link(
                    self.dynamic, (self.workload, second), self.executable, receipt, "static"
                )

    def test_every_link_input_mode_is_derived_from_the_product_owner(self) -> None:
        for product, modes, linkage in (
            (self.static, evidence.STATIC_LINK_INPUT_MODES, "static"),
            (self.dynamic, evidence.DYNAMIC_LINK_INPUT_MODES, "pie"),
        ):
            for relative, expected_mode in modes.items():
                with self.subTest(product=product.name, relative=relative):
                    path = product / relative
                    original_mode = path.stat().st_mode & 0o7777
                    self.assertEqual(original_mode, expected_mode)
                    path.chmod(0o600)
                    try:
                        with self.assertRaisesRegex(evidence.ProductEvidenceError, "source-bound mode"):
                            self.validate(linkage)
                    finally:
                        path.chmod(original_mode)

    def test_os_test_compile_product_preserves_source_bound_dynamic_link_modes(self) -> None:
        """The adapter copy must remain an admissible input to link validation."""
        copied = self.root / "os-test-compiler-product"
        baseline = os_test.tree_roster(self.dynamic)
        source_modes = {
            relative: (self.dynamic / relative).stat().st_mode & 0o7777
            for relative in evidence.DYNAMIC_LINK_INPUT_MODES
        }
        control = os_test.prepare_compile_product(self.dynamic, copied, baseline)

        self.assertEqual(
            {
                relative: (self.dynamic / relative).stat().st_mode & 0o7777
                for relative in evidence.DYNAMIC_LINK_INPUT_MODES
            },
            source_modes,
        )
        original_dynamic = self.dynamic
        self.dynamic = copied
        try:
            receipt = self.dynamic_receipt()
            with mock.patch.object(evidence, "_readelf", return_value=self.readelf("pie")):
                identity = evidence.validate_link(copied, self.workload, self.executable, receipt, "pie")
        finally:
            self.dynamic = original_dynamic

        self.assertEqual(identity["linkage"], "pie")
        self.assertEqual(os_test.tree_roster(copied), baseline)
        self.assertEqual(control["payload"], baseline)

    def test_tampered_workload_object_fails(self) -> None:
        receipt = self.dynamic_receipt()
        self.workload.write_bytes(b"changed object\n")
        with self.assertRaisesRegex(evidence.ProductEvidenceError, "workload|application"):
            self.validate("pie", receipt)

    def test_boolean_schema_is_not_an_integer_version(self) -> None:
        for linkage, product in (("static", self.static), ("pie", self.dynamic)):
            for target in ("manifest", "receipt"):
                with self.subTest(linkage=linkage, target=target):
                    manifest = product / "share/crabc/manifest.json"
                    original = manifest.read_text()
                    if target == "manifest":
                        value = json.loads(original)
                        value["schema"] = True
                        self.write_json(manifest, value)
                    receipt = self.static_receipt(linkage) if linkage == "static" else self.dynamic_receipt(linkage)
                    if target == "receipt":
                        value = json.loads(receipt.read_text())
                        value["schema"] = True
                        self.write_json(receipt, value)
                    try:
                        with self.assertRaisesRegex(evidence.ProductEvidenceError, "schema"):
                            self.validate(linkage, receipt)
                    finally:
                        manifest.write_text(original)

    def test_dynamic_receipt_rejects_unversioned_and_schema_one_hybrid_shapes(self) -> None:
        receipt = self.dynamic_receipt()
        record = json.loads(receipt.read_text())
        for changed in (
            {key: value for key, value in record.items() if key != "schema"},
            {**record, "application_search_kind": "runpath"},
        ):
            with self.subTest(changed=changed):
                self.write_json(receipt, changed)
                with self.assertRaisesRegex(evidence.ProductEvidenceError, "schema|fields"):
                    self.validate("pie", receipt)

    def test_dotdot_workload_path_fails_before_normalization(self) -> None:
        receipt = self.dynamic_receipt()
        redirected = self.root / "redirected-work"
        redirected.symlink_to(self.root, target_is_directory=True)
        lexical_workload = redirected / ".." / self.workload.name
        with mock.patch.object(evidence, "_readelf", return_value=self.readelf("pie")):
            with self.assertRaisesRegex(evidence.ProductEvidenceError, "lexical parent"):
                evidence.validate_link(
                    self.dynamic, lexical_workload, self.executable, receipt, "pie"
                )

    def test_symlinked_workload_ancestor_fails(self) -> None:
        receipt = self.dynamic_receipt()
        redirected = self.root / "redirected-work"
        redirected.symlink_to(self.workload.parent, target_is_directory=True)
        with mock.patch.object(evidence, "_readelf", return_value=self.readelf("pie")):
            with self.assertRaisesRegex(evidence.ProductEvidenceError, "workload object traverses a symlink"):
                evidence.validate_link(
                    self.dynamic, redirected / self.workload.name, self.executable, receipt, "pie"
                )

    def test_symlinked_product_payload_directory_fails(self) -> None:
        include = self.dynamic / "usr/include"
        moved = self.root / "moved-include"
        include.rename(moved)
        include.symlink_to(moved, target_is_directory=True)
        with self.assertRaisesRegex(evidence.ProductEvidenceError, "dynamic product headers traverses a symlink"):
            evidence._validate_dynamic_product(self.dynamic)

    def test_receipt_linker_must_be_an_executable_mold(self) -> None:
        receipt = self.static_receipt()
        record = json.loads(receipt.read_text(encoding="utf-8"))
        other = self.put("tools/not-a-linker", b"not lld\n")
        os.chmod(other, 0o755)
        record["resolved_linker"] = {"path": str(other), "sha256": digest(other)}
        self.write_json(receipt, record)
        with self.assertRaisesRegex(evidence.ProductEvidenceError, "pinned mold|source image manifest"):
            self.validate("static", receipt)

        receipt = self.static_receipt("static-pie")
        if evidence.ARCH == "aarch64":
            record = json.loads(receipt.read_text())
            record["resolved_linker"]["sha256"] = "0" * 64
            self.write_json(receipt, record)
            with self.assertRaisesRegex(evidence.ProductEvidenceError, "source image manifest"):
                self.validate("static-pie", receipt)
        else:
            os.chmod(self.linker, 0o644)
            with self.assertRaisesRegex(evidence.ProductEvidenceError, "executable"):
                self.validate("static-pie", receipt)

    def test_foreign_runtime_roster_fails(self) -> None:
        receipt = self.dynamic_receipt()
        record = json.loads(receipt.read_text(encoding="utf-8"))
        foreign = self.dynamic / "usr/lib/libforeign.so"
        foreign.write_bytes(b"foreign runtime\n")
        self.refresh_dynamic_manifest()
        manifest = self.dynamic / "share/crabc/manifest.json"
        record["manifest_sha256"] = digest(manifest)
        record["owned_runtime_inputs"].append("usr/lib/libforeign.so")
        self.write_json(receipt, record)
        with self.assertRaisesRegex(evidence.ProductEvidenceError, "runtime roster"):
            self.validate("pie", receipt)

    def combined_product(self, name: str = "combined") -> Path:
        """Compose the two fixture products the way the combined builder does."""

        sys.path.insert(0, str(ROOT / "scripts"))
        import build_x86_64_owned_combined_sysroot as combined

        # The static product's own Scrt1.o is never linked by a static mode.
        (self.static / "usr/lib/Scrt1.o").write_bytes(b"static unlinked Scrt1\n")
        source_sha256 = "a" * 64
        provenance_name = "share/crabc/libc-shared.provenance.json"
        state_name = "share/crabc/dynamic-product-state.json"
        library = self.dynamic / "usr/lib/libc.so"
        loader = self.dynamic / evidence.INTERPRETER.lstrip("/")
        library.write_bytes(bitmap_provider_elf())
        if not os.path.samefile(loader, library):
            loader.write_bytes(library.read_bytes())
        loader_receipt = self.dynamic / "share/crabc/loader.provenance.json"
        record = json.loads(loader_receipt.read_text())
        record["artifact"]["sha256"] = digest(loader)
        self.write_json(loader_receipt, record)
        self.write_json(self.dynamic / provenance_name, {
            "allocator_backend": "bitmap", "allocator_lifecycle_test_audit": False,
            "dependency_graph": {"bitmap_allocator_selected": True, "native_allocator_selected": False},
            "accepted_allocator": None, "allocator_flags": [],
            "shared_mimalloc_hidden_exports": {"status": "not-selected-bitmap"},
        })
        names = ("usr/lib/libc.so", evidence.INTERPRETER.lstrip("/"), provenance_name,
                 "share/crabc/producer-tools.json", "share/crabc/loader.provenance.json")
        self.write_json(self.dynamic / state_name, {
            "schema": combined.DYNAMIC_STATE_SCHEMA, "source_sha256": source_sha256,
            "allocator_backend": "bitmap", "allocator_lifecycle_test_audit": False,
            "payload_files": {name: digest(self.dynamic / name) for name in names},
        })
        self.refresh_dynamic_manifest()
        (self.static / "usr/lib/libc.a").write_bytes(bitmap_provider_archive())
        static_receipt = self.static / "share/crabc/libc-static.provenance.json"
        self.write_json(static_receipt, {
            "allocator_backend": {"implementation": "Crabc Rust bitmap allocator"}, "allocator_lifecycle_test_audit": False,
            "archive": {"name": "libc.a", "sha256": digest(self.static / "usr/lib/libc.a")},
            "accepted_allocator": None, "allocator_flags": [],
            "dependency_graph": {"bitmap_allocator_selected": True, "native_allocator_selected": False},
            "native_allocator": {"path": "crabc-allocator/PROVENANCE.md"},
        })
        for product in (self.static, self.dynamic):
            path = product / "share/crabc/manifest.json"
            manifest = json.loads(path.read_text(encoding="utf-8"))
            manifest.update(toolchain="pinned", build_profile="release")
            if "installed" in manifest:
                manifest["installed"]["files"].update({
                    "usr/lib/Scrt1.o": digest(self.static / "usr/lib/Scrt1.o"),
                    "usr/lib/libc.a": digest(self.static / "usr/lib/libc.a"),
                    "share/crabc/libc-static.provenance.json": digest(static_receipt),
                })
                manifest.update(source_sha256=source_sha256, allocator_backend="bitmap", allocator_lifecycle_test_audit=False,
                    purity={"target_runtime_inputs": ["Crabc Rust bitmap allocator in the selected crabc-libc Rust object"]})
            self.write_json(path, manifest)
        output = self.root / name
        combined.compose({"static": self.static, "dynamic": self.dynamic}, output)
        return output

    def test_combined_sysroot_embeds_each_product_at_its_own_paths(self) -> None:
        root = self.combined_product()
        for validate in (evidence._validate_static_product, evidence._validate_dynamic_product):
            with self.subTest(validate=validate.__name__):
                manifest, files = validate(root)
                self.assertEqual(manifest, root / "share/crabc/manifest.json")
                # The installed roster is the whole combined tree.
                self.assertEqual(files, json.loads(manifest.read_text(encoding="utf-8"))["files"])

    def test_combined_bitmap_dynamic_rechecks_relocated_provenance(self) -> None:
        root = self.combined_product()
        top_path = root / "share/crabc/manifest.json"
        dynamic_path = root / "share/crabc/dynamic/manifest.json"
        top = json.loads(top_path.read_text())
        dynamic = json.loads(dynamic_path.read_text())
        placements = top["products"]["dynamic"]["placements"]
        def placed(name: str) -> Path:
            return root / placements[name]
        library = root / "usr/lib/libc.so"
        loader = root / evidence.INTERPRETER.lstrip("/")
        loader.write_bytes(library.read_bytes())
        loader_receipt = placed("share/crabc/loader.provenance.json")
        loader_record = json.loads(loader_receipt.read_text())
        loader_record["artifact"]["sha256"] = digest(loader)
        self.write_json(loader_receipt, loader_record)
        tools_path = placed("share/crabc/producer-tools.json")
        tools = json.loads(tools_path.read_text())
        self.write_json(tools_path, tools)
        provenance_name = "share/crabc/libc-shared.provenance.json"
        placements[provenance_name] = "share/crabc/dynamic/libc-shared.provenance.json"
        provenance = placed(provenance_name)
        self.write_json(provenance, {"allocator_backend": "bitmap", "allocator_lifecycle_test_audit": False,
                                   "dependency_graph": {"bitmap_allocator_selected": True, "native_allocator_selected": False},
                                   "accepted_allocator": None, "allocator_flags": [],
                                   "shared_mimalloc_hidden_exports": {"status": "not-selected-bitmap"}})
        names = ("usr/lib/libc.so", evidence.INTERPRETER.lstrip("/"), provenance_name,
                 "share/crabc/producer-tools.json", "share/crabc/loader.provenance.json")
        for name in names:
            dynamic["files"][name] = digest(placed(name))
            top["files"][placements[name]] = dynamic["files"][name]
        state_name = "share/crabc/dynamic-product-state.json"
        state = placed(state_name)
        self.write_json(state, {"schema": "crabc.x86_64-owned-dynamic-materialization/v1",
                               "allocator_backend": "bitmap", "allocator_lifecycle_test_audit": False,
                               "payload_files": {name: dynamic["files"][name] for name in names}})
        dynamic["files"][state_name] = digest(state)
        top["files"][placements[state_name]] = digest(state)
        self.write_json(dynamic_path, dynamic)
        top["files"]["share/crabc/dynamic/manifest.json"] = digest(dynamic_path)
        self.write_json(top_path, top)
        with mock.patch.object(evidence, "_audit_dynamic_bitmap_symbols"):
            with evidence._reuse_product_validations({root}):
                evidence._validate_dynamic_product(root)
                evidence._validate_dynamic_product(root)
                provenance.write_bytes(provenance.read_bytes() + b" ")
                with self.assertRaises(evidence.ProductEvidenceError):
                    evidence._validate_dynamic_product(root)

    def test_combined_product_reader_rejects_resealed_crossed_profiles(self) -> None:
        root = self.combined_product()
        path = root / "share/crabc/dynamic/manifest.json"
        embedded = json.loads(path.read_text())
        embedded["hardening_profile"] = "hardened"
        self.write_json(path, embedded)
        manifest_path = root / "share/crabc/manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["files"]["share/crabc/dynamic/manifest.json"] = digest(path)
        self.write_json(manifest_path, manifest)
        for validate in (evidence._validate_static_product, evidence._validate_dynamic_product):
            with self.subTest(validate=validate.__name__), self.assertRaisesRegex(
                    evidence.ProductEvidenceError, "combined product profiles differ"):
                validate(root)

    def test_combined_product_reader_rejects_extra_profile_alias(self) -> None:
        root = self.combined_product()
        (root / "lib/extra-loader.so").symlink_to(f"ld-crabc-{evidence.ARCH}.so.1")
        path = root / "share/crabc/manifest.json"
        manifest = json.loads(path.read_text())
        manifest["symlinks"]["lib/extra-loader.so"] = f"ld-crabc-{evidence.ARCH}.so.1"
        self.write_json(path, manifest)
        for validate in (evidence._validate_static_product, evidence._validate_dynamic_product):
            with self.subTest(validate=validate.__name__), self.assertRaises(evidence.ProductEvidenceError):
                validate(root)

    def test_combined_product_reader_rejects_modes_from_another_profile(self) -> None:
        root = self.combined_product()
        path = root / "share/crabc/manifest.json"
        manifest = json.loads(path.read_text())
        manifest["modes"] = list(evidence.NativeRuntimeProfile.HARDENED.combined_modes)
        self.write_json(path, manifest)
        for validate in (evidence._validate_static_product, evidence._validate_dynamic_product):
            with self.subTest(validate=validate.__name__), self.assertRaises(evidence.ProductEvidenceError):
                validate(root)

    def test_dynamic_product_consumers_accept_a_combined_sysroot(self) -> None:
        # The fork workload compiles against the product's own stdint.h.
        (self.dynamic / "usr/include/stdint.h").write_bytes(b"/* owned stdint */\n")
        self.refresh_dynamic_manifest()
        root = self.combined_product()
        manifest = root / "share/crabc/manifest.json"
        fork = self.load_consumer("owned_dynamic_fork_evidence")
        audit = self.load_consumer("owned_posix_filesystem_audit")
        self.assertEqual(fork.product_manifest(root), manifest)
        self.assertEqual(audit.validate_dynamic_product(root), root)

    def test_compiler_helper_uses_embedded_dynamic_profile_in_combined_sysroot(self) -> None:
        root = self.combined_product()
        import crabc_cc_owned_dynamic as driver
        import compiler_helper_evidence as compiler_helpers

        manifest = driver.validate_installation(root)
        self.assertEqual(manifest["format"], evidence.COMBINED_SYSROOT_FORMAT)
        self.assertEqual(
            compiler_helpers.dynamic_product_profile_from_admitted_manifest(root, manifest), "release"
        )

    @staticmethod
    def load_consumer(name: str):
        spec = importlib.util.spec_from_file_location(f"{name}_combined_test", ROOT / "compat/x86_64" / f"{name}.py")
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        return module

    def test_combined_sysroot_rejects_substituted_or_moved_product_payload(self) -> None:
        root = self.combined_product()
        path = root / "share/crabc/manifest.json"
        original = path.read_text(encoding="utf-8")

        def substitute(record: dict) -> None:
            (root / "usr/lib/libc.a").write_bytes(b"foreign\n")
            record["files"]["usr/lib/libc.a"] = digest(root / "usr/lib/libc.a")

        def move(record: dict) -> None:
            record["products"]["dynamic"]["placements"]["usr/lib/libc.so"] = "usr/lib/libc.a"

        def drop(record: dict) -> None:
            record["products"]["static"]["placements"]["usr/lib/crt1.o"] = None

        def forget_alias(record: dict) -> None:
            (root / f"lib/ld-musl-{evidence.ARCH}.so.1").unlink()
            record["symlinks"] = {}

        for validate, edit, message in (
            (evidence._validate_static_product, substitute, "static payload unchanged: usr/lib/libc.a"),
            (evidence._validate_dynamic_product, move, "moved dynamic payload: usr/lib/libc.so"),
            (evidence._validate_static_product, drop, "moved static payload: usr/lib/crt1.o"),
            (evidence._validate_dynamic_product, forget_alias, "aliases omit the dynamic product"),
        ):
            with self.subTest(message=message):
                record = json.loads(original)
                edit(record)
                self.write_json(path, record)
                with self.assertRaisesRegex(evidence.ProductEvidenceError, message):
                    validate(root)
                path.write_text(original, encoding="utf-8")
                (root / "usr/lib/libc.a").write_bytes((self.static / "usr/lib/libc.a").read_bytes())
                if not (root / f"lib/ld-musl-{evidence.ARCH}.so.1").is_symlink():
                    (root / f"lib/ld-musl-{evidence.ARCH}.so.1").symlink_to(f"ld-crabc-{evidence.ARCH}.so.1")
                validate(root)

    def debug_product(self) -> Path:
        state = {"build_profile": "debug", "allocator_backend": "bitmap",
                 "allocator_lifecycle_test_audit": False, "status": "materialized-unqualified"}
        self.write_json(self.dynamic / "share/crabc/dynamic-product-state.json", state)
        self.write_json(self.dynamic / "share/crabc/libc-shared.provenance.json", debug_bitmap_provenance("dynamic"))
        library = self.dynamic / "usr/lib/libc.so"
        loader = self.dynamic / evidence.INTERPRETER.lstrip("/")
        library.write_bytes(bitmap_provider_elf())
        if not os.path.samefile(loader, library):
            loader.write_bytes(library.read_bytes())
        loader_path = self.dynamic / "share/crabc/loader.provenance.json"
        loader = json.loads(loader_path.read_text())
        loader.pop("cargo")
        loader["artifact"]["sha256"] = digest(self.dynamic / evidence.INTERPRETER.lstrip("/"))
        loader.update(build_profile="debug", compiler_command=[])
        self.write_json(loader_path, loader)
        manifest_path = self.dynamic / "share/crabc/manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest.update(build_profile="debug", source_sha256="a" * 64, files={name: value for name, value in self.payload_manifest(self.dynamic).items() if name != "share/crabc/manifest.json"})
        self.write_json(manifest_path, manifest)
        return self.dynamic

    @requires_debug_dynamic_product
    def test_debug_product_source_and_installed_driver_accept_the_same_sealed_payload(self) -> None:
        import crabc_cc_owned_dynamic as driver
        product = self.debug_product()
        evidence._validate_dynamic_product(product)
        evidence.validate_debug_product_source(product, "a" * 64)
        self.assertEqual(driver.validate(product)["source_sha256"], "a" * 64)

    @requires_debug_dynamic_product
    def test_combined_debug_product_source_uses_embedded_dynamic_manifest(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        import build_x86_64_owned_combined_sysroot as combined
        self.debug_product()
        for product in (self.static, self.dynamic):
            path = product / "share/crabc/manifest.json"
            manifest = json.loads(path.read_text())
            manifest["toolchain"] = "pinned"
            if product == self.static:
                manifest.update(source_sha256="a" * 64, build_profile="debug", allocator_backend="bitmap",
                                allocator_lifecycle_test_audit=False)
            self.write_json(path, manifest)
        root = self.root / "combined-debug"
        combined.compose({"static": self.static, "dynamic": self.dynamic}, root)
        evidence.validate_dynamic_product_source(root, "a" * 64)
        with self.assertRaises(evidence.ProductEvidenceError):
            evidence.validate_dynamic_product_source(root, "b" * 64)

    @requires_debug_dynamic_product
    def test_dynamic_product_reader_rejects_debug_loader_labelled_release(self) -> None:
        product = self.debug_product()
        path = product / "share/crabc/manifest.json"
        manifest = json.loads(path.read_text())
        manifest["build_profile"] = "release"
        self.write_json(path, manifest)
        with self.assertRaises(evidence.ProductEvidenceError):
            evidence._validate_dynamic_product(product)

    def test_arm_release_source_uses_materialization_state(self) -> None:
        state = self.dynamic / "share/crabc/dynamic-product-state.json"
        self.write_json(state, {"schema": "crabc.x86_64-owned-dynamic-materialization/v1", "source_sha256": "a" * 64})
        manifest = self.dynamic / "share/crabc/manifest.json"
        record = {"format": "crabc-aarch64-owned-dynamic-sysroot-v1", "build_profile": "release"}
        with (mock.patch.object(evidence, "_validate_dynamic_product"),
              mock.patch.object(evidence, "_product_manifest", return_value=(manifest, record, None))):
            evidence.validate_dynamic_product_source(self.dynamic, "a" * 64)
            with self.assertRaisesRegex(evidence.ProductEvidenceError, "source differs"):
                evidence.validate_dynamic_product_source(self.dynamic, "b" * 64)

    def test_release_product_source_uses_sealed_materialization_state(self) -> None:
        state_path = self.dynamic / "share/crabc/dynamic-product-state.json"
        self.write_json(state_path, {
            "schema": "crabc.x86_64-owned-dynamic-materialization/v1", "source_sha256": "a" * 64,
        })
        self.refresh_dynamic_manifest()
        manifest_path = self.dynamic / "share/crabc/manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["build_profile"] = "release"
        self.write_json(manifest_path, manifest)
        evidence.validate_dynamic_product_source(self.dynamic, "a" * 64)
        with self.assertRaisesRegex(evidence.ProductEvidenceError, "source differs"):
            evidence.validate_dynamic_product_source(self.dynamic, "b" * 64)
        self.write_json(state_path, {
            "schema": "crabc.x86_64-owned-dynamic-materialization/v1", "source_sha256": "b" * 64,
        })
        with self.assertRaisesRegex(evidence.ProductEvidenceError, "dynamic-product-state.json hash differs"):
            evidence.validate_dynamic_product_source(self.dynamic, "b" * 64)

    def test_release_product_source_rejects_wrong_materialization_schema(self) -> None:
        self.write_json(self.dynamic / "share/crabc/dynamic-product-state.json", {
            "schema": "other", "source_sha256": "a" * 64,
        })
        self.refresh_dynamic_manifest()
        manifest_path = self.dynamic / "share/crabc/manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest.update(build_profile="release", source_sha256="a" * 64)
        self.write_json(manifest_path, manifest)
        with self.assertRaisesRegex(evidence.ProductEvidenceError, "source state schema"):
            evidence.validate_dynamic_product_source(self.dynamic, "a" * 64)

    @requires_debug_dynamic_product
    def test_rehashed_debug_product_stale_source_is_rejected(self) -> None:
        product = self.debug_product()
        with self.assertRaisesRegex(evidence.ProductEvidenceError, "source differs"):
            evidence.validate_debug_product_source(product, "b" * 64)

    @requires_debug_dynamic_product
    def test_debug_product_missing_source_is_rejected_by_installed_driver(self) -> None:
        import crabc_cc_owned_dynamic as driver
        product = self.debug_product()
        manifest_path = product / "share/crabc/manifest.json"
        manifest = json.loads(manifest_path.read_text())
        for value in (None, True, "invalid", "a" * 63):
            with self.subTest(value=value):
                manifest["source_sha256"] = value
                self.write_json(manifest_path, manifest)
                with self.assertRaisesRegex(driver.shared.DriverError, "source digest"):
                    driver.validate(product)
                with self.assertRaisesRegex(evidence.ProductEvidenceError, "source digest"):
                    evidence._validate_dynamic_product(product)

    @requires_debug_dynamic_product
    def test_rehashed_debug_product_state_and_provenance_drift_are_rejected(self) -> None:
        product = self.debug_product()
        for filename, key, value in (
            ("dynamic-product-state.json", "runtime_v1_published", True),
            ("dynamic-product-state.json", "allocator_lifecycle_test_audit", 0),
            ("dynamic-product-state.json", "status", "qualified"),
            ("libc-shared.provenance.json", "allocator_backend", "accepted-" "c"),
            ("libc-shared.provenance.json", "build_profile", "release"),
        ):
            with self.subTest(filename=filename, key=key):
                path = product / "share/crabc" / filename
                original = path.read_bytes()
                record = json.loads(original)
                record[key] = value
                self.write_json(path, record)
                manifest_path = product / "share/crabc/manifest.json"
                manifest = json.loads(manifest_path.read_text())
                manifest["files"] = {name: value for name, value in self.payload_manifest(product).items() if name != "share/crabc/manifest.json"}
                self.write_json(manifest_path, manifest)
                with self.assertRaises(evidence.ProductEvidenceError):
                    evidence._validate_dynamic_product(product)
                with self.assertRaisesRegex(evidence.ProductEvidenceError, "state differs|provenance differs"):
                    evidence.validate_debug_product_source(product, "a" * 64)
                path.write_bytes(original)

    @requires_debug_dynamic_product
    def test_debug_product_rejects_resealed_foreign_or_missing_provider(self) -> None:
        product = self.debug_product()
        state_path = product / "share/crabc/dynamic-product-state.json"
        provenance_path = product / "share/crabc/libc-shared.provenance.json"
        state = json.loads(state_path.read_text())
        provenance = json.loads(provenance_path.read_text())
        for label in ("foreign", "missing", "wrong-features", "c-allocator"):
            with self.subTest(label=label):
                candidate_state = copy.deepcopy(state)
                candidate_provenance = copy.deepcopy(provenance)
                if label == "foreign":
                    candidate_state["allocator_backend"] = candidate_provenance["allocator_backend"] = "accepted-" "c"
                elif label == "missing":
                    del candidate_state["allocator_backend"]
                    del candidate_provenance["allocator_backend"]
                elif label == "wrong-features":
                    candidate_provenance["source_runtime"]["features"] = "x86-owned-static-runtime"
                else:
                    candidate_provenance["source_runtime"]["c_allocator"] = {}
                self.write_json(state_path, candidate_state)
                self.write_json(provenance_path, candidate_provenance)
                self.refresh_dynamic_manifest()
                with self.assertRaises(evidence.ProductEvidenceError):
                    evidence._validate_dynamic_product(product)

    def test_dynamic_product_requires_its_sealed_driver(self) -> None:
        receipt = self.dynamic_receipt()
        (self.dynamic / "bin/crabc-cc-dynamic").unlink()
        with self.assertRaisesRegex(evidence.ProductEvidenceError, "sealed driver"):
            self.validate("pie", receipt)

    def test_dynamic_product_requires_its_shared_static_helper(self) -> None:
        receipt = self.dynamic_receipt()
        (self.dynamic / "share/crabc/crabc_cc_static.py").unlink()
        with self.assertRaisesRegex(evidence.ProductEvidenceError, "shared static helper"):
            self.validate("pie", receipt)

    def test_dynamic_product_requires_its_headers(self) -> None:
        receipt = self.dynamic_receipt()
        headers = self.dynamic / "usr/include"
        (headers / "fixture.h").unlink()
        headers.rmdir()
        with self.assertRaisesRegex(evidence.ProductEvidenceError, "headers"):
            self.validate("pie", receipt)

    def test_stale_runtime_and_manifest_fail(self) -> None:
        receipt = self.dynamic_receipt()
        runtime = "usr/lib/libcrabc-builtins.a" if evidence.ARCH == "aarch64" else "usr/lib/libc.so"
        (self.dynamic / runtime).write_bytes(b"new owned runtime\n")
        self.refresh_dynamic_manifest()
        with self.assertRaisesRegex(evidence.ProductEvidenceError, "manifest hash|runtime input"):
            self.validate("pie", receipt)

    def test_tampered_output_fails(self) -> None:
        receipt = self.static_receipt()
        self.executable.write_bytes(b"different executable\n")
        with self.assertRaisesRegex(evidence.ProductEvidenceError, "output"):
            self.validate("static", receipt)

    def test_linkage_mode_mismatch_fails(self) -> None:
        receipt = self.static_receipt()
        with self.assertRaisesRegex(evidence.ProductEvidenceError, "mode"):
            self.validate("static-pie", receipt)

    def test_missing_receipt_fails(self) -> None:
        receipt = self.dynamic_receipt()
        receipt.unlink()
        with self.assertRaisesRegex(evidence.ProductEvidenceError, "receipt"):
            self.validate("pie", receipt)

    def test_foreign_dynamic_needed_entry_fails(self) -> None:
        receipt = self.dynamic_receipt()
        elf = self.readelf("pie")
        elf["dynamic"] = elf["dynamic"].replace(
            "Shared library: [libc.so]", "Shared library: [libforeign.so]"
        )
        with mock.patch.object(evidence, "_readelf", return_value=elf):
            with self.assertRaisesRegex(evidence.ProductEvidenceError, "DT_NEEDED"):
                evidence.validate_link(self.dynamic, self.workload, self.executable, receipt, "pie")


if __name__ == "__main__":
    unittest.main()
