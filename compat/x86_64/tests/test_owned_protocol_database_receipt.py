"""Focused contract tests for the fixed-musl protocol-database receipt."""

from __future__ import annotations

import importlib.util
import hashlib
import json
import os
import stat
import subprocess
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "compat/x86_64"))
import owned_protocol_database as producer  # noqa: E402
import owned_protocol_database_receipt as receipt  # noqa: E402
from loader_debug_abi_evidence import Elf  # noqa: E402
from owned_static_link_authority import (  # noqa: E402
    StaticLinkAuthorityError,
    require_static_functions,
)


class OwnedProtocolDatabaseReceiptTests(unittest.TestCase):
    def setUp(self) -> None:
        (ROOT / ".work").mkdir(exist_ok=True)
        self.work = Path(tempfile.mkdtemp(prefix="protocol-database-receipt.", dir=ROOT / ".work"))

    def tearDown(self) -> None:
        shutil.rmtree(self.work)

    def test_fixed_table_matrix_has_three_nonreused_six_mode_arms(self) -> None:
        matrix = producer.expected_executions()

        self.assertEqual(tuple(producer.ARMS), ("installed", "reproduction", "extracted"))
        self.assertEqual(tuple(producer.ENTRY_MODES), tuple(receipt.ENTRY_MODES))
        self.assertEqual(set(matrix), {"oracle", *{
            f"{arm}-{mode}" for arm in producer.ARMS for mode in producer.ENTRY_MODES
        }})
        self.assertEqual(len(matrix), 19)
        self.assertEqual(matrix["installed-dynamic-pie-direct"][1], [f"/lib/ld-crabc-{producer.ARCH}.so.1", "/workload"])

    def test_receipt_source_map_selects_proto_c_provider_not_system_parser(self) -> None:
        sources = producer.source_records()
        provider = (ROOT / producer.RUST_PROVIDER).read_text(encoding="utf-8")

        self.assertEqual(set(sources), {path.as_posix() for path in producer.SOURCE_FILES})
        self.assertIn("src/network/proto.c", provider)
        self.assertIn("PROTOCOLS", provider)
        self.assertNotIn("SYS_OPENAT", provider)

    def test_provider_projection_rejects_missing_or_undefined_proto_symbol(self) -> None:
        rows = b"\n".join(
            f"{index}: 0000000000000000 0 FUNC GLOBAL DEFAULT 1 {name}".encode()
            for index, name in enumerate(producer.PROVIDERS, start=1)
        ) + b"\n"
        self.assertEqual(set(producer.provider_rows(rows, "test provider")), set(producer.PROVIDERS))

        incomplete = rows.replace(b"getprotoent\n", b"")
        with self.assertRaisesRegex(producer.ProtocolDatabaseError, "lacks getprotoent"):
            producer.provider_rows(incomplete, "incomplete provider")
        undefined = rows.replace(b"DEFAULT 1 getprotoent", b"DEFAULT UND getprotoent")
        with self.assertRaisesRegex(producer.ProtocolDatabaseError, "invalid provider binding"):
            producer.provider_rows(undefined, "undefined provider")

    def test_provider_projection_requires_local_binding_only_for_static_final_images(self) -> None:
        global_rows = b"\n".join(
            f"{index}: 0000000000000000 0 FUNC GLOBAL DEFAULT 1 {name}".encode()
            for index, name in enumerate(producer.PROVIDERS, start=1)
        ) + b"\n"
        local_rows = global_rows.replace(b"GLOBAL", b"LOCAL")

        with self.assertRaisesRegex(producer.ProtocolDatabaseError, "invalid provider binding"):
            producer.provider_rows(local_rows, "static final provider")
        self.assertEqual(set(producer.provider_rows(local_rows, "static final provider", binding="LOCAL")),
                         set(producer.PROVIDERS))
        self.assertEqual(set(producer.provider_rows(global_rows, "oracle object")), set(producer.PROVIDERS))

    def test_oracle_trace_normalization_allows_only_pinned_group_revisits(self) -> None:
        archive = Path("/opt/musl-1.2.6/lib/libc.a")
        rows = [
            "trace: /workspace/workload.o",
            f"trace: {archive}(clone.lo)",
            f"trace: {archive}(free.lo)",
            f"trace: {archive}(realloc.lo)",
            f"trace: {archive}(clone.lo)",
            f"trace: {archive}(free.lo)",
            f"trace: {archive}(realloc.lo)",
            f"trace: {archive}(proto.lo)",
        ]
        normalized = producer.normalize_pinned_musl_link_trace("\n".join(rows).encode(), archive)
        self.assertEqual(normalized.decode().splitlines(), list(dict.fromkeys(rows)))

        unexpected_member = rows + [f"trace: {archive}(proto.lo)"]
        with self.assertRaisesRegex(producer.ProtocolDatabaseError, "repeats an unexpected input"):
            producer.normalize_pinned_musl_link_trace("\n".join(unexpected_member).encode(), archive)
        unexpected_direct = rows + ["trace: /workspace/workload.o"]
        with self.assertRaisesRegex(producer.ProtocolDatabaseError, "repeats an unexpected input"):
            producer.normalize_pinned_musl_link_trace("\n".join(unexpected_direct).encode(), archive)
        missing_revisit = rows[:-2]
        with self.assertRaisesRegex(producer.ProtocolDatabaseError, "repeats an unexpected input"):
            producer.normalize_pinned_musl_link_trace("\n".join(missing_revisit).encode(), archive)

    def test_oracle_map_projection_requires_unique_exact_provider_owners(self) -> None:
        provider_owner = "/opt/musl-1.2.6/lib/libc.a(proto.lo)"
        owners = {name: provider_owner for name in producer.PROVIDERS}
        owners.update({
            "strcmp": "/opt/musl-1.2.6/lib/libc.a(strcmp.lo)",
            "strlen": "/opt/musl-1.2.6/lib/libc.a(strlen.lo)",
        })
        rows = ["VMA       Size Align Out In Symbol"]
        for index, (name, owner) in enumerate(owners.items(), start=1):
            rows.extend((f"0x{index * 16:x} 16 1 {owner}:(.text.{name})",
                         f"0x{index * 16:x} 0 0 {name}"))
        link_map = self.work / "oracle.map"
        link_map.write_text("\n".join(rows) + "\n", encoding="utf-8")

        self.assertEqual(producer._oracle_provider_map(link_map, owners), link_map.read_bytes())
        duplicate = rows + [rows[1]]
        link_map.write_text("\n".join(duplicate) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(producer.ProtocolDatabaseError, "does not select one endprotoent input"):
            producer._oracle_provider_map(link_map, owners)

    def test_arm_oracle_map_accepts_only_mapping_symbols_before_provider(self) -> None:
        owner = "/opt/musl-1.2.6/lib/libc.a(proto.lo)"
        owners = {name: owner for name in producer.PROVIDERS}
        rows = ["VMA Size Align Out In Symbol"]
        for index, name in enumerate(producer.PROVIDERS, start=1):
            rows.extend((f"0x{index * 16:x} 16 1 {owner}:(.text.{name})",
                         f"0x{index * 16:x} 0 0 $x", f"0x{index * 16:x} 0 0 {name}"))
        link_map = self.work / "oracle-arm.map"
        link_map.write_text("\n".join(rows) + "\n", encoding="utf-8")
        with mock.patch.object(producer, "ARCH", "aarch64"):
            self.assertEqual(producer._oracle_provider_map(link_map, owners), link_map.read_bytes())
            rows[2] = "0x10 0 0 foreign"
            link_map.write_text("\n".join(rows) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(producer.ProtocolDatabaseError, "does not bind"):
                producer._oracle_provider_map(link_map, owners)

    def test_oracle_provider_authority_keeps_temporary_map_outside_report_tree(self) -> None:
        evidence = self.work / "evidence"
        evidence.mkdir()
        archive = Path("/opt/musl-1.2.6/lib/libc.a")
        compiler_root = Path(f"/usr/lib/gcc/{producer.ARCH}-alpine-linux-musl/15.2.0")
        owner_members = {name: "proto.lo" for name in producer.PROVIDERS}
        owner_members.update({"strcmp": "strcmp.lo", "strlen": "strlen.lo"})
        owners = {name: f"{archive}({member})" for name, member in owner_members.items()}
        sources = {name: (member, f"source:{name}".encode(), {}) for name, member in owner_members.items()}
        trace_rows = [
            "trace: /workspace/workload.o",
            f"trace: {archive.parent / 'Scrt1.o'}",
            f"trace: {archive.parent / 'crti.o'}",
            f"trace: {archive.parent / 'crtn.o'}",
            f"trace: {compiler_root}/crtbeginS.o",
            f"trace: {compiler_root}/crtendS.o",
            f"trace: {archive}(clone.lo)",
            f"trace: {archive}(free.lo)",
            f"trace: {archive}(realloc.lo)",
            f"trace: {archive}(clone.lo)",
            f"trace: {archive}(free.lo)",
            f"trace: {archive}(realloc.lo)",
            *(f"trace: {owner}" for owner in dict.fromkeys(owners.values())),
        ]
        trace = evidence / "oracle.trace"
        trace.write_text("\n".join(trace_rows) + "\n", encoding="utf-8")
        scratch_root = self.work / f".work/{producer.ARCH}/tmp"
        evidence.chmod(0o555)

        def check_scratch(path: Path, _executable: Path, admitted: object, _contracts: object) -> None:
            self.assertTrue(path.is_relative_to(scratch_root))
            self.assertFalse(path.is_relative_to(evidence))
            self.assertEqual(path.read_bytes(), b"selected map\n")

        try:
            with mock.patch.object(producer, "ROOT", self.work), \
                 mock.patch.object(producer, "_archive_functions", return_value=sources), \
                 mock.patch.object(producer, "_audit_oracle_trace_inputs"), \
                 mock.patch.object(producer, "_oracle_provider_map", return_value=b"selected map\n"), \
                 mock.patch.object(producer, "require_static_functions", side_effect=check_scratch):
                owner = producer.oracle_static_provider_authority(
                    archive, self.work / "workload.o", self.work / "oracle", evidence / "oracle.map", trace)
        finally:
            evidence.chmod(0o755)

        self.assertEqual(owner, owners[producer.PROVIDERS[0]])
        self.assertEqual([path.name for path in evidence.iterdir()], ["oracle.trace"])

    @unittest.skipUnless(Path("/opt/musl-1.2.6/.crabc-oracle").is_file(), "requires the pinned native image")
    def test_patched_static_import_target_bytes_fail_authority(self) -> None:
        compiler, linker = shutil.which("cc"), shutil.which("mold")
        if compiler is None or linker is None:
            self.skipTest("native compiler and mold are required")
        root = self.work / "import-authority"
        root.mkdir()
        provider_source = root / "provider.s"
        target_source = root / "target.s"
        provider_object = root / "provider.o"
        target_object = root / "target.o"
        archive = root / "libtarget.a"
        executable = root / "probe"
        link_map = root / "probe.map"
        provider_lines = [".text"]
        for name in producer.PROVIDERS:
            provider_lines.extend((f".globl {name}", f".type {name},@function", f"{name}:",
                                   "call strcmp", "call strlen", "ret", f".size {name},.-{name}"))
        provider_lines.extend((".globl _start", ".type _start,@function", "_start: ret", ".size _start,.-_start"))
        provider_asm = "\n".join(provider_lines) + "\n"
        target_asm = (
            ".text\n.globl strcmp\n.type strcmp,@function\nstrcmp: mov $7,%eax\nret\n"
            ".size strcmp,.-strcmp\n.globl strlen\n.type strlen,@function\nstrlen: mov $9,%eax\nret\n"
            ".size strlen,.-strlen\n"
        )
        if producer.ARCH == "aarch64":
            provider_asm = provider_asm.replace("@function", "%function").replace("call ", "bl ")
            target_asm = target_asm.replace("@function", "%function").replace("mov $7,%eax", "mov w0, #7").replace("mov $9,%eax", "mov w0, #9")
        provider_source.write_text(provider_asm, encoding="utf-8")
        target_source.write_text(target_asm, encoding="utf-8")
        subprocess.run((compiler, "-c", provider_source, "-o", provider_object), check=True,
                       capture_output=True)
        subprocess.run((compiler, "-c", target_source, "-o", target_object), check=True,
                       capture_output=True)
        subprocess.run(("ar", "rcs", archive, target_object), check=True, capture_output=True)
        linked = subprocess.run((linker, "-static", "-e", "_start", "--trace", "-Map=" + str(link_map),
                                 provider_object, archive, "-o", executable), check=True,
                                capture_output=True, text=True)
        owner = f"{archive}(target.o)"
        self.assertEqual(linked.stdout.count("trace: " + owner), 1)
        member = subprocess.run(("ar", "p", archive, "target.o"), check=True, capture_output=True).stdout
        owners = {name: str(provider_object) for name in producer.PROVIDERS}
        owners.update({name: owner for name in producer.ORACLE_PROTO_IMPORTS})
        contracts = producer._oracle_static_contracts(owners)
        admitted = {str(provider_object): provider_object, owner: member}
        require_static_functions(link_map, executable, admitted, contracts)

        image = Elf(executable)
        symbol = image.symbol("strcmp", dynamic=False)
        section = image.sections[symbol["section"]]
        offset = section[4] + symbol["value"] - section[3]
        patched = bytearray(executable.read_bytes())
        patched[offset] ^= 1
        executable.write_bytes(patched)
        with self.assertRaisesRegex(StaticLinkAuthorityError, "linked static function bytes differ from selected input: strcmp"):
            require_static_functions(link_map, executable, admitted, contracts)

    def test_reader_has_a_fixed_nonpromoting_component_identity(self) -> None:
        self.assertEqual(receipt.SCHEMA, "crabc.x86_64-owned-protocol-database-products/v2")
        self.assertEqual(receipt.COMPONENT, "protocol-database-product")
        self.assertEqual(receipt.REPORT_NAME, "owned-protocol-database-products.json")

    def test_oracle_extracts_current_manifest_archive_and_rejects_changed_bytes(self) -> None:
        archive = self.work / "libc.a"
        archive.write_bytes(b"current image archive")
        compiler = self.work / "musl-gcc"
        compiler.write_bytes(b"compiler fixture")
        manifest_path = self.work / producer.ORACLE_IMAGE_MANIFEST
        manifest_path.parent.mkdir(parents=True)
        manifest_path.write_text(json.dumps({
            "schema": f"crabc.{producer.ARCH}-owned-resolver-network-image-inputs/v1",
            "files": {str(archive): {
                "path": str(archive), "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
                "size": archive.stat().st_size, "mode": stat.S_IMODE(archive.stat().st_mode),
            }},
        }))
        with mock.patch.object(producer, "ROOT", self.work), \
             mock.patch.object(producer, "MUSL_CC", compiler), \
             mock.patch.object(producer, "PINNED_MUSL_ARCHIVE", archive), \
             mock.patch.object(producer, "_run", side_effect=RuntimeError("archive extraction reached")) as run:
            with self.assertRaisesRegex(RuntimeError, "archive extraction reached"):
                producer._oracle_object(self.work, 1.0)
            run.assert_called_once()
            archive.write_bytes(b"changed image archive")
            with self.assertRaisesRegex(producer.ProtocolDatabaseError, "archive differs"):
                producer._oracle_object(self.work, 1.0)
            run.assert_called_once()

    def test_reader_rejects_compiler_reported_alpine_archive_as_proto_oracle(self) -> None:
        oracle = {
            "archive": {"path": "/usr/lib/libc.a", "sha256": "0" * 64,
                        "byte_length": 1, "mode": 0o644},
            "object": {}, "symbols": {}, "undefined": {},
        }
        with self.assertRaisesRegex(receipt.ReceiptError, "source-built musl 1.2.6 archive"):
            receipt._oracle(ROOT, self.work, oracle)

    def test_product_arms_admit_byte_identical_extraction_directory_modes(self) -> None:
        """Extraction may preserve setgid header directories without changing payload bytes."""

        class ProductFixture:
            @staticmethod
            def static_manifest(_root: Path) -> None:
                return None

            @staticmethod
            def dynamic_manifest(_root: Path) -> None:
                return None

            @staticmethod
            def receipt_tree_identity(root: Path) -> dict[str, object]:
                return producer.fixture_module().receipt_tree_identity(root)

        roots: dict[str, Path] = {}
        for arm in producer.ARMS:
            for kind in ("static", "dynamic"):
                root = self.work / f"{arm}-{kind}"
                (root / "share/crabc").mkdir(parents=True)
                (root / "usr/include").mkdir(parents=True)
                root.chmod(0o755)
                (root / "usr").chmod(0o755)
                (root / "usr/include").chmod(0o755)
                (root / "share/crabc/manifest.json").write_text("{}\n", encoding="utf-8")
                (root / "usr/include/netdb.h").write_text("fixed payload\n", encoding="utf-8")
                if arm == "extracted" and kind == "dynamic":
                    (root / "usr").chmod(0o2755)
                    (root / "usr/include").chmod(0o2755)
                roots[f"{arm}-{kind}"] = root

        products = producer._products(ProductFixture(), roots)

        self.assertEqual(
            products["installed"]["dynamic"]["payload_tree"],
            products["extracted"]["dynamic"]["payload_tree"],
        )
        self.assertNotEqual(
            products["installed"]["dynamic"]["physical_tree"],
            products["extracted"]["dynamic"]["physical_tree"],
        )

    def test_raw_replay_rejects_one_candidate_stream_that_differs_from_musl(self) -> None:
        entries: dict[str, object] = {}
        expected = producer.expected_executions()
        roots = {root: self.work for root, _argv in expected.values()}
        for label, (root, argv) in expected.items():
            directory = self.work / label
            directory.mkdir()
            argv_path = directory / "argv.json"
            status = directory / "status"
            stdout = directory / "stdout"
            stderr = directory / "stderr"
            argv_path.write_text(json.dumps(argv) + "\n", encoding="utf-8")
            status.write_bytes(b"0\n")
            stdout.write_bytes(b"")
            stderr.write_bytes(b"")
            entries[label] = {
                "root": root,
                "argv": producer.artifact(ROOT, argv_path),
                "status": producer.artifact(ROOT, status),
                "stdout": producer.artifact(ROOT, stdout),
                "stderr": producer.artifact(ROOT, stderr),
            }

        receipt._executions(ROOT, entries, roots)
        drift = self.work / "installed-static-et-exec/stdout"
        drift.write_bytes(b"unexpected\n")
        entries["installed-static-et-exec"]["stdout"] = producer.artifact(ROOT, drift)  # type: ignore[index]
        with self.assertRaisesRegex(receipt.ReceiptError, "raw outcome differs"):
            receipt._executions(ROOT, entries, roots)

    @unittest.skipUnless(os.getuid() == 0 and Path(f"/usr/local/bin/crabc-{producer.ARCH}-musl-gcc").is_file(),
                         "requires the pinned compiler and an isolated unprivileged child")
    def test_source_recompile_uses_private_scratch_with_read_only_artifacts(self) -> None:
        temporary = ROOT / f".work/{producer.ARCH}/tmp"
        temporary.mkdir(parents=True, exist_ok=True)
        original_mode = stat.S_IMODE(temporary.stat().st_mode)
        with tempfile.TemporaryDirectory(dir=temporary) as directory:
            work = Path(directory)
            workload = work / "workload.o"
            compiler = f"/usr/local/bin/crabc-{producer.ARCH}-musl-gcc"
            argv = [compiler, "-std=c11", "-fno-builtin", "-fno-stack-protector", "-I", str(ROOT / "include"),
                    "-c", str(ROOT / producer.PROBE), "-o", str(workload)]
            subprocess.run(argv, check=True, capture_output=True)
            script = ("from pathlib import Path; import sys; "
                      "sys.path.insert(0, 'compat/x86_64'); "
                      "import owned_protocol_database_receipt as r; "
                      "r._source_object(Path('/workspace'), Path(sys.argv[1]), Path(sys.argv[2]))")
            command = [sys.executable, "-B", "-c", script, str(work), str(workload)]
            rejection = b"protocol receipt object differs from source compile"
            before = {item.name: item.read_bytes() for item in work.iterdir()}
            try:
                temporary.chmod(0o1777)
                work.chmod(0o555)
                result = subprocess.run(command, cwd=ROOT, capture_output=True, user=65534, group=65534,
                                        env={**os.environ, "TMPDIR": str(temporary)})
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertEqual({item.name: item.read_bytes() for item in work.iterdir()}, before)
                workload.write_bytes(b"substituted object")
                result = subprocess.run(command, cwd=ROOT, capture_output=True, user=65534, group=65534,
                                        env={**os.environ, "TMPDIR": str(temporary)})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(rejection, result.stderr)
            finally:
                work.chmod(0o755)
                temporary.chmod(original_mode)

    def test_self_consistent_workload_identity_requires_source_recompile(self) -> None:
        workload = self.work / "workload.o"
        workload.write_bytes(b"substituted protocol object")
        oracle = self.work / "oracle"
        oracle.write_bytes(b"retained oracle")
        compiler = self.work / "musl-cc"
        compiler.write_text(
            '#!/bin/sh\nwhile [ "$1" != -o ]; do shift; done\n'
            'shift\nprintf "compiled from current source" > "$1"\n', encoding="utf-8",
        )
        compiler.chmod(0o755)
        report = {
            "schema": receipt.SCHEMA, "component": receipt.COMPONENT,
            "entry_modes": list(receipt.ENTRY_MODES), "family_completion": False,
            "promotion_ready": False, "public_support": False,
            "oracle": {}, "source": {}, "products": {},
            "workload": receipt.identity(ROOT, workload, "substituted workload"),
            "oracle_binary": receipt.identity(ROOT, oracle, "retained oracle"),
            "candidates": {}, "providers": {}, "isolation": {}, "executions": {},
        }
        report_path = self.work / receipt.REPORT_NAME
        report_path.write_text(json.dumps(report), encoding="utf-8")
        with mock.patch.object(producer, "MUSL_CC", compiler), \
                mock.patch.object(producer, "source_records", return_value={}), \
                mock.patch.object(receipt, "_source"), \
                mock.patch.object(receipt, "fixture"), \
                mock.patch.object(receipt, "_reported_products", return_value={}), \
                mock.patch.object(receipt, "_oracle"), \
                mock.patch.object(receipt, "_candidate_paths", return_value={}), \
                mock.patch.object(receipt, "_providers"), \
                mock.patch.object(receipt, "_isolation", return_value={}), \
                mock.patch.object(receipt, "_executions"):
            with self.assertRaisesRegex(receipt.ReceiptError, "object differs from source compile"):
                receipt.validate_report(ROOT, report_path)


if __name__ == "__main__":
    unittest.main()
