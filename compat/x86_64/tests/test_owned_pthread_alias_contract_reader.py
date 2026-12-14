#!/usr/bin/env python3
"""Regression coverage for exact ELF pthread/C11 alias identity checks."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

TEST_ENVIRONMENT = "linux-host"


SOURCE_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE_DIR))
import owned_posix_product_evidence as product_evidence

from owned_pthread_alias_contract_reader import (
    ALIASES,
    CANDIDATE_ARCHIVE_PROVIDER_SHAPES,
    DYNAMIC_STATE_CONTRACTS,
    DYNAMIC_STATE_MODES,
    DYNAMIC_STATE_PROFILE,
    DYNAMIC_STATE_QUALIFICATION,
    INPUT_NAMES,
    INPUT_SCHEMA,
    MUSL_ARCHIVE_PROVIDER_SHAPES,
    HISTORICAL_INPUT_COPY,
    ReceiptError,
    SymbolRow,
    _expected_retained_paths,
    _parse_args,
    _load_inputs,
    _shared_symbols,
    _static_symbols,
    _validate_dynamic_link_receipt,
    _validate_dynamic_materialization_state,
    _validate_static_link_receipt,
    artifact_record,
    load_json_object,
    same_definition,
    validate_command_argv,
    validate_retained_artifact,
)


class OwnedPthreadAliasContractReaderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scratch_parent = SOURCE_DIR.parents[1] / ".work" / "x86_64"
        self.scratch_parent.mkdir(parents=True, exist_ok=True)
        self.scratch = tempfile.TemporaryDirectory(
            prefix="owned-pthread-alias-reader-test.", dir=self.scratch_parent
        )
        self.root = Path(self.scratch.name)
        self.linker = self.root / "tools/mold"
        self.linker.parent.mkdir()
        self.linker.write_bytes(b"sealed mold fixture")
        self.linker.chmod(0o755)
        self.linker_identity = {"path": str(self.linker), "sha256": hashlib.sha256(self.linker.read_bytes()).hexdigest()}
        linker_patch = patch.object(product_evidence.native_build_tools, "MOLD", self.linker)
        linker_patch.start()
        self.addCleanup(linker_patch.stop)

    def tearDown(self) -> None:
        self.scratch.cleanup()

    def test_current_product_receipt_needs_no_pre_receipt_ledger(self) -> None:
        """The earlier plain-runner ledger is optional provenance, never half supplied."""

        base = ["--collect-report", "--root", "r", "--work", "w", "--product-report", "p"]
        _parse_args(base)
        _parse_args(base + ["--historical-inputs", "h", "--historical-source-commit", "c"])
        for partial in (["--historical-inputs", "h"], ["--historical-source-commit", "c"]):
            with self.subTest(partial=partial), self.assertRaises(ReceiptError):
                _parse_args(base + partial)
        self.assertEqual(_expected_retained_paths(True) - _expected_retained_paths(False), {HISTORICAL_INPUT_COPY})

    def test_collector_rejects_resealed_musl_helper_or_pin_from_another_source(self) -> None:
        import owned_pthread_alias_contract_reader as reader
        identity = {"revision": "1" * 40, "tree": "2" * 40, "source_sha256": "3" * 64}
        snapshot = self.root / "source-before.json"
        snapshot.write_text(json.dumps({"schema": reader.SOURCE_SNAPSHOT_SCHEMA, "identity": identity}))
        artifacts = {"source-before.json": artifact_record(self.root, snapshot)}
        collector = {"source_before": identity, "source_after": identity, "files": {}}
        inputs = {}
        source_root = SOURCE_DIR.parents[1]
        for name, tracked in reader.COLLECTOR_PATHS.items():
            relative = reader._input_copy_path(name)
            retained = self.root / relative
            retained.parent.mkdir(parents=True, exist_ok=True)
            retained.write_bytes((source_root / tracked).read_bytes())
            record = artifact_record(self.root, retained)
            artifacts[relative] = record
            collector["files"][name] = record
            if name in reader.INPUT_NAMES:
                inputs[name] = record
        reader._validate_collector(self.root, collector, artifacts, inputs)
        for name in ("musl_oracle", "musl_pin"):
            with self.subTest(dependency=name):
                relative = reader._input_copy_path(name)
                retained = self.root / relative
                original = retained.read_bytes()
                retained.write_bytes(original + b"\nchanged collector dependency\n")
                artifacts[relative] = collector["files"][name] = artifact_record(self.root, retained)
                with self.assertRaisesRegex(ReceiptError, f"collector {name} differs from current authority"):
                    reader._validate_collector(self.root, collector, artifacts, inputs)
                retained.write_bytes(original)
                artifacts[relative] = collector["files"][name] = artifact_record(self.root, retained)

    def test_candidate_mq_worker_detach_may_live_in_a_sibling_module_member(self) -> None:
        """The per-module archive may place `notify_start` apart from `mq_notify`."""
        import owned_pthread_alias_contract_reader as reader
        from unittest import mock

        archive = "/p/usr/lib/libc.a"
        worker = ".rela.text._RNvNtNt1c20owned_message_queues12notify_start"

        def relocations(worker_lines: str, extra: str = "") -> Path:
            path = self.root / "relocations.txt"
            path.write_text(
                f"File: {archive}(a.rcgu.o)\n"
                "Relocation section '.rela.text.mq_notify' at offset 0x40 contains 1 entry:\n"
                "    Offset             Info             Type               Symbol's Value  Symbol's Name + Addend\n"
                "0000000000000005  0000000300000004 R_X86_64_PLT32         0000000000000000 pthread_create - 4\n"
                f"{extra}\n"
                f"File: {archive}(b.rcgu.o)\n"
                f"Relocation section '{worker}' at offset 0x40 contains 1 entry:\n"
                "    Offset             Info             Type               Symbol's Value  Symbol's Name + Addend\n"
                f"{worker_lines}\n", encoding="utf-8")
            return path

        detach = "0000000000000009  0000000500000004 R_X86_64_PLT32         0000000000000000 pthread_detach - 4"
        private = "0000000000000009  0000000500000004 R_X86_64_PLT32         0000000000000000 __pthread_detach - 4"
        with mock.patch.object(reader, "_mq_notify_member", return_value=([], f"{archive}(a.rcgu.o)")):
            observed = reader._candidate_mq_notify_public_detach(self.root / "symbols", relocations(detach))
            self.assertEqual(observed["worker_member"], f"{archive}(b.rcgu.o)")
            self.assertEqual(observed["relocation_section"], worker)
            for lines, extra in (("", ""), (detach + "\n" + detach, ""), (detach, private)):
                with self.subTest(lines=lines, extra=extra), self.assertRaises(ReceiptError):
                    reader._candidate_mq_notify_public_detach(self.root / "symbols", relocations(lines, extra))

    def test_retained_command_output_mutation_is_rejected(self) -> None:
        """The old input-only ledger could not bind a passing runtime stream."""

        output = self.root / "dynamic-pie-kernel.stdout"
        output.write_text("owned-pthread-alias-contract-ok\n", encoding="utf-8")
        sealed = artifact_record(self.root, output)
        validate_retained_artifact(self.root, sealed, "dynamic PIE kernel stdout")

        output.write_text("forged passing transcript\n", encoding="utf-8")
        with self.assertRaisesRegex(ReceiptError, "identity changed"):
            validate_retained_artifact(self.root, sealed, "dynamic PIE kernel stdout")

    def test_canonical_sorted_input_identity_roster_is_accepted(self) -> None:
        """The receipt writer uses sorted JSON keys but retains the full named roster."""

        identities = self.root / "input-identities.json"
        identities.write_text(
            __import__("json").dumps({
                "format": INPUT_SCHEMA,
                "inputs": {
                    name: {"path": f"/inputs/{name}", "sha256": "a" * 64, "size": 0}
                    for name in INPUT_NAMES
                },
            }, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        self.assertEqual(tuple(_load_inputs(identities)), INPUT_NAMES)

    def test_dynamic_materialization_state_binds_full_manifest_payload_roster(self) -> None:
        """A source digest alone cannot authenticate the selected dynamic product."""

        source = "b" * 64
        files = {
            "usr/lib/libc.so": "c" * 64,
            "share/crabc/dynamic-product-state.json": "d" * 64,
        }
        state = {
            "schema": "crabc.x86_64-owned-dynamic-materialization/v1",
            "status": "materialized-unqualified",
            "source_sha256": source,
            "contracts": {name: "e" * 64 for name in DYNAMIC_STATE_CONTRACTS},
            "payload_files": {"usr/lib/libc.so": "c" * 64},
            "allocator_backend": "accepted-c",
            "allocator_lifecycle_test_audit": False,
            "allocator_promoted": False,
            "runtime_v1_published": False,
            "campaign_complete": False,
            "public_support": False,
            "modes": DYNAMIC_STATE_MODES,
            "runtime_profile": DYNAMIC_STATE_PROFILE,
            "qualification": DYNAMIC_STATE_QUALIFICATION,
        }
        _validate_dynamic_materialization_state(state, source, files, "test dynamic state")
        for field, replacement in (
            ("allocator_backend", "native-shadow"),
            ("allocator_lifecycle_test_audit", True),
            ("allocator_promoted", True),
        ):
            with self.subTest(field=field):
                forged = dict(state)
                forged[field] = replacement
                with self.assertRaisesRegex(ReceiptError, "allocator provenance"):
                    _validate_dynamic_materialization_state(forged, source, files, "test dynamic state")
        state["payload_files"] = {}
        with self.assertRaisesRegex(ReceiptError, "payload binding"):
            _validate_dynamic_materialization_state(state, source, files, "test dynamic state")

    def test_duplicate_raw_command_json_is_rejected(self) -> None:
        """A duplicate command key must not disappear before argv reconstruction."""

        command = self.root / "dynamic-pie-link.argv.json"
        command.write_text('{"argv":["first"],"argv":["forged"]}\n', encoding="utf-8")
        with self.assertRaisesRegex(ReceiptError, "duplicate JSON key"):
            load_json_object(command, "link command")

    def test_link_argv_requires_the_one_compiled_object_and_retained_map(self) -> None:
        """A self-consistent link transcript cannot switch source or omit its map."""

        work = "/workspace/.work/x86_64/receipt"
        inputs = {
            "static_driver": "/workspace/.work/x86_64/products/static/bin/crabc-cc",
            "dynamic_driver": "/workspace/.work/x86_64/products/dynamic/bin/crabc-cc-dynamic",
            "oracle_compiler": "/usr/local/bin/crabc-x86_64-musl-gcc",
            "probe": "/workspace/compat/x86_64/owned_pthread_alias_contract_probe.c",
        }
        valid = [
            inputs["static_driver"], "-static", "-pthread", f"{work}/contract.o",
            "--link-receipt", ".work/x86_64/receipt/static-contract.link.json",
            "-o", f"{work}/static-contract",
        ]
        validate_command_argv("static-link", valid, work, inputs)

        with self.subTest("source-recompile"):
            changed = list(valid)
            changed[3] = inputs["probe"]
            with self.assertRaisesRegex(ReceiptError, "compiled contract object"):
                validate_command_argv("static-link", changed, work, inputs)
        with self.subTest("missing-map"):
            changed = [
                value for value in valid
                if value not in {"--link-receipt", ".work/x86_64/receipt/static-contract.link.json"}
            ]
            with self.assertRaisesRegex(ReceiptError, "exact retained link map"):
                validate_command_argv("static-link", changed, work, inputs)

    def test_dynamic_link_argv_has_no_unsealed_map_flag(self) -> None:
        """The sealed dynamic driver receipt, rather than a linker map, binds this link."""

        work = "/workspace/.work/x86_64/receipt"
        inputs = {
            "static_driver": "/workspace/.work/x86_64/products/static/bin/crabc-cc",
            "dynamic_driver": "/workspace/.work/x86_64/products/dynamic/bin/crabc-cc-dynamic",
            "oracle_compiler": "/usr/local/bin/crabc-x86_64-musl-gcc",
            "probe": "/workspace/compat/x86_64/owned_pthread_alias_contract_probe.c",
        }
        valid = [
            inputs["dynamic_driver"], "--dynamic-pie", "-pthread", "-rdynamic",
            f"{work}/contract.o", "-o", f"{work}/dynamic-pie-contract",
        ]
        validate_command_argv("dynamic-pie-link", valid, work, inputs)
        forged = list(valid)
        forged.insert(-2, f"-Wl,-Map,{work}/dynamic-pie-contract.map")
        with self.assertRaisesRegex(ReceiptError, "argv differs"):
            validate_command_argv("dynamic-pie-link", forged, work, inputs)

        non_pie = [
            inputs["dynamic_driver"], "--dynamic-non-pie", "-pthread", "-rdynamic",
            f"{work}/contract.o", "-o", f"{work}/dynamic-non-pie-contract",
        ]
        validate_command_argv("dynamic-non-pie-link", non_pie, work, inputs)

    def _static_link_receipt_fixture(
        self, binary: str
    ) -> tuple[Path, str, dict[str, object], dict[str, object], dict[str, object]]:
        work_path = "/workspace/.work/x86_64/pthread-alias-receipt"
        product_root = "/products/static"
        crt = "rcrt1.o" if binary == "static-pie-contract" else "crt1.o"
        work = self.root / binary
        retained = work / "retained/products"
        retained.mkdir(parents=True)

        contents = {
            binary: b"linked static ELF\n",
            f"{binary}.link.map": b"sealed static link map\n",
            f"{binary}.link.trace": (
                f"{work_path}/contract.o\n"
                f"{product_root}/usr/lib/libc.a(fixture.o)\n"
            ).encode(),
            "contract.o": b"compiled contract object\n",
            "retained/products/static-libc.a": b"retained static libc archive\n",
        }
        hashes = {
            name: hashlib.sha256(content).hexdigest()
            for name, content in contents.items()
        }
        for name, content in contents.items():
            path = work / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)

        static_files = {
            f"usr/lib/{crt}": hashlib.sha256(crt.encode()).hexdigest(),
            "usr/lib/crti.o": hashlib.sha256(b"crti.o").hexdigest(),
            "usr/lib/libc.a": hashes["retained/products/static-libc.a"],
            "usr/lib/libcrabc-builtins.a": hashlib.sha256(b"libcrabc-builtins.a").hexdigest(),
            "usr/lib/crtn.o": hashlib.sha256(b"crtn.o").hexdigest(),
        }
        manifest_path = retained / "static-manifest.json"
        manifest_path.write_text(
            json.dumps({"installed": {"files": static_files}}) + "\n",
            encoding="utf-8",
        )
        hashes["retained/products/static-manifest.json"] = hashlib.sha256(
            manifest_path.read_bytes()
        ).hexdigest()
        artifacts: dict[str, object] = {
            name: {"sha256": digest} for name, digest in hashes.items()
        }
        receipt_path = work / f"{binary}.link.json"
        expected_mode = {
            "static-contract": {
                "id": "static-et-exec", "elf_type": "ET_EXEC",
                "crt_object": "crt1.o", "interpreter": "absent",
            },
            "static-pie-contract": {
                "id": "static-pie", "elf_type": "ET_DYN",
                "crt_object": "rcrt1.o", "interpreter": "absent",
            },
        }[binary]
        input_receipts = [
            {"path": f"usr/lib/{crt}", "role": "crt-entry", "sha256": static_files[f"usr/lib/{crt}"]},
            {"path": "usr/lib/crti.o", "role": "crt-prologue", "sha256": static_files["usr/lib/crti.o"]},
            {"path": "usr/lib/libc.a", "role": "libc", "sha256": static_files["usr/lib/libc.a"]},
            {"path": "usr/lib/libcrabc-builtins.a", "role": "builtins", "sha256": static_files["usr/lib/libcrabc-builtins.a"]},
            {"path": "usr/lib/crtn.o", "role": "crt-epilogue", "sha256": static_files["usr/lib/crtn.o"]},
            {"path": f"{work_path}/contract.o", "role": "application", "sha256": hashes["contract.o"]},
        ]
        link_contract = ["mold", "-static"]
        if binary == "static-pie-contract":
            link_contract.append("-pie")
        link_contract += [
            "--no-dynamic-linker", "--no-undefined", "--eh-frame-hdr", "--gc-sections",
            "-z", "relro", "-z", "now", "-e", "_start",
            f"{product_root}/usr/lib/{crt}", f"{product_root}/usr/lib/crti.o",
            "<application-objects>", f"{product_root}/usr/lib/libc.a",
            f"{product_root}/usr/lib/libcrabc-builtins.a", f"{product_root}/usr/lib/crtn.o",
            "-o", "<output>",
        ]
        receipt: dict[str, object] = {
            "schema": 1,
            "format": "crabc-x86-64-sealed-static-driver-v1",
            "target": "x86_64-unknown-linux-musl",
            "mode": expected_mode,
            "output": {"path": f"{work_path}/{binary}", "sha256": hashes[binary]},
            "map": {"path": f"{binary}.link.map", "sha256": hashes[f"{binary}.link.map"]},
            "trace": {"path": f"{binary}.link.trace", "sha256": hashes[f"{binary}.link.trace"]},
            "input_receipts": input_receipts,
            "owned_link_contract": link_contract,
            "resolved_linker": dict(self.linker_identity),
        }
        receipt_path.write_text(json.dumps(receipt) + "\n", encoding="utf-8")
        products = {"static": {
            "manifest": "retained/products/static-manifest.json",
            "libc": "retained/products/static-libc.a",
            "original_paths": {"driver": f"{product_root}/bin/crabc-cc"},
        }}
        return work, work_path, artifacts, products, receipt

    def test_static_link_receipt_uses_driver_relative_sidecar_paths(self) -> None:
        for binary in ("static-contract", "static-pie-contract"):
            with self.subTest(binary=binary):
                work, work_path, artifacts, products, receipt = self._static_link_receipt_fixture(binary)
                receipt_path = work / f"{binary}.link.json"

                def replay() -> None:
                    receipt_path.write_text(json.dumps(receipt) + "\n", encoding="utf-8")
                    _validate_static_link_receipt(work, work_path, binary, artifacts, products)

                replay()
                for kind in ("map", "trace"):
                    expected_name = f"{binary}.link.{kind}"
                    invalid_paths = (
                        f".work/x86_64/pthread-alias-receipt/{expected_name}",
                        f"{work_path}/{expected_name}",
                        f"../{expected_name}",
                        f"wrong-{expected_name}",
                    )
                    for invalid_path in invalid_paths:
                        receipt[kind]["path"] = invalid_path
                        with self.subTest(binary=binary, kind=kind, path=invalid_path):
                            with self.assertRaisesRegex(ReceiptError, f"static link {kind} identity changed"):
                                replay()
                        receipt[kind]["path"] = expected_name
                    receipt[kind]["sha256"] = "0" * 64
                    with self.subTest(binary=binary, kind=kind, hash="wrong"):
                        with self.assertRaisesRegex(ReceiptError, f"static link {kind} identity changed"):
                            replay()
                    receipt[kind]["sha256"] = artifacts[expected_name]["sha256"]

                receipt["output"]["path"] = f"{work_path}/forged-{binary}"
                with self.assertRaisesRegex(ReceiptError, "does not bind its ELF"):
                    replay()
                receipt["output"]["path"] = f"{work_path}/{binary}"
                receipt["output"]["sha256"] = "0" * 64
                with self.assertRaisesRegex(ReceiptError, "does not bind its ELF"):
                    replay()
                receipt["output"]["sha256"] = artifacts[binary]["sha256"]

                application_input = next(
                    item for item in receipt["input_receipts"] if item["role"] == "application"
                )
                application_input["path"] = f"{work_path}/forged-contract.o"
                with self.assertRaisesRegex(ReceiptError, "static link receipt input binding changed"):
                    replay()
                application_input["path"] = f"{work_path}/contract.o"
                application_input["sha256"] = "0" * 64
                with self.assertRaisesRegex(ReceiptError, "static link receipt input binding changed"):
                    replay()

    def test_dynamic_sidecar_reconstructs_its_linker_command(self) -> None:
        """A changed dynamic-driver linker argv cannot be made self-consistent."""

        work_path = "/workspace/.work/x86_64/receipt"
        product_root = "/products/dynamic"
        runtime_files = {
            "usr/lib/Scrt1.o": "a" * 64,
            "usr/lib/crabc-dynamic-attach.o": "b" * 64,
            "usr/lib/crti.o": "c" * 64,
            "usr/lib/crtn.o": "d" * 64,
            "usr/lib/libc.so": "e" * 64,
            "usr/lib/libcrabc-builtins.a": "f" * 64,
        }
        manifest = self.root / "retained/products/dynamic-manifest.json"
        manifest.parent.mkdir(parents=True)
        manifest.write_text(__import__("json").dumps({"files": runtime_files}) + "\n", encoding="utf-8")
        binary = "dynamic-pie-contract"
        receipt_path = self.root / f"{binary}.crabc-link.json"
        trace = [
            f"{product_root}/usr/lib/Scrt1.o", f"{product_root}/usr/lib/crabc-dynamic-attach.o",
            f"{product_root}/usr/lib/crti.o", f"{work_path}/contract.o",
            f"{product_root}/usr/lib/libc.so", f"{product_root}/usr/lib/crtn.o",
        ]
        command = product_evidence._dynamic_link_command(
            Path(product_root), Path(f"{work_path}/contract.o"), Path(f"{work_path}/{binary}"),
            "pie", str(self.linker), export_dynamic=True,
        )
        receipt = {
            "schema": 2, "format": "crabc-x86-64-owned-dynamic-sysroot-v1",
            "campaign_complete": False, "mode": "pie", "output_path": f"{work_path}/{binary}",
            "output_sha256": "0" * 64, "runtime_imports": [], "application_dsos": {},
            "application_hash_style": "sysv", "application_rpath": None, "application_runpath": "/usr/lib",
            "application_search_kind": "runpath", "binding": "now", "manifest_sha256": "1" * 64,
            "owned_runtime_inputs": sorted(runtime_files),
            "input_receipts": [
                {"path": f"{product_root}/{name}", "sha256": digest}
                for name, digest in runtime_files.items()
            ] + [{"path": f"{work_path}/contract.o", "sha256": "2" * 64}],
            "link_trace": trace, "link_command": command,
            "resolved_linker": dict(self.linker_identity),
        }
        receipt_path.write_text(__import__("json").dumps(receipt) + "\n", encoding="utf-8")
        artifacts = {
            binary: {"sha256": "0" * 64}, "contract.o": {"sha256": "2" * 64},
            "retained/products/dynamic-manifest.json": {"sha256": "1" * 64},
        }
        products = {"dynamic": {
            "manifest": "retained/products/dynamic-manifest.json",
            "original_paths": {"driver": f"{product_root}/bin/crabc-cc-dynamic"},
        }}
        _validate_dynamic_link_receipt(receipt_path, work_path, binary, artifacts, products)
        receipt["link_trace"] = [*trace[:4], f"{product_root}/usr/lib/libcrabc-builtins.a(crabc-builtins.o)", *trace[4:]]
        receipt_path.write_text(__import__("json").dumps(receipt) + "\n", encoding="utf-8")
        _validate_dynamic_link_receipt(receipt_path, work_path, binary, artifacts, products)
        receipt["link_trace"] = [*trace, "/usr/lib/libunowned.so"]
        receipt_path.write_text(__import__("json").dumps(receipt) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(ReceiptError, "dynamic link trace"):
            _validate_dynamic_link_receipt(receipt_path, work_path, binary, artifacts, products)
        receipt["link_trace"] = trace
        receipt_path.write_text(__import__("json").dumps(receipt) + "\n", encoding="utf-8")
        legacy = list(command)
        legacy.remove("--exclude-libs=libcrabc-builtins.a")
        archive = f"{product_root}/usr/lib/libcrabc-builtins.a"
        libc = f"{product_root}/usr/lib/libc.so"
        archive_index, libc_index = legacy.index(archive), legacy.index(libc)
        legacy[archive_index], legacy[libc_index] = legacy[libc_index], legacy[archive_index]
        receipt["link_command"] = legacy
        receipt_path.write_text(__import__("json").dumps(receipt) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(ReceiptError, "dynamic linker command changed"):
            _validate_dynamic_link_receipt(receipt_path, work_path, binary, artifacts, products)
        receipt["link_command"] = command
        receipt["link_command"][1] = "--forged-pie"
        receipt_path.write_text(__import__("json").dumps(receipt) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(ReceiptError, "dynamic linker command changed"):
            _validate_dynamic_link_receipt(receipt_path, work_path, binary, artifacts, products)

    def test_same_member_zero_value_different_sections_is_not_an_alias(self) -> None:
        alias = SymbolRow(
            member="pthread_mutex_lock.o",
            value="0000000000000000",
            symbol_type="FUNC",
            binding="WEAK",
            visibility="DEFAULT",
            section="17",
            name="pthread_mutex_lock",
        )
        forwarding_body = alias._replace(
            binding="GLOBAL",
            section="18",
            name="__pthread_mutex_lock",
        )

        self.assertFalse(same_definition(alias, forwarding_body))

    def _static_symbol_stream(
        self,
        path: Path,
        provider_shapes: dict[str, tuple[str, str, str]],
        alias_shapes: dict[str, tuple[str, str, str]] | None = None,
        alias_values: dict[str, str] | None = None,
    ) -> None:
        providers = tuple(dict.fromkeys(provider for _, provider in ALIASES))
        alias_shapes = alias_shapes or {}
        alias_values = alias_values or {}
        lines = []
        for index, provider in enumerate(providers, start=1):
            aliases = [public for public, target in ALIASES if target == provider]
            rows = [
                (public, *alias_shapes.get(public, ("FUNC", "WEAK", "DEFAULT")),
                 alias_values.get(public, f"{index:016x}"))
                for public in aliases
            ]
            rows.append((provider, *provider_shapes[provider], f"{index:016x}"))
            lines.extend((
                f"File: libc.a({provider}.o)",
                f"Symbol table '.symtab' contains {len(rows) + 1} entries:",
                "   Num:    Value          Size Type    Bind   Vis      Ndx Name",
                "     0: 0000000000000000     0 NOTYPE  LOCAL  DEFAULT  UND ",
            ))
            lines.extend(
                f"{row_index:6}: {value}     1 {symbol_type:<7} {binding:<6} {visibility:<7} 3 {name}"
                for row_index, (name, symbol_type, binding, visibility, value) in enumerate(rows, start=1)
            )
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def test_static_alias_provider_shapes_follow_their_archive_role(self) -> None:
        providers = tuple(dict.fromkeys(provider for _, provider in ALIASES))
        candidate_observed_shapes = {
            provider: ("FUNC", "GLOBAL", "HIDDEN")
            for provider in providers
        }
        musl_source_local = {"__pthread_detach", "__pthread_getspecific"}
        musl_observed_shapes = {
            provider: ("FUNC", "LOCAL", "DEFAULT")
            if provider in musl_source_local
            else ("FUNC", "GLOBAL", "HIDDEN")
            for provider in providers
        }
        musl_path = self.root / "musl-static-symbols.txt"
        candidate_path = self.root / "candidate-static-symbols.txt"
        self._static_symbol_stream(musl_path, musl_observed_shapes)
        self._static_symbol_stream(candidate_path, candidate_observed_shapes)

        _, musl_definitions = _static_symbols(
            musl_path, MUSL_ARCHIVE_PROVIDER_SHAPES, "musl source"
        )
        _, candidate_definitions = _static_symbols(
            candidate_path, CANDIDATE_ARCHIVE_PROVIDER_SHAPES, "candidate Rust"
        )

        self.assertEqual(
            {provider for provider in providers if musl_observed_shapes[provider] != candidate_observed_shapes[provider]},
            {"__pthread_detach", "__pthread_getspecific"},
        )
        self.assertEqual(MUSL_ARCHIVE_PROVIDER_SHAPES, musl_observed_shapes)
        self.assertEqual(CANDIDATE_ARCHIVE_PROVIDER_SHAPES, candidate_observed_shapes)
        for public in ("pthread_detach", "thrd_detach", "pthread_getspecific", "tss_get"):
            source_shape = musl_observed_shapes[
                next(provider for alias, provider in ALIASES if alias == public)
            ]
            candidate_shape = candidate_observed_shapes[
                next(provider for alias, provider in ALIASES if alias == public)
            ]
            self.assertEqual(tuple(musl_definitions[public]["provider"][key]
                                   for key in ("type", "binding", "visibility")), source_shape)
            self.assertEqual(tuple(candidate_definitions[public]["provider"][key]
                                   for key in ("type", "binding", "visibility")), candidate_shape)

        for invalid_name, invalid_shape in (
            ("local", ("FUNC", "LOCAL", "DEFAULT")),
            ("public", ("FUNC", "GLOBAL", "DEFAULT")),
        ):
            invalid_candidate_shapes = dict(candidate_observed_shapes)
            invalid_candidate_shapes["__pthread_detach"] = invalid_shape
            invalid_candidate_path = self.root / f"invalid-candidate-{invalid_name}-static-symbols.txt"
            self._static_symbol_stream(invalid_candidate_path, invalid_candidate_shapes)
            with self.subTest(candidate_shape=invalid_name), self.assertRaisesRegex(
                ReceiptError, "candidate Rust form"
            ):
                _static_symbols(
                    invalid_candidate_path, CANDIDATE_ARCHIVE_PROVIDER_SHAPES, "candidate Rust"
                )

        invalid_musl_shapes = dict(musl_observed_shapes)
        invalid_musl_shapes["__pthread_getspecific"] = ("FUNC", "GLOBAL", "HIDDEN")
        invalid_musl_path = self.root / "invalid-musl-static-symbols.txt"
        self._static_symbol_stream(invalid_musl_path, invalid_musl_shapes)
        with self.assertRaisesRegex(ReceiptError, "musl source form"):
            _static_symbols(invalid_musl_path, MUSL_ARCHIVE_PROVIDER_SHAPES, "musl source")

        invalid_alias_shape_path = self.root / "invalid-alias-shape-static-symbols.txt"
        self._static_symbol_stream(
            invalid_alias_shape_path, candidate_observed_shapes,
            alias_shapes={"pthread_detach": ("FUNC", "GLOBAL", "DEFAULT")},
        )
        with self.assertRaisesRegex(ReceiptError, "pthread_detach is not FUNC WEAK DEFAULT"):
            _static_symbols(
                invalid_alias_shape_path, CANDIDATE_ARCHIVE_PROVIDER_SHAPES, "candidate Rust"
            )

        invalid_alias_value_path = self.root / "invalid-alias-value-static-symbols.txt"
        self._static_symbol_stream(
            invalid_alias_value_path, candidate_observed_shapes,
            alias_values={"pthread_detach": "000000000000dead"},
        )
        with self.assertRaisesRegex(ReceiptError, "pthread_detach and __pthread_detach do not share"):
            _static_symbols(
                invalid_alias_value_path, CANDIDATE_ARCHIVE_PROVIDER_SHAPES, "candidate Rust"
            )

    def _shared_symbol_stream(self, section: str) -> Path:
        """Build the complete finite shared alias roster with one Ndx spelling."""

        providers = tuple(dict.fromkeys(provider for _, provider in ALIASES))
        values = {
            provider: f"{index:016x}"
            for index, provider in enumerate(providers, start=1)
        }
        lines = [
            f"Symbol table '.symtab' contains {len(ALIASES) + len(providers)} entries:",
            "   Num:    Value          Size Type    Bind   Vis      Ndx Name",
        ]
        index = 1
        for name, provider in ALIASES:
            lines.append(
                f"{index:6}: {values[provider]}     1 FUNC    WEAK   DEFAULT {section:>4} {name}"
            )
            index += 1
        for provider in providers:
            lines.append(
                f"{index:6}: {values[provider]}     1 FUNC    LOCAL  DEFAULT {section:>4} {provider}"
            )
            index += 1
        path = self.root / f"shared-{section}.txt"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path

    def test_shared_aliases_require_positive_defining_section_indices(self) -> None:
        """Reserved Ndx spellings cannot turn 17 aliases into fabricated bodies."""

        _, definitions = _shared_symbols(self._shared_symbol_stream("9"))
        self.assertEqual(tuple(definitions), tuple(name for name, _ in ALIASES))

        for section in ("UND", "ABS", "COM", "0"):
            with self.subTest(section=section):
                with self.assertRaisesRegex(ReceiptError, "expected one defined"):
                    _shared_symbols(self._shared_symbol_stream(section))

    @unittest.skipUnless(
        Path("/usr/local/bin/crabc-x86_64-musl-gcc").is_file(),
        "requires the pinned native x86-64 image",
    )
    def test_runner_rejects_product_overlapping_output_before_writing(self) -> None:
        """Invalid fixtures cannot make runner evidence directories inside products."""

        runner = SOURCE_DIR / "run_owned_pthread_alias_contract.sh"
        static = self.root / "static-product"
        dynamic = self.root / "dynamic-product"
        for product, names in (
            (static, ("bin/crabc-cc", "usr/lib/libc.a")),
            (dynamic, (
                "bin/crabc-cc-dynamic", "usr/lib/libc.so",
                "lib/ld-crabc-x86_64.so.1",
            )),
        ):
            for name in names:
                path = product / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"invalid isolated product fixture\n")
        anchor = self.root / "product-anchor.json"
        historical = self.root / "historical-inputs.json"
        anchor.write_text("{}\n", encoding="utf-8")
        historical.write_text("{}\n", encoding="utf-8")
        ordinary_tmp = self.root / "ordinary-tmp"
        ordinary_tmp.mkdir()
        environment = dict(os.environ)
        environment.pop("CRABC_RETAINED_640C0939_ROOT", None)

        def run(*arguments: str, temporary: Path) -> subprocess.CompletedProcess[str]:
            environment["TMPDIR"] = str(temporary)
            return subprocess.run(
                ["bash", str(runner), *arguments],
                cwd=SOURCE_DIR.parents[1],
                env=environment,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )

        for label, product in (("static", static), ("dynamic", dynamic)):
            with self.subTest(receipt_product=label):
                receipt = product / "new-receipt"
                before = sorted(path.relative_to(product).as_posix() for path in product.rglob("*"))
                result = run(
                    "--receipt-dir", str(receipt),
                    "--product-report", str(anchor),
                    "--historical-inputs", str(historical),
                    "--historical-source-commit", "0" * 40,
                    str(static), str(dynamic),
                    temporary=ordinary_tmp,
                )
                after = sorted(path.relative_to(product).as_posix() for path in product.rglob("*"))
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(f"receipt directory overlaps {label} product", result.stderr)
                self.assertEqual(before, after)

        for label, product in (("static", static), ("dynamic", dynamic)):
            with self.subTest(temporary_product=label):
                temporary = product / "ordinary-tmp"
                temporary.mkdir()
                before = sorted(path.relative_to(product).as_posix() for path in product.rglob("*"))
                result = run(str(static), str(dynamic), temporary=temporary)
                after = sorted(path.relative_to(product).as_posix() for path in product.rglob("*"))
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(f"TMPDIR overlaps {label} product", result.stderr)
                self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()
