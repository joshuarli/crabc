"""Contract boundary for the finite pthread timed-feature evidence reader."""
from __future__ import annotations

import hashlib
import importlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import tomllib
from unittest import mock

TEST_ENVIRONMENT = "linux-x86_64"

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "compat" / "x86_64"))


class TimedFeatureFinalLinkTests(unittest.TestCase):
    def _write_final_links(self, work: Path, static_alias_value: str = "1000") -> None:
        reader = importlib.import_module("owned_pthread_timed_feature_contract_reader")
        for label in ("static-contract", "static-pie-contract"):
            rows = []
            for index, (public, provider) in enumerate(reader.ALIASES):
                value = f"{0x1000 + index * 0x100:016x}"
                alias = static_alias_value if public == "pthread_cond_timedwait" else value
                rows.append(f"   {2 * index}: {value}     5 FUNC    LOCAL  HIDDEN    13 {provider}")
                rows.append(f"   {2 * index + 1}: {alias:0>16}     5 FUNC    LOCAL  DEFAULT   13 {public}")
            (work / f"{label}.symbols.txt").write_text("Symbol table '.symtab' contains 8 entries:\n" + "\n".join(rows) + "\n")
        for label in ("dynamic-pie-contract", "dynamic-non-pie-contract"):
            rows = [f"   {index}: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND {public}"
                    for index, (public, _) in enumerate(reader.ALIASES)]
            (work / f"{label}.symbols.txt").write_text("Symbol table '.dynsym' contains 4 entries:\n" + "\n".join(rows) + "\n")

    def test_mold_final_static_links_keep_each_alias_on_its_provider_body(self) -> None:
        reader = importlib.import_module("owned_pthread_timed_feature_contract_reader")
        (ROOT / ".work/x86_64/tmp").mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / ".work/x86_64/tmp") as temporary:
            work = Path(temporary)
            self._write_final_links(work)
            result = reader.evaluate_final_extraction(work)
            self.assertEqual(result["static"]["pthread_cond_timedwait"]["alias"]["binding"], "LOCAL")
            self._write_final_links(work, static_alias_value="2000")
            with self.assertRaises(reader.ReceiptError):
                reader.evaluate_final_extraction(work)


class TimedFeatureReceiptBoundaryTests(unittest.TestCase):
    def test_split_static_provider_members_are_bound_to_selected_archive(self) -> None:
        reader = importlib.import_module("owned_pthread_timed_feature_contract_reader")
        assembler, archiver, readelf = (shutil.which(tool) for tool in ("as", "ar", "readelf"))
        if None in (assembler, archiver, readelf):
            self.skipTest("assembler, archiver, and readelf are required for the archive fixture")
        parent = ROOT / ".work/x86_64/tmp"
        parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=parent) as scratch:
            work = Path(scratch)
            grouped = (
                (reader.ALIASES[:1], "cond.o"),
                (reader.ALIASES[1:2], "mutex.o"),
                (reader.ALIASES[2:], "join.o"),
            )
            objects = []
            for aliases, member in grouped:
                source = work / member.replace(".o", ".s")
                source.write_text(".text\n" + "".join(
                    f".globl {provider}\n.hidden {provider}\n.type {provider}, @function\n"
                    f"{provider}:\n  ret\n.weak {public}\n.set {public}, {provider}\n"
                    for public, provider in aliases
                ), encoding="utf-8")
                target = work / member
                subprocess.run([assembler, str(source), "-o", str(target)], check=True)
                objects.append(target)
            archive = work / "libc.a"
            subprocess.run([archiver, "rcD", str(archive), *(str(path) for path in objects)], check=True)
            symbols = work / "symbols.txt"
            symbols.write_bytes(subprocess.check_output([readelf, "--symbols", "--wide", str(archive)]))
            admitted = {
                f"{archive}({member})": data
                for member, data in reader.archive_members(archive.read_bytes())
            }
            owners = reader._static_provider_owners(symbols, archive, admitted)
            self.assertEqual(owners, {
                provider: f"{archive}({member})"
                for aliases, member in grouped for _public, provider in aliases
            })
            with self.assertRaises(reader.ReceiptError):
                reader._static_provider_owners(symbols, archive.with_name("other.a"), admitted)

    def test_current_image_manifest_uses_selected_toolchain(self) -> None:
        reader = importlib.import_module("owned_pthread_timed_feature_contract_reader")
        toolchain = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
        current = reader.trusted_image_manifest()

        self.assertIn(f"/opt/rustup/toolchains/{toolchain}-x86_64-unknown-linux-musl/bin/rustc", current["files"])
        self.assertNotIn("nightly-2026-07-24", "\n".join(current["files"]))
        self.assertEqual(reader.IMAGE_FIXED_PATHS[-4:], (
            f"/opt/rustup/toolchains/{toolchain}-x86_64-unknown-linux-musl/bin/rustc",
            "/usr/local/bin/kache", "/usr/bin/mold", "/usr/local/bin/crabc-x86_64-mold-gcc",
        ))

    def test_current_product_receipt_needs_no_pre_receipt_ledger(self) -> None:
        """The earlier plain-runner ledger is optional provenance, never half supplied."""
        reader = importlib.import_module("owned_pthread_timed_feature_contract_reader")
        native = ["--collect-native", "--root", "r", "--receipt-dir", "d", "--product-report", "p",
                  "--static-preparation", "s", "--static-product", "a", "--dynamic-product", "b"]
        report = ["--collect-report", "--root", "r", "--work", "w", "--product-report", "p"]
        for base in (native, report):
            reader._parse_args(base)
            reader._parse_args(base + ["--historical-inputs", "h", "--historical-source-commit", "c"])
            for partial in (["--historical-inputs", "h"], ["--historical-source-commit", "c"]):
                with self.subTest(base=base[0], partial=partial), self.assertRaises(reader.ReceiptError):
                    reader._parse_args(base + partial)

    def test_archive_relocation_stream_matches_readelf_past_its_section_name_buffer(self) -> None:
        """Per-module archive members name sections longer than readelf prints."""
        import subprocess
        reader = importlib.import_module("owned_pthread_timed_feature_contract_reader")
        compiler, archiver = shutil.which("gcc") or shutil.which("cc"), shutil.which("ar")
        if compiler is None or archiver is None or shutil.which("readelf") is None:
            self.skipTest("no C compiler, ar, or readelf for the ordinary archive fixture")
        parent = Path(__file__).resolve().parents[3] / ".work/x86_64/tmp"
        parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=parent) as scratch:
            work = Path(scratch)
            section = ".data." + "y" * 400
            (work / "long.c").write_text(
                f'static int counter __attribute__((used, section("{section}"))) = 1;\n'
                f'__attribute__((section("{section.replace(".data.", ".text.")}"))) int long_named(void)'
                ' { return counter; }\n')
            subprocess.check_call([compiler, "-O0", "-fno-asynchronous-unwind-tables", "-c",
                                   str(work / "long.c"), "-o", str(work / "long.o")])
            subprocess.check_call([archiver, "rcD", str(work / "libl.a"), str(work / "long.o")])
            stream = work / "relocations.txt"
            stream.write_bytes(subprocess.check_output(["readelf", "--relocs", "--wide", str(work / "libl.a")]))
            self.assertNotIn(section, stream.read_text())
            reader.require_archive_relocation_stream(stream, work / "libl.a", str(work / "libl.a"))

    def test_four_feature_owned_aliases_have_one_fixed_roster(self) -> None:
        reader = importlib.import_module("owned_pthread_timed_feature_contract_reader")
        self.assertEqual(
            reader.FEATURE_ALIASES,
            (
                ("pthread_cond_timedwait", "__pthread_cond_timedwait"),
                ("pthread_mutex_timedlock", "__pthread_mutex_timedlock"),
                ("pthread_timedjoin_np", "__pthread_timedjoin_np"),
                ("pthread_tryjoin_np", "__pthread_tryjoin_np"),
            ),
        )
        self.assertEqual(reader.ARCHIVE_HIDDEN, tuple(provider for _, provider in reader.FEATURE_ALIASES))
        self.assertEqual(
            reader.MUSL_STATIC_PROVIDER_SHAPES["__pthread_timedjoin_np"],
            ("FUNC", "LOCAL", "DEFAULT"),
        )

    def test_dynamic_materialization_provenance_is_exact_and_nonpromoting(self) -> None:
        reader = importlib.import_module("owned_pthread_timed_feature_contract_reader")
        source = "a" * 64
        files = {
            "usr/lib/libc.so": "b" * 64,
            reader.DYNAMIC_STATE_PATH: "c" * 64,
        }
        state = {
            "schema": "crabc.x86_64-owned-dynamic-materialization/v1",
            "status": "materialized-unqualified",
            "source_sha256": source,
            "contracts": {name: "d" * 64 for name in reader.DYNAMIC_STATE_CONTRACTS},
            "payload_files": {"usr/lib/libc.so": "b" * 64},
            "allocator_backend": "accepted-c",
            "allocator_lifecycle_test_audit": False,
            "allocator_promoted": False,
            "runtime_v1_published": False,
            "campaign_complete": False,
            "public_support": False,
            "modes": reader.DYNAMIC_STATE_MODES,
            "runtime_profile": reader.DYNAMIC_STATE_PROFILE,
            "qualification": reader.DYNAMIC_STATE_QUALIFICATION,
        }
        reader._validate_dynamic_materialization_state(state, source, files, "test dynamic state")
        for field, replacement in (
            ("allocator_backend", "native-shadow"),
            ("allocator_lifecycle_test_audit", True),
            ("allocator_promoted", True),
        ):
            with self.subTest(field=field):
                forged = dict(state)
                forged[field] = replacement
                with self.assertRaisesRegex(reader.ReceiptError, "allocator provenance"):
                    reader._validate_dynamic_materialization_state(forged, source, files, "test dynamic state")

    def test_dynamic_receipt_uses_the_shared_current_link_contract(self) -> None:
        reader = importlib.import_module("owned_pthread_timed_feature_contract_reader")
        root = "/products/dynamic"
        work = "/workspace/.work/x86_64/timed-driver-command"
        binary = "dynamic-pie-contract"
        manifest_name = "retained/products/dynamic-manifest.json"
        runtime_files = (
            "usr/lib/Scrt1.o", "usr/lib/crabc-dynamic-attach.o", "usr/lib/crti.o",
            "usr/lib/crtn.o", "usr/lib/libc.so", "usr/lib/libcrabc-builtins.a",
        )
        digests = {name: f"{index + 1:x}" * 64 for index, name in enumerate(runtime_files)}
        scratch_root = ROOT / ".work/x86_64/tmp"
        scratch_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch_root) as temporary:
            linker_path = Path(temporary) / "mold"
            linker_path.write_bytes(b"sealed mold fixture")
            linker_path.chmod(0o755)
            linker = str(linker_path)
            linker_digest = hashlib.sha256(linker_path.read_bytes()).hexdigest()
            linker_patch = mock.patch.object(reader.product_evidence.native_build_tools, "MOLD", linker_path)
            linker_patch.start()
            self.addCleanup(linker_patch.stop)
            receipt_path = Path(temporary) / f"{binary}.crabc-link.json"
            manifest_path = Path(temporary) / manifest_name
            manifest_path.parent.mkdir(parents=True)
            manifest_path.write_text(json.dumps({"files": digests}) + "\n", encoding="utf-8")
            output = f"{work}/{binary}"
            command = reader.product_evidence._dynamic_link_command(
                Path(root), Path(f"{work}/contract.o"), Path(output), "pie", linker, export_dynamic=True,
            )
            trace = [
                f"{root}/usr/lib/Scrt1.o", f"{root}/usr/lib/crabc-dynamic-attach.o",
                f"{root}/usr/lib/crti.o", f"{work}/contract.o", f"{root}/usr/lib/libc.so",
                f"{root}/usr/lib/crtn.o",
            ]
            receipt = {
                "application_dsos": {}, "application_hash_style": "sysv", "application_rpath": None,
                "application_runpath": "/usr/lib", "application_search_kind": "runpath", "binding": "now",
                "campaign_complete": False, "format": "crabc-x86-64-owned-dynamic-sysroot-v1",
                "input_receipts": [
                    {"path": f"{root}/{name}", "sha256": digest} for name, digest in digests.items()
                ] + [{"path": f"{work}/contract.o", "sha256": "7" * 64}],
                "link_command": command, "link_trace": trace, "manifest_sha256": "8" * 64, "mode": "pie",
                "output_path": output, "output_sha256": "9" * 64,
                "owned_runtime_inputs": sorted(runtime_files),
                "resolved_linker": {"path": linker, "sha256": linker_digest},
                "runtime_imports": [], "schema": 2,
            }
            receipt_path.write_text(json.dumps(receipt) + "\n", encoding="utf-8")
            artifacts = {
                binary: {"sha256": "9" * 64}, "contract.o": {"sha256": "7" * 64},
                manifest_name: {"sha256": "8" * 64},
            }
            products = {"dynamic": {
                "manifest": manifest_name,
                "original_paths": {"driver": f"{root}/bin/crabc-cc-dynamic"},
            }}
            image_manifest = {"files": {linker: {"sha256": linker_digest}}}
            with mock.patch.object(reader, "_audit_owned_final_elf"):
                reader._validate_dynamic_link_receipt(
                    receipt_path, work, binary, artifacts, products, image_manifest,
                )

            receipt["link_command"].remove("--exclude-libs=libcrabc-builtins.a")
            receipt_path.write_text(json.dumps(receipt) + "\n", encoding="utf-8")
            with mock.patch.object(reader, "_audit_owned_final_elf"), \
                 self.assertRaisesRegex(reader.ReceiptError, "dynamic linker command changed"):
                reader._validate_dynamic_link_receipt(
                    receipt_path, work, binary, artifacts, products, image_manifest,
                )

    def test_feature_source_route_is_present_and_does_not_claim_a_build_invocation(self) -> None:
        reader = importlib.import_module("owned_pthread_timed_feature_contract_reader")
        record = reader.evaluate_feature_source(ROOT)
        self.assertEqual(record["builder_feature_selection"], {
            "accepted-c": "x86-owned-static-runtime",
            "native-shadow": "x86-owned-static-native-shadow",
        })
        self.assertFalse(record["product_build_invocation_proven"])
        self.assertEqual(record["aliases"], [
            {"public": public, "provider": provider}
            for public, provider in reader.FEATURE_ALIASES
        ])

    def test_source_alias_mutation_is_rejected(self) -> None:
        reader = importlib.import_module("owned_pthread_timed_feature_contract_reader")
        scratch_root = ROOT / ".work" / "x86_64"
        scratch_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch_root) as temporary:
            copied = Path(temporary)
            for relative in reader.SOURCE_CONTRACT_PATHS:
                source = ROOT / relative
                target = copied / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, target)
            join_source = copied / "libc/src/c_abi/x86_64/pthread_create_join.rs"
            text = join_source.read_text(encoding="utf-8")
            self.assertIn(".set pthread_tryjoin_np, __pthread_tryjoin_np", text)
            join_source.write_text(
                text.replace(
                    ".set pthread_tryjoin_np, __pthread_tryjoin_np",
                    ".set pthread_tryjoin_np, __pthread_timedjoin_np",
                    1,
                ),
                encoding="utf-8",
            )
            with self.assertRaises(reader.ReceiptError):
                reader.evaluate_feature_source(copied)

    def test_feature_selection_sources_are_distinct_from_v1_alias_authority(self) -> None:
        reader = importlib.import_module("owned_pthread_timed_feature_contract_reader")
        self.assertTrue({
            "libc/Cargo.toml",
            "libc/src/c_abi/x86_64/static_c_abi.rs",
            "scripts/build_x86_64_owned_sysroot.py",
            "compat/x86_64/parity.toml",
        } <= set(reader.SOURCE_CONTRACT_PATHS))
        v1 = (ROOT / "compat/x86_64/owned_pthread_alias_contract_reader.py").read_text(encoding="utf-8")
        self.assertNotIn('("pthread_timedjoin_np", "__pthread_timedjoin_np")', v1)
        self.assertNotIn('("pthread_tryjoin_np", "__pthread_tryjoin_np")', v1)

    def test_image_tool_binding_rejects_invented_linker_path_digest_and_mode(self) -> None:
        reader = importlib.import_module("owned_pthread_timed_feature_contract_reader")
        scratch_root = ROOT / ".work" / "x86_64"
        scratch_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch_root) as temporary:
            work = Path(temporary)
            manifest_path = work / "trusted-image.json"
            invocation = "/opt/toolchain/ld.lld"
            payload = b"trusted-lld-bytes"
            manifest = {
                "schema": "crabc.x86_64-owned-pthread-timed-feature-image-inputs/v1",
                "path": reader.IMAGE_PATH,
                "files": {
                    invocation: {
                        "path": invocation,
                        "sha256": __import__("hashlib").sha256(payload).hexdigest(),
                        "size": len(payload),
                        "mode": 0o755,
                    },
                },
            }
            manifest_bytes = (json.dumps(manifest, sort_keys=True) + "\n").encode()
            manifest_path.write_bytes(manifest_bytes)
            retained_name = reader._image_copy_path(invocation)
            retained = work / retained_name
            retained.parent.mkdir(parents=True)
            retained.write_bytes(payload)
            retained.chmod(0o755)
            artifacts = {retained_name: reader.artifact_record(work, retained)}
            record = {**manifest["files"][invocation], "retained": retained_name}
            old_path = reader.IMAGE_MANIFEST_PATH
            try:
                reader.IMAGE_MANIFEST_PATH = manifest_path
                git_files = {reader.IMAGE_MANIFEST_SOURCE: (0o644, manifest_bytes, False)}
                reader._validate_image_inputs(work, {invocation: record}, artifacts, git_files)
                for field, replacement in (("path", "/invented/ld.lld"), ("sha256", "0" * 64), ("mode", 0o644)):
                    forged = dict(record)
                    forged[field] = replacement
                    with self.assertRaises(reader.ReceiptError, msg=field):
                        reader._validate_image_inputs(work, {invocation: forged}, artifacts, git_files)
            finally:
                reader.IMAGE_MANIFEST_PATH = old_path

    def test_every_collector_dependency_has_one_retained_authority_path(self) -> None:
        reader = importlib.import_module("owned_pthread_timed_feature_contract_reader")
        retained = [reader._collector_copy_path(name) for name in reader.COLLECTOR_PATHS]
        self.assertEqual(len(retained), len(set(retained)))
        self.assertEqual(
            set(reader.COLLECTOR_PATHS),
            {
                "probe", "reader", "runner", "syscall_authority", "static_authority",
                "elf_authority", "static_preparation_owner", "static_package_owner",
                "product_validator", "dynamic_probe_authority", "image_manifest", "rust_toolchain",
                "musl_oracle", "musl_pin",
            },
        )

    def test_native_collection_requires_its_complete_runner_boundary(self) -> None:
        reader = importlib.import_module("owned_pthread_timed_feature_contract_reader")
        parsed = reader._parse_args((
            "--collect-native", "--root", "/workspace", "--receipt-dir", "/workspace/.work/receipt",
            "--product-report", "/workspace/.work/products/report.json",
            "--static-preparation", "/workspace/.work/products/preparation.json",
            "--historical-inputs", "/workspace/.work/products/historical.json",
            "--historical-source-commit", "0" * 40,
            "--static-product", "/workspace/.work/products/static",
            "--dynamic-product", "/workspace/.work/products/dynamic",
        ))
        self.assertTrue(parsed.collect_native)
        with self.assertRaises(reader.ReceiptError):
            reader._parse_args((
                "--collect-native", "--root", "/workspace", "--receipt-dir", "/workspace/.work/receipt",
                "--product-report", "/workspace/.work/products/report.json",
                "--historical-inputs", "/workspace/.work/products/historical.json",
                "--historical-source-commit", "0" * 40,
                "--static-product", "/workspace/.work/products/static",
                "--dynamic-product", "/workspace/.work/products/dynamic",
            ))

    def test_native_collection_rejects_changed_image_inputs_before_runner_start(self) -> None:
        reader = importlib.import_module("owned_pthread_timed_feature_contract_reader")
        trusted = {"image": reader.PINNED_IMAGE, "files": {"compiler": "original"}}
        for changed in ({"image": "sha256:" + "0" * 64, "files": trusted["files"]},
                        {"image": reader.PINNED_IMAGE, "files": {"compiler": "changed"}}):
            with self.subTest(changed=changed), \
                 mock.patch.object(reader, "trusted_image_manifest", return_value=trusted), \
                 mock.patch.object(reader, "live_image_manifest", return_value=changed), \
                 mock.patch.object(reader.subprocess, "run") as runner:
                with self.assertRaisesRegex(reader.ReceiptError, "live image inputs differ"):
                    reader.collect_native(ROOT, ROOT / ".work/uncreated-receipt",
                        ROOT / ".work/products/report.json", ROOT / ".work/products/preparation.json",
                        None, None, ROOT / ".work/products/static", ROOT / ".work/products/dynamic")
                runner.assert_not_called()

    def test_matching_image_inputs_enter_the_closed_native_runner(self) -> None:
        reader = importlib.import_module("owned_pthread_timed_feature_contract_reader")
        scratch = ROOT / ".work/x86_64/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary:
            receipt = Path(temporary)
            report = receipt / "report.json"
            report.write_text("{}\n")
            trusted = reader.trusted_image_manifest()
            with mock.patch.object(reader, "live_image_manifest", return_value=trusted), \
                 mock.patch.object(reader.subprocess, "run", return_value=
                    subprocess.CompletedProcess([], 0, b"", b"")) as runner:
                self.assertEqual(reader.collect_native(ROOT, receipt,
                    ROOT / ".work/products/report.json", ROOT / ".work/products/preparation.json",
                    None, None, ROOT / ".work/products/static", ROOT / ".work/products/dynamic"), report)
            runner.assert_called_once()
            argv = runner.call_args.args[0]
            self.assertEqual(argv[:2], ["/bin/bash", str(ROOT / "compat/x86_64/run_owned_pthread_timed_feature_contract.sh")])
            self.assertEqual(runner.call_args.kwargs["env"], reader.RUNNER_ENVIRONMENT)
            self.assertEqual(runner.call_args.kwargs["stdin"], subprocess.DEVNULL)
            self.assertEqual(runner.call_args.kwargs["cwd"], ROOT)

    def test_non_native_actions_reject_native_collection_options(self) -> None:
        reader = importlib.import_module("owned_pthread_timed_feature_contract_reader")
        with self.assertRaises(reader.ReceiptError):
            reader._parse_args((
                "--capture-source", "--root", "/workspace", "--output", "/workspace/source.json",
                "--receipt-dir", "/workspace/.work/receipt",
            ))
        with self.assertRaises(reader.ReceiptError):
            reader._parse_args((
                "--validate-report", "/workspace/report.json",
                "--dynamic-product", "/workspace/.work/products/dynamic",
            ))


if __name__ == "__main__":
    unittest.main()
