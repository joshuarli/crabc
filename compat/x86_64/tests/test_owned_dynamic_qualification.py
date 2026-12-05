#!/usr/bin/env python3
"""Qualification receipts reject incomplete, stale or cross-product evidence."""
from __future__ import annotations

import copy
import contextlib
import importlib.util
import io
import json
import multiprocessing
import os
import shutil
import signal
import stat
from pathlib import Path
import sys
import subprocess
import tarfile
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "compat/x86_64"))
import native_arch
with mock.patch.object(native_arch, "native_arch", return_value=native_arch.native_arch("x86_64")):
    import owned_dynamic_qualification as qualification
import crabc_cc_owned_dynamic as driver

REAL_PRODUCT_IDENTITY = qualification.product_identity
REAL_SOURCE_BOUND_PRODUCT_IDENTITY = qualification._product_identity
REAL_SOURCE_DIGEST = qualification.source_seal.product_source_digest
REAL_VALIDATE_ELF_INSPECTION = qualification.elf_inspection.validate_record


class AllocatorCaseTests(unittest.TestCase):
    def test_case_roster_follows_product_identity(self):
        for backend, expected, absent in (("accepted-c", "mimalloc-startup-errno", "allocator-startup-errno"),
                                          ("native-shadow", "mimalloc-startup-errno", "allocator-startup-errno"),
                                          ("mallocng", "allocator-startup-errno", "mimalloc-startup-errno")):
            with self.subTest(backend=backend), mock.patch.object(
                qualification, "read", return_value={"allocator_backend": backend}
            ):
                cases = qualification.product_cases(Path("unused"))
                self.assertIn(expected, cases)
                self.assertNotIn(absent, cases)
                self.assertEqual(len(cases), len(qualification.CASES))
        with mock.patch.object(qualification, "read", return_value={"allocator_backend": "unknown"}):
            with self.assertRaises(qualification.QualificationError):
                qualification.product_cases(Path("unused"))

    def test_wrong_backend_case_is_rejected_before_execution(self):
        with mock.patch.object(qualification, "evidence_path", side_effect=lambda path: path), \
                mock.patch.object(qualification, "product_cases", return_value=qualification.MALLOCNG_CASES):
            with self.assertRaisesRegex(qualification.QualificationError, "allocator backend"):
                qualification.run_case(Path("unused"), "installed", "mimalloc-startup-errno")


class NativeCorpusTests(unittest.TestCase):
    def test_arm64_corpus_case_fails_without_creating_receipt(self):
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(qualification, "ARCH", native_arch.native_arch("aarch64")):
            work = Path(directory)
            with self.assertRaisesRegex(qualification.QualificationError, "APK archive directory is unavailable"):
                qualification._run_case(work, "installed", "package-corpus", "source", "manifest")
            self.assertEqual(list(work.iterdir()), [])


class OwnedDynamicQualificationTests(unittest.TestCase):
    def setUp(self):
        temporary_root = ROOT / ".work/x86_64/tmp"
        temporary_root.mkdir(parents=True, exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(dir=temporary_root)
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.work = self.root / ".work/product"
        self.work.mkdir(parents=True)
        pins = self.root / "compat/upstreams.toml"
        pins.parent.mkdir(parents=True)
        pins.write_text('[musl_native]\nversion = "1.2.6"\nsha256 = "' + "d" * 64
                        + '"\nfallback_revision = "' + "e" * 40 + '"\n')
        wrapper = self.root / "docker/x86_64-musl-oracle-gcc"
        wrapper.parent.mkdir()
        wrapper.write_bytes(b"tracked oracle wrapper\n")
        self.source = "a" * 64
        self.manifest = "b" * 64
        for patch in (
            mock.patch.object(qualification, "ROOT", self.root),
            mock.patch.object(qualification, "PUBLICATION", self.root / ".work/publication.json"),
            mock.patch.object(qualification.source_seal, "product_source_digest", return_value=self.source),
            mock.patch.object(qualification, "contract_digests", return_value={"contracts": "c" * 64}),
            mock.patch.object(qualification, "_product_identity", return_value=self.manifest),
            mock.patch.object(qualification, "product_cases", return_value=qualification.CASES),
            mock.patch.object(qualification.source_seal, "require_clean"),
            mock.patch.object(qualification.source_seal, "revision", return_value="clean-revision"),
            # These tests exercise the catalog's transaction and publication
            # contract. Native component semantics have their own retained
            # report tests; the small catalog fixture is not a native run.
            mock.patch.object(qualification, "validate_loader_corpus_case"),
            # Fixture executables are placeholder bytes. Real ELF replay is
            # covered by the inspection module and native driver tests; here
            # the sidecar's facts stand in for the replayed physical facts.
            mock.patch.object(qualification.elf_inspection, "validate_record",
                              side_effect=lambda value, path, **_: value["facts"]),
        ):
            patch.start()
            self.addCleanup(patch.stop)
        expected = b"installed dynamic: allocation errno stdio threads\nordinary exit\n"
        self.put("expected.stdout", expected)
        self.put("oracle.stdout", expected)
        for product in qualification.PRODUCTS:
            (self.work / product).mkdir()
            self.put(f"{product}/payload", b"runtime")
            self.put(f"lib{product}.so", f"{product} application DSO".encode())
            installed_manifest = {"files": {"payload": qualification.digest(self.work / product / "payload")}, "symlinks": {}}
            self.put(f"{product}/share/crabc/manifest.json", installed_manifest)
            for name, output in ((f"{product}-consumer", expected), (f"non-pie-{product}", expected), (f"spawn-{product}", b"")):
                application_dso = None if name.startswith("spawn-") else self.work / f"lib{product}.so"
                self.put(name, b"owned ELF fixture")
                self.put(name + ".stdout", output)
                self.put(name + ".crabc-link.map", b"owned link map\n")
                self.put(name + ".crabc-elf.json", {"facts": {
                    "interpreter": "/lib/ld-crabc-x86_64.so.1",
                    "elf_type": "ET_EXEC" if name.startswith("non-pie-") else "ET_DYN",
                    "needed": ["libc.so"] if name.startswith("spawn-") else [f"lib{product}.so", "libc.so"],
                }})
                self.put(name + ".crabc-link.json", {
                    "schema": 1, "format": driver.FORMAT, "runtime_imports": [],
                    "application_runpath": "/usr/lib", "application_dsos": (
                        {} if name.startswith("spawn-") else
                        {f"lib{product}.so": qualification.digest(self.work / f"lib{product}.so")}),
                    "output_path": str(self.work / name),
                    "output_sha256": qualification.digest(self.work / name),
                    "manifest_sha256": self.manifest,
                    "mode": "exec" if name.startswith("non-pie-") else "pie",
                    "campaign_complete": False, "binding": "now",
                    "input_receipts": ([] if application_dso is None else [{
                        "path": str(application_dso), "sha256": qualification.digest(application_dso),
                    }]),
                    "resolved_linker": {"path": "/owned/ld.lld", "sha256": "0" * 64},
                    "link_command": [] if application_dso is None else [str(application_dso)],
                    "link_trace": ["declared input", *([] if application_dso is None else [str(application_dso)])],
                    "owned_runtime_inputs": sorted("usr/lib/" + entry for entry in
                        (("crt1.o" if name.startswith("non-pie-") else "Scrt1.o"),
                         "crabc-dynamic-attach.o", "crti.o", "libc.so", "libcrabc-builtins.a", "crtn.o")),
                })
            for case, (script, mode) in qualification.CASES.items():
                leaf = (f"qualification-scratch/{product}/{case}/owned-{case}.fixture"
                        if case in qualification.DNS_CASES else f"leaf-artifacts/{product}-{case}")
                artifact = self.put(f"{leaf}/consumer", b"actual leaf artifact")
                log = self.put(f"qualification-cases/{product}/{case}.log", f"ordinary differential passed; evidence: {artifact.parent}\n".encode())
                isolation = {}
                if case in qualification.DNS_CASES:
                    self.put(f"{leaf}/network-isolation.json", {
                        "interfaces": ["lo"], "loopback_up": True,
                        "isolation": "user-net-namespace", "network_namespace": "net:[2]",
                        "parent_network_namespace": "net:[1]", "user_namespace": "user:[3]",
                    })
                    isolation["isolation_command"] = qualification.case_command(self.work, product, case)
                    isolation["isolation_temporary"] = str(artifact.parent.parent)
                elif case in qualification.LOADER_CORPUS_CASES:
                    isolation["isolation_command"] = qualification.case_command(self.work, product, case)
                self.put(f"qualification-cases/{product}/{case}.json", {
                    **isolation,
                    "schema": qualification.SCHEMA, "product": product, "case": case, "script": script,
                    "entry_mode": mode, "source_sha256": self.source, "manifest_sha256": self.manifest,
                    "log": qualification.relative(log), "log_sha256": qualification.digest(log), "exit_status": 0,
                    "source_mount": str(self.root), "artifacts": qualification.artifact_snapshot(log, str(self.root)),
                })
        oracle_payloads = {
            "runtime": b"observed oracle runtime", "compiler_wrapper": wrapper.read_bytes(),
            "specs": b"pinned specs", "source_manifest":
                ("format=crabc-pinned-musl-oracle-v1\nversion=1.2.6\nsource_sha256=" + "d" * 64
                 + "\nfallback_revision=" + "e" * 40 + "\narchitecture=x86_64\n").encode(),
        }
        for name, payload in oracle_payloads.items():
            self.put("qualification-oracle/" + name, payload)
        self.put("qualification-oracle/specs_manifest",
                 (qualification.digest(self.work / "qualification-oracle/specs")
                  + "  /opt/musl-1.2.6/lib/musl-gcc.specs\n").encode())
        oracle_files = {name: qualification.digest(self.work / "qualification-oracle" / name)
                        for name in qualification.ORACLE_FILES}
        prepare_log = self.put("qualification-prepare.log", b"source judges and musl pin validated\n")
        self.put("qualification-prepare.json", {
            "schema": qualification.SCHEMA, "source_sha256": self.source,
            "log": qualification.relative(prepare_log), "log_sha256": qualification.digest(prepare_log),
            "oracle": {"version": "musl-1.2.6", "runtime_sha256": oracle_files["runtime"],
                       "compiler_wrapper_sha256": oracle_files["compiler_wrapper"],
                       "pins_sha256": qualification.digest(pins), "files": oracle_files},
            "checks": (["installed-driver-aarch64", "installed-driver-shared", "owned-crt", "owned-crt-aarch64", "owned-loader-source", "pinned-musl-oracle"]
                       if qualification.ARCH["arch"] == "aarch64" else
                       ["installed-driver", "owned-crt", "owned-loader-source", "pinned-musl-oracle"]), "exit_status": 0,
        })
        for name in ("runtime.tar", "second-runtime.tar"):
            with tarfile.open(self.work / name, "w") as archive:
                for relative in ("payload", "share/crabc/manifest.json"):
                    data = (self.work / "installed" / relative).read_bytes()
                    member = tarfile.TarInfo(relative)
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))

    def put(self, name, value):
        path = self.work / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(json.dumps(value, sort_keys=True).encode() if isinstance(value, dict) else value)
        return path

    def materialized_product(self, name="source-sealed-product", source_identity=None):
        product = self.work / name
        product.mkdir(exist_ok=True)
        self.put(f"{name}/payload", b"sealed product payload")
        provenance = self.put(
            f"{name}/share/crabc/libc-shared.provenance.json",
            {"allocator_backend": qualification.MATERIALIZATION_ALLOCATOR_BACKEND},
        )
        payloads = {
            "payload": qualification.digest(product / "payload"),
            "share/crabc/libc-shared.provenance.json": qualification.digest(provenance),
        }
        state = {
            "schema": "crabc.x86_64-owned-dynamic-materialization/v1",
            "status": "materialized-unqualified",
            "source_sha256": self.source if source_identity is None else source_identity,
            "contracts": {"contracts": "c" * 64}, "payload_files": payloads,
            "allocator_backend": qualification.MATERIALIZATION_ALLOCATOR_BACKEND,
            "allocator_lifecycle_test_audit": False, "allocator_promoted": False,
            "runtime_v1_published": False, "campaign_complete": False, "public_support": False,
            "modes": ["dynamic-pie", "dynamic-non-pie", "dynamic-shared-object"],
            "runtime_profile": qualification.MATERIALIZATION_PROFILE,
            "qualification": qualification.MATERIALIZATION_QUALIFICATION,
        }
        state_path = self.put(f"{name}/share/crabc/dynamic-product-state.json", state)
        manifest = {"format": driver.FORMAT, "files": {
            **payloads,
            "share/crabc/dynamic-product-state.json": qualification.digest(state_path),
        }}
        manifest_path = self.put(f"{name}/share/crabc/manifest.json", manifest)

        def validate_sealed_product(root):
            if json.loads((root / "share/crabc/manifest.json").read_text()) != manifest:
                raise driver.shared.DriverError("installed manifest changed")
            for relative, expected in manifest["files"].items():
                if qualification.digest(root / relative) != expected:
                    raise driver.shared.DriverError("installed payload hash mismatch")
            return manifest

        return product, manifest_path, manifest, validate_sealed_product

    def test_bracketed_product_identity_uses_the_supplied_source_seal(self):
        product, manifest_path, manifest, validate = self.materialized_product()
        with mock.patch.object(driver, "validate_installation", side_effect=validate):
            self.assertEqual(REAL_SOURCE_BOUND_PRODUCT_IDENTITY(product, self.source),
                             qualification.digest(manifest_path))
            with self.assertRaisesRegex(qualification.QualificationError, "installed product source is stale"):
                REAL_SOURCE_BOUND_PRODUCT_IDENTITY(product, "f" * 64)

    def test_direct_product_identity_still_reads_the_current_source_seal(self):
        product, manifest_path, _manifest, validate = self.materialized_product("direct-product-identity")
        events = []

        def validate_product(root):
            events.append("product")
            return validate(root)

        with mock.patch.object(driver, "validate_installation", side_effect=validate_product), \
             mock.patch.object(qualification.source_seal, "product_source_digest", side_effect=lambda _root: events.append("source") or self.source) as source_digest:
            self.assertEqual(REAL_PRODUCT_IDENTITY(product), qualification.digest(manifest_path))
        source_digest.assert_called_once_with(self.root)
        self.assertEqual(events, ["product", "source"])

    def test_mallocng_identity_uses_narrow_shared_provenance_validation(self):
        import owned_posix_product_evidence as products

        mallocng = qualification.mallocng
        source_root = mallocng.ROOT
        member_digest = "a" * 64
        state = {
            "allocator_backend": mallocng.BACKEND,
            "allocator_lifecycle_test_audit": False,
            "allocator_promoted": False,
            "source_sha256": self.source,
            "contracts": {"contracts": "c" * 64},
            "runtime_v1_published": False,
            "campaign_complete": False,
            "public_support": False,
            "modes": ["dynamic-pie", "dynamic-non-pie", "dynamic-shared-object"],
            "runtime_profile": qualification.MATERIALIZATION_PROFILE,
            "qualification": qualification.MATERIALIZATION_QUALIFICATION,
        }
        mallocng_record = {
            "upstream": mallocng.musl_pin(source_root),
            "glue_sha256": mallocng.glue_digests(source_root),
            "member": mallocng.MEMBER,
            "member_sha256": member_digest,
        }
        provenance = {
            "allocator_backend": mallocng.BACKEND,
            "mallocng_allocator": mallocng_record,
            "selected_members": {mallocng.MEMBER: member_digest},
            "libc_command": [mallocng.RUST_CFG],
            "libc_shared_link_command": [f"$BUILD/objects/{mallocng.MEMBER}"],
        }
        files = {
            mallocng.COPYRIGHT: "b" * 64,
            "share/crabc/dynamic-product-state.json": "c" * 64,
            "share/crabc/libc-shared.provenance.json": "d" * 64,
        }
        manifest = {"allocator_backend": mallocng.BACKEND, "build_profile": "release", "files": files}
        product = self.work / "mallocng-product"
        with mock.patch.object(qualification, "ROOT", source_root), \
                mock.patch.object(qualification, "contract_digests", return_value=state["contracts"]), \
                mock.patch.object(qualification, "digest", return_value="e" * 64), \
                mock.patch.object(products, "_validate_dynamic_product",
                                  side_effect=AssertionError("full product evidence is outside this boundary")):
            identity = qualification._product_identity_from_state(
                product, manifest, state, provenance, self.source
            )
        self.assertEqual(identity, "e" * 64)
        for changed_manifest in (
            manifest | {"build_profile": "debug"},
            manifest | {"files": {key: value for key, value in files.items() if key != mallocng.COPYRIGHT}},
        ):
            with self.subTest(manifest=changed_manifest), \
                    self.assertRaises(ValueError):
                mallocng.validate_dynamic_product_identity(
                    source_root, changed_manifest, changed_manifest["files"], state, provenance, "x86_64"
                )
        changed = dict(provenance)
        changed["mallocng_allocator"] = mallocng_record | {"member_sha256": "f" * 64}
        with self.assertRaisesRegex(ValueError, "object provenance"):
            mallocng.validate_dynamic_product_identity(
                source_root, manifest, files, state, changed, "x86_64"
            )

    def test_bracketed_product_identity_rejects_a_mutated_payload(self):
        product, _manifest_path, _manifest, validate = self.materialized_product("mutated-product")
        with mock.patch.object(driver, "validate_installation", side_effect=validate):
            (product / "payload").write_bytes(b"changed after product seal")
            with self.assertRaisesRegex(qualification.QualificationError,
                                        "installed product invalid: installed payload hash mismatch"):
                REAL_SOURCE_BOUND_PRODUCT_IDENTITY(product, self.source)

    def test_aarch64_product_identity_rejects_stale_source(self):
        product, manifest_path, manifest, validate = self.materialized_product("arm-product-identity")
        manifest["format"] = "crabc-aarch64-owned-dynamic-sysroot-v1"
        manifest_path.write_text(json.dumps(manifest))
        import owned_posix_product_evidence as products
        with mock.patch.object(driver, "validate_installation", return_value=manifest), \
             mock.patch.object(products, "_validate_dynamic_product") as pinned:
            self.assertEqual(REAL_SOURCE_BOUND_PRODUCT_IDENTITY(product, self.source),
                             qualification.digest(manifest_path))
            pinned.assert_called_with(product)
            with self.assertRaisesRegex(qualification.QualificationError, "installed product source is stale"):
                REAL_SOURCE_BOUND_PRODUCT_IDENTITY(product, "d" * 64)
            pinned.side_effect = products.ProductEvidenceError("producer pin differs")
            with self.assertRaisesRegex(qualification.QualificationError, "producer pin differs"):
                REAL_SOURCE_BOUND_PRODUCT_IDENTITY(product, self.source)

    def test_run_case_rejects_source_mutation_during_the_leaf(self):
        source = self.root / "tracked-source.c"
        source.write_bytes(b"before leaf execution")
        case_record = self.work / "qualification-cases/installed/cycle.json"
        case_log = self.work / "qualification-cases/installed/cycle.log"
        case_record.unlink()
        case_log.unlink()
        (self.work / "qualification-prepare.json").write_text(json.dumps({"oracle": {}}))

        def mutate_source(*_arguments, **_options):
            source.write_bytes(b"mutated during leaf execution")
            return subprocess.CompletedProcess([], 0, b"", b"")

        with mock.patch.object(qualification.source_seal, "product_files", return_value=("tracked-source.c",)):
            source_before = REAL_SOURCE_DIGEST(self.root)
            _product, _manifest_path, _manifest, validate = self.materialized_product(
                "installed", source_identity=source_before)
            with mock.patch.object(qualification.source_seal, "product_source_digest", wraps=REAL_SOURCE_DIGEST) as source_digest, \
                 mock.patch.object(qualification, "require_live_oracle"), \
                 mock.patch.object(driver, "validate_installation", side_effect=validate), \
                 mock.patch.object(qualification, "_product_identity",
                                   side_effect=REAL_SOURCE_BOUND_PRODUCT_IDENTITY), \
                 mock.patch.object(qualification, "subprocess") as subprocess_module, \
                 mock.patch.object(qualification, "leaf_evidence_directories", return_value=set()):
                subprocess_module.run.side_effect = mutate_source
                with self.assertRaisesRegex(qualification.QualificationError,
                                            "source or installed product changed during coverage case"):
                    qualification.run_case(self.work, "installed", "cycle")
        self.assertEqual(source_digest.call_count, 2)

    def test_run_case_rejects_product_mutation_during_the_leaf(self):
        source = self.root / "tracked-source.c"
        source.write_bytes(b"stable during leaf execution")
        case_record = self.work / "qualification-cases/installed/cycle.json"
        case_log = self.work / "qualification-cases/installed/cycle.log"
        case_record.unlink()
        case_log.unlink()
        (self.work / "qualification-prepare.json").write_text(json.dumps({"oracle": {}}))

        def mutate_product(*_arguments, **_options):
            (product / "payload").write_bytes(b"mutated during leaf execution")
            return subprocess.CompletedProcess([], 0, b"", b"")

        with mock.patch.object(qualification.source_seal, "product_files", return_value=("tracked-source.c",)):
            source_before = REAL_SOURCE_DIGEST(self.root)
            product, _manifest_path, _manifest, validate = self.materialized_product(
                "installed", source_identity=source_before)
            with mock.patch.object(qualification.source_seal, "product_source_digest", wraps=REAL_SOURCE_DIGEST) as source_digest, \
                 mock.patch.object(qualification, "require_live_oracle"), \
                 mock.patch.object(driver, "validate_installation", side_effect=validate), \
                 mock.patch.object(qualification, "_product_identity",
                                   side_effect=REAL_SOURCE_BOUND_PRODUCT_IDENTITY), \
                 mock.patch.object(qualification, "subprocess") as subprocess_module, \
                 mock.patch.object(qualification, "leaf_evidence_directories", return_value=set()):
                subprocess_module.run.side_effect = mutate_product
                with self.assertRaisesRegex(qualification.QualificationError,
                                            "installed product invalid: installed payload hash mismatch"):
                    qualification.run_case(self.work, "installed", "cycle")
        self.assertEqual(source_digest.call_count, 2)

    def test_classic_netdb_case_alone_has_explicit_user_and_network_namespace(self):
        command = qualification.case_command(self.work, "installed", "classic-netdb")
        self.assertEqual(command, ["unshare", "--user", "--map-root-user", "--net", "python3", "-B",
            str(self.root / "compat/x86_64/classic_netdb_namespace.py"),
            str(self.root / "compat/x86_64/run_owned_classic_netdb.sh"), str(self.work / "installed")])
        self.assertEqual(qualification.case_command(self.work, "installed", "cycle"),
            ["bash", str(self.root / "compat/x86_64/run_general_dynamic_cycle.sh"), str(self.work / "installed")])

    def test_resolver_cancellation_case_uses_isolated_namespace_and_supplied_product(self):
        self.assertEqual(qualification.case_command(self.work, "installed", "resolver-cancellation"),
            ["unshare", "--user", "--map-root-user", "--net", "python3", "-B",
             str(self.root / "compat/x86_64/resolver_namespace.py"),
             str(self.root / "compat/x86_64/run_owned_resolver_cancellation.sh"), str(self.work / "installed")])

    def test_retained_cohort_routes_loader_and_corpus_evidence_inside_its_work(self):
        scratch = self.work / "qualification-scratch"
        (scratch / "tmp").mkdir(exist_ok=True)
        (scratch / "retained-case-evidence").write_text("retained\n", encoding="ascii")
        self.assertEqual(qualification.case_command(self.work, "installed", "loader-synthetic"),
            ["unshare", "--net", "--", "python3", "-B", str(self.root / "compat/ldso/run_x86.py"),
             "--dynamic-sysroot", str(self.work / "installed"), "--evidence-parent", str(scratch / "tmp")])
        self.assertEqual(qualification.case_command(self.work, "installed", "package-corpus"),
            ["unshare", "--net", "--", "python3", "-B", str(self.root / "compat/corpus/run_x86.py"),
             "--dynamic-sysroot", str(self.work / "installed"), "--work", str(scratch / "tmp")])
        record = qualification.read(self.work / "qualification-cases/installed/loader-synthetic.json")
        record["isolation_command"] = qualification.case_command(self.work, "installed", "loader-synthetic")
        (scratch / "retained-case-evidence").unlink()
        with self.assertRaisesRegex(qualification.QualificationError, "stale or mismatched"):
            qualification.validate_case(record, "installed", "loader-synthetic", self.source, self.manifest)

    def test_artifact_snapshot_matches_no_follow_pathlib_reference(self):
        evidence = self.work / "snapshot-evidence"
        deep = evidence / "a" / "nested" / "deep"
        deep.mkdir(parents=True)
        for directory, mode in ((evidence / "a", 0o751), (evidence / "a/nested", 0o710),
                                (deep, 0o711)):
            directory.chmod(mode)
        payload = deep / "payload"
        payload.write_bytes(b"retained leaf bytes")
        payload.chmod(0o640)
        (evidence / "a-z").write_bytes(b"path component ordering")
        (evidence / ".hidden").write_bytes(b"hidden entries remain evidence")

        outside = self.root / "outside"
        outside.mkdir()
        (outside / "secret").write_bytes(b"not part of this snapshot")
        (evidence / "internal-link").symlink_to("a/nested/deep/payload")
        (evidence / "outside-file").symlink_to("../../../outside/secret")
        (evidence / "outside-directory").symlink_to("../../../outside", target_is_directory=True)
        (evidence / "dangling-link").symlink_to("missing-target")
        os.mkfifo(evidence / "pipe", 0o620)
        log = self.work / "snapshot.log"
        log.write_text(f"leaf passed; evidence: {evidence}\n", encoding="utf-8")

        def pathlib_reference():
            entries = {}
            for path in sorted(evidence.rglob("*")):
                mode = path.lstat().st_mode
                entry = {"mode": stat.S_IMODE(mode), "type": stat.S_IFMT(mode)}
                if stat.S_ISREG(mode):
                    entry["sha256"] = qualification.digest(path)
                elif stat.S_ISLNK(mode):
                    entry["target"] = os.readlink(path)
                entries[path.relative_to(evidence).as_posix()] = entry
            return {qualification.relative(evidence): entries}

        before = qualification.artifact_snapshot(log, str(self.root))
        expected = pathlib_reference()
        evidence_key = qualification.relative(evidence)
        self.assertEqual(before, expected)
        self.assertEqual(list(before[evidence_key]), list(expected[evidence_key]))
        self.assertEqual(before[evidence_key]["a/nested/deep/payload"]["mode"], 0o640)
        self.assertEqual(before[evidence_key]["pipe"]["type"], stat.S_IFIFO)
        self.assertEqual(before[evidence_key]["internal-link"]["target"], "a/nested/deep/payload")
        self.assertEqual(before[evidence_key]["outside-file"]["target"], "../../../outside/secret")
        self.assertEqual(before[evidence_key]["dangling-link"]["target"], "missing-target")
        self.assertNotIn("outside-directory/secret", before[evidence_key])

        payload.chmod(0o600)
        after = qualification.artifact_snapshot(log, str(self.root))
        self.assertNotEqual(before, after)
        self.assertEqual(after, pathlib_reference())
        self.assertEqual(after[evidence_key]["a/nested/deep/payload"]["mode"], 0o600)

    def test_classic_netdb_scratch_is_fresh_and_preserves_shared_tmpdir(self):
        shared = self.work / "shared-temporary"
        shared.mkdir(mode=0o750)
        destination = self.work / "fresh-case"
        destination.mkdir()
        environment = {"TMPDIR": str(shared)}
        original = shared.stat()
        temporary = qualification.dns_namespace_environment(destination, "installed", "classic-netdb", environment)
        self.assertEqual(temporary, destination / "qualification-scratch/installed/classic-netdb")
        self.assertEqual(environment["TMPDIR"], str(temporary))
        self.assertEqual(temporary.stat().st_uid, os.geteuid())
        self.assertEqual(stat.S_IMODE(temporary.parent.stat().st_mode) & 0o777, 0o755)
        self.assertEqual(stat.S_IMODE(temporary.stat().st_mode) & 0o777, 0o700)
        self.assertEqual((shared.stat().st_uid, shared.stat().st_mode), (original.st_uid, original.st_mode))
        with self.assertRaises(FileExistsError):
            qualification.dns_namespace_environment(destination, "installed", "classic-netdb", environment)

    def test_classic_netdb_receipt_rejects_a_different_temporary_directory(self):
        record = qualification.read(self.work / "qualification-cases/installed/classic-netdb.json")
        record["isolation_temporary"] = str(self.work / "ambient-temp")
        with self.assertRaisesRegex(qualification.QualificationError, "stale or mismatched"):
            qualification.validate_case(record, "installed", "classic-netdb", self.source, self.manifest)

    def test_classic_netdb_receipt_rejects_missing_isolation_prefix(self):
        record = qualification.read(self.work / "qualification-cases/installed/classic-netdb.json")
        record["isolation_command"] = record["isolation_command"][4:]
        with self.assertRaisesRegex(qualification.QualificationError, "stale or mismatched"):
            qualification.validate_case(record, "installed", "classic-netdb", self.source, self.manifest)

    def test_classic_netdb_resealed_receipt_rejects_ambient_network_or_down_loopback(self):
        path = self.work / "qualification-scratch/installed/classic-netdb/owned-classic-netdb.fixture/network-isolation.json"
        original = qualification.read(path)
        record = qualification.read(self.work / "qualification-cases/installed/classic-netdb.json")
        log = self.root / record["log"]
        for field, value in (("interfaces", ["lo", "eth0"]), ("loopback_up", False),
                             ("network_namespace", "net:[1]"), ("isolation", "docker-network-none")):
            with self.subTest(field=field):
                path.write_text(json.dumps({**original, field: value}))
                record["artifacts"] = qualification.artifact_snapshot(log, str(self.root))
                with self.assertRaisesRegex(qualification.QualificationError, "isolated live loopback"):
                    qualification.validate_case(record, "installed", "classic-netdb", self.source, self.manifest)
    def test_posix_filesystem_and_unix_mechanism_cases_stay_bound_to_same_object_runners(self):
        self.assertEqual(
            qualification.CASES["posix-filesystem"],
            ("run_owned_posix_filesystem.sh", None),
        )
        self.assertEqual(
            qualification.CASES["unix-mechanisms"],
            ("run_owned_unix_mechanisms.sh", None),
        )

    def test_process_control_case_stays_bound_to_its_residual_same_object_runner(self):
        self.assertEqual(
            qualification.CASES["process-control"],
            ("run_owned_process_control.sh", None),
        )

    def test_credentials_profile_case_stays_bound_to_its_profile_runner(self):
        self.assertEqual(
            qualification.CASES["credentials-profile"],
            ("run_owned_credentials_profile.sh", None),
        )

    def test_kernel_residual_case_stays_bound_to_its_same_object_runner(self):
        self.assertEqual(
            qualification.CASES["kernel-residual"],
            ("run_owned_kernel_residual.sh", None),
        )

    def test_materialization_binds_payload_source_and_contracts_without_publication(self):
        product = self.work / "installed"
        provenance = self.put(
            "installed/share/crabc/libc-shared.provenance.json",
            {"allocator_backend": qualification.MATERIALIZATION_ALLOCATOR_BACKEND},
        )
        payloads = {
            "payload": qualification.digest(product / "payload"),
            "share/crabc/libc-shared.provenance.json": qualification.digest(provenance),
        }
        state = {
            "schema": "crabc.x86_64-owned-dynamic-materialization/v1",
            "status": "materialized-unqualified", "source_sha256": self.source,
            "contracts": {"contracts": "c" * 64}, "payload_files": payloads,
            "allocator_backend": qualification.MATERIALIZATION_ALLOCATOR_BACKEND,
            "allocator_lifecycle_test_audit": qualification.MATERIALIZATION_ALLOCATOR_LIFECYCLE_TEST_AUDIT,
            "allocator_promoted": qualification.MATERIALIZATION_ALLOCATOR_PROMOTED,
            "runtime_v1_published": False, "campaign_complete": False, "public_support": False,
            "modes": ["dynamic-pie", "dynamic-non-pie", "dynamic-shared-object"],
            "runtime_profile": qualification.MATERIALIZATION_PROFILE,
            "qualification": qualification.MATERIALIZATION_QUALIFICATION,
        }
        path = self.put("installed/share/crabc/dynamic-product-state.json", state)
        manifest = {"files": {**payloads, "share/crabc/dynamic-product-state.json": qualification.digest(path)}}
        with mock.patch.object(driver, "validate", return_value=manifest):
            self.assertEqual(REAL_SOURCE_BOUND_PRODUCT_IDENTITY(product, self.source),
                             qualification.digest(product / "share/crabc/manifest.json"))
            for key, value in (("status", "verified"), ("source_sha256", "0" * 64),
                               ("contracts", {}), ("payload_files", {}),
                               ("allocator_backend", "native-shadow"),
                               ("allocator_lifecycle_test_audit", True),
                               ("allocator_promoted", True),
                               ("runtime_v1_published", True), ("campaign_complete", True)):
                with self.subTest(field=key):
                    path.write_text(json.dumps({**state, key: value}))
                    with self.assertRaises(qualification.QualificationError):
                        REAL_SOURCE_BOUND_PRODUCT_IDENTITY(product, self.source)

    def test_materialization_accepts_native_shadow_selected_by_sealed_product(self):
        product = self.work / "installed"
        provenance = self.put(
            "installed/share/crabc/libc-shared.provenance.json",
            {"allocator_backend": "native-shadow"},
        )
        payloads = {
            "payload": qualification.digest(product / "payload"),
            "share/crabc/libc-shared.provenance.json": qualification.digest(provenance),
        }
        state = {
            "schema": "crabc.x86_64-owned-dynamic-materialization/v1",
            "status": "materialized-unqualified", "source_sha256": self.source,
            "contracts": {"contracts": "c" * 64}, "payload_files": payloads,
            "allocator_backend": "native-shadow",
            "allocator_lifecycle_test_audit": False, "allocator_promoted": False,
            "runtime_v1_published": False, "campaign_complete": False, "public_support": False,
            "modes": ["dynamic-pie", "dynamic-non-pie", "dynamic-shared-object"],
            "runtime_profile": qualification.MATERIALIZATION_PROFILE,
            "qualification": qualification.MATERIALIZATION_QUALIFICATION,
        }
        state_path = self.put("installed/share/crabc/dynamic-product-state.json", state)
        manifest = {"files": {
            **payloads,
            "share/crabc/dynamic-product-state.json": qualification.digest(state_path),
        }}
        manifest_path = product / "share/crabc/manifest.json"
        manifest_path.write_text(json.dumps(manifest))
        def validate_sealed_product(root):
            for name, expected in manifest["files"].items():
                if qualification.digest(root / name) != expected:
                    raise driver.shared.DriverError("installed payload hash mismatch")
            return manifest

        with mock.patch.object(driver, "validate", side_effect=validate_sealed_product):
            self.assertEqual(REAL_SOURCE_BOUND_PRODUCT_IDENTITY(product, self.source),
                             qualification.digest(manifest_path))

            # A rewritten state digest still cannot claim a backend different
            # from the separately sealed linker provenance.
            forged = {**state, "allocator_backend": "accepted-c"}
            state_path.write_text(json.dumps(forged))
            manifest["files"]["share/crabc/dynamic-product-state.json"] = qualification.digest(state_path)
            manifest_path.write_text(json.dumps(manifest))
            with self.assertRaisesRegex(qualification.QualificationError,
                                        "materialization allocator provenance drifted"):
                REAL_SOURCE_BOUND_PRODUCT_IDENTITY(product, self.source)

            # Matching rehashed fields do not make an unconfigured backend
            # selection a materialized product.
            provenance_path = product / "share/crabc/libc-shared.provenance.json"
            provenance_path.write_text(json.dumps({"allocator_backend": "invented-backend"}))
            unknown_payloads = {
                **payloads,
                "share/crabc/libc-shared.provenance.json": qualification.digest(provenance_path),
            }
            unknown_state = {
                **state,
                "allocator_backend": "invented-backend",
                "payload_files": unknown_payloads,
            }
            state_path.write_text(json.dumps(unknown_state))
            manifest["files"] = {
                **unknown_payloads,
                "share/crabc/dynamic-product-state.json": qualification.digest(state_path),
            }
            manifest_path.write_text(json.dumps(manifest))
            with self.assertRaisesRegex(qualification.QualificationError,
                                        "materialization allocator provenance drifted"):
                REAL_SOURCE_BOUND_PRODUCT_IDENTITY(product, self.source)

    def test_combined_sysroot_binds_materialization_to_its_embedded_dynamic_manifest(self):
        """The state binds the dynamic product, not the combined roster around it."""

        product = self.work / "installed"
        provenance = self.put(
            "installed/share/crabc/libc-shared.provenance.json",
            {"allocator_backend": qualification.MATERIALIZATION_ALLOCATOR_BACKEND},
        )
        payloads = {
            "payload": qualification.digest(product / "payload"),
            "share/crabc/libc-shared.provenance.json": qualification.digest(provenance),
        }
        state = {
            "schema": "crabc.x86_64-owned-dynamic-materialization/v1",
            "status": "materialized-unqualified", "source_sha256": self.source,
            "contracts": {"contracts": "c" * 64}, "payload_files": payloads,
            "allocator_backend": qualification.MATERIALIZATION_ALLOCATOR_BACKEND,
            "allocator_lifecycle_test_audit": qualification.MATERIALIZATION_ALLOCATOR_LIFECYCLE_TEST_AUDIT,
            "allocator_promoted": qualification.MATERIALIZATION_ALLOCATOR_PROMOTED,
            "runtime_v1_published": False, "campaign_complete": False, "public_support": False,
            "modes": ["dynamic-pie", "dynamic-non-pie", "dynamic-shared-object"],
            "runtime_profile": qualification.MATERIALIZATION_PROFILE,
            "qualification": qualification.MATERIALIZATION_QUALIFICATION,
        }
        path = self.put("installed/share/crabc/dynamic-product-state.json", state)
        embedded = {"files": {**payloads, "share/crabc/dynamic-product-state.json": qualification.digest(path)}}
        self.put("installed/" + driver.COMBINED_PRODUCT_MANIFEST, embedded)
        # The combined roster also names the static product's files.
        combined = {"format": driver.COMBINED_FORMAT,
                    "files": {**embedded["files"], "usr/lib/libc.a": "a" * 64}}
        with mock.patch.object(driver, "validate_installation", return_value=combined):
            self.assertEqual(REAL_SOURCE_BOUND_PRODUCT_IDENTITY(product, self.source),
                             qualification.digest(product / "share/crabc/manifest.json"))
            self.put("installed/" + driver.COMBINED_PRODUCT_MANIFEST, {"files": {"payload": "0" * 64}})
            with self.assertRaisesRegex(qualification.QualificationError, "payload binding"):
                REAL_SOURCE_BOUND_PRODUCT_IDENTITY(product, self.source)

    def test_arm_combined_product_rejects_invalid_installed_provenance(self):
        product = self.work / "arm-combined"
        self.put("arm-combined/share/crabc/manifest.json", {"format": "crabc-aarch64-owned-sysroot-v1"})
        with mock.patch.object(driver, "validate_installation", side_effect=driver.shared.DriverError("bad loader provenance")) as validate:
            with self.assertRaisesRegex(qualification.QualificationError, "bad loader provenance"):
                qualification._materialization_product(product)
        validate.assert_called_once_with(product)

    def test_receipt_reuse_and_outside_validation(self):
        receipt = qualification.collect(self.work)
        path = self.put("qualification.json", receipt)
        with mock.patch.object(qualification, "collect", wraps=qualification.collect) as collect:
            qualification.validate_receipt(path)
            qualification.validate_receipt(path)
            self.assertEqual(collect.call_count, 2)
            with qualification.reuse_validated_receipts():
                result = qualification.validate_receipt(path)
                result["products"].clear()
                self.assertEqual(qualification.validate_receipt(path), receipt)
                qualification.validate_receipt(path)
                self.assertEqual(collect.call_count, 3)
            self.assertEqual(collect.call_count, 4)

    def collect_with_workers(self, workers, validate=None):
        patches = [mock.patch.object(qualification, "case_validation_workers", return_value=workers)]
        if validate is not None:
            real = qualification.validate_case
            patches.append(mock.patch.object(
                qualification, "validate_case",
                side_effect=lambda record, product, case, *args, **kwargs: (
                    validate(product, case), real(record, product, case, *args, **kwargs))[1]))
        with contextlib.ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            return qualification.collect(self.work)

    def collect_failure(self, workers, validate=None):
        with self.assertRaises(Exception) as caught:
            self.collect_with_workers(workers, validate)
        return type(caught.exception), str(caught.exception)

    def test_parallel_case_validation_returns_the_serial_receipt(self):
        serial = self.collect_with_workers(1)
        parallel = self.collect_with_workers(4)
        self.assertEqual(json.dumps(parallel), json.dumps(serial))
        self.assertEqual(multiprocessing.active_children(), [])

    def test_parallel_case_validation_reports_the_first_failing_case_in_roster_order(self):
        (self.work / "qualification-cases/installed/cycle.log").write_bytes(b"changed early log")
        late = self.work / "qualification-cases/extracted/cross-dso.json"
        late.write_text(json.dumps({**qualification.read(late), "exit_status": 1}))
        serial = self.collect_failure(1)
        self.assertEqual(serial, (qualification.QualificationError, "coverage log hash mismatch"))
        for slow in ("cycle", "cross-dso"):
            with self.subTest(slow=slow):
                failure = self.collect_failure(4, lambda product, case: time.sleep(1) if case == slow else None)
                self.assertEqual(failure, serial)
        (self.work / "qualification-cases/second/io-cancellation.json").unlink()
        self.assertEqual(self.collect_failure(1), serial)
        self.assertEqual(self.collect_failure(4), serial)
        self.assertEqual(multiprocessing.active_children(), [])

    def test_killed_case_worker_fails_validation(self):
        def validate(product, case):
            if (product, case) == ("second", "fork"):
                os.kill(os.getpid(), signal.SIGKILL)

        with self.assertRaisesRegex(qualification.QualificationError, "case validation worker exited before"):
            self.collect_with_workers(4, validate)
        self.assertEqual(multiprocessing.active_children(), [])

    def test_interrupted_case_validation_leaves_no_worker(self):
        def validate(product, case):
            if (product, case) == ("installed", "fork"):
                os.kill(os.getppid(), signal.SIGINT)
            time.sleep(0.05)

        with self.assertRaises(KeyboardInterrupt):
            self.collect_with_workers(4, validate)
        self.assertEqual(multiprocessing.active_children(), [])

    def test_terminated_validation_parent_takes_its_workers_with_it(self):
        started = self.root / "started-workers"
        started.mkdir()

        def validate(product, case):
            (started / str(os.getpid())).touch()
            time.sleep(60)

        parent = multiprocessing.get_context("fork").Process(target=self.collect_with_workers, args=(4, validate))
        parent.start()
        deadline = time.monotonic() + 30
        while len(list(started.iterdir())) < 4:
            self.assertLess(time.monotonic(), deadline, "case workers did not start")
            time.sleep(0.05)
        parent.terminate()
        parent.join()

        def running(pid):
            try:
                state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
            except FileNotFoundError:
                return False
            return state != "Z"

        workers = [int(path.name) for path in started.iterdir()]
        while any(running(pid) for pid in workers):
            self.assertLess(time.monotonic(), deadline, "case workers outlived their parent")
            time.sleep(0.05)

    def test_case_workers_fork_only_from_a_single_threaded_process(self):
        release = threading.Event()
        thread = threading.Thread(target=release.wait)
        thread.start()
        try:
            self.assertEqual(qualification.case_validation_workers(), 1)
        finally:
            release.set()
            thread.join()

    def test_receipt_reuse_revalidates_artifact_at_exit(self):
        path = self.put("qualification.json", qualification.collect(self.work))
        with self.assertRaises(qualification.QualificationError):
            with qualification.reuse_validated_receipts():
                qualification.validate_receipt(path)
                (self.work / "leaf-artifacts/installed-cycle/consumer").write_bytes(b"changed")

    def test_receipt_reuse_preserves_body_exception(self):
        path = self.put("qualification.json", qualification.collect(self.work))
        with mock.patch.object(qualification, "collect", wraps=qualification.collect) as collect:
            with self.assertRaisesRegex(ValueError, "body failure"):
                with qualification.reuse_validated_receipts():
                    qualification.validate_receipt(path)
                    (self.work / "leaf-artifacts/installed-cycle/consumer").write_bytes(b"changed")
                    raise ValueError("body failure")
            self.assertEqual(collect.call_count, 1)

    def test_complete_receipt_requires_explicit_clean_reviewed_publication(self):
        receipt = qualification.collect(self.work)
        self.assertEqual(receipt["status"], "qualified-pending-review")
        self.assertFalse(receipt["runtime_v1_published"])
        self.assertFalse(receipt["family_completion"])
        self.assertFalse(receipt["promotion_ready"])
        self.assertFalse(receipt["public_support"])
        self.assertIsNone(qualification.load_publication())
        path = self.put("qualification.json", receipt)
        self.assertEqual(qualification.validate_receipt(path), receipt)
        qualification.write_new(qualification.PUBLICATION, {
            "schema": qualification.SCHEMA, "receipt": qualification.relative(path),
            "receipt_sha256": qualification.digest(path), "source_revision": "clean-revision",
        })
        self.assertEqual(qualification.load_publication(), receipt)
        with mock.patch.object(qualification.source_seal, "revision", return_value="later-revision"):
            self.assertEqual(qualification.load_publication(), receipt)
        with mock.patch.object(qualification.source_seal, "product_source_digest", return_value="f" * 64):
            self.assertIsNone(qualification.load_publication())

    def test_collection_reuses_its_opening_source_seal_for_each_product(self):
        with mock.patch.object(qualification.source_seal, "product_source_digest", side_effect=[self.source, self.source]) as source_digest, \
             mock.patch.object(qualification, "_product_identity", return_value=self.manifest) as product_identity:
            qualification.collect(self.work)
        self.assertEqual(source_digest.call_count, 2)
        self.assertEqual(
            [call.args for call in product_identity.call_args_list],
            [(self.work / product, self.source) for product in qualification.PRODUCTS],
        )

    def test_next_case_rejects_stale_preparation_source(self):
        preparation = qualification.read(self.work / "qualification-prepare.json")
        preparation["source_sha256"] = "f" * 64
        (self.work / "qualification-prepare.json").write_text(json.dumps(preparation))
        before = (self.work / "qualification-cases/installed/cycle.log").read_bytes()

        with mock.patch.object(qualification.subprocess, "run") as run:
            with self.assertRaisesRegex(qualification.QualificationError, "missing or stale preparation evidence"):
                qualification.run_next_case(self.work)

        run.assert_not_called()
        self.assertEqual((self.work / "qualification-cases/installed/cycle.log").read_bytes(), before)

    def test_next_case_rejects_a_stale_product_before_running_or_overwriting(self):
        case_log = self.work / "qualification-cases/installed/cycle.log"
        case_record = self.work / "qualification-cases/installed/cycle.json"
        log_bytes, record_bytes = case_log.read_bytes(), case_record.read_bytes()
        identity = qualification._product_identity

        def stale_second_product(product, source):
            if product.name == "second":
                raise qualification.QualificationError("installed product source is stale")
            return identity(product, source)

        with mock.patch.object(qualification, "_product_identity", side_effect=stale_second_product), \
             mock.patch.object(qualification.subprocess, "run") as run:
            with self.assertRaisesRegex(qualification.QualificationError, "installed product source is stale"):
                qualification.run_next_case(self.work)

        run.assert_not_called()
        self.assertEqual(case_log.read_bytes(), log_bytes)
        self.assertEqual(case_record.read_bytes(), record_bytes)

    def test_next_case_rejects_a_changed_product_archive_before_running(self):
        archive_path = self.work / "runtime.tar"
        archive_path.unlink()
        with tarfile.open(archive_path, "w") as archive:
            member = tarfile.TarInfo("payload")
            payload = b"changed package payload"
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))
        case_log = self.work / "qualification-cases/installed/cycle.log"
        case_record = self.work / "qualification-cases/installed/cycle.json"
        log_bytes, record_bytes = case_log.read_bytes(), case_record.read_bytes()

        with mock.patch.object(qualification.subprocess, "run") as run:
            with self.assertRaisesRegex(qualification.QualificationError, "package member count differs"):
                qualification.run_next_case(self.work)

        run.assert_not_called()
        self.assertEqual(case_log.read_bytes(), log_bytes)
        self.assertEqual(case_record.read_bytes(), record_bytes)

    def test_next_case_selects_the_first_missing_product_case_in_catalog_order(self):
        first_product = self.work / "qualification-cases/installed"
        cycle_record = (first_product / "cycle.json").read_bytes()
        cycle_log = (first_product / "cycle.log").read_bytes()
        (first_product / "cycle.json").unlink()
        (first_product / "cycle.log").unlink()
        self.assertEqual(qualification.next_missing_case(self.work), ("installed", "cycle"))

        (first_product / "cycle.json").write_bytes(cycle_record)
        (first_product / "cycle.log").write_bytes(cycle_log)
        (first_product / "cli.json").unlink()
        (first_product / "cli.log").unlink()
        self.assertEqual(qualification.next_missing_case(self.work), ("installed", "cli"))

    def test_resume_cli_reports_and_runs_one_deterministic_case(self):
        output = io.StringIO()
        with mock.patch.object(sys, "argv", ["owned_dynamic_qualification.py", "next", "--work", str(self.work)]), \
             mock.patch.object(qualification, "next_missing_case", return_value=("installed", "cycle")), \
             contextlib.redirect_stdout(output):
            self.assertEqual(qualification.main(), 0)
        self.assertEqual(output.getvalue(), "installed cycle\n")

        with mock.patch.object(sys, "argv", ["owned_dynamic_qualification.py", "run-next", "--work", str(self.work)]), \
             mock.patch.object(qualification, "run_next_case", return_value=("installed", "cycle")) as run_next:
            self.assertEqual(qualification.main(), 0)
        run_next.assert_called_once_with(self.work)

        with mock.patch.object(sys, "argv", ["owned_dynamic_qualification.py", "run-resumed", "--work", str(self.work),
                                               "--product", "second", "--case", "cycle"]), \
             mock.patch.object(qualification, "run_resumed_case") as run_case:
            self.assertEqual(qualification.main(), 0)
        run_case.assert_called_once_with(self.work, "second", "cycle")

    def test_run_case_refuses_a_completed_checkpoint_without_overwriting_it(self):
        case_log = self.work / "qualification-cases/installed/cycle.log"
        case_record = self.work / "qualification-cases/installed/cycle.json"
        log_bytes, record_bytes = case_log.read_bytes(), case_record.read_bytes()

        with mock.patch.object(qualification.subprocess, "run") as run:
            with self.assertRaisesRegex(qualification.QualificationError, "case is already complete"):
                qualification.run_case(self.work, "installed", "cycle")

        run.assert_not_called()
        self.assertEqual(case_log.read_bytes(), log_bytes)
        self.assertEqual(case_record.read_bytes(), record_bytes)

    def test_run_resumed_case_executes_only_the_selected_missing_case(self):
        destination = self.work / "qualification-cases/installed"
        for product in qualification.PRODUCTS:
            for path in (self.work / "qualification-cases" / product).iterdir():
                path.unlink()
        leaf = self.work / "leaf-artifacts/selected-cycle"
        leaf.mkdir(parents=True)
        (leaf / "consumer").write_bytes(b"selected leaf output")

        def execute(command, **arguments):
            arguments["stdout"].write(f"case passed; evidence: {leaf}\n".encode())
            return subprocess.CompletedProcess(command, 0)

        with mock.patch.object(qualification, "require_live_oracle"), \
             mock.patch.object(qualification, "subprocess") as subprocess_module, \
             mock.patch.object(qualification, "leaf_evidence_directories", return_value={leaf}):
            subprocess_module.run.side_effect = execute
            qualification.run_resumed_case(self.work, "installed", "cycle")

        subprocess_module.run.assert_called_once()
        command, options = subprocess_module.run.call_args
        self.assertEqual(command[0], qualification.case_command(self.work, "installed", "cycle"))
        self.assertEqual(options["cwd"], self.root)
        self.assertTrue((destination / "cycle.json").is_file())
        self.assertTrue((destination / "cycle.log").is_file())
        self.assertEqual({path.name for path in destination.iterdir()}, {"cycle.json", "cycle.log"})

    def test_finish_refuses_partial_case_matrix_without_writing_a_receipt(self):
        case_log = self.work / "qualification-cases/installed/cycle.log"
        case_record = self.work / "qualification-cases/installed/cycle.json"
        case_log.unlink()
        case_record.unlink()

        with self.assertRaisesRegex(qualification.QualificationError, "dynamic product qualification is missing cases"):
            qualification.finish(self.work)

        self.assertFalse((self.work / "qualification.json").exists())
        self.assertFalse(case_record.exists())

    def test_finish_hashes_each_leaf_artifact_once_and_writes_the_receipt(self):
        artifact = self.work / "leaf-artifacts/installed-cycle/consumer"
        hashed = self.root / "hashed-paths"
        original_digest = qualification.digest

        def counting_digest(path, hardlinks=None, metadata=None):
            with hashed.open("a") as paths:
                paths.write(f"{path}\n")
            return original_digest(path, hardlinks, metadata)

        with mock.patch.object(qualification, "digest", side_effect=counting_digest), \
             contextlib.redirect_stdout(io.StringIO()):
            receipt = qualification.finish(self.work)

        self.assertEqual(hashed.read_text().splitlines().count(str(artifact)), 1)
        self.assertEqual(json.loads((self.work / "qualification.json").read_text()), receipt)

    def test_finish_rejects_a_narrowed_mode_before_widening_permissions(self):
        artifact = self.work / "leaf-artifacts/installed-cycle/consumer"
        artifact.chmod(0o600)

        with self.assertRaisesRegex(qualification.QualificationError, "leaf artifact evidence changed"):
            qualification.finish(self.work)

        self.assertEqual(stat.S_IMODE(artifact.stat().st_mode), 0o600)
        self.assertFalse((self.work / "qualification.json").exists())

    def test_finish_rejects_changed_leaf_contents(self):
        (self.work / "leaf-artifacts/installed-cycle/consumer").write_bytes(b"replacement fixture")

        with self.assertRaisesRegex(qualification.QualificationError, "leaf artifact evidence changed"):
            qualification.finish(self.work)

        self.assertFalse((self.work / "qualification.json").exists())

    def publish(self, path):
        with mock.patch.object(sys, "argv", ["owned_dynamic_qualification.py", "publish", "--receipt", str(path)]), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return qualification.main()

    def test_reviewed_pointer_republishes_atomically_after_source_changes(self):
        first = self.put("qualification.json", qualification.collect(self.work))
        self.assertEqual(self.publish(first), 0)
        old_receipt_bytes = first.read_bytes()
        old_case = self.work / "qualification-cases/installed/cycle.json"
        old_case_bytes = old_case.read_bytes()
        second_work = self.root / ".work/fresh-product"
        shutil.copytree(self.work, second_work)
        (second_work / "qualification.json").unlink()
        new_source = "f" * 64
        for path in second_work.rglob("*.log"):
            path.write_text(path.read_text().replace(str(self.work), str(second_work)))
        for path in second_work.glob("qualification-cases/*/*.json"):
            record = json.loads(path.read_text().replace(str(self.work.relative_to(self.root)), str(second_work.relative_to(self.root))))
            record["source_sha256"] = new_source
            log = self.root / record["log"]
            record["log_sha256"] = qualification.digest(log)
            record["artifacts"] = qualification.artifact_snapshot(log, str(self.root))
            path.write_text(json.dumps(record))
        prepare = second_work / "qualification-prepare.json"
        record = qualification.read(prepare)
        record["source_sha256"] = new_source
        record["log"] = qualification.relative(second_work / "qualification-prepare.log")
        prepare.write_text(json.dumps(record))
        for path in second_work.glob("*.crabc-link.json"):
            path.write_text(path.read_text().replace(str(self.work), str(second_work)))
        with mock.patch.object(qualification.source_seal, "product_source_digest", return_value=new_source), \
             mock.patch.object(qualification.source_seal, "revision", return_value="next-clean-revision"):
            second = second_work / "qualification.json"
            qualification.write_new(second, qualification.collect(second_work))
            self.assertEqual(self.publish(second), 0)
            self.assertEqual(qualification.load_publication()["work"], qualification.relative(second_work))
            self.assertEqual(stat.S_IMODE(qualification.PUBLICATION.stat().st_mode), 0o644)
        self.assertEqual(first.read_bytes(), old_receipt_bytes)
        self.assertEqual(old_case.read_bytes(), old_case_bytes)
        self.assertFalse(list(qualification.PUBLICATION.parent.glob(".publication-*.json")))

    def test_source_change_during_republication_preserves_old_pointer_and_receipts(self):
        path = self.put("qualification.json", qualification.collect(self.work))
        self.assertEqual(self.publish(path), 0)
        pointer_bytes = qualification.PUBLICATION.read_bytes()
        receipt_bytes = path.read_bytes()
        digest = {"current": self.source}
        validate = qualification.validate_receipt

        def validate_then_change_source(receipt_path):
            receipt = validate(receipt_path)
            digest["current"] = "f" * 64
            return receipt

        with mock.patch.object(qualification.source_seal, "product_source_digest",
                               side_effect=lambda _root: digest["current"]), \
                mock.patch.object(qualification, "validate_receipt", side_effect=validate_then_change_source):
            self.assertEqual(self.publish(path), 1)
        self.assertEqual(qualification.PUBLICATION.read_bytes(), pointer_bytes)
        self.assertEqual(path.read_bytes(), receipt_bytes)
        self.assertFalse(list(qualification.PUBLICATION.parent.glob(".publication-*.json")))

    def test_dirty_source_makes_existing_publication_unqualified(self):
        path = self.put("qualification.json", qualification.collect(self.work))
        self.assertEqual(self.publish(path), 0)
        with mock.patch.object(qualification.source_seal, "require_clean",
                               side_effect=qualification.source_seal.SourceSealError("dirty source")):
            self.assertIsNone(qualification.load_publication())

    def test_leaf_permissions_change_only_after_execution_and_symlink_targets_stay_private(self):
        leaf = self.work / "private-leaf"
        leaf.mkdir(mode=0o700)
        leaf.chmod(0o700)
        nested = leaf / "nested"
        nested.mkdir(mode=0o700)
        nested.chmod(0o700)
        retained = nested / "observation"
        retained.write_bytes(b"retained observation")
        retained.chmod(0o600)
        executable = leaf / "consumer"
        executable.write_bytes(b"owned executable")
        executable.chmod(0o711)
        outside = self.root / "unrelated-private"
        outside.mkdir(mode=0o700)
        outside.chmod(0o700)
        outside_file = outside / "secret"
        outside_file.write_bytes(b"unrelated")
        outside_file.chmod(0o600)
        (leaf / "outside-file").symlink_to(outside_file)
        (leaf / "outside-directory").symlink_to(outside, target_is_directory=True)
        for suffix in (".log", ".json"):
            (self.work / "qualification-cases/installed/cycle").with_suffix(suffix).unlink()

        def execute(command, **arguments):
            self.assertEqual(stat.S_IMODE(leaf.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(retained.stat().st_mode), 0o600)
            arguments["stdout"].write(f"leaf passed; evidence: {leaf}\n".encode())
            return subprocess.CompletedProcess(command, 0)

        with mock.patch.object(qualification.subprocess, "run", side_effect=execute), \
             mock.patch.object(qualification, "require_live_oracle"):
            qualification.run_case(self.work, "installed", "cycle")
        self.assertEqual(stat.S_IMODE(leaf.stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(nested.stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(retained.stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(executable.stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(outside.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(outside_file.stat().st_mode), 0o600)
        record = qualification.read(self.work / "qualification-cases/installed/cycle.json")
        qualification.validate_case(record, "installed", "cycle", self.source, self.manifest)
        self.assertNotIn("outside-directory/secret", record["artifacts"][qualification.relative(leaf)])

    def run_pruning_leaf(self, case, leaf, *, status=0, product="installed"):
        for suffix in (".log", ".json"):
            (self.work / "qualification-cases" / product / (case + suffix)).unlink(missing_ok=True)

        def execute(command, **arguments):
            arguments["stdout"].write(f"leaf passed; evidence: {leaf}\n".encode())
            return subprocess.CompletedProcess(command, status)

        with mock.patch.object(qualification.subprocess, "run", side_effect=execute), \
             mock.patch.object(qualification, "require_live_oracle"):
            qualification.run_case(self.work, product, case)

    def pruning_leaf(self, name="pruning-leaf"):
        leaf = self.work / "leaf-artifacts" / name
        self.put(f"leaf-artifacts/{name}/consumer", b"retained consumer")
        self.put(f"leaf-artifacts/{name}/scenario.stdout", b"observed output")
        for mode in ("dynamic-pie", "dynamic-non-pie"):
            self.put(f"leaf-artifacts/{name}/{mode}-root/usr/lib/libc.so", b"copied product runtime " + mode.encode())
            self.put(f"leaf-artifacts/{name}/{mode}-root/consumer", b"copied consumer")
        self.put(f"leaf-artifacts/{name}/kept/nested-root/note", b"only top-level roots are execution copies")
        (leaf / "dynamic-pie-root/lib").mkdir()
        (leaf / "dynamic-pie-root/lib/ld.so").symlink_to("../usr/lib/libc.so")
        return leaf

    def test_passing_case_prunes_execution_roots_and_keeps_their_digest_record(self):
        leaf = self.pruning_leaf()
        self.run_pruning_leaf("cycle", leaf)

        self.assertFalse((leaf / "dynamic-pie-root").exists())
        self.assertFalse((leaf / "dynamic-non-pie-root").exists())
        self.assertEqual((leaf / "consumer").read_bytes(), b"retained consumer")
        self.assertTrue((leaf / "kept/nested-root/note").is_file())
        record = qualification.read(self.work / "qualification-cases/installed/cycle.json")
        key = qualification.relative(leaf)
        self.assertEqual(set(record["pruned"][key]), {"dynamic-pie-root", "dynamic-non-pie-root"})
        self.assertTrue(all(len(value) == 64 for value in record["pruned"][key].values()))
        self.assertFalse(any(name.startswith(("dynamic-pie-root", "dynamic-non-pie-root"))
                             for name in record["artifacts"][key]))
        self.assertIn("kept/nested-root/note", record["artifacts"][key])
        qualification.validate_case(record, "installed", "cycle", self.source, self.manifest)
        qualification.validate_case(record, "installed", "cycle", self.source, self.manifest, contents=False)

    def test_pruned_case_still_rejects_changed_unrecorded_or_restored_evidence(self):
        leaf = self.pruning_leaf()
        self.run_pruning_leaf("cycle", leaf)
        record_path = self.work / "qualification-cases/installed/cycle.json"
        record = qualification.read(record_path)

        def rejected(message):
            with self.assertRaisesRegex(qualification.QualificationError, message):
                qualification.validate_case(record, "installed", "cycle", self.source, self.manifest)

        (leaf / "consumer").write_bytes(b"replacement consumer")
        rejected("leaf artifact evidence changed")
        (leaf / "consumer").write_bytes(b"retained consumer")
        qualification.validate_case(record, "installed", "cycle", self.source, self.manifest)

        self.put("leaf-artifacts/pruning-leaf/extra-root/file", b"unrecorded root")
        rejected("leaf artifact evidence changed")
        shutil.rmtree(leaf / "extra-root")

        restored = leaf / "dynamic-pie-root"
        restored.mkdir()
        rejected("pruned execution root")
        restored.rmdir()

        record = qualification.read(record_path)
        record["pruned"][qualification.relative(leaf)]["dynamic-pie-root"] = "short"
        rejected("pruned execution root")

    def test_changed_pruned_digest_makes_the_case_receipt_stale(self):
        leaf = self.pruning_leaf()
        self.run_pruning_leaf("cycle", leaf)
        record_path = self.work / "qualification-cases/installed/cycle.json"
        before = qualification.collect(self.work)
        record = qualification.read(record_path)
        key = qualification.relative(leaf)
        record["pruned"][key]["dynamic-pie-root"] = "0" * 64
        record_path.write_text(json.dumps(record, sort_keys=True))
        after = qualification.collect(self.work)
        self.assertNotEqual(before["cases"], after["cases"])

    def test_failed_or_unvalidated_case_keeps_every_execution_root(self):
        leaf = self.pruning_leaf("failed-leaf")
        with self.assertRaisesRegex(qualification.QualificationError, "coverage case failed: installed/cycle"):
            self.run_pruning_leaf("cycle", leaf, status=1)
        self.assertTrue((leaf / "dynamic-pie-root/usr/lib/libc.so").is_file())
        self.assertTrue((leaf / "dynamic-non-pie-root/consumer").is_file())
        self.assertFalse((self.work / "qualification-cases/installed/cycle.json").exists())

        leaf = self.pruning_leaf("unvalidated-leaf")
        with mock.patch.object(qualification, "_product_identity", side_effect=[self.manifest, "f" * 64]):
            with self.assertRaisesRegex(qualification.QualificationError, "changed during coverage case"):
                self.run_pruning_leaf("cli", leaf)
        self.assertTrue((leaf / "dynamic-pie-root/usr/lib/libc.so").is_file())
        self.assertFalse((self.work / "qualification-cases/installed/cli.json").exists())

    def test_interrupted_prune_keeps_the_case_incomplete(self):
        leaf = self.pruning_leaf()
        with mock.patch.object(qualification.shutil, "rmtree", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.run_pruning_leaf("cycle", leaf)
        self.assertFalse((self.work / "qualification-cases/installed/cycle.json").exists())

    def test_namespace_and_native_corpus_cases_keep_their_roots_for_their_readers(self):
        for case in ("loader-synthetic", "package-corpus"):
            with self.subTest(case=case):
                leaf = self.pruning_leaf(f"{case}-leaf")
                self.run_pruning_leaf(case, leaf)
                self.assertTrue((leaf / "dynamic-pie-root/usr/lib/libc.so").is_file())
                record = qualification.read(self.work / f"qualification-cases/installed/{case}.json")
                self.assertNotIn("pruned", record)

    def test_receipt_written_before_pruning_support_still_validates(self):
        record = qualification.read(self.work / "qualification-cases/installed/cycle.json")
        self.assertNotIn("pruned", record)
        qualification.validate_case(record, "installed", "cycle", self.source, self.manifest)

    def test_failed_leaf_reports_its_failure_even_when_its_diagnostic_reads_like_evidence(self):
        """A leaf's "<label> evidence: <reason>" diagnostic is not a retained root.

        The fork leaf fails with "dynamic-fork evidence: <reason>". Evidence
        discovery must not reject that line as an escaped root: the
        qualification has to name the failed case and its log rather than
        report "leaf evidence escapes its source mount".
        """

        leaf = self.work / "leaf-artifacts/installed-fork"
        leaf.chmod(0o700)
        for suffix in (".log", ".json"):
            (self.work / "qualification-cases/installed/fork").with_suffix(suffix).unlink()

        def execute(command, **arguments):
            arguments["stdout"].write(f"dynamic fork evidence: {leaf}\n".encode())
            arguments["stdout"].write(b"dynamic-fork evidence: dynamic product manifest identity drifted\n")
            return subprocess.CompletedProcess(command, 1)

        with mock.patch.object(qualification.subprocess, "run", side_effect=execute), \
             mock.patch.object(qualification, "require_live_oracle"):
            with self.assertRaisesRegex(qualification.QualificationError, "coverage case failed: installed/fork"):
                qualification.run_case(self.work, "installed", "fork")
        # The leaf's real retained root is still made reviewable.
        self.assertEqual(stat.S_IMODE(leaf.stat().st_mode), 0o755)
        self.assertFalse((self.work / "qualification-cases/installed/fork.json").exists())

    def test_unix_mechanisms_retains_directory_and_receipt_named_by_runner(self):
        leaf = self.work / "leaf-artifacts/installed-unix-mechanisms"
        receipt = self.put("leaf-artifacts/installed-unix-mechanisms/receipt.json", {"schema": 1})
        for suffix in (".log", ".json"):
            (self.work / "qualification-cases/installed/unix-mechanisms").with_suffix(suffix).unlink()

        def execute(command, **arguments):
            self.assertEqual(command, qualification.case_command(self.work, "installed", "unix-mechanisms"))
            arguments["stdout"].write(f"owned unix mechanisms evidence: {leaf}\n".encode())
            arguments["stdout"].write(f"owned unix mechanisms: PASS; evidence: {receipt}\n".encode())
            return subprocess.CompletedProcess(command, 0)

        with mock.patch.object(qualification.subprocess, "run", side_effect=execute), \
             mock.patch.object(qualification, "require_live_oracle"):
            qualification.run_case(self.work, "installed", "unix-mechanisms")

        record = qualification.read(self.work / "qualification-cases/installed/unix-mechanisms.json")
        qualification.validate_case(record, "installed", "unix-mechanisms", self.source, self.manifest)
        self.assertIn("receipt.json", record["artifacts"][qualification.relative(leaf)])

    def test_successful_corpus_exit_cannot_publish_a_rejected_native_report(self):
        case = "package-corpus"
        record = self.work / "qualification-cases/installed" / (case + ".json")
        log = record.with_suffix(".log")
        record.unlink()
        log.unlink()
        leaf = self.work / "leaf-artifacts/installed-package-corpus"

        def execute(command, **arguments):
            self.assertEqual(command, qualification.case_command(self.work, "installed", case))
            arguments["stdout"].write(f"evidence: {leaf}\n".encode())
            return subprocess.CompletedProcess(command, 0)

        with mock.patch.object(qualification.subprocess, "run", side_effect=execute), \
             mock.patch.object(qualification, "require_live_oracle"), \
             mock.patch.object(qualification, "validate_loader_corpus_case",
                 side_effect=qualification.QualificationError("partial corpus receipt")) as validate:
            with self.assertRaisesRegex(qualification.QualificationError, "partial corpus"):
                qualification.run_case(self.work, "installed", case)
            validate.assert_called_once_with(self.work, "installed", case, log, str(self.root), self.manifest,
                                             digests=mock.ANY)
        self.assertFalse(record.exists())
        self.assertTrue(log.is_file())

    def test_retained_corpus_report_is_rechecked_during_collection(self):
        record = qualification.read(self.work / "qualification-cases/installed/package-corpus.json")
        with mock.patch.object(qualification, "validate_loader_corpus_case",
                side_effect=qualification.QualificationError("changed corpus report")) as validate:
            with self.assertRaisesRegex(qualification.QualificationError, "changed corpus"):
                qualification.validate_case(record, "installed", "package-corpus", self.source, self.manifest)
            validate.assert_called_once()

    def test_retention_policy_refuses_a_discovered_root_outside_checkout_work(self):
        outside = self.root / "unrelated"
        outside.mkdir()
        outside.chmod(0o700)
        log = self.put("outside-evidence.log", f"evidence: {outside}\n".encode())
        with self.assertRaisesRegex(qualification.QualificationError, "physical checkout .work"):
            for directory in qualification.leaf_evidence_directories(log, str(self.root)):
                qualification.make_retained_evidence_readable(directory)
        self.assertEqual(stat.S_IMODE(outside.stat().st_mode), 0o700)

    def test_prepare_makes_only_the_work_directory_traversable_before_running_judges(self):
        self.work.chmod(0o700)
        untouched = self.work / "runtime-private"
        untouched.mkdir(mode=0o700)
        untouched.chmod(0o700)
        oracle = qualification.read(self.work / "qualification-prepare.json")["oracle"]
        for name in ("qualification-prepare.json", "qualification-prepare.log"):
            (self.work / name).unlink()
        with mock.patch.object(qualification, "capture_oracle", return_value=oracle), \
             mock.patch.object(qualification, "require_live_oracle"), \
             mock.patch.object(qualification.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)):
            qualification.prepare(self.work)
        self.assertEqual(stat.S_IMODE(self.work.stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(untouched.stat().st_mode), 0o700)

    def test_missing_second_product_cancellation_cannot_be_inferred_from_other_products(self):
        (self.work / "qualification-cases/second/io-cancellation.json").unlink()
        with self.assertRaisesRegex(qualification.QualificationError, "coverage cases"):
            qualification.collect(self.work)

    def test_each_product_requires_runtime_regressions(self):
        for product in qualification.PRODUCTS:
            for case in ("mimalloc-startup-errno", "stdio-allocator-interposition", "c-allocation-interposition", "pthread-cpuclock", "signal-handler-fork", "wide-calendar", "regex", "monetary", "fmtmsg", "underscore-fork", "utmpx", "account-files", "locale", "wordexp", "stdio", "aio", "numeric-calendar", "rand"):
                with self.subTest(product=product, case=case):
                    path = self.work / "qualification-cases" / product / (case + ".json")
                    self.assertTrue(path.is_file(), "required regression has no product receipt")
                    original = path.read_bytes()
                    path.unlink()
                    try:
                        with self.assertRaisesRegex(qualification.QualificationError, "coverage cases"):
                            qualification.collect(self.work)
                    finally:
                        path.write_bytes(original)

    def test_coverage_rejects_stale_source_wrong_product_and_missing_mode(self):
        path = self.work / "qualification-cases/installed/dlopen-non-pie.json"
        original = qualification.read(path)
        for key, value in (("source_sha256", "0" * 64), ("product", "extracted"), ("entry_mode", "--dynamic-pie"), ("exit_status", 1)):
            with self.subTest(field=key):
                changed = {**original, key: value}
                path.write_text(json.dumps(changed))
                with self.assertRaisesRegex(qualification.QualificationError, "mismatched coverage"):
                    qualification.collect(self.work)
        path.write_text(json.dumps(original))

    def test_changed_case_log_and_base_executable_are_rejected(self):
        log = self.work / "qualification-cases/installed/cli.log"
        original_log = log.read_bytes()
        log.write_bytes(b"later unrelated success")
        with self.assertRaisesRegex(qualification.QualificationError, "log hash mismatch"):
            qualification.collect(self.work)
        log.write_bytes(original_log)
        (self.work / "installed-consumer").write_bytes(b"other ELF")
        with self.assertRaisesRegex(qualification.QualificationError, "executable receipt hash"):
            qualification.collect(self.work)

    def test_actual_leaf_elf_and_driver_evidence_cannot_change_after_case(self):
        (self.work / "leaf-artifacts/extracted-elf-scope-alias/consumer").write_bytes(b"replacement fixture")
        with self.assertRaisesRegex(qualification.QualificationError, "leaf artifact evidence changed"):
            qualification.collect(self.work)

    def test_base_receipt_cannot_claim_another_output_or_an_ambient_runtime_roster(self):
        path = self.work / "installed-consumer.crabc-link.json"
        original = qualification.read(path)
        for key, value in (("output_path", str(self.work / "other-consumer")),
                           ("owned_runtime_inputs", ["/ambient/libc.so"]),
                           ("runtime_imports", ["undeclared_import"])):
            path.write_text(json.dumps({**original, key: value}))
            with self.assertRaisesRegex(qualification.QualificationError, "base driver"):
                qualification.collect(self.work)

    def test_resealed_base_receipt_cannot_claim_another_application_dso(self):
        receipt = qualification.collect(self.work)
        path = self.work / "installed-consumer.crabc-link.json"
        original = qualification.read(path)
        path.write_text(json.dumps({**original, "application_dsos": {"libinstalled.so": "0" * 64}}))
        receipt["base_evidence"][qualification.relative(path)] = qualification.digest(path)
        qualification_path = self.put("qualification.json", receipt)
        with self.assertRaisesRegex(qualification.QualificationError, "application DSO.*identity"):
            qualification.validate_receipt(qualification_path)

    def test_base_evidence_accepts_a_closed_schema_two_default_receipt(self):
        path = self.work / "installed-consumer.crabc-link.json"
        original = qualification.read(path)
        path.write_text(json.dumps({
            **original, "schema": 2, "application_search_kind": "runpath",
            "application_rpath": None, "application_hash_style": "sysv",
        }))
        result = qualification.base_evidence(
            self.work, {product: self.manifest for product in qualification.PRODUCTS}
        )
        self.assertIn(qualification.relative(path), result)

    def test_base_evidence_rejects_invalid_schema_two_search_and_shape(self):
        path = self.work / "installed-consumer.crabc-link.json"
        original = qualification.read(path)
        valid = {
            **original, "schema": 2, "application_search_kind": "runpath",
            "application_rpath": None, "application_hash_style": "sysv",
        }
        invalid_search = {
            **valid, "application_search_kind": "rpath", "application_runpath": None,
            "application_rpath": "/usr/lib",
        }
        invalid_shape = {**valid, "application_rpath": "/extra"}
        for changed in (invalid_search, invalid_shape):
            with self.subTest(changed=changed):
                path.write_text(json.dumps(changed))
                with self.assertRaisesRegex(qualification.QualificationError, "search|RPATH|RUNPATH"):
                    qualification.base_evidence(
                        self.work, {product: self.manifest for product in qualification.PRODUCTS}
                    )

    def test_base_evidence_requires_each_replayed_pre_execution_elf_inspection(self):
        manifests = {product: self.manifest for product in qualification.PRODUCTS}
        path = self.work / "non-pie-second.crabc-elf.json"
        original = qualification.read(path)
        result = qualification.base_evidence(self.work, manifests)
        self.assertIn(qualification.relative(path), result)
        self.assertIn(qualification.relative(self.work / "non-pie-second.crabc-link.map"), result)
        for key, value in (("interpreter", "/lib/ld-musl-x86_64.so.1"), ("elf_type", "ET_DYN"),
                           ("needed", ["libinstalled.so", "libc.so"]), ("needed", ["libc.so"])):
            with self.subTest(key=key, value=value):
                path.write_text(json.dumps({"facts": {**original["facts"], key: value}}))
                with self.assertRaisesRegex(qualification.QualificationError, "declared product shape"):
                    qualification.base_evidence(self.work, manifests)
        path.unlink()
        with self.assertRaisesRegex(qualification.QualificationError, "missing"):
            qualification.base_evidence(self.work, manifests)
        # Without the fixture stand-in, the placeholder bytes cannot replay.
        path.write_text(json.dumps(original))
        with mock.patch.object(qualification.elf_inspection, "validate_record", REAL_VALIDATE_ELF_INSPECTION):
            with self.assertRaisesRegex(qualification.QualificationError, "base ELF inspection"):
                qualification.base_evidence(self.work, manifests)

    def test_base_evidence_rejects_missing_or_hybrid_legacy_receipts(self):
        path = self.work / "installed-consumer.crabc-link.json"
        original = qualification.read(path)
        missing = {key: value for key, value in original.items() if key != "link_trace"}
        hybrid = {**original, "application_hash_style": "sysv"}
        for changed in (missing, hybrid, {**original, "schema": True}):
            with self.subTest(changed=changed):
                path.write_text(json.dumps(changed))
                with self.assertRaisesRegex(qualification.QualificationError, "schema|fields"):
                    qualification.base_evidence(
                        self.work, {product: self.manifest for product in qualification.PRODUCTS}
                    )

    def test_missing_oracle_identity_and_stale_pins_are_rejected(self):
        path = self.work / "qualification-prepare.json"
        original = qualification.read(path)
        for mutate in (lambda value: value.pop("oracle"), lambda value: value["oracle"].__setitem__("pins_sha256", "0" * 64)):
            changed = copy.deepcopy(original)
            mutate(changed)
            path.write_text(json.dumps(changed))
            with self.assertRaises(qualification.QualificationError):
                qualification.collect(self.work)

    def test_oracle_identity_cannot_be_an_arbitrary_well_formed_digest(self):
        path = self.work / "qualification-prepare.json"
        record = qualification.read(path)
        record["oracle"]["runtime_sha256"] = "0" * 64
        path.write_text(json.dumps(record))
        with self.assertRaisesRegex(qualification.QualificationError, "oracle"):
            qualification.collect(self.work)

    def test_live_oracle_change_and_wrapper_source_mismatch_are_rejected(self):
        oracle = qualification.read(self.work / "qualification-prepare.json")["oracle"]
        live = self.root / ".work/live-oracle"
        shutil.copytree(self.work / "qualification-oracle", live)
        with mock.patch.object(qualification, "ORACLE_FILES", {name: live / name for name in oracle["files"]}):
            qualification.require_live_oracle(self.work, oracle)
            (live / "runtime").write_bytes(b"different live runtime")
            with self.assertRaisesRegex(qualification.QualificationError, "live oracle files differ"):
                qualification.require_live_oracle(self.work, oracle)
        (self.root / "docker/x86_64-musl-oracle-gcc").write_bytes(b"changed tracked wrapper")
        with self.assertRaisesRegex(qualification.QualificationError, "wrapper differs from pinned source"):
            qualification.validate_oracle(self.work, oracle)

    def test_oracle_runner_rejects_scratch_outside_checkout_before_tool_execution(self):
        environment = dict(os.environ, TMPDIR="/tmp")
        completed = subprocess.run(["bash", str(ROOT / "compat/x86_64/run_musl_oracle.sh")],
                                   env=environment, capture_output=True, text=True)
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("oracle TMPDIR must be a physical checkout .work directory", completed.stderr)

    def test_equal_archives_from_another_product_are_rejected(self):
        for name in ("runtime.tar", "second-runtime.tar"):
            with tarfile.open(self.work / name, "w") as archive:
                member = tarfile.TarInfo("unrelated")
                archive.addfile(member, io.BytesIO())
        with self.assertRaisesRegex(qualification.QualificationError, "package member count"):
            qualification.collect(self.work)

    def test_stale_contract_or_edited_receipt_cannot_validate(self):
        receipt = qualification.collect(self.work)
        path = self.put("qualification.json", receipt)
        with mock.patch.object(qualification, "contract_digests", return_value={"contracts": "0" * 64}):
            with self.assertRaisesRegex(qualification.QualificationError, "receipt is stale"):
                qualification.validate_receipt(path)
        receipt["runtime_v1_published"] = True
        path.write_text(json.dumps(receipt))
        with self.assertRaisesRegex(qualification.QualificationError, "receipt is stale"):
            qualification.validate_receipt(path)


if __name__ == "__main__":
    unittest.main()
