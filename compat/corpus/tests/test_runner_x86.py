#!/usr/bin/env python3
"""Observable contract tests for the finite native package corpus."""
from __future__ import annotations

import dataclasses
from contextlib import ExitStack
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

TEST_ENVIRONMENT = "linux-x86_64"


RUNNER_PATH = Path(__file__).resolve().parents[1] / "run_x86.py"
SPEC = importlib.util.spec_from_file_location("crabc_corpus_runner_x86", RUNNER_PATH)
assert SPEC is not None and SPEC.loader is not None
RUNNER = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = RUNNER
SPEC.loader.exec_module(RUNNER)


class NativeManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = RUNNER.load_manifest()

    def test_unobserved_runner_exit_retains_kernel_snapshot_outside_execution_tree(self) -> None:
        scratch = RUNNER.ROOT / ".work/x86_64/tmp/corpus-runner-timeout-tests"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary:
            root = Path(temporary) / "case-oracle"
            root.mkdir()
            program = root / "program"
            program.write_bytes(b"fixture")
            program.chmod(0o700)
            case = dataclasses.replace(self.manifest.cases[0], path="/program")
            lifetime = RUNNER._lifetime_module()
            process = mock.Mock(pid=os.getpid(), returncode=None)
            process.communicate.side_effect = subprocess.TimeoutExpired(["fixture"], 12)
            process.wait.side_effect = subprocess.TimeoutExpired(["fixture"], 3)
            with mock.patch.object(RUNNER.subprocess, "Popen", return_value=process), \
                 mock.patch.object(lifetime.os, "killpg"), \
                 mock.patch.object(lifetime.PrivateAdmissionDescendantBoundary, "kill_process"):
                with self.assertRaisesRegex(RUNNER.CorpusError, "could not observe its runner exit"):
                    RUNNER.execute_case(root, case)
            diagnostic = json.loads((root.parent / "case-oracle-diagnostics/runner-exit-timeout.json").read_text())
            self.assertEqual(diagnostic["pid"], os.getpid())
            self.assertRegex(diagnostic["process_state"], r"^[A-Z]")
            self.assertIn("State:", diagnostic["task_status"])
            self.assertEqual(list(root.iterdir()), [program])

    def test_timeout_pipe_drain_has_a_deadline_and_rejects_incomplete_containment(self) -> None:
        scratch = RUNNER.ROOT / ".work/x86_64/tmp/corpus-runner-timeout-tests"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary:
            root = Path(temporary) / "case-candidate"
            root.mkdir()
            program = root / "program"
            program.write_bytes(b"fixture")
            program.chmod(0o700)
            case = dataclasses.replace(self.manifest.cases[0], path="/program")
            lifetime = RUNNER._lifetime_module()
            process = mock.Mock(pid=731, returncode=-9)
            process.communicate.side_effect = (
                subprocess.TimeoutExpired(["fixture"], 12),
                subprocess.TimeoutExpired(["fixture"], 3),
            )
            with mock.patch.object(RUNNER.subprocess, "Popen", return_value=process), \
                 mock.patch.object(lifetime.os, "killpg"), \
                 mock.patch.object(lifetime.PrivateAdmissionDescendantBoundary, "kill_process"), \
                 mock.patch.object(lifetime.PrivateAdmissionDescendantBoundary, "reap_adopted_descendants") as reap:
                with self.assertRaisesRegex(RUNNER.CorpusError, "pipes remained open"):
                    RUNNER.execute_case(root, case)
            self.assertIsNotNone(process.communicate.call_args.kwargs.get("timeout"))
            self.assertEqual(reap.call_count, 2)

    def test_aarch64_input_requires_signed_index_and_pinned_digests(self) -> None:
        with mock.patch.object(RUNNER, "ARCH", "aarch64"):
            manifest = RUNNER.load_manifest(RUNNER.ROOT / "compat/corpus/manifest-aarch64.toml")
        self.assertEqual(len(manifest.cases), 34)
        self.assertEqual(len(manifest.archive_roster), 59)
        with tempfile.TemporaryDirectory(dir=RUNNER.ROOT / ".work") as temporary:
            directory = Path(temporary)
            name = next(iter(manifest.archive_roster))
            (directory / name).write_bytes(b"wrong bytes")
            subset = dataclasses.replace(manifest, archive_roster={name: manifest.archive_roster[name]})
            with self.assertRaisesRegex(RUNNER.CorpusError, "signed APK index"):
                RUNNER.input_identity(subset, directory, directory / "absent-index")
            index = directory.parent / "index"
            index.write_bytes(b"index")
            try:
                with self.assertRaisesRegex(RUNNER.CorpusError, "digest differs"):
                    RUNNER.input_identity(subset, directory, index)
            finally:
                index.unlink()

    def test_native_manifest_seals_the_unchanged_34_case_workload(self) -> None:
        with self.manifest.source_manifest.open("rb") as stream:
            source = tomllib.load(stream)
        expected = [
            {"id": case["id"], "tier": case["tier"], "package": case["package"], "path": case["path"], "argv": case["argv"],
             "stdin": case.get("stdin", ""), "setup": case.get("setup", []), "cwd": case.get("cwd", "/tmp"),
             "stateful": case.get("stateful", False), "requires_dt_relr": case.get("requires_dt_relr", False)}
            for case in source["cases"]
        ]
        actual = [
            {"id": case.id, "tier": case.tier, "package": case.package, "path": case.path, "argv": list(case.argv),
             "stdin": case.stdin.decode("utf-8"), "setup": [{"path": item.path, "contents": item.contents.decode("utf-8")} for item in case.setup],
             "cwd": case.cwd, "stateful": case.stateful, "requires_dt_relr": case.requires_dt_relr}
            for case in self.manifest.cases
        ]
        self.assertEqual(actual, expected)
        self.assertEqual(len(actual), 34)

    def test_native_archive_closure_and_version_deltas_are_finite(self) -> None:
        with self.manifest.source_manifest.open("rb") as stream:
            source_packages = tomllib.load(stream)["packages"]
        source_versions = {package["name"]: package["version"] for package in source_packages}
        changed = {name for name, version in self.manifest.direct_packages.items() if version != source_versions[name]}
        deltas = tomllib.loads(RUNNER.MANIFEST.read_text())["native_version_deltas"]
        self.assertEqual(len(self.manifest.archive_roster), 59)
        self.assertEqual(self.manifest.excluded_archives, set(RUNNER.EXCLUDED_PAYLOAD[RUNNER.ARCH]))
        self.assertEqual(set(deltas), changed)
        for name in changed:
            self.assertEqual(deltas[name], {"aarch64": source_versions[name], "x86_64": self.manifest.direct_packages[name]})

    def test_current_native_snapshot_can_record_an_additional_target_version_delta(self) -> None:
        source_versions = {
            package["name"]: package["version"]
            for package in tomllib.loads(self.manifest.source_manifest.read_text())["packages"]
        }
        package_name = next(name for name, version in sorted(self.manifest.direct_packages.items())
                            if version == source_versions[name])
        current = self.manifest.direct_packages[package_name]
        base, release = current.rsplit("-r", 1)
        updated = f"{base}-r{int(release) + 1}"
        manifest_text = RUNNER.MANIFEST.read_text()
        self.assertIn(f'{package_name} = "{current}"', manifest_text)
        manifest_text = manifest_text.replace(f'{package_name} = "{current}"', f'{package_name} = "{updated}"', 1)
        marker = "\n[archive_roster]\n"
        delta = f'\n{package_name} = {{ aarch64 = "{source_versions[package_name]}", x86_64 = "{updated}" }}\n'
        self.assertIn(marker, manifest_text)
        manifest_text = manifest_text.replace(marker, delta + marker, 1)
        scratch = RUNNER.ROOT / ".work/x86_64/tmp/corpus-manifest-tests"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary:
            path = Path(temporary) / "manifest.toml"
            path.write_text(manifest_text)
            parsed = RUNNER.load_manifest(path)
        self.assertEqual(parsed.direct_packages[package_name], updated)

    def test_any_signed_index_snapshot_is_retained_by_its_observed_digest(self) -> None:
        # Alpine regenerates the mutable v3.24 index; an earlier snapshot can
        # never be fetched again. The APK payload digests stay pinned, while
        # the index is identified by the bytes actually verified in this run.
        with tempfile.TemporaryDirectory() as temporary:
            archive_dir = Path(temporary) / "apks"
            archive_dir.mkdir()
            payload = b"exact archive bytes"
            (archive_dir / "fixture-1.apk").write_bytes(payload)
            manifest = dataclasses.replace(
                self.manifest, archive_roster={"fixture-1.apk": hashlib.sha256(payload).hexdigest()})
            index = Path(temporary) / "APKINDEX.tar.gz"
            for snapshot in (b"first regenerated index", b"second regenerated index"):
                index.write_bytes(snapshot)
                identity = RUNNER.input_identity(manifest, archive_dir, index)
                self.assertEqual(identity["index"], {"path": str(index), "sha256": hashlib.sha256(snapshot).hexdigest()})
            (archive_dir / "fixture-1.apk").write_bytes(b"substituted archive")
            with self.assertRaisesRegex(RUNNER.CorpusError, "APK archive digest differs"):
                RUNNER.input_identity(manifest, archive_dir, index)

    def test_signed_index_keeps_the_exact_archive_and_signature_boundary(self) -> None:
        self.assertEqual(len(self.manifest.archive_roster), 59)
        archive_dir = Path("/workspace/.work/owned-package-corpus/apks")
        index = Path("/workspace/.work/owned-package-corpus/index/APKINDEX.tar.gz")
        identity = {"directory": str(archive_dir), "index": {"path": str(index)}}
        success = type("Completed", (), {"returncode": 0, "stdout": b"OK\n", "stderr": b""})()
        self.observed_index_keys: list[str] = []

        def record_keys(argv, **_kwargs):
            if argv[-1] == str(index):
                self.observed_index_keys = sorted(os.listdir(argv[2]))
            return success

        keys = tempfile.TemporaryDirectory()
        self.addCleanup(keys.cleanup)
        for name in (self.manifest.index_signing_key, "alpine-devel@lists.alpinelinux.org-other.rsa.pub"):
            (Path(keys.name) / name).write_text("public key\n")
        keys_patch = mock.patch.object(RUNNER, "KEYS", Path(keys.name))
        keys_patch.start()
        self.addCleanup(keys_patch.stop)
        with mock.patch.object(RUNNER, "input_identity", return_value=identity), \
             mock.patch.object(RUNNER, "apk_metadata", return_value={"pkgname": "other", "pkgver": "1"}), \
             mock.patch.object(RUNNER.subprocess, "run", side_effect=record_keys) as verify:
            RUNNER.verify_inputs(self.manifest, archive_dir, index)
        self.assertEqual(verify.call_count, 60)
        self.assertEqual(verify.call_args_list[0].args[0][:3], [str(RUNNER.APK), "--keys-dir", str(RUNNER.KEYS)])
        index_argv = verify.call_args_list[-1].args[0]
        self.assertEqual(index_argv[:2] + index_argv[3:], [str(RUNNER.APK), "--keys-dir", "verify", str(index)])
        # The index is not digest-pinned, so its signature must come from the
        # manifest's pinned signing key alone, not any key in the image.
        self.assertEqual(self.observed_index_keys, [self.manifest.index_signing_key])

        def reject_index(argv, **_kwargs):
            return type("Completed", (), {
                "returncode": int(argv[-1] == str(index)), "stdout": b"", "stderr": b"bad signature",
            })()

        with mock.patch.object(RUNNER, "input_identity", return_value=identity), \
             mock.patch.object(RUNNER, "apk_metadata", return_value={"pkgname": "other", "pkgver": "1"}), \
             mock.patch.object(RUNNER.subprocess, "run", side_effect=reject_index):
            with self.assertRaisesRegex(RUNNER.CorpusError, "index signature verification failed"):
                RUNNER.verify_inputs(self.manifest, archive_dir, index)


class ProductIdentityTests(unittest.TestCase):
    def test_combined_product_selects_its_unchanged_dynamic_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            dynamic = root / "dynamic"
            combined = root / "combined"
            for product in (dynamic, combined):
                (product / "lib").mkdir(parents=True)
                (product / "usr/lib").mkdir(parents=True)
                (product / "share/crabc").mkdir(parents=True)
                (product / f"lib/ld-crabc-{RUNNER.ARCH}.so.1").write_bytes(b"selected loader")
                (product / "usr/lib/libc.so").write_bytes(b"selected libc")
                (product / f"lib/ld-crabc-{RUNNER.ARCH}.so.1").chmod(0o755)
                (product / "usr/lib/libc.so").chmod(0o755)
                for alias, target in RUNNER.PRODUCT_ALIAS.items():
                    (product / alias).symlink_to(target)
            selected = {
                name: RUNNER.sha256_file(dynamic / name, name)
                for name in (f"lib/ld-crabc-{RUNNER.ARCH}.so.1", "usr/lib/libc.so")
            }
            dynamic_manifest = {
                "schema": 1, "format": RUNNER.PRODUCT_FORMAT,
                "target": f"{RUNNER.ARCH}-unknown-linux-musl", "toolchain": "pinned-test",
                "hardening_profile": "compatibility", "files": selected,
                "symlinks": dict(RUNNER.PRODUCT_ALIAS),
            }
            (dynamic / "share/crabc/manifest.json").write_text(json.dumps(dynamic_manifest))
            (combined / "share/crabc/dynamic").mkdir()
            embedded = combined / "share/crabc/dynamic/manifest.json"
            embedded.write_text(json.dumps(dynamic_manifest))
            (combined / "share/crabc/static").mkdir()
            static_archive = combined / "usr/lib/libc.a"
            static_archive.write_bytes(b"selected archive")
            static_manifest = combined / "share/crabc/static/manifest.json"
            static_manifest.write_text(json.dumps({
                "schema": 1, "format": RUNNER.STATIC_PRODUCT_FORMAT,
                "target": f"{RUNNER.ARCH}-unknown-linux-musl", "toolchain": "pinned-test",
                "hardening_profile": "compatibility", "installed": {"files": {"usr/lib/libc.a": RUNNER.sha256_file(static_archive, "static archive")}},
            }))
            files = dict(selected)
            files["share/crabc/dynamic/manifest.json"] = RUNNER.sha256_file(embedded, "embedded manifest")
            files["usr/lib/libc.a"] = RUNNER.sha256_file(static_archive, "static archive")
            files["share/crabc/static/manifest.json"] = RUNNER.sha256_file(static_manifest, "static manifest")
            combined_manifest = {
                "schema": 1, "format": RUNNER.COMBINED_PRODUCT_FORMAT,
                "target": f"{RUNNER.ARCH}-unknown-linux-musl", "toolchain": "pinned-test",
                "hardening_profile": "compatibility", "modes": ["static-et-exec", "static-pie", "dynamic-pie", "dynamic-non-pie", "dynamic-shared-object"],
                "files": files, "executables": sorted(selected), "symlinks": dynamic_manifest["symlinks"],
                "products": {
                    "dynamic": {"format": RUNNER.PRODUCT_FORMAT,
                                "manifest": "share/crabc/dynamic/manifest.json",
                                "placements": {**{name: name for name in selected},
                                               "share/crabc/manifest.json": "share/crabc/dynamic/manifest.json"}},
                    "static": {"format": RUNNER.STATIC_PRODUCT_FORMAT,
                               "manifest": "share/crabc/static/manifest.json",
                               "placements": {"usr/lib/libc.a": "usr/lib/libc.a",
                                              "share/crabc/manifest.json": "share/crabc/static/manifest.json"}},
                },
            }
            combined_manifest_path = combined / "share/crabc/manifest.json"
            combined_manifest_path.write_text(json.dumps(combined_manifest))

            self.assertEqual(RUNNER.validate_product(dynamic)["files"], selected)
            self.assertEqual(RUNNER.validate_product(combined)["files"], files)

            combined_manifest["hardening_profile"] = "hardened"
            combined_manifest_path.write_text(json.dumps(combined_manifest))
            with self.assertRaisesRegex(RUNNER.CorpusError, "identity drifted"):
                RUNNER.validate_product(combined)
            combined_manifest["hardening_profile"] = "compatibility"
            combined_manifest_path.write_text(json.dumps(combined_manifest))

            combined_manifest_path.chmod(0o755)
            with self.assertRaisesRegex(RUNNER.CorpusError, "manifest mode differs"):
                RUNNER.validate_product(combined)
            combined_manifest_path.chmod(0o600)
            self.assertEqual(RUNNER.validate_product(combined)["files"], files)
            combined_manifest_path.chmod(0o644)

            embedded_bytes = embedded.read_bytes()
            embedded.write_bytes(embedded_bytes + b" ")
            with self.assertRaisesRegex(RUNNER.CorpusError, "payload differs: share/crabc/dynamic/manifest.json"):
                RUNNER.validate_product(combined)
            embedded.write_bytes(embedded_bytes)

            loader = combined / f"lib/ld-crabc-{RUNNER.ARCH}.so.1"
            loader.chmod(0o644)
            with self.assertRaisesRegex(RUNNER.CorpusError, f"mode differs: lib/ld-crabc-{RUNNER.ARCH}.so.1"):
                RUNNER.validate_product(combined)
            loader.chmod(0o755)

            alias = combined / f"lib/ld-musl-{RUNNER.ARCH}.so.1"
            alias.unlink()
            alias.symlink_to("libc.so")
            with self.assertRaisesRegex(RUNNER.CorpusError, "installed roster drifted"):
                RUNNER.validate_product(combined)
            alias.unlink()
            alias.symlink_to(f"ld-crabc-{RUNNER.ARCH}.so.1")

            combined_manifest["files"]["usr//lib/libc.so"] = combined_manifest["files"].pop("usr/lib/libc.so")
            combined_manifest_path.write_text(json.dumps(combined_manifest))
            with self.assertRaisesRegex(RUNNER.CorpusError, "unsafe payload entry"):
                RUNNER.validate_product(combined)
            combined_manifest["files"]["usr/lib/libc.so"] = combined_manifest["files"].pop("usr//lib/libc.so")

            combined_manifest["products"]["dynamic"]["placements"]["usr/lib/libc.so"] = "usr/lib/libc.a"
            combined_manifest_path.write_text(json.dumps(combined_manifest))
            with self.assertRaisesRegex(RUNNER.CorpusError, "dynamic placement differs"):
                RUNNER.validate_product(combined)
            combined_manifest["products"]["dynamic"]["placements"]["usr/lib/libc.so"] = "usr/lib/libc.so"

            extra = combined / "share/crabc/unowned.bin"
            extra.write_bytes(b"unowned payload")
            combined_manifest["files"]["share/crabc/unowned.bin"] = RUNNER.sha256_file(extra, "extra payload")
            combined_manifest_path.write_text(json.dumps(combined_manifest))
            with self.assertRaisesRegex(RUNNER.CorpusError, "not exactly the embedded products"):
                RUNNER.validate_product(combined)
            extra.unlink()
            del combined_manifest["files"]["share/crabc/unowned.bin"]

            (combined / "usr/lib/libc.so").write_bytes(b"substituted libc")
            combined_manifest_path.write_text(json.dumps(combined_manifest))
            with self.assertRaisesRegex(RUNNER.CorpusError, "payload differs: usr/lib/libc.so"):
                RUNNER.validate_product(combined)


class PrivatePayloadTests(unittest.TestCase):
    def test_concurrently_created_parent_is_admitted_and_link_is_still_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            boundary = Path(temporary).resolve() / ".work"
            boundary.mkdir()
            real_mkdir = Path.mkdir

            def racing_mkdir(path: Path, *args: object, **kwargs: object) -> None:
                if path.name == "shared":
                    real_mkdir(path, mode=0o755)
                real_mkdir(path, *args, **kwargs)

            with mock.patch.object(RUNNER, "PRIVATE_WORK_ROOT", boundary), \
                    mock.patch.object(Path, "mkdir", racing_mkdir):
                work = RUNNER.private_campaign_parent(boundary / "shared")
            self.assertTrue(work.is_dir())

            (boundary / "elsewhere").mkdir()

            def linking_mkdir(path: Path, *args: object, **kwargs: object) -> None:
                if path.name == "linked":
                    path.symlink_to(boundary / "elsewhere", target_is_directory=True)
                real_mkdir(path, *args, **kwargs)

            with mock.patch.object(RUNNER, "PRIVATE_WORK_ROOT", boundary), \
                    mock.patch.object(Path, "mkdir", linking_mkdir):
                with self.assertRaises(RUNNER.CorpusError):
                    RUNNER.private_campaign_parent(boundary / "linked")

    def test_created_evidence_parents_are_readable_without_changing_existing_private_parents(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            boundary = Path(temporary) / ".work"
            boundary.mkdir()
            private = boundary / "existing"
            private.mkdir(mode=0o700)
            private.chmod(0o700)
            with mock.patch.object(RUNNER, "PRIVATE_WORK_ROOT", boundary):
                work = RUNNER.private_campaign_parent(boundary / "new/campaign")
                RUNNER.prepare_report_destination(boundary / "reports/latest.json")
                RUNNER.private_campaign_parent(private)
            self.assertEqual(work.stat().st_mode & 0o777, 0o755)
            self.assertEqual(work.parent.stat().st_mode & 0o777, 0o755)
            self.assertEqual((boundary / "reports").stat().st_mode & 0o777, 0o755)
            self.assertEqual(private.stat().st_mode & 0o777, 0o700)

    def test_tree_sha256_accepts_precomputed_file_digests(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "nested").mkdir()
            (root / "nested" / "a").write_bytes(b"first")
            (root / "b").write_bytes(b"second")
            (root / "link").symlink_to("nested/a")
            expected = RUNNER.tree_sha256(root, "fixture")
            digests = {"nested/a": RUNNER.sha256_file(root / "nested/a", "fixture")}
            self.assertEqual(RUNNER.tree_sha256(root, "fixture", file_sha256=digests), expected)
            digests["b"] = RUNNER.sha256_file(root / "b", "fixture")
            self.assertEqual(RUNNER.tree_sha256(root, "fixture", file_sha256=digests), expected)

    def test_retained_readability_preserves_the_execution_tree_seal(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "root"
            root.mkdir(mode=0o700)
            root.chmod(0o700)
            directory = root / "private"
            directory.mkdir(mode=0o700)
            directory.chmod(0o700)
            output = directory / "output"
            output.write_bytes(b"state after application execution\n")
            output.chmod(0o600)
            before_retention = RUNNER.tree_sha256(root, "completed execution tree")

            modes = RUNNER.make_tree_readable(root)

            self.assertEqual(modes, {"private": 0o700, "private/output": 0o600})
            self.assertEqual(root.stat().st_mode & 0o777, 0o755)
            self.assertEqual(directory.stat().st_mode & 0o777, 0o755)
            self.assertEqual(output.stat().st_mode & 0o777, 0o644)
            self.assertNotEqual(RUNNER.tree_sha256(root, "readable tree"), before_retention)
            self.assertEqual(RUNNER.tree_sha256(root, "retained execution tree", retention_modes=modes), before_retention)
            output.write_bytes(b"changed retained execution bytes\n")
            self.assertNotEqual(RUNNER.tree_sha256(root, "changed tree", retention_modes=modes), before_retention)

    def test_retention_modes_cannot_hide_unrelated_permission_or_path_changes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "root"
            root.mkdir()
            data = root / "data"
            data.write_bytes(b"retained")
            data.chmod(0o644)
            (root / "alias").symlink_to("data")
            for modes in ({"../data": 0o600}, {"/data": 0o600}, {"missing": 0o600},
                          {"alias": 0o600}, {"data": 0o644}, {"data": True}, {"data": 0o700}):
                with self.subTest(modes=modes), self.assertRaises(RUNNER.CorpusError):
                    RUNNER.tree_sha256(root, "invalid retained tree", retention_modes=modes)

    def test_retention_does_not_follow_private_tree_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            outside = Path(temporary) / "outside"
            outside.mkdir(mode=0o700)
            secret = outside / "secret"
            secret.write_bytes(b"unrelated")
            secret.chmod(0o600)
            root = Path(temporary) / "root"
            root.mkdir(mode=0o700)
            (root / "outside").symlink_to(outside, target_is_directory=True)
            before = RUNNER.tree_sha256(root, "symlink tree")

            self.assertEqual(RUNNER.make_tree_readable(root), {})

            self.assertEqual(outside.stat().st_mode & 0o777, 0o700)
            self.assertEqual(secret.stat().st_mode & 0o777, 0o600)
            self.assertEqual(RUNNER.tree_sha256(root, "retained symlink tree", retention_modes={}), before)

    def test_archive_members_reject_traversal_before_extraction(self) -> None:
        with self.assertRaises(RUNNER.CorpusError):
            RUNNER.safe_archive_members(["../outside"])
        with self.assertRaises(RUNNER.CorpusError):
            RUNNER.safe_archive_members(["/outside"])

    def test_archive_roster_rejects_missing_and_unpinned_payloads(self) -> None:
        with self.assertRaises(RUNNER.CorpusError):
            RUNNER.require_exact_archive_roster(["one.apk"], ["one.apk", "two.apk"])
        with self.assertRaises(RUNNER.CorpusError):
            RUNNER.require_exact_archive_roster(["one.apk", "extra.apk"], ["one.apk"])

    def test_hardlink_targets_are_archive_root_relative(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "root"
            root.mkdir()
            archive = Path(temporary) / "payload.tar"
            with tarfile.open(archive, "w") as stream:
                info = tarfile.TarInfo("bin/tool")
                data = b"payload"
                info.size = len(data)
                import io
                stream.addfile(info, io.BytesIO(data))
                link = tarfile.TarInfo("usr/bin/tool")
                link.type = tarfile.LNKTYPE
                link.linkname = "bin/tool"
                stream.addfile(link)
            RUNNER.extract_archive(archive, root)
            self.assertEqual((root / "usr/bin/tool").read_bytes(), b"payload")

    def test_apk_metadata_accepts_the_signed_alpine_spacing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "fixture-1.0-r0.apk"
            with tarfile.open(archive, "w:gz") as stream:
                metadata = f"pkgname = fixture\npkgver = 1.0-r0\narch = {RUNNER.ARCH}\n".encode()
                info = tarfile.TarInfo(".PKGINFO")
                info.size = len(metadata)
                import io
                stream.addfile(info, io.BytesIO(metadata))
            self.assertEqual(RUNNER.apk_metadata(archive), {"pkgname": "fixture", "pkgver": "1.0-r0", "arch": RUNNER.ARCH})

    def test_apk_metadata_rejects_a_foreign_architecture(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "fixture-1.0-r0.apk"
            foreign_arch = "aarch64" if RUNNER.ARCH == "x86_64" else "x86_64"
            with tarfile.open(archive, "w:gz") as stream:
                metadata = f"pkgname = fixture\npkgver = 1.0-r0\narch = {foreign_arch}\n".encode()
                info = tarfile.TarInfo(".PKGINFO")
                info.size = len(metadata)
                stream.addfile(info, io.BytesIO(metadata))
            with self.assertRaisesRegex(RUNNER.CorpusError, "identity differs"):
                RUNNER.apk_metadata(archive)

    def test_apk_metadata_accepts_noarch_payloads_from_the_x86_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "fixture-1.0-r0.apk"
            with tarfile.open(archive, "w:gz") as stream:
                metadata = b"pkgname = fixture\npkgver = 1.0-r0\narch = noarch\n"
                info = tarfile.TarInfo(".PKGINFO")
                info.size = len(metadata)
                import io
                stream.addfile(info, io.BytesIO(metadata))
            self.assertEqual(RUNNER.apk_metadata(archive)["arch"], "noarch")

    def test_absolute_payload_symlink_resolves_inside_private_root(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "bin").mkdir()
            (root / "program").write_bytes(b"program")
            (root / "bin/start").symlink_to("/program")
            self.assertEqual(RUNNER.resolve_payload_path(root, "/bin/start"), root / "program")

    def test_foreign_libc_in_private_payload_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "lib").mkdir()
            (root / "usr/lib").mkdir(parents=True)
            loader = root / f"lib/ld-musl-{RUNNER.ARCH}.so.1"
            libc = root / f"lib/libc.musl-{RUNNER.ARCH}.so.1"
            loader.write_bytes(b"loader")
            libc.write_bytes(b"libc")
            (root / "usr/lib/libc.so").write_bytes(b"foreign")
            runtime = {"loader": {"sha256": RUNNER.sha256_file(loader, "loader")}, "libc": {"sha256": RUNNER.sha256_file(libc, "libc")}}
            with self.assertRaises(RUNNER.CorpusError):
                RUNNER.assert_runtime_boundary(root, runtime)

    @unittest.skipUnless(os.geteuid() == 0, "private character devices require root")
    def test_private_base_records_a_real_sealed_null_device(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "root"
            root.mkdir()
            record = RUNNER.stage_base_image_fixtures(RUNNER.load_manifest(), root)
            node = (root / "dev/null").lstat()
            self.assertTrue(__import__("stat").S_ISCHR(node.st_mode))
            self.assertEqual((node.st_mode & 0o777, os.major(node.st_rdev), os.minor(node.st_rdev)), (0o666, 1, 3))
            self.assertEqual(record["device"]["kind"], "character")
            self.assertEqual(len(RUNNER.tree_sha256(root, "private root")), 64)

    @unittest.skipUnless(os.geteuid() == 0, "private character devices require root")
    def test_each_execution_root_restages_the_private_null_device(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            payload = Path(temporary) / "application-payload"
            payload.mkdir()
            (payload / "bin").mkdir()
            (payload / "bin/program").write_bytes(b"application bytes")
            execution = Path(temporary) / "execution-root"
            RUNNER.stage_execution_root(RUNNER.load_manifest(), payload, execution)
            node = (execution / "dev/null").lstat()
            self.assertTrue(__import__("stat").S_ISCHR(node.st_mode))
            self.assertEqual((node.st_mode & 0o777, os.major(node.st_rdev), os.minor(node.st_rdev)), (0o666, 1, 3))
            self.assertFalse((payload / "dev/null").exists())


class CompletedPayloadRetentionTests(unittest.TestCase):
    def test_corpus_transaction_retains_payload_only_after_each_private_execution(self) -> None:
        scratch = RUNNER.ROOT / ".work/x86_64/tmp/corpus-retention-tests"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary:
            campaign = Path(temporary)
            execution = campaign / "execution"
            execution.mkdir()
            payload = execution / "application-payload"
            manifest = RUNNER.load_manifest()
            case = dataclasses.replace(manifest.cases[0], path="/program")
            observed = []

            def stage_payload(_manifest: object, _archives: Path, destination: Path) -> None:
                destination.mkdir()
                (destination / "program").write_bytes(b"authenticated executable")
                (destination / "program").chmod(0o755)

            def execute(root: Path, _case: object) -> object:
                self.assertFalse((root / "program").samefile(payload / "program"))
                observed.append(root)
                return RUNNER.ProcessResult(0, b"", b"")

            patches = {
                "require_native_environment": mock.Mock(),
                "private_campaign_parent": mock.Mock(return_value=campaign),
                "source_identity": mock.Mock(return_value={"source": "same"}),
                "apk_identity": mock.Mock(return_value={"tool": "same"}),
                "verify_inputs": mock.Mock(return_value={"identity": {"input": "same"}}),
                "oracle_source_identity": mock.Mock(return_value={"oracle": "same"}),
                "validate_product": mock.Mock(return_value={"product": "same"}),
                "input_identity": mock.Mock(return_value={"input": "same"}),
                "stage_application_payload": stage_payload,
                "audit_application_elf_closure": mock.Mock(return_value=[]),
                "stage_base_image_fixtures": mock.Mock(return_value={}),
                "assert_base_image_fixtures": mock.Mock(return_value={}),
                "copy_runtime": mock.Mock(return_value={}),
                "create_fixture": mock.Mock(),
                "assert_runtime_boundary": mock.Mock(),
                "executable_elf_record": mock.Mock(return_value={}),
                "execute_case": execute,
            }
            original_mkdtemp = RUNNER.tempfile.mkdtemp

            def private_directory(*args: object, **kwargs: object) -> str:
                if kwargs.get("prefix") == "owned-package-corpus-":
                    return str(execution)
                return original_mkdtemp(*args, **kwargs)

            with ExitStack() as stack:
                stack.enter_context(mock.patch.multiple(RUNNER, **patches))
                stack.enter_context(mock.patch.object(RUNNER.tempfile, "mkdtemp", side_effect=private_directory))
                report = RUNNER.run(manifest, campaign / "archives", campaign / "index",
                                    campaign / "product", campaign, (case,))
            self.assertTrue(report["passed"])
            self.assertEqual(len(observed), 2)
            for root in observed:
                self.assertTrue((root / "program").samefile(payload / "program"))
            for side in ("oracle", "candidate"):
                record = report["outcomes"][0]["roots"][side]
                self.assertEqual(record["execution_tree_before_sha256"], record["execution_tree_after_sha256"])

    def test_completed_payload_sharing_preserves_independent_active_roots(self) -> None:
        scratch = RUNNER.ROOT / ".work/x86_64/tmp/corpus-retention-tests"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary:
            payload = Path(temporary) / "payload"
            payload.mkdir()
            source = payload / "program"
            source.write_bytes(b"authenticated application")
            source.chmod(0o755)
            completed = Path(temporary) / "completed"
            active = Path(temporary) / "active"
            with mock.patch.object(RUNNER, "stage_base_image_fixtures", return_value={}), \
                 mock.patch.object(RUNNER, "assert_base_image_fixtures", return_value={}):
                RUNNER.stage_execution_root(RUNNER.load_manifest(), payload, completed)
                RUNNER.stage_execution_root(RUNNER.load_manifest(), payload, active)
            self.assertFalse(source.samefile(completed / "program"))
            self.assertFalse(source.samefile(active / "program"))
            (active / "program").write_bytes(b"private active mutation")
            seal = RUNNER.tree_sha256(completed, "completed root")
            metadata = (completed / "program").stat()
            RUNNER.retain_completed_application_payload(RUNNER.load_manifest(), payload, completed)
            self.assertTrue(source.samefile(completed / "program"))
            self.assertFalse(source.samefile(active / "program"))
            self.assertEqual((active / "program").read_bytes(), b"private active mutation")
            self.assertEqual(source.read_bytes(), b"authenticated application")
            self.assertEqual(RUNNER.tree_sha256(completed, "retained root"), seal)
            retained = (completed / "program").stat()
            self.assertEqual((retained.st_mode, retained.st_uid, retained.st_gid),
                             (metadata.st_mode, metadata.st_uid, metadata.st_gid))

    def test_retention_leaves_modified_restricted_and_fixture_linked_files_private(self) -> None:
        scratch = RUNNER.ROOT / ".work/x86_64/tmp/corpus-retention-tests"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary:
            payload = Path(temporary) / "payload"
            completed = Path(temporary) / "completed"
            payload.mkdir()
            completed.mkdir()
            for name in ("changed", "mode", "restricted", "fixture-linked"):
                (payload / name).write_bytes(b"application")
                (completed / name).write_bytes(b"application")
                (payload / name).chmod(0o644)
                (completed / name).chmod(0o644)
            (completed / "changed").write_bytes(b"stateful change")
            (completed / "mode").chmod(0o600)
            (payload / "restricted").chmod(0o600)
            (completed / "restricted").chmod(0o600)
            os.link(completed / "fixture-linked", completed / "fixture-alias")
            (completed / "runtime").write_bytes(b"private runtime")
            (payload / "alias").symlink_to("changed")
            (completed / "alias").symlink_to("changed")
            seal = RUNNER.tree_sha256(completed, "completed root")
            RUNNER.retain_completed_application_payload(RUNNER.load_manifest(), payload, completed)
            for name in ("changed", "mode", "restricted", "fixture-linked"):
                self.assertFalse((payload / name).samefile(completed / name))
            self.assertTrue((completed / "fixture-linked").samefile(completed / "fixture-alias"))
            self.assertEqual((completed / "runtime").read_bytes(), b"private runtime")
            self.assertEqual(os.readlink(completed / "alias"), "changed")
            self.assertEqual(RUNNER.tree_sha256(completed, "retained root"), seal)

    def test_retention_never_follows_private_parent_links_or_shares_runtime_and_base_fixtures(self) -> None:
        scratch = RUNNER.ROOT / ".work/x86_64/tmp/corpus-retention-tests"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary:
            payload = Path(temporary) / "payload"
            completed = Path(temporary) / "completed"
            outside = Path(temporary) / "outside"
            for root in (payload, completed, outside):
                root.mkdir()
            (payload / "branch").mkdir()
            (payload / "branch/file").write_bytes(b"same bytes")
            (outside / "file").write_bytes(b"same bytes")
            (completed / "branch").symlink_to(outside)
            protected = (RUNNER.CANONICAL_INTERPRETER, RUNNER.CANONICAL_LIBC,
                         *RUNNER.load_manifest().base_fixtures, *RUNNER.load_manifest().base_image_files)
            for name in protected:
                for root in (payload, completed):
                    path = root / name.lstrip("/")
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(b"runtime bytes")
                    path.chmod(0o755)
            seal = RUNNER.tree_sha256(completed, "completed root")
            RUNNER.retain_completed_application_payload(RUNNER.load_manifest(), payload, completed)
            self.assertFalse((payload / "branch/file").samefile(outside / "file"))
            for name in protected:
                self.assertFalse((payload / name.lstrip("/")).samefile(completed / name.lstrip("/")))
            self.assertEqual(RUNNER.tree_sha256(completed, "retained root"), seal)

    def test_failed_retention_link_preserves_completed_bytes_and_tree(self) -> None:
        scratch = RUNNER.ROOT / ".work/x86_64/tmp/corpus-retention-tests"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary:
            payload = Path(temporary) / "payload"
            completed = Path(temporary) / "completed"
            for root in (payload, completed):
                root.mkdir()
                (root / "program").write_bytes(b"authenticated executable")
                (root / "program").chmod(0o755)
            seal = RUNNER.tree_sha256(completed, "completed root")
            with mock.patch.object(RUNNER.os, "link", side_effect=OSError("link unavailable")):
                with self.assertRaisesRegex(OSError, "link unavailable"):
                    RUNNER.retain_completed_application_payload(RUNNER.load_manifest(), payload, completed)
            self.assertEqual(RUNNER.tree_sha256(completed, "retained root"), seal)
            self.assertEqual(list(completed.iterdir()), [completed / "program"])

    @unittest.skipUnless(os.geteuid() == 0, "ownership changes require root")
    def test_retention_preserves_distinct_private_file_ownership(self) -> None:
        scratch = RUNNER.ROOT / ".work/x86_64/tmp/corpus-retention-tests"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary:
            payload = Path(temporary) / "payload"
            completed = Path(temporary) / "completed"
            for root in (payload, completed):
                root.mkdir()
                (root / "program").write_bytes(b"authenticated executable")
                (root / "program").chmod(0o755)
            os.chown(completed / "program", 1, 1)
            RUNNER.retain_completed_application_payload(RUNNER.load_manifest(), payload, completed)
            self.assertFalse((payload / "program").samefile(completed / "program"))
            metadata = (completed / "program").stat()
            self.assertEqual((metadata.st_uid, metadata.st_gid), (1, 1))


class RawOutcomeTests(unittest.TestCase):
    def test_dynamic_tag_match_does_not_accept_a_longer_tag(self) -> None:
        self.assertTrue(RUNNER.has_dynamic_tag("0x24 (RELR) 0x100\n", "RELR"))
        self.assertFalse(RUNNER.has_dynamic_tag("0x24 (RELRSZ) 0x100\n", "RELR"))

    def test_identical_nonzero_outcomes_never_become_a_pass(self) -> None:
        result = RUNNER.compare_results(RUNNER.ProcessResult(1, b"", b"failure\n"), RUNNER.ProcessResult(1, b"", b"failure\n"))
        self.assertTrue(result["status_match"])
        self.assertFalse(result["passed"])

    def test_any_raw_status_difference_is_retained(self) -> None:
        result = RUNNER.compare_results(RUNNER.ProcessResult(0, b"ok\n", b""), RUNNER.ProcessResult(127, b"", b"mainelf\n"))
        self.assertFalse(result["status_match"])
        self.assertFalse(result["passed"])


class NativeInvocationBoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = RUNNER.load_manifest()
        (RUNNER.ROOT / ".work").mkdir(exist_ok=True)

    def test_run_rejects_a_campaign_parent_outside_checkout_work_before_staging(self) -> None:
        outside_work = RUNNER.ROOT / "compat/corpus/unsafe-owned-package-corpus-state"
        staged = mock.Mock(side_effect=AssertionError("outside state reached staging"))
        with mock.patch.object(RUNNER, "require_native_environment"), \
             mock.patch.object(RUNNER, "apk_identity", return_value={}), \
             mock.patch.object(RUNNER, "verify_inputs", return_value={}), \
             mock.patch.object(RUNNER, "validate_product", return_value={}), \
             mock.patch.object(RUNNER, "stage_application_payload", staged), \
             mock.patch.object(RUNNER.tempfile, "mkdtemp", return_value=str(RUNNER.ROOT / ".work/unused")):
            with self.assertRaisesRegex(RUNNER.CorpusError, "checkout .work"):
                RUNNER.run(self.manifest, Path("archives"), Path("index"), Path("product"), outside_work, ())
        staged.assert_not_called()

    def test_explicit_work_selects_a_physical_private_campaign_parent(self) -> None:
        scratch = RUNNER.ROOT / ".work/x86_64/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary:
            selected: list[Path] = []

            def record(_manifest: object, _archives: Path, _index: Path, _product: Path,
                       work: Path, _cases: object) -> dict[str, object]:
                selected.append(RUNNER.private_campaign_parent(work))
                evidence = Path(temporary) / "evidence"
                return {"passed": True, "execution_root": str(evidence),
                        "report_path": str(evidence / "report.json")}

            with mock.patch.object(RUNNER, "run", side_effect=record), \
                 mock.patch.object(RUNNER, "write_new_report", return_value=Path("retained.json")), \
                 mock.patch.object(sys, "stdout", io.StringIO()):
                self.assertEqual(RUNNER.main(["--dynamic-sysroot", "product", "--work", temporary,
                                              "--quiet"]), 0)
            self.assertEqual(selected, [Path(temporary)])

    def test_explicit_tier_does_not_append_to_the_default_all_selection(self) -> None:
        captured: list[tuple[str, ...]] = []

        def record(_manifest: object, _archives: Path, _index: Path, _product: Path, _work: Path, cases: object) -> dict[str, object]:
            captured.append(tuple(case.id for case in cases))
            root = RUNNER.ROOT / ".work/unused-run"
            return {"passed": True, "execution_root": str(root), "report_path": str(root / "report.json")}

        with mock.patch.object(RUNNER, "run", side_effect=record), \
             mock.patch.object(RUNNER, "write_new_report", return_value=Path("retained.json")), \
             mock.patch.object(sys, "stdout", io.StringIO()):
            self.assertEqual(RUNNER.main(["--dynamic-sysroot", "product", "--tier", "B", "--quiet"]), 0)
        self.assertEqual(captured, [tuple(case.id for case in self.manifest.cases if case.tier == "B")])

    def test_disjoint_tier_and_case_selection_fails_before_execution(self) -> None:
        with mock.patch.object(RUNNER, "run", return_value={"passed": True}) as run, mock.patch.object(sys, "stdout", io.StringIO()):
            self.assertEqual(
                RUNNER.main(["--dynamic-sysroot", "product", "--tier", "B", "--case", "tier-a-true", "--quiet"]),
                2,
            )
        run.assert_not_called()

    def test_report_outside_checkout_work_is_rejected_before_execution(self) -> None:
        report = RUNNER.ROOT / "compat/corpus/unsafe-owned-package-corpus-report.json"
        with mock.patch.object(RUNNER, "run", return_value={"passed": True}) as run, \
             mock.patch.object(Path, "write_text") as write, \
             mock.patch.object(sys, "stdout", io.StringIO()):
            self.assertEqual(RUNNER.main(["--dynamic-sysroot", "product", "--report", str(report), "--quiet"]), 2)
        run.assert_not_called()
        write.assert_not_called()

    def test_report_parent_symlink_is_rejected_before_execution(self) -> None:
        with tempfile.TemporaryDirectory(dir=RUNNER.ROOT / ".work") as temporary:
            parent = Path(temporary) / "report-parent"
            parent.symlink_to(RUNNER.ROOT / "compat/corpus", target_is_directory=True)
            report = parent / "report.json"
            with mock.patch.object(RUNNER, "run", return_value={"passed": True}) as run, \
                 mock.patch.object(Path, "write_text") as write, \
                 mock.patch.object(sys, "stdout", io.StringIO()):
                self.assertEqual(RUNNER.main(["--dynamic-sysroot", "product", "--report", str(report), "--quiet"]), 2)
            run.assert_not_called()
            write.assert_not_called()

    def test_existing_explicit_report_is_not_overwritten(self) -> None:
        with tempfile.TemporaryDirectory(dir=RUNNER.ROOT / ".work") as temporary:
            report = Path(temporary) / "retained.json"
            report.write_text("prior evidence\n", encoding="utf-8")
            with mock.patch.object(RUNNER, "run", return_value={"passed": True}) as run, mock.patch.object(sys, "stdout", io.StringIO()):
                self.assertEqual(RUNNER.main(["--dynamic-sysroot", "product", "--report", str(report), "--quiet"]), 2)
            run.assert_not_called()
            self.assertEqual(report.read_text(encoding="utf-8"), "prior evidence\n")

    def test_report_parent_traversal_is_rejected(self) -> None:
        with self.assertRaisesRegex(RUNNER.CorpusError, "parent traversal"):
            RUNNER.prepare_report_destination(Path(".work/owned-package-corpus/../report.json"))

    def test_default_report_is_retained_below_the_private_run_root_and_emitted(self) -> None:
        with tempfile.TemporaryDirectory(dir=RUNNER.ROOT / ".work") as temporary:
            run_root = Path(temporary) / "run"
            run_root.mkdir()
            report = run_root / "report.json"
            result = {"passed": True, "source_mount": str(RUNNER.ROOT), "execution_root": str(run_root), "report_path": str(report)}
            stderr = io.StringIO()
            with mock.patch.object(RUNNER, "run", return_value=result), \
                 mock.patch.object(sys, "stdout", io.StringIO()), \
                 mock.patch.object(sys, "stderr", stderr):
                self.assertEqual(RUNNER.main(["--dynamic-sysroot", "product", "--quiet"]), 0)
            self.assertEqual(__import__("json").loads(report.read_text(encoding="utf-8")), result)
            self.assertIn(f"owned package corpus evidence: {run_root}", stderr.getvalue())
            self.assertIn(f"owned {RUNNER.ARCH} package corpus: status: pass", stderr.getvalue())
            self.assertIn(str(report), stderr.getvalue())

    def test_fresh_explicit_report_is_created_below_checkout_work(self) -> None:
        with tempfile.TemporaryDirectory(dir=RUNNER.ROOT / ".work") as temporary:
            run_root = Path(temporary) / "run"
            run_root.mkdir()
            report = Path(temporary) / "explicit.json"
            result = {"passed": True, "execution_root": str(run_root), "report_path": str(run_root / "report.json")}
            with mock.patch.object(RUNNER, "run", return_value=result), \
                 mock.patch.object(sys, "stdout", io.StringIO()), \
                 mock.patch.object(sys, "stderr", io.StringIO()):
                self.assertEqual(
                    RUNNER.main(["--dynamic-sysroot", "product", "--report", str(report), "--quiet"]),
                    0,
                )
            self.assertEqual(__import__("json").loads(report.read_text(encoding="utf-8")), result)

    def test_explicit_report_keeps_the_canonical_receipt_in_its_evidence_root(self) -> None:
        with tempfile.TemporaryDirectory(dir=RUNNER.ROOT / ".work") as temporary:
            run_root = Path(temporary) / "run"
            run_root.mkdir()
            primary = run_root / "report.json"
            exported = Path(temporary) / "explicit.json"
            result = {"passed": True, "execution_root": str(run_root), "report_path": str(primary)}
            with mock.patch.object(RUNNER, "run", return_value=result), \
                 mock.patch.object(sys, "stdout", io.StringIO()), \
                 mock.patch.object(sys, "stderr", io.StringIO()):
                self.assertEqual(RUNNER.main([
                    "--dynamic-sysroot", "product", "--report", str(exported), "--quiet",
                ]), 0)
            self.assertEqual(primary.read_bytes(), exported.read_bytes())
            self.assertEqual(primary.stat().st_mode & 0o777, 0o644)
            self.assertEqual(exported.stat().st_mode & 0o777, 0o644)

    def test_oracle_identity_changes_when_runtime_changes_but_source_marker_does_not(self) -> None:
        with tempfile.TemporaryDirectory(dir=RUNNER.ROOT / ".work") as temporary:
            root = Path(temporary)
            (root / "lib").mkdir()
            runtime = root / "lib/libc.so"
            runtime.write_bytes(b"original musl runtime")
            (root / f"lib/ld-musl-{RUNNER.ARCH}.so.1").symlink_to("libc.so")
            marker = root / ".crabc-oracle"
            marker.write_bytes(b"same pinned source marker")
            with mock.patch.object(RUNNER, "ORACLE_ROOT", root), \
                 mock.patch.object(RUNNER, "ORACLE_SOURCE_MANIFEST", marker):
                before = RUNNER.oracle_source_identity()
                runtime.write_bytes(b"changed runtime")
                after = RUNNER.oracle_source_identity()
            self.assertNotEqual(before, after)

    def test_oracle_loader_uses_the_same_setting_for_identity_and_copy(self) -> None:
        # Test-only setting change: no alternative production interpreter is
        # admitted. A second architecture-specific filename reconstruction
        # would disagree with this authoritative setting.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            oracle = root / "oracle"
            (oracle / "lib").mkdir(parents=True)
            runtime = oracle / "lib/libc.so"
            runtime.write_bytes(b"oracle runtime")
            marker = oracle / ".crabc-oracle"
            marker.write_bytes(b"oracle source")
            interpreter = "/lib/fixture-interpreter.so.1"
            (oracle / interpreter.lstrip("/")).symlink_to("libc.so")
            destination = root / "destination"
            destination.mkdir()
            with mock.patch.object(RUNNER, "ORACLE_ROOT", oracle), \
                 mock.patch.object(RUNNER, "ORACLE_SOURCE_MANIFEST", marker), \
                 mock.patch.object(RUNNER, "CANONICAL_INTERPRETER", interpreter):
                identity = RUNNER.oracle_source_identity()
                receipt = RUNNER.copy_runtime(destination, "oracle", None)
                RUNNER.assert_runtime_boundary(destination, receipt)
            self.assertEqual(identity["loader"]["path"], str(oracle / interpreter.lstrip("/")))
            self.assertEqual(receipt["loader"]["source"], identity["loader"]["path"])
            self.assertEqual((destination / interpreter.lstrip("/")).read_bytes(), runtime.read_bytes())
            self.assertEqual(receipt["canonical_interpreter"], interpreter)

    def test_runtime_identity_and_copy_preserve_both_architecture_aliases(self) -> None:
        self.assertEqual(RUNNER.CANONICAL_INTERPRETER, RUNNER.native_arch()["musl_interpreter"])
        self.assertEqual(RUNNER.CANONICAL_LIBC, RUNNER.native_arch()["musl_libc"])
        # These are filesystem/receipt fixtures, not native execution on a
        # second architecture. Verify the actual target spellings and bytes.
        for machine, arch in (("amd64", "x86_64"), ("arm64", "aarch64")):
            with self.subTest(machine=machine), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                settings = RUNNER.native_arch(machine)
                interpreter = f"/lib/ld-musl-{arch}.so.1"
                libc_alias = f"/lib/libc.musl-{arch}.so.1"
                self.assertEqual((settings["arch"], settings["musl_interpreter"], settings["musl_libc"]),
                                 (arch, interpreter, libc_alias))
                self.assertIn(interpreter.lstrip("/"),
                              RUNNER.NativeRuntimeProfile.COMPATIBILITY.aliases_for_architecture(arch))
                oracle = root / "oracle"
                (oracle / "lib").mkdir(parents=True)
                runtime = oracle / "lib/libc.so"
                runtime.write_bytes(b"pinned musl fixture")
                marker = oracle / ".crabc-oracle"
                marker.write_bytes(b"source marker")
                loader = oracle / interpreter.lstrip("/")
                loader.symlink_to("libc.so")
                product = root / "product"
                (product / "lib").mkdir(parents=True)
                (product / "usr/lib").mkdir(parents=True)
                owned_loader = product / f"lib/ld-crabc-{arch}.so.1"
                owned_loader.write_bytes(b"owned loader fixture")
                owned_libc = product / "usr/lib/libc.so"
                owned_libc.write_bytes(b"owned libc fixture")
                with mock.patch.multiple(RUNNER, ARCH=arch, CANONICAL_INTERPRETER=settings["musl_interpreter"],
                                         CANONICAL_LIBC=settings["musl_libc"], ORACLE_ROOT=oracle,
                                         ORACLE_SOURCE_MANIFEST=marker):
                    identity = RUNNER.oracle_source_identity()
                    self.assertEqual(identity["loader"]["path"], str(loader))
                    self.assertEqual(identity["loader"]["target"], "libc.so")
                    self.assertEqual(identity["runtime"]["sha256"], hashlib.sha256(runtime.read_bytes()).hexdigest())
                    for side, source_loader, source_libc in (("oracle", runtime, runtime),
                                                              ("candidate", owned_loader, owned_libc)):
                        destination = root / side / "staged"
                        destination.mkdir(parents=True)
                        receipt = RUNNER.copy_runtime(destination, side, product if side == "candidate" else None)
                        self.assertEqual(receipt["canonical_interpreter"], interpreter)
                        self.assertEqual(receipt["canonical_libc"], libc_alias)
                        for name, source in ((interpreter, source_loader), (libc_alias, source_libc)):
                            staged = destination / name.lstrip("/")
                            self.assertFalse(staged.is_symlink())
                            self.assertEqual(staged.read_bytes(), source.read_bytes())
                            self.assertEqual(staged.stat().st_mode & 0o777, 0o755)
                        RUNNER.assert_runtime_boundary(destination, receipt)
                    # An alias pointing elsewhere must still be rejected by
                    # both identity and copy, even when the file is readable.
                    (oracle / "lib/foreign.so").write_bytes(b"foreign")
                    loader.unlink()
                    loader.symlink_to("foreign.so")
                    with self.assertRaisesRegex(RUNNER.CorpusError, "loader does not alias"):
                        RUNNER.oracle_source_identity()
                    rejected = root / "rejected"
                    rejected.mkdir()
                    with self.assertRaisesRegex(RUNNER.CorpusError, "loader alias drifted"):
                        RUNNER.copy_runtime(rejected, "oracle", None)
                    self.assertFalse((rejected / interpreter.lstrip("/")).exists())

    def test_source_identity_binds_the_actual_process_lifetime_helpers(self) -> None:
        identity = RUNNER.source_identity(self.manifest)
        self.assertEqual(identity["runner"]["path"], "compat/corpus/run_x86.py")
        self.assertEqual(identity["native_manifest"]["path"], f"compat/corpus/manifest-{RUNNER.ARCH}.toml")
        self.assertEqual(identity["workload_source"]["path"], "compat/corpus/manifest.toml")
        self.assertEqual(
            {entry["path"] for entry in identity["process_lifetime_helpers"].values()},
            {"compat/x86_64/run_qualification_manifest.py", "compat/x86_64/generate_qualification_manifest.py"},
        )

    def test_run_fails_closed_when_its_source_identity_changes(self) -> None:
        with tempfile.TemporaryDirectory(dir=RUNNER.ROOT / ".work") as temporary:
            campaign = Path(temporary) / "campaign"
            campaign.mkdir()
            execution = campaign / "owned-package-corpus-fixed"
            execution.mkdir()
            before, after = {"source": "before"}, {"source": "after"}
            inputs = {"identity": {"input": "same"}}
            case = self.manifest.cases[0]
            with mock.patch.object(RUNNER, "require_native_environment"), \
                 mock.patch.object(RUNNER, "private_campaign_parent", return_value=campaign), \
                 mock.patch.object(RUNNER, "source_identity", side_effect=(before, after)), \
                 mock.patch.object(RUNNER, "apk_identity", return_value={"tool": "same"}), \
                 mock.patch.object(RUNNER, "verify_inputs", return_value=inputs), \
                 mock.patch.object(RUNNER, "oracle_source_identity", return_value={"oracle": "same"}), \
                 mock.patch.object(RUNNER, "validate_product", return_value={"product": "same"}), \
                 mock.patch.object(RUNNER, "input_identity", return_value=inputs["identity"]), \
                 mock.patch.object(RUNNER.tempfile, "mkdtemp", return_value=str(execution)), \
                 mock.patch.object(RUNNER, "stage_application_payload"), \
                 mock.patch.object(RUNNER, "audit_application_elf_closure", return_value=[]), \
                 mock.patch.object(RUNNER, "tree_sha256", return_value="payload-seal"), \
                 mock.patch.multiple(RUNNER, stage_execution_root=lambda *args: {},
                                     retain_completed_application_payload=lambda *args: None), \
                 mock.patch.object(RUNNER, "copy_runtime", return_value={}), \
                 mock.patch.object(RUNNER, "create_fixture"), \
                 mock.patch.object(RUNNER, "assert_base_image_fixtures", return_value={}), \
                 mock.patch.object(RUNNER, "assert_runtime_boundary"), \
                 mock.patch.object(RUNNER, "executable_elf_record", return_value={}), \
                 mock.patch.object(RUNNER, "execute_case", return_value=RUNNER.ProcessResult(0, b"", b"")):
                with self.assertRaisesRegex(RUNNER.CorpusError, "source changed"):
                    RUNNER.run(self.manifest, Path("archives"), Path("index"), Path("product"), campaign, (case,))


if __name__ == "__main__":
    unittest.main()
