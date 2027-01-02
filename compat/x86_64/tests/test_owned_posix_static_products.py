"""Preparation receipts bind source, all three static products, and raw steps."""

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import product_fixture

TEST_ENVIRONMENT = "linux-x86_64"

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "compat/x86_64"))
import owned_posix_static_products as preparation
import owned_static_sysroot_package as package

spec = importlib.util.spec_from_file_location("package_fixtures", Path(__file__).with_name("test_owned_static_sysroot_package.py"))
fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixtures)


class NativeCommandTests(unittest.TestCase):
    def test_build_commands_do_not_expose_a_one_choice_allocator(self):
        work = ROOT / ".work/x86_64/command-test"
        commands = preparation.commands(ROOT, work)
        for label in ("primary", "reproduction"):
            self.assertNotIn("--allocator-backend", commands[f"{label}-build"])

    def test_build_commands_select_arm64_without_changing_x86(self):
        work = ROOT / ".work/aarch64/command-test"
        with mock.patch.object(preparation, "native_arch", return_value={"arch": "aarch64"}):
            commands = preparation.commands(ROOT, work)
        for label in ("primary", "reproduction"):
            self.assertEqual(commands[f"{label}-build"][-2:], ["--architecture", "aarch64"])
        with mock.patch.object(preparation, "native_arch", return_value={"arch": "x86_64"}):
            commands = preparation.commands(ROOT, work)
        self.assertNotIn("--architecture", commands["primary-build"])


class StaticPreparationTests(unittest.TestCase):
    def setUp(self):
        scratch = ROOT / ".work/x86_64/test-posix-static-products"
        scratch.mkdir(parents=True, exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.work = self.root / ".work/run"
        self.work.mkdir(parents=True)
        (self.root / ".gitignore").write_text(".work/\n")
        (self.root / "source").write_text("committed source\n")
        (self.root / "compat").mkdir()
        (self.root / "compat/upstreams.toml").write_text("oracle = 'musl 1.2.6'\n")
        (self.root / "rust-toolchain.toml").write_text("channel = 'pinned'\n")
        product_fixture.seed_product_inputs(self.root)
        self.git("init", "-q")
        self.git("add", ".")
        self.git("-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "-c", "core.hooksPath=/dev/null", "commit", "-qm", "fixture")
        products = self.work / "products"
        products.mkdir()
        primary = products / "primary"
        fixtures.OwnedStaticSysrootPackageTests().populate_tree(primary)
        manifest_path = primary / package.MANIFEST_RELATIVE_PATH
        manifest = json.loads(manifest_path.read_text())
        import owned_posix_product_evidence as evidence
        product_fixture.write_compatibility_provenance(primary, dynamic=False)
        archive = primary / "usr/lib/libc.a"
        archive.write_bytes(product_fixture.bitmap_archive())
        archive_hash = hashlib.sha256(archive.read_bytes()).hexdigest()
        (primary / "share/crabc/libc-static.provenance.json").write_text(json.dumps({
            "archive": {"name": "libc.a", "sha256": archive_hash},
            "allocator_backend": {"implementation": "Crabc Rust bitmap allocator"},
            "allocator_lifecycle_test_audit": False,
            "dependency_graph": {"bitmap_allocator_selected": True, "native_allocator_selected": False},
        }))
        profile_module = primary / "share/crabc/native_runtime_profile.py"
        profile_module.write_text("# installed profile fixture\n")
        payload = {path.relative_to(primary).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                   for path in primary.rglob("*") if path.is_file() and path != manifest_path}
        manifest.update(schema=1, hardening_profile="compatibility", build_profile="release",
                        allocator_lifecycle_test_audit=False, toolchain="pinned",
                        producer_tools=evidence.source_native_compiler_tool_records(), allocator_backend="bitmap")
        manifest["purity"] = {"target_runtime_inputs": ["Crabc Rust bitmap allocator in the selected crabc-libc Rust object"]}
        manifest["installed"]["files"] = payload
        manifest["sealed_static_driver"]["modes"] = evidence.NativeRuntimeProfile.COMPATIBILITY.static_modes
        manifest_path.write_text(json.dumps(manifest))
        shutil.copytree(primary, products / "reproduction")
        archives = self.work / "archives"
        archives.mkdir()
        for label in ("primary", "reproduction"):
            package.create_archive(products / label, archives / f"{label}.tar.xz")
        package.extract_archive(archives / "primary.tar.xz", products / "extracted")
        source = preparation.source_seal.seal(self.root)
        preparation.write_new(self.work / "source-before.json", source)
        preparation.write_new(self.work / "source-after.json", source)
        (self.work / "steps").mkdir()
        for step, command in preparation.commands(self.root, self.work).items():
            preparation.write_new(self.work / "steps" / f"{step}.command.json", command)
            (self.work / "steps" / f"{step}.stdout").write_bytes(b"raw output\n")
            (self.work / "steps" / f"{step}.stderr").write_bytes(b"")
            (self.work / "steps" / f"{step}.status").write_text("0\n")
        self.receipt = self.work / "preparation.json"
        preparation.write_new(self.receipt, preparation.collect(self.root, self.work))

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root, stderr=subprocess.STDOUT)

    def validate(self):
        return preparation.validate_receipt(self.root, self.receipt)

    def test_complete_receipt_is_preparation_only(self):
        record = self.validate()
        self.assertEqual(record["status"], "prepared-unqualified")
        self.assertEqual(set(record["products"]), {"primary", "reproduction", "extracted"})
        self.assertNotIn("runtime", record)

    def test_release_preparation_rejects_debug_or_audited_primary(self):
        path = preparation.product_paths(self.work)["primary"] / package.MANIFEST_RELATIVE_PATH
        original = json.loads(path.read_text())
        for field, value in (("build_profile", "debug"), ("allocator_lifecycle_test_audit", True)):
            with self.subTest(field=field):
                path.write_text(json.dumps({**original, field: value}))
                with self.assertRaisesRegex(preparation.PreparationError, "release product without lifecycle test audit"):
                    preparation.collect(self.root, self.work)
        path.write_text(json.dumps(original))

    def test_bitmap_receipt_binds_build_commands_and_all_product_manifests(self):
        for label, product in preparation.product_paths(self.work).items():
            manifest_path = product / package.MANIFEST_RELATIVE_PATH
            manifest = json.loads(manifest_path.read_text())
            manifest["allocator_backend"] = "bitmap"
            manifest_path.write_text(json.dumps(manifest))
        for label in ("primary", "reproduction"):
            (self.work / "archives" / f"{label}.tar.xz").unlink()
            package.create_archive(preparation.product_paths(self.work)[label],
                                   self.work / "archives" / f"{label}.tar.xz")
        for step, command in preparation.commands(self.root, self.work).items():
            (self.work / "steps" / f"{step}.command.json").write_text(json.dumps(command))
        self.receipt.write_text(json.dumps(preparation.collect(self.root, self.work)))
        self.assertEqual(self.validate()["status"], "prepared-unqualified")
        primary_manifest_path = preparation.product_paths(self.work)["primary"] / package.MANIFEST_RELATIVE_PATH
        primary_manifest = json.loads(primary_manifest_path.read_text())
        primary_manifest["allocator_backend"] = "unknown"
        primary_manifest_path.write_text(json.dumps(primary_manifest))
        with self.assertRaisesRegex(preparation.PreparationError, "allocator backend"):
            self.validate()

    def test_receipt_missing_extra_or_changed_fields_rejected(self):
        original = json.loads(self.receipt.read_text())
        for mutate in (
            lambda r: r["products"].pop("reproduction"),
            lambda r: r["products"].update(extra=r["products"]["primary"]),
            lambda r: r.update(status="qualified"),
            lambda r: r.update(runtime="passed"),
            lambda r: r["source"].update(revision="0" * 40),
            lambda r: r["products"]["primary"].update(path="/outside"),
            lambda r: r["steps"].pop("extract"),
            lambda r: r["steps"]["extract"].update(exit_status=False),
            lambda r: r["archives"]["primary"].update(size=float(r["archives"]["primary"]["size"])),
        ):
            with self.subTest(mutate=mutate):
                record = copy.deepcopy(original)
                mutate(record)
                self.receipt.write_text(json.dumps(record))
                with self.assertRaises(preparation.PreparationError):
                    self.validate()

    def test_dirty_source_rejected(self):
        (self.root / "source").write_text("dirty\n")
        with self.assertRaisesRegex(preparation.source_seal.SourceSealError, "clean committed source"):
            self.validate()

    def test_duplicate_json_keys_rejected(self):
        for path in (self.receipt, self.work / "source-before.json"):
            original = path.read_text()
            key, value = next(iter(json.loads(original).items()))
            path.write_text("{" + json.dumps(key) + ":" + json.dumps(value) + "," + original[1:])
            with self.assertRaises(preparation.PreparationError):
                self.validate()
            path.write_text(original)

    def test_nested_duplicate_json_key_retains_path_and_key(self):
        self.receipt.write_text('{"outer": [{"inner": 1, "inner": 2}]}')
        with self.assertRaises(preparation.PreparationError) as raised:
            preparation.read(self.receipt)
        self.assertEqual(str(raised.exception), f"duplicate JSON key in {self.receipt}: inner")

    def test_retention_makes_private_archives_readable_without_changing_write_or_execute_bits(self):
        archive = self.work / "archives/primary.tar.xz"
        archive.chmod(0o600)
        directory = self.work / "archives"
        directory.chmod(0o700)
        preparation.make_retained_evidence_readable(self.work)
        self.assertEqual(archive.stat().st_mode & 0o777, 0o644)
        self.assertEqual(directory.stat().st_mode & 0o777, 0o755)
        self.validate()

    def test_retention_does_not_follow_symlinks(self):
        outside = self.root / ".work/outside"
        outside.write_bytes(b"unrelated")
        outside.chmod(0o600)
        retained = self.root / ".work/retained"
        retained.mkdir()
        (retained / "alias").symlink_to(outside)
        preparation.make_retained_evidence_readable(retained)
        self.assertEqual(outside.stat().st_mode & 0o777, 0o600)

    def commit(self, message):
        self.git("add", "-A")
        self.git("-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "-c", "core.hooksPath=/dev/null", "commit", "-qm", message)

    def test_harness_only_commit_keeps_the_preparation_valid(self):
        before = self.validate()
        (self.root / "source").write_text("new harness revision\n")
        self.commit("harness only")
        after = self.validate()
        self.assertEqual(after, before)
        self.assertNotEqual(preparation.source_seal.revision(self.root), before["source"]["revision"])

    def test_new_committed_product_input_rejected(self):
        product_input = self.root / "libc/src/added.rs"
        product_input.parent.mkdir(parents=True)
        product_input.write_text("pub fn added() {}\n")
        self.commit("product input")
        with self.assertRaisesRegex(preparation.PreparationError, "source seal changed"):
            self.validate()

    def test_source_seal_tampering_rejected(self):
        (self.work / "source-after.json").write_text("{}")
        with self.assertRaises(preparation.PreparationError):
            self.validate()

    def test_each_product_payload_mutation_rejected(self):
        for label, product in preparation.product_paths(self.work).items():
            with self.subTest(product=label):
                path = product / "usr/lib/libc.a"
                saved = path.read_bytes()
                path.write_bytes(b"tampered")
                with self.assertRaises((preparation.PreparationError, package.PackageError)):
                    self.validate()
                path.write_bytes(saved)

    def test_missing_or_extra_physical_products_rejected(self):
        (self.work / "products/unexpected").mkdir()
        with self.assertRaises(preparation.PreparationError):
            self.validate()
        (self.work / "products/unexpected").rmdir()
        shutil.rmtree(self.work / "products/reproduction")
        with self.assertRaises(preparation.PreparationError):
            self.validate()

    def test_archive_mutation_rejected(self):
        path = self.work / "archives/primary.tar.xz"
        path.write_bytes(path.read_bytes() + b"tampered")
        with self.assertRaises(preparation.PreparationError):
            self.validate()

    def test_matching_wrong_archives_rejected(self):
        for label in ("primary", "reproduction"):
            (self.work / "archives" / f"{label}.tar.xz").write_bytes(b"same invalid archive")
        with self.assertRaises((preparation.PreparationError, package.PackageError)):
            self.validate()

    def test_log_command_and_status_mutation_rejected(self):
        for suffix, changed in (("stdout", b"changed"), ("command.json", b"[]"), ("status", b"1\n")):
            path = self.work / "steps" / f"primary-build.{suffix}"
            original = path.read_bytes()
            path.write_bytes(changed)
            with self.assertRaises(preparation.PreparationError):
                self.validate()
            path.write_bytes(original)

    def test_normalized_modes_match_package_but_executable_bit_change_rejected(self):
        path = self.work / "products/primary/usr/include/stdint.h"
        path.chmod(0o600)
        self.validate()
        path.chmod(0o700)
        with self.assertRaises(preparation.PreparationError):
            self.validate()

    def test_link_input_source_mode_is_not_normalized_away(self):
        path = self.work / "products/primary/usr/lib/libc.a"
        path.chmod(0o600)
        with self.assertRaises(preparation.PreparationError):
            self.validate()

    def test_escaping_symlink_and_outside_work_rejected(self):
        alias = self.root / ".work/alias"
        alias.symlink_to(self.work, target_is_directory=True)
        with self.assertRaises(preparation.PreparationError):
            preparation.validate_receipt(self.root, alias / "preparation.json")
        with self.assertRaises(preparation.PreparationError):
            preparation.prepare(self.root, self.root / "outside")

    def test_failed_step_retains_raw_diagnostics(self):
        command = [sys.executable, "-c", "import sys; print('out'); print('err', file=sys.stderr); sys.exit(7)"]
        with self.assertRaises(preparation.PreparationError):
            preparation.run_step(self.root, self.work, "failure", command)
        self.assertEqual((self.work / "steps/failure.status").read_text(), "7\n")
        self.assertEqual((self.work / "steps/failure.stdout").read_text(), "out\n")
        self.assertEqual((self.work / "steps/failure.stderr").read_text(), "err\n")


class StaticPreparationDispatchTests(unittest.TestCase):
    def test_bitmap_dispatch_and_native_host_guards(self):
        scratch = ROOT / ".work/x86_64"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary:
            work = Path(temporary)
            capture = work / "docker.jsonl"
            docker = work / "docker"
            docker.write_text(f"#!{sys.executable}\nimport json, os, sys\n"
                "if sys.argv[1:3] == ['image', 'inspect']:\n"
                " print(os.environ['TEST_PLATFORM'] if '{{.Os}}/{{.Architecture}}' in sys.argv else 'sha256:test')\n"
                "elif sys.argv[1] == 'run':\n"
                " with open(os.environ['DISPATCH_CAPTURE'], 'a') as out: out.write(json.dumps(sys.argv[1:])+'\\n')\n"
                "else: raise SystemExit('unexpected Docker operation')\n")
            docker.chmod(0o755)
            uname = work / "uname"
            uname.write_text(f"#!{sys.executable}\nimport os, sys\n"
                "print(os.environ['TEST_MACHINE'] if sys.argv[1:] == ['-m'] else os.environ['TEST_SYSTEM'])\n")
            uname.chmod(0o755)
            environment = {**os.environ, "PATH": f"{work}{os.pathsep}{os.environ['PATH']}",
                "DISPATCH_CAPTURE": str(capture),
                "TEST_SYSTEM": "Linux"}
            command = ["bash", str(ROOT / "scripts/dev-x86_64.sh"), "owned-posix-static-products"]
            for machine, platform in (("x86_64", "linux/amd64"), ("aarch64", "linux/arm64")):
                for arguments in ([], ["--allocator-backend", "accepted-c"], ["--allocator-backend", "bitmap"]):
                    with self.subTest(machine=machine, arguments=arguments):
                        destination = work / f"{machine}-{len(arguments)}-{arguments[-1] if arguments else 'default'}"
                        result = subprocess.run(command + [str(destination), *arguments], cwd=ROOT,
                            env={**environment, "CRABC_X86_64_WORK_DIR": str(ROOT / ".work" / machine / work.name),
                                 "TEST_MACHINE": machine, "TEST_PLATFORM": platform},
                            capture_output=True, text=True)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        call = json.loads(capture.read_text().splitlines()[-1])
                        expected = ["python3", "-B", "/workspace/compat/x86_64/owned_posix_static_products.py",
                            "prepare", "/workspace/" + destination.relative_to(ROOT).as_posix()]
                        if arguments and arguments[-1] == "bitmap":
                            expected += ["--allocator-backend", "bitmap"]
                        self.assertEqual(call[-len(expected):], expected)
            for machine, system, arguments in (("x86_64", "Linux", ["--allocator-backend", "invalid"]),
                                                ("riscv64", "Linux", ["--allocator-backend", "bitmap"]),
                                                ("x86_64", "Darwin", ["--allocator-backend", "bitmap"])):
                before = capture.read_text()
                result = subprocess.run(command + [str(work / "rejected"), *arguments], cwd=ROOT,
                    env={**environment, "CRABC_X86_64_WORK_DIR": str(work / "state"),
                         "TEST_MACHINE": machine, "TEST_SYSTEM": system, "TEST_PLATFORM": "linux/amd64"},
                    capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(capture.read_text(), before)

    def test_native_shadow_opt_in_reaches_both_product_frontends(self):
        scratch = ROOT / ".work/x86_64"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary:
            work = Path(temporary)
            capture = work / "docker.jsonl"
            docker = work / "docker"
            docker.write_text(f"#!{sys.executable}\nimport json, os, sys\n"
                "if sys.argv[1:3] == ['image', 'inspect']: print('linux/amd64')\n"
                "elif sys.argv[1] == 'run':\n"
                "    with open(os.environ['DISPATCH_CAPTURE'], 'a') as out: out.write(json.dumps(sys.argv[1:])+'\\n')\n"
                "else: raise SystemExit('unexpected Docker operation')\n")
            docker.chmod(0o755)
            environment = {**os.environ, "PATH": f"{work}{os.pathsep}{os.environ['PATH']}",
                "DISPATCH_CAPTURE": str(capture), "CRABC_X86_64_WORK_DIR": str(scratch)}
            static = work / "static"
            dynamic = work / "dynamic"
            for arguments, expected_tail in (
                (["owned-posix-static-products", str(static), "--allocator-backend", "native-shadow"],
                 ["python3", "-B", "/workspace/compat/x86_64/owned_posix_static_products.py",
                  "prepare", "/workspace/" + static.relative_to(ROOT).as_posix(),
                  "--allocator-backend", "native-shadow"]),
                (["materialized-dynamic-sysroot", "--work", str(dynamic), "--allocator-backend", "native-shadow"],
                 ["bash", "/workspace/compat/x86_64/run_materialized_dynamic_sysroot.sh",
                  "--work", "/workspace/" + dynamic.relative_to(ROOT).as_posix(),
                  "--allocator-backend", "native-shadow"]),
            ):
                with self.subTest(arguments=arguments):
                    result = subprocess.run(["bash", str(ROOT / "scripts/dev-x86_64.sh"), *arguments],
                        cwd=ROOT, env=environment, capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
            calls = [json.loads(line) for line in capture.read_text().splitlines()]
            self.assertEqual(len(calls), 2)
            for call, expected_tail in zip(calls, (
                ["python3", "-B", "/workspace/compat/x86_64/owned_posix_static_products.py",
                 "prepare", "/workspace/" + static.relative_to(ROOT).as_posix(),
                 "--allocator-backend", "native-shadow"],
                ["bash", "/workspace/compat/x86_64/run_materialized_dynamic_sysroot.sh",
                 "--work", "/workspace/" + dynamic.relative_to(ROOT).as_posix(),
                 "--allocator-backend", "native-shadow"],
            )):
                self.assertEqual(call[-len(expected_tail):], expected_tail)
            for arguments in (
                ["owned-posix-static-products", str(work / "unknown-static"), "--allocator-backend", "unknown"],
                ["materialized-dynamic-sysroot", "--work", str(work / "unknown-dynamic"), "--allocator-backend", "unknown"],
            ):
                result = subprocess.run(["bash", str(ROOT / "scripts/dev-x86_64.sh"), *arguments],
                    cwd=ROOT, env=environment, capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
            self.assertEqual(len(capture.read_text().splitlines()), 2)

    def test_host_path_maps_to_workspace_and_escapes_fail_before_docker(self):
        scratch = ROOT / ".work/x86_64/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary:
            work = Path(temporary)
            capture = work / "docker.jsonl"
            docker = work / "docker"
            docker.write_text(f"#!{sys.executable}\nimport json, os, sys\n"
                "if sys.argv[1:3] == ['image', 'inspect']: print('linux/amd64')\n"
                "elif sys.argv[1] == 'run':\n"
                "    with open(os.environ['DISPATCH_CAPTURE'], 'a') as out: out.write(json.dumps(sys.argv[1:])+'\\n')\n"
                "else: raise SystemExit('unexpected Docker operation')\n")
            docker.chmod(0o755)
            environment = {**os.environ, "PATH": f"{work}{os.pathsep}{os.environ['PATH']}",
                "DISPATCH_CAPTURE": str(capture), "CRABC_X86_64_WORK_DIR": str(work / "state")}
            command = ["bash", str(ROOT / "scripts/dev-x86_64.sh"), "owned-posix-static-products"]
            for invalid in (ROOT / "outside", ROOT / ".work"):
                result = subprocess.run(command + [str(invalid)], cwd=ROOT, env=environment, capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(capture.exists())
            redirected = work / "redirected"
            redirected.symlink_to(work, target_is_directory=True)
            result = subprocess.run(command + [str(redirected / "run")], cwd=ROOT, env=environment, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(capture.exists())
            destination = work / "fresh-run"
            for spelling in (str(destination), destination.relative_to(ROOT).as_posix()):
                result = subprocess.run(command + [spelling], cwd=ROOT, env=environment, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
            calls = [json.loads(line) for line in capture.read_text().splitlines()]
            self.assertEqual(len(calls), 2)
            for call in calls:
                self.assertEqual(call[-5:], ["python3", "-B", "/workspace/compat/x86_64/owned_posix_static_products.py",
                    "prepare", "/workspace/" + destination.relative_to(ROOT).as_posix()])
                self.assertNotIn("--privileged", call)


if __name__ == "__main__":
    unittest.main()
