from __future__ import annotations

import contextlib
import io
import json
import os
import select
import signal
import shutil
import subprocess
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "compat/x86_64"))
import native_arch
with mock.patch.object(native_arch, "native_arch", return_value=native_arch.native_arch("x86_64")):
    import hardened_qualification_backend as hardened
import crabc_cc_owned_dynamic as driver
import owned_posix_product_evidence as products


class HardenedBackendTests(unittest.TestCase):
    def test_backend_is_read_from_validated_product_layout(self):
        parent = ROOT / ".work/x86_64/tmp"
        parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=parent) as directory:
            product = Path(directory)
            def put(path, data):
                target = product / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(json.dumps(data))
            q = hardened.qualification
            for layout, backend in (("standalone", "accepted-c"), ("standalone", "pinned-c-evidence"),
                                    ("standalone", "native"), ("standalone", "native-shadow"),
                                    ("standalone", "mallocng"), ("combined", "accepted-c"),
                                    ("combined", "native"), ("combined", "mallocng"),
                                    ("arm-standalone", "accepted-c"), ("arm-combined", "accepted-c")):
                with self.subTest(layout=layout, backend=backend):
                    state = dict.fromkeys(q.MATERIALIZATION_STATE_FIELDS)
                    state.update(schema="crabc.x86_64-owned-dynamic-materialization/v1",
                                 status="materialized-unqualified", payload_files={}, allocator_backend=backend)
                    dynamic_manifest = {"format": driver.FORMAT, "files": {}}
                    if layout == "arm-combined":
                        manifest = {"format": "crabc-aarch64-owned-sysroot-v1"}
                        dynamic_manifest["format"] = "crabc-aarch64-owned-dynamic-sysroot-v1"
                        state_path = "dynamic/share/crabc/dynamic-product-state.json"
                        provenance_path = "dynamic/share/crabc/libc-shared.provenance.json"
                        dynamic_path = "dynamic/share/crabc/manifest.json"
                        record = {"products": {"dynamic": {"manifest": dynamic_path,
                            "placements": {"share/crabc/dynamic-product-state.json": state_path,
                                           "share/crabc/libc-shared.provenance.json": provenance_path}}}}
                    else:
                        state_path = "share/crabc/dynamic-product-state.json"
                        provenance_path = "share/crabc/libc-shared.provenance.json"
                        dynamic_path = driver.COMBINED_PRODUCT_MANIFEST
                        product_format = (driver.COMBINED_FORMAT if layout == "combined" else
                                          "crabc-aarch64-owned-dynamic-sysroot-v1" if layout == "arm-standalone" else driver.FORMAT)
                        manifest = {"format": product_format, "files": {}}
                        record = manifest
                    put("share/crabc/manifest.json", manifest)
                    put(state_path, state)
                    put(provenance_path, {"allocator_backend": backend})
                    if layout in ("combined", "arm-combined"):
                        put(dynamic_path, dynamic_manifest)
                    with mock.patch.object(driver, "validate_installation", return_value=record), \
                            mock.patch.object(products, "_validate_dynamic_product"), \
                            mock.patch.object(hardened.source_seal, "product_source_digest", return_value="sealed"), \
                            mock.patch.object(q, "_product_identity_from_state", return_value="identity") as validate:
                        self.assertEqual(hardened.selected_backend(ROOT, product), backend)
                        self.assertEqual(validate.call_args.args[2]["allocator_backend"], backend)
                        self.assertEqual(validate.call_args.args[-1], "sealed")

    def test_mismatched_backend_provenance_is_rejected(self):
        q = hardened.qualification
        state = dict.fromkeys(q.MATERIALIZATION_STATE_FIELDS)
        state.update(source_sha256="sealed", contracts={}, allocator_backend="accepted-c",
                     allocator_lifecycle_test_audit=False, allocator_promoted=False)
        provenance = {"allocator_backend": "native"}
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(q, "_materialization_product", return_value=({}, state, provenance)), \
                mock.patch.object(q, "contract_digests", return_value={}), \
                mock.patch.object(hardened.source_seal, "product_source_digest", return_value="sealed"):
            with self.assertRaises(q.QualificationError):
                hardened.selected_backend(ROOT, Path(directory))

    def test_dispatch_preserves_backend_selection(self):
        parent = ROOT / ".work/x86_64/tmp"
        parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=parent) as directory:
            root = Path(directory)
            (root / "compat/x86_64").mkdir(parents=True)
            (root / "scripts").mkdir()
            work = root / ".work/tmp"
            work.mkdir(parents=True)
            product = root / ".work/product"
            product.mkdir()
            runner = root / "compat/x86_64/run_hardened_qualification.sh"
            shutil.copy(ROOT / "compat/x86_64/run_hardened_qualification.sh", runner)
            entry = root / "compat/x86_64/run_hardened_entry.sh"
            entry.write_text("#!/bin/sh\nexit 0\n")
            entry.chmod(0o755)
            bindir = root / "bin"
            bindir.mkdir()
            fake = bindir / "python3"
            fake.write_text("""#!/bin/sh
case "$2" in
  */hardened_qualification_backend.py)
    case "$3" in architecture) printf '%s\n' "$FAKE_ARCH" ;; select) printf '%s\n' "$FAKE_BACKEND" ;; verify) printf '{}\n' ;; esac ;;
  */build_x86_64_owned_sysroot.py|*/build_x86_64_owned_dynamic_sysroot.py) printf '%s\n' "$*" >>"$FAKE_LOG" ;;
esac
""")
            fake.chmod(0o755)
            for arch, backend in (("x86_64", "accepted-c"), ("x86_64", "native"),
                                  ("x86_64", "native-shadow"), ("x86_64", "mallocng"),
                                  ("aarch64", "accepted-c")):
                with self.subTest(arch=arch, backend=backend):
                    log = root / "calls"
                    log.unlink(missing_ok=True)
                    environment = {**os.environ, "PATH": str(bindir) + ":" + os.environ["PATH"],
                                   "TMPDIR": str(work), "FAKE_ARCH": arch,
                                   "FAKE_BACKEND": backend, "FAKE_LOG": str(log)}
                    result = subprocess.run(["sh", str(runner), str(product)], env=environment,
                                            capture_output=True, text=True, check=False, timeout=30)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    commands = log.read_text().splitlines()
                    self.assertEqual(len(commands), 2)
                    for command in commands:
                        self.assertEqual("--allocator-backend mallocng" in command, backend == "mallocng")
                        self.assertEqual("--architecture aarch64" in command, arch == "aarch64")

    def test_verify_cli_preserves_paths_and_backend(self):
        with mock.patch.object(sys, "argv", ["helper", "verify", "/static", "/dynamic", "/compat", "mallocng"]), \
                mock.patch.object(hardened, "verify_products", return_value={}) as verify:
            self.assertEqual(hardened.main(), 0)
        verify.assert_called_once_with(hardened.ROOT, Path("/static"), Path("/dynamic"), Path("/compat"), "mallocng")

    def test_changed_selected_backend_fails_before_product_validation(self):
        with mock.patch.object(hardened, "selected_backend", return_value="accepted-c"), \
                mock.patch.object(hardened.source_seal, "product_source_digest", return_value="sealed"), \
                mock.patch.object(hardened.evidence, "_validate_static_product") as validate:
            with self.assertRaisesRegex(ValueError, "backend changed"):
                hardened.verify_products(ROOT, Path("/static"), Path("/dynamic"), Path("/compat"), "mallocng")
            validate.assert_not_called()

    def test_mallocng_requires_both_hardened_products_to_match(self):
        static = ROOT / ".work/static"
        dynamic = ROOT / ".work/dynamic"
        def metadata(path):
            if path == static / "share/crabc/manifest.json":
                return {"hardening_profile": "hardened", "build_profile": "release",
                        "source_sha256": "sealed", "allocator_backend": static_backend}
            if path == dynamic / "share/crabc/manifest.json":
                return {"hardening_profile": "hardened", "build_profile": "release"}
            return {"allocator_backend": dynamic_backend}
        for static_backend, dynamic_backend in (("accepted-c", "mallocng"), ("mallocng", "accepted-c")):
            with self.subTest(static=static_backend, dynamic=dynamic_backend), \
                    mock.patch.object(hardened, "selected_backend", return_value="mallocng"), \
                    mock.patch.object(hardened.source_seal, "product_source_digest", return_value="sealed"), \
                    mock.patch.object(hardened.evidence, "_validate_static_product"), \
                    mock.patch.object(hardened.evidence, "_validate_dynamic_product"), \
                    mock.patch.object(hardened.qualification, "read", side_effect=metadata):
                with self.assertRaisesRegex(ValueError, "selected mallocng"):
                    hardened.verify_products(ROOT, static, dynamic, ROOT / ".work/compat", "mallocng")

    def test_symlinked_product_path_is_rejected(self):
        parent = ROOT / ".work/x86_64/tmp"
        parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=parent) as directory:
            root = Path(directory)
            product = root / "product"
            product.mkdir()
            alias = root / "alias"
            alias.symlink_to(product, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "not physical"):
                hardened.selected_backend(ROOT, alias)

    def test_command_failures_keep_child_status(self):
        parent = ROOT / ".work/x86_64/tmp"
        parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=parent) as directory:
            root = Path(directory)
            (root / "compat/x86_64").mkdir(parents=True)
            (root / "scripts").mkdir()
            work = root / ".work/tmp"
            work.mkdir(parents=True)
            product = root / ".work/product"
            product.mkdir()
            runner = root / "compat/x86_64/run_hardened_qualification.sh"
            shutil.copy(ROOT / "compat/x86_64/run_hardened_qualification.sh", runner)
            bindir = root / "bin"
            bindir.mkdir()
            fake = bindir / "python3"
            fake.write_text("""#!/bin/sh
case "$2" in
  */hardened_qualification_backend.py)
    case "$3" in architecture) printf '%s\n' x86_64 ;; select) printf '%s\n' accepted-c ;; verify) printf '{}\n' ;; esac ;;
  */build_x86_64_owned_sysroot.py) stage=static ;;
  */build_x86_64_owned_dynamic_sysroot.py) stage=dynamic ;;
  */test_x86_64_static_pie.py) stage=crt ;;
esac
if [ "${stage:-}" = "$FAKE_FAILURE" ]; then
    printf 'child failure\n' >&2
    case "$FAKE_RESULT" in term) kill -TERM "$$" ;; int) kill -INT "$$" ;; *) exit 42 ;; esac
fi
""")
            fake.chmod(0o755)
            for stage in ("static", "dynamic", "crt"):
                for failure, expected in (("term", -signal.SIGTERM), ("int", -signal.SIGINT), ("exit", 42)):
                    with self.subTest(stage=stage, failure=failure):
                        environment = {**os.environ, "PATH": str(bindir) + ":" + os.environ["PATH"],
                                       "TMPDIR": str(work), "FAKE_FAILURE": stage, "FAKE_RESULT": failure}
                        result = subprocess.run(["sh", str(runner), str(product)], env=environment,
                                                capture_output=True, text=True, check=False, timeout=30)
                        self.assertEqual(result.returncode, expected, result.stderr)
                        self.assertIn("child failure", result.stderr)
                        self.assertNotIn("hardened runtime: PASS", result.stdout)

    def test_direct_wrapper_signals_stop_the_waiting_runner(self):
        parent = ROOT / ".work/x86_64/tmp"
        parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=parent) as directory:
            root = Path(directory)
            (root / "compat/x86_64").mkdir(parents=True)
            (root / "scripts").mkdir()
            work = root / ".work/tmp"
            work.mkdir(parents=True)
            product = root / ".work/product"
            product.mkdir()
            runner = root / "compat/x86_64/run_hardened_qualification.sh"
            shutil.copy(ROOT / "compat/x86_64/run_hardened_qualification.sh", runner)
            bindir = root / "bin"
            bindir.mkdir()
            fake = bindir / "python3"
            fake.write_text("""#!/bin/sh
case "$2" in
  */hardened_qualification_backend.py)
    case "$3" in architecture) printf '%s\n' x86_64 ;; select) printf '%s\n' accepted-c ;; esac ;;
  */build_x86_64_owned_sysroot.py)
    printf ready >"$FAKE_READY"
    exec cat "$FAKE_BLOCK" ;;
esac
""")
            fake.chmod(0o755)
            for sig in (signal.SIGINT, signal.SIGTERM):
                with self.subTest(signal=sig):
                    ready = root / ("ready-" + str(sig))
                    block = root / ("block-" + str(sig))
                    os.mkfifo(ready)
                    os.mkfifo(block)
                    descriptor = os.open(ready, os.O_RDONLY | os.O_NONBLOCK)
                    environment = {**os.environ, "PATH": str(bindir) + ":" + os.environ["PATH"],
                                   "TMPDIR": str(work), "FAKE_READY": str(ready), "FAKE_BLOCK": str(block)}
                    process = subprocess.Popen(["sh", str(runner), str(product)], env=environment,
                                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                               start_new_session=True)
                    try:
                        self.assertTrue(select.select([descriptor], [], [], 20)[0], "child did not become ready")
                        self.assertEqual(os.read(descriptor, 5), b"ready")
                        if sig == signal.SIGINT:
                            os.killpg(process.pid, sig)
                        else:
                            os.kill(process.pid, sig)
                        self.assertEqual(process.wait(timeout=5), -sig)
                    finally:
                        os.close(descriptor)
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        process.wait(timeout=5)

    def test_cli_formats_expected_errors_without_traceback(self):
        for error in (ValueError("wrong input"), OSError("missing file"),
                      hardened.qualification.QualificationError("invalid product"),
                      hardened.evidence.ProductEvidenceError("invalid payload"),
                      hardened.source_seal.SourceSealError("stale source")):
            with self.subTest(error=error), mock.patch.object(hardened, "main", side_effect=error), \
                    contextlib.redirect_stderr(io.StringIO()) as stderr:
                self.assertEqual(hardened.cli(), 1)
                self.assertIn(str(error), stderr.getvalue())
                self.assertNotIn("Traceback", stderr.getvalue())

    def test_cli_invalid_arguments_and_missing_product_are_diagnosed(self):
        script = ROOT / "compat/x86_64/hardened_qualification_backend.py"
        for arguments in (("unknown",), ("select", str(ROOT / ".work/absent-hardened-product"))):
            with self.subTest(arguments=arguments):
                result = subprocess.run([sys.executable, "-B", str(script), *arguments],
                                        capture_output=True, text=True, check=False, timeout=30,
                                        env={**os.environ, "PYTHONSAFEPATH": "1"})
                self.assertEqual(result.returncode, 1)
                self.assertIn("hardened qualification:", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_static_prepare_help_explains_selection_and_validation(self):
        script = ROOT / "compat/x86_64/owned_posix_static_products.py"
        result = subprocess.run([sys.executable, "-B", str(script), "--help"],
                                capture_output=True, text=True, check=False, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--allocator-backend", result.stdout)
        self.assertIn("accepted-c", result.stdout)
        self.assertIn("pinned musl", result.stdout)
        self.assertIn("sealed product selection", result.stdout)

    def test_invalid_product_cannot_select_backend(self):
        parent = ROOT / ".work/x86_64/tmp"
        parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=parent) as directory:
            product = Path(directory)
            with mock.patch.object(hardened.qualification, "_materialization_product", side_effect=ValueError("invalid")):
                with self.assertRaises(ValueError):
                    hardened.selected_backend(ROOT, product)


if __name__ == "__main__":
    unittest.main()
