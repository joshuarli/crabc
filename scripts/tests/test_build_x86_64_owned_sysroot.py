#!/usr/bin/env python3
"""Focused contracts for the private x86 owned-static-sysroot builder."""

from __future__ import annotations

import importlib.util
import json
import os
import struct
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

TEST_ENVIRONMENT = "linux-x86_64"


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "build_x86_64_owned_sysroot.py"
SPEC = importlib.util.spec_from_file_location("build_x86_64_owned_sysroot", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
builder = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = builder
SPEC.loader.exec_module(builder)

DRIVER_SOURCE = ROOT / "compat" / "x86_64" / "crabc_cc_static.py"
DRIVER_SPEC = importlib.util.spec_from_file_location("x86_owned_static_driver", DRIVER_SOURCE)
assert DRIVER_SPEC is not None and DRIVER_SPEC.loader is not None
driver = importlib.util.module_from_spec(DRIVER_SPEC)
sys.modules[DRIVER_SPEC.name] = driver
DRIVER_SPEC.loader.exec_module(driver)

sys.path.insert(0, str(ROOT / "scripts"))
import build_x86_64_owned_combined_sysroot as combined  # noqa: E402

ARCH = combined.ARCH["arch"]


class BuildX86OwnedSysrootTests(unittest.TestCase):
    def test_backend_inputs_are_closed_and_render_as_existing_strings(self) -> None:
        for backend in builder.AllocatorBackend:
            with self.subTest(backend=backend):
                self.assertIs(builder.parse_args(["--allocator-backend", backend.value]).allocator_backend, backend)
                self.assertIs(builder.parse_allocator_backend(backend.value), backend)
                self.assertEqual(json.dumps({"allocator_backend": backend}),
                                 json.dumps({"allocator_backend": backend.value}))
        with self.assertRaises(builder.BuildError):
            builder.backend_selection("unknown", False)

    def test_bitmap_selection_requires_only_the_bitmap_dependency(self) -> None:
        self.assertEqual(builder.parse_args([]).allocator_backend, "accepted-c")
        self.assertEqual(builder.static_allocator_feature("bitmap", False), "x86-owned-static-runtime")
        for packages, accepted in ((b"crabc-libc v1\ncrabc-allocator v1\n", True),
                                   (b"crabc-libc v1\n", False),
                                   (b"crabc-allocator v1\ncrabc-mimalloc v1\n", False),
                                   (b"crabc-allocator v1\nlibmimalloc-sys v1\n", False)):
            with self.subTest(packages=packages), mock.patch.object(builder, "run", return_value=packages):
                if accepted:
                    graph = builder.allocator_dependency_graph(["cargo"], "x86-owned-static-runtime", "bitmap", {})
                    self.assertTrue(graph["bitmap_allocator_selected"])
                else:
                    with self.assertRaises(builder.BuildError):
                        builder.allocator_dependency_graph(["cargo"], "x86-owned-static-runtime", "bitmap", {})
        with self.assertRaises(builder.BuildError):
            builder.static_allocator_feature("bitmap", True)
        with self.assertRaises(builder.BuildError):
            builder.build_runtime_inputs(Path("unused"), allocator_backend="bitmap", profile="debug")
        self.assertNotIn("bitmap", builder.ALLOCATOR_BACKENDS)

    def test_bitmap_archive_refuses_missing_or_mixed_providers(self) -> None:
        provider = "_RNvCs1234_15crabc_allocator8provider"
        for symbols, accepted in (({provider}, True), (set(), False),
                                  ({"__crabc_allocator_mmap"}, False),
                                  ({"_RNvC21other_crabc_allocator8provider"}, False),
                                  ({provider, "mi_malloc"}, False),
                                  ({provider, "_Rabc_crabc_mimalloc"}, False)):
            with self.subTest(symbols=symbols), mock.patch.object(builder, "archive_defined_symbols", return_value=symbols):
                if accepted:
                    builder.validate_bitmap_archive("nm", Path("libc.a"))
                else:
                    with self.assertRaises(builder.BuildError):
                        builder.validate_bitmap_archive("nm", Path("libc.a"))

    def test_bitmap_manifest_identifies_its_provider(self) -> None:
        manifest = builder.installed_manifest({}, {}, allocator_backend="bitmap", source_sha256="a" * 64)
        self.assertEqual(manifest["allocator_backend"], "bitmap")
        self.assertIn("bitmap", manifest["purity"]["target_runtime_inputs"][3])

    def test_arm64_link_plan_names_the_installed_runtime_paths(self):
        root = Path("/owned")
        plan = driver.plan_record(root, driver.STATIC_ET_EXEC, architecture="aarch64")
        self.assertEqual(plan["owned_target_inputs"],
                         [str(root / name) for name in driver.REQUIRED_RUNTIME_PATHS])

    def test_crt_profile_and_object_must_match_product(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "rcrt1.o").write_bytes(b"hardened crt")
            receipt = {"hardening_profile": "hardened", "objects": {
                "rcrt1.o": {"sha256": builder.sha256_file(root / "rcrt1.o")},
            }}
            (root / "objects.json").write_text(json.dumps(receipt))
            builder.validate_crt_profile(root, builder.NativeRuntimeProfile.HARDENED)
            with self.assertRaises(builder.BuildError):
                builder.validate_crt_profile(root, builder.NativeRuntimeProfile.COMPATIBILITY)
            (root / "rcrt1.o").write_bytes(b"different crt")
            with self.assertRaises(builder.BuildError):
                builder.validate_crt_profile(root, builder.NativeRuntimeProfile.HARDENED)

    def test_installed_driver_rejects_a_mismatched_crt_receipt(self) -> None:
        for field in ("profile", "object"):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                self.materialize_static_driver_sysroot(root)
                path = root / "share/crabc/crt.provenance.json"
                receipt = json.loads(path.read_text())
                if field == "profile":
                    receipt["hardening_profile"] = "hardened"
                else:
                    receipt["objects"]["rcrt1.o"]["sha256"] = "b" * 64
                builder.write_json(path, receipt)
                manifest_path = root / driver.MANIFEST_RELATIVE_PATH
                manifest = json.loads(manifest_path.read_text())
                manifest["installed"]["files"]["share/crabc/crt.provenance.json"] = builder.sha256_file(path)
                builder.write_json(manifest_path, manifest)
                with self.assertRaises(driver.DriverError):
                    driver.validate_installed_runtime(root)

    def test_hardened_static_product_selects_only_static_pie(self) -> None:
        profile = builder.NativeRuntimeProfile.HARDENED
        manifest = builder.installed_manifest({"usr/lib/rcrt1.o": "b" * 64}, {}, source_sha256="a" * 64, hardening_profile=profile)
        self.assertEqual(manifest["hardening_profile"], "hardened")
        self.assertEqual(manifest["sealed_static_driver"]["modes"], [
            {"id": "static-pie", "elf_type": "ET_DYN", "crt_object": "rcrt1.o"},
        ])
        invocation = driver.parse_invocation(["--print-link-plan"], hardening_profile=profile)
        self.assertEqual(invocation.mode, driver.STATIC_PIE)
        with self.assertRaises(driver.DriverError):
            driver.parse_invocation(["--static-et-exec", "--print-link-plan"], hardening_profile=profile)
        self.assertIs(driver.profile_from_manifest(manifest), profile)
        driver.static_product_payload_files(manifest)
        altered_modes = dict(manifest, sealed_static_driver={**manifest["sealed_static_driver"],
                             "modes": builder.NativeRuntimeProfile.COMPATIBILITY.static_modes})
        with self.assertRaises(driver.DriverError):
            driver.static_product_payload_files(altered_modes)
        for value in (None, "unknown", "", 1):
            altered = dict(manifest, hardening_profile=value)
            with self.assertRaises(driver.DriverError):
                driver.profile_from_manifest(altered)

    def test_debug_profile_is_explicit_and_keeps_release_as_the_default(self) -> None:
        self.assertEqual(builder.parse_args(["--profile", "debug"]).profile, "debug")
        self.assertEqual(builder.parse_args([]).profile, "release")

    def test_installed_manifest_records_lifecycle_audit_selection(self) -> None:
        manifest = builder.installed_manifest({}, {}, source_sha256="a" * 64,
                                              lifecycle_test_audit=True)
        self.assertIs(manifest["allocator_lifecycle_test_audit"], True)

    def test_default_installation_stays_in_checkout_work_state(self) -> None:
        self.assertEqual(
            builder.parse_args([]).output,
            builder.ROOT / ".work/x86_64/owned-static-sysroot",
        )

    def test_output_validation_rejects_symlink_and_traversal_before_replacement(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            destination = root / "installed"
            destination.mkdir()
            sentinel = destination / "keep"
            sentinel.write_bytes(b"existing output\n")
            alias = root / "alias"
            alias.symlink_to(destination, target_is_directory=True)
            for path in (alias, alias / "child", destination / ".." / "installed"):
                with self.subTest(path=path):
                    with self.assertRaises(builder.BuildError):
                        builder.validate_output_path(path)
                    self.assertEqual(sentinel.read_bytes(), b"existing output\n")
            self.assertEqual(builder.validate_output_path(destination), destination)

    @staticmethod
    def write_elf64_relocatable(
        path: Path,
        *,
        elf_type: int = 1,
        machine: int = 62,
        section_types: tuple[int, ...] = (),
    ) -> None:
        """Write a structurally valid minimal ELF64 object for parser tests."""

        section_count = 1 + len(section_types)
        header = bytearray(64)
        header[:16] = b"\x7fELF\x02\x01\x01" + b"\0" * 9
        struct.pack_into(
            "<HHIQQQIHHHHHH",
            header,
            16,
            elf_type,
            machine,
            1,
            0,
            0,
            64,
            0,
            64,
            0,
            0,
            64,
            section_count,
            0,
        )
        sections = bytearray(64 * section_count)
        for index, section_type in enumerate(section_types, start=1):
            struct.pack_into("<I", sections, index * 64 + 4, section_type)
        path.write_bytes(header + sections)

    @staticmethod
    def example_producer_tools() -> dict[str, object]:
        """One deterministic stand-in for unit-only installed-tree fixtures."""

        return {
            "schema": 1,
            "toolchain": builder.PINNED_TOOLCHAIN,
            "target": builder.TARGET,
            "selection": {
                "cargo_home": "$CRABC_SOURCE/.work/x86_64/cargo",
                "rustup_home": str(builder.PINNED_RUSTUP_HOME),
                "path": f"{builder.PINNED_CARGO_HOME / 'bin'}:{builder.FIXED_HOST_BUILD_PATH}",
                "rustup_bin": str(builder.PINNED_CARGO_HOME / "bin"),
                "ambient_path_inherited": False,
                "ambient_cargo_home_inherited": False,
                "ambient_rustup_home_inherited": False,
            },
            "rustup": {
                "path": str(builder.PINNED_CARGO_HOME / "bin" / "rustup"),
                "resolved_path": "/opt/rustup-init",
                "sha256": "1" * 64,
            },
            "rustc": {
                "sysroot": f"/opt/rustup/toolchains/{builder.PINNED_TOOLCHAIN}-x86_64-unknown-linux-musl",
                "version": {
                    "release": "1.99.0-nightly",
                    "commit_hash": "2" * 40,
                    "commit_date": "2026-07-23",
                    "host": builder.TARGET,
                },
            },
            "llvm_target_tools": {
                name: {
                    "path": f"/opt/rustup/toolchains/{builder.PINNED_TOOLCHAIN}-x86_64-unknown-linux-musl/lib/rustlib/{builder.TARGET}/bin/{name}",
                    "resolved_path": f"/opt/rustup/toolchains/{builder.PINNED_TOOLCHAIN}-x86_64-unknown-linux-musl/lib/rustlib/{builder.TARGET}/bin/{name}",
                    "sha256": "3" * 64,
                }
                for name in builder.PINNED_TARGET_TOOLS
            },
        }

    def materialize_static_driver_sysroot(self, root: Path) -> Path:
        (root / "bin").mkdir(parents=True)
        (root / "usr" / "include").mkdir(parents=True)
        (root / "usr" / "include" / "stdint.h").write_text("\n", encoding="utf-8")
        for relative in driver.REQUIRED_RUNTIME_PATHS:
            artifact = root / relative
            artifact.parent.mkdir(parents=True, exist_ok=True)
            artifact.write_bytes(b"owned\n")
        builder.write_json(root / "share/crabc/crt.provenance.json", {
            "hardening_profile": "compatibility",
            "objects": {"rcrt1.o": {"sha256": builder.sha256_file(root / "usr/lib/rcrt1.o")}},
        })
        installed = root / "bin" / "crabc-cc"
        builder.install_static_driver(installed)
        payload_hashes = builder.regular_file_hashes(root)
        builder.write_json(
            root / "share" / "crabc" / "manifest.json",
            builder.installed_manifest(payload_hashes, self.example_producer_tools(), source_sha256="a" * 64),
        )
        return installed

    def test_arm_static_driver_validates_crt_and_required_runtime_before_planning(self):
        for mutation in ("crt", "header", "runtime"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / "product"
                self.materialize_static_driver_sysroot(root)
                manifest_path = root / "share/crabc/manifest.json"
                manifest = json.loads(manifest_path.read_text())
                manifest["format"] = "crabc-aarch64-owned-static-sysroot-v1"
                manifest["target"] = "aarch64-unknown-linux-musl"
                manifest["sealed_static_driver"]["format"] = "crabc-aarch64-sealed-static-driver-v1"
                if mutation == "crt":
                    path = root / "share/crabc/crt.provenance.json"
                    receipt = json.loads(path.read_text())
                    receipt["objects"]["rcrt1.o"]["sha256"] = "0" * 64
                    builder.write_json(path, receipt)
                elif mutation == "header":
                    (root / "usr/include/stdint.h").unlink()
                    (root / "usr/include").rmdir()
                else:
                    (root / "usr/lib/libc.a").unlink()
                manifest["installed"]["files"] = builder.regular_file_hashes(
                    root, exclude=frozenset({driver.MANIFEST_RELATIVE_PATH}))
                builder.write_json(manifest_path, manifest)
                with self.assertRaises(driver.DriverError):
                    driver.validate_installed_runtime(root, architecture="aarch64")

    def test_static_c_abi_root_uses_complete_complex_leaf_without_legacy_projection(self) -> None:
        """The installed libc build must not define cproj* from two x86 leaves."""

        static_root = (
            ROOT / "libc" / "src" / "c_abi" / "x86_64" / "static_c_abi.rs"
        ).read_text(encoding="utf-8")
        self.assertIn(
            '#[path = "math_complex_complete.rs"]\nmod math_complex_complete;',
            static_root,
        )
        self.assertNotIn(
            '#[path = "complex_projection.rs"]\nmod complex_projection;',
            static_root,
        )

    def test_fixed_graph_dlfcn_import_stub_has_an_allocated_text_section(self) -> None:
        """Static links must not place a callable weak-import stub in GNU-stack."""

        dlfcn_source = (
            ROOT / "libc" / "src" / "c_abi" / "x86_64" / "fixed_graph_dlfcn.rs"
        ).read_text(encoding="utf-8")
        self.assertIn(
            '".section .text.__crabc_x86_fixed_graph_dlfcn_record,\\\"ax\\\",@progbits",',
            dlfcn_source,
        )
        self.assertIn(
            '"__crabc_x86_fixed_graph_dlfcn_record:",',
            dlfcn_source,
        )

    def test_libc_member_classification_separates_owned_and_stock_runtime_members(self) -> None:
        selected, excluded = builder.classify_libc_members(
            (
                "c.one.rcgu.o",
                "c.two.rcgu.o",
                "compiler_builtins-abc.rcgu.o",
                "core-312879cb10d0e978.core.7a0be3b8ae74ffc7-cgu.0.rcgu.o",
                "45c91108d938afe8-addvdi3.o",
            )
        )
        self.assertEqual(selected, ("c.one.rcgu.o", "c.two.rcgu.o"))
        self.assertEqual(
            excluded,
            (
                "compiler_builtins-abc.rcgu.o",
                "core-312879cb10d0e978.core.7a0be3b8ae74ffc7-cgu.0.rcgu.o",
                "45c91108d938afe8-addvdi3.o",
            ),
        )

    def test_aarch64_compiler_rt_members_are_excluded_only_for_aarch64(self) -> None:
        members = ("c.one.rcgu.o", "compiler_builtins-abc.rcgu.o", "45c91108d938afe8-addvdi3.o",
                   "7fe4ddd815fa1580-lse_cas1_acq_rel.o", "e487abff90d50251-aarch64.o")
        selected, excluded = builder.classify_libc_members(members, architecture="aarch64")
        self.assertEqual(selected, members[:1])
        self.assertEqual(excluded, members[1:])
        with self.assertRaises(builder.BuildError):
            builder.classify_libc_members(members)

    def test_libc_member_classification_fails_closed_on_foreign_runtime_input(self) -> None:
        with self.assertRaisesRegex(builder.BuildError, "unclassified target-runtime"):
            builder.classify_libc_members(
                (
                    "c.one.rcgu.o",
                    "compiler_builtins-abc.rcgu.o",
                    "core-312879cb10d0e978.core.7a0be3b8ae74ffc7-cgu.0.rcgu.o",
                    "45c91108d938afe8-addvdi3.o",
                    "crtbegin.o",
                )
            )

    def test_libc_member_classification_rejects_path_like_archive_members(self) -> None:
        """Archive extraction must never receive a member path outside its private root."""

        with self.assertRaisesRegex(builder.BuildError, "unsafe member path"):
            builder.classify_libc_members(
                (
                    "c.one.rcgu.o",
                    "c.dir/../../outside.rcgu.o",
                    "compiler_builtins-abc.rcgu.o",
                    "core-312879cb10d0e978.core.7a0be3b8ae74ffc7-cgu.0.rcgu.o",
                    "45c91108d938afe8-addvdi3.o",
                )
            )

    def test_libc_member_classification_reserves_the_c_allocator_member_name(self) -> None:
        members = (
            "c.one.rcgu.o",
            "compiler_builtins-abc.rcgu.o",
            "45c91108d938afe8-addvdi3.o",
        )
        selected, excluded = builder.classify_libc_members(members)
        self.assertEqual(selected, ("c.one.rcgu.o",))
        self.assertEqual(excluded, members[1:])
        for roster in (members + (builder.C_ALLOCATOR_MEMBER,), members + ("1234-static.o",)):
            with self.subTest(roster=roster):
                with self.assertRaises(builder.BuildError):
                    builder.classify_libc_members(roster)

    def test_installed_archive_appends_the_compiled_c_allocator_as_its_last_member(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "cargo-libc.a"
            allocator = root / "compiled.o"
            allocator.write_bytes(b"pinned mimalloc object")
            output = root / "installed/libc.a"
            archived: list[list[str]] = []

            def fake_run(command: list[str], **kwargs: object) -> bytes:
                if command[1] == "t" and command[2] == str(source):
                    return b"c.libc-module.rcgu.o\ncompiler_builtins-abc.rcgu.o\n45c91108d938afe8-addvdi3.o\n"
                if command[1] == "x":
                    for name in command[3:]:
                        (Path(kwargs["cwd"]) / name).write_bytes(b"rust member")
                    return b""
                if command[1] == "rcsD":
                    archived.append([Path(item).name for item in command[3:]])
                    self.assertEqual(Path(command[-1]).read_bytes(), b"pinned mimalloc object")
                    Path(command[2]).write_bytes(b"rebuilt archive")
                    return b""
                if command[1] == "t":
                    return f"c.libc-module.rcgu.o\n{builder.C_ALLOCATOR_MEMBER}\n".encode()
                raise AssertionError(command)

            with mock.patch.object(builder, "run", side_effect=fake_run), \
                    mock.patch.object(builder, "archive_defined_symbols",
                                      return_value=set(builder.REQUIRED_LIBC_SYMBOLS)):
                result = builder.rebuild_libc_archive(
                    source, output, llvm_ar="llvm-ar", llvm_nm="llvm-nm", allocator_object=allocator,
                )
            self.assertEqual(archived, [["c.libc-module.rcgu.o", builder.C_ALLOCATOR_MEMBER]])
            self.assertEqual(result["selected_members"][-1],
                             {"name": builder.C_ALLOCATOR_MEMBER, "sha256": builder.sha256_file(allocator)})

    def c_allocator_fixture(self, root: Path, *, version: int = 30500, pin: dict[str, str] | None = None):
        source = root / "extracted/mimalloc-3.5.0"
        (source / "include").mkdir(parents=True)
        (source / "src").mkdir()
        (source / "include/mimalloc.h").write_text(f"#define MI_MALLOC_VERSION {version}\n", encoding="utf-8")
        (source / "src/static.c").write_text("int fixture;\n", encoding="utf-8")
        pinned = {"version": "3.5.0", "tag": "v3.5.0", "revision": builder.C_ALLOCATOR_PIN["revision"],
                  "sha256": builder.C_ALLOCATOR_PIN["archive_sha256"], "archive_root": "mimalloc-3.5.0"}
        pinned.update(pin or {})

        class Helpers:
            HarnessError = RuntimeError

            @staticmethod
            def load_pin():
                return pinned

            @staticmethod
            def fetch_archive(value, *, offline):
                return root / "archive.tar.gz"

            @staticmethod
            def safe_extract(archive, destination, archive_root):
                return source

        return source, Helpers

    def test_c_allocator_compiles_only_the_authenticated_pinned_source_and_project_headers(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            checkout = Path(temporary)
            header = checkout / "include/stdint.h"
            header.parent.mkdir()
            header.write_text("typedef int fixture;\n", encoding="utf-8")
            source, helpers = self.c_allocator_fixture(checkout)
            reads = [source / "src/static.c", header]
            compiled = b"object"

            def fake_run(command: list[str], **kwargs: object) -> bytes:
                output = Path(command[command.index("-o") + 1])
                output.write_bytes(compiled)
                Path(command[command.index("-MF") + 1]).write_text(
                    f"{output}: " + " ".join(map(str, reads)) + "\n", encoding="utf-8")
                return b""

            with mock.patch.object(builder, "ROOT", checkout), \
                    mock.patch.object(builder, "_allocator_perf_helpers", return_value=helpers), \
                    mock.patch.object(builder, "run", side_effect=fake_run), \
                    mock.patch.object(builder, "executable_identity", return_value={"path": str(builder.C_ALLOCATOR_COMPILER)}):
                flags = ["-nostdinc", "-isystem", str(checkout / "include")]
                obj, record = builder.compile_c_allocator(checkout / "c-allocator", flags, profile="release")
                self.assertEqual(obj.name, builder.C_ALLOCATOR_MEMBER)
                self.assertEqual(record["upstream"], builder.C_ALLOCATOR_PIN)
                self.assertEqual(record["mi_malloc_version"], 30500)
                self.assertEqual(set(record["source_and_header_sha256"]),
                                 {"mimalloc-3.5.0/src/static.c", "include/stdint.h"})
                self.assertIn("$CRABC_C_ALLOCATOR/mimalloc-v3.5.0-static.o", record["compile_command"])
                self.assertEqual(record["compile_command"][1], "-O3")
                _, debug = builder.compile_c_allocator(checkout / "c-allocator-debug", flags, profile="debug")
                self.assertEqual(debug["compile_command"][1], "-O0")
                with self.assertRaisesRegex(builder.BuildError, "unknown C allocator build profile"):
                    builder.compile_c_allocator(checkout / "c-allocator-unknown", flags, profile="fast")

                ambient = checkout / "ambient.h"
                ambient.write_text("ambient\n", encoding="utf-8")
                reads.append(ambient)
                with self.assertRaisesRegex(builder.BuildError, "outside the project and pinned source"):
                    builder.compile_c_allocator(checkout / "c-allocator-ambient", flags, profile="release")
                reads[:] = [header]
                with self.assertRaisesRegex(builder.BuildError, "lacks its pinned translation unit"):
                    builder.compile_c_allocator(checkout / "c-allocator-no-source", flags, profile="release")
                compiled = b"object\0GCC: (Alpine 15.2.0) 15.2.0\0"
                with self.assertRaisesRegex(builder.BuildError, "built by GCC"):
                    builder.compile_c_allocator(checkout / "c-allocator-gcc", flags, profile="release")

    def test_c_allocator_rejects_another_upstream_or_version(self) -> None:
        for label, version, pin, message in (
            ("version macro", 30302, None, "MI_MALLOC_VERSION 30500"),
            ("archive digest", 30500, {"sha256": "0" * 64}, "not the accepted C allocator pin"),
            ("revision", 30500, {"revision": "1" * 40}, "not the accepted C allocator pin"),
        ):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temporary:
                checkout = Path(temporary)
                _, helpers = self.c_allocator_fixture(checkout, version=version, pin=pin)
                with mock.patch.object(builder, "_allocator_perf_helpers", return_value=helpers), \
                        mock.patch.object(builder, "run", side_effect=AssertionError("compiled")):
                    with self.assertRaisesRegex(builder.BuildError, message):
                        builder.compile_c_allocator(checkout / "c-allocator", [], profile="release")

    def test_owned_mimalloc_lifecycle_profile_rejects_unpaired_or_duplicate_entries(self) -> None:
        """The producer may suppress C hooks only with one Rust replacement pair."""

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            allocator = root / builder.C_ALLOCATOR_MEMBER
            raw_libc = root / "libc.a"
            allocator.write_bytes(b"object")
            raw_libc.write_bytes(b"raw libc")
            command = ("cargo", "rustc", "--cfg", builder.MIMALLOC_LIFECYCLE_RUST_CFG)
            c_flags = (builder.MIMALLOC_LIFECYCLE_C_FLAG,)

            def profile(flags, cargo):
                return builder.owned_mimalloc_lifecycle_profile(
                    flags, cargo, allocator, raw_libc, llvm_nm="nm", llvm_objdump="objdump")

            with self.assertRaisesRegex(builder.BuildError, "C profile"):
                profile((), command)
            with self.assertRaisesRegex(builder.BuildError, "C profile"):
                profile(c_flags * 2, command)
            with self.assertRaisesRegex(builder.BuildError, "Rust cfg"):
                profile(c_flags, ("cargo", "rustc"))
            with self.assertRaisesRegex(builder.BuildError, "Rust cfg"):
                profile(c_flags, (*command, "--cfg", builder.MIMALLOC_LIFECYCLE_RUST_CFG))

            def run_with(symbols: bytes, shim_symbols: bytes, sections: bytes = b"Sections:\n",
                         rust_definitions: set[str] = frozenset()) -> object:
                def fake_run(command: list[str], **kwargs: object) -> bytes:
                    if command[:2] == ["objdump", "--section-headers"]:
                        return sections
                    if command == ["nm", str(allocator)]:
                        return symbols
                    if command == ["nm", "--defined-only", str(raw_libc)]:
                        return shim_symbols
                    raise AssertionError(command)

                with mock.patch.object(builder, "run", side_effect=fake_run), \
                        mock.patch.object(builder, "archive_defined_symbols", return_value=set(rust_definitions)):
                    return profile(c_flags, command)

            entries = (
                f"0000 d {builder.MIMALLOC_LIFECYCLE_INIT_SYMBOL}\n"
                f"0008 d {builder.MIMALLOC_LIFECYCLE_FINI_SYMBOL}\n"
            ).encode()
            self.assertEqual(run_with(b"", entries)["backend_implicit_attach_detach"], "absent")
            with self.assertRaisesRegex(builder.BuildError, "implicit process attach"):
                run_with(b"0000 t mi_process_attach\n", entries)
            with self.assertRaisesRegex(builder.BuildError, "implicit process attach"):
                run_with(b"", entries, b"  8 .init_array\n")
            with self.assertRaisesRegex(builder.BuildError, "Cargo libc defines C mimalloc"):
                run_with(b"", entries, rust_definitions={"mi_malloc"})
            for symbol in (builder.MIMALLOC_LIFECYCLE_INIT_SYMBOL, builder.MIMALLOC_LIFECYCLE_FINI_SYMBOL):
                with self.subTest(duplicate=symbol), self.assertRaisesRegex(builder.BuildError, "exactly one"):
                    run_with(b"", entries + f"0010 d {symbol}\n".encode())
                globally_bound_entries = entries.replace(
                    f" d {symbol}\n".encode(), f" D {symbol}\n".encode(),
                )
                with self.subTest(globally_bound=symbol), self.assertRaisesRegex(builder.BuildError, "local-data"):
                    run_with(b"", globally_bound_entries)

    def test_regular_tree_materialization_rejects_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            (source / "header.h").write_text("#define VALUE 1\n", encoding="utf-8")
            (source / "alias.h").symlink_to("header.h")
            with self.assertRaisesRegex(builder.BuildError, "contains a symlink"):
                builder.copy_regular_tree(source, root / "installed")

    def test_remove_owned_output_requires_exact_marker(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "output"
            marker = root / "share" / "crabc" / "manifest.json"
            marker.parent.mkdir(parents=True)
            marker.write_text("{}\n", encoding="utf-8")
            with self.assertRaisesRegex(builder.BuildError, "unrecognized output"):
                builder.remove_owned_output(root)
            marker.write_text(
                json.dumps({"format": builder.FORMAT, "target": builder.TARGET}) + "\n",
                encoding="utf-8",
            )
            builder.remove_owned_output(root)
            self.assertFalse(root.exists())

    def test_manifest_contract_names_installed_inputs_and_non_promotion_scope(self) -> None:
        producer_tools = self.example_producer_tools()
        manifest = builder.installed_manifest({"usr/lib/crt1.o": "0" * 64}, producer_tools,
                                              source_sha256="a" * 64)
        self.assertEqual(manifest["source_sha256"], "a" * 64)
        self.assertEqual(manifest["format"], builder.FORMAT)
        self.assertEqual(manifest["target"], builder.TARGET)
        self.assertEqual(manifest["toolchain"], builder.PINNED_TOOLCHAIN)
        self.assertEqual(manifest["producer_tools"], producer_tools)

        self.assertEqual(
            manifest["package"],
            {
                "format": "crabc-x86-64-owned-static-sysroot-package/v1",
                "archive_root": "crabc-x86_64-owned-static-sysroot",
            },
        )
        self.assertEqual(
            manifest["scope"],
            "private-static-pthread-tls-consumer-slice-not-family-completion-not-public-support",
        )
        self.assertEqual(
            manifest["installed"]["files"],
            {"usr/lib/crt1.o": "0" * 64},
        )
        self.assertEqual(manifest["installed"]["sealed_static_driver"], "bin/crabc-cc")
        self.assertEqual(
            manifest["sealed_static_driver"]["status"],
            "planned-owned-static-product-seed-not-family-completion-not-public-support",
        )
        self.assertEqual(
            manifest["sealed_static_driver"]["modes"],
            [
                {"id": "static-et-exec", "elf_type": "ET_EXEC", "crt_object": "crt1.o"},
                {"id": "static-pie", "elf_type": "ET_DYN", "crt_object": "rcrt1.o"},
            ],
        )
        self.assertIn(
            "declared static-product coverage suite",
            manifest["sealed_static_driver"]["not_proven_by_this_seed"],
        )
        self.assertEqual(
            manifest["purity"]["target_runtime_inputs"],
            list(builder.TARGET_RUNTIME_INPUTS),
        )
        for item in (
            "dynamic loader or PT_INTERP",
            "complete compiler-helper closure",
            "sysroot.static-tls family completion",
            "sysroot.owned-artifact family completion",
            "x86-64 promotion or public support",
        ):
            self.assertIn(item, manifest["not_selected"])

    def test_source_change_during_build_prevents_product_publication(self) -> None:
        scratch = ROOT / ".work/x86_64/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary:
            output = Path(temporary) / "installed"
            with mock.patch.object(builder, "assert_native_target"), \
                 mock.patch.object(builder, "build_runtime_inputs", return_value={}), \
                 mock.patch.object(builder, "assemble", return_value={"source_sha256": "a" * 64}), \
                 mock.patch.object(builder.source_seal, "product_source_digest",
                                   side_effect=["a" * 64, "b" * 64]):
                with self.assertRaisesRegex(builder.BuildError, "source changed during build"):
                    builder.build(output)
            self.assertFalse(output.exists())

    def test_static_native_dependencies_receive_the_initial_exec_tls_model(self) -> None:
        commands = []
        class CargoCaptured(Exception):
            pass
        def capture(command, **_):
            commands.append(command)
            raise CargoCaptured()
        tools = {"rustup": {"path": "/opt/cargo/bin/rustup"},
                 "rustc": {"sysroot": "/opt/rustup/test-sysroot"}}
        scratch = ROOT / ".work/x86_64/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary, \
             mock.patch.object(builder, "resolve_pinned_producer_tools", return_value=tools), \
             mock.patch.object(builder, "producer_tool_path", return_value="/usr/bin/ar"), \
             mock.patch.object(builder, "executable_identity", return_value={"path": "/usr/bin/objcopy"}), \
             mock.patch.object(builder, "deterministic_environment", return_value={}), \
             mock.patch.object(builder, "allocator_dependency_graph", return_value={}), \
             mock.patch.object(builder, "run", side_effect=capture):
            for backend in ("native-shadow", "bitmap"):
                with self.assertRaises(CargoCaptured):
                    builder.build_runtime_inputs(Path(temporary), allocator_backend=backend)
        # Cargo options before its rustc separator govern target dependencies;
        # the final crate's own rustc arguments cannot select their TLS model.
        for command in commands:
            cargo = command[:command.index("--")]
            configs = [tomllib.loads(cargo[index + 1])
                       for index, argument in enumerate(cargo) if argument == "--config"]
            flags = next((config["target"][builder.TARGET]["rustflags"]
                          for config in configs if "target" in config), [])
            self.assertIn("-Ztls-model=initial-exec", flags)
            self.assertIn(["-C", "link-dead-code"],
                          [flags[index:index + 2] for index in range(len(flags) - 1)])
        self.assertIn("x86-owned-static-runtime", commands[1])
        self.assertNotIn(builder.MIMALLOC_LIFECYCLE_RUST_CFG, commands[1])

    def test_producer_state_stays_in_checkout_without_changing_pinned_tools(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            checkout = Path(temporary) / "checkout"
            checkout.mkdir()
            with mock.patch.object(builder, "ROOT", checkout):
                environment = builder.deterministic_environment()
            for name, child in (("CARGO_HOME", "cargo"), ("TMPDIR", "tmp")):
                self.assertEqual(
                    environment.get(name), str(checkout / ".work" / "x86_64" / child)
                )
                self.assertTrue(Path(environment[name]).is_dir())
            self.assertEqual(environment["RUSTUP_HOME"], str(builder.PINNED_RUSTUP_HOME))
            self.assertEqual(
                environment["PATH"],
                f"{builder.PINNED_CARGO_HOME / 'bin'}:{builder.FIXED_HOST_BUILD_PATH}",
            )

    def test_producer_state_rejects_symlink_escape_before_creating_directories(self) -> None:
        for relative in (".work", ".work/x86_64", ".work/x86_64/cargo", ".work/x86_64/tmp"):
            with self.subTest(relative=relative), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                checkout = root / "checkout"
                outside = root / "outside"
                checkout.mkdir()
                outside.mkdir()
                link = checkout / relative
                link.parent.mkdir(parents=True, exist_ok=True)
                link.symlink_to(outside, target_is_directory=True)
                with mock.patch.object(builder, "ROOT", checkout):
                    with self.assertRaisesRegex(builder.BuildError, "build state escapes"):
                        builder.deterministic_environment()
                self.assertEqual(list(outside.iterdir()), [])
                if relative.endswith("/tmp"):
                    self.assertFalse((checkout / ".work/x86_64/cargo").exists())

    def test_deterministic_environment_removes_ambient_target_search_and_tools(self) -> None:
        names = (
            "PATH",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "HOME",
            "CPATH",
            "LIBRARY_PATH",
            "COMPILER_PATH",
            "GCC_EXEC_PREFIX",
            "RUSTFLAGS",
            "CARGO_BUILD_RUSTFLAGS",
            "RUSTC",
            "RUSTC_WRAPPER",
            "RUSTC_WORKSPACE_WRAPPER",
            "CC",
            "CFLAGS_x86_64_unknown_linux_musl",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER",
        )
        previous = {name: builder.os.environ.get(name) for name in names}
        try:
            for name in names:
                builder.os.environ[name] = "/ambient/target/input"
            environment = builder.deterministic_environment()
        finally:
            for name, value in previous.items():
                if value is None:
                    builder.os.environ.pop(name, None)
                else:
                    builder.os.environ[name] = value
        for name in names:
            if name not in {"PATH", "CARGO_HOME", "RUSTUP_HOME", *builder.native_build_tools.environment()}:
                self.assertNotIn(name, environment)
        self.assertEqual(
            environment,
            {
                **builder.native_build_tools.environment(),
                "CARGO_HOME": str(builder.ROOT / ".work/x86_64/cargo"),
                "TMPDIR": str(builder.ROOT / ".work/x86_64/tmp"),
                "RUSTUP_HOME": str(builder.PINNED_RUSTUP_HOME),
                "PATH": f"{builder.PINNED_CARGO_HOME / 'bin'}:{builder.FIXED_HOST_BUILD_PATH}",
                "CARGO_INCREMENTAL": "0",
                "LC_ALL": "C",
                "SOURCE_DATE_EPOCH": "1",
                "TZ": "UTC",
                "PYTHONDONTWRITEBYTECODE": "1",
            },
        )

    def test_pinned_producer_tools_ignore_ambient_paths_and_record_hashed_identities(self) -> None:
        """The static producer may use only the fixed nightly installation."""

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cargo_home = root / "cargo"
            rustup_home = root / "rustup"
            rustup = cargo_home / "bin" / "rustup"
            rustup.parent.mkdir(parents=True)
            rustup.write_text("#!/bin/sh\n", encoding="utf-8")
            rustup.chmod(0o755)
            sysroot = rustup_home / "toolchains" / (
                f"{builder.PINNED_TOOLCHAIN}-x86_64-unknown-linux-musl"
            )
            target_bin = sysroot / "lib" / "rustlib" / builder.TARGET / "bin"
            target_bin.mkdir(parents=True)
            (sysroot / "bin").mkdir()
            (sysroot / "bin/rustc").write_text("rustc")
            (sysroot / "bin/rustc").chmod(0o755)
            image_tools = {}
            for name in ("KACHE", "MOLD", "CARGO_LINKER"):
                path = root / name
                path.write_text(name)
                path.chmod(0o755)
                image_tools[name] = path
            for name in builder.PINNED_TARGET_TOOLS:
                tool = target_bin / name
                tool.write_text(f"{name}\n", encoding="utf-8")
                tool.chmod(0o755)

            calls: list[tuple[list[str], dict[str, object]]] = []

            def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                calls.append((command, kwargs))
                if command[-2:] == ["--print", "sysroot"]:
                    return subprocess.CompletedProcess(command, 0, f"{sysroot}\n", "")
                self.assertEqual(command[-1], "-Vv")
                return subprocess.CompletedProcess(
                    command,
                    0,
                    "binary: rustc\n"
                    "commit-hash: " + "a" * 40 + "\n"
                    "commit-date: 2026-07-23\n"
                    f"host: {builder.TARGET}\n"
                    "release: 1.99.0-nightly\n",
                    "",
                )

            with (
                mock.patch.dict(
                    builder.os.environ,
                    {
                        "PATH": "/ambient/bin",
                        "CARGO_HOME": "/ambient/cargo",
                        "RUSTUP_HOME": "/ambient/rustup",
                    },
                    clear=False,
                ),
                mock.patch.multiple(builder.native_build_tools, **image_tools),
                mock.patch.object(builder, "PINNED_CARGO_HOME", cargo_home),
                mock.patch.object(builder, "PINNED_RUSTUP_HOME", rustup_home),
                mock.patch.object(builder.subprocess, "run", side_effect=fake_run),
                mock.patch.object(
                    builder.shutil,
                    "which",
                    side_effect=AssertionError("the builder must not search ambient PATH"),
                ),
            ):
                producer_tools = builder.resolve_pinned_producer_tools()
                fixed_environment = builder.native_build_tools.environment()

            self.assertEqual(
                producer_tools["selection"],
                {
                    "cargo_home": "$CRABC_SOURCE/.work/x86_64/cargo",
                    "rustup_home": str(rustup_home),
                    "path": f"{cargo_home / 'bin'}:{builder.FIXED_HOST_BUILD_PATH}",
                    "rustup_bin": str(cargo_home / "bin"),
                    "ambient_path_inherited": False,
                    "ambient_cargo_home_inherited": False,
                    "ambient_rustup_home_inherited": False,
                },
            )
            self.assertEqual(producer_tools["rustup"]["path"], str(rustup))
            self.assertEqual(producer_tools["rustc"]["sysroot"], str(sysroot))
            self.assertEqual(
                producer_tools["rustc"]["version"]["commit_hash"], "a" * 40
            )
            for name in builder.PINNED_TARGET_TOOLS:
                identity = producer_tools["llvm_target_tools"][name]
                self.assertEqual(identity["path"], str(target_bin / name))
                self.assertEqual(identity["sha256"], builder.sha256_file(target_bin / name))
            self.assertEqual(len(calls), 2)
            for command, kwargs in calls:
                self.assertEqual(
                    command[:4],
                    [str(rustup), "run", builder.PINNED_TOOLCHAIN, "rustc"],
                )
                self.assertEqual(
                    kwargs["env"],
                    {
                        **fixed_environment,
                "CARGO_HOME": str(builder.ROOT / ".work/x86_64/cargo"),
                        "TMPDIR": str(builder.ROOT / ".work/x86_64/tmp"),
                        "RUSTUP_HOME": str(rustup_home),
                        "PATH": f"{cargo_home / 'bin'}:{builder.FIXED_HOST_BUILD_PATH}",
                        "CARGO_INCREMENTAL": "0",
                        "LC_ALL": "C",
                        "SOURCE_DATE_EPOCH": "1",
                        "TZ": "UTC",
                        "PYTHONDONTWRITEBYTECODE": "1",
                    },
                )

    def test_pinned_target_tool_rejects_a_symlink_outside_the_selected_sysroot(self) -> None:
        """A nightly target-tool name may not resolve into an ambient directory."""

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sysroot = root / "toolchains" / (
                f"{builder.PINNED_TOOLCHAIN}-x86_64-unknown-linux-musl"
            )
            target_bin = sysroot / "lib" / "rustlib" / builder.TARGET / "bin"
            target_bin.mkdir(parents=True)
            ambient_tool = root / "ambient-llvm-ar"
            ambient_tool.write_text("ambient\n", encoding="utf-8")
            ambient_tool.chmod(0o755)
            (target_bin / "llvm-ar").symlink_to(ambient_tool)

            with self.assertRaisesRegex(builder.BuildError, "escapes its pinned toolchain root"):
                builder.pinned_target_tool(sysroot, "llvm-ar")

    def test_producer_tool_provenance_is_persisted_in_the_build_record(self) -> None:
        producer_tools = self.example_producer_tools()
        record = builder.build_commands_record(["rustup", "run", builder.PINNED_TOOLCHAIN], producer_tools)
        self.assertEqual(record["producer_tools"], producer_tools)
        self.assertEqual(record["target"], builder.TARGET)

    def test_static_driver_plan_selects_only_owned_et_exec_or_static_pie_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "sysroot"
            installed = self.materialize_static_driver_sysroot(root)
            self.assertTrue(os.access(installed, os.X_OK))

            for mode, elf_type, crt in (
                ("-static", "ET_EXEC", "crt1.o"),
                ("-static-pie", "ET_DYN", "rcrt1.o"),
            ):
                with self.subTest(mode=mode):
                    completed = subprocess.run(
                        [str(installed), "--print-link-plan", mode],
                        check=False,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                    )
                    self.assertEqual(completed.returncode, 0, completed.stderr)
                    plan = json.loads(completed.stdout)
                    self.assertEqual(plan["mode"]["elf_type"], elf_type)
                    self.assertEqual(plan["mode"]["crt_object"], crt)
                    self.assertEqual(plan["headers"], str(root / "usr" / "include"))
                    self.assertIn(str(root / "usr" / "lib" / crt), plan["linker"])
                    self.assertIn(str(root / "usr" / "lib" / "libc.a"), plan["linker"])
                    self.assertIn(
                        str(root / "usr" / "lib" / "libcrabc-builtins.a"), plan["linker"]
                    )
                    self.assertEqual("-pie" in plan["linker"], mode == "-static-pie")
                    self.assertIn("--gc-sections", plan["linker"])
                    self.assertIn(
                        "sysroot.static-tls family completion",
                        plan["not_proven_by_this_seed"],
                    )
                    self.assertNotIn(
                        "two-clean-build and extracted-install product reproducibility",
                        plan["not_proven_by_this_seed"],
                    )
                    for item in plan["linker"]:
                        if item.startswith("/"):
                            self.assertTrue(item.startswith(str(root)), item)

    def test_static_driver_rejects_a_manifest_hash_mismatch_before_printing_a_plan(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "sysroot"
            installed = self.materialize_static_driver_sysroot(root)
            (root / "usr" / "lib" / "libc.a").write_bytes(b"tampered\n")
            completed = subprocess.run(
                [str(installed), "--print-link-plan", "-static"],
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(completed.returncode, 1)
            self.assertEqual(completed.stdout, "")
            self.assertIn("payload hash mismatch: usr/lib/libc.a", completed.stderr)

    def test_static_driver_rejects_a_missing_or_malformed_source_seal_before_planning(self) -> None:
        scratch = ROOT / ".work/x86_64/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary:
            for name, replacement in (("missing", None), ("malformed", "z" * 64)):
                with self.subTest(name=name):
                    root = Path(temporary) / name
                    installed = self.materialize_static_driver_sysroot(root)
                    manifest_path = root / "share/crabc/manifest.json"
                    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                    if replacement is None:
                        del manifest["source_sha256"]
                    else:
                        manifest["source_sha256"] = replacement
                    builder.write_json(manifest_path, manifest)
                    completed = subprocess.run([str(installed), "--print-link-plan", "-static"],
                                               capture_output=True, text=True, check=False)
                    self.assertNotEqual(completed.returncode, 0)
                    self.assertIn("source seal", completed.stderr)

    def test_static_driver_rejects_undeclared_or_linked_installed_payload_before_planning(self) -> None:
        """An installed include path is closed to the manifest's regular-file payload."""

        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            external = workspace / "external.h"
            external.write_text("#define EXTERNAL_HEADER 1\n", encoding="utf-8")
            for label, install_extra, expected_error in (
                (
                    "undeclared-regular",
                    lambda header: header.write_text("#define EXTRA_HEADER 1\n", encoding="utf-8"),
                    "undeclared installed regular file: usr/include/extra.h",
                ),
                (
                    "linked",
                    lambda header: header.symlink_to(external),
                    "installed tree contains a symlink: usr/include/extra.h",
                ),
            ):
                with self.subTest(label=label):
                    root = workspace / label / "sysroot"
                    installed = self.materialize_static_driver_sysroot(root)
                    install_extra(root / "usr" / "include" / "extra.h")
                    completed = subprocess.run(
                        [str(installed), "--print-link-plan", "-static"],
                        check=False,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                    )
                    self.assertEqual(completed.returncode, 1)
                    self.assertEqual(completed.stdout, "")
                    self.assertIn(expected_error, completed.stderr)

    def native_static_fixture(self, root: Path) -> dict:
        self.materialize_static_driver_sysroot(root)
        path = root / "share/crabc/manifest.json"
        manifest = json.loads(path.read_text())
        if ARCH == "aarch64":
            manifest["format"] = combined.PRODUCT_FORMATS["static"]
            manifest["target"] = combined.TARGET
            manifest["sealed_static_driver"]["format"] = "crabc-aarch64-sealed-static-driver-v1"
            builder.write_json(path, manifest)
        return manifest

    def materialize_combined_static_driver_sysroot(self, workspace: Path) -> Path:
        """Compose a small static product with a small dynamic one; return the tree."""

        static = workspace / "static"
        self.native_static_fixture(static)
        (static / "usr" / "lib" / "Scrt1.o").write_bytes(b"static unlinked Scrt1\n")
        static_manifest = json.loads((static / "share/crabc/manifest.json").read_text())
        static_manifest["installed"]["files"] = builder.regular_file_hashes(
            static, exclude=frozenset({driver.MANIFEST_RELATIVE_PATH}))
        builder.write_json(static / "share/crabc/manifest.json", static_manifest)
        dynamic = workspace / "dynamic"
        for relative, payload in (
            ("bin/crabc-cc-dynamic", b"dynamic driver\n"),
            (f"lib/ld-crabc-{ARCH}.so.1", b"shared libc\n" if ARCH == "aarch64" else b"loader\n"),
            ("usr/lib/libc.so", b"shared libc\n"),
            ("usr/lib/Scrt1.o", b"dynamic PIE entry\n"),
            ("usr/lib/crt1.o", b"owned\n"),
            ("usr/include/stdint.h", b"\n"),
            ("share/crabc/crabc_cc_static.py", DRIVER_SOURCE.read_bytes()),
            ("share/crabc/dynamic-product-state.json", json.dumps({
                "schema": "crabc.x86_64-owned-dynamic-materialization/v1",
                "source_sha256": "a" * 64,
                **({"allocator_backend": "accepted-c", "allocator_lifecycle_test_audit": False} if ARCH == "aarch64" else {}),
            }).encode()),
        ):
            path = dynamic / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
        aliases = builder.NativeRuntimeProfile.COMPATIBILITY.aliases_for_architecture(ARCH)
        for path, target in aliases.items():
            (dynamic / path).symlink_to(target)
        builder.write_json(dynamic / "share" / "crabc" / "manifest.json", {
            "schema": 1,
            "format": combined.PRODUCT_FORMATS["dynamic"], "target": combined.TARGET,
            "hardening_profile": "compatibility",
            "toolchain": builder.PINNED_TOOLCHAIN,
            "files": {path: digest for path, (digest, _) in combined.tree(dynamic)[0].items()},
            "symlinks": aliases,
        })
        output = workspace / "combined"
        combined.compose({"static": static, "dynamic": dynamic}, output)
        return output

    def test_static_driver_plans_both_static_modes_from_a_combined_sysroot(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = self.materialize_combined_static_driver_sysroot(Path(temporary))
            self.assertEqual((root / "usr/lib/Scrt1.o").read_bytes(), b"dynamic PIE entry\n")
            for mode, crt in (("-static", "crt1.o"), ("-static-pie", "rcrt1.o")):
                with self.subTest(mode=mode):
                    completed = subprocess.run(
                        [str(root / "bin" / "crabc-cc"), "--print-link-plan", mode],
                        check=False, capture_output=True, text=True,
                    )
                    self.assertEqual(completed.returncode, 0, completed.stderr)
                    plan = json.loads(completed.stdout)
                    self.assertEqual(plan["headers"], str(root / "usr" / "include"))
                    self.assertIn(str(root / "usr" / "lib" / crt), plan["linker"])
                    self.assertIn(str(root / "usr" / "lib" / "libc.a"), plan["linker"])

    def test_static_driver_rejects_combined_sysroot_drift_before_planning(self) -> None:
        """A self-consistent combined roster may not replace or move static payload."""

        def forge(root: Path, edit) -> None:
            path = root / driver.MANIFEST_RELATIVE_PATH
            record = json.loads(path.read_text(encoding="utf-8"))
            edit(root, record)
            path.write_text(json.dumps(record), encoding="utf-8")

        def substitute_libc(root: Path, record: dict) -> None:
            (root / "usr/lib/libc.a").write_bytes(b"foreign\n")
            record["files"]["usr/lib/libc.a"] = builder.sha256_file(root / "usr/lib/libc.a")

        def move_crt1(root: Path, record: dict) -> None:
            record["products"]["static"]["placements"]["usr/lib/crt1.o"] = "usr/lib/Scrt1.o"

        def drop_crt1(root: Path, record: dict) -> None:
            record["products"]["static"]["placements"]["usr/lib/crt1.o"] = None

        def stray_link(root: Path, record: dict) -> None:
            (root / "usr/include/extra.h").symlink_to("stdint.h")

        def retarget_alias(root: Path, record: dict) -> None:
            (root / f"lib/ld-musl-{ARCH}.so.1").unlink()
            (root / f"lib/ld-musl-{ARCH}.so.1").symlink_to(f"/lib/ld-musl-{ARCH}.so.1")

        def foreign_product(root: Path, record: dict) -> None:
            record["products"]["static"]["format"] = "other"

        def foreign_profile(root: Path, record: dict) -> None:
            path = root / "share/crabc/dynamic/manifest.json"
            embedded = json.loads(path.read_text())
            embedded["hardening_profile"] = "hardened"
            path.write_text(json.dumps(embedded))
            record["files"]["share/crabc/dynamic/manifest.json"] = builder.sha256_file(path)

        for label, edit, expected_error in (
            ("substitute", substitute_libc, "does not install static payload unchanged: usr/lib/libc.a"),
            ("move", move_crt1, "moved static payload: usr/lib/crt1.o"),
            ("drop", drop_crt1, "moved static payload: usr/lib/crt1.o"),
            ("link", stray_link, "contains a symlink: usr/include/extra.h"),
            ("alias", retarget_alias, "aliases differ"),
            ("product", foreign_product, "does not embed this static product"),
            ("profile", foreign_profile, "combined product profiles differ"),
        ):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temporary:
                root = self.materialize_combined_static_driver_sysroot(Path(temporary))
                forge(root, edit)
                completed = subprocess.run(
                    [str(root / "bin" / "crabc-cc"), "--print-link-plan", "-static"],
                    check=False, capture_output=True, text=True,
                )
                self.assertEqual(completed.returncode, 1)
                self.assertEqual(completed.stdout, "")
                self.assertIn(expected_error, completed.stderr)

    def test_static_driver_rejects_ambient_runtime_injection_before_invocation(self) -> None:
        for arguments in (
            ("-I", "/ambient/headers", "application.c"),
            ("-isystem", "/ambient/headers", "application.c"),
            ("-L/ambient/lib", "application.c"),
            ("-l:libc.a", "application.c"),
            ("-Wl,--dynamic-linker,/ambient/loader", "application.c"),
            ("-Wp,-include,/ambient/header.h", "application.c"),
            ("-Wp,-isystem,/ambient/headers", "application.c"),
            ("-Wa,--execstack", "application.c"),
            ("-Xlinker", "/ambient/loader", "application.c"),
            ("-shared", "application.c"),
            ("-rtlib=compiler-rt", "application.c"),
            ("/ambient/crt1.o",),
            ("/ambient/libgcc.o",),
            ("/ambient/compiler-rt.o",),
            ("-static", "-static-pie", "application.c"),
        ):
            with self.subTest(arguments=arguments):
                with self.assertRaisesRegex(driver.DriverError, "rejected|exactly one"):
                    driver.parse_invocation(arguments)

    def test_static_driver_keeps_warning_flags_but_rejects_phase_forwarding(self) -> None:
        """``-Wp``/``-Wa`` are compiler authority, not ``-W`` diagnostics."""

        invocation = driver.parse_invocation(
            (
                "-Wall",
                "-Werror",
                "-Wno-unused-parameter",
                "-Wpedantic",
                "-Walloca",
                "application.c",
            )
        )
        self.assertEqual(
            invocation.compiler_flags,
            ("-Wall", "-Werror", "-Wno-unused-parameter", "-Wpedantic", "-Walloca"),
        )
        for argument in (
            "-Wp,-include,/ambient/header.h",
            "-Wp,-isystem,/ambient/headers",
            "-Wa,--execstack",
        ):
            with self.subTest(argument=argument):
                with self.assertRaisesRegex(driver.DriverError, "rejected"):
                    driver.parse_invocation((argument, "application.c"))

    def test_static_driver_admits_only_native_relocatable_application_objects_before_planning(self) -> None:
        """A caller ``.o`` cannot make LLD reinterpret it as another input kind."""

        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            root = workspace / "sysroot"
            manifest = self.native_static_fixture(root) if ARCH == "aarch64" else None
            if ARCH != "aarch64":
                root.mkdir()
            source = workspace / "legitimate.c"
            source.write_text("int legitimate_object;\n", encoding="utf-8")
            legitimate = workspace / "legitimate.o"
            subprocess.run(
                [driver.compiler(), "-c", str(source), "-o", str(legitimate)],
                check=True,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(
                driver.require_x86_64_relocatable_object(root, legitimate, architecture=ARCH),
                legitimate.resolve(),
            )

            rejected: list[tuple[str, bytes]] = [
                ("linker-script.o", b"INPUT(/ambient/escape.o)\n"),
                ("thin-archive.o", b"!<thin>\n"),
                ("arbitrary.o", b"not an ELF object\n"),
            ]
            for name, payload in rejected:
                (workspace / name).write_bytes(payload)
            for name, elf_type, machine, section_types in (
                ("not-rel.o", 3, 183 if ARCH == "aarch64" else 62, ()),
                ("wrong-machine.o", 1, 62 if ARCH == "aarch64" else 183, ()),
                ("linker-options.o", 1, 183 if ARCH == "aarch64" else 62, (0x6FFF4C01,)),
                ("dependent-libraries.o", 1, 183 if ARCH == "aarch64" else 62, (0x6FFF4C04,)),
            ):
                self.write_elf64_relocatable(
                    workspace / name,
                    elf_type=elf_type,
                    machine=machine,
                    section_types=section_types,
                )
                rejected.append((name, b""))

            for name, _ in rejected:
                with self.subTest(name=name):
                    invocation = driver.parse_invocation(("-static", str(workspace / name)))
                    with mock.patch.object(
                        driver,
                        "materialize_link_plan",
                        side_effect=AssertionError("invalid object reached link planning"),
                    ) as link_plan:
                        with self.assertRaisesRegex(
                            driver.DriverError,
                            f"not a Linux/{ARCH.replace(chr(95), chr(45))} ELF64 ET_REL object|forbidden LLVM linker-control section",
                        ):
                            if ARCH == "aarch64":
                                driver.execute_aarch64(root, ["-static", str(workspace / name)], manifest)
                            else:
                                driver.execute(root, invocation)
                    link_plan.assert_not_called()

    def test_static_driver_rejects_normalized_output_input_aliases_before_work(self) -> None:
        """A receipt cannot hash an object after its output path has replaced it."""

        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            root = workspace / "sysroot"
            manifest = self.native_static_fixture(root) if ARCH == "aarch64" else None
            if ARCH != "aarch64":
                root.mkdir()
            source = workspace / "application.c"
            source.write_text("int application_object;\n", encoding="utf-8")
            object_path = workspace / "application.o"
            subprocess.run(
                [driver.compiler(), "-c", str(source), "-o", str(object_path)],
                check=True,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            original_cwd = Path.cwd()
            try:
                os.chdir(workspace)
                link_invocation = driver.parse_invocation(
                    (
                        "-static",
                        "--link-receipt",
                        "evidence.json",
                        "-o",
                        "./application.o",
                        "application.o",
                    )
                )
                with mock.patch.object(
                    driver,
                    "materialize_link_plan",
                    side_effect=AssertionError("output/input collision reached link planning"),
                ) as link_plan:
                    with self.assertRaisesRegex(
                        driver.DriverError, "output collides with admitted application input"
                    ):
                        if ARCH == "aarch64":
                            driver.execute_aarch64(root, ["-static", "--link-receipt", "evidence.json", "-o", "./application.o", "application.o"], manifest)
                        else:
                            driver.execute(root, link_invocation)
                link_plan.assert_not_called()

                hard_link = workspace / "same-inode.o"
                hard_link.hardlink_to(object_path)
                hard_link_invocation = driver.parse_invocation(
                    ("-static", "-o", str(hard_link), str(object_path))
                )
                with mock.patch.object(
                    driver,
                    "materialize_link_plan",
                    side_effect=AssertionError("hard-link alias reached link planning"),
                ) as link_plan:
                    with self.assertRaisesRegex(
                        driver.DriverError, "output collides with admitted application input"
                    ):
                        if ARCH == "aarch64":
                            driver.execute_aarch64(root, ["-static", "-o", str(hard_link), str(object_path)], manifest)
                        else:
                            driver.execute(root, hard_link_invocation)
                link_plan.assert_not_called()

                compile_invocation = driver.parse_invocation(
                    ("-c", "application.c", "-o", "./application.c")
                )
                with mock.patch.object(
                    driver,
                    "compile_source",
                    side_effect=AssertionError("output/input collision reached source compilation"),
                ) as compile_source:
                    with self.assertRaisesRegex(
                        driver.DriverError, "output collides with admitted application input"
                    ):
                        if ARCH == "aarch64":
                            driver.execute_aarch64(root, ["-c", "application.c", "-o", "./application.c"], manifest)
                        else:
                            driver.execute(root, compile_invocation)
                compile_source.assert_not_called()
            finally:
                os.chdir(original_cwd)

    def test_static_driver_nested_receipt_paths_resolve_from_receipt_directory(self) -> None:
        """A nested receipt identifies the same files after the invocation ends."""

        sys.path.insert(0, str(ROOT / "compat/x86_64"))
        import owned_posix_product_evidence as evidence

        scratch = ROOT / ".work/x86_64/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary:
            workspace = Path(temporary)
            root = workspace / "sysroot"
            self.materialize_static_driver_sysroot(root)
            (workspace / "nested/evidence").mkdir(parents=True)
            (workspace / "objects").mkdir()
            application = workspace / "objects/application.o"
            self.write_elf64_relocatable(application)
            linker = workspace / "ld.lld"
            linker.write_bytes(b"linker")
            output = workspace / "nested/application"
            output.write_bytes(b"ordinary output")
            receipt = Path("nested/evidence/link.json")
            previous = Path.cwd()
            try:
                os.chdir(workspace)
                map_path = receipt.with_suffix(".map")
                trace_path = receipt.with_suffix(".trace")
                map_path.write_bytes(b"ordinary map")
                trace_path.write_bytes(b"ordinary trace")
                driver.write_link_receipt(
                    root, driver.STATIC_ET_EXEC, [Path("objects/application.o")],
                    Path("nested/application"), linker, receipt, map_path, trace_path,
                )
            finally:
                os.chdir(previous)
            receipt = workspace / receipt
            record = json.loads(receipt.read_text())
            for field, expected in (("output", output), ("map", receipt.with_suffix(".map")),
                                    ("trace", receipt.with_suffix(".trace")), ("resolved_linker", linker)):
                with self.subTest(field=field):
                    evidence._check_file_record(record[field], receipt, expected, field)
            self.assertEqual(evidence._recorded_file(record["input_receipts"][-1]["path"],
                                                    receipt, "application"), application)
            self.assertEqual(record["input_receipts"][0]["path"], "usr/lib/crt1.o")

    def test_static_driver_receipt_trace_requires_exact_owned_and_admitted_inputs(self) -> None:
        """A receipt cannot attest a link whose trace reached an ambient input."""

        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            root = workspace / "sysroot"
            library = root / "usr" / "lib"
            library.mkdir(parents=True)
            application = (workspace / "application.o").resolve()
            application.write_bytes(b"caller-owned object\n")
            trace = workspace / "link.trace"
            expected = [
                str(library / "crt1.o"),
                str(library / "crti.o"),
                str(application),
                f"{library / 'libc.a'}(member.o)",
                f"{library / 'libcrabc-builtins.a'}(member.o)",
                str(library / "crtn.o"),
            ]
            trace.write_text("\n".join(expected) + "\n", encoding="utf-8")
            driver.validate_link_trace(root, driver.STATIC_ET_EXEC, (application,), trace)
            trace.write_text("\n".join("trace: " + line for line in expected) + "\n", encoding="utf-8")
            driver.validate_link_trace(root, driver.STATIC_ET_EXEC, (application,), trace)

            without_helper_member = [line for line in expected if "libcrabc-builtins.a" not in line]
            trace.write_text("\n".join(without_helper_member) + "\n", encoding="utf-8")
            driver.validate_link_trace(root, driver.STATIC_ET_EXEC, (application,), trace)

            without_libc_member = [line for line in expected if "libc.a" not in line]
            for lines, error in (
                (expected + ["/ambient/escape.o"], "unadmitted input"),
                (expected[:-1], "omitted expected input"),
                (without_libc_member, "omitted expected input"),
                (expected + [str(library / "libcrabc-builtins.a") + "(foreign.o"], "unadmitted input"),
            ):
                with self.subTest(lines=lines):
                    trace.write_text("\n".join(lines) + "\n", encoding="utf-8")
                    with self.assertRaisesRegex(driver.DriverError, error):
                        driver.validate_link_trace(root, driver.STATIC_ET_EXEC, (application,), trace)

    def test_static_driver_receipt_is_link_only_and_cannot_inject_a_linker_flag(self) -> None:
        """The receipt sidecar is driver-owned audit output, never linker authority."""

        invocation = driver.parse_invocation(
            ("-static-pie", "--link-receipt", "evidence.json", "-o", "candidate", "probe.o")
        )
        self.assertEqual(invocation.mode, driver.STATIC_PIE)
        self.assertEqual(invocation.link_receipt, Path("evidence.json"))
        for arguments in (
            ("--print-link-plan", "--link-receipt", "evidence.json"),
            ("-c", "--link-receipt", "evidence.json", "probe.c"),
            ("--link-receipt", "-Map=/ambient/map", "probe.c"),
            ("--link-receipt", "one.json", "--link-receipt", "two.json", "probe.c"),
        ):
            with self.subTest(arguments=arguments):
                with self.assertRaisesRegex(
                    driver.DriverError, "receipt|requires a non-option|unsupported|optional static mode"
                ):
                    driver.parse_invocation(arguments)

    def test_static_driver_receipt_rejects_source_inputs_but_plain_links_keep_them(self) -> None:
        """Receipts record only durable, caller-owned application objects."""

        ordinary = driver.parse_invocation(("-static", "application.c"))
        self.assertEqual(ordinary.sources, (Path("application.c"),))
        self.assertEqual(ordinary.objects, ())

        with self.assertRaisesRegex(
            driver.DriverError, "caller-owned.*application.*object"
        ):
            driver.parse_invocation(
                ("-static-pie", "--link-receipt", "evidence.json", "application.c")
            )

        audited = driver.parse_invocation(
            ("-static-pie", "--link-receipt", "evidence.json", "application.o")
        )
        self.assertEqual(audited.sources, ())
        self.assertEqual(audited.objects, (Path("application.o"),))

    def test_static_driver_receipt_rejects_normalized_output_sidecar_aliases_before_linking(self) -> None:
        """The output must stay pairwise disjoint from receipt/map/trace paths."""

        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            root = workspace / "sysroot"
            root.mkdir()
            application = workspace / "application.o"
            application.write_bytes(b"caller-owned object\n")
            (workspace / "alias-parent").mkdir()
            original_cwd = Path.cwd()
            try:
                os.chdir(workspace)
                for output, expected_sidecar in (
                    (Path("./receipt.json"), "JSON"),
                    (Path("alias-parent/../receipt.map"), "map"),
                    (workspace / "receipt.trace", "trace"),
                ):
                    with self.subTest(output=output, expected_sidecar=expected_sidecar):
                        invocation = driver.parse_invocation(
                            (
                                "-static",
                                "--link-receipt",
                                "receipt.json",
                                "-o",
                                str(output),
                                str(application),
                            )
                        )
                        with mock.patch.object(driver, "materialize_link_plan") as link_plan:
                            with self.assertRaisesRegex(
                                driver.DriverError,
                                f"output collides with --link-receipt {expected_sidecar} sidecar",
                            ):
                                driver.execute(root, invocation)
                        link_plan.assert_not_called()
            finally:
                os.chdir(original_cwd)

    def test_static_driver_keeps_application_inputs_and_outputs_outside_the_installed_root(self) -> None:
        """The sealed payload cannot be changed or impersonated by an application path."""

        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            root = workspace / "sysroot"
            self.materialize_static_driver_sysroot(root)
            outside = workspace / "application"
            outside.mkdir()
            source = outside / "probe.c"
            source.write_text("int main(void) { return 0; }\n", encoding="utf-8")
            object_file = outside / "probe.o"
            object_file.write_bytes(b"application object\n")

            for output in (root / "usr" / "lib" / "libc.a", root / "new-output.o"):
                with self.subTest(output=output):
                    with self.assertRaisesRegex(driver.DriverError, "must not modify the installed sysroot"):
                        driver.validate_application_output(root, output)

            redirected_parent = outside / "redirected"
            redirected_parent.symlink_to(workspace / "elsewhere", target_is_directory=True)
            with self.assertRaisesRegex(driver.DriverError, "traverses an existing symlink"):
                driver.validate_application_output(root, redirected_parent / "candidate")

            for application_input, kind in (
                (root / "inside.c", "source"),
                (root / "inside.o", "object"),
            ):
                application_input.write_bytes(b"sealed-root application input\n")
                with self.subTest(application_input=application_input):
                    with self.assertRaisesRegex(driver.DriverError, "inside the installed sysroot"):
                        driver.require_application_file(root, application_input, kind)

            compile_invocation = driver.parse_invocation(
                ("-c", str(source), "-o", str(root / "usr" / "lib" / "libc.a"))
            )
            with self.assertRaisesRegex(driver.DriverError, "must not modify the installed sysroot"):
                driver.execute(root, compile_invocation)

            link_invocation = driver.parse_invocation(
                ("-static", str(object_file), "-o", str(root / "new-candidate"))
            )
            with self.assertRaisesRegex(driver.DriverError, "must not modify the installed sysroot"):
                driver.execute(root, link_invocation)


if __name__ == "__main__":
    unittest.main()
