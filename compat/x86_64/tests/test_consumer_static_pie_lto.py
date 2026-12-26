#!/usr/bin/env python3
"""Contract tests for the private x86 static-PIE Rust LTO consumer."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]
RUNNER = ROOT / "compat/x86_64/consumer_static_pie_lto.py"
SPEC = importlib.util.spec_from_file_location("consumer_static_pie_lto", RUNNER)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


class ClosedInputTests(unittest.TestCase):
    def test_closed_link_inputs_name_every_owned_input_in_order(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            crt = work / "crt"
            crt.mkdir()
            paths = {
                "application": work / "application.o",
                "helper": work / "libhelper.rlib",
                "facade": work / "libcrabc_rs.rlib",
                "core": work / "libcrabc_core.rlib",
                "bitflags": work / "libbitflags.rlib",
                "toolchain_core": work / "libcore-pinned.rlib",
                "memory": work / "crabc-memory.o",
                "builtins": work / "libcrabc-builtins.a",
            }
            for name in ("rcrt1.o", "crti.o", "crtn.o"):
                (crt / name).touch()
            for path in paths.values():
                path.touch()

            self.assertEqual(
                MODULE.closed_link_inputs(
                    crt=crt,
                    application=paths["application"],
                    helper=paths["helper"],
                    facade=paths["facade"],
                    core=paths["core"],
                    bitflags=paths["bitflags"],
                    toolchain_core=paths["toolchain_core"],
                    memory=paths["memory"],
                    builtins=paths["builtins"],
                ),
                [
                    crt / "rcrt1.o",
                    crt / "crti.o",
                    paths["application"],
                    paths["helper"],
                    paths["facade"],
                    paths["core"],
                    paths["bitflags"],
                    paths["toolchain_core"],
                    paths["memory"],
                    crt / "crtn.o",
                    paths["builtins"],
                ],
            )

    def test_closed_link_inputs_rejects_an_extra_runtime(self) -> None:
        with self.assertRaisesRegex(MODULE.EvidenceError, "ambient CRT/runtime"):
            MODULE.closed_link_inputs(
                crt=Path("crt"),
                application=Path("application.o"),
                helper=Path("libhelper.rlib"),
                facade=Path("libcrabc_rs.rlib"),
                core=Path("libcrabc_core.rlib"),
                bitflags=Path("libbitflags.rlib"),
                toolchain_core=Path("libcore-pinned.rlib"),
                memory=Path("crabc-memory.o"),
                builtins=Path("libcrabc-builtins.a"),
                extras=(Path("libgcc.a"),),
            )


class PinnedCoreTests(unittest.TestCase):
    def test_resolve_pinned_core_requires_one_target_libcore(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            target_libdir = Path(temporary)
            expected = target_libdir / "libcore-0123456789abcdef.rlib"
            expected.touch()
            self.assertEqual(MODULE.resolve_pinned_core(target_libdir), expected)

    def test_resolve_pinned_core_rejects_ambiguous_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            target_libdir = Path(temporary)
            (target_libdir / "libcore-one.rlib").touch()
            (target_libdir / "libcore-two.rlib").touch()
            with self.assertRaisesRegex(MODULE.EvidenceError, "exactly one pinned target libcore"):
                MODULE.resolve_pinned_core(target_libdir)


class ToolOutputTests(unittest.TestCase):
    def test_parse_defined_symbols_ignores_archive_headers(self) -> None:
        output = """
archive.a(member.o):
0000000000000000 T __udivti3
0000000000000010 t crabc_x86_consumer_lto_helper::fingerprint
"""
        self.assertEqual(
            MODULE.parse_defined_symbols(output),
            {"__udivti3", "crabc_x86_consumer_lto_helper::fingerprint"},
        )

    def test_forbidden_runtime_markers_are_case_insensitive(self) -> None:
        self.assertEqual(
            MODULE.forbidden_runtime_markers("/usr/lib/GCC/libgcc.a\ncompiler-rt/builtins.a"),
            ["/usr/lib/gcc/", "compiler-rt", "libgcc"],
        )
        self.assertEqual(MODULE.forbidden_runtime_markers("/tmp/libcrabc-builtins.a"), [])


class RustCompileCommandTests(unittest.TestCase):
    def test_control_rlib_keeps_native_code_and_embedded_bitcode(self) -> None:
        with mock.patch.object(MODULE, "rustc_command", return_value=["rustc"]):
            command = MODULE.rust_library_command(
                crate_name="helper",
                source=Path("helper.rs"),
                output=Path("libhelper.rlib"),
                linker_plugin_lto=False,
            )
        self.assertIn("embed-bitcode=yes", command)
        self.assertNotIn("linker-plugin-lto=yes", command)

    def test_lto_rlib_is_linker_plugin_bitcode(self) -> None:
        with mock.patch.object(MODULE, "rustc_command", return_value=["rustc"]):
            command = MODULE.rust_library_command(
                crate_name="helper",
                source=Path("helper.rs"),
                output=Path("libhelper.rlib"),
                linker_plugin_lto=True,
            )
        self.assertIn("linker-plugin-lto=yes", command)
        self.assertNotIn("embed-bitcode=yes", command)


class LinkTests(unittest.TestCase):
    def link(self, *, bitcode: bool) -> tuple[list[list[str]], dict[str, object], dict[str, Path]]:
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            names = ("rcrt1.o", "crti.o", "application.o", "helper.rlib", "crabc_rs.rlib", "crabc_core.rlib",
                     "bitflags.rlib", "libcore-pinned.rlib", "memory.o", "crtn.o", "libcrabc-builtins.a")
            paths = {name: work / name for name in names}
            for path in paths.values():
                path.touch()
            commands = []

            def linker(command, *, environment):
                commands.append(command)
                Path(command[-1]).write_bytes(b".llvmbc" if bitcode else b"native")
                (work / "map").write_text(str(paths["libcrabc-builtins.a"]))
                return {"returncode": 0, "stdout": MODULE.stream_record(b""), "stderr": MODULE.stream_record(b"")}

            with mock.patch.object(MODULE, "command_record", linker):
                record = MODULE.link_closed_image("lane", work, work / "image", work / "map", list(paths.values()),
                                                  linker_plugin_lto=True, tools={"linker": "cc", "lto_linker": "lld"},
                                                  environment={})
            return commands, record, paths

    def test_only_bitcode_inputs_enter_the_partial_link(self) -> None:
        commands, record, paths = self.link(bitcode=False)
        partial, final = commands
        bitcode = [str(paths[name]) for name in
                   ("application.o", "helper.rlib", "crabc_rs.rlib", "crabc_core.rlib", "bitflags.rlib")]
        self.assertEqual(partial[:-2], ["lld", "-r", "--lto-O3", *bitcode])
        self.assertEqual([item["path"] for item in record["lto_inputs"]], bitcode)
        self.assertEqual([Path(item["path"]).name for item in record["closed_inputs"]],
                         ["rcrt1.o", "crti.o", "lane-lto-native.o", "libcore-pinned.rlib", "memory.o", "crtn.o",
                          "libcrabc-builtins.a"])
        self.assertEqual(final[-9:-2], [item["path"] for item in record["closed_inputs"]])

    def test_bitcode_left_by_the_partial_link_is_rejected(self) -> None:
        with self.assertRaisesRegex(MODULE.EvidenceError, "retained LLVM bitcode"):
            self.link(bitcode=True)

    def test_a_library_has_its_own_identity_for_each_output_name(self) -> None:
        def metadata(output: str) -> list[str]:
            with mock.patch.object(MODULE, "rustc_command", return_value=["rustc"]):
                command = MODULE.rust_library_command(crate_name="crabc_core", source=Path("lib.rs"),
                                                      output=Path(output), linker_plugin_lto=True)
            return [argument for argument in command if argument.startswith("metadata=")]

        self.assertNotEqual(metadata("libcrabc_core-full-lto.rlib"), metadata("libcrabc_core-facade.rlib"))


if __name__ == "__main__":
    unittest.main()
