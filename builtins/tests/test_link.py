"""Prove the AArch64 helper archive link routes keep their owned source inputs."""

from __future__ import annotations

import importlib.util
import pathlib
import sys
import unittest
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Loaded as a module, not imported by name, so unittest does not collect the
# image-only link tests here; they run from test_link_image.py in the image.
archive = load("builtins_link_image", pathlib.Path(__file__).with_name("test_link_image.py"))
TARGET = archive.TARGET


class HostedArchiveLinkContractTests(unittest.TestCase):
    """Exercise the legacy link routes with hosted tool boundaries mocked."""

    def check_link_route(self, method: str) -> None:
        builder = load("hosted_builtins_builder", ROOT / "build.py")
        imports_seen = False

        def hosted_run(command: list[str]) -> str:
            nonlocal imports_seen
            if command[0] == sys.executable:
                inputs = builder.audit_source()
                self.assertEqual([row["path"] for row in inputs],
                                 ["Cargo.toml", "Cargo.lock", "build.py", "provenance.toml",
                                  "aarch64-helper-exports.txt", "aarch64-helper-symbols.txt",
                                  "src/lib.rs", "src/aarch64_complex.rs", "src/aarch64_binary128.rs"])
                compile_command = builder.compiler_command(("mock-rustc",), pathlib.Path(command[-1]).with_suffix('.o'))
                self.assertIn(builder.TARGET, compile_command)
                self.assertIn(str(builder.SOURCE), compile_command)
                self.assertFalse(any(argument.endswith(('.S', '.s', '.asm')) for argument in compile_command))
                return ""
            if command[0] == "clang":
                self.assertIn(f"--target={TARGET}", command)
                return ""
            if command[0] == "llvm-nm":
                if not imports_seen:
                    imports_seen = True
                    return "\n".join(builder.EXPECTED_SYMBOLS)
                return ""
            self.assertEqual(command[0], "ld.lld")
            self.assertEqual(command[1], "-r")
            self.assertEqual(pathlib.Path(command[3]).name, "libcrabc-builtins.a")
            self.assertEqual(command[4], "-o")
            return ""

        case = archive.ArchiveLinkTests(methodName=method)
        with mock.patch.object(archive, "run", side_effect=hosted_run):
            getattr(case, method)()
        self.assertTrue(imports_seen)

    def test_integer_link_route_keeps_owned_aarch64_source_inputs(self) -> None:
        self.check_link_route("test_archive_resolves_compiler_emitted_integer_division_helpers")

    def test_floating_link_route_keeps_owned_aarch64_source_inputs(self) -> None:
        self.check_link_route("test_archive_resolves_compiler_emitted_complex_and_binary128_helpers")


if __name__ == "__main__":
    unittest.main()
