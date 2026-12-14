#!/usr/bin/env python3
"""The public-surface contract fails an unrecorded removal and passes a recorded one."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
MODULE_PATH = ROOT / "compat" / "x86_64" / "public_surface.py"
SCRATCH = ROOT / ".work" / "tmp" / "public-surface-tests"


def load_module():
    spec = importlib.util.spec_from_file_location("public_surface_test", MODULE_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


SURFACE = load_module()


def contract_text(headers: list[str], callables: list[str], exclusions: str = "") -> str:
    quoted = lambda names: ", ".join(f'"{name}"' for name in names)
    body = f'schema = "{SURFACE.SCHEMA}"\nheaders = [{quoted(headers)}]\ncallables = [{quoted(callables)}]\n'
    return body + (exclusions or "exclusion = []\n")


class PublicSurfaceTests(unittest.TestCase):
    def setUp(self) -> None:
        SCRATCH.mkdir(parents=True, exist_ok=True)
        temporary = tempfile.TemporaryDirectory(dir=SCRATCH)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.include = self.root / "usr" / "include"
        (self.include / "sys").mkdir(parents=True)
        (self.include / "kept.h").write_text("int kept(void);\nint gone(void);\nstruct kept_record { int field; };\n")
        (self.include / "sys" / "old.h").write_text("int old_call(void);\n")
        self.symbols = {"kept": "T", "gone": "W", "old_call": "T", "private_helper": "T"}

    def contract(self, text: str):
        path = self.root / "public-surface.toml"
        path.write_text(text)
        return SURFACE.load_contract(path)

    def problems(self, text: str, symbols: dict[str, str] | None = None) -> list[str]:
        return SURFACE.problems(self.contract(text), self.include, self.symbols if symbols is None else symbols)

    def test_checked_contract_matches_the_project_header_tree(self) -> None:
        SURFACE.check(SURFACE.load_contract(), ROOT / "include")

    def test_matching_product_passes(self) -> None:
        self.assertEqual(self.problems(contract_text(["kept.h", "sys/old.h"], ["gone", "kept", "old_call"])), [])

    def test_unrecorded_callable_removal_fails_and_a_recorded_exclusion_passes(self) -> None:
        (self.include / "kept.h").write_text("int kept(void);\nstruct kept_record { int field; };\n")
        del self.symbols["gone"]
        found = self.problems(contract_text(["kept.h", "sys/old.h"], ["gone", "kept", "old_call"]))
        self.assertEqual(len(found), 2, found)
        self.assertIn("retained callables are no longer declared, without an exclusion: ['gone']", found[0])
        self.assertIn("retained callables are not defined in libc.a, without an exclusion: ['gone']", found[1])

        recorded = '[[exclusion]]\nid = "gone"\nreason = "No consumer calls it."\ncallables = ["gone"]\n'
        self.assertEqual(self.problems(contract_text(["kept.h", "sys/old.h"], ["kept", "old_call"], recorded)), [])

    def test_unrecorded_header_removal_fails_and_a_recorded_exclusion_passes(self) -> None:
        (self.include / "sys" / "old.h").unlink()
        del self.symbols["old_call"]
        found = self.problems(contract_text(["kept.h", "sys/old.h"], ["gone", "kept", "old_call"]))
        self.assertTrue(any("retained headers are missing without an exclusion: ['sys/old.h']" in item for item in found), found)

        recorded = ('[[exclusion]]\nid = "old"\nreason = "Removed with its interface."\n'
                    'headers = ["sys/old.h"]\ncallables = ["old_call"]\n')
        self.assertEqual(self.problems(contract_text(["kept.h"], ["gone", "kept"], recorded)), [])

    def test_an_exclusion_the_product_still_provides_fails(self) -> None:
        recorded = ('[[exclusion]]\nid = "old"\nreason = "Removed with its interface."\n'
                    'headers = ["sys/old.h"]\ncallables = ["old_call"]\nprivate_exports = ["private_helper"]\n')
        found = self.problems(contract_text(["kept.h"], ["gone", "kept"], recorded))
        self.assertIn("excluded headers are still installed: ['sys/old.h']", found)
        self.assertIn("excluded names are still declared: ['old_call']", found)
        self.assertIn("excluded symbols are still defined in libc.a: ['old_call', 'private_helper']", found)

    def test_an_excluded_declaration_in_a_retained_header_fails_until_it_is_removed(self) -> None:
        recorded = ('[[exclusion]]\nid = "record"\nreason = "No consumer uses it."\n'
                    'declarations = [{ kind = "record", name = "kept_record" }]\n')
        text = contract_text(["kept.h", "sys/old.h"], ["gone", "kept", "old_call"], recorded)
        self.assertEqual(self.problems(text), ["excluded names are still declared: ['kept_record']"])
        (self.include / "kept.h").write_text("int kept(void);\nint gone(void);\n/* struct kept_record */\n")
        self.assertEqual(self.problems(text), [])

    def test_comments_and_strings_do_not_declare_a_callable(self) -> None:
        (self.include / "kept.h").write_text('int kept(void);\n/* int gone(void); */\n#define NAME "gone"\n')
        found = self.problems(contract_text(["kept.h", "sys/old.h"], ["gone", "kept", "old_call"]))
        self.assertIn("retained callables are no longer declared, without an exclusion: ['gone']", found[0])

    def test_an_unlisted_installed_header_fails(self) -> None:
        (self.include / "extra.h").write_text("")
        found = self.problems(contract_text(["kept.h", "sys/old.h"], ["gone", "kept", "old_call"]))
        self.assertEqual(found, ["headers are installed but not in the contract: ['extra.h']"])

    def test_the_linux_uapi_subtree_is_not_part_of_the_surface(self) -> None:
        (self.include / SURFACE.UAPI_DIRECTORY / "linux").mkdir(parents=True)
        (self.include / SURFACE.UAPI_DIRECTORY / "linux" / "types.h").write_text("")
        self.assertEqual(self.problems(contract_text(["kept.h", "sys/old.h"], ["gone", "kept", "old_call"])), [])

    def test_a_retained_name_cannot_also_be_excluded(self) -> None:
        recorded = '[[exclusion]]\nid = "gone"\nreason = "No consumer calls it."\ncallables = ["gone"]\n'
        with self.assertRaisesRegex(SURFACE.PublicSurfaceError, "retained callable is also excluded"):
            self.contract(contract_text(["kept.h", "sys/old.h"], ["gone", "kept"], recorded))

    def test_an_exclusion_needs_a_reason(self) -> None:
        recorded = '[[exclusion]]\nid = "gone"\nreason = ""\ncallables = ["gone"]\n'
        with self.assertRaisesRegex(SURFACE.PublicSurfaceError, "reason must be a nonempty string"):
            self.contract(contract_text(["kept.h"], ["kept"], recorded))

    def test_archive_symbols_reads_global_definitions_from_nm(self) -> None:
        nm = self.root / "nm"
        nm.write_text(
            "#!/bin/sh\n"
            "printf '%s\\n' '' 'kept.o:' '0000000000000000 T kept' '0000000000000010 W gone' "
            "'0000000000000000 D environ' '' 'other.o:' '0000000000000000 T kept'\n"
        )
        nm.chmod(0o755)
        archive = self.root / "libc.a"
        archive.write_bytes(b"!<arch>\n")
        self.assertEqual(SURFACE.archive_symbols(archive, str(nm)), {"kept": "T", "gone": "W", "environ": "D"})


if __name__ == "__main__":
    unittest.main()
