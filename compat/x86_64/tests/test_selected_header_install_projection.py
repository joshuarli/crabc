#!/usr/bin/env python3
"""Focused contract for the x86 selected installed-header projection."""

from __future__ import annotations

import importlib.util
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
PROJECTION_PATH = ROOT / "compat" / "x86_64" / "selected_header_install_projection.py"
CONTRACT_PATH = ROOT / "compat" / "x86_64" / "selected-header-install-projection.toml"
RUNNER_PATH = ROOT / "compat" / "x86_64" / "run_selected_header_install_projection.sh"
CXX_PROBE_PATH = ROOT / "compat" / "x86_64" / "selected_header_install_projection_cxx.cpp"
PUBLIC_HEADERS_PATH = ROOT / "compat" / "x86_64" / "public_headers.txt"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


PROJECTION = load_module("selected_header_install_projection_test", PROJECTION_PATH)


class SelectedHeaderInstallProjectionTests(unittest.TestCase):
    def test_contract_closes_the_eight_source_only_paths_without_mutating_them(self) -> None:
        contract = PROJECTION.load_contract(CONTRACT_PATH)
        expected_public = tuple(PUBLIC_HEADERS_PATH.read_text(encoding="utf-8").splitlines())

        self.assertEqual(contract.target_family, "libc.headers-layouts")
        self.assertEqual(contract.target_obligation, "project-only-extension-policy")
        cut = PROJECTION.load_scope_cut_record().headers
        self.assertEqual(contract.selected_headers, tuple(path for path in expected_public if path not in cut))
        self.assertEqual(contract.profile_count, 7)
        self.assertEqual(contract.projection_row_count, (183 - len(cut)) * 7)
        self.assertEqual(
            [(entry.path, entry.disposition) for entry in contract.exclusions],
            [
                ("daemon.h", "excluded-from-x86-selected-install-surface"),
                ("dn_expand.h", "excluded-from-x86-selected-install-surface"),
                ("linux/capability.h", "excluded-from-x86-selected-install-surface"),
                ("lrand48.h", "excluded-from-x86-selected-install-surface"),
                ("pthread_atfork.h", "excluded-from-x86-selected-install-surface"),
                ("stdatomic.h", "excluded-from-x86-selected-install-surface"),
                ("strverscmp.h", "excluded-from-x86-selected-install-surface"),
                ("sys/module.h", "excluded-from-x86-selected-install-surface"),
            ],
        )
        self.assertTrue(all((ROOT / "include" / entry.path).is_file() for entry in contract.exclusions))

    def test_contract_rejects_an_unclassified_source_only_path(self) -> None:
        raw = PROJECTION.load_toml(CONTRACT_PATH)
        exclusions = raw["excluded_header"]
        assert isinstance(exclusions, list)
        exclusions.pop()

        with self.assertRaisesRegex(PROJECTION.ProjectionError, "source-only header roster"):
            PROJECTION.parse_contract(raw, CONTRACT_PATH)

    def fixture_contract(self, root: Path, *, cut: str | None, remove_cut_header: bool) -> Path:
        """Build a repository whose include tree and scope-cut record may disagree."""

        harness = root / "compat" / "x86_64"
        harness.mkdir(parents=True)
        for name in ("public_headers.txt", CONTRACT_PATH.name):
            shutil.copy2(ROOT / "compat/x86_64" / name, harness / name)
        # The fixture records only its own cut, whatever the checked record holds.
        record = (ROOT / "compat/x86_64/header_callable_disposition.toml").read_text(encoding="utf-8")
        record = record.partition("[[missing_reference_declaration_group]]")[0]
        if cut is None:
            record = record.replace("\n[policy]", "\nmissing_reference_declaration_group = []\n\n[policy]", 1)
        else:
            group = (
                "[[missing_reference_declaration_group]]\n"
                'id = "scope-cut-fixture"\n'
                'semantic_family = "libc.c-abi-compat"\n'
                'resolution = "scope-cut"\n'
                'source_oracle = "fixture"\n'
                'reason = "fixture"\n'
                f'headers = ["{cut}"]\n'
                'members = ["fixture_symbol"]\n'
            )
            record += "\n" + group
        (harness / "header_callable_disposition.toml").write_text(record, encoding="utf-8")
        names = [*PUBLIC_HEADERS_PATH.read_text(encoding="utf-8").splitlines()]
        names += [path.relative_to(ROOT / "include").as_posix() for path in (ROOT / "include").rglob("*.h")]
        for name in sorted(set(names)):
            if remove_cut_header and name == cut:
                continue
            path = root / "include" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("", encoding="utf-8")
        return harness / CONTRACT_PATH.name

    def test_a_recorded_scope_cut_header_leaves_the_selected_surface(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            contract = PROJECTION.load_contract(
                self.fixture_contract(Path(temporary), cut="stdio.h", remove_cut_header=True)
            )
        self.assertEqual(contract.scope_cut_headers, ("stdio.h",))
        self.assertNotIn("stdio.h", contract.selected_headers)
        self.assertEqual(len(contract.selected_headers), 182)
        self.assertEqual(contract.projection_row_count, 182 * 7)

    def test_an_unrecorded_missing_header_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = self.fixture_contract(Path(temporary), cut=None, remove_cut_header=False)
            (path.parents[2] / "include/stdio.h").unlink()
            with self.assertRaisesRegex(PROJECTION.ProjectionError, "source-only header roster"):
                PROJECTION.load_contract(path)

    def test_a_recorded_cut_header_still_in_the_tree_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = self.fixture_contract(Path(temporary), cut="stdio.h", remove_cut_header=False)
            with self.assertRaisesRegex(PROJECTION.ProjectionError, "still in the source tree"):
                PROJECTION.load_contract(path)

    def test_runner_materializes_only_the_selected_x86_surface(self) -> None:
        result = subprocess.run(
            ["bash", "-n", str(RUNNER_PATH)],
            cwd=ROOT,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(stat.S_IMODE(RUNNER_PATH.stat().st_mode), 0o755)
        runner = RUNNER_PATH.read_text(encoding="utf-8")

        for phrase in (
            "selected-header-install-projection",
            "readonly BASELINE_SELECTED_PUBLIC_HEADER_COUNT=183",
            "--scope-cut-paths",
            "readonly EXPECTED_EXCLUDED_PROJECT_ONLY_HEADER_COUNT=8",
            "readonly EXPECTED_PROFILE_COUNT=7",
            "readonly BASELINE_PROJECTION_RECORD_COUNT=1281",
            "materialize_selected_tree",
            "selected header projection differs from the source selection",
            "excluded project-only header entered the selected install tree",
            "candidate include trace reached source include tree",
            "candidate include trace escaped selected install/builtin/Linux-5.10 roots",
            "-nostdinc",
            "-nostdinc++",
            "run_linux_5_10_uapi.sh",
            "selected_header_install_projection_cxx.cpp",
        ):
            self.assertIn(phrase, runner)

    def test_projection_cxx_probe_exercises_only_selected_headers(self) -> None:
        probe = CXX_PROBE_PATH.read_text(encoding="utf-8")
        self.assertIn("#include <aio.h>", probe)
        self.assertIn("#include <regex.h>", probe)
        self.assertIn("#include <uchar.h>", probe)
        self.assertNotIn("#include <stdatomic.h>", probe)
        self.assertIn("c16rtomb", probe)
        self.assertIn("regexec", probe)


if __name__ == "__main__":
    unittest.main()
