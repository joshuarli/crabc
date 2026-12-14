#!/usr/bin/env python3
"""Structural contract for the private x86 installed-header-tree closure gate."""

from __future__ import annotations

import os
import shlex
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

TEST_ENVIRONMENT = "image"


ROOT = Path(__file__).resolve().parents[3]
RUNNER = ROOT / "compat" / "x86_64" / "run_installed_header_tree_closure.sh"


class InstalledHeaderTreeClosureTests(unittest.TestCase):
    def run_installed_runner(
        self,
        *,
        cut_headers: tuple[str, ...] = (),
        record_count: int = 1330,
        candidate_count: int = 190,
    ) -> subprocess.CompletedProcess[str]:
        """Run the real runner over a fixture whose closure child reports the given counts."""

        scratch_root = ROOT / ".work/x86_64/installed-header-tree-tests"
        scratch_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch_root) as temporary:
            project = Path(temporary) / "checkout"
            harness = project / "compat/x86_64"
            harness.mkdir(parents=True)
            (project / "include").mkdir()
            (project / "include/example.h").write_text("/* test header */\n")
            scratch = project / ".work/x86_64/tmp"
            scratch.mkdir(parents=True)
            runner = harness / RUNNER.name
            shutil.copy2(RUNNER, runner)
            for name in (
                "musl_oracle.py",
                "native_arch.py",
                "core_image.py",
                "header_callable_disposition.py",
                "header_callable_extension_contract.py",
                "header_callable_linkage_audit.py",
            ):
                shutil.copy2(ROOT / "compat/x86_64" / name, harness / name)
            shutil.copy2(ROOT / "compat/upstreams.toml", project / "compat/upstreams.toml")
            # The fixture records only its own cuts, whatever the checked record holds.
            contract = (ROOT / "compat/x86_64/header_callable_disposition.toml").read_text()
            contract = contract.partition("[[missing_reference_declaration_group]]")[0]
            if not cut_headers:
                contract = contract.replace("\n[policy]", "\nmissing_reference_declaration_group = []\n\n[policy]", 1)
            else:
                group = (
                    "[[missing_reference_declaration_group]]\n"
                    'id = "scope-cut-fixture"\n'
                    'semantic_family = "libc.c-abi-compat"\n'
                    'resolution = "scope-cut"\n'
                    'source_oracle = "fixture"\n'
                    'reason = "fixture"\n'
                    f"headers = {list(cut_headers)!r}\n".replace("'", '"')
                    + 'members = ["fixture_symbol"]\n'
                )
                contract += "\n" + group
            (harness / "header_callable_disposition.toml").write_text(contract)
            for name in ("musl_oracle_probe.c", "public_headers.txt", "header_cxx_closure.cpp"):
                (harness / name).write_text("")
            oracle = (ROOT / "compat/x86_64/run_musl_oracle.sh").read_text()
            # Execute the actual oracle preflight, stopping before native tools.
            preflight, marker, _ = oracle.partition("require_native_linux\nrequire_tool readelf")
            self.assertTrue(marker, "oracle runner no longer starts its native checks as expected")
            oracle = preflight
            (harness / "run_musl_oracle.sh").write_text(oracle)
            (harness / "run_linux_5_10_uapi.sh").write_text("#!/bin/sh\nexit 0\n")
            candidate = harness / "run_candidate_header_closure.sh"
            candidate.write_text(f'''#!/usr/bin/env bash
set -euo pipefail
readonly ROOT_DIR="$(cd "$(dirname "${{BASH_SOURCE[0]}}")/../.." && pwd)"
readonly PROJECT_INCLUDE="$ROOT_DIR/include"
bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh"
mkdir -p "$ROOT_DIR/compat/reports/x86_64/candidate-header-closure"
cat > "$ROOT_DIR/compat/reports/x86_64/candidate-header-closure/latest.tsv" <<'REPORT'
# record_count={record_count}
# pinned_public_header_count=183
# scope_cut_header_count={len(cut_headers)}
# candidate_public_header_count={candidate_count}
# profiles=c11-gnu cxx17-gnu c11-strict c11-posix-2008 c11-xopen-700 c11-bsd cxx17-strict
# status.reference-not-applicable=2
# result=pass
REPORT
''')
            for path in harness.glob("*.sh"):
                path.chmod(0o755)
            mock_bin = Path(temporary) / "bin"
            mock_bin.mkdir()
            mktemp = mock_bin / "mktemp"
            real_mktemp = shlex.quote(shutil.which("mktemp"))
            # Contain the pre-fix runner's literal /tmp request in this fixture.
            mktemp.write_text(f'''#!/bin/sh
if [ "$1" = -d ] && [ "$2" = /tmp/crabc-x86-64-installed-header-tree-closure.XXXXXX ]; then
    exec {real_mktemp} -d "$TMPDIR/crabc-x86-64-installed-header-tree-closure.XXXXXX"
fi
exec {real_mktemp} "$@"
''')
            mktemp.chmod(0o755)
            return subprocess.run(
                ["bash", str(runner)], cwd=project,
                env={**os.environ, "PATH": f"{mock_bin}:{os.environ['PATH']}", "TMPDIR": str(scratch)},
                text=True, capture_output=True, timeout=20, check=False,
            )

    def test_materialized_runner_owns_its_oracle_scratch(self) -> None:
        result = self.run_installed_runner()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("x86 installed header-tree closure: PASS", result.stdout)

    def test_a_recorded_scope_cut_header_lowers_the_expected_closure(self) -> None:
        result = self.run_installed_runner(
            cut_headers=("example.h",), record_count=1323, candidate_count=189
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("(1323 records;", result.stdout)

    def test_an_unrecorded_missing_header_fails_the_closure(self) -> None:
        # The closure child saw a smaller tree (1323 records) but no cut is recorded.
        result = self.run_installed_runner(record_count=1323, candidate_count=189)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("lost the 1330-row contract", result.stderr)

    def test_a_recorded_cut_the_closure_did_not_apply_fails(self) -> None:
        # A header is recorded as cut, yet the child still enumerated the full roster.
        result = self.run_installed_runner(cut_headers=("example.h",))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("lost the 1323-row contract", result.stderr)

    def test_runner_is_executable_and_shell_valid(self) -> None:
        result = subprocess.run(
            ["bash", "-n", str(RUNNER)],
            cwd=ROOT,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(stat.S_IMODE(RUNNER.stat().st_mode), 0o755)

    def test_runner_materializes_and_closes_only_the_installed_tree(self) -> None:
        runner = RUNNER.read_text(encoding="utf-8")

        for phrase in (
            "readonly CANDIDATE_CLOSURE_RUNNER=",
            "readonly EXPECTED_PINNED_PUBLIC_HEADER_COUNT=183",
            "readonly BASELINE_CANDIDATE_PUBLIC_HEADER_COUNT=190",
            "--scope-cut-headers",
            "readonly EXPECTED_PROFILE_COUNT=7",
            "readonly BASELINE_RECORD_COUNT=1330",
            "readonly -a ORACLE_NOT_APPLICABLE_ROWS=(aio.h:c11-strict aio.h:cxx17-strict)",
            "materialize_header_tree",
            'installed_include="$materialized_project/usr/include"',
            "validate_regular_header_tree",
            "source header tree contains a symlink",
            "source header tree contains a non-regular path",
            "write_manifest",
            "sha256sum",
            "installed header manifest differs from source tree",
            "run_candidate_header_closure.sh",
            'readonly PROJECT_INCLUDE="$ROOT_DIR/usr/include"',
            '"# pinned_public_header_count=$EXPECTED_PINNED_PUBLIC_HEADER_COUNT"',
            '"# candidate_public_header_count=$expected_candidate_public_header_count"',
            "# profiles=c11-gnu cxx17-gnu c11-strict c11-posix-2008 c11-xopen-700 c11-bsd cxx17-strict",
            "# record_count=$expected_record_count",
            "# scope_cut_header_count=$scope_cut_count",
            "# status.reference-not-applicable=2",
            "exactly two aio strict oracle-N/A rows",
            "candidate include trace reached source include tree",
            "candidate include trace reached pinned musl despite -nostdinc",
            "candidate include trace escaped installed-tree/builtin/Linux-5.10 roots",
            "-nostdinc",
            "-nostdinc++",
            "# `-H` trace accepts that tree",
            "# schema=crabc.x86_64-installed-header-tree-closure/v1",
            "# scope=header-tree closure only; not ABI/layout/linkage/sysroot/promotion/public-support parity",
            "x86 installed header-tree closure: PASS",
        ):
            self.assertIn(phrase, runner)

        self.assertNotIn("--report-only", runner)
        self.assertNotIn("installed-header completion", runner)


if __name__ == "__main__":
    unittest.main()
