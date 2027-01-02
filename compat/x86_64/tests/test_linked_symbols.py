"""Check what `linked_symbols` shows the standalone libc checks."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

HELPER = Path(__file__).resolve().parents[1] / "source_runtime_libc.sh"
MOLD_ROWS = (
    "     0: 0000000000000000     0 NOTYPE  LOCAL  DEFAULT  UND borrowed_name",
    "     1: 0000000000000000     0 NOTYPE  LOCAL  DEFAULT  UND _PROCEDURE_LINKAGE_TABLE_",
    "     2: 0000000000000000     0 NOTYPE  LOCAL  DEFAULT  UND __rela_iplt_start",
    "     3: 0000000000000000     0 NOTYPE  LOCAL  DEFAULT  UND __rela_iplt_end",
    "     4: 0000000000000000     0 TLS     LOCAL  DEFAULT    1 _TLS_MODULE_BASE_",
)
PROGRAM_ROWS = (
    "     5: 0000000000000000     0 NOTYPE  GLOBAL DEFAULT  UND missing_function",
    "     6: 0000000000000000     0 NOTYPE  WEAK   DEFAULT  UND missing_weak",
    "     7: 0000000000000000     0 NOTYPE  GLOBAL DEFAULT  UND __rela_iplt_start",
    "     8: 0000000000000000     0 NOTYPE  LOCAL  DEFAULT  UND another_local",
    "     9: 0000000000000000     4 TLS     LOCAL  DEFAULT    3 thread_value",
    "    10: 0000000000000000     4 TLS     GLOBAL DEFAULT    3 _TLS_MODULE_BASE_",
    "    11: 0000000000201000    16 FUNC    LOCAL  DEFAULT    1 strtok",
)


class LinkedSymbolsTests(unittest.TestCase):
    def linked_symbols(self, readelf: str, arguments: str = "candidate") -> subprocess.CompletedProcess:
        with tempfile.TemporaryDirectory() as directory:
            tool = Path(directory, "readelf")
            tool.write_text(readelf)
            tool.chmod(0o755)
            return subprocess.run(
                ["bash", "-c", 'set -euo pipefail; . "$1"; linked_symbols ' + arguments, "bash", str(HELPER)],
                env={**os.environ, "PATH": f"{directory}:{os.environ['PATH']}"},
                text=True, capture_output=True,
            )

    def test_hides_only_the_rows_mold_writes_for_itself(self):
        table = "\n".join((*MOLD_ROWS, *PROGRAM_ROWS))
        result = self.linked_symbols(f"#!/bin/sh\ncat <<'EOF'\n{table}\nEOF\n")
        self.assertEqual((result.returncode, result.stdout.splitlines()), (0, list(PROGRAM_ROWS)))

    def shown(self, archive_rows: tuple, linked_rows: tuple) -> dict:
        """Map each name in a linked table to the binding and visibility shown for it."""
        script = "#!/bin/sh\ncase \"$3\" in\narchive.a) cat <<'EOF'\n%s\nEOF\n;;\n*) cat <<'EOF'\n%s\nEOF\n;;\nesac\n" % (
            "\n".join(archive_rows), "\n".join(linked_rows))
        result = self.linked_symbols(script, "candidate archive.a")
        self.assertEqual(result.returncode, 0, result.stderr)
        return {row.split()[7]: " ".join(row.split()[4:6]) for row in result.stdout.splitlines()}

    def test_takes_bindings_from_the_archive(self):
        def linked(name, size=16, kind="FUNC", where="1"):
            return f"     1: 0000000000201000 {size:5} {kind:7} LOCAL  DEFAULT  {where:>3} {name}"

        def defined(name, bind, visibility="DEFAULT", size=16, kind="FUNC", where="7"):
            return f"     1: 0000000000000000 {size:5} {kind:7} {bind:6} {visibility:8} {where:>3} {name}"

        shown = self.shown(
            (defined("strong", "GLOBAL"), defined("weak", "WEAK"), defined("private", "GLOBAL", "HIDDEN"),
             defined("other_size", "GLOBAL", size=99), defined("other_type", "GLOBAL", kind="OBJECT"),
             defined("only_local", "LOCAL"), defined("only_wanted", "GLOBAL", where="UND"),
             defined("two_bindings", "GLOBAL"), defined("two_bindings", "WEAK"),
             defined("two_visibilities", "GLOBAL"), defined("two_visibilities", "GLOBAL", "HIDDEN"),
             defined("missing", "GLOBAL")),
            tuple(linked(name) for name in ("strong", "weak", "private", "other_size", "other_type",
                                            "only_local", "only_wanted", "two_bindings",
                                            "two_visibilities", "fixture"))
            + (linked("missing", where="UND"), *MOLD_ROWS))
        self.assertEqual(shown, {
            "strong": "GLOBAL DEFAULT", "weak": "WEAK DEFAULT", "private": "GLOBAL HIDDEN",
            "two_bindings": "GLOBAL DEFAULT",
            **{name: "LOCAL DEFAULT" for name in ("other_size", "other_type", "only_local", "only_wanted",
                                                  "two_visibilities", "fixture", "missing")}})

    def test_reports_a_failed_readelf(self):
        self.assertEqual(self.linked_symbols("#!/bin/sh\nexit 3\n").returncode, 3)
        for failing in ("candidate", "archive.a"):
            script = f'#!/bin/sh\n[ "$3" != {failing} ] || exit 3\n'
            self.assertEqual(self.linked_symbols(script, "candidate archive.a").returncode, 3, failing)

    def test_private_member_owners_follow_only_private_names(self):
        rows = (
            "libc.a[client.o]: strdup T 0 8", "libc.a[client.o]: malloc U",
            "libc.a[client.o]: __crabc_vector U", "libc.a[client.o]: __crabc_musl_only U",
            "libc.a[vector.o]: __crabc_vector T 0 8", "libc.a[vector.o]: _RNvSecure U",
            "libc.a[secure.o]: _RNvSecure B 0 1", "libc.a[secure.o]: environ U",
            "libc.a[secure.o]: anon.1f.0.llvm.9 U", "libc.a[text.o]: anon.1f.0.llvm.9 R 0 8",
            "libc.a[malloc.o]: malloc T 0 8", "libc.a[environ.o]: environ B 0 8",
            "libc.a[local.o]: __crabc_musl_only t 0 8",
        )
        with tempfile.TemporaryDirectory() as directory:
            tool = Path(directory, "nm")
            tool.write_text("#!/bin/sh\ncat <<'EOF'\n%s\nEOF\n" % "\n".join(rows))
            tool.chmod(0o755)
            result = subprocess.run(
                ["bash", "-c", 'set -euo pipefail; . "$1"; private_member_owners libc.a client.o', "bash", str(HELPER)],
                env={**os.environ, "PATH": f"{directory}:{os.environ['PATH']}"}, text=True, capture_output=True,
            )
        self.assertEqual((result.returncode, result.stdout.split()), (0, ["vector.o", "secure.o", "text.o"]), result.stderr)


if __name__ == "__main__":
    unittest.main()
