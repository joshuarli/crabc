"""Check which symbol rows `linked_symbols` hides from the standalone libc checks."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

HELPER = Path(__file__).resolve().parents[1] / "source_runtime_libc.sh"
MOLD_ROWS = (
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
    def linked_symbols(self, readelf: str) -> subprocess.CompletedProcess:
        with tempfile.TemporaryDirectory() as directory:
            tool = Path(directory, "readelf")
            tool.write_text(readelf)
            tool.chmod(0o755)
            return subprocess.run(
                ["bash", "-c", 'set -euo pipefail; . "$1"; linked_symbols candidate', "bash", str(HELPER)],
                env={**os.environ, "PATH": f"{directory}:{os.environ['PATH']}"},
                text=True, capture_output=True,
            )

    def test_hides_only_the_rows_mold_writes_for_itself(self):
        table = "\n".join((*MOLD_ROWS, *PROGRAM_ROWS))
        result = self.linked_symbols(f"#!/bin/sh\ncat <<'EOF'\n{table}\nEOF\n")
        self.assertEqual((result.returncode, result.stdout.splitlines()), (0, list(PROGRAM_ROWS)))

    def test_reports_a_failed_readelf(self):
        self.assertEqual(self.linked_symbols("#!/bin/sh\nexit 3\n").returncode, 3)


if __name__ == "__main__":
    unittest.main()
