"""Check the runner, the selection and the record of the standalone libc checks."""

import contextlib
import io
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import standalone_checks as checks  # noqa: E402

DISPATCHER = """#!/bin/sh
cat <<'EOF' >/dev/null
  libc-good  a check that passes
  libc-bad  a check that fails
  libc-named  a check behind a function
EOF
run_named() {
    run_in_container bash /workspace/compat/x86_64/run_libc_named.sh
}
case "$1" in
    libc-good|libc-other) ;;
esac
case "$1" in
    libc-good)
        run_in_container bash "/workspace/compat/x86_64/run_libc_good.sh"
        ;;
    libc-bad)
        echo broken
        ;;
    libc-named)
        run_named
        ;;
esac
[ "$1" != libc-bad ]
"""


class StandaloneChecksTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for name, text in {
            checks.DISPATCHER: DISPATCHER,
            checks.FAILING: "# check\twhy it fails\n",
            "compat/x86_64/run_libc_good.sh": "cc compat/x86_64/good.c include/shared.h compat/x86_64/names.txt\n",
            "compat/x86_64/run_libc_named.sh": "cc compat/x86_64/named.c include/shared.h compat/x86_64/names.txt\n",
            "compat/x86_64/good.c": "int main(void) { return good(); }\n",
            "compat/x86_64/named.c": "int main(void) { return named_alias(); }\n",
            "compat/x86_64/names.txt": "good\nnamed_alias\n",
            "include/shared.h": "int good(void);\nint named_alias(void);\n",
            "libc/src/good.rs": "#[no_mangle]\npub extern \"C\" fn good() -> i32 { 0 }\n",
            "libc/src/alias.rs": 'global_asm!(".weak named_alias");\n',
            "libc/src/private.rs": "fn good() {}\n",
        }.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        (self.root / checks.DISPATCHER).chmod(0o755)

    def run_all(self, listed: str = "") -> tuple[int, str]:
        (self.root / checks.FAILING).write_text(listed)
        output = io.StringIO()
        with mock.patch.object(checks, "ROOT", self.root), contextlib.redirect_stdout(output), \
                mock.patch.object(sys, "argv", ["standalone_checks.py", "--all"]):
            return checks.main(), output.getvalue()

    def test_reports_failures_and_stale_entries(self):
        status, output = self.run_all()
        self.assertEqual(status, 1)
        self.assertIn("FAIL libc-bad (exit 1)\nbroken", output)
        self.assertEqual(self.run_all("libc-bad\ta reason\n")[0], 0)
        status, output = self.run_all("libc-bad\ta reason\nlibc-good\ta reason\n")
        self.assertEqual(status, 1)
        self.assertIn("libc-good", output.split("PASSES", 1)[1])

    def test_a_listed_check_needs_a_reason(self):
        for text in ("libc-bad\n", "libc-bad\t \n", "libc-bad\ta\nlibc-bad\tb\n"):
            with self.subTest(text), self.assertRaises(ValueError):
                self.run_all(text)

    def test_selects_the_checks_a_change_touches(self):
        both = ["libc-good", "libc-named"]
        for changed, expected in {
            "compat/x86_64/run_libc_good.sh": ["libc-good"],
            "compat/x86_64/named.c": ["libc-named"],
            "include/shared.h": both,
            "libc/src/good.rs": ["libc-good"],
            "libc/src/alias.rs": ["libc-named"],
            "libc/src/private.rs": [],
            "README.md": [],
            "Cargo.lock": ["libc-bad", *both],
            "compat/x86_64/source_runtime_libc.sh": ["libc-bad", *both],
        }.items():
            with self.subTest(changed):
                self.assertEqual(checks.touched(self.root, DISPATCHER, {changed}), expected)


class RepositoryTests(unittest.TestCase):
    def test_every_check_has_a_source(self):
        dispatcher = (checks.ROOT / checks.DISPATCHER).read_text()
        self.assertGreater(len(checks.roster(dispatcher)), 300)
        for command in checks.roster(dispatcher):
            with self.subTest(command):
                self.assertTrue(any((checks.ROOT / name).is_file() for name in checks.runners(dispatcher, command)))

    def test_the_ledger_never_calls_a_failing_check_verified(self):
        failing = {f"./{checks.DISPATCHER} {name}" for name in checks.failing(checks.ROOT)}
        pending = [tomllib.loads((checks.ROOT / "compat/x86_64/parity.toml").read_text())]
        records = []
        while pending:
            value = pending.pop()
            pending.extend(value.values() if isinstance(value, dict) else value if isinstance(value, list) else ())
            if isinstance(value, dict) and {"state", "command"} <= value.keys():
                records.append(value)
        self.assertTrue(records)
        for record in records:
            if record["state"] != "required":
                self.assertEqual(record["state"] == "failing", record["command"] in failing, record["command"])


if __name__ == "__main__":
    unittest.main()
