"""Check what the runner of the owned checks runs, reports and leaves out."""

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import owned_checks as checks  # noqa: E402

DISPATCHER = """#!/bin/sh
cat <<'EOF' >/dev/null
  owned-bad  a check that fails
  owned-good  a check that passes
  owned-late  a check that comes after the failure
  owned-prepared  a command whose files others use
  owned-product  a check that wants a sysroot
  owned-receipts  a check that wants the output of others
  libc-other  a check of another family
EOF
echo "$@" >> calls
case "$1" in
    owned-bad) echo broken; exit 3 ;;
    owned-product) [ "$2" = "$PWD/.work/x86_64/owned-checks/dynamic/installed" ] ;;
esac
"""
TABLE = """# check\thow\ttext
owned-prepared\tneeds\tfiles for the others
owned-product\targuments\t{dynamic}
owned-receipts\tskip\tjoins the receipts of others
"""


class OwnedChecksTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        for name, text in {checks.DISPATCHER: DISPATCHER, checks.TABLE: TABLE}.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        (self.root / checks.DISPATCHER).chmod(0o755)
        work = f"{self.root}/{checks.WORK}"
        for patch in (mock.patch.object(checks, "ROOT", self.root),
                      mock.patch.object(checks, "SYSROOTS", {
                          "work": work, "static": f"{work}/static", "dynamic": f"{work}/dynamic/installed",
                          "container_dynamic": f"{work}/dynamic/installed"})):
            patch.start()
            self.addCleanup(patch.stop)

    def run_checks(self, *arguments):
        output = io.StringIO()
        with mock.patch.object(sys, "argv", ["owned_checks.py", *arguments]), \
                mock.patch.dict("os.environ", {"GITHUB_STEP_SUMMARY": f"{self.root}/page"}), \
                contextlib.redirect_stdout(output):
            status = checks.main()
        return status, output.getvalue()

    def test_a_failure_is_reported_and_stops_nothing(self):
        status, output = self.run_checks()
        self.assertEqual(status, 1)
        self.assertIn("FAIL owned-bad (exit 3", output)
        self.assertIn("broken", output)
        self.assertIn("ok   owned-late", output)
        self.assertIn("ok   owned-product", output)
        self.assertIn("6 run, 1 failed, 1 did not run", output)

    def test_every_check_that_did_not_run_is_named_with_its_reason(self):
        _, output = self.run_checks()
        self.assertIn("SKIP owned-receipts: joins the receipts of others", output)
        self.assertNotIn("ok   owned-receipts", output)
        self.assertIn("SKIP owned-receipts: joins the receipts of others", (self.root / "page").read_text())
        self.assertNotIn("libc-other", output + (self.root / "calls").read_text())

    def test_the_files_that_others_use_are_prepared_first(self):
        self.run_checks()
        first = (self.root / "calls").read_text().splitlines()[:2]
        self.assertEqual([line.split()[0] for line in first], ["owned-prepared", checks.DYNAMIC[0]])

    def test_a_clean_run_succeeds(self):
        path = self.root / checks.DISPATCHER
        path.write_text(DISPATCHER.replace("exit 3", "exit 0"))
        status, output = self.run_checks()
        self.assertEqual(status, 0, output)

    def test_a_second_run_does_not_reuse_the_products_of_the_first(self):
        self.run_checks()
        with contextlib.redirect_stderr(io.StringIO()) as error, self.assertRaises(SystemExit):
            self.run_checks()
        self.assertIn(f"remove {checks.WORK} of the last run first", error.getvalue())

    def test_the_table_rejects_a_stale_name_and_a_missing_reason(self):
        with self.assertRaisesRegex(ValueError, "no such check: owned-gone"):
            checks.plan(DISPATCHER, checks.table("owned-gone\tskip\tits reason\n"))
        for text in ("owned-bad\tskip\t \n", "owned-bad\tskip\n", "owned-bad\tignore\twhy\n",
                     "owned-bad\tskip\twhy\nowned-bad\tskip\twhy\n"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                checks.table(text)

    def test_the_real_table_fits_the_real_script(self):
        root = Path(__file__).resolve().parents[3]
        first, run, skipped = checks.plan((root / checks.DISPATCHER).read_text(), checks.table((root / checks.TABLE).read_text()))
        names = [name for name, _ in first + run] + list(skipped)
        self.assertEqual(sorted(names), checks.roster((root / checks.DISPATCHER).read_text(), "owned"))


if __name__ == "__main__":
    unittest.main()
