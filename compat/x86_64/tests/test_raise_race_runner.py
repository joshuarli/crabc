"""The raise-race runner repeats only the pinned test's own late-fork race."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TEST_ENVIRONMENT = "image"

ROOT = Path(__file__).resolve().parents[3]

# A stand-in with the pinned test's file name, counters and start(). MODE says
# what the first run does; every later run is clean, unless ALWAYS is set.
SOURCE = r"""
#include <fcntl.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>
static volatile int c0, c1, child;
__attribute__((noinline)) static void elsewhere(void) { for (;;) {} }
static void late(int forks, int how)
{
    c1 = forks;
    if (fork()) return;
    child = how != 'f';
    if (how == 'e') elsewhere();
    if (how == 'p' || how == 'f') for (;;) pause();
}
__attribute__((noinline, used)) static void *start(void *unused)
{
    while (c1 < 100);
    return unused;
}
int main(void)
{
    int first = open("/ran", O_CREAT | O_EXCL | O_WRONLY, 0600) >= 0 || ALWAYS;
    if (!first) return 0;
    c0 = MODE == 'r' ? 999 : 1000;
    switch (MODE) {
    case 'x': return 7;
    case 'o': puts("unexpected"); return 0;
    case 'w': for (int i = 0; i < 100; i++) puts("/src/raise-race.c:49: wait failed: No child process"); return 0;
    case 'e': case 'p': case 'f': late(7, MODE); break;
    case 'm': late(7, 'p'); late(8, 's'); break;
    default: late(7, MODE); if (!child) late(8, MODE);
    }
    if (child) start(0);
    c1 = MODE == 'n' ? 99 : 100;
    while (wait(0) > 0) {}
    return 0;
}
"""
DRIVER = "import sys; sys.path.insert(0, sys.argv.pop(1)); import run_raise_race as runner; " \
    "runner.DEADLINE = float(sys.argv.pop(1)); runner.ATTEMPTS = 3; raise SystemExit(runner.main())"


class RaiseRaceRunnerTests(unittest.TestCase):
    def attempt(self, mode: str, always: bool = False, deadline: int = 30) -> tuple[int, list[str], str]:
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory).resolve()
            root = work / "root"
            root.mkdir()
            (work / "raise-race.c").write_text(SOURCE, encoding="utf-8")
            built = subprocess.run(["gcc", "-static", "-O1", f"-DMODE='{mode}'", f"-DALWAYS={int(always)}",
                                    "raise-race.c", "-o", "root/raise-race"], cwd=work, capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stderr)
            result = subprocess.run([sys.executable, "-B", "-c", DRIVER, str(ROOT / "compat/x86_64"),
                                     str(deadline), str(root), str(work / "case"), "/raise-race"], capture_output=True, text=True, timeout=100)
            self.assertTrue((work / "case.attempts.json").is_file(), result.stderr)
            record = json.loads((work / "case.attempts.json").read_text())
            left = [path for path in Path("/proc").glob("[0-9]*/exe") if self.runs(path, root)]
            self.assertEqual(left, [])
            return result.returncode, [entry["outcome"] for entry in record], (work / "case.stdout").read_text()

    @staticmethod
    def runs(path: Path, root: Path) -> bool:
        try:
            return path.readlink().is_relative_to(root)
        except OSError:
            return False

    def test_late_children_start_a_new_attempt_that_must_be_clean(self) -> None:
        self.assertEqual(self.attempt("s"), (0, ["late-child-spins", "complete"], ""))
        self.assertEqual(self.attempt("w"), (0, ["late-child-waits", "complete"], ""))

    def test_late_children_every_time_never_pass(self) -> None:
        self.assertEqual(self.attempt("s", always=True)[:2], (125, ["late-child-spins"] * 3))

    def test_any_other_hang_fails_at_the_deadline(self) -> None:
        for mode, what in (("p", "late child blocked in a call"), ("e", "late child spinning outside start"),
                           ("f", "child that never left fork"), ("r", "child that lost a raise"),
                           ("m", "blocked child beside a late one"), ("n", "parent that lost a fork signal")):
            with self.subTest(what):
                self.assertEqual(self.attempt(mode, deadline=2)[:2], (124, ["failed"]))

    def test_an_ordinary_failure_or_output_is_not_repeated(self) -> None:
        self.assertEqual(self.attempt("x")[:2], (7, ["failed"]))
        self.assertEqual(self.attempt("o"), (0, ["complete"], "unexpected\n"))


if __name__ == "__main__":
    unittest.main()
