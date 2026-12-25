##! Each way the emulated run must fail, shown on small reports.

use results

const EXPECTED = "# comment\nprobe::needs_root\tneeds root\n"

const REPORT = """
running 3 tests
test needs_root ... FAILED
test plain ... ok
test skipped ... ignored, run by its parent

failures:

test result: FAILED. 1 passed; 1 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s

"""

proc problems(stdout: Str, code = 101, stderr = "", built = ["probe"]) -> Result[List[Str], Error] {
  let runs = [results.Run(binary: "probe", code:, stdout:, stderr:)]
  let found = results.compare(built, runs, results.parse_expected(EXPECTED)?)?
  Ok([item.text for item in found])
}

proc same(found: List[Str], want: List[Str]) {
  assert found == want, found.join("; ")
}

test expected_results_pass {
  same(problems(REPORT)?, [])
}

test new_failure_fails {
  let report = REPORT.replace("plain ... ok", with: "plain ... FAILED").replace("1 passed; 1 failed", with: "0 passed; 2 failed")
  same(problems(report)?, ["plain: FAILED"])
}

test expected_failure_that_passes_fails {
  let report = REPORT.replace("needs_root ... FAILED", with: "needs_root ... ok").replace("1 passed; 1 failed", with: "2 passed; 0 failed")
  same(problems(report, code: 0)?, ["needs_root: ok, but expected.tsv lists it as failing"])
}

test expected_failure_that_disappears_fails {
  let report = REPORT.replace("needs_root ... FAILED", with: "renamed ... ok").replace("1 passed; 1 failed", with: "2 passed; 0 failed")
  same(problems(report, code: 0)?, ["probe::needs_root is in expected.tsv but was not reported"])
}

test binary_that_dies_fails {
  let report = """
running 3 tests
test needs_root ... FAILED
test plain ... """
  same(problems(report, code: 139)?, ["died or timed out (exit 139) having started 2 of 3 tests", "plain: missing"])
}

test silent_binary_fails {
  let found = problems("", code: 0)?
  assert "died or timed out (exit 0) having started 0 of 0 tests" in found, found.join("; ")
}

test binary_without_tests_fails_unless_listed {
  let report = "running 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
  assert "(no tests): none" in problems(report, code: 0)?
  let runs = [results.Run(binary: "probe", code: 0, stdout: report, stderr: "")]
  let listed = results.parse_expected("probe::(no tests)\tmacOS only\n")?
  assert results.compare(["probe"], runs, listed)?.is_empty()
}

test count_below_the_binary_fails {
  let report = REPORT.replace("test plain ... ok\n", with: "")
  same(problems(report)?, ["reported 2 results, but the binary has 3 tests"])
}

test filtered_tests_fail {
  let report = REPORT.replace("0 filtered", with: "4 filtered")
  same(problems(report)?, ["reported 3 results, but the binary has 3 tests"])
}

test built_binary_that_did_not_run_fails {
  same(problems(REPORT, built: ["probe", "other"])?, ["was built but did not run"])
}

test unsupported_line_fails_when_the_tests_pass {
  let line = "arm64chroot: unsupported prctl option 99"
  same(problems(REPORT, stderr: f"{line}\n")?, [f"the emulator stopped: {line}"])
}

test strict_exit_fails {
  let found = problems(REPORT, code: 70)?
  assert "exit 70: the emulator lacks something the binary needs" in found, found.join("; ")
}

test exit_code_must_match_the_results {
  same(problems(REPORT, code: 0)?, ["exit 0, but its results mean exit 101"])
}

test nested_reports_and_split_results_belong_to_their_test {
  let nested = """

running 1 test
test child ... FAILED

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 2 filtered out; finished in 0.00s
ok

"""
  same(problems(REPORT.replace("plain ... ok\n", with: f"plain ... {nested}"))?, [])
  let unfinished = "\nrunning 1 test\nok\n"
  same(problems(REPORT.replace("plain ... ok\n", with: f"plain ... {unfinished}"))?, [])
}

test malformed_expected_list_is_refused {
  assert results.parse_expected("probe::test\n") is Err(_)
  assert results.parse_expected("probe::test\ta\nprobe::test\tb\n") is Err(_)
}
