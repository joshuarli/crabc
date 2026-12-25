##! Read libtest output and compare it with the expected results.

const NO_TESTS = "(no tests)"
const UNSUPPORTED = "arm64chroot: unsupported"
const STRICT_EXIT = 70
const TEST_FAILURE_EXIT = 101

# How one test ended. NoTests is for a binary that has none.
enum Outcome: Str { Passed = "ok", Failed = "FAILED", Ignored = "ignored", Missing = "missing", NoTests = "none" }
type Summary = {passed: Int, failed: Int, ignored: Int, filtered: Int}

## One test binary's exit code and output.
export type Run = {binary: Str, code: Int, stdout: Str, stderr: Str}

## A difference from the expected results.
export type Problem = {binary: Str, text: Str}

## The binary's own results, by test name.
export type Report = {declared: Int, summary: Summary?, results: Map[Outcome]}

pure count(report: Report, outcome: Outcome) -> Int {
  var found = 0
  for {key: _, value} in report.results { found += 1 when value == outcome }
  found
}

pure reported(text: Str) -> Outcome? {
  match text {
    "ok" => .Passed
    "FAILED" => .Failed
    "ignored" => .Ignored
    else => null
  }
}

## Read one binary's report. A test's output can separate its name from its result, and a
## test that runs its binary again prints a whole nested report, which is not counted.
export pure parse(stdout: Str) -> Result[Report, Error] {
  var pending = []
  var results: Map[Outcome] = {}
  var declared = 0
  var summary: Summary? = null
  for line in stdout.lines() {
    continue when line == ""
    summary = null
    let header = rx"^running ([0-9]+) tests?$".captures(line)
    if ! header.is_empty() {
      if pending.is_empty() { declared = header[1] as Int }
      pending = [@pending, ""]
      continue
    }
    let totals = rx"^test result: [A-Za-z]+\. ([0-9]+) passed; ([0-9]+) failed; ([0-9]+) ignored; [0-9]+ measured; ([0-9]+) filtered out".captures(line)
    if ! totals.is_empty() {
      if pending.len() > 1 { pending = pending[0..pending.len() - 1] }
      summary = Summary(
        passed: totals[1] as Int,
        failed: totals[2] as Int,
        ignored: totals[3] as Int,
        filtered: totals[4] as Int,
      )
      continue
    }
    continue when pending.is_empty()
    var status = line
    let started = rx"^test (.+?) \.\.\. (.*)$".captures(line)
    if ! started.is_empty() {
      let last = pending.len() - 1
      if last == 0 and pending[0] != "" { results[pending[0]] = .Missing }
      pending = [@pending[0..last], started[1]]
      status = if started[2].starts_with("ignored, ") { "ignored" } else { started[2] }
    }
    if let outcome = reported(status) {
      while pending.len() > 1 and pending[-1] == "" {
        pending = pending[0..pending.len() - 1]
      }
      let last = pending.len() - 1
      if last == 0 and pending[0] != "" { results[pending[0]] = outcome }
      pending = [@pending[0..last], ""]
    }
  }
  if ! pending.is_empty() and pending[0] != "" { results[pending[0]] = .Missing }
  if summary != null and declared == 0 { results[NO_TESTS] = .NoTests }
  Ok(Report(declared:, summary:, results:))
}

## Read the expected list: test ID to reason.
export pure parse_expected(text: Str) -> Result[Map[Str], Error] {
  var expected: Map[Str] = {}
  for line in text.lines() {
    continue when line == "" or line.starts_with("#")
    let fields = line.split("\t")
    guard fields.len() == 2 and "::" in fields[0] and fields[1] != "" else {
      fail f"expected list: want BINARY::TEST, a tab and a reason: {line}"
    }
    guard ! (fields[0] in expected.keys()) else { fail f"expected list: duplicate {fields[0]}" }
    expected[fields[0]] = fields[1]
  }
  Ok(expected)
}

pure check_run(item: Run, report: Report) -> List[Str] {
  collect {
    for line in [@item.stderr.lines(), @item.stdout.lines()] {
      yield f"the emulator stopped: {line}" when UNSUPPORTED in line
    }
    yield f"exit {STRICT_EXIT}: the emulator lacks something the binary needs" when item.code == STRICT_EXIT
    let counted = Summary(
      passed: count(report, .Passed),
      failed: count(report, .Failed),
      ignored: count(report, .Ignored),
      filtered: 0,
    )
    if let summary = report.summary {
      let sum = counted.passed + counted.failed + counted.ignored
      if sum != report.declared or summary != counted {
        yield f"reported {sum} results, but the binary has {report.declared} tests"
      }
      let code = if counted.failed == 0 { 0 } else { TEST_FAILURE_EXIT }
      yield f"exit {item.code}, but its results mean exit {code}" when item.code != code
    } else {
      yield f"died or timed out (exit {item.code}) having started {report.results.len()} of {report.declared} tests"
    }
  }
}

## Compare the runs with the binaries that were built and the expected list.
export pure compare(built: List[Str], runs: List[Run], expected: Map[Str]) -> Result[List[Problem], Error] {
  var problems: List[Problem] = []
  var seen = []
  for item in runs {
    let report = parse(item.stdout)?
    for text in check_run(item, report) { problems += [Problem(binary: item.binary, text:)] }
    for {key, value} in report.results {
      let id = f"{item.binary}::{key}"
      seen += [id]
      let listed = id in expected.keys()
      let accepted = value == .Passed or value == .Ignored
      if listed and accepted {
        problems += [Problem(binary: item.binary, text: f"{key}: {value}, but expected.tsv lists it as failing")]
      }
      if ! listed and ! accepted {
        problems += [Problem(binary: item.binary, text: f"{key}: {value}")]
      }
    }
  }
  let ran = [item.binary for item in runs]
  for binary in built {
    if ! (binary in ran) { problems += [Problem(binary:, text: "was built but did not run")] }
  }
  for id in expected.keys() {
    let binary = id.split("::", maxsplit: 1)[0]
    if ! (id in seen) {
      problems += [Problem(binary:, text: f"{id} is in expected.tsv but was not reported")]
    }
  }
  Ok(problems)
}

## One line with the totals over all runs.
export pure describe(runs: List[Run]) -> Result[Str, Error] {
  let reports = [parse(item.stdout)? for item in runs]
  let passed = [count(report, .Passed) for report in reports] |> sum()
  let failed = [count(report, .Failed) for report in reports] |> sum()
  let ignored = [count(report, .Ignored) for report in reports] |> sum()
  Ok(f"{passed} ok, {failed} failed, {ignored} ignored")
}
