##! Read libtest output and compare it with the expected results.

const NO_TESTS = "(no tests)"
const UNSUPPORTED = "arm64chroot: unsupported"
const STRICT_EXIT = 70
const TEST_FAILURE_EXIT = 101

## One test binary's exit code and output.
export type Run = {binary: Str, code: Int, stdout: Str, stderr: Str}

## A difference from the expected results.
export type Problem = {binary: Str, text: Str}

## The binary's own results, by test name.
export type Report = {declared: Int, finished: Bool, summary: Map[Int], results: Map[Str]}

pure count(report: Report, status: Str) -> Int {
  [name for name in report.results.keys() if (report.results.get(name) ?? "") == status].len()
}

## Read one binary's report. A test's output can separate its name from its result, and a
## test that runs its binary again prints a whole nested report, which is not counted.
export pure parse(stdout: Str) -> Result[Report, Error] {
  var pending = []
  var results: Map[Str] = {}
  var declared = 0
  var summary: Map[Int] = {}
  var finished = false
  for line in stdout.lines() {
    continue when line == ""
    finished = false
    let header = rx"^running ([0-9]+) tests?$".captures(line)
    if ! header.is_empty() {
      if pending.is_empty() { declared = header[1] as Int }
      pending = [@pending, ""]
      continue
    }
    let totals = rx"^test result: [A-Za-z]+\. ([0-9]+) passed; ([0-9]+) failed; ([0-9]+) ignored; [0-9]+ measured; ([0-9]+) filtered out".captures(line)
    if ! totals.is_empty() {
      if pending.len() > 1 { pending = pending[0..pending.len() - 1] }
      summary = {
        ok: totals[1] as Int,
        FAILED: totals[2] as Int,
        ignored: totals[3] as Int,
        filtered: totals[4] as Int,
      }
      finished = true
      continue
    }
    continue when pending.is_empty()
    var status = line
    let started = rx"^test (.+?) \.\.\. (.*)$".captures(line)
    if ! started.is_empty() {
      let last = pending.len() - 1
      if last == 0 and pending[0] != "" { results[pending[0]] = "missing" }
      pending = [@pending[0..last], started[1]]
      status = if started[2].starts_with("ignored, ") { "ignored" } else { started[2] }
    }
    if status in ["ok", "FAILED", "ignored"] {
      while pending.len() > 1 and pending[-1] == "" {
        pending = pending[0..pending.len() - 1]
      }
      let last = pending.len() - 1
      if last == 0 and pending[0] != "" { results[pending[0]] = status }
      pending = [@pending[0..last], ""]
    }
  }
  if ! pending.is_empty() and pending[0] != "" { results[pending[0]] = "missing" }
  if finished and declared == 0 { results[NO_TESTS] = "none" }
  Ok(Report(declared:, finished:, summary:, results:))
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
    if ! report.finished {
      yield f"died or timed out (exit {item.code}) having started {report.results.len()} of {report.declared} tests"
    } else {
      let failed = count(report, "FAILED")
      let counted = failed + count(report, "ok") + count(report, "ignored")
      let agrees = [status for status in ["ok", "FAILED", "ignored"] if count(report, status) != (report.summary.get(status) ?? -1)].is_empty()
      if counted != report.declared or ! agrees or (report.summary.get("filtered") ?? -1) != 0 {
        yield f"reported {counted} results, but the binary has {report.declared} tests"
      }
      let code = if failed == 0 { 0 } else { TEST_FAILURE_EXIT }
      yield f"exit {item.code}, but its results mean exit {code}" when item.code != code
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
      if listed and (value == "ok" or value == "ignored") {
        problems += [Problem(binary: item.binary, text: f"{key}: {value}, but expected.tsv lists it as failing")]
      }
      if ! listed and value != "ok" and value != "ignored" {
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

## Count the results with one status over all runs.
export pure total(runs: List[Run], status: Str) -> Result[Int, Error] {
  var sum = 0
  for item in runs { sum += count(parse(item.stdout)?, status) }
  Ok(sum)
}
