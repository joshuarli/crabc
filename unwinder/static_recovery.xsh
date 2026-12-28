#!/usr/bin/env xsh
##! Check panic recovery and backtraces in static PIEs that use only Crabc's runtime.
##!
##! Each fixture links Crabc's CRT, libc and builtins from SYSROOT and the
##! unwinder from PROVIDER, at -Copt-level 0 and 3, into the new directory OUTPUT.
##! Rust's own libc and libunwind never reach the linker. Works for x86-64 and AArch64.

const PANIC_OUTPUT = """panic static-control=8
panic direct main drops=2
panic resume main drops=3
panic direct worker drops=2
panic resume worker drops=3
panic worker-join=0
"""

type Fixture = {name: Str, expected: Str}

const FIXTURES = [
  Fixture(name: "static_backtrace", expected: "backtrace named frames, panic hook, main thread, worker thread\n"),
  Fixture(name: "cleanup", expected: "unwind: backtrace cleanup payload main thread\n"),
  Fixture(name: "installed_panic_static", expected: PANIC_OUTPUT),
]

# GNU ld omits PT_PHDR from static PIEs, which rcrt1.o needs to find its load address.
proc default_linker() -> Result[Str] {
  for name in ["ld.mold", "mold", "ld.lld"] {
    let found = run.capture --text sh -c "command -v \"$1\"" sh $name
    return Ok(found.stdout.trim()) when found.status.ok
  }
  fail "static recovery needs mold or LLD; pass --linker"
}

cli main(
  sysroot: Path,
  provider: Path,
  output: Path,
  arch = "",
  linker = "",
  rustc_arg: List[Str] = [],
  frame = "",
  runner = "",
) {
  let here = process.script_path()?.resolve()?.parent()
  let machine = if arch == "" { system.uname()?.machine } else { arch }
  guard machine in ["x86_64", "aarch64"] else { fail f"unsupported architecture: {machine}" }
  let unwinder = provider.resolve()?
  let library = fp"{sysroot}/usr/lib".resolve()?
  let command = if linker == "" { default_linker()? } else { linker }
  guard ! output.exists() else { fail f"output exists: {output}" }
  output.mkdir()
  let programs = output.resolve()?
  let through = if frame == "" { fp"{programs}/frame.o" } else { fp"{frame}".resolve()? }
  if frame == "" {
    run gcc -O2 -fPIC -fexceptions -fasynchronous-unwind-tables -c f"{here}/fixtures/cross_dso/frame.c" -o $through
  }
  let launch = runner.fields()
  var failed = false
  for fixture in FIXTURES {
    for level in ["0", "3"] {
      let program = fp"{programs}/{fixture.name}-O{level}"
      let rustc = [
        "rustc", "--edition=2024", "--target", f"{machine}-unknown-linux-musl", f"-Copt-level={level}",
        "-Cpanic=unwind", "-Clink-self-contained=no", "-Clinker-flavor=ld.lld", f"-Clinker={here}/static_link.xsh",
        f"-Clink-arg={through}", @rustc_arg, f"{here}/fixtures/{fixture.name}.rs", "-o", program.display(),
      ]
      env ({
        CRABC_RECOVERY_LINKER: command,
        CRABC_RECOVERY_LIBRARY: library.display(),
        CRABC_RECOVERY_PROVIDER: unwinder.display(),
      }) {
        run @rustc
      }
      let provided = f"{unwinder.name()}(" in fp"{program}.map".read_text()?
      let argv = [@launch, program.display()]
      let result = run.capture --text --timeout=60s @argv
      let passed = provided and result.status.ok and result.stdout == fixture.expected and result.stderr == ""
      print f"{fixture.name} O{level}: {if passed { "ok" } else { "FAILED" }}"
      if ! passed {
        failed = true
        eprint f"{result.stdout}{result.stderr}"
      }
    }
  }
  exit 1 when failed
}
