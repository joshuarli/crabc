##! Regression check of the crabc-rs tests as static arm64 binaries: under the owned
##! emulator on x86_64, natively on arm64. Never qualification evidence.

use results

const EMULATOR_COMMIT = "50b6d777f6c998e980b58aeae9698a6866e8be38"
const EMULATOR_REPOSITORY = "https://github.com/laputa-systems/arm64emu-user"
const TARGET = "aarch64-unknown-linux-musl"
const BINARY_SECONDS = 300
const LOG_LINES = 40

type Environment = {alpine_image: Str}
type Pins = {environment: Environment}
type Message = {reason: Str}
type Target = {name: Str, kind: List[Str]}
type Artifact = {target: Target, executable: Str?}
type Binary = {name: Str, path: Path}
type Place = {root: Path, work: Path, image: Str}

proc build_emulator(work: Path) -> Result[Path, Error] {
  let source = work / "emulator"
  source.remove()
  source.mkdir()
  let jobs = (run.text nproc).trim()
  cd (source) {
    run git init --quiet
    run git fetch --quiet --depth=1 $EMULATOR_REPOSITORY $EMULATOR_COMMIT
    run git checkout --quiet --detach FETCH_HEAD
    let head = (run.text git rev-parse HEAD).trim()
    guard head == EMULATOR_COMMIT else { fail f"emulator checkout is {head}, not {EMULATOR_COMMIT}" }
    run make --silent f"--jobs={jobs}"
  }
  Ok(source / "arm64chroot")
}

# Two crabc-rs tests look up the account that runs them.
proc unpack_rootfs(place: Place) -> Result[Path, Error] {
  let rootfs = place.work / "rootfs"
  rootfs.remove()
  rootfs.mkdir()
  let container = (run.text docker create --quiet --platform linux/arm64 $place.image).trim()
  defer { run docker rm $container > /dev/null }
  let archive = place.work / "rootfs.tar"
  run docker export f"--output={archive}" $container
  run tar -x -f $archive -C $rootfs --no-same-owner "--exclude=dev/*"
  archive.remove()
  let id = unix.id()?
  let passwd = rootfs / "etc/passwd"
  let group = rootfs / "etc/group"
  passwd.write(passwd.read_text()? + f"runner:x:{id.uid}:{id.gid}::/tmp:/bin/sh\n")
  group.write(group.read_text()? + f"runner:x:{id.gid}:\n")
  Ok(rootfs)
}

# RUSTFLAGS replaces the target's flags in .cargo/config.toml, which build dynamic
# artifacts for the arm64 image. rust-lld comes with the pinned toolchain; the arm64
# image's linker is a wrapper for that image's own GCC.
proc build_tests(place: Place, only: Str) -> Result[List[Binary], Error] {
  let host = (run.text rustc --print host-tuple).trim()
  let sysroot = (run.text rustc --print sysroot).trim()
  let selection = if only == "" { "*" } else { only }
  let output = cd (place.root) {
    env ({
      CARGO_TARGET_DIR: f"{place.work}/target",
      CARGO_PROFILE_DEV_DEBUG: "0",
      CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER: f"{sysroot}/lib/rustlib/{host}/bin/rust-lld",
      RUSTFLAGS: "-Clink-dead-code -Ctarget-feature=+crt-static -Clink-self-contained=yes",
    }) {
      run.text cargo test --locked -p crabc-rs --no-run --target $TARGET --message-format=json-render-diagnostics --test $selection
    }?
  }?
  let binaries: List[Binary] = collect {
    for line in output.lines() {
      let decoded = json.decode(line)?
      continue when decoded.require(Message)?.reason != "compiler-artifact"
      let artifact = decoded.require(Artifact)?
      if let path = artifact.executable {
        yield Binary(name: artifact.target.name, path: fp"{path}") when artifact.target.kind == ["test"]
      }
    }
  }
  Ok(binaries |> sort-by .name)
}

proc emulated_command(place: Place, rootfs: Path) -> Result[List[Str], Error] {
  let emulator = build_emulator(place.work)?
  let package = place.root / "crabc-rs"
  let target = place.work / "target"
  # A real mount has a directory under it, which path resolution can walk.
  for shared in [package, target] { fp"{rootfs}{shared}".mkdir() }
  let binds = ["-b", f"{package}:{package}", "-b", f"{target}:{target}", "-b", "/dev:/dev", "-b", "/sys:/sys"]
  Ok([f"{emulator}", "-j", "--strict", @binds, "-w", f"{package}", "-E", "TMPDIR=/tmp", f"{rootfs}"])
}

proc native_command(place: Place, rootfs: Path) -> Result[List[Str], Error] {
  let package = place.root / "crabc-rs"
  let target = place.work / "target"
  let id = unix.id()?
  let accounts = collect {
    for name in ["passwd", "group"] { yield f"--volume={rootfs}/etc/{name}:/etc/{name}:ro" }
  }
  let volumes = [f"--volume={package}:{package}", f"--volume={target}:{target}", @accounts]
  let limits = ["--network=host", "--cap-drop=ALL", "--security-opt=seccomp=unconfined", f"--user={id.uid}:{id.gid}"]
  Ok(["docker", "run", "--rm", "--init", @limits, @volumes, f"--workdir={package}", "--env=TMPDIR=/tmp", place.image])
}

proc run_tests(place: Place, binaries: List[Binary], guest: List[Str]) -> Result[List[results.Run], Error] {
  let logs = place.work / "logs"
  logs.remove()
  logs.mkdir()
  let runs = collect {
    for binary in binaries {
      let stdout = logs / f"{binary.name}.out"
      let stderr = logs / f"{binary.name}.err"
      let done = run.status timeout -k 10 $BINARY_SECONDS @guest $binary.path --test-threads=1 < /dev/null > $stdout 2> $stderr
      yield results.Run(
        binary: binary.name,
        code: done.shell_code()?,
        stdout: stdout.read_bytes()?.decode_lossy(),
        stderr: stderr.read_bytes()?.decode_lossy(),
      )
    }
  }
  Ok(runs)
}

pure tail(text: Str) -> Str {
  let lines = text.lines()
  let first = if lines.len() > LOG_LINES { lines.len() - LOG_LINES } else { 0 }
  lines[first..lines.len()].join("\n")
}

proc explain(place: Place, problems: List[results.Problem], runs: List[results.Run]) {
  let commit = (run.text git -C $place.root rev-parse HEAD).trim()
  for name in problems |> map .binary |> unique-by { . } {
    print f"== {name}"
    for item in problems {
      print f"  {item.text}" when item.binary == name
    }
    for item in runs {
      if item.binary == name {
        print (tail(item.stdout))
        print (tail(item.stderr))
      }
    }
    print f"  crabc {commit}, arm64emu-user {EMULATOR_COMMIT}"
    print "  repeat on native arm64 Linux, in a checkout of that crabc commit:"
    print f"    sh bootstrap/buildlib-tasks scripts/arm64-emulated/run.xsh --only={name}"
  }
  print "Triage: docs/development.md#emulated-arm64-regression-check"
}

cli main(only = "") {
  let here = process.script_path()?.resolve()?.parent()
  let root = here.parent().parent()
  let machine = system.uname()?.machine
  guard machine in ["x86_64", "aarch64"] else { fail f"unsupported host: {machine}" }
  let place = Place(
    root:,
    work: root / ".work/arm64-emulated",
    image: toml.read(root / "compat/upstreams.toml")?.require(Pins)?.environment.alpine_image,
  )
  let listed = results.parse_expected((here / "expected.tsv").read_text()?)?
  let sources = [entry.name for entry in fs.children(root / "crabc-rs/tests")? if entry.kind == "file" and entry.ext == "rs"]
  var built = [name[0..name.byte_len() - 3] for name in sources]
  var expected = listed
  if only != "" {
    guard only in built else { fail f"crabc-rs has no test {only}" }
    built = [only]
    expected = {}
    for {key, value} in listed {
      if key.starts_with(f"{only}::") { expected[key] = value }
    }
  }
  let binaries = build_tests(place, only)?
  let rootfs = unpack_rootfs(place)?
  let native = machine == "aarch64"
  let guest = if native { native_command(place, rootfs)? } else { emulated_command(place, rootfs)? }
  let runs = run_tests(place, binaries, guest)?
  let problems = results.compare(built, runs, expected)?
  let how = if native { "natively" } else { "under the emulator" }
  print f"{runs.len()} binaries {how}: {results.total(runs, "ok")?} ok, {results.total(runs, "FAILED")?} failed, {results.total(runs, "ignored")?} ignored"
  print "A regression check only: not qualification, release, parity, performance or memory-ordering evidence."
  if ! problems.is_empty() {
    explain(place, problems, runs)
    eprint f"{problems.len()} differences from the expected results"
    exit 1
  }
}
