##! Build the pinned x86-64 core-evidence image reproducibly from the sources lock.

use image_lib
use locks

const RUST_TARGET = "x86_64-unknown-linux-musl"
const MUSL_VERSION = "1.2.6"
const MUSL_REVISION = "7813e9119eb5fe681b6750b8a033a0490bca0941"
const UAPI_VERSION = "5.10"
const UAPI_HEADER_COUNT = 935
const UAPI_HEADER_MANIFEST_SHA256 = "00cdc98ceb35926f68dc57dc0d84a989a6df4f60f84b1ae5981b54bb1088eb0e"
const APK_WORLD = ["bash", "binutils", "build-base", "clang", "ca-certificates",
                   "coreutils", "curl", "git", "perf", "python3", "mold", "rsync",
                   "rustup", "strace", "tar", "xz"]
const CLANG_WORLD = ["clang", "binutils", "make", "python3", "curl", "git"]
const ANSI_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

const USAGE = """usage: build.xsh [-h] [--lock LOCK] --cache CACHE {fetch,assemble} ...

positional arguments:
  {fetch,assemble}

options:
  -h, --help
  --lock LOCK
  --cache CACHE"""

type Device = {name: Str, major: Int, minor: Int}

type AssembleOptions = {
  staging: Path,
  out: Path,
  mold_gcc: Path,
  musl_oracle_gcc: Path,
  load: Bool,
  load_socket: Str,
}

type Request = {phase: Str, lock: Path, cache: Path, assemble: AssembleOptions?}

type LoadedLock = {raw: List[Map[Any]], typed: Map[locks.Input]}

error UsageInvalid = Invalid(message: Str)

proc devices() -> List[Device] {
  [Device(name: "null", major: 1, minor: 3),
   Device(name: "zero", major: 1, minor: 5),
   Device(name: "full", major: 1, minor: 7),
   Device(name: "random", major: 1, minor: 8),
   Device(name: "urandom", major: 1, minor: 9)]
}

proc is_file_follow(address: Path) -> Bool {
  match fs.stat(address, follow_symlinks: true) {
    Ok(info) => info.kind == "file"
    Err(_) => false
  }
}

proc is_dir_follow(address: Path) -> Bool {
  match fs.stat(address, follow_symlinks: true) {
    Ok(info) => info.kind == "dir"
    Err(_) => false
  }
}

proc usage_failure(message: Str) -> Result[Request, Error] {
  Err(UsageInvalid.Invalid(message))
}

proc parse_request(arguments: List[Str], default_lock: Path) -> Result[Request, Error] {
  var lock = default_lock
  var cache: Path? = null
  var index = 0
  while index < arguments.len() {
    let word = arguments[index]
    if word == "-h" or word == "--help" {
      return Ok(Request(phase: "help", lock:, cache: Path(""), assemble: null))
    }
    if word == "--lock" or word == "--cache" {
      if index + 1 >= arguments.len() {
        return usage_failure(f"argument {word}: expected one argument")
      }
      let value = arguments[index + 1]
      if word == "--lock" { lock = Path(value) } else { cache = Path(value) }
      index += 2
      continue
    }
    if word.starts_with("--lock=") or word.starts_with("--cache=") {
      let parts = word.split("=", maxsplit: 1)
      if parts[1] == "" {
        return usage_failure(f"argument {parts[0]}: expected one argument")
      }
      if parts[0] == "--lock" { lock = Path(parts[1]) } else { cache = Path(parts[1]) }
      index += 1
      continue
    }
    break
  }
  if index >= arguments.len() {
    return usage_failure("the following arguments are required: --cache, phase")
  }
  let phase = arguments[index]
  index += 1
  if phase != "fetch" and phase != "assemble" {
    return usage_failure(f"argument phase: invalid choice: {image_lib.python_quote(phase)} (choose from 'fetch', 'assemble')")
  }
  let chosen_cache = if let value = cache {
    value
  } else {
    return usage_failure("the following arguments are required: --cache")
  }
  if phase == "fetch" {
    if index < arguments.len() {
      let rest = arguments[index..]
      return usage_failure(f"unrecognized arguments: {rest.join(separator: " ")}")
    }
    return Ok(Request(phase: "fetch", lock:, cache: chosen_cache, assemble: null))
  }
  var staging: Path? = null
  var out: Path? = null
  var mold_gcc: Path? = null
  var musl_oracle_gcc: Path? = null
  var load = false
  var load_socket = "/var/run/docker.sock"
  while index < arguments.len() {
    let word = arguments[index]
    if word == "--load" {
      load = true
      index += 1
      continue
    }
    if word == "--staging" or word == "--out" or word == "--mold-gcc" or
       word == "--musl-oracle-gcc" or word == "--load-socket" {
      if index + 1 >= arguments.len() {
        return usage_failure(f"argument {word}: expected one argument")
      }
      let value = arguments[index + 1]
      if word == "--staging" {
        staging = Path(value)
      } else if word == "--out" {
        out = Path(value)
      } else if word == "--mold-gcc" {
        mold_gcc = Path(value)
      } else if word == "--musl-oracle-gcc" {
        musl_oracle_gcc = Path(value)
      } else {
        load_socket = value
      }
      index += 2
      continue
    }
    if word.starts_with("--staging=") or word.starts_with("--out=") or
       word.starts_with("--mold-gcc=") or word.starts_with("--musl-oracle-gcc=") or
       word.starts_with("--load-socket=") {
      let parts = word.split("=", maxsplit: 1)
      if parts[1] == "" {
        return usage_failure(f"argument {parts[0]}: expected one argument")
      }
      if parts[0] == "--staging" {
        staging = Path(parts[1])
      } else if parts[0] == "--out" {
        out = Path(parts[1])
      } else if parts[0] == "--mold-gcc" {
        mold_gcc = Path(parts[1])
      } else if parts[0] == "--musl-oracle-gcc" {
        musl_oracle_gcc = Path(parts[1])
      } else {
        load_socket = parts[1]
      }
      index += 1
      continue
    }
    return usage_failure(f"unrecognized arguments: {word}")
  }
  var missing: List[Str] = []
  if staging == null { missing += ["--staging"] }
  if out == null { missing += ["--out"] }
  if mold_gcc == null { missing += ["--mold-gcc"] }
  if musl_oracle_gcc == null { missing += ["--musl-oracle-gcc"] }
  if missing.len() > 0 {
    return usage_failure("the following arguments are required: " + missing.join(separator: ", "))
  }
  let options = AssembleOptions(
    staging: staging ?? Path(""), out: out ?? Path(""), mold_gcc: mold_gcc ?? Path(""),
    musl_oracle_gcc: musl_oracle_gcc ?? Path(""), load:, load_socket:,
  )
  Ok(Request(phase: "assemble", lock:, cache: chosen_cache, assemble: options))
}

proc read_lock(lock_path: Path) -> Result[LoadedLock, Error] {
  let sources = match locks.load_sources(lock_path) {
    Ok(value) => value
    Err(locks.LockError.Invalid {message}) => { fail message }
    Err(failure) => { fail failure.message }
  }
  let document = match json.read(lock_path) {
    Ok(value) => value.require(Map[Any])?,
    Err(failure) => { fail f"cannot read {lock_path}: {failure.message}" }
  }
  let entries = match (document.get("inputs") ?? null).require(List[Any]) {
    Ok(value) => value,
    Err(_) => { fail "inputs must be a list" }
  }
  var raw: List[Map[Any]] = []
  for entry in entries {
    match entry.require(Map[Any]) {
      Ok(item) => { raw += [item] }
      Err(_) => { fail "inputs entries must be objects" }
    }
  }
  var typed: Map[locks.Input] = {}
  for item in sources.inputs {
    typed = typed.set(item.name, item)
  }
  Ok(LoadedLock(raw:, typed:))
}

proc field_string(item: Map[Any], key: Str) -> Str {
  match item.get(key) ?? null {
    value is Str => value
    else => ""
  }
}

proc require_root(phase: Str) -> Result[Unit, Error] {
  if applet.current_euid() != 0 {
    fail f"{phase} must run as root inside the pinned builder image"
  }
  Ok()
}

proc fetch_phase(loaded: LoadedLock, cache: Path) -> Result[Unit, Error] {
  for item in loaded.raw {
    if field_string(item, "role") == "builder" {
      continue
    }
    let name = image_lib.entry_name(item)?
    let pinned = loaded.typed.get(name)?
    let destination = image_lib.cache_path(cache, item)?
    match locks.fetch_input(pinned, destination, timeout: 300s) {
      Ok(_) => {}
      Err(locks.FetchError.Unserved {message}) => { fail message }
      Err(failure) => { fail failure.message }
    }
  }
  Ok()
}

proc verify_cache(loaded: LoadedLock, cache: Path) -> Result[Map[Path], Error] {
  var resolved: Map[Path] = {}
  for item in loaded.raw {
    if field_string(item, "role") == "builder" {
      continue
    }
    let name = image_lib.entry_name(item)?
    let pinned = loaded.typed.get(name)?
    let path = image_lib.cache_path(cache, item)?
    match locks.verify_file(path, pinned) {
      Ok(_) => {}
      Err(locks.FetchError.Unserved {message}) => {
        fail f"staged input differs from the lock: {message}"
      }
      Err(failure) => { fail f"staged input differs from the lock: {failure.message}" }
    }
    resolved = resolved.set(name, path)
  }
  Ok(resolved)
}

proc chroot(root: Path, script: Str) -> Result[Unit, Error] {
  var environment: Map[Bytes] = {}
  environment = environment.set("PATH", bytes.from_text(ANSI_PATH))
  environment = environment.set("LC_ALL", bytes.from_text("C"))
  environment = environment.set("SOURCE_DATE_EPOCH", bytes.from_text(f"{image_lib.SOURCE_DATE_EPOCH}"))
  let plan = process.command_argv(
    "chroot", ["chroot", root.display(), "/bin/sh", "-c", script],
    env: environment, env_clear: true, stdin: p"/dev/null",
    stdout: p"/dev/stderr", stderr: p"/dev/stderr",
  )
  let status = process.run(plan)?
  if !status.exited_with(0) {
    fail f"chroot command failed with status {status.shell_code()?}"
  }
  Ok()
}

proc extract_rootfs(archive: Path, root: Path) -> Result[Unit, Error] {
  root.remove()
  root.mkdir(parents: true)?
  image_lib.extract_tar(archive, root, .Gzip, [])?
  let devices_directory = root / "dev"
  image_lib.ensure_dir(devices_directory)?
  for device in devices() {
    let location = devices_directory / device.name
    if image_lib.target_exists(location) {
      continue
    }
    match fs.mknod(location, "char", 0o666, major: device.major, minor: device.minor) {
      Ok(_) => {}
      Err(_) => {
        if device.name == "null" {
          location.write(bytes.zero(0)?)?
          location.chmod(0o666)?
        }
      }
    }
  }
  Ok()
}

proc install_apks(
  root: Path, apk_prefix: Str, raw_inputs: List[Map[Any]], cache: Path, world: List[Str],
) -> Result[Unit, Error] {
  let staged = root / "var/cache/locked"
  staged.remove()
  staged.mkdir(parents: true)?
  var packages: List[Map[Any]] = []
  for item in raw_inputs {
    let role = field_string(item, "role")
    if role == "apk" {
      let name = image_lib.entry_name(item)?
      if name.starts_with(apk_prefix) {
        packages += [item]
      }
    }
  }
  if packages.len() == 0 {
    fail f"sources lock has no {apk_prefix} inputs"
  }
  for item in packages {
    let source = image_lib.cache_path(cache, item)?
    let filename = image_lib.entry_filename(item)?
    match fs.copy_file(source, staged / filename, overwrite: true) {
      Ok(_) => {}
      Err(failure) => { return Err(failure) }
    }
  }
  chroot(root, "set -eu\n" +
    "apk --arch x86_64 --keys-dir /etc/apk/keys --repositories-file /dev/null " +
    "--no-network add --force-non-repository /var/cache/locked/*.apk\n")?
  (root / "etc/apk/world").write(world.join(separator: "\n") + "\n")?
  staged.remove()
  (root / "var/log/apk.log").remove()
  Ok()
}

proc install_wrappers(root: Path, mold_gcc: Path, musl_oracle_gcc: Path) -> Result[Unit, Error] {
  for name in ["crabc-x86_64-mold-gcc", "crabc-x86_64-musl-gcc"] {
    let source = if name == "crabc-x86_64-mold-gcc" { mold_gcc } else { musl_oracle_gcc }
    let destination = root / "usr/local/bin" / name
    image_lib.ensure_dir(destination.parent())?
    match fs.copy_file(source, destination, overwrite: true) {
      Ok(_) => {}
      Err(failure) => { return Err(failure) }
    }
    destination.chmod(0o755)?
  }
  Ok()
}

proc serve_connection(connection: TcpConnection, files: Map[Path]) -> Result[Unit, Error] {
  var request = bytes.from_text("")
  var done = false
  while !done {
    match connection.recv(max_bytes: 4096) {
      Ok(chunk) => {
        if chunk.len() == 0 {
          done = true
        } else {
          request = bytes.concat([request, chunk])
          if (request.find(bytes.from_text("\r\n\r\n")) ?? -1) >= 0 {
            done = true
          }
          if request.len() > 65536 {
            done = true
          }
        }
      }
      Err(_) => { done = true }
    }
  }
  var served = false
  if request.len() > 0 {
    let text = request.utf8() ?? ""
    let line_end = text.find("\r\n") ?? text.count_chars()
    let first_line = text.byte_slice(0, line_end)
    let words = first_line.fields()
    if words.len() >= 2 {
      let target = words[1]
      let question = target.find("?") ?? -1
      let path_text = if question >= 0 { target.byte_slice(0, question) } else { target }
      let parts = path_text.split("/")
      let leaf = parts[parts.len() - 1]
      if leaf in files {
        let candidate = files.get(leaf)?
        if is_file_follow(candidate) {
          let info = fs.stat(candidate, follow_symlinks: true)?
          let head = f"HTTP/1.0 200 OK\r\nContent-Length: {info.size}\r\n\r\n"
          let root = fs.open_root(candidate.parent())?
          var connected = true
          match connection.send(bytes.from_text(head), timeout: 900s) {
            Ok(_) => {}
            Err(_) => { connected = false }
          }
          if connected {
            let relative = candidate.strip_prefix(candidate.parent())?
            for chunk in root.read_chunks(relative)? {
              match connection.send(chunk, timeout: 900s) {
                Ok(_) => {}
                Err(_) => {
                  connected = false
                  break
                }
              }
            }
          }
          served = true
        }
      }
    }
  }
  if !served {
    match connection.send(bytes.from_text("HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n"), timeout: 60s) {
      Ok(_) => {}
      Err(_) => {}
    }
  }
  match connection.close() {
    Ok(_) => {}
    Err(_) => {}
  }
  Ok()
}

proc serve_dist_daemon(manifest: Path, port_file: Path) -> Result[Unit, Error] {
  var files: Map[Path] = {}
  for line in manifest.read_text()?.lines() {
    let parts = line.split("\t", maxsplit: 1)
    if parts.len() == 2 {
      files = files.set(parts[0], Path(parts[1]))
    }
  }
  let listener = net.listen("127.0.0.1", 0)?
  port_file.write_atomic(f"{listener.port}\n")?
  var serving = true
  while serving {
    match listener.accept() {
      Ok(connection) => { serve_connection(connection, files)? }
      Err(_) => {}
    }
  }
  Ok()
}

proc install_rust(root: Path, dist: Map[Path], channel: Str) -> Result[Unit, Error] {
  let proc_self = root / "proc/self"
  proc_self.mkdir(parents: true)?
  (proc_self / "exe").remove()
  (proc_self / "exe").symlink(to: p"/usr/bin/rustup-init")?
  let scratch_dir = root.parent()
  let manifest_file = fs.temp_sibling(scratch_dir / "dist-files")?
  let port_file = fs.temp_sibling(scratch_dir / "dist-port")?
  defer {
    manifest_file.remove()
    port_file.remove()
  }
  var manifest_text = ""
  for {key: leaf, value: location} in dist {
    manifest_text += f"{leaf}\t{location.display()}\n"
  }
  manifest_file.write(manifest_text)?
  let executable = applet.current_exe().display()
  let script = process.script_path()?.resolve()?
  let argv = [executable, script.display(), "--", "--serve-dist", manifest_file.display(), port_file.display()]
  let plan = process.command_argv(executable, argv)
  let server = spawn plan ?
  defer { let _ = server.cancel(signal: "KILL", kill_after: 0ms) }
  var port: Int? = null
  var tries = 0
  while tries < 1000 and port == null {
    if is_file_follow(port_file) {
      let parsed = port_file.read_text()?.trim().parse_int() ?? 0
      if parsed > 0 {
        port = parsed
      }
    }
    if port == null {
      time.sleep(10ms)?
      tries += 1
    }
  }
  let bound = if let value = port {
    value
  } else {
    fail "the locked dist server did not start"
  }
  let script_text = "set -eu\n" +
    "export HOME=/root RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo\n" +
    "export PATH=/opt/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n" +
    f"export RUSTUP_DIST_SERVER=http://127.0.0.1:{bound}\n" +
    "export RUSTUP_IO_THREADS=1\n" +
    f"/usr/bin/rustup-init -y --profile minimal --default-toolchain {channel}\n" +
    f"rustup target add {RUST_TARGET}\n" +
    "rustup component add rust-src llvm-tools clippy\n" +
    "rustc --version\n"
  chroot(root, script_text)?
  server.cancel(signal: "KILL", kill_after: 0ms)?
  let components = root / f"opt/rustup/toolchains/{channel}-{RUST_TARGET}/lib/rustlib/components"
  if is_file_follow(components) {
    var lines: List[Str] = []
    for line in components.read_text()?.lines() {
      if line != "" {
        lines += [line]
      }
    }
    lines = lines |> sort |> collect()
    components.write(lines.join(separator: "\n") + "\n")?
  }
  (root / "proc/self").remove()
  for scratch in ["opt/rustup/tmp", "opt/rustup/downloads"] {
    let directory = root / scratch
    if is_dir_follow(directory) {
      for child in fs.children(directory, stat: false)? |> collect() {
        child.path.remove()?
      }
    }
  }
  Ok()
}

proc install_kache(archive: Path, destination: Path, version: Str) -> Result[Unit, Error] {
  image_lib.ensure_dir(destination.parent())?
  let scratch = fs.tempdir_in(destination.parent())?
  let directory = scratch.host_path()?
  image_lib.extract_tar(archive, directory, .Gzip, [p"kache"])?
  let member = directory / "kache"
  if !is_file_follow(member) {
    fail "kache archive member is unreadable"
  }
  match fs.copy_file(member, destination, overwrite: true) {
    Ok(_) => {}
    Err(failure) => { return Err(failure) }
  }
  destination.chmod(0o755)?
  scratch.close()?
  let actual = run.text $destination --version
  let trimmed = actual.trim()
  if trimmed != f"kache {version}" {
    fail f"pinned kache version differs: {trimmed}"
  }
  Ok()
}

proc build_musl(root: Path, archive: Path, prefix: Str, cc: Str, extra: Str) -> Result[Unit, Error] {
  let temporary = root / "tmp"
  image_lib.ensure_dir(temporary)?
  image_lib.extract_tar(archive, temporary, .Gzip, [])?
  let source = temporary / f"musl-{MUSL_REVISION}"
  if !is_dir_follow(source) {
    fail f"musl archive did not extract musl-{MUSL_REVISION}"
  }
  let script = "set -eu\n" +
    f"cd /tmp/musl-{MUSL_REVISION}\n" +
    f"CC={cc} ./configure --prefix={prefix} --syslibdir={prefix}/lib\n" +
    "make -s -j\"$(getconf _NPROCESSORS_ONLN)\"\n" +
    "make -s install\n" +
    f"{extra}"
  chroot(root, script)?
  source.remove()
  Ok()
}

proc build_musl_clang(clang_root: Path, archive: Path, destination: Path) -> Result[Unit, Error] {
  let prefix = f"/opt/musl-clang-{MUSL_VERSION}"
  let extra = f"cp config.mak {prefix}/config.mak\n" +
    f"clang --version | head -1 > {prefix}/.clang-version\n" +
    f"test -f {prefix}/lib/libc.so\n" +
    f"test -f {prefix}/lib/ld-musl-x86_64.so.1\n" +
    f"test \"$(readlink -f {prefix}/lib/ld-musl-x86_64.so.1)\" = \"{prefix}/lib/libc.so\"\n"
  build_musl(clang_root, archive, prefix, "clang", extra)?
  let target = destination / "opt" / f"musl-clang-{MUSL_VERSION}"
  target.remove()
  let copied = fs.copy_tree(clang_root / "opt" / f"musl-clang-{MUSL_VERSION}", target, parents: true, overwrite: true, follow_symlinks: false)?
  Ok()
}

proc build_musl_oracle(root: Path, archive: Path, oracle_manifest: Str) -> Result[Unit, Error] {
  let prefix = f"/opt/musl-{MUSL_VERSION}"
  let extra = f"sh tools/musl-gcc.specs.sh {prefix}/include {prefix}/lib " +
    f"{prefix}/lib/ld-musl-x86_64.so.1 > {prefix}/lib/musl-gcc.specs\n" +
    f"test -f {prefix}/lib/libc.so\n" +
    f"test -f {prefix}/lib/ld-musl-x86_64.so.1\n" +
    f"test \"$(readlink -f {prefix}/lib/ld-musl-x86_64.so.1)\" = \"{prefix}/lib/libc.so\"\n" +
    f"cp /usr/lib/libssp_nonshared.a {prefix}/lib/\n" +
    f"sha256sum {prefix}/lib/musl-gcc.specs > {prefix}/.crabc-musl-gcc-specs.sha256\n"
  build_musl(root, archive, prefix, "/usr/local/bin/crabc-x86_64-mold-gcc", extra)?
  (root / "opt" / f"musl-{MUSL_VERSION}" / ".crabc-oracle").write(oracle_manifest)?
  Ok()
}

proc build_uapi(root: Path, archive: Path) -> Result[Unit, Error] {
  let temporary = root / "tmp"
  image_lib.ensure_dir(temporary)?
  image_lib.extract_tar(archive, temporary, .Xz, [])?
  let prefix = f"/opt/linux-{UAPI_VERSION}-uapi"
  let script = "set -eu\n" +
    f"make -C /tmp/linux-{UAPI_VERSION} ARCH=x86 headers_install INSTALL_HDR_PATH={prefix}\n" +
    f"test -f {prefix}/include/linux/kd.h\n" +
    f"test -f {prefix}/include/linux/soundcard.h\n" +
    f"test -f {prefix}/include/linux/vt.h\n" +
    f"(cd {prefix}/include && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum) " +
    f"> {prefix}/.crabc-linux-uapi.headers.sha256\n"
  chroot(root, script)?
  (temporary / f"linux-{UAPI_VERSION}").remove()
  Ok()
}

proc verify_uapi(root: Path, source_sha256: Str) -> Result[Unit, Error] {
  let prefix = root / "opt" / f"linux-{UAPI_VERSION}-uapi"
  let manifest = prefix / ".crabc-linux-uapi.headers.sha256"
  let count = manifest.read_text()?.lines().len()
  if count != UAPI_HEADER_COUNT {
    fail f"UAPI header count {count} != pinned {UAPI_HEADER_COUNT}"
  }
  let digest = image_lib.digest_file(manifest)?
  if digest.sha256 != UAPI_HEADER_MANIFEST_SHA256 {
    fail "UAPI header manifest digest differs from the pin"
  }
  let text = "format=crabc-linux-uapi-v1\n" +
    f"version={UAPI_VERSION}\n" +
    f"source_sha256={source_sha256}\n" +
    "architecture=x86_64\n" +
    "install_arch=x86\n" +
    f"header_count={UAPI_HEADER_COUNT}\n" +
    f"header_manifest_sha256={UAPI_HEADER_MANIFEST_SHA256}\n"
  (prefix / ".crabc-linux-uapi").write(text)?
  Ok()
}

proc rootfs_resolve(root: Path, absolute: Str) -> Result[Path, Error] {
  var current = root / absolute.byte_slice(1)
  for _ in range(40) {
    if (current.kind()? ?? "") == "symlink" {
      let target = current.readlink()?.display()
      current = if target.starts_with("/") {
        root / target.byte_slice(1)
      } else {
        current.parent() / target
      }
    } else {
      return Ok(current)
    }
  }
  fail f"symlink loop resolving {absolute}"
}

proc write_performance_manifest(root: Path) -> Result[Unit, Error] {
  let tools = [
    "/usr/local/bin/crabc-x86_64-musl-gcc",
    "/usr/bin/readelf",
    "/usr/bin/strace",
    f"/opt/musl-{MUSL_VERSION}/lib/ld-musl-x86_64.so.1",
    f"/opt/musl-{MUSL_VERSION}/lib/libc.so",
  ]
  var lines: List[Str] = ["format=crabc-x86_64-performance-image-tools/v2"]
  for tool in tools {
    let resolved = rootfs_resolve(root, tool)?
    let digest = image_lib.digest_file(resolved)?
    lines += [f"{tool} {digest.sha256}"]
  }
  let destination = root / "usr/local/share/crabc-x86_64-performance-image-tools.manifest"
  image_lib.ensure_dir(destination.parent())?
  destination.write(lines.join(separator: "\n") + "\n")?
  destination.chmod(0o444)?
  Ok()
}

proc drop_build_devices(root: Path) -> Result[Unit, Error] {
  let devices_directory = root / "dev"
  for device in devices() {
    (devices_directory / device.name).remove()
  }
  Ok()
}

proc musl_oracle_manifest(loaded: LoadedLock) -> Result[Str, Error] {
  let musl = image_lib.lock_entry(loaded.raw, "musl")?
  let revision = match musl.get("revision") ?? null {
    value is Str if value != "" => value
    else => { fail "musl lock input records no revision" }
  }
  let version = image_lib.required_text(musl, "version")?
  let source_sha256 = image_lib.required_text(musl, "sha256")?
  Ok("format=crabc-pinned-musl-oracle-v1\nversion=" + version + f"\nsource_sha256={source_sha256}\n" +
    f"fallback_revision={revision}\narchitecture=x86_64\n")
}

proc install_binaries(root: Path, downloads: Map[Path], revision: Str) -> Result[Unit, Error] {
  let directory = root / "usr/local/bin"
  image_lib.ensure_dir(directory)?
  for name in ["xsh", "xsht"] {
    let source = downloads.get(name)?
    let data = source.read_bytes()?
    image_lib.require_static(data, name)?
    let destination = directory / name
    destination.write(data)?
    destination.chmod(0o755)?
    let flag = if name == "xsh" { "--version" } else { "--help" }
    let output = run.text $destination $flag
    print (image_lib.require_revision(output, name, revision)?)
  }
  Ok()
}

proc write_fd_all(fd: Int, data: Bytes) -> Result[Unit, Error] {
  var sent = 0
  while sent < data.len() {
    let ready = unix.poll_fds([{fd: fd, events: ["writable"]}], timeout: 900s)?
    if ready.len() == 0 {
      fail "timed out writing to the Docker socket"
    }
    match unix.write_fd(fd, data.slice(sent)) {
      Ok(count) => {
        if count == 0 {
          fail "Docker socket write made no progress"
        }
        sent += count
      }
      Err(failure) if failure.errno == 11 => {}
      Err(failure) => { return Err(failure) }
    }
  }
  Ok()
}

proc read_fd_to_end(fd: Int) -> Result[Bytes, Error] {
  var parts: List[Bytes] = []
  var total = 0
  var running = true
  while running {
    let ready = unix.poll_fds([{fd: fd, events: ["readable"]}], timeout: 900s)?
    if ready.len() == 0 {
      fail "timed out reading the Docker socket response"
    }
    match unix.read_fd(fd, 65536) {
      Ok(chunk) => {
        if chunk.len() == 0 {
          running = false
        } else {
          parts += [chunk]
          total += chunk.len()
          if total > 16777216 {
            fail "Docker socket response is too large"
          }
        }
      }
      Err(failure) if failure.errno == 11 => {}
      Err(failure) => { return Err(failure) }
    }
  }
  Ok(bytes.concat(parts))
}

pure hex_digit_value(byte: Int) -> Int {
  if byte >= 48 and byte <= 57 { byte - 48 } else if byte >= 97 and byte <= 102 { byte - 97 + 10 } else if byte >= 65 and byte <= 70 { byte - 65 + 10 } else { -1 }
}

proc decode_chunked_body(raw: Bytes) -> Result[Bytes, Error] {
  var position = 0
  var parts: List[Bytes] = []
  var finished = false
  while !finished {
    let line_end = raw.find(bytes.from_text("\r\n"), start: position) ?? -1
    if line_end < 0 {
      fail "malformed chunked Docker response"
    }
    let line = raw.slice(position, line_end - position).utf8()?
    let semicolon = line.find(";") ?? -1
    let token = (if semicolon >= 0 { line.byte_slice(0, semicolon) } else { line }).trim()
    if token == "" {
      fail "malformed chunked Docker response"
    }
    var size = 0
    for index in range(token.byte_len()) {
      let digit = hex_digit_value(token.byte_at(index) ?? 0)
      if digit < 0 {
        fail "malformed chunked Docker response"
      }
      size = size * 16 + digit
    }
    position = line_end + 2
    if size == 0 {
      finished = true
    } else {
      if position + size + 2 > raw.len() {
        fail "malformed chunked Docker response"
      }
      parts += [raw.slice(position, size)]
      position += size + 2
    }
  }
  Ok(bytes.concat(parts))
}

proc load_image(archive: Path, socket_path: Str) -> Result[Unit, Error] {
  let info = fs.stat(archive, follow_symlinks: true)?
  let fd = unix.connect_stream(Path(socket_path), 300s)?
  defer { let _ = unix.close_fd(fd) }
  let request = "POST /v1.44/images/load HTTP/1.1\r\nHost: localhost\r\n" +
    "Content-Type: application/x-tar\r\n" +
    f"Content-Length: {info.size}\r\nConnection: close\r\n\r\n"
  write_fd_all(fd, bytes.from_text(request))?
  let root = fs.open_root(archive.parent())?
  let relative = archive.strip_prefix(archive.parent())?
  for chunk in root.read_chunks(relative)? {
    write_fd_all(fd, chunk)?
  }
  let response = read_fd_to_end(fd)?
  let header_end = response.find(bytes.from_text("\r\n\r\n")) ?? -1
  if header_end < 0 {
    fail "Docker socket returned no HTTP headers"
  }
  let header_text = response.slice(0, header_end).utf8()?
  let lines = header_text.split("\r\n")
  let status_words = lines[0].fields()
  if status_words.len() < 2 {
    fail "malformed Docker socket response"
  }
  let status = match status_words[1].parse_int() {
    Ok(value) => value
    Err(_) => { fail "malformed Docker socket response status" }
  }
  if status == 200 {
    return Ok()
  }
  var chunked = false
  for line in lines[1..lines.len()] {
    let colon = line.find(":") ?? -1
    if colon >= 0 {
      let key = line.byte_slice(0, colon).trim().lower()
      let value = line.byte_slice(colon + 1).trim().lower()
      if key == "transfer-encoding" and "chunked" in value {
        chunked = true
      }
    }
  }
  let raw_body = response.slice(header_end + 4)
  let body = if chunked { decode_chunked_body(raw_body)? } else { raw_body }
  fail f"POST /v1.44/images/load failed: {status} {body.decode_lossy()}"
}

proc assemble_phase(loaded: LoadedLock, cache: Path, options: AssembleOptions) -> Result[Unit, Error] {
  let resolved = verify_cache(loaded, cache)?
  let channel_entry = image_lib.lock_entry(loaded.raw, "rust-channel-manifest")?
  let channel = match channel_entry.get("channel") ?? null {
    value is Str if value != "" => value
    else => { fail "rust-channel-manifest records no channel" }
  }
  let staging = options.staging
  staging.remove()
  let root = staging / "root"
  let clang_root = staging / "clang"
  extract_rootfs(resolved.get("alpine-minirootfs")?, root)?
  extract_rootfs(resolved.get("alpine-minirootfs-clang")?, clang_root)?
  install_apks(root, "apk-v3.24-", loaded.raw, cache, APK_WORLD)?
  install_apks(clang_root, "apk-edge-", loaded.raw, cache, CLANG_WORLD)?
  install_wrappers(root, options.mold_gcc, options.musl_oracle_gcc)?
  var dist: Map[Path] = {}
  for item in loaded.raw {
    if field_string(item, "role") == "rust-dist" {
      let name = image_lib.entry_name(item)?
      if name.starts_with("rust-") and name != "rust-channel-manifest" and
         name != "rust-channel-manifest-sha256" {
        dist = dist.set(image_lib.entry_filename(item)?, resolved.get(name)?)
      }
    }
  }
  dist = dist.set("channel-rust-nightly.toml", resolved.get("rust-channel-manifest")?)
  dist = dist.set("channel-rust-nightly.toml.sha256", resolved.get("rust-channel-manifest-sha256")?)
  install_rust(root, dist, channel)?
  let kache_entry = image_lib.lock_entry(loaded.raw, "kache")?
  install_kache(resolved.get("kache")?, root / "usr/local/bin/kache",
    image_lib.required_text(kache_entry, "version")?)?
  build_musl_clang(clang_root, resolved.get("musl")?, root)?
  let oracle_manifest = musl_oracle_manifest(loaded)?
  build_musl_oracle(root, resolved.get("musl")?, oracle_manifest)?
  build_uapi(root, resolved.get("linux-uapi")?)?
  let xsh_entry = image_lib.lock_entry(loaded.raw, "xsh")?
  var downloads: Map[Path] = {}
  for name in ["xsh", "xsht"] {
    downloads = downloads.set(name, resolved.get(name)?)
  }
  install_binaries(root, downloads, image_lib.required_text(xsh_entry, "version")?)?
  let uapi_entry = image_lib.lock_entry(loaded.raw, "linux-uapi")?
  verify_uapi(root, image_lib.required_text(uapi_entry, "sha256")?)?
  write_performance_manifest(root)?
  drop_build_devices(root)?
  let out = options.out
  image_lib.ensure_dir(out)?
  let rootfs_tar = out / "rootfs.tar"
  image_lib.normalize_rootfs(root, image_lib.SOURCE_DATE_EPOCH, rootfs_tar)?
  let identity = image_lib.write_oci(out, rootfs_tar, image_lib.SOURCE_DATE_EPOCH)?
  print f"IMAGE_ID {identity.image_id}"
  print f"CONFIG_ID {identity.config_id}"
  if options.load {
    load_image(out / "image.tar", options.load_socket)?
  }
  Ok()
}

proc run_phase(request: Request) -> Result[Unit, Error] {
  if request.phase == "fetch" {
    require_root("fetch")?
    let loaded = read_lock(request.lock)?
    return fetch_phase(loaded, request.cache)
  }
  require_root("assemble")?
  let loaded = read_lock(request.lock)?
  let options = if let value = request.assemble {
    value
  } else {
    fail "assemble options are missing"
  }
  assemble_phase(loaded, request.cache, options)
}

if args.len() == 1 and args[0] == "--print-runtime-paths" {
  print (applet.current_exe().display())
  print (env.get("XSH_MODULE_PATH")?)
  exit 0
}

if args.len() >= 3 and args[0] == "--serve-dist" {
  match serve_dist_daemon(Path(args[1]), Path(args[2])) {
    Ok(_) => { exit 0 }
    Err(failure) => {
      eprint f"build.xsh: {failure.message}"
      exit 1
    }
  }
}

let default_lock = process.script_path()?.resolve()?.parent() / "sources.lock.json"
let request = match parse_request(args, default_lock) {
  Ok(value) => value
  Err(UsageInvalid.Invalid {message}) => {
    eprint $USAGE
    eprint f"build.xsh: error: {message}"
    exit 2
  }
  Err(failure) => {
    eprint f"build.xsh: {failure.message}"
    exit 1
  }
}
if request.phase == "help" {
  print $USAGE
  exit 0
}
match run_phase(request) {
  Ok(_) => { exit 0 }
  Err(failure) => {
    eprint f"{failure.message}"
    exit 1
  }
}
