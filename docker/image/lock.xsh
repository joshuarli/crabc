##! Regenerate docker/image/sources.lock.json from the pinned bases and upstreams.

use image_lib

const MAIN_BASE = "alpine:3.24.1@sha256:79ff19e9084a00eece421b2523fb93e22d730e2c0e525905de047e848e56d95f"
const MAIN_RELEASE = "v3.24"
const MAIN_VERSION = "3.24.1"
const CLANG_BASE = "alpine@sha256:020dfcbaaf4cc1078bf2d9c7ba31a8466e334061dcd2f248001d68f79e52c000"
const CLANG_RELEASE = "edge"
const CLANG_VERSION = "20260805"
const BUILDER = "python:3.15-alpine@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd"

const ALPINE_CDN = "https://dl-cdn.alpinelinux.org/alpine"
const RUST_STATIC = "https://static.rust-lang.org"
const BUILDLIB_URL = "https://pypi.17166969.xyz/current/wheels/laputa_buildlib-0.1.0-py3-none-any.whl"
const BUILDLIB_SHA256 = "edd102a1713c903f93e19b10036983d123dd76fa1b04a0e5f3c5070f00a95383"
const BUILDLIB_VERSION = "0.1.0"
const MIRROR_TEMPLATES = [
  "https://oci-blobs.17166969.xyz/sha256/{sha256}",
  "https://github.com/joshuarli/crabc/releases/download/core-image-inputs/{sha256}",
]

const MAIN_WORLD = ["bash", "binutils", "build-base", "clang", "ca-certificates",
                    "coreutils", "curl", "git", "perf", "python3", "mold", "rsync",
                    "rustup", "strace", "tar", "xz"]
const CLANG_WORLD = ["clang", "binutils", "make", "python3", "curl", "git"]
const XSH_PROGRAMS = ["xsh", "xsht"]
const STAGED_PATH = "_staged_path"

const USAGE = """usage: lock.xsh [--output PATH] --cache DIR [--xsh]

Regenerate docker/image/sources.lock.json from the pinned bases and upstreams."""

type RustComponent = {package: Str, target: Str}

type RootfsBundle = {entries: List[Map[Any]], main: Path, clang: Path}

type PackageVersion = {package: Str, version: Str}

type Request = {help: Bool, builder: Bool, output: Path, cache: Path, xsh: Bool}

error UsageInvalid = Invalid(message: Str)

proc rust_components() -> List[RustComponent] {
  [
    RustComponent(package: "rustc", target: "x86_64-unknown-linux-musl"),
    RustComponent(package: "cargo", target: "x86_64-unknown-linux-musl"),
    RustComponent(package: "rust-std", target: "x86_64-unknown-linux-musl"),
    RustComponent(package: "rust-src", target: "*"),
    RustComponent(package: "clippy-preview", target: "x86_64-unknown-linux-musl"),
    RustComponent(package: "llvm-tools-preview", target: "x86_64-unknown-linux-musl"),
  ]
}

proc map_of(value: Any, label: Str) -> Result[Map[Any], Error] {
  match value.require(Map[Any]) {
    Ok(found) => Ok(found)
    Err(_) => { fail f"{label} must be a table" }
  }
}

proc text_of(table: Map[Any], key: Str, label: Str) -> Result[Str, Error] {
  match table.get(key) ?? null {
    value is Str => Ok(value)
    else => { fail f"{label} records no {key}" }
  }
}

proc integer_of(table: Map[Any], key: Str, label: Str) -> Result[Int, Error] {
  match table.get(key) ?? null {
    value is Int => Ok(value)
    else => { fail f"{label} records no integer {key}" }
  }
}

proc table_of(table: Map[Any], key: Str, label: Str) -> Result[Map[Any], Error] {
  match table.get(key) ?? null {
    value is Map[Any] => Ok(value)
    else => { fail f"{label} records no table {key}" }
  }
}

proc download(url: Str, destination: Path, user_agent: Str = "crabc-lock/1") -> Result[Path, Error] {
  image_lib.ensure_dir(destination.parent())?
  let request = {
    url: url, dest: destination, fail_status: true, redirects: 10,
    connect_timeout: 300s, headers_timeout: 300s, body_idle_timeout: 300s,
    headers: [{name: "User-Agent", value: user_agent}],
  }
  match net.download(request) {
    Ok(_) => Ok(destination)
    Err(failure) => Err(failure)
  }
}

proc sha256_file(location: Path) -> Result[Str, Error] {
  Ok(image_lib.digest_file(location)?.sha256)
}

proc mirror_urls(sha256: Str) -> List[Str] {
  var urls: List[Str] = []
  for template in MIRROR_TEMPLATES {
    urls += [template.replace("{sha256}", with: sha256)]
  }
  urls
}

proc make_entry(
  name: Str, version: Str, url: Str, path: Path, role: Str,
  purpose: Str? = null, extra: Map[Any]? = null, mirrored: Bool = true,
) -> Result[Map[Any], Error] {
  let digest = image_lib.digest_file(path)?
  var urls: List[Str] = []
  if mirrored {
    urls += mirror_urls(digest.sha256)
  }
  urls += [url]
  var item: Map[Any] = {}
  item = item.set("name", name)
  item = item.set("version", version)
  item = item.set("sha256", digest.sha256)
  item = item.set("size", digest.size)
  item = item.set("urls", urls)
  item = item.set("filename", path.name())
  item = item.set("role", role)
  item = item.set(STAGED_PATH, path)
  if let text = purpose {
    if text != "" {
      item = item.set("purpose", text)
    }
  }
  if let fields = extra {
    for {key: field, value: value} in fields {
      item = item.set(field, value)
    }
  }
  Ok(item)
}

proc docker_run(image: Str, mount: Path, script: Str) -> Result[Unit, Error] {
  let mount_text = f"{mount}:{mount}"
  let argv = [
    "docker", "run", "--rm", "--platform", "linux/amd64", "--network", "bridge",
    "-v", mount_text, "--entrypoint", "/bin/sh", image, "-c", script,
  ]
  let plan = process.command_argv("docker", argv)
  let status = process.run(plan)?
  if !status.exited_with(0) {
    fail f"docker run exited with status {status.shell_code()?}"
  }
  Ok()
}

proc index_versions(release: Str, repositories: List[Str], scratch: Path) -> Result[Map[Str], Error] {
  image_lib.ensure_dir(scratch)?
  var versions: Map[Str] = {}
  for repository in repositories {
    let base = f"{ALPINE_CDN}/{release}/{repository}"
    let index = download(f"{base}/x86_64/APKINDEX.tar.gz",
      scratch / f"APKINDEX-{repository}.tar.gz", user_agent: "apk-tools")?
    let extracted = scratch / f"APKINDEX-{repository}.d"
    extracted.remove()
    image_lib.extract_tar(index, extracted, .Gzip, [p"APKINDEX"])?
    let text = (extracted / "APKINDEX").read_text()?
    extracted.remove()
    var name: Str? = null
    for raw in text.lines() {
      if raw.starts_with("P:") {
        name = raw.byte_slice(2).trim()
      } else if raw.starts_with("V:") {
        if let package = name {
          let version = raw.byte_slice(2).trim()
          versions = versions.set(f"{package}-{version}", base)
          name = null
        }
      }
    }
  }
  Ok(versions)
}

proc fetch_closure(
  base: Str, release: Str, world: List[Str], seed_rootfs: Path,
  repositories: List[Str], scratch: Path,
) -> Result[List[Map[Any]], Error] {
  image_lib.ensure_dir(scratch)?
  let local_repositories = index_versions(release, repositories, scratch / "index")?
  let mount = scratch.resolve()?
  let seed = mount / "seed"
  image_lib.ensure_dir(seed)?
  image_lib.extract_tar(seed_rootfs, seed, .Gzip, [])?
  let apks = mount / "apks"
  image_lib.ensure_dir(apks)?
  let world_text = world.join(separator: " ")
  let script = f"apk --root {mount}/seed --repositories-file {mount}/seed/etc/apk/repositories " +
    f"--keys-dir {mount}/seed/etc/apk/keys update >/dev/null 2>&1; " +
    f"apk --root {mount}/seed --repositories-file {mount}/seed/etc/apk/repositories " +
    f"--keys-dir {mount}/seed/etc/apk/keys fetch --recursive -o {mount}/apks " +
    f"{world_text} >/dev/null 2>&1"
  docker_run(base, mount, script)?
  let entries = fs.children(apks, stat: false)? |> collect()
  let names = [entry.name for entry in entries if entry.name.ends_with(".apk")] |> sort |> collect()
  var packages: List[Map[Any]] = []
  for filename in names {
    let split = split_package(filename.byte_slice(0, filename.byte_len() - 4))?
    let repository = if f"{split.package}-{split.version}" in local_repositories {
      local_repositories.get(f"{split.package}-{split.version}")?
    } else {
      fail f"no {release} index advertises {filename}"
    }
    packages += [make_entry(
      f"apk-{release}-{filename}", split.version,
      f"{repository}/x86_64/{filename}", apks / filename,
      role: "apk", purpose: f"{split.package} for the {release} stage",
    )?]
  }
  Ok(packages)
}

proc split_package(name_version: Str) -> Result[PackageVersion, Error] {
  let pieces = name_version.split("-r")
  if pieces.len() < 2 {
    fail f"cannot split package version from {image_lib.python_quote(name_version)}"
  }
  let tail = pieces[pieces.len() - 1]
  let head = pieces[0..pieces.len() - 1].join(separator: "-r")
  let components = head.split("-")
  let package = if components.len() < 2 {
    ""
  } else {
    components[0..components.len() - 1].join(separator: "-")
  }
  let version = components[components.len() - 1]
  Ok(PackageVersion(package: package, version: f"{version}-r{tail}"))
}

pure leap_year(year: Int) -> Bool {
  year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
}

pure days_in_month(year: Int, month: Int) -> Int {
  if month == 2 {
    if leap_year(year) { 29 } else { 28 }
  } else if month == 4 or month == 6 or month == 9 or month == 11 {
    30
  } else {
    31
  }
}

proc pinned_dist_date(channel: Str) -> Result[Str, Error] {
  let characters = channel.count_chars()
  let suffix = if characters >= 10 { channel[characters - 10..characters] } else { channel }
  let valid_shape = rx"^[0-9]{4}-[0-9]{2}-[0-9]{2}$".matches(suffix)
  if !valid_shape {
    fail f"rust-toolchain channel pins no release date: {channel}"
  }
  let parts = suffix.split("-")
  let year = parts[0].parse_int() ?? 0
  let month = parts[1].parse_int() ?? 0
  let day = parts[2].parse_int() ?? 0
  let valid = year >= 1 and month >= 1 and month <= 12 and day >= 1 and
    day <= days_in_month(year, month)
  if !valid {
    fail f"rust-toolchain channel pins no release date: {channel}"
  }
  Ok(suffix)
}

proc resolve_rust(channel: Str, dist_date: Str, scratch: Path) -> Result[List[Map[Any]], Error] {
  image_lib.ensure_dir(scratch)?
  let channel_name = channel.split("-", maxsplit: 1)[0]
  let manifest_name = f"channel-rust-{channel_name}.toml"
  let manifest_url = f"{RUST_STATIC}/dist/{dist_date}/{manifest_name}"
  let manifest = download(manifest_url, scratch / manifest_name)?
  let sidecar_url = f"{manifest_url}.sha256"
  let sidecar = download(sidecar_url, scratch / f"{manifest_name}.sha256")?
  let sidecar_fields = sidecar.read_text()?.fields()
  if sidecar_fields.len() == 0 {
    fail "pinned channel manifest does not match its upstream checksum"
  }
  if sidecar_fields[0] != sha256_file(manifest)? {
    fail "pinned channel manifest does not match its upstream checksum"
  }
  let document = map_of(toml.read(manifest)?, "channel manifest")?
  let packages = table_of(document, "pkg", "channel manifest")?
  var entries: List[Map[Any]] = []
  var manifest_extra: Map[Any] = {}
  manifest_extra = manifest_extra.set("channel", channel)
  manifest_extra = manifest_extra.set("dist_date", dist_date)
  entries += [make_entry(
    "rust-channel-manifest", channel, manifest_url, manifest,
    role: "rust-dist", purpose: "pinned Rust channel manifest", extra: manifest_extra,
  )?]
  entries += [make_entry(
    "rust-channel-manifest-sha256", channel, sidecar_url, sidecar,
    role: "rust-dist", purpose: "pinned channel manifest checksum", extra: manifest_extra,
  )?]
  var seen: Set[Str] = set.empty()
  for component in rust_components() {
    let package_table = table_of(packages, component.package, "channel manifest pkg")?
    let target_table = table_of(package_table, "target", f"channel manifest pkg {component.package}")?
    let node = table_of(target_table, component.target,
      f"channel manifest pkg {component.package} target {component.target}")?
    let url = text_of(node, "xz_url", f"channel manifest {component.package} {component.target}")?
    let expected_hash = text_of(node, "xz_hash", f"channel manifest {component.package} {component.target}")?
    let url_parts = url.split("/")
    let filename = url_parts[url_parts.len() - 1]
    if filename in seen {
      continue
    }
    seen = seen.add(filename)
    let blob = download(url, scratch / filename)?
    if sha256_file(blob)? != expected_hash {
      fail f"{filename}: served digest differs from the manifest hash"
    }
    let suffix = if component.target == "*" { "" } else { f"-{component.target}" }
    entries += [make_entry(
      f"rust-{component.package}{suffix}", dist_date, url, blob,
      role: "rust-dist", purpose: f"{component.package} component for {component.target}",
    )?]
  }
  Ok(entries)
}

proc resolve_upstreams(root: Path, scratch: Path) -> Result[List[Map[Any]], Error] {
  let pins = map_of(toml.read(root / "compat/upstreams.toml")?, "compat/upstreams.toml")?
  image_lib.ensure_dir(scratch)?
  let musl = table_of(pins, "musl_native", "upstreams")?
  let musl_archive = download(text_of(musl, "source", "musl_native")?, scratch / "musl.tar.gz")?
  let kache = table_of(pins, "kache_native", "upstreams")?
  let kache_archive = download(text_of(kache, "source", "kache_native")?, scratch / "kache.tar.gz")?
  let uapi = table_of(pins, "linux_5_10_uapi", "upstreams")?
  let uapi_archive = download(text_of(uapi, "source", "linux_5_10_uapi")?, scratch / "linux.tar.xz")?
  var musl_extra: Map[Any] = {}
  musl_extra = musl_extra.set("revision", text_of(musl, "fallback_revision", "musl_native")?)
  var uapi_extra: Map[Any] = {}
  uapi_extra = uapi_extra.set("install_arch", text_of(uapi, "headers_install_arch", "linux_5_10_uapi")?)
  uapi_extra = uapi_extra.set("header_count", integer_of(uapi, "exported_header_count", "linux_5_10_uapi")?)
  uapi_extra = uapi_extra.set("header_manifest_sha256",
    text_of(uapi, "exported_header_manifest_sha256", "linux_5_10_uapi")?)
  Ok([
    make_entry("musl", text_of(musl, "version", "musl_native")?,
      text_of(musl, "source", "musl_native")?, musl_archive,
      role: "source", purpose: "pinned musl oracle source", extra: musl_extra)?,
    make_entry("kache", text_of(kache, "version", "kache_native")?,
      text_of(kache, "source", "kache_native")?, kache_archive,
      role: "tool", purpose: "native Rust compile cache")?,
    make_entry("linux-uapi", text_of(uapi, "version", "linux_5_10_uapi")?,
      text_of(uapi, "source", "linux_5_10_uapi")?, uapi_archive,
      role: "source", purpose: "Linux 5.10 x86 UAPI headers", extra: uapi_extra)?,
  ])
}

proc resolve_xsh(root: Path, scratch: Path) -> Result[List[Map[Any]], Error] {
  let pins = map_of(toml.read(root / "compat/upstreams.toml")?, "compat/upstreams.toml")?
  let release = table_of(pins, "xsh_release", "upstreams")?
  let revision = text_of(release, "revision", "xsh_release")?
  let targets = table_of(release, "x86_64", "xsh_release")?
  var entries: List[Map[Any]] = []
  for name in XSH_PROGRAMS {
    let pin = table_of(targets, name, "xsh_release x86_64")?
    let source = text_of(pin, "source", f"xsh_release x86_64 {name}")?
    let expected = text_of(pin, "sha256", f"xsh_release x86_64 {name}")?
    let binary = download(source, scratch / name)?
    if sha256_file(binary)? != expected {
      fail f"{name}: served digest differs from compat/upstreams.toml"
    }
    entries += [make_entry(name, revision, source, binary, role: "tool",
      purpose: f"pinned static XSH release {name}", mirrored: false)?]
  }
  Ok(entries)
}

proc rootfs_entries(scratch: Path) -> Result[RootfsBundle, Error] {
  image_lib.ensure_dir(scratch)?
  let main_url = f"{ALPINE_CDN}/{MAIN_RELEASE}/releases/x86_64/alpine-minirootfs-{MAIN_VERSION}-x86_64.tar.gz"
  let clang_url = f"{ALPINE_CDN}/{CLANG_RELEASE}/releases/x86_64/alpine-minirootfs-{CLANG_VERSION}-x86_64.tar.gz"
  let main = download(main_url, scratch / "main-rootfs.tar.gz")?
  let clang = download(clang_url, scratch / "clang-rootfs.tar.gz")?
  let entries = [
    make_entry("alpine-minirootfs", MAIN_VERSION, main_url, main,
      role: "rootfs", purpose: "main stage Alpine root filesystem")?,
    make_entry("alpine-minirootfs-clang", CLANG_VERSION, clang_url, clang,
      role: "rootfs", purpose: "clang stage Alpine root filesystem")?,
  ]
  Ok(RootfsBundle(entries:, main:, clang:))
}

proc builder_entry() -> Map[Any] {
  let digest = BUILDER.split("@", maxsplit: 1)[1].split(":", maxsplit: 1)[1]
  var item: Map[Any] = {}
  item = item.set("name", "python-builder")
  item = item.set("version", "3.15-alpine")
  item = item.set("sha256", digest)
  item = item.set("urls", ["https://registry-1.docker.io/v2/library/python/manifests/3.15-alpine"])
  item = item.set("role", "builder")
  # Preserve the published lock bytes, including this historical purpose text.
  item = item.set("purpose", "digest-pinned builder that runs build.py")
  item = item.set("image", BUILDER)
  item
}

proc wheel_entry(scratch: Path) -> Result[Map[Any], Error] {
  image_lib.ensure_dir(scratch)?
  let wheel = download(BUILDLIB_URL, scratch / "laputa_buildlib-0.1.0-py3-none-any.whl")?
  let item = make_entry("laputa-buildlib", BUILDLIB_VERSION, BUILDLIB_URL, wheel,
    role: "tool", purpose: "lock reader and verified fetch helpers")?
  let actual = match item.get("sha256") ?? null {
    value is Str => value
    else => ""
  }
  if actual != BUILDLIB_SHA256 {
    fail "buildlib wheel digest differs from the reviewed pin"
  }
  Ok(item)
}

proc build_lock(root: Path, scratch: Path) -> Result[Map[Any], Error] {
  var inputs: List[Map[Any]] = []
  inputs += [wheel_entry(scratch)?]
  inputs += [builder_entry()]
  let rootfs = rootfs_entries(scratch)?
  inputs += rootfs.entries
  inputs += fetch_closure(MAIN_BASE, MAIN_RELEASE, MAIN_WORLD, rootfs.main,
    ["main", "community"], scratch / "main")?
  inputs += fetch_closure(CLANG_BASE, CLANG_RELEASE, CLANG_WORLD, rootfs.clang,
    ["main", "community"], scratch / "clang")?
  let toolchain = map_of(toml.read(root / "rust-toolchain.toml")?, "rust-toolchain.toml")?
  let toolchain_table = table_of(toolchain, "toolchain", "rust-toolchain.toml")?
  let channel = text_of(toolchain_table, "channel", "toolchain")?
  inputs += resolve_rust(channel, pinned_dist_date(channel)?, scratch / "rust")?
  inputs += resolve_upstreams(root, scratch / "upstreams")?
  inputs += resolve_xsh(root, scratch / "xsh")?
  var names: List[Str] = []
  for item in inputs {
    names += [image_lib.entry_name(item)?]
  }
  var duplicates: List[Str] = []
  var unique: Set[Str] = set.empty()
  for name in names {
    if name in unique {
      if !(name in duplicates) {
        duplicates += [name]
      }
    } else {
      unique = unique.add(name)
    }
  }
  duplicates = duplicates |> sort |> collect()
  if duplicates.len() > 0 {
    let listed = "[" + [image_lib.python_quote(name) for name in duplicates].join(separator: ", ") + "]"
    fail f"duplicate lock input names: {listed}"
  }
  var lock: Map[Any] = {}
  lock = lock.set("schema_version", 1)
  lock = lock.set("inputs", inputs)
  Ok(lock)
}

proc stage_cache(inputs: List[Map[Any]], cache: Path) -> Result[List[Map[Any]], Error] {
  var cleaned: List[Map[Any]] = []
  for item in inputs {
    var remaining = item
    if STAGED_PATH in item {
      let source = match item.get(STAGED_PATH) ?? null {
        value is Path => value
        else => { fail "staged lock input path is not a path" }
      }
      remaining = item.remove(STAGED_PATH)
      let name = image_lib.entry_name(remaining)?
      let filename = image_lib.entry_filename(remaining)?
      let destination = cache / name / filename
      image_lib.ensure_dir(destination.parent())?
      match fs.copy_file(source, destination) {
        Ok(_) => {}
        Err(failure) => { return Err(failure) }
      }
    }
    cleaned += [remaining]
  }
  Ok(cleaned)
}

proc inputs_of(lock: Map[Any], label: Str) -> Result[List[Map[Any]], Error] {
  let raw = match lock.get("inputs") ?? null {
    value is List[Any] => value
    else => { fail f"{label}: inputs must be a list" }
  }
  var inputs: List[Map[Any]] = []
  for entry in raw {
    match entry.require(Map[Any]) {
      Ok(item) => { inputs += [item] }
      Err(_) => { fail f"{label}: inputs entries must be objects" }
    }
  }
  Ok(inputs)
}

proc parse_request(arguments: List[Str], default_output: Path) -> Result[Request, Error] {
  var output = default_output
  var cache: Path? = null
  var xsh = false
  var builder = false
  var help = false
  var index = 0
  while index < arguments.len() {
    let word = arguments[index]
    if word == "-h" or word == "--help" {
      help = true
      index += 1
      continue
    }
    if word == "--xsh" {
      xsh = true
      index += 1
      continue
    }
    if word == "--builder" {
      builder = true
      index += 1
      continue
    }
    if word == "--output" or word == "--cache" {
      if index + 1 >= arguments.len() {
        return Err(UsageInvalid.Invalid(f"argument {word}: expected one argument"))
      }
      let value = arguments[index + 1]
      if word == "--output" { output = Path(value) } else { cache = Path(value) }
      index += 2
      continue
    }
    if word.starts_with("--output=") or word.starts_with("--cache=") {
      let parts = word.split("=", maxsplit: 1)
      if parts[1] == "" {
        return Err(UsageInvalid.Invalid(f"argument {parts[0]}: expected one argument"))
      }
      if parts[0] == "--output" { output = Path(parts[1]) } else { cache = Path(parts[1]) }
      index += 1
      continue
    }
    return Err(UsageInvalid.Invalid(f"unrecognized arguments: {word}"))
  }
  if help or builder {
    return Ok(Request(help:, builder:, output:, cache: Path(""), xsh:))
  }
  let chosen_cache = if let value = cache {
    value
  } else {
    return Err(UsageInvalid.Invalid("the following arguments are required: --cache"))
  }
  Ok(Request(help:, builder:, output:, cache: chosen_cache, xsh:))
}

proc print_builder(output: Path) -> Result[Unit, Error] {
  let lock = map_of(json.read(output)?, f"{output}")?
  let inputs = inputs_of(lock, f"{output}")?
  var found: Map[Any]? = null
  for item in inputs {
    let name = match item.get("name") ?? null {
      value is Str => value
      else => ""
    }
    if name == "python-builder" {
      found = item
      break
    }
  }
  let item = if let value = found {
    value
  } else {
    fail "sources lock records no python-builder"
  }
  print (image_lib.required_text(item, "image")?)
  Ok()
}

proc run_lock(request: Request, root: Path) -> Result[Unit, Error] {
  if image_lib.target_exists(request.cache) {
    fail f"{request.cache} already exists; pass a new directory"
  }
  let scratch_root = root / ".work/tmp"
  image_lib.ensure_dir(scratch_root)?
  let scratch = fs.tempdir_in(scratch_root)?
  let directory = scratch.host_path()?
  var lock: Map[Any] = {}
  if request.xsh {
    lock = map_of(json.read(request.output)?, f"{request.output}")?
    let inputs = inputs_of(lock, f"{request.output}")?
    var kept: List[Map[Any]] = []
    for item in inputs {
      let name = match item.get("name") ?? null {
        value is Str => value
        else => ""
      }
      if !(name in XSH_PROGRAMS) {
        kept += [item]
      }
    }
    let combined = kept + resolve_xsh(root, directory)?
    lock = lock.set("inputs", combined)
  } else {
    lock = build_lock(root, directory)?
  }
  let inputs = inputs_of(lock, "lock")?
  let cleaned = stage_cache(inputs, request.cache)?
  lock = lock.set("inputs", cleaned)
  request.output.write(image_lib.pretty_json(lock)?)?
  scratch.close()?
  print f"wrote {request.output} ({cleaned.len()} inputs) and {request.cache}"
  Ok()
}

let script = process.script_path()?.resolve()?
let root = script.parent().parent().parent()
let default_output = root / "docker/image/sources.lock.json"
let request = match parse_request(args, default_output) {
  Ok(value) => value
  Err(UsageInvalid.Invalid {message}) => {
    eprint $USAGE
    eprint f"lock.xsh: error: {message}"
    exit 2
  }
  Err(failure) => {
    eprint f"lock.xsh: {failure.message}"
    exit 1
  }
}
if request.help {
  print $USAGE
  exit 0
}
if request.builder {
  match print_builder(request.output) {
    Ok(_) => { exit 0 }
    Err(failure) => {
      eprint f"{failure.message}"
      exit 1
    }
  }
}
match run_lock(request, root) {
  Ok(_) => { exit 0 }
  Err(failure) => {
    eprint f"{failure.message}"
    exit 1
  }
}
