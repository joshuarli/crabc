##! Behavioral tests for the reproducible image builder's pure functions.

use image_lib

type DriverResult = {code: Int, stdout: Str, stderr: Str}

type Descriptor = {digest: Str, size: Int, mediaType: Str}

type IndexDoc = {manifests: List[Descriptor]}

type DigestRef = {digest: Str}

type ManifestDoc = {config: DigestRef, layers: List[DigestRef]}

type ConfigBody = {WorkingDir: Str, Cmd: List[Str]}

type RootfsBody = {diff_ids: List[Str]}

type ConfigDoc = {config: ConfigBody, rootfs: RootfsBody}

proc is_executable_file(location: Path) -> Bool {
  match fs.stat(location, follow_symlinks: true) {
    Ok(info) => info.kind == "file" and info.mode.bit_and(0o111) != 0
    Err(_) => false
  }
}

proc scratch(ctx: TestContext, label: Str) -> Result[Path, Error] {
  let base = test.temp_dir(ctx, name: label)?
  let nonce = random.bytes(8)?.hex()
  let root = base / nonce
  root.mkdir(parents: true)?
  Ok(root)
}

proc find_xsh(ctx: TestContext) -> Result[Path, Error] {
  if is_executable_file(ctx.xsh_bin) {
    return Ok(ctx.xsh_bin)
  }
  let current = applet.current_exe()
  let cache_root = current.parent().parent()
  let image_dir = ctx.file.resolve()?.parent().parent()
  let repo_root = image_dir.parent().parent()
  let lock_path = repo_root / "bootstrap/buildlib-tasks.lock"
  let uname = system.uname()?
  let target = if uname.sysname == "Linux" and uname.machine == "x86_64" {
    "x86_64-unknown-linux-musl"
  } else if uname.sysname == "Linux" and (uname.machine == "aarch64" or uname.machine == "arm64") {
    "aarch64-unknown-linux-musl"
  } else if uname.sysname == "Darwin" and uname.machine == "arm64" {
    "aarch64-apple-darwin"
  } else {
    ""
  }
  if target != "" and image_lib.target_exists(lock_path) {
    for line in lock_path.read_text()?.lines() {
      let fields = line.fields()
      if fields.len() == 5 and fields[0] == target {
        let candidate = cache_root / fields[3]
        if is_executable_file(candidate) {
          return Ok(candidate)
        }
      }
    }
  }
  fail "cannot locate an xsh runtime for the test driver"
}

proc run_driver(ctx: TestContext, source: Str, arguments: List[Str]) -> Result[DriverResult, Error] {
  let directory = scratch(ctx, "driver")?
  let driver = directory / "driver.xsh"
  driver.write(source)?
  let runtime = find_xsh(ctx)?
  let image_dir = ctx.file.resolve()?.parent().parent()
  let result = env ({XSH_MODULE_PATH: image_dir.display()}) {
    run.capture --text $runtime $driver -- @arguments
  }?
  let code = match result.status.exit_code() {
    Ok(value) => value
    Err(_) => result.status.shell_code()?
  }
  Ok(DriverResult(code:, stdout: result.stdout, stderr: result.stderr))
}

proc make_tree(ctx: TestContext, label: Str) -> Result[Path, Error] {
  let root = scratch(ctx, label)?
  (root / "etc").mkdir(parents: true)?
  (root / "etc/passwd").write("root:x:0:0::/:\n")?
  (root / "bin").mkdir(parents: true)?
  let payload = bytes.concat([bytes.from_ints([127])?, bytes.from_text("ELFpayload")])
  (root / "bin/tool").write(payload)?
  (root / "bin/tool").chmod(0o755)?
  (root / "link").symlink(to: p"bin/tool")?
  (root / "bin/tool").hardlink(at: root / "bin/tool-hardlink")?
  fs.set_times(root / "etc/passwd", atime_sec: 1, mtime_sec: 1)?
  Ok(root)
}

proc raw_headers(data: Bytes) -> Result[List[Bytes], Error] {
  var headers: List[Bytes] = []
  let zero = bytes.zero(512)?
  var offset = 0
  while offset + 512 <= data.len() {
    let block = data.slice(offset, 512)
    if block == zero {
      break
    }
    headers += [block]
    var size = 0
    var index = 124
    while index < 136 {
      let byte = block.byte_at(index) ?? 0
      if byte == 0 or byte == 32 {
        break
      }
      size = size * 8 + (byte - 48)
      index += 1
    }
    let padded = (size + 511) / 512 * 512
    offset += 512 + padded
  }
  Ok(headers)
}

proc elf_with_segments(segments: List[Int]) -> Result[Bytes, Error] {
  var header: Bytes = bytes.from_ints([127, 69, 76, 70, 2, 1])?
  header = bytes.concat([header, bytes.zero(26)?])
  header = bytes.concat([header, little_endian(64, 8)?])
  header = bytes.concat([header, bytes.zero(14)?])
  header = bytes.concat([header, little_endian(56, 2)?])
  header = bytes.concat([header, little_endian(segments.len(), 2)?])
  header = bytes.concat([header, bytes.zero(6)?])
  var chunks: List[Bytes] = [header]
  for segment in segments {
    chunks += [little_endian(segment, 4)?, bytes.zero(52)?]
  }
  Ok(bytes.concat(chunks))
}

proc little_endian(value: Int, width: Int) -> Result[Bytes, Error] {
  var remaining = value
  var values: List[Int] = []
  for _ in range(width) {
    values += [remaining % 256]
    remaining = remaining / 256
  }
  Ok(bytes.from_ints(values)?)
}

proc normalize_fixture(ctx: TestContext, label: Str, root: Path) -> Result[Bytes, Error] {
  let out = scratch(ctx, label)? / "rootfs.tar"
  image_lib.normalize_rootfs(root, image_lib.SOURCE_DATE_EPOCH, out)?
  out.read_bytes()
}

test mtime_is_fixed_and_order_is_byte_sorted { |ctx|
  let root = make_tree(ctx, "mtime-order")?
  let first = normalize_fixture(ctx, "mtime-first", root)?
  let second = normalize_fixture(ctx, "mtime-second", root)?
  assert first == second, "normalize_rootfs is not deterministic"
  let entries = archive.list(first, .Tar)? |> collect()
  var names: List[Str] = []
  for entry in entries {
    var name = entry.path.display()
    let directory = match entry.kind {
      archive.EntryKind.Directory => true
      else => false
    }
    if directory and name.ends_with("/") {
      name = name.byte_slice(0, name.byte_len() - 1)
    }
    names += [name]
    assert (entry.modified ?? -1) == image_lib.SOURCE_DATE_EPOCH, f"unexpected mtime for {name}"
  }
  let ordered = names |> sort |> collect()
  assert names.len() == ordered.len(), "name count"
  for index in range(names.len()) {
    assert names[index] == ordered[index], f"unsorted entry {names[index]}"
  }
}

test owners_are_preserved_numerically_without_names { |ctx|
  if applet.current_euid() != 0 {
    test.skip("numeric ownership needs root to set up")?
  }
  let root = make_tree(ctx, "owners")?
  fs.set_owner(root / "etc", uid: 4242, gid: 4343)?
  let data = normalize_fixture(ctx, "owners-out", root)?
  let entries = archive.list(data, .Tar)? |> collect()
  var found = false
  for entry in entries {
    if entry.path.display() == "etc/" or entry.path.display() == "etc" {
      found = true
      assert (entry.uid ?? 0) == 4242, f"uid {entry.uid ?? 0}"
      assert (entry.gid ?? 0) == 4343, f"gid {entry.gid ?? 0}"
    }
  }
  assert found, "the etc directory was not archived"
  let headers = raw_headers(data)?
  let zeros = bytes.zero(64)?
  for block in headers {
    assert block.slice(265, 64) == zeros, "ownership names must be empty"
  }
}

test symlink_and_hardlink_are_represented { |ctx|
  let root = make_tree(ctx, "links")?
  let data = normalize_fixture(ctx, "links-out", root)?
  let entries = archive.list(data, .Tar)? |> collect()
  var symlink = false
  var hardlink = false
  for entry in entries {
    let name = entry.path.display()
    if name == "link" {
      symlink = true
      let is_symlink = match entry.kind {
        archive.EntryKind.Symlink => true
        else => false
      }
      assert is_symlink, "link is not a symbolic link"
      let target = if let value = entry.link_name { value.display() } else { "" }
      assert target == "bin/tool", f"symlink target {target}"
    }
    if name == "bin/tool-hardlink" {
      hardlink = true
      let is_hardlink = match entry.kind {
        archive.EntryKind.Hardlink => true
        else => false
      }
      assert is_hardlink, "hardlink is not a hard link"
      let target = if let value = entry.link_name { value.display() } else { "" }
      assert target == "bin/tool", f"hardlink target {target}"
    }
  }
  assert symlink, "the symlink is missing"
  assert hardlink, "the hardlink is missing"
}

test no_xattrs_or_pax_extension_headers { |ctx|
  let root = make_tree(ctx, "pax")?
  let data = normalize_fixture(ctx, "pax-out", root)?
  let headers = raw_headers(data)?
  assert headers.len() > 0, "no tar headers"
  for block in headers {
    let flag = block.slice(156, 1).utf8()?
    assert flag == "0" or flag == "5" or flag == "2" or flag == "1", f"unexpected tar member type {flag}"
  }
}

test config_digest_is_stable_and_input_sensitive { |ctx|
  let _ = ctx
  let zero = "sha256:" + "0".repeat(64)?
  let one = "sha256:" + "1".repeat(64)?
  let first = image_lib.image_config(image_lib.SOURCE_DATE_EPOCH, zero)?
  let second = image_lib.image_config(image_lib.SOURCE_DATE_EPOCH, zero)?
  let other = image_lib.image_config(image_lib.SOURCE_DATE_EPOCH, one)?
  assert first == second, "config digest is unstable"
  assert first != other, "config digest ignores the diff id"
  let document = json.decode(first.utf8()?)?.require(Map[Any])?
  let config = document.get("config")?.require(Map[Any])?
  assert config.get("WorkingDir")?.require(Str)? == "/workspace", "WorkingDir"
  assert config.get("Cmd")?.require(List[Str])? == ["bash"], "Cmd"
  let rootfs = document.get("rootfs")?.require(Map[Any])?
  let diff_ids = rootfs.get("diff_ids")?.require(List[Str])?
  assert diff_ids.len() == 1 and diff_ids[0] == zero, "diff_ids"
}

test manifest_digest_depends_on_layer_and_config { |ctx|
  let root = scratch(ctx, "manifest")?
  let layer = root / "layer.bin"
  layer.write(bytes.from_text("layer-bytes"))?
  let out = root / "out"
  let first = image_lib.write_oci(out, layer, image_lib.SOURCE_DATE_EPOCH)?
  let first_index = (out / "oci/index.json").read_bytes()?
  let second = image_lib.write_oci(out, layer, image_lib.SOURCE_DATE_EPOCH)?
  let second_index = (out / "oci/index.json").read_bytes()?
  let other_layer = root / "other.bin"
  other_layer.write(bytes.from_text("other-layer"))?
  let other = image_lib.write_oci(out, other_layer, image_lib.SOURCE_DATE_EPOCH)?
  assert first.image_id == second.image_id, "manifest digest is unstable"
  assert first_index == second_index, "index bytes are unstable"
  assert first.image_id != other.image_id, "manifest digest ignores the layer"
  assert first.image_id.starts_with("sha256:"), "manifest id prefix"
}

test written_layout_references_only_written_blobs { |ctx|
  let root = scratch(ctx, "layout")?
  let layer = root / "layer.bin"
  layer.write(bytes.from_text("layer-bytes"))?
  let out = root / "out"
  let identity = image_lib.write_oci(out, layer, image_lib.SOURCE_DATE_EPOCH)?
  let blobs = out / "oci/blobs/sha256"
  var names: List[Str] = []
  for child in fs.children(blobs, stat: false)? {
    names += [child.name]
  }
  let index = json.decode((out / "oci/index.json").read_text()?)?.require(IndexDoc)?
  assert index.manifests.len() == 1, "index manifest count"
  assert index.manifests[0].digest == identity.image_id, "index digest"
  let manifest_hex = identity.image_id.split(":")[1]
  assert manifest_hex in names, "manifest blob is missing"
  let manifest = json.decode((blobs / manifest_hex).read_text()?)?.require(ManifestDoc)?
  let config_hex = manifest.config.digest.split(":")[1]
  let layer_hex = manifest.layers[0].digest.split(":")[1]
  assert config_hex in names, "config blob is missing"
  assert layer_hex in names, "layer blob is missing"
}

test layer_is_gzip_with_diff_id_over_uncompressed_tar { |ctx|
  let root = scratch(ctx, "gzip")?
  let layer = root / "layer.bin"
  let raw = bytes.from_text("layer-bytes")
  layer.write(raw)?
  let out = root / "out"
  let identity = image_lib.write_oci(out, layer, image_lib.SOURCE_DATE_EPOCH)?
  let blobs = out / "oci/blobs/sha256"
  let config_hex = identity.config_id.split(":")[1]
  let config = json.decode((blobs / config_hex).read_text()?)?.require(ConfigDoc)?
  assert config.rootfs.diff_ids.len() == 1, "diff_ids count"
  assert config.rootfs.diff_ids[0] == image_lib.digest_bytes(raw), "diff_id"
  let index = json.decode((out / "oci/index.json").read_text()?)?.require(IndexDoc)?
  let manifest_hex = index.manifests[0].digest.split(":")[1]
  let manifest = json.decode((blobs / manifest_hex).read_text()?)?.require(ManifestDoc)?
  let layer_hex = manifest.layers[0].digest.split(":")[1]
  let compressed = (blobs / layer_hex).read_bytes()?
  assert compressed.slice(0, 2) == bytes.from_ints([31, 139])?, "layer is not gzip"
}

test archive_tar_entries_are_sorted_with_fixed_metadata { |ctx|
  let root = scratch(ctx, "archive")?
  let layer = root / "layer.bin"
  layer.write(bytes.from_text("layer-bytes"))?
  let out = root / "out"
  let _ = image_lib.write_oci(out, layer, image_lib.SOURCE_DATE_EPOCH)?
  let entries = archive.list(out / "image.tar", .Tar)? |> collect()
  var names: List[Str] = []
  for entry in entries {
    names += [entry.path.display()]
    assert (entry.modified ?? -1) == image_lib.SOURCE_DATE_EPOCH, "image.tar mtime"
  }
  let ordered = names |> sort |> collect()
  assert names.len() == ordered.len(), "image.tar entry count"
  for index in range(names.len()) {
    assert names[index] == ordered[index], f"image.tar entry order at {index}"
  }
  assert "index.json" in names, "index.json missing"
  assert "oci-layout" in names, "oci-layout missing"
}

test a_program_interpreter_is_refused { |ctx|
  let root = scratch(ctx, "elf")?
  let static_elf = root / "static.elf"
  static_elf.write(elf_with_segments([1])?)?
  let accepted = run_driver(ctx, """use image_lib
let data = Path(args[0]).read_bytes()?
match image_lib.require_static(data, args[1]) {
  Ok(_) => { print "ok"; exit 0 }
  Err(failure) => { eprint f"{failure.message}"; exit 1 }
}
""", [static_elf.display(), "xsh"])?
  assert accepted.code == 0, accepted.stderr
  assert accepted.stdout == "ok\n", accepted.stdout
  let interpreter_elf = root / "interp.elf"
  interpreter_elf.write(elf_with_segments([1, 3])?)?
  let rejected = run_driver(ctx, """use image_lib
let data = Path(args[0]).read_bytes()?
match image_lib.require_static(data, args[1]) {
  Ok(_) => { print "ok"; exit 0 }
  Err(failure) => { eprint f"{failure.message}"; exit 1 }
}
""", [interpreter_elf.display(), "xsh"])?
  assert rejected.code == 1, f"exit code {rejected.code}"
  assert rejected.stderr == "xsh requests an ELF interpreter; the image takes static binaries only\n", rejected.stderr
}

test a_script_is_refused { |ctx|
  let root = scratch(ctx, "script")?
  let script = root / "script"
  script.write("#!/bin/sh\n")?
  let rejected = run_driver(ctx, """use image_lib
let data = Path(args[0]).read_bytes()?
match image_lib.require_static(data, args[1]) {
  Ok(_) => { print "ok"; exit 0 }
  Err(failure) => { eprint f"{failure.message}"; exit 1 }
}
""", [script.display(), "xsh"])?
  assert rejected.code == 1, f"exit code {rejected.code}"
  assert rejected.stderr == "xsh is not a 64-bit little-endian ELF executable\n", rejected.stderr
}

test only_the_pinned_revision_of_the_named_program_is_accepted { |ctx|
  let root = scratch(ctx, "revision")?
  let revision = "439ecf3d859f6cd6bc04fb7d629fa773d35cf8a8"
  let output = f"xsht 0.0.1 ({revision})\n\nUsage:\n  xsht <COMMAND>\n"
  let file = root / "output.txt"
  file.write(output)?
  let source = """use image_lib
let output = Path(args[0]).read_text()?
match image_lib.require_revision(output, args[1], args[2]) {
  Ok(line) => { print $line; exit 0 }
  Err(failure) => { eprint f"{failure.message}"; exit 1 }
}
"""
  let accepted = run_driver(ctx, source, [file.display(), "xsht", revision])?
  assert accepted.code == 0, accepted.stderr
  assert accepted.stdout == f"xsht 0.0.1 ({revision})\n", accepted.stdout
  let wrong_name = run_driver(ctx, source, [file.display(), "xsh", revision])?
  assert wrong_name.code == 1, f"exit code {wrong_name.code}"
  assert wrong_name.stderr == f"xsh reports 'xsht 0.0.1 ({revision})'; pinned revision is {revision}\n", wrong_name.stderr
  let zeros = "0".repeat(40)?
  let wrong_revision = run_driver(ctx, source, [file.display(), "xsht", zeros])?
  assert wrong_revision.code == 1, f"exit code {wrong_revision.code}"
  assert wrong_revision.stderr == f"xsht reports 'xsht 0.0.1 ({revision})'; pinned revision is {zeros}\n", wrong_revision.stderr
}

test lock_entry_names_the_missing_input { |ctx|
  let result = run_driver(ctx, """use image_lib
var item: Map[Any] = {}
item = item.set("name", "present")
let inputs: List[Map[Any]] = [item]
match image_lib.lock_entry(inputs, "absent") {
  Ok(_) => { exit 0 }
  Err(failure) => { eprint f"{failure.message}"; exit 1 }
}
""", [])?
  assert result.code == 1, f"exit code {result.code}"
  assert result.stderr == "sources lock has no input named 'absent'\n", result.stderr
}
