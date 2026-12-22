##! Shared helpers for the reproducible x86-64 core-evidence image tools.

const TAR_BLOCK = 512
const TAR_RECORD = 10240
const OCI_IMAGE_INDEX = "application/vnd.oci.image.index.v1+json"
const OCI_IMAGE_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
const OCI_IMAGE_CONFIG = "application/vnd.oci.image.config.v1+json"
const OCI_LAYER_TAR_GZIP = "application/vnd.oci.image.layer.v1.tar+gzip"

## The fixed timestamp every image artifact records.
export const SOURCE_DATE_EPOCH = 1794873600

## The environment the evidence image declares.
export const IMAGE_ENV = [
  "PATH=/opt/cargo/bin:/opt/musl-1.2.6/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
  "RUSTUP_HOME=/opt/rustup",
  "CARGO_HOME=/opt/cargo",
  "RUSTC_WRAPPER=/usr/local/bin/kache",
  "KACHE_CONFIG=/dev/null",
  "KACHE_HOST_CONFIG=",
  "KACHE_LOCAL_ONLY=1",
  "KACHE_CACHE_DIR=/workspace/.work/x86_64/kache",
  "KACHE_AUTO_CLEAN_ORPHANED_TARGETS=0",
  "KACHE_AUTO_CLEAN_UNUSED_UNITS_DAYS=0",
  "KACHE_AUTO_SHARE_TARGET_FILES=0",
  "KACHE_SEED_NEW_TARGETS=0",
  "CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=/usr/local/bin/crabc-x86_64-mold-gcc",
]

## One file's SHA-256 hex digest and byte length.
export type FileDigest = {sha256: Str, size: Int}

## The OCI manifest and config digests of one written layout.
export type ImageIdentity = {image_id: Str, config_id: Str}

type RootfsEntry = {
  relative: Str,
  kind: Str,
  mode: Int,
  uid: Int,
  gid: Int,
  size: Int,
  dev: Int,
  ino: Int,
  nlink: Int,
  rdev: Int,
}

type HeaderFields = {
  name: Bytes,
  mode: Int,
  uid: Int,
  gid: Int,
  size: Int,
  mtime: Int,
  typeflag: Str,
  linkname: Bytes,
  devmajor: Int,
  devminor: Int,
}

## Create a directory and its missing parents.
export proc ensure_dir(directory: Path) -> Result[Unit, Error] {
  if (directory.kind()? ?? "") != "dir" {
    directory.mkdir(parents: true)?
  }
  Ok()
}

## True when a path exists after following a final symbolic link.
export proc target_exists(location: Path) -> Bool {
  match fs.stat(location, follow_symlinks: true) {
    Ok(_) => true
    Err(_) => false
  }
}

## Quote text the way Python's repr renders a short string.
export pure python_quote(text: Str) -> Str {
  if "'" in text and !("\"" in text) {
    return "\"" + text.replace("\\", with: "\\\\").replace("\"", with: "\\\"") + "\""
  }
  "'" + text.replace("\\", with: "\\\\").replace("'", with: "\\'") + "'"
}

## Return the lock entry called `name` or fail naming it.
export proc lock_entry(inputs: List[Map[Any]], name: Str) -> Result[Map[Any], Error] {
  for item in inputs {
    match item.get("name") ?? null {
      found is Str if found == name => { return Ok(item) }
      else => {}
    }
  }
  fail f"sources lock has no input named {python_quote(name)}"
}

## Read one required text field from a lock entry.
export proc required_text(item: Map[Any], key: Str) -> Result[Str, Error] {
  match item.get(key) ?? null {
    text is Str if text != "" => Ok(text)
    else => {
      let name = match item.get("name") ?? null {
        found is Str => found
        else => "entry"
      }
      fail f"lock input {name} records no {key}"
    }
  }
}

## The cache filename recorded by a lock entry.
export proc entry_filename(item: Map[Any]) -> Result[Str, Error] {
  required_text(item, "filename")
}

## The lock input name.
export proc entry_name(item: Map[Any]) -> Result[Str, Error] {
  required_text(item, "name")
}

## The namespaced cache path of one lock entry.
export proc cache_path(cache: Path, item: Map[Any]) -> Result[Path, Error] {
  let name = entry_name(item)?
  let filename = entry_filename(item)?
  Ok(cache / name / filename)
}

## The SHA-256 digest string of a byte value.
export pure digest_bytes(data: Bytes) -> Str {
  "sha256:" + data.sha256().hex()
}

## The SHA-256 digest string and byte size of a file.
export proc digest_file(location: Path) -> Result[FileDigest, Error] {
  let digest = hash.digest_file(location, "sha256")?
  let info = fs.stat(location, follow_symlinks: true)?
  Ok(FileDigest(sha256: digest.hex(), size: info.size))
}

## Compact canonical JSON, matching Python's sorted-key separators.
export proc canonical_json_bytes(value: Any) -> Result[Bytes, Error] {
  Ok(bytes.from_text(json.encode(value)?))
}

## Python's `json.dumps(value, indent=2, sort_keys=True)` text with its newline.
export proc pretty_json(value: Any) -> Result[Str, Error] {
  Ok(json.encode(value, pretty: true)? + "\n")
}

## Python's `json.dumps(..., sort_keys=True, separators=(",", ":"))` text.
export proc canonical_json(value: Any) -> Result[Str, Error] {
  json.encode(value)
}

pure is_elf_magic(data: Bytes) -> Bool {
  data.len() >= 6 and data.slice(0, 6) == bytes.from_ints([127, 69, 76, 70, 2, 1])?
}

## Reject anything but a 64-bit little-endian ELF without an interpreter.
export proc require_static(data: Bytes, name: Str) -> Result[Unit, Error] {
  if !is_elf_magic(data) {
    fail f"{name} is not a 64-bit little-endian ELF executable"
  }
  if data.len() < 58 {
    fail f"{name} is not a 64-bit little-endian ELF executable"
  }
  let offset = bytes.unpack_le(data.slice(32, 8), 8)?
  let entry_size = bytes.unpack_le(data.slice(54, 2), 2)?
  let count = bytes.unpack_le(data.slice(56, 2), 2)?
  for index in range(count) {
    let position = offset + index * entry_size
    if position + 4 <= data.len() {
      let segment_type = bytes.unpack_le(data.slice(position, 4), 4)?
      if segment_type == 3 {
        fail f"{name} requests an ELF interpreter; the image takes static binaries only"
      }
    }
  }
  Ok()
}

## Return the version line when output names this program and revision.
export proc require_revision(output: Str, name: Str, revision: Str) -> Result[Str, Error] {
  let first = output.split("\n")[0]
  let words = first.fields()
  let valid = words.len() == 3 and words[0] == name and words[2] == f"({revision})"
  if !valid {
    fail f"{name} reports {python_quote(words.join(separator: " "))}; pinned revision is {revision}"
  }
  Ok(words.join(separator: " "))
}

proc field_bytes(data: Bytes, width: Int) -> Result[Bytes, Error] {
  if data.len() >= width {
    return Ok(data.slice(0, width))
  }
  Ok(bytes.concat([data, bytes.zero(width - data.len())?]))
}

proc octal_field(value: Int, width: Int) -> Result[Bytes, Error] {
  var limit = 1
  for _ in range(width - 1) {
    limit = limit * 8
  }
  if value < 0 or value >= limit {
    fail f"number {value} does not fit a {width}-byte octal field"
  }
  var digits = ""
  var rest = value
  for _ in range(width - 1) {
    digits = f"{rest % 8}{digits}"
    rest = rest / 8
  }
  Ok(bytes.concat([bytes.from_text(digits), bytes.zero(1)?]))
}

proc gnu_magic() -> Result[Bytes, Error] {
  Ok(bytes.concat([bytes.from_text("ustar  "), bytes.zero(1)?]))
}

proc plain_header(fields: HeaderFields) -> Result[Bytes, Error] {
  let device = fields.typeflag == "3" or fields.typeflag == "4"
  let devmajor = if device { octal_field(fields.devmajor, 8)? } else { bytes.zero(8)? }
  let devminor = if device { octal_field(fields.devminor, 8)? } else { bytes.zero(8)? }
  let prefix = bytes.concat([
    field_bytes(fields.name, 100)?,
    octal_field(fields.mode.bit_and(0o7777), 8)?,
    octal_field(fields.uid, 8)?,
    octal_field(fields.gid, 8)?,
    octal_field(fields.size, 12)?,
    octal_field(fields.mtime, 12)?,
  ])
  let suffix = bytes.concat([
    bytes.from_text(fields.typeflag),
    field_bytes(fields.linkname, 100)?,
    gnu_magic()?,
    bytes.zero(32)?,
    bytes.zero(32)?,
    devmajor,
    devminor,
    bytes.zero(155)?,
    bytes.zero(12)?,
  ])
  let checksum_placeholder = bytes.from_text("        ")
  let raw = bytes.concat([prefix, checksum_placeholder, suffix])
  var total = 0
  for index in range(raw.len()) {
    total += raw.byte_at(index) ?? 0
  }
  let checksum = bytes.concat([octal_field(total, 7)?, bytes.from_text(" ")])
  Ok(bytes.concat([prefix, checksum, suffix]))
}

proc long_header(text: Bytes, typeflag: Str) -> Result[Bytes, Error] {
  let payload = bytes.concat([text, bytes.zero(1)?])
  let header = plain_header(HeaderFields(
    name: bytes.from_text("././@LongLink"), mode: 0, uid: 0, gid: 0, size: payload.len(),
    mtime: 0, typeflag:, linkname: bytes.from_text(""), devmajor: 0, devminor: 0,
  ))?
  let remainder = payload.len() % TAR_BLOCK
  let padding = if remainder == 0 { 0 } else { TAR_BLOCK - remainder }
  Ok(bytes.concat([header, payload, bytes.zero(padding)?]))
}

proc member_headers(fields: HeaderFields) -> Result[Bytes, Error] {
  var blocks = bytes.from_text("")
  if fields.linkname.len() > 100 {
    blocks = bytes.concat([blocks, long_header(fields.linkname, "K")?])
  }
  if fields.name.len() > 100 {
    blocks = bytes.concat([blocks, long_header(fields.name, "L")?])
  }
  Ok(bytes.concat([blocks, plain_header(fields)?]))
}

proc padded_size(size: Int) -> Int {
  (size + TAR_BLOCK - 1) / TAR_BLOCK * TAR_BLOCK
}

proc finish_tar(destination: Path, offset: Int) -> Result[Unit, Error] {
  let end = offset + 2 * TAR_BLOCK
  let remainder = end % TAR_RECORD
  let final_size = if remainder == 0 { end } else { end + TAR_RECORD - remainder }
  bytes.resize(destination, final_size, create: true)?
  Ok()
}

proc collect_rootfs_entries(base: Path, relative: Str, entries: List[RootfsEntry]) -> Result[List[RootfsEntry], Error] {
  var collected = entries
  let children = fs.children(base, stat: false)? |> sort-by { |child| child.name } |> collect()
  for child in children {
    let child_relative = if relative == "" { child.name } else { f"{relative}/{child.name}" }
    let info = fs.stat(child.path, follow_symlinks: false)?
    collected += [RootfsEntry(
      relative: child_relative,
      kind: info.kind,
      mode: info.mode.bit_and(0o7777),
      uid: info.uid,
      gid: info.gid,
      size: info.size,
      dev: info.dev,
      ino: info.ino,
      nlink: info.nlink,
      rdev: info.rdev,
    )]
    if info.kind == "dir" {
      collected = collect_rootfs_entries(child.path, child_relative, collected)?
    }
  }
  Ok(collected)
}

## Write the normalized GNU rootfs tar of `root` to `destination`.
export proc normalize_rootfs(root: Path, epoch: Int, destination: Path) -> Result[Unit, Error] {
  ensure_dir(destination.parent())?
  destination.write("")?
  let entries = collect_rootfs_entries(root, "", [])?
  var offset = 0
  var seen: Map[Str] = {}
  for entry in entries {
    let source = root / entry.relative
    var typeflag = ""
    var linkname = ""
    var size = 0
    var devmajor = 0
    var devminor = 0
    if entry.kind == "symlink" {
      typeflag = "2"
      linkname = source.readlink()?.display()
    } else if entry.kind == "dir" {
      typeflag = "5"
    } else if entry.kind == "file" {
      let key = f"{entry.dev}:{entry.ino}"
      if entry.nlink > 1 and key in seen {
        typeflag = "1"
        linkname = seen.get(key)?
      } else {
        seen = seen.set(key, entry.relative)
        typeflag = "0"
        size = entry.size
      }
    } else if entry.kind == "char" {
      typeflag = "3"
      devmajor = fs.dev_major(entry.rdev)
      devminor = fs.dev_minor(entry.rdev)
    } else if entry.kind == "block" {
      typeflag = "4"
      devmajor = fs.dev_major(entry.rdev)
      devminor = fs.dev_minor(entry.rdev)
    } else {
      fail f"unexpected file type in rootfs: {entry.relative}"
    }
    let name = if typeflag == "5" { entry.relative + "/" } else { entry.relative }
    let header = member_headers(HeaderFields(
      name: bytes.from_text(name), mode: entry.mode, uid: entry.uid, gid: entry.gid,
      size:, mtime: epoch, typeflag:, linkname: bytes.from_text(linkname),
      devmajor:, devminor:,
    ))?
    let _ = bytes.write_at(destination, offset, header)?
    offset += header.len()
    if typeflag == "0" and size > 0 {
      let copied = bytes.copy_file(source, destination, dest_offset: offset, length: size)?
      if copied.bytes != size {
        fail f"file changed while archiving: {entry.relative}"
      }
      offset += padded_size(size)
    }
  }
  finish_tar(destination, offset)
}

## Extract a tar archive the way Python's tarfile uses the `tar` filter.
export proc extract_tar(
  source: Path, destination: Path, compression: archive.Compression, members: List[Path],
) -> Result[Unit, Error] {
  let ownership: archive.Ownership = if applet.current_euid() == 0 { .Apply } else { .Ignore }
  let _ = archive.extract(
    source, destination, .Tar, compression:, members:, collision: .Replace,
    links: .Verbatim, special: .Create, modes: .Exact, ownership:,
  )?
  mask_tree(destination)
}

proc mask_tree(location: Path) -> Result[Unit, Error] {
  let info = match fs.stat(location, follow_symlinks: false) {
    Ok(found) => found
    Err(is NotFound) => { return Ok() }
    Err(failure) => { return Err(failure) }
  }
  if info.kind != "symlink" {
    let mode = info.mode.bit_and(0o7777)
    let masked = mode.bit_and(0o755)
    if masked != mode {
      location.chmod(masked)?
    }
  }
  if info.kind == "dir" {
    for child in fs.children(location, stat: false)? {
      mask_tree(child.path)?
    }
  }
  Ok()
}

pure two_digits(value: Int) -> Str {
  if value < 10 { f"0{value}" } else { f"{value}" }
}

pure iso_utc(epoch: Int) -> Str {
  let days = if epoch >= 0 { epoch / 86400 } else { (epoch - 86399) / 86400 }
  let seconds = epoch - days * 86400
  let z = days + 719468
  let era = (if z >= 0 { z } else { z - 146096 }) / 146097
  let doe = z - era * 146097
  let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365
  var year = yoe + era * 400
  let doy = doe - (365 * yoe + yoe / 4 - yoe / 100)
  let mp = (5 * doy + 2) / 153
  let day = doy - (153 * mp + 2) / 5 + 1
  let month = if mp < 10 { mp + 3 } else { mp - 9 }
  if month <= 2 {
    year += 1
  }
  let hour = seconds / 3600
  let minute = seconds % 3600 / 60
  let second = seconds % 60
  f"{year}-{two_digits(month)}-{two_digits(day)}T{two_digits(hour)}:{two_digits(minute)}:{two_digits(second)}Z"
}

## The OCI configuration JSON for one layer diff ID.
export proc image_config(epoch: Int, diff_id: Str) -> Result[Bytes, Error] {
  let created = iso_utc(epoch)
  var history_item: Map[Any] = {}
  history_item = history_item.set("created", created)
  # Preserve the Python builder string so image config bytes stay identical.
  history_item = history_item.set("created_by", "crabc docker/image/build.py")
  var rootfs: Map[Any] = {}
  rootfs = rootfs.set("type", "layers")
  rootfs = rootfs.set("diff_ids", [diff_id])
  var config: Map[Any] = {}
  config = config.set("Env", IMAGE_ENV)
  config = config.set("Cmd", ["bash"])
  config = config.set("WorkingDir", "/workspace")
  var document: Map[Any] = {}
  document = document.set("architecture", "amd64")
  document = document.set("config", config)
  document = document.set("created", created)
  document = document.set("history", [history_item])
  document = document.set("os", "linux")
  document = document.set("rootfs", rootfs)
  canonical_json_bytes(document)
}

proc write_blob(blobs: Path, data: Bytes) -> Result[Str, Error] {
  let hex = data.sha256().hex()
  (blobs / hex).write(data)?
  Ok(hex)
}

proc write_image_tar(layout: Path, destination: Path, epoch: Int) -> Result[Unit, Error] {
  let blobs = layout / "blobs" / "sha256"
  var members: List[Str] = ["index.json", "oci-layout"]
  let blob_entries = fs.children(blobs, stat: false)? |> collect()
  for child in blob_entries {
    members += [f"blobs/sha256/{child.name}"]
  }
  members = members |> sort() |> collect()
  destination.write("")?
  var offset = 0
  for relative in members {
    let source = layout / relative
    let info = fs.stat(source, follow_symlinks: false)?
    let header = member_headers(HeaderFields(
      name: bytes.from_text(relative), mode: 0o644, uid: 0, gid: 0, size: info.size,
      mtime: epoch, typeflag: "0", linkname: bytes.from_text(""), devmajor: 0, devminor: 0,
    ))?
    let _ = bytes.write_at(destination, offset, header)?
    offset += header.len()
    if info.size > 0 {
      let copied = bytes.copy_file(source, destination, dest_offset: offset, length: info.size)?
      if copied.bytes != info.size {
        fail f"layout blob changed while archiving: {relative}"
      }
      offset += padded_size(info.size)
    }
  }
  finish_tar(destination, offset)
}

## Write the single-layer OCI layout and image.tar under `out`.
export proc write_oci(out: Path, rootfs_tar: Path, epoch: Int) -> Result[ImageIdentity, Error] {
  let diff_id = "sha256:" + digest_file(rootfs_tar)?.sha256
  let config = image_config(epoch, diff_id)?
  let layout = out / "oci"
  layout.remove()
  let blobs = layout / "blobs" / "sha256"
  blobs.mkdir(parents: true)?
  let layer_tmp = fs.temp_sibling(out / "layer")?
  defer { layer_tmp.remove() }
  compression.transform(rootfs_tar, layer_tmp, format: "gzip", level: 9, metadata: false, overwrite: true)?
  let layer_info = digest_file(layer_tmp)?
  layer_tmp.rename(to: blobs / layer_info.sha256)?
  let config_hex = write_blob(blobs, config)?
  var layer_record: Map[Any] = {}
  layer_record = layer_record.set("mediaType", OCI_LAYER_TAR_GZIP)
  layer_record = layer_record.set("digest", "sha256:" + layer_info.sha256)
  layer_record = layer_record.set("size", layer_info.size)
  var config_record: Map[Any] = {}
  config_record = config_record.set("mediaType", OCI_IMAGE_CONFIG)
  config_record = config_record.set("size", config.len())
  config_record = config_record.set("digest", "sha256:" + config_hex)
  var manifest: Map[Any] = {}
  manifest = manifest.set("schemaVersion", 2)
  manifest = manifest.set("mediaType", OCI_IMAGE_MANIFEST)
  manifest = manifest.set("config", config_record)
  manifest = manifest.set("layers", [layer_record])
  let manifest_bytes = canonical_json_bytes(manifest)?
  let manifest_hex = write_blob(blobs, manifest_bytes)?
  var platform: Map[Any] = {}
  platform = platform.set("architecture", "amd64")
  platform = platform.set("os", "linux")
  var descriptor: Map[Any] = {}
  descriptor = descriptor.set("mediaType", OCI_IMAGE_MANIFEST)
  descriptor = descriptor.set("digest", "sha256:" + manifest_hex)
  descriptor = descriptor.set("size", manifest_bytes.len())
  descriptor = descriptor.set("platform", platform)
  var index: Map[Any] = {}
  index = index.set("schemaVersion", 2)
  index = index.set("mediaType", OCI_IMAGE_INDEX)
  index = index.set("manifests", [descriptor])
  (layout / "index.json").write(canonical_json_bytes(index)?)?
  (layout / "oci-layout").write(bytes.from_text("{\"imageLayoutVersion\":\"1.0.0\"}"))?
  write_image_tar(layout, out / "image.tar", epoch)?
  Ok(ImageIdentity(image_id: "sha256:" + manifest_hex, config_id: "sha256:" + config_hex))
}
