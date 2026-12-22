##! Stage every input of docker/image/sources.lock.json as one OCI artifact layout.

use image_lib

const ARTIFACT_TYPE = "application/vnd.crabc.image-inputs.v1"
const EMPTY_CONFIG = b"{}"
const EMPTY_CONFIG_TYPE = "application/vnd.oci.empty.v1+json"
const INDEX_TYPE = "application/vnd.oci.image.index.v1+json"
const LAYER_TYPE = "application/octet-stream"
const MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json"

const USAGE = """usage: mirror.xsh [--lock PATH] --cache DIR --out DIR

Stage every input of docker/image/sources.lock.json as one OCI artifact layout."""

type Request = {help: Bool, lock: Path, cache: Path, out: Path}

error UsageInvalid = Invalid(message: Str)

proc write_blob(blobs: Path, data: Bytes) -> Result[Str, Error] {
  let hexdigest = data.sha256().hex()
  (blobs / hexdigest).write(data)?
  Ok(hexdigest)
}

proc map_of(value: Any, label: Str) -> Result[Map[Any], Error] {
  match value.require(Map[Any]) {
    Ok(found) => Ok(found)
    Err(_) => { fail f"{label}: expected a JSON object" }
  }
}

proc text_of(item: Map[Any], key: Str) -> Result[Str, Error] {
  match item.get(key) ?? null {
    value is Str => Ok(value)
    else => { fail f"lock input records no {key}" }
  }
}

proc stage(lock_path: Path, cache: Path, out: Path) -> Result[Str, Error] {
  let lock = map_of(json.read(lock_path)?, f"{lock_path}")?
  let raw_inputs = match lock.get("inputs") ?? null {
    value is List[Any] => value
    else => { fail f"{lock_path}: inputs must be a list" }
  }
  var inputs: List[Map[Any]] = []
  for entry in raw_inputs {
    match entry.require(Map[Any]) {
      Ok(item) => { inputs += [item] }
      Err(_) => { fail f"{lock_path}: inputs entries must be objects" }
    }
  }
  if image_lib.target_exists(out) {
    fail f"{out} already exists; stage into a new directory"
  }
  let blobs = out / "blobs/sha256"
  blobs.mkdir(parents: true)?
  var layers: Map[Map[Any]] = {}
  for item in inputs {
    let role = text_of(item, "role")?
    if role == "builder" {
      continue
    }
    let name = text_of(item, "name")?
    let filename = image_lib.entry_filename(item)?
    let source = cache / name / filename
    let symlink = (source.kind()? ?? "") == "symlink"
    let regular = if symlink {
      false
    } else {
      match fs.stat(source, follow_symlinks: true) {
        Ok(info) => info.kind == "file"
        Err(_) => false
      }
    }
    if symlink or !regular {
      fail f"{name}: {source} is not a staged regular file"
    }
    let digest = image_lib.digest_file(source)?
    let pinned = text_of(item, "sha256")?
    if digest.sha256 != pinned {
      fail f"{name}: {source} differs from the lock"
    }
    if pinned in layers {
      continue
    }
    let destination = blobs / pinned
    match source.hardlink(at: destination) {
      Ok(_) => {}
      Err(_) => {
        match fs.copy_file(source, destination) {
          Ok(_) => {}
          Err(failure) => { return Err(failure) }
        }
      }
    }
    var annotations: Map[Any] = {}
    annotations = annotations.set("org.opencontainers.image.title", filename)
    var layer: Map[Any] = {}
    layer = layer.set("mediaType", LAYER_TYPE)
    layer = layer.set("digest", "sha256:" + pinned)
    layer = layer.set("size", digest.size)
    layer = layer.set("annotations", annotations)
    layers = layers.set(pinned, layer)
  }
  let config = write_blob(blobs, EMPTY_CONFIG)?
  var layer_list: List[Map[Any]] = []
  let keys = layers.keys() |> sort |> collect()
  for key in keys {
    layer_list += [layers.get(key)?]
  }
  var config_record: Map[Any] = {}
  config_record = config_record.set("mediaType", EMPTY_CONFIG_TYPE)
  config_record = config_record.set("digest", "sha256:" + config)
  config_record = config_record.set("size", EMPTY_CONFIG.len())
  var manifest: Map[Any] = {}
  manifest = manifest.set("schemaVersion", 2)
  manifest = manifest.set("mediaType", MANIFEST_TYPE)
  manifest = manifest.set("artifactType", ARTIFACT_TYPE)
  manifest = manifest.set("config", config_record)
  manifest = manifest.set("layers", layer_list)
  let manifest_bytes = image_lib.canonical_json_bytes(manifest)?
  let manifest_hex = write_blob(blobs, manifest_bytes)?
  var layout: Map[Any] = {}
  layout = layout.set("imageLayoutVersion", "1.0.0")
  (out / "oci-layout").write(image_lib.canonical_json_bytes(layout)?)?
  var descriptor: Map[Any] = {}
  descriptor = descriptor.set("mediaType", MANIFEST_TYPE)
  descriptor = descriptor.set("digest", "sha256:" + manifest_hex)
  descriptor = descriptor.set("size", manifest_bytes.len())
  descriptor = descriptor.set("artifactType", ARTIFACT_TYPE)
  var index: Map[Any] = {}
  index = index.set("schemaVersion", 2)
  index = index.set("mediaType", INDEX_TYPE)
  index = index.set("manifests", [descriptor])
  (out / "index.json").write(image_lib.canonical_json_bytes(index)?)?
  Ok(manifest_hex)
}

proc parse_request(arguments: List[Str], default_lock: Path) -> Result[Request, Error] {
  var lock = default_lock
  var cache: Path? = null
  var out: Path? = null
  var help = false
  var index = 0
  while index < arguments.len() {
    let word = arguments[index]
    if word == "-h" or word == "--help" {
      help = true
      index += 1
      continue
    }
    if word == "--lock" or word == "--cache" or word == "--out" {
      if index + 1 >= arguments.len() {
        return Err(UsageInvalid.Invalid(f"argument {word}: expected one argument"))
      }
      let value = arguments[index + 1]
      if word == "--lock" {
        lock = Path(value)
      } else if word == "--cache" {
        cache = Path(value)
      } else {
        out = Path(value)
      }
      index += 2
      continue
    }
    if word.starts_with("--lock=") or word.starts_with("--cache=") or word.starts_with("--out=") {
      let parts = word.split("=", maxsplit: 1)
      if parts[1] == "" {
        return Err(UsageInvalid.Invalid(f"argument {parts[0]}: expected one argument"))
      }
      if parts[0] == "--lock" {
        lock = Path(parts[1])
      } else if parts[0] == "--cache" {
        cache = Path(parts[1])
      } else {
        out = Path(parts[1])
      }
      index += 1
      continue
    }
    return Err(UsageInvalid.Invalid(f"unrecognized arguments: {word}"))
  }
  if help {
    return Ok(Request(help: true, lock:, cache: Path(""), out: Path("")))
  }
  var missing: List[Str] = []
  if cache == null { missing += ["--cache"] }
  if out == null { missing += ["--out"] }
  if missing.len() > 0 {
    return Err(UsageInvalid.Invalid("the following arguments are required: " + missing.join(separator: ", ")))
  }
  let chosen_cache = if let value = cache { value } else { Path("") }
  let chosen_out = if let value = out { value } else { Path("") }
  Ok(Request(help: false, lock:, cache: chosen_cache, out: chosen_out))
}

let script = process.script_path()?.resolve()?
let default_lock = script.parent() / "sources.lock.json"
let request = match parse_request(args, default_lock) {
  Ok(value) => value
  Err(UsageInvalid.Invalid {message}) => {
    eprint $USAGE
    eprint f"mirror.xsh: error: {message}"
    exit 2
  }
  Err(failure) => {
    eprint f"mirror.xsh: {failure.message}"
    exit 1
  }
}
if request.help {
  print $USAGE
  exit 0
}
match stage(request.lock, request.cache, request.out) {
  Ok(manifest) => {
    print f"staged {request.out} manifest sha256:{manifest}"
    exit 0
  }
  Err(failure) => {
    eprint f"{failure.message}"
    exit 1
  }
}
