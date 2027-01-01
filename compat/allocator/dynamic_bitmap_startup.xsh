enum AllocatorBackend: Str {
  AcceptedC = "accepted-c", NativeShadow = "native-shadow", PinnedC = "pinned-c-evidence",
  Native = "native", Bitmap = "bitmap",
}
enum BuildMode { Pie, NonPie }
enum LoaderEntry { Kernel, Direct }

type ProductState = {allocator_backend: AllocatorBackend, allocator_lifecycle_test_audit: Bool}
type Manifest = {files: Map[Str]}

pure mode_name(mode: BuildMode) -> Str {
  match mode {
    Pie => "pie"
    NonPie => "non-pie"
  }
}

pure entry_name(entry: LoaderEntry) -> Str {
  match entry {
    Kernel => "kernel"
    Direct => "direct"
  }
}

cli main(product_path: Path) {
  let checkout = p".".resolve()?
  let product = product_path.resolve()?
  let _ = product.strip_prefix(fp"{checkout}/.work")?
  let manifest = json.read(fp"{product}/share/crabc/manifest.json")?.require(Manifest)?
  for name in ["share/crabc/dynamic-product-state.json", "bin/crabc-cc-dynamic",
               "lib/ld-crabc-x86_64.so.1", "usr/lib/libc.so", "usr/lib/Scrt1.o",
               "usr/lib/crt1.o", "usr/lib/crabc-dynamic-attach.o"] {
    guard name in manifest.files else { fail f"product receipt lacks {name}" }
  }
  for {key: name, value: expected} in manifest.files {
    let payload = fp"{product}/{name}".resolve()?
    let _ = payload.strip_prefix(product)?
    let actual = (hash.sha256(payload)?).hex()
    guard actual == expected else { fail f"product receipt mismatch: {name}" }
  }
  let state = json.read(fp"{product}/share/crabc/dynamic-product-state.json")?.require(ProductState)?
  guard state.allocator_backend == .Bitmap and !state.allocator_lifecycle_test_audit else {
    fail "product must select bitmap without lifecycle audit"
  }
  let scratch = fp"{checkout}/.work/x86_64/tmp"
  scratch.mkdir()
  let temporary = fs.tempdir_in(scratch)?
  let root = temporary.host_path()?
  defer { root.remove(); temporary.close() }
  fp"{root}/lib".mkdir()
  fp"{root}/usr/lib".mkdir()
  fp"{root}/fixtures".mkdir()
  let loader = "ld-crabc-x86_64.so.1"
  fp"{product}/lib/{loader}".copy(to: fp"{root}/lib/{loader}")
  fp"{root}/lib/{loader}".chmod(0o755)
  fp"{product}/usr/lib/libc.so".copy(to: fp"{root}/usr/lib/libc.so")
  let compiler = fp"{product}/bin/crabc-cc-dynamic"
  let fixture = fp"{checkout}/compat/allocator/dynamic_bitmap_startup.c"
  let modes: List[BuildMode] = [.Pie, .NonPie]
  let entries: List[LoaderEntry] = [.Kernel, .Direct]
  for mode in modes {
    let name = mode_name(mode)
    let executable = fp"{root}/fixtures/{name}"
    run --timeout=60s $compiler f"--dynamic-{name}" $fixture -o $executable
    for entry in entries {
      let target = f"/fixtures/{name}"
      let command = match entry {
        Kernel => [target]
        Direct => [f"/lib/{loader}", target]
      }
      let result = run.capture --text --timeout=20s chroot $root @command
      guard result.status.ok and result.stdout == "CM" and result.stderr == "" else {
        let status = result.status.exit_code()?
        fail f"{name} {entry_name(entry)}: status={status}, stdout={result.stdout}, stderr={result.stderr}"
      }
      print f"{name} {entry_name(entry)}: CM, status 0"
    }
  }
}
