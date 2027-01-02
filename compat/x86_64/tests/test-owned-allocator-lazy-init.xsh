##! Preserve the first-use, exhaustion, and recovery observations.

test oracle_first_use_and_recovery { |ctx|
  let root = ctx.file.resolve()?.parent().parent().parent().parent()
  let scratch = fp"{root}/.work/tmp"
  scratch.mkdir()
  let temp = fs.tempdir_in(scratch)?
  let work = temp.host_path()?
  defer { temp.close() }
  let machine = system.uname()?.machine
  let arch = if machine == "arm64" { "aarch64" } else if machine == "amd64" { "x86_64" } else { machine }
  let cc = fp"/usr/local/bin/crabc-{arch}-musl-gcc"
  let source = fp"{root}/compat/x86_64/owned_allocator_lazy_init_probe.c"
  let probe = fp"{work}/probe"
  run --timeout=30s $cc -std=c11 -static -fno-pie -no-pie -fno-builtin -DCRABC_ALLOCATOR_NO_LIFECYCLE_AUDIT $source -o $probe
  for mode in ["no-allocation", "malloc", "calloc", "realloc", "aligned_alloc", "posix_memalign", "memalign", "valloc", "reallocarray", "strdup", "strndup", "race", "address-space-exhausted", "address-space-released"] {
    let result = run.capture --text --timeout=30s $probe $mode
    assert result.status.ok, mode
    assert result.stdout == "", mode
    assert result.stderr == "", mode
  }
}
