##! Worker teardown keeps clients live through every destructor pass and dispatch mode.

proc checkout(ctx: TestContext) -> Result[Path, Error] {
  Ok(ctx.file.resolve()?.parent().parent().parent().parent())
}

proc oracle() -> Result[Path, Error] {
  let machine = system.uname()?.machine
  let arch = if machine == "arm64" { "aarch64" } else if machine == "amd64" { "x86_64" } else { machine }
  let compiler = fp"/usr/local/bin/crabc-{arch}-musl-gcc"
  Ok(compiler)
}

proc compile_probe(root: Path, target: Path) -> Result[Path, Error] {
  let cc = oracle()?
  let source = fp"{root}/compat/x86_64/owned_native_worker_lifecycle_probe.c"
  run --timeout=30s $cc -static -fno-pie -no-pie -std=c11 -pthread $source -o $target
  Ok(target)
}

test oracle_transcripts { |ctx|
  let root = checkout(ctx)?
  let scratch = fp"{root}/.work/tmp"
  scratch.mkdir()
  let temp = fs.tempdir_in(scratch)?
  let work = temp.host_path()?
  defer { temp.close() }
  let probe = compile_probe(root, fp"{work}/probe")?
  let common = "loader diagnostic retirement\nattach before user code\nreturn: cleanup 1 destructors 2\npthread_exit: cleanup 1 destructors 2\ncancel: cleanup 1 destructors 2\nfirst TSD allocation: refusal then valid use\nallocation refusal then valid use\nremote ownership: 12 workers\ncreation refusal: EAGAIN then success\n"
  let cases = [
    {scenario: "tsd-four", expected: "TSD four passes: callback key replacement, return and pthread_exit joined clients\n"},
    {scenario: "main", expected: common + "main atexit allocation\nmain fini allocation\n"},
    {scenario: "final", expected: common + "final worker atexit\n"},
    {scenario: "final-exit", expected: common + "final worker atexit\n"},
    {scenario: "deferred", expected: "deferred final worker atexit\n"},
  ]
  let without_core = "ulimit -c 0; exec \"$@\""
  for item in cases {
    let result = run.capture --text --timeout=60s bash -c $without_core bash $probe $item.scenario
    assert result.status.ok, item.scenario
    assert result.stdout == item.expected, item.scenario
    assert result.stderr == "", item.scenario
  }
}

test runner_dispatches_every_case { |ctx|
  let root = checkout(ctx)?
  let scratch = fp"{root}/.work/tmp"
  scratch.mkdir()
  let temp = fs.tempdir_in(scratch)?
  let work = temp.host_path()?
  defer { temp.close() }
  let probe = compile_probe(root, fp"{work}/oracle")?
  let checkout = fp"{work}/checkout"
  let scripts = fp"{checkout}/compat/x86_64"
  let temporary = fp"{checkout}/.work/tmp"
  let controls = fp"{work}/controls"
  scripts.mkdir()
  temporary.mkdir()
  controls.mkdir()
  for name in ["run_owned_native_worker_lifecycle.sh", "owned_native_worker_lifecycle_probe.c", "native_arch.py", "core_image.py"] {
    fp"{root}/compat/x86_64/{name}".copy(to: fp"{scripts}/{name}")
  }
  let driver = "#!/bin/sh\nwhile [ $# -gt 0 ]; do if [ \"$1\" = -o ]; then shift; out=$1; fi; shift; done\ncp \"$FAKE_ORACLE\" \"$out\"\n"
  let chroot = fp"{controls}/chroot"
  chroot.write_atomic("#!/bin/sh\nroot=$1; shift\ncase \"$1\" in /lib/ld-crabc-*.so.1) shift;; esac\nprogram=$1; shift\nexec \"$root$program\" \"$@\"\n")
  chroot.chmod(0o755)
  let static = fp"{checkout}/.work/static"
  let dynamic = fp"{checkout}/.work/dynamic"
  for product in [static, dynamic] {
    fp"{product}/bin".mkdir()
    fp"{product}/share/crabc".mkdir()
  }
  let static_driver = fp"{static}/bin/crabc-cc"
  let dynamic_driver = fp"{dynamic}/bin/crabc-cc-dynamic"
  for executable in [static_driver, dynamic_driver] {
    executable.write_atomic(driver)
    executable.chmod(0o755)
  }
  fp"{static}/share/crabc/manifest.json".write_atomic("{\"allocator_backend\":\"bitmap\"}")
  fp"{dynamic}/share/crabc/libc-shared.provenance.json".write_atomic("{\"allocator_backend\":\"bitmap\"}")
  let search_path = e"PATH"?
  let script = fp"{scripts}/run_owned_native_worker_lifecycle.sh"
  let check = """
set -eu
set -- "$TMPDIR"/owned-native-worker-lifecycle.*
[ "$#" -eq 1 ]
work=$1
for mode in oracle static static-pie kernel-pie direct-pie kernel-non-pie direct-non-pie; do
  for scenario in main final final-exit deferred tsd-four cancel-state; do
    [ "$(cat "$work/$mode-$scenario.status")" = 0 ]
    [ -f "$work/$mode-$scenario.stdout" ]
    [ ! -s "$work/$mode-$scenario.stderr" ]
  done
done
"""
  env ({PATH: f"{controls}:{search_path}", TMPDIR: temporary, FAKE_ORACLE: probe}) {
    run --timeout=120s bash $script --static-sysroot $static $dynamic
    run --timeout=10s bash -c $check
  }?
}
