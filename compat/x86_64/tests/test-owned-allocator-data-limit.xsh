##! The AArch64 address-placement proof must not silently run with x86 ranges.

test rejects_unqualified_aarch64 { |ctx|
  let root = ctx.file.resolve()?.parent().parent().parent().parent()
  let scratch = fp"{root}/.work/tmp"
  scratch.mkdir()
  let temp = fs.tempdir_in(scratch)?
  let work = temp.host_path()?
  defer { temp.close() }
  let fake_uname = fp"{work}/uname"
  fake_uname.write_atomic("#!/bin/sh\ncase \"$1\" in -m) echo aarch64;; -s) echo Linux;; *) exit 1;; esac\n")
  fake_uname.chmod(0o755)
  let search_path = e"PATH"?
  let script = fp"{root}/compat/x86_64/run_owned_allocator_data_limit.sh"
  let result = env ({PATH: f"{work}:{search_path}"}) {
    run.capture --text --accept=[1] bash $script
  }?
  assert !result.status.ok
  assert "AArch64 qualification pending: address-placement witness requires validated native sanitizer ranges" in result.stderr
}
