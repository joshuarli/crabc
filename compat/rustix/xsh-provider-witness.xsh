# Same workload for raw Rustix + musl, libc Rustix + musl, and libc Rustix + Crabc.
# The caller supplies the pinned executable and a bounded run; the fixture does not select a provider.
assert time.now() > 0
let monotonic = time.monotonic()?
let boot = time.boottime()?
assert time.clock_resolution()? > 0

tempdir root {
  let file = fp"{root}/handoff"
  file.write_atomic(b"ab\0cd")
  let fd = unix.open_fd(file)?
  defer unix.close_fd(fd)
  assert unix.poll_fd(fd, ["readable"], timeout_ms: 0)? == ["readable"]
  assert unix.read_fd(fd, 1)? == b"a"
  let child = run.capture --bytes --accept=[7] sh -c "cat; exit 7" <& $fd
  assert child.status.exit_code()? == 7
  assert child.stdout == b"b\0cd"
  assert unix.read_fd(fd, 8)? == b""
}
time.sleep(2ms)
assert time.monotonic()? > monotonic
assert time.boottime()? > boot
print "clock and descriptor handoff ok"
