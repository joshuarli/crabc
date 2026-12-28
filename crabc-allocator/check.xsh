##! Native tests of the private bitmap allocator, alone and as the allocator of a static libc.
##! Run scripts/lanes/rust-check.sh cargo fetch --locked once in a fresh checkout.

cli main() {
  let root = process.script_path()?.resolve()?.parent().parent()
  let machine = system.uname()?.machine
  let arch = if machine == "arm64" { "aarch64" } else { machine }
  let target = f"{arch}-unknown-linux-musl"
  cd (root) {
    run scripts/lanes/rust-check.sh cargo test --locked --release --target $target --manifest-path crabc-allocator/Cargo.toml -- --test-threads=1
    run scripts/lanes/rust-check.sh python3 -B crabc-allocator/check_static.py
  }
}
