##! Native tests of the private bitmap allocator, alone and as the allocator of a static libc.
##! Run scripts/lanes/rust-check.sh cargo fetch --locked once in a fresh checkout.

proc checkout(ctx: TestContext) -> Result[Path, Error] {
  Ok(ctx.file.resolve()?.parent().parent().parent())
}

test allocator_crate { |ctx|
  let machine = system.uname()?.machine
  let arch = if machine == "arm64" { "aarch64" } else { machine }
  let target = f"{arch}-unknown-linux-musl"
  cd (checkout(ctx)?) {
    run scripts/lanes/rust-check.sh cargo test --locked --release --target $target --manifest-path crabc-allocator/Cargo.toml -- --test-threads=1
  }
}

test static_libc { |ctx|
  cd (checkout(ctx)?) {
    run scripts/lanes/rust-check.sh python3 -B crabc-allocator/check_static.py
  }
}
