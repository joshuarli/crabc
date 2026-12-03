## Summary

- Move both native x86-64 builder images to the pinned fleet Alpine base, owned Rustls Python, and pinned musl-toolchain Rustup/Cargo.
- Keep Alpine Git for the pinned musl HTTPS fallback. Check both remote helpers use libcurl without OpenSSL libraries, then fetch and verify the pinned commit during the allocator image build.
- Install the existing pinned Kache tool in the CRT image and retain Mold in both builders.

## Verification

- The CRT image built on the capped native x86-64 builder. `crt/tests/test_x86_64_static_pie.py` passed three tests and skipped one.
- The allocator image's package, Python, toolchain, Miri, CMake, Git HTTPS, and musl oracle checks passed in BuildKit. A cache-only stage ran `compat/allocator/tests/test_x86_64_cmake_mode_evidence.py`: six tests passed.
- A Rust allocator unit-test compile exceeded the 1 GiB builder limit with `cannot allocate memory`. The initial image export timed out. In the built image on the 4 GiB worker, the native allocator runner subsequently executed the exact alignment and count validation test. One passed, zero failed and 1,635 were filtered out.

