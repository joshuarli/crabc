# Native Linux/AArch64 development image for crabc.
#
# Build it through scripts/dev.sh so Docker is always asked for linux/arm64.
# The fleet base, owned Python, and Rust toolchain are pinned below because
# Docker cannot consume their shared policy files during FROM resolution. The
# reference musl source remains pinned in compat/upstreams.toml.
FROM oci.17166969.xyz/fleet/alpine@sha256:18e8d8bac0133eb0e38c6c29bf0ec278fab454b3af55de7326ef5b7afbddb793 AS base
FROM oci.17166969.xyz/owned-tools@sha256:be78618c72ffc8bba93ab4cab1ed965372d6a58050f749af1258f486513c2021 AS tools
FROM ghcr.io/joshuarli/musl-toolchain@sha256:f088acc11e8573ebee6a0b15c151c1f172ad5dfe902eea0d821830048035b8dd AS rust-toolchain

FROM base

COPY --from=tools /opt/laputa/cpython/ /usr/
COPY --from=rust-toolchain /root/.cargo/ /opt/cargo/
COPY --from=rust-toolchain /root/.rustup/ /opt/rustup/
COPY docker/assert_graviola_python.py /tmp/assert_graviola_python.py

COPY rust-toolchain.toml /tmp/rust-toolchain.toml
ARG MUSL_VERSION=1.2.6
ARG MUSL_SHA256=d585fd3b613c66151fc3249e8ed44f77020cb5e6c1e635a616d3f9f82460512a
ARG MUSL_REV=9fa28ece75d8a2191de7c5bb53bed224c5947417
ARG MUSL_MIRROR=https://github.com/ifduyue/musl.git
ARG LIBC_TEST_REV=68edb8bd73dab8147ee54c8bec638f4d2b3cff37
ARG OS_TEST_REV=5e9456d510612f83b6ec8b1a0c06d6b1303a2512

ENV RUSTUP_HOME=/opt/rustup \
    CARGO_HOME=/opt/cargo \
    RUSTUP_AUTO_INSTALL=0 \
    PATH=/opt/cargo/bin:/opt/musl-1.2.6/bin:${PATH}

# The image contains only development tooling and pinned reference sources.
# crabc itself is bind-mounted by scripts/dev.sh, keeping image rebuilds
# independent from Rust source changes.
RUN apk add --no-cache \
        bash \
        aws-lc=5.0.0-r3 \
        binutils \
        build-base \
        ca-certificates-bundle \
        clang \
        coreutils \
        curl \
        git \
        lld \
        linux-headers \
        llvm \
        strace \
        tar \
        xz \
    # Alpine packages the bootstrap binary as rustup-init rather than rustup.
    && RUST_TOOLCHAIN="$(sed -n 's/^channel = "\(.*\)"$/\1/p' /tmp/rust-toolchain.toml)" \
    && test -n "${RUST_TOOLCHAIN}" \
    && rustup component add --toolchain "${RUST_TOOLCHAIN}" rust-src llvm-tools clippy \
    && rustup target add --toolchain "${RUST_TOOLCHAIN}" aarch64-unknown-linux-musl \
    && test "$(rustc +"${RUST_TOOLCHAIN}" -vV | sed -n 's/^host: //p')" = aarch64-unknown-linux-musl \
    && cargo +"${RUST_TOOLCHAIN}" --version \
    && rustc +"${RUST_TOOLCHAIN}" --version \
    && python3 -c 'import ssl; assert ssl.OPENSSL_VERSION.startswith("Rustls "), ssl.OPENSSL_VERSION' \
    && for package in openssl openssl-dev libssl3 libcrypto3 python3 rustup; do \
        if apk info -e "$package" >/dev/null 2>&1; then echo "unexpected package: $package" >&2; exit 1; fi; \
    done \
    && if command -v openssl >/dev/null 2>&1; then echo 'unexpected openssl executable' >&2; exit 1; fi

RUN python3 -B /tmp/assert_graviola_python.py

RUN test "$(uname -m)" = "aarch64"

# Alpine's system musl is intentionally not the oracle. Build the pinned
# upstream release under /opt so neither libc nor ld-musl in the container is
# replaced. The official release tarball remains the primary source and is
# SHA-256 verified. If that host is temporarily unavailable, use only the
# documented mirror's immutable v1.2.6 commit; its commit ID names the exact
# upstream release source and is verified after checkout. musl-gcc then lets
# the existing integration tests use that oracle.
RUN set -eu \
    && if curl --fail --location --retry 3 --output /tmp/musl.tar.gz \
            "https://musl.libc.org/releases/musl-${MUSL_VERSION}.tar.gz"; then \
        echo "${MUSL_SHA256}  /tmp/musl.tar.gz" | sha256sum -c - \
        && tar -C /tmp -xzf /tmp/musl.tar.gz; \
    else \
        rm -f /tmp/musl.tar.gz \
        && git clone --depth 1 --branch "v${MUSL_VERSION}" "${MUSL_MIRROR}" \
            "/tmp/musl-${MUSL_VERSION}" \
        && cd "/tmp/musl-${MUSL_VERSION}" \
        && test "$(git rev-parse HEAD)" = "${MUSL_REV}" \
        && rm -rf .git; \
    fi \
    && cd "/tmp/musl-${MUSL_VERSION}" \
    && ./configure \
        --prefix="/opt/musl-${MUSL_VERSION}" \
        --syslibdir="/opt/musl-${MUSL_VERSION}/lib" \
    && make -s -j"$(getconf _NPROCESSORS_ONLN)" \
    && make -s install \
    && sh tools/musl-gcc.specs.sh \
        "/opt/musl-${MUSL_VERSION}/include" \
        "/opt/musl-${MUSL_VERSION}/lib" \
        "/opt/musl-${MUSL_VERSION}/lib/ld-musl-aarch64.so.1" \
        > "/opt/musl-${MUSL_VERSION}/lib/musl-gcc.specs" \
    # Alpine's GCC specs require this compiler-support archive even when musl
    # supplies the runtime. Keeping it with the reference libraries preserves
    # their search priority over Alpine's system libc.
    && cp /usr/lib/libssp_nonshared.a "/opt/musl-${MUSL_VERSION}/lib/" \
    && rm -rf /tmp/musl.tar.gz "/tmp/musl-${MUSL_VERSION}"

COPY docker/musl-gcc /usr/local/bin/musl-gcc
RUN chmod 0755 /usr/local/bin/musl-gcc

# libc-test is available to the harness without requiring a mutable checkout
# on the macOS host. The exact commit is recorded in compat/upstreams.toml.
RUN git clone https://github.com/laputa-systems/libc-test.git /opt/libc-test \
    && cd /opt/libc-test \
    && git checkout --detach "${LIBC_TEST_REV}" \
    && test "$(git rev-parse HEAD)" = "${LIBC_TEST_REV}" \
    && rm -rf .git

# os-test is an independent, pinned POSIX-oriented oracle.  It remains
# outside the workspace so the Python runner can copy it into isolated
# temporary directories without mutating source or relying on host files.
RUN git clone https://gitlab.com/sortix/os-test.git /opt/os-test \
    && cd /opt/os-test \
    && git checkout --detach "${OS_TEST_REV}" \
    && test "$(git rev-parse HEAD)" = "${OS_TEST_REV}" \
    && printf '%s\n' "${OS_TEST_REV}" > .crabc-revision \
    && rm -rf .git

WORKDIR /workspace
CMD ["bash"]
