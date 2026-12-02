#!/usr/bin/env python3
import re
import ssl
import sys


def main() -> int:
    version = ssl.OPENSSL_VERSION
    semver = r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?"
    if not re.fullmatch(rf"Rustls {semver} — rustls-graviola {semver}", version):
        print(f"expected Python Rustls with rustls-graviola, found {version}", file=sys.stderr)
        return 1
    if ssl.create_default_context().verify_mode != ssl.CERT_REQUIRED:
        print("Python TLS client context does not require certificate verification", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
