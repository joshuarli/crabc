#!/usr/bin/env python3
import ssl
import sys


version = ssl.OPENSSL_VERSION
if not version.startswith("Rustls "):
    print(f"expected Rustls-backed Python SSL, found {version}", file=sys.stderr)
    raise SystemExit(1)
