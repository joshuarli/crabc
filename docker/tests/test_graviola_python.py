import contextlib
import importlib.util
import io
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


path = Path(__file__).resolve().parents[1] / "assert_graviola_python.py"
spec = importlib.util.spec_from_file_location("assert_graviola_python", path)
assert spec is not None and spec.loader is not None
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class GraviolaIdentityTests(unittest.TestCase):
    def test_accepts_graviola_identity(self) -> None:
        with patch.object(check.ssl, "OPENSSL_VERSION", "Rustls 0.23.46 — rustls-graviola 0.4.0"):
            self.assertEqual(check.main(), 0)

    def test_rejects_other_or_incomplete_providers(self) -> None:
        for version in (
            "Rustls 0.23.46",
            "Rustls 0.23.46 — aws-lc-rs 1.0.0",
            "Rustls 0.23.46 — ring 0.17.0",
            "Rustls 0.23.46 — rustls-graviola",
            "OpenSSL 3.5.0",
        ):
            with self.subTest(version=version), patch.object(check.ssl, "OPENSSL_VERSION", version):
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(check.main(), 1)

    def test_rejects_insecure_default_context(self) -> None:
        with patch.object(check.ssl, "OPENSSL_VERSION", "Rustls 0.23.46 — rustls-graviola 0.4.0"):
            with patch.object(check.ssl, "create_default_context", return_value=SimpleNamespace(verify_mode=check.ssl.CERT_NONE)):
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(check.main(), 1)
