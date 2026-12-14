#!/usr/bin/env python3
"""Contracts for the installed execution-payload evidence."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
EVIDENCE = ROOT / "compat" / "x86_64" / "owned_execution_payload_evidence.py"


def load_evidence():
    spec = __import__("importlib.util").util.spec_from_file_location(
        "owned_execution_payload_evidence", EVIDENCE,
    )
    assert spec is not None and spec.loader is not None
    module = __import__("importlib.util").util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class OwnedExecutionPayloadEvidenceTests(unittest.TestCase):
    def test_execution_payload_seals_manifest_aliases_and_consumers(self) -> None:
        """A copied dynamic root cannot exchange an alias, payload, or consumer."""
        evidence = load_evidence()
        scratch = ROOT / ".work" / "x86_64" / "tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="owned-execution-payload.", dir=scratch) as temporary:
            fixture = Path(temporary)
            product = fixture / "product"
            execution_root = fixture / "execution-root"
            manifest = product / "share" / "crabc" / "manifest.json"
            payload = product / "usr" / "lib" / "libc.so"
            source_consumer = fixture / "consumer"
            copied_consumer = execution_root / "consumer"
            alias = "lib/ld-musl-x86_64.so.1"
            alias_target = "ld-crabc-x86_64.so.1"
            manifest.parent.mkdir(parents=True)
            payload.parent.mkdir(parents=True)
            (product / "lib").mkdir()
            payload.write_bytes(b"source payload\\n")
            manifest.write_text(
                json.dumps({
                    "files": {"usr/lib/libc.so": __import__("hashlib").sha256(payload.read_bytes()).hexdigest()},
                    "symlinks": {alias: alias_target},
                }),
                encoding="utf-8",
            )
            (product / alias).symlink_to(alias_target)
            (execution_root / "share" / "crabc").mkdir(parents=True)
            (execution_root / "usr" / "lib").mkdir(parents=True)
            (execution_root / "lib").mkdir()
            (execution_root / "share" / "crabc" / "manifest.json").write_bytes(manifest.read_bytes())
            (execution_root / "usr" / "lib" / "libc.so").write_bytes(payload.read_bytes())
            (execution_root / alias).symlink_to(alias_target)
            source_consumer.write_bytes(b"consumer\\n")
            copied_consumer.write_bytes(source_consumer.read_bytes())

            with patch.object(
                evidence, "_validate_dynamic_product", return_value=(manifest, {"usr/lib/libc.so": evidence.digest(payload)})
            ):
                record = fixture / "execution-payload.json"
                evidence.record_execution_payload(product, execution_root, source_consumer, copied_consumer, record)
                evidence.audit_execution_payload(product, execution_root, source_consumer, copied_consumer, record)

                copied_consumer.write_bytes(b"tampered consumer\\n")
                with self.assertRaisesRegex(evidence.PayloadEvidenceError, "execution consumer copy identity drifted"):
                    evidence.audit_execution_payload(product, execution_root, source_consumer, copied_consumer, record)
                copied_consumer.write_bytes(source_consumer.read_bytes())

                (execution_root / alias).unlink()
                (execution_root / alias).symlink_to("wrong-loader")
                with self.assertRaisesRegex(evidence.PayloadEvidenceError, "execution alias .* copy target drifted"):
                    evidence.audit_execution_payload(product, execution_root, source_consumer, copied_consumer, record)
                (execution_root / alias).unlink()
                (execution_root / alias).symlink_to(alias_target)

                (execution_root / "usr" / "lib" / "libc.so").write_bytes(b"tampered payload\\n")
                with self.assertRaisesRegex(evidence.PayloadEvidenceError, "execution payload .* copy identity drifted"):
                    evidence.audit_execution_payload(product, execution_root, source_consumer, copied_consumer, record)


if __name__ == "__main__":
    unittest.main()
