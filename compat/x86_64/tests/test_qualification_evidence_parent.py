"""Candidate evidence is retained independently of disposable scratch."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import qualification_evidence_parent as retained


class EvidenceParentTests(unittest.TestCase):
    def test_candidate_evidence_survives_empty_scratch_and_rejects_escape(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            scratch = root / '.work/x86_64/tmp'
            evidence = root / '.work/x86_64/candidate/steps/atomic-profile/evidence'
            scratch.mkdir(parents=True)
            evidence.mkdir(parents=True)
            with patch.dict(os.environ, {'CRABC_QUALIFICATION_EVIDENCE_PARENT': str(evidence)}):
                selected = retained.evidence_parent(root, str(scratch))
                artifact = selected / 'profile-request.json'
                artifact.write_text('retained')
                (scratch / 'disposable').write_text('scratch')
                (scratch / 'disposable').unlink()
                self.assertEqual(artifact.read_text(), 'retained')
            for value in (str(root), str(root / '.work/../outside'), 'relative'):
                with self.subTest(value=value), patch.dict(os.environ, {'CRABC_QUALIFICATION_EVIDENCE_PARENT': value}):
                    with self.assertRaises((ValueError, OSError)):
                        retained.evidence_parent(root, str(scratch))
            alias = root / '.work/alias'
            alias.symlink_to(evidence, target_is_directory=True)
            with patch.dict(os.environ, {'CRABC_QUALIFICATION_EVIDENCE_PARENT': str(alias)}):
                with self.assertRaises(ValueError):
                    retained.evidence_parent(root, str(scratch))
            with patch.dict(os.environ, {}, clear=True):
                self.assertEqual(retained.evidence_parent(root, str(scratch)), scratch)


if __name__ == '__main__':
    unittest.main()
