#!/usr/bin/env python3
"""Raw errno and lifecycle observations for the resolver cancellation fixture."""
from __future__ import annotations

import errno
import inspect
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'compat/x86_64'))
import owned_resolver_cancellation as cancellation  # noqa: E402
import owned_resolver_cancellation_receipt as receipt  # noqa: E402


BASE_OBSERVATION = {
    'canceled': 0,
    'returned': 1,
    'cleanup': 0,
    'cleanup_fds': 0,
    'leaked': 0,
    'state': 1,
    'transmitted': 0,
    'success': 0,
}


class ResolverCancellationObservationContractTests(unittest.TestCase):
    def compare(self, *, api: str = 'modern-dual', scenario: str = 'masked-dual-mixed-tcp',
                oracle_errno: int = 125, owned_errno: int = 11,
                current: dict[str, int] | None = None, stderr: bytes = b'') -> str | None:
        expected = {**BASE_OBSERVATION, 'errno': oracle_errno}
        current = {**BASE_OBSERVATION, 'errno': owned_errno} if current is None else current
        return cancellation.compare_observation(api, scenario, expected, b'', current, stderr)

    def test_only_the_named_dual_cell_allows_the_source_later_errno(self) -> None:
        self.assertIn(cancellation.POST_TCP_LATER_EAGAIN_CASE, cancellation.CASES)
        self.assertNotIn(cancellation.POST_TCP_LATER_EAGAIN_CASE[1], cancellation.SCENARIOS)
        self.assertEqual(self.compare(), 'source-later-syscall')
        self.assertEqual(self.compare(oracle_errno=11, owned_errno=125),
                         'source-later-syscall')

    def test_named_dual_cell_rejects_every_unlisted_errno(self) -> None:
        with self.assertRaisesRegex(RuntimeError, 'outside source contract'):
            self.compare(owned_errno=errno.EINTR)
        with self.assertRaisesRegex(RuntimeError, 'oracle errno is outside source contract'):
            self.compare(oracle_errno=errno.EINTR, owned_errno=errno.EINTR)

    def test_named_dual_cell_keeps_every_lifecycle_observation_exact(self) -> None:
        for key in BASE_OBSERVATION:
            with self.subTest(key=key):
                changed = {**BASE_OBSERVATION, 'errno': 11}
                changed[key] += 1
                with self.assertRaisesRegex(RuntimeError, 'observation differs'):
                    self.compare(current=changed)

    def test_other_cells_still_require_an_exact_errno(self) -> None:
        with self.assertRaisesRegex(RuntimeError, 'observation differs'):
            self.compare(api='modern', scenario='masked-dual-mixed-tcp')
        with self.assertRaisesRegex(RuntimeError, 'observation differs'):
            self.compare(scenario='masked-tcp')

    def test_dedicated_post_tcp_case_requires_eagain_exactly(self) -> None:
        with self.assertRaisesRegex(RuntimeError, 'observation differs'):
            self.compare(scenario=cancellation.POST_TCP_LATER_EAGAIN_CASE[1],
                         oracle_errno=11, owned_errno=125)

    def test_stderr_cannot_drift_with_the_admitted_errno(self) -> None:
        with self.assertRaisesRegex(RuntimeError, 'stderr differs'):
            self.compare(stderr=b'unexpected diagnostic\n')

    def test_dynamic_execution_labels_match_the_public_receipt_matrix(self) -> None:
        """The producer's retained raw names must be replayable by its reader."""

        producer = inspect.getsource(cancellation.run)
        self.assertIn("execute('dynamic-'+mode+'-kernel'", producer)
        self.assertIn("execute('dynamic-'+mode+'-direct'", producer)
        self.assertEqual(receipt.ENTRY_MODES[2:], (
            'dynamic-pie-kernel', 'dynamic-pie-direct',
            'dynamic-non-pie-kernel', 'dynamic-non-pie-direct',
        ))


if __name__ == '__main__':
    unittest.main()
