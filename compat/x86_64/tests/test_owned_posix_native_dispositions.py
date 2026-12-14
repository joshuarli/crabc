"""Finite selected-profile accounting cannot hide another upstream failure."""
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'compat/x86_64'))
import owned_posix_native_dispositions as dispositions
import owned_posix_native_observations as native


class NativeDispositionTests(unittest.TestCase):
    def setUp(self):
        scratch = ROOT / '.work/x86_64/native-disposition-tests'
        scratch.mkdir(parents=True, exist_ok=True)
        self.root = Path(tempfile.mkdtemp(dir=scratch))
        self.addCleanup(shutil.rmtree, self.root)
        self.leaf = self.root / '.work/leaf'
        self.leaf.mkdir(parents=True)
        for path in dispositions.PROFILE_SOURCES:
            self.put(self.root / path, (ROOT / path).read_bytes())
        self.strptime_reference = (ROOT / 'compat/x86_64/native-strptime-reference/strptime.c').read_bytes()
        self.strptime_source = self.put(self.leaf / 'source-prepared/src/functional/strptime.c',
                                        self.strptime_reference)
        self.mount = '/workspace'
        self.reader = object.__new__(native.Reader)
        self.reader.root, self.reader.leaf, self.reader.mount = self.root, self.leaf, Path(self.mount)

    def put(self, path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value if isinstance(value, bytes) else (json.dumps(value) + '\n').encode())
        return path

    def test_strptime_only_accepts_the_pinned_glibc_block_raw_pair(self):
        source_name = self.reader.recorded(self.strptime_source)
        raw = (
            f'{source_name}:36: "%s": for "683078400" expected 1991-08-25T00:00:00 '
            'but got 1900-01-00T00:00:00\n'
            f'{source_name}:47: "%z": failed to parse "-06"\n'
            'FAIL /functional/strptime [status 1]\n'
        ).encode()
        observed = dispositions.strptime_disposition(
            self.reader, self.strptime_source,
            candidate_status=1, candidate_stdout=raw, candidate_stderr=b'',
            oracle_status=1, oracle_stdout=raw, oracle_stderr=b'')
        self.assertEqual(observed['unit'], 'functional/strptime')
        self.assertEqual(observed['basis'], 'pinned-source-musl-posix')
        self.assertIs(observed['raw_passed'], False)
        for fields in (
            {'candidate_status': 0}, {'oracle_status': 0},
            {'candidate_stdout': b'FAIL /functional/strptime [status 1]\n',
             'oracle_stdout': b'FAIL /functional/strptime [status 1]\n'},
            {'candidate_stdout': raw.replace(b'1900-01-00', b'1900-01-01')},
            {'candidate_stdout': raw + b'extra\n'},
            {'candidate_stderr': b'extra'}, {'oracle_stderr': b'extra'},
            {'oracle_stdout': raw.replace(b'"-06"', b'"-0600"')},
        ):
            arguments = dict(candidate_status=1, candidate_stdout=raw, candidate_stderr=b'',
                             oracle_status=1, oracle_stdout=raw, oracle_stderr=b'')
            arguments.update(fields)
            with self.assertRaises(native.NativeObservationError):
                dispositions.strptime_disposition(self.reader, self.strptime_source, **arguments)
        self.strptime_source.write_bytes(self.strptime_reference + b'/* altered source */\n')
        with self.assertRaises(native.NativeObservationError):
            dispositions.strptime_disposition(
                self.reader, self.strptime_source,
                candidate_status=1, candidate_stdout=raw, candidate_stderr=b'',
                oracle_status=1, oracle_stdout=raw, oracle_stderr=b'')

    def test_only_six_address_taken_atomic_outcomes_have_the_third_boundary(self):
        atomic = {'receipt': {'path': '.work/atomic/atomic-addressable-profile.json', 'sha256': 'c'*64},
                  'selected_dynamic_entries': {mode: {} for mode in dispositions.DYNAMIC_MODES}}
        for symbol, content in dispositions.OS_ATOMIC_SOURCES.items():
            source = self.put(self.leaf / 'source-stage/include/stdatomic' / (symbol + '.c'), content.encode())
            observed = dispositions.os_disposition(self.reader, 'include', 'stdatomic/' + symbol + '.out', source,
                b'good\n', b'undefined\n', {'atomic': atomic})
            self.assertEqual(observed['symbol'], symbol)
            self.assertIs(observed['raw_passed'], False)
            for candidate, oracle in ((b'undefined\n', b'undefined\n'), (b'good\n', b'good\n'),
                                       (b'good\n', b'exit: 0\n'), (b'good\nextra\n', b'undefined\n')):
                with self.assertRaises(native.NativeObservationError):
                    dispositions.os_disposition(self.reader, 'include', 'stdatomic/' + symbol + '.out', source,
                        candidate, oracle, {'atomic': atomic})
        source = self.put(self.leaf / 'source-stage/include/stdatomic/atomic_load.c', b'#include <stdatomic.h>\n')
        with self.assertRaisesRegex(native.NativeObservationError, 'no selected'):
            dispositions.os_disposition(self.reader, 'include', 'stdatomic/atomic_load.out', source,
                b'good\n', b'undefined\n', {'atomic': atomic})
        with self.assertRaisesRegex(native.NativeObservationError, 'complete'):
            dispositions.os_disposition(self.reader, 'include', 'stdatomic/atomic_flag_clear.out',
                self.leaf / 'source-stage/include/stdatomic/atomic_flag_clear.c', b'good\n', b'undefined\n',
                {'atomic': atomic, 'credentials': atomic})
        # Owned credential setters are process-wide as in musl, so OS-test
        # basic setter outcomes must match exactly; none has a disposition.
        source = self.put(self.leaf / 'source-stage/basic/unistd/seteuid.c', b'/* seteuid */\n')
        with self.assertRaisesRegex(native.NativeObservationError, 'no selected'):
            dispositions.os_disposition(self.reader, 'basic', 'unistd/seteuid.out', source,
                b'seteuid: ENOTSUP\n', b'exit: 0\n', {'atomic': atomic})


if __name__ == '__main__':
    unittest.main()
