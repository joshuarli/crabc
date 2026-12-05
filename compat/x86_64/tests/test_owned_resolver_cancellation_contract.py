#!/usr/bin/env python3
"""Raw errno, lifecycle, and reply order for the resolver cancellation fixture."""
from __future__ import annotations

import errno
import inspect
import os
import re
import signal
import subprocess
import tempfile
from pathlib import Path
import sys
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]
PROBE = ROOT / 'compat/x86_64/owned_resolver_cancellation_probe.c'
sys.path.insert(0, str(ROOT / 'compat/x86_64'))
import owned_resolver_cancellation as cancellation  # noqa: E402
import owned_resolver_cancellation_receipt as receipt  # noqa: E402
from owned_resolver_cancellation_root import execute_in_root  # noqa: E402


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


class ResolverCancellationExecutionEnvironmentTests(unittest.TestCase):
    def test_root_execution_matches_the_proc_witness_process_state(self) -> None:
        argv = ['/bin/sh', '-c', 'grep -E "^Sig(Ign|Blk|Cgt):" /proc/self/status; readlink /proc/self/fd/$CRABC_TEST_PROC_FD; exit 7']
        witness = subprocess.run([sys.executable, '-B', str(ROOT / 'compat/x86_64/run_pthread_wait_witness.py'), '/', *argv],
                                 capture_output=True, timeout=10)
        direct = execute_in_root(Path('/'), argv, timeout=10)
        self.assertEqual((witness.returncode, witness.stderr), (7, b''))
        self.assertIn(b'/proc\n', witness.stdout)
        self.assertEqual((direct.returncode, direct.stdout, direct.stderr),
                         (witness.returncode, witness.stdout, witness.stderr))
        ignored = int(re.search(rb'^SigIgn:\t([0-9a-f]+)$', direct.stdout, re.MULTILINE).group(1), 16)
        self.assertEqual(ignored & (1 << (signal.SIGPIPE - 1) | 1 << (signal.SIGXFSZ - 1)),
                         1 << (signal.SIGPIPE - 1) | 1 << (signal.SIGXFSZ - 1))

    def test_missing_chroot_is_a_raw_failure_record(self) -> None:
        with mock.patch('owned_resolver_cancellation_root.shutil.which', return_value=None):
            result = execute_in_root(Path('/'), ['/bin/true'], timeout=10)
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (1, b'', b'chroot is unavailable for DNS cancellation execution\n'))


class ResolverCancellationTimeoutStateTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = ROOT / '.work'
        scratch.mkdir(parents=True, exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(self.temporary.cleanup)
        self.work = Path(self.temporary.name)

    def test_timeout_records_every_blocked_thread_of_the_tree_before_the_kill(self) -> None:
        child = ("import ctypes,sys,time;ctypes.CDLL(None).prctl(15,b'crabc-grandkid');"
                 "sys.stdout.write('ready\\n');sys.stdout.flush();time.sleep(60)")
        parent = ("import ctypes,subprocess,sys,threading,time;ctypes.CDLL(None).prctl(15,b'crabc-parent');"
                  f"subprocess.Popen([sys.executable,'-c',{child!r}]);"
                  "lock=threading.Lock();lock.acquire();"
                  "threading.Thread(target=lambda:(ctypes.CDLL(None).prctl(15,b'crabc-locked'),lock.acquire())).start();"
                  "sys.stderr.write('partial\\n');sys.stderr.flush();time.sleep(60)")
        outcomes: list[dict[str, object]] = []
        with mock.patch.object(cancellation, 'CASE_TIMEOUT_SECONDS', 2):
            with self.assertRaises(RuntimeError) as raised:
                cancellation.execute_case(Path('/'), self.work, outcomes, 'oracle', 'query', 'udp',
                                          [sys.executable, '-c', parent])
        state = self.work / 'oracle-query-udp.timeout-state.txt'
        text = state.read_text()
        grandchildren = [int(pid) for pid in re.findall(r'^process (\d+)$', text, re.MULTILINE)[1:]]
        for pid in grandchildren:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        self.assertEqual(str(raised.exception),
                         f'oracle-query-udp exited 124: partial\n\ntimed-out process state: {state}')
        self.assertEqual(outcomes, [{'entry': 'oracle', 'api': 'query', 'scenario': 'udp', 'exit_status': 124}])
        self.assertEqual((self.work / 'oracle-query-udp.stderr').read_bytes(), b'partial\n')
        self.assertEqual(len(grandchildren), 1)
        elapsed = float(re.search(r'^elapsed_monotonic_seconds: ([0-9.]+)$', text, re.MULTILINE).group(1))
        self.assertGreaterEqual(elapsed, 2)
        self.assertRegex(text, r'(?m)^loadavg: \d')
        for comm in ('crabc-parent', 'crabc-locked', 'crabc-grandkid'):
            with self.subTest(comm=comm):
                thread = re.search(r'(?ms)^  thread \d+\n    comm: ' + comm + r'\n(.*?)(?=^  thread |^process |\Z)', text)
                self.assertIsNotNone(thread, text)
                self.assertRegex(thread.group(1), r'(?m)^    status\.State:\tS \(sleeping\)$')
                self.assertRegex(thread.group(1), r'(?m)^    status\.voluntary_ctxt_switches:\t\d+$')
                self.assertRegex(thread.group(1), r'(?m)^    stat: state=S utime=\d+ stime=\d+$')
                for name in ('syscall', 'wchan', 'schedstat'):
                    self.assertRegex(thread.group(1), r'(?m)^    ' + name + r': \S')
        self.assertRegex(text, r'(?m)^  cmdline: \S*python\S* -c import ctypes,subprocess')

    def test_unreadable_or_vanished_proc_entries_are_recorded_not_raised(self) -> None:
        exited = subprocess.Popen(['/bin/true'])
        exited.wait()
        vanished = self.work / 'vanished.txt'
        cancellation.record_process_tree(exited.pid, vanished, 0.5)
        self.assertRegex(vanished.read_text(), r'(?m)^  task: error: FileNotFoundError: ')
        real_open = open

        def deny(path, *arguments, **options):
            if str(path).endswith(('/syscall', '/wchan')):
                raise PermissionError(13, 'Permission denied', str(path))
            return real_open(path, *arguments, **options)

        denied = self.work / 'denied.txt'
        with mock.patch('builtins.open', deny):
            cancellation.record_process_tree(os.getpid(), denied, 0.5)
        self.assertRegex(denied.read_text(), r'(?m)^    syscall: error: PermissionError: ')
        self.assertRegex(denied.read_text(), r'(?m)^    wchan: error: PermissionError: ')
        cancellation.record_process_tree(os.getpid(), self.work / 'missing' / 'state.txt', 0.5)
        self.assertFalse((self.work / 'missing').exists())

    def test_completed_cases_write_no_timeout_state(self) -> None:
        outcomes: list[dict[str, object]] = []
        result = cancellation.execute_case(Path('/'), self.work, outcomes, 'oracle', 'query', 'udp',
                                           ['/bin/sh', '-c', 'echo observed; echo noted >&2'])
        self.assertEqual(result, (b'observed\n', b'noted\n'))
        with self.assertRaises(RuntimeError) as raised:
            cancellation.execute_case(Path('/'), self.work, outcomes, 'oracle', 'send', 'udp',
                                      ['/bin/sh', '-c', 'echo failed >&2; exit 3'])
        self.assertEqual(str(raised.exception), 'oracle-send-udp exited 3: failed\n')
        self.assertEqual(sorted(path.name for path in self.work.iterdir()), [
            'execution-status.json', 'oracle-query-udp.stderr', 'oracle-query-udp.stdout',
            'oracle-send-udp.stderr', 'oracle-send-udp.stdout'])
        self.assertEqual([row['exit_status'] for row in outcomes], [0, 3])


@unittest.skipUnless(Path('/usr/local/bin/crabc-x86_64-musl-gcc').is_file(),
                     'requires the pinned native musl oracle image')
class ResolverCancellationReplyOrderTests(unittest.TestCase):
    def test_original_masked_dual_cells_send_the_paired_udp_reply_before_tcp_accept(self) -> None:
        cancellation.fixture_module().require_native_loopback_container()
        scratch = ROOT / '.work'
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary:
            work = Path(temporary)
            wrapper = work / 'server-order.c'
            wrapper.write_text(r'''#define _GNU_SOURCE
#include <stdio.h>
#include <sys/socket.h>
ssize_t __real_sendto(int,const void *,size_t,int,const struct sockaddr *,socklen_t);
int __real_accept(int,struct sockaddr *,socklen_t *);
ssize_t __wrap_sendto(int fd,const void *data,size_t n,int flags,const struct sockaddr *peer,socklen_t size) {
    const unsigned char *packet=data;
    ssize_t result=__real_sendto(fd,data,n,flags,peer,size);
    if(result==(ssize_t)n && n>=12 && (packet[2]&0x80))
        dprintf(2,"udp-%s\n",(packet[2]&2)?"truncated":"answer");
    return result;
}
int __wrap_accept(int fd,struct sockaddr *peer,socklen_t *size) {
    dprintf(2,"tcp-accept\n");
    return __real_accept(fd,peer,size);
}
''', encoding='ascii')
            execution = work / 'execution-root'
            (execution / 'etc').mkdir(parents=True)
            command = ['/usr/local/bin/crabc-x86_64-musl-gcc', '-std=c11', '-fno-builtin', '-static',
                       '-fno-pie', '-no-pie', '-pthread', str(PROBE), str(wrapper),
                       '-Wl,--wrap=sendto,--wrap=accept', '-o', str(execution / 'oracle')]
            built = subprocess.run(command, capture_output=True, timeout=30)
            self.assertEqual(built.returncode, 0, built.stderr.decode(errors='replace'))
            for scenario in ('masked-dual-mixed-tcp', 'masked-udp-to-tcp',
                             cancellation.POST_TCP_LATER_EAGAIN_CASE[1]):
                with self.subTest(scenario=scenario):
                    result = execute_in_root(execution, ['/oracle', scenario, 'modern-dual'], timeout=10)
                    self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
                    dedicated = scenario == cancellation.POST_TCP_LATER_EAGAIN_CASE[1]
                    expected_order = ['udp-truncated', 'tcp-accept'] if dedicated else [
                        'udp-truncated', 'udp-answer', 'tcp-accept',
                    ]
                    self.assertEqual(result.stderr.decode('ascii').splitlines(), expected_order)
                    expected = {**BASE_OBSERVATION,
                                'errno': errno.EAGAIN if dedicated else errno.ECANCELED}
                    cancellation.compare_observation('modern-dual', scenario, expected, b'',
                                                     cancellation.observation(result.stdout), b'')


if __name__ == '__main__':
    unittest.main()
