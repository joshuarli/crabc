"""Raw-file regressions for finite POSIX family observations."""
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import owned_posix_family_observations as observations


class ObservationsTests(unittest.TestCase):
    def test_layout_roster_matches_executable_family_workload_names(self):
        import owned_posix_family_workloads as workloads
        self.assertEqual(set(observations.LAYOUTS), {item.id for item in workloads.WORKLOADS})

    def setUp(self):
        scratch = HERE.parents[1] / '.work/x86_64/observation-tests'
        scratch.mkdir(parents=True, exist_ok=True)
        self.leaf = Path(tempfile.mkdtemp(dir=scratch))
        self.addCleanup(shutil.rmtree, self.leaf)

    def fixture(self, case, static=True):
        layout = observations.LAYOUTS[case]
        for scenario in layout.scenarios:
            for mode in ('oracle', *(observations.MODES if static else observations.MODES[2:])):
                stem = observations._stem(case, layout, mode, scenario, oracle=mode == 'oracle')
                for suffix, raw in (('.stdout', b'behavior\n'), (layout.stderr_suffix, b''),
                                    (layout.status_suffix, b'0\n')):
                    (self.leaf / (stem + suffix)).write_bytes(raw)

    def test_exact_raw_observations_have_relative_artifact_identities(self):
        self.fixture('spawn')
        result = observations.collect('spawn', self.leaf, static_required=True)
        self.assertEqual(set(result['scenarios']['normal']['candidates']), set(observations.MODES))
        self.assertEqual(result['scenarios']['normal']['oracle']['stdout']['path'], 'oracle.stdout')

    def test_legacy_filesystem_accepts_all_executed_scenarios(self):
        self.fixture('legacy-filesystem')
        layout = observations.LAYOUTS['legacy-filesystem']
        for scenario in ('traversal-descriptor', 'namespace-boundaries'):
            for mode in ('oracle', *observations.MODES):
                stem = observations._stem('legacy-filesystem', layout, mode, scenario,
                                          oracle=mode == 'oracle')
                for suffix, raw in (('.stdout', b'behavior\n'), ('.stderr', b''),
                                    ('.status', b'0\n')):
                    (self.leaf / (stem + suffix)).write_bytes(raw)
        result = observations.collect('legacy-filesystem', self.leaf, static_required=True)
        self.assertIn('traversal-descriptor', result['scenarios'])
        self.assertIn('namespace-boundaries', result['scenarios'])
        (self.leaf / 'oracle-namespace-boundaries.stdout').unlink()
        with self.assertRaises(observations.ObservationError):
            observations.collect('legacy-filesystem', self.leaf, static_required=True)

    def test_missing_status_or_empty_stderr_is_not_inferred_from_success(self):
        for suffix in ('.status', '.stderr'):
            with self.subTest(suffix=suffix):
                self.fixture('spawn')
                (self.leaf / ('pie-kernel' + suffix)).unlink()
                with self.assertRaises(observations.ObservationError):
                    observations.collect('spawn', self.leaf, static_required=True)

    def test_syslog_transport_boundary_and_connection_require_all_raw_cells(self):
        scenarios = ('normal', 'transport', 'boundary', 'connection',
                     'worker', 'fork', 'cancellation')
        for static in (True, False):
            with self.subTest(static=static):
                leaf = self.leaf / str(static)
                leaf.mkdir()
                prefixes = ['oracle-kernel', 'dynamic-pie-kernel', 'dynamic-pie-direct',
                            'dynamic-non-pie-kernel', 'dynamic-non-pie-direct']
                if static:
                    prefixes += ['static-static-kernel', 'static-static-pie-kernel']
                for scenario in scenarios:
                    for prefix in prefixes:
                        for suffix, raw in (('.stdout', scenario.encode() + b'\n'),
                                            ('.stderr', b''), ('.status', b'0\n')):
                            (leaf / (prefix + '-' + scenario + suffix)).write_bytes(raw)
                result = observations.collect('syslog', leaf, static_required=static)
                self.assertEqual(tuple(result['scenarios']), scenarios)
                for scenario in ('transport', 'boundary', 'connection'):
                    stream = leaf / ('dynamic-pie-direct-' + scenario + '.stdout')
                    original = stream.read_bytes()
                    stream.write_bytes(b'changed\n')
                    with self.assertRaisesRegex(observations.ObservationError, 'raw observation differs'):
                        observations.collect('syslog', leaf, static_required=static)
                    stream.write_bytes(original)
                    status = leaf / ('oracle-kernel-' + scenario + '.status')
                    status.unlink()
                    with self.assertRaises(observations.ObservationError):
                        observations.collect('syslog', leaf, static_required=static)
                    status.write_bytes(b'0\n')

    def test_changed_stream_bytes_are_not_stripped(self):
        self.fixture('spawn')
        (self.leaf / 'pie-kernel.stdout').write_bytes(b'behavior\n\n')
        with self.assertRaisesRegex(observations.ObservationError, 'raw observation differs'):
            observations.collect('spawn', self.leaf, static_required=True)

    def test_complete_credentials_environment_and_signal_scenarios_bind_every_cell(self):
        cases = {
            'credentials-profile': ('direct', 'aliases', 'transitions', 'threads', 'divergence', 'fork'),
            'environment-lifecycle': ('normal', 'allocation-failure', 'putenv-inheritance', 'mutation-lifetime'),
            'signal-full': ('sets', 'initial-handler-mask', 'threaded-handler-mask', 'actions-masks',
                            'queue-delivery', 'suspend-delivery', 'sigpause-cancellation',
                            'sigsuspend-cancellation', 'interrupt-bookkeeping', 'alternate-stack',
                            'alternate-minimum', 'signalfd', 'waits', 'ordinary-lifecycle'),
            'signal-helpers': ('actions', 'fork-action-mask', 'interrupt', 'failed-interrupt',
                               'restart', 'partial-action', 'pause-query-failure', 'pause-threaded',
                               'cancellation', 'reporting', 'partial-reporting'),
        }
        for case, scenarios in cases.items():
            for static in (True, False):
                with self.subTest(case=case, static=static):
                    leaf = self.leaf / (case + str(static))
                    leaf.mkdir()
                    layout = observations.LAYOUTS[case]
                    modes = observations.MODES if static else observations.MODES[2:]
                    status_bytes = (b'{"returncode": 0, "timed_out": false}\n'
                                    if case == 'signal-full' else b'0\n')
                    for scenario in scenarios:
                        for mode in ('oracle', *modes):
                            stem = observations._stem(case, layout, mode, scenario, oracle=mode == 'oracle')
                            for suffix, raw in (('.stdout', scenario.encode() + b'\n'),
                                                (layout.stderr_suffix, b''), (layout.status_suffix, status_bytes)):
                                (leaf / (stem + suffix)).write_bytes(raw)
                    with patch.object(observations, '_credentials_helper'):
                        result = observations.collect(case, leaf, static_required=static)
                        self.assertEqual(tuple(result['scenarios']), scenarios)
                        for scenario in scenarios:
                            stem = observations._stem(case, layout, 'pie-direct', scenario)
                            stream = leaf / (stem + '.stdout')
                            original = stream.read_bytes()
                            stream.write_bytes(b'changed\n')
                            with self.assertRaisesRegex(observations.ObservationError, 'raw observation differs'):
                                observations.collect(case, leaf, static_required=static)
                            stream.write_bytes(original)
                            status = leaf / (stem + layout.status_suffix)
                            status.unlink()
                            with self.assertRaises(observations.ObservationError):
                                observations.collect(case, leaf, static_required=static)
                            status.write_bytes(status_bytes)

    def test_omitted_required_scenario_is_rejected(self):
        self.fixture('signal-helpers')
        for path in self.leaf.glob('*-partial-reporting.*'):
            path.unlink()
        with self.assertRaises(observations.ObservationError):
            observations.collect('signal-helpers', self.leaf, static_required=True)

    def test_extra_or_wrong_mode_is_rejected(self):
        self.fixture('spawn', static=False)
        (self.leaf / 'static.stdout').write_bytes(b'behavior\n')
        with self.assertRaisesRegex(observations.ObservationError, 'roster differs'):
            observations.collect('spawn', self.leaf, static_required=False)

    def test_nonzero_supervisor_status_is_rejected_even_when_every_stream_matches(self):
        self.fixture('spawn')
        for path in self.leaf.glob('*.status'):
            path.write_bytes(b'1\n')
        with self.assertRaisesRegex(observations.ObservationError, 'unsuccessful'):
            observations.collect('spawn', self.leaf, static_required=True)

    def test_fexecve_exception_requires_both_exact_source_owned_outcomes(self):
        self.fixture('control-residual')
        candidate = b'owned-process-control-ok fexecve-seccomp=38\n'
        (self.leaf / 'crabc.expected').write_bytes(candidate)
        for path in self.leaf.glob('*.stdout'):
            path.write_bytes(candidate)
        (self.leaf / 'oracle.stdout').write_bytes(b'owned-process-control-ok fexecve-seccomp=9\n')
        result = observations.collect('control-residual', self.leaf, static_required=True)
        self.assertEqual(result['scenarios']['normal']['kind'], 'fexecve-seccomp-profile-difference')
        (self.leaf / 'pie-direct.stdout').write_bytes(b'owned-process-control-ok fexecve-seccomp=95\n')
        with self.assertRaisesRegex(observations.ObservationError, 'exact profile'):
            observations.collect('control-residual', self.leaf, static_required=True)

    def fork_fixture(self):
        source_root = self.leaf / 'source-root'
        for name in ('run_general_dynamic_fork.sh', 'owned_dynamic_fork_evidence.py',
                     'general_dynamic_fork_consumer.c', 'general_dynamic_fork_library.c'):
            path = source_root / 'compat/x86_64' / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('synthetic source identity\n')
        shutil.copy2(HERE.parents[1] / 'rust-toolchain.toml', source_root / 'rust-toolchain.toml')
        evidence = self.leaf / 'evidence'
        evidence.mkdir()
        body = b'dynamic fork survives adopted main exit: ok\n'
        for mode in ('pie', 'non-pie'):
            for scenario in observations.FORK_SCENARIOS:
                labels = [f'oracle-{mode}-{scenario}']
                labels += [f'{role}-{mode}-{entry}-{scenario}' for role in ('semantic', 'owned-layout') for entry in ('kernel', 'direct')]
                for index, label in enumerate(labels, 1):
                    stdout = body if scenario == 'worker-survivor' else b'fork-observation\n'
                    for suffix, raw in (('stdout', stdout), ('stderr', b''), ('status', b'0\n')):
                        (evidence / f'{label}.{suffix}').write_bytes(raw)
                    if scenario == 'worker-survivor':
                        (evidence / f'{label}.raw.stdout').write_bytes(str(index).encode() + b'\n' + body)
        expected = (b'ctor-child\nmain-child\nfini-child\n'
                    b'ctor-parent\nmain-parent\nfini-parent\n')
        (evidence / 'constructor-fork-expected.stdout').write_bytes(expected)
        for mode in ('pie', 'non-pie'):
            for stem in (f'oracle-{mode}-constructor-fork',
                         f'constructor-fork-{mode}-kernel', f'constructor-fork-{mode}-direct'):
                for suffix, raw in (('stdout', expected), ('stderr', b''), ('status', b'0\n')):
                    (evidence / f'{stem}.{suffix}').write_bytes(raw)
        return source_root, evidence

    def test_fork_collect_requires_raw_pid_stream_for_every_role_and_entry(self):
        source_root, evidence = self.fork_fixture()
        result = observations.collect('fork', evidence, static_required=False, root=source_root)
        self.assertEqual(result['scenarios']['pie/worker-survivor']['kind'], 'pid-protocol-semantic-projection')
        (evidence / 'owned-layout-non-pie-direct-worker-survivor.raw.stdout').unlink()
        with self.assertRaises(observations.ObservationError):
            observations.collect('fork', evidence, static_required=False, root=source_root)

    def test_fork_constructor_transcripts_are_replayed_from_physical_files(self):
        source_root, evidence = self.fork_fixture()
        expected = (b'ctor-child\nmain-child\nfini-child\n'
                    b'ctor-parent\nmain-parent\nfini-parent\n')
        result = observations.collect('fork', evidence, static_required=False, root=source_root)
        self.assertEqual(set(result['supplemental']['constructor-fork']), {'pie', 'non-pie'})
        (evidence / 'constructor-fork-non-pie-direct.stdout').write_bytes(expected + b'extra\n')
        with self.assertRaisesRegex(observations.ObservationError, 'constructor fork'):
            observations.collect('fork', evidence, static_required=False, root=source_root)
        (evidence / 'constructor-fork-non-pie-direct.stdout').write_bytes(expected)
        (evidence / 'unexpected.stdout').write_bytes(expected)
        with self.assertRaisesRegex(observations.ObservationError, 'roster differs'):
            observations.collect('fork', evidence, static_required=False, root=source_root)

    def test_fork_survivor_requires_complete_pid_transcript_and_exact_projection(self):
        body = b'dynamic fork survives adopted main exit: ok\n'
        path = self.leaf / 'semantic-pie-kernel-worker-survivor.raw.stdout'
        expected = set()
        with self.assertRaises(observations.ObservationError):
            observations._fork_survivor(self.leaf, path.name.removesuffix('.raw.stdout'), {'stdout': body}, expected)
        path.write_bytes(b'1234\n' + body)
        record = observations._fork_survivor(self.leaf, path.name.removesuffix('.raw.stdout'), {'stdout': body}, expected)
        self.assertEqual(record['survivor_pid'], 1234)
        self.assertEqual(record['raw_stdout']['path'], path.name)
        for raw, projection in ((b'0\n' + body, body), (body, body), (b'1234\n' + body, b'wrong projection\n'), (b'1234\n' + body + b'extra', body)):
            path.write_bytes(raw)
            with self.subTest(raw=raw, projection=projection):
                with self.assertRaises(observations.ObservationError):
                    observations._fork_survivor(self.leaf, path.name.removesuffix('.raw.stdout'), {'stdout': projection}, expected)

    def test_timer_unit_filter_cannot_omit_live_runtime_object_reset(self):
        name = 'x86_64_initial_graph::x86_64_runtime_tls_view::timer_reset_tests::timer_reset_restores_initial_and_runtime_images_without_replacing_tcb_or_dtv'
        valid = ('\nrunning 1 test\ntest ' + name + ' ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 51 filtered out; finished in 0.00s\n\n').encode()
        with self.assertRaises(observations.ObservationError):
            observations._timer_unit_transcript(observations.ROOT, 'tls-reset-tests', {'stdout': valid, 'stderr': b''})
        for invalid in (valid.replace(b'running 1 test', b'running 0 tests'),
                        valid.replace(b'1 passed', b'0 passed'), valid.replace(name.encode(), b'unrelated_test')):
            with self.subTest(invalid=invalid):
                with self.assertRaises(observations.ObservationError):
                    observations._timer_unit_transcript(observations.ROOT, 'tls-reset-tests', {'stdout': invalid, 'stderr': b''})

    def test_timer_unit_transcript_observes_live_object_and_neighbor_reset(self):
        prefix = 'x86_64_initial_graph::x86_64_runtime_tls_view::timer_reset_tests::'
        names = (prefix + 'timer_reset_keeps_one_live_runtime_tls_object_and_resets_its_neighbors',
                 prefix + 'timer_reset_restores_initial_and_runtime_images_without_replacing_tcb_or_dtv')
        rows = ''.join('test ' + name + ' ... ok\n' for name in names)
        valid = ('\nrunning 2 tests\n' + rows + '\ntest result: ok. 2 passed; 0 failed; '
                 '0 ignored; 0 measured; 117 filtered out; finished in 0.00s\n\n').encode()
        observations._timer_unit_transcript(observations.ROOT, 'tls-reset-tests', {'stdout': valid, 'stderr': b''})
        for invalid in (valid.replace(names[0].encode(), b'unrelated_test'),
                        valid.replace(names[0].encode(), names[1].encode()),
                        valid.replace(b'running 2 tests', b'running 3 tests'),
                        valid.replace(b'2 passed', b'1 passed')):
            with self.subTest(invalid=invalid):
                with self.assertRaises(observations.ObservationError):
                    observations._timer_unit_transcript(observations.ROOT, 'tls-reset-tests', {'stdout': invalid, 'stderr': b''})

    def test_timer_oracle_failure_once_rejects_rehashed_raw_records(self):
        layout = observations.LAYOUTS['posix-timers']
        self.fixture('posix-timers')
        allocation = ''.join(
            f'timer allocator isolation: {role} {ordinal} tls=73/0 size={size} allocated=1 errno=0\n'
            for role, ordinal in (('main', 0), ('pthread', 0), ('timer', 0), ('timer', 1))
            for size in (4097, 16, 4096, 8192)
        ).encode()
        for stem in ('oracle-allocation', 'static-allocation', 'static-pie-allocation',
                     'dynamic-pie-allocation', 'dynamic-non-pie-allocation'):
            for suffix, data in (('.stdout', b''), (layout.stderr_suffix, allocation),
                                 (layout.status_suffix, b'0\n')):
                (self.leaf / (stem + suffix)).write_bytes(data)
        for suffix, data in (('.stdout', b'behavior\n'), (layout.stderr_suffix, b''),
                             (layout.status_suffix, b'0\n')):
            (self.leaf / ('oracle-dynamic' + suffix)).write_bytes(data)
        for mode in observations.MODES:
            stem = observations._stem('posix-timers', layout, mode, 'failure')
            for suffix, data in (('.stdout', b'creation failure reclaims detached workers under bounded address space\n'),
                                 (layout.stderr_suffix, b''), (layout.status_suffix, b'0\n')):
                (self.leaf / (stem + suffix)).write_bytes(data)
        for stem in ('tls-reset-tests', 'tls-import-tests'):
            for suffix, data in (('.stdout', b''), (layout.stderr_suffix, b''),
                                 (layout.status_suffix, b'0\n')):
                (self.leaf / (stem + suffix)).write_bytes(data)
        for attempt, status in ((1, b'0\n'), (2, b'-9\n')):
            stem = f'oracle-failure-{attempt}'
            for suffix, data in (('.stdout', b''), ('.stderr', b''), ('.status', status)):
                (self.leaf / (stem + suffix)).write_bytes(data)
        (self.leaf / 'oracle-failure-2.json').write_text(json.dumps({
            'pid': 1234, 'tasks': {'1234': {'status': 'sleeping', 'wchan': 'futex_wait', 'syscall': '202'}}
        }, indent=2) + '\n')

        with patch.object(observations, '_timer_unit_transcript'):
            result = observations.collect('posix-timers', self.leaf, static_required=True)
            self.assertEqual(set(result['supplemental']['oracle-race-observations']), {'1', '2'})
            self.assertEqual(set(result['supplemental']['allocation']['candidates']),
                             {'static', 'static-pie', 'dynamic-pie', 'dynamic-non-pie'})
            for name, replacement in (('static-allocation.stdout', None),
                                      ('dynamic-pie-allocation.stdout.status', b'1\n'),
                                      ('dynamic-non-pie-allocation.stdout.stderr', b'diverged\n'),
                                      ('oracle-allocation.stdout.stderr', b'wrong oracle\n')):
                path = self.leaf / name
                original = path.read_bytes()
                if replacement is None:
                    path.unlink()
                else:
                    path.write_bytes(replacement)
                with self.subTest(name=name), self.assertRaises(observations.ObservationError):
                    observations.collect('posix-timers', self.leaf, static_required=True)
                path.write_bytes(original)
            extra = self.leaf / 'extra-allocation.stdout'
            extra.write_bytes(b'')
            with self.assertRaisesRegex(observations.ObservationError, 'roster differs'):
                observations.collect('posix-timers', self.leaf, static_required=True)
            extra.unlink()
            static_files = {path: path.read_bytes() for mode in ('static', 'static-pie')
                            for scenario in ('ordinary', 'failure', 'allocation')
                            for path in (self.leaf / f'{mode}-{scenario}{suffix}'
                                         for suffix in ('.stdout', layout.stderr_suffix, layout.status_suffix))}
            for path in static_files:
                path.unlink()
            dynamic = observations.collect('posix-timers', self.leaf, static_required=False)
            self.assertEqual(set(dynamic['supplemental']['allocation']['candidates']),
                             {'dynamic-pie', 'dynamic-non-pie'})
            for path, data in static_files.items():
                path.write_bytes(data)
            (self.leaf / 'oracle-failure-1.stderr').write_bytes(b'failed timer_create check\n')
            with self.assertRaisesRegex(observations.ObservationError, 'timer oracle race transcript'):
                observations.collect('posix-timers', self.leaf, static_required=True)
            (self.leaf / 'oracle-failure-1.stderr').write_bytes(b'')
            (self.leaf / 'oracle-failure-2.stdout').write_bytes(b'unexpected output\n')
            with self.assertRaisesRegex(observations.ObservationError, 'timer oracle race transcript'):
                observations.collect('posix-timers', self.leaf, static_required=True)
            (self.leaf / 'oracle-failure-2.stdout').write_bytes(b'')
            (self.leaf / 'oracle-failure-2.json').write_text('{}\n')
            with self.assertRaisesRegex(observations.ObservationError, 'timer oracle race witness'):
                observations.collect('posix-timers', self.leaf, static_required=True)

    def test_static_fork_requires_both_nested_roles_and_exact_modes(self):
        source_root = self.leaf / 'source-root'
        source = source_root / 'compat/x86_64/run_owned_posix_static_fork.sh'
        source.parent.mkdir(parents=True)
        source.write_text('# synthetic source identity\n')
        evidence = self.leaf / 'evidence'
        for role in ('atfork-registry', 'static-posix-forkexec'):
            for mode in ('musl', 'static', 'static-pie'):
                directory = evidence / role / mode
                directory.mkdir(parents=True)
                for suffix, data in (('stdout', b'fork-ok\n'), ('stderr', b''), ('status', b'0\n')):
                    (directory / ('ordinary.' + suffix)).write_bytes(data)
        result = observations.collect('static-fork', evidence, static_required=True, root=source_root)
        self.assertEqual(set(result['scenarios']), {'atfork-registry', 'static-posix-forkexec'})
        (evidence / 'atfork-registry/dynamic').mkdir()
        (evidence / 'atfork-registry/dynamic/ordinary.stdout').write_bytes(b'fork-ok\n')
        with self.assertRaisesRegex(observations.ObservationError, 'roster differs'):
            observations.collect('static-fork', evidence, static_required=True, root=source_root)

    def test_credentials_scenarios_are_differentials_with_validated_transcripts(self):
        self.fixture('credentials-profile')
        names = ('setreuid-current', 'seteuid-current', 'setregid-current', 'setegid-current')
        aliases = ''.join(f'credentials-profile aliases {name}: status=0 errno=0 before=uid=0/0/0,gid=0/0/0 after=uid=0/0/0,gid=0/0/0 ids=unchanged\n' for name in names)
        aliases += 'credentials-profile aliases: success IDs-unchanged\n'
        direct_calls = [('setresuid-current', 0, 0), ('setresgid-current', 0, 0),
                        ('setuid-current', 0, 0), ('setgid-current', 0, 0),
                        ('setresuid-all-ones', 0, 0), ('setresgid-all-ones', 0, 0),
                        ('setuid-unmapped', -1, 22), ('setgid-unmapped', -1, 22),
                        ('setgroups-current', -1, 1)]
        direct = ''.join(f'credentials-profile direct {name}: status={status} errno={error} before=uid=0/0/0,gid=0/0/0 after=uid=0/0/0,gid=0/0/0 ids=unchanged\n' for name, status, error in direct_calls)
        direct += 'credentials-profile direct: successful-current/no-change/rejected IDs-unchanged\n'
        for scenario, text in (('direct', direct), ('aliases', aliases)):
            for mode in ('oracle', *observations.MODES):
                stem = observations._stem('credentials-profile', observations.LAYOUTS['credentials-profile'], mode, scenario, oracle=mode == 'oracle')
                (self.leaf / (stem + '.stdout')).write_text(text)
        result = observations.collect('credentials-profile', self.leaf, static_required=True)
        self.assertEqual({row['kind'] for row in result['scenarios'].values()}, {'differential'})
        self.assertEqual(set(result['scenarios']), {'direct', 'aliases', 'transitions', 'threads', 'divergence', 'fork'})
        path = self.leaf / 'static-aliases.stdout'
        path.write_text(path.read_text().replace('status=0 errno=0', 'status=-1 errno=95'))
        with self.assertRaisesRegex(observations.ObservationError, 'raw observation differs'):
            observations.collect('credentials-profile', self.leaf, static_required=True)
        (self.leaf / 'oracle-aliases.stdout').write_text(path.read_text())
        with self.assertRaisesRegex(observations.ObservationError, 'transcript validation failed'):
            observations.collect('credentials-profile', self.leaf, static_required=True)

if __name__ == '__main__':
    unittest.main()
