"""Family execution retains failed commands and seals physical fixture trees."""

import json
import hashlib
from dataclasses import dataclass
import os
from pathlib import Path
import socket
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'compat/x86_64'))
import owned_posix_family_execution as execution


class FamilyExecutionTests(unittest.TestCase):
    def setUp(self):
        scratch = ROOT / '.work/x86_64/test-posix-family-execution'
        scratch.mkdir(parents=True, exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.work = self.root / '.work/run'
        self.work.mkdir(parents=True)

    def test_receipt_reuse_is_scoped_and_keyed_by_path_and_bytes(self):
        first = self.work / 'execution.json'
        first.write_text('{"value": 1}')
        other = self.work / 'other/execution.json'
        other.parent.mkdir()
        other.write_text('{"value": 1}')
        with patch.object(execution, 'collect', side_effect=lambda root, work: json.loads(
                (work / 'execution.json').read_text())) as collect:
            execution.validate_receipt(self.root, first)
            execution.validate_receipt(self.root, first)
            self.assertEqual(collect.call_count, 2)
            with execution.reuse_validated_receipts():
                result = execution.validate_receipt(self.root, first)
                result['value'] = 99
                self.assertEqual(execution.validate_receipt(self.root, first)['value'], 1)
                execution.validate_receipt(self.root, other)
                first.write_text('{"value": 2}')
                self.assertEqual(execution.validate_receipt(self.root, first)['value'], 2)
                self.assertEqual(collect.call_count, 5)
                execution.revalidate_receipt(self.root, first)
                self.assertEqual(collect.call_count, 6)
            execution.validate_receipt(self.root, first)
            self.assertEqual(collect.call_count, 7)

    def test_reuse_scope_includes_dynamic_receipts(self):
        import owned_dynamic_qualification as dynamic

        path = self.work / 'qualification.json'
        receipt = {'work': '.work/run', 'value': [1]}
        path.write_text(json.dumps(receipt))
        with patch.object(dynamic, 'ROOT', self.root), \
                patch.object(dynamic, 'collect', return_value=receipt) as collect:
            with execution.reuse_validated_receipts():
                dynamic.validate_receipt(path)['value'].append(2)
                self.assertEqual(dynamic.validate_receipt(path), receipt)
                self.assertEqual(collect.call_count, 1)
            self.assertEqual(collect.call_count, 2)

    def test_checked_reuse_revalidates_closure_and_rejects_tampering(self):
        receipt = self.work / 'execution.json'
        receipt.write_text('{"value": 1}')
        with patch.object(execution, 'collect', return_value={'value': 1}) as collect:
            with execution.reuse_validated_receipts(revalidate_on_exit=True):
                execution.validate_receipt(self.root, receipt)
                execution.validate_receipt(self.root, receipt)
                self.assertEqual(collect.call_count, 1)
            self.assertEqual(collect.call_count, 2)
        with patch.object(execution, 'collect', side_effect=[{'value': 1}, {'value': 2}]):
            with self.assertRaises(execution.ExecutionError):
                with execution.reuse_validated_receipts(revalidate_on_exit=True):
                    execution.validate_receipt(self.root, receipt)
        with patch.object(execution, 'collect', return_value={'value': 1}):
            with self.assertRaises(execution.ExecutionError):
                with execution.reuse_validated_receipts(revalidate_on_exit=True):
                    execution.validate_receipt(self.root, receipt)
                    receipt.write_text('{"value": 2}')

    def test_nested_reuse_keeps_independent_validation_and_restores_outer_cache(self):
        receipt = self.work / 'execution.json'
        receipt.write_text('{"value": 1}')
        with patch.object(execution, 'collect', return_value={'value': 1}) as collect:
            with execution.reuse_validated_receipts(revalidate_on_exit=True):
                execution.validate_receipt(self.root, receipt)
                with execution.reuse_validated_receipts(revalidate_on_exit=True):
                    execution.validate_receipt(self.root, receipt)
                self.assertEqual(collect.call_count, 3)
                execution.validate_receipt(self.root, receipt)
                self.assertEqual(collect.call_count, 3)
            self.assertEqual(collect.call_count, 4)

    def test_ledger_receipt_validation_reuses_and_rechecks_matrix(self):
        import validate_parity_ledger as ledger

        receipt = self.work / 'execution.json'
        receipt.write_text('{"value": 1}')
        def ledger_pass(*_args, **_kwargs):
            execution.validate_receipt(self.root, receipt)
            execution.validate_receipt(self.root, receipt)
            return {'valid': True}
        with patch.object(ledger, '_validate_ledger', side_effect=ledger_pass), \
                patch.object(execution, 'collect', return_value={'value': 1}) as collect:
            self.assertEqual(ledger.validate_ledger({}, require_receipts=True), {'valid': True})
            self.assertEqual(collect.call_count, 2)
        with patch.object(ledger, '_validate_ledger', side_effect=ledger_pass), \
                patch.object(execution, 'collect', side_effect=[{'value': 1}, {'value': 2}]):
            with self.assertRaises(ledger.LedgerError):
                ledger.validate_ledger({}, require_receipts=True)

    def test_recorded_source_seals_compare_product_content_not_revision(self):
        content = 'a' * 64
        current = {'revision': '1' * 40, 'content_sha256': content}
        (self.work / 'request.json').write_text('{}')
        (self.work / 'runs').mkdir()

        def collect_with(recorded):
            for name in ('source-before.json', 'source-after.json'):
                (self.work / name).write_text(json.dumps(recorded))
            with patch.object(execution, 'input_products', return_value=({'source': current}, {})), \
                    patch.object(execution, 'product_payloads', return_value={}):
                with self.assertRaises(execution.ExecutionError) as raised:
                    execution.collect(self.root, self.work)
            return str(raised.exception)

        reused = collect_with({'revision': '2' * 40, 'content_sha256': content})
        self.assertNotIn('execution source changed', reused)
        changed = collect_with({'revision': '1' * 40, 'content_sha256': 'b' * 64})
        self.assertIn('execution source changed', changed)

    def test_case_environment_preserves_pinned_rust_and_checkout_git_access(self):
        from generate_qualification_manifest import EXECUTION_CONTRACT
        environment = execution.case_environment(self.root, self.work / 'step', '/workspace')
        self.assertEqual(environment['PATH'].split(':')[0], EXECUTION_CONTRACT['rust_bin_directory'])
        self.assertEqual(environment.get('RUSTUP_HOME'), EXECUTION_CONTRACT['rustup_home'])
        self.assertEqual(environment.get('CARGO_HOME'), '/workspace/.work/x86_64/cargo')
        self.assertEqual(environment.get('GIT_CONFIG_COUNT'), '1')
        self.assertEqual(environment.get('GIT_CONFIG_KEY_0'), 'safe.directory')
        self.assertEqual(environment.get('GIT_CONFIG_VALUE_0'), '/workspace')
        self.assertNotIn('LD_LIBRARY_PATH', environment)
        self.assertNotIn('PYTHONPATH', environment)

    def test_failed_command_keeps_exact_raw_results_and_no_success_receipt(self):
        step = self.work / 'failure'
        command = [sys.executable, '-c',
                   "import sys;sys.stdout.buffer.write(b'out\\x00\\n');"
                   "sys.stderr.buffer.write(b'err\\xff\\n');sys.exit(17)"]
        with self.assertRaisesRegex(execution.ExecutionError, 'exit status 17'):
            execution.run_step(self.root, step, command, {'PATH': os.environ['PATH']})
        self.assertEqual((step / 'stdout').read_bytes(), b'out\x00\n')
        self.assertEqual((step / 'stderr').read_bytes(), b'err\xff\n')
        self.assertEqual((step / 'status').read_bytes(), b'17\n')
        self.assertEqual(json.loads((step / 'invocation.json').read_text())['command'], command)
        self.assertFalse((step / 'receipt.json').exists())

    def test_success_recomputes_invocation_and_requires_fresh_directory(self):
        step = self.work / 'success'
        command = [sys.executable, '-c', 'print("pass")']
        environment = {'PATH': os.environ['PATH']}
        execution.run_step(self.root, step, command, environment)
        execution.check_step(self.root, step, command, environment)
        (step / 'status').write_text('False\n')
        with self.assertRaisesRegex(execution.ExecutionError, 'status'):
            execution.check_step(self.root, step, command, environment)
        with self.assertRaisesRegex(execution.ExecutionError, 'fresh'):
            execution.run_step(self.root, step, command, environment)

    def test_interruption_reaps_the_child_and_records_its_actual_status(self):
        step = self.work / 'interrupted'
        child = [sys.executable, '-c', 'import time; print("ready", flush=True); time.sleep(60)']
        supervisor = subprocess.Popen([sys.executable, '-B', '-c',
            'import json,sys; from pathlib import Path; '
            'sys.path.insert(0,sys.argv[1]); import owned_posix_family_execution as e; '
            'e.run_step(Path(sys.argv[2]),Path(sys.argv[3]),json.loads(sys.argv[4]),{"PATH":sys.argv[5]})',
            str(ROOT / 'compat/x86_64'), str(self.root), str(step), json.dumps(child), os.environ['PATH']],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        try:
            deadline = time.monotonic() + 5
            while not (step / 'stdout').exists() or (step / 'stdout').read_bytes() != b'ready\n':
                self.assertLess(time.monotonic(), deadline, 'child did not start')
                self.assertIsNone(supervisor.poll(), 'supervisor exited before interruption')
                time.sleep(0.01)
            supervisor.send_signal(signal.SIGINT)
            supervisor.wait(timeout=5)
            self.assertEqual((step / 'status').read_bytes(), b'-15\n')
        finally:
            try:
                os.killpg(supervisor.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            supervisor.wait()

    def test_changed_command_or_missing_stderr_cannot_validate(self):
        step = self.work / 'command'
        command = [sys.executable, '-c', 'pass']
        environment = {'PATH': os.environ['PATH']}
        execution.run_step(self.root, step, command, environment)
        with self.assertRaisesRegex(execution.ExecutionError, 'invocation'):
            execution.check_step(self.root, step, command + ['extra'], environment)
        (step / 'stderr').unlink()
        with self.assertRaises(execution.ExecutionError):
            execution.check_step(self.root, step, command, environment)

    def test_snapshot_preserves_fixture_nodes_without_following_links(self):
        fixture = self.work / 'fixture'
        fixture.mkdir()
        (fixture / 'regular').write_bytes(b'payload')
        (fixture / 'regular').chmod(0o640)
        (fixture / 'outside').symlink_to('/nonexistent/never-follow')
        os.mkfifo(fixture / 'fifo', 0o600)
        local_socket = socket.socket(socket.AF_UNIX)
        self.addCleanup(local_socket.close)
        # Linux sockaddr_un has a short path limit; bind relative to a directory
        # descriptor using /proc rather than moving scratch outside the checkout.
        descriptor = os.open(fixture, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, descriptor)
        local_socket.bind(f'/proc/self/fd/{descriptor}/socket')
        snapshot = execution.snapshot(fixture)
        self.assertEqual(snapshot['regular']['mode'], 0o640)
        self.assertEqual(snapshot['regular']['size'], 7)
        self.assertEqual(snapshot['outside']['target'], '/nonexistent/never-follow')
        self.assertEqual(snapshot['fifo']['kind'], 'fifo')
        self.assertEqual(snapshot['socket']['kind'], 'socket')
        self.assertNotIn('sha256', snapshot['fifo'])
        (fixture / 'regular').write_bytes(b'changed')
        self.assertNotEqual(execution.snapshot(fixture), snapshot)

    def test_snapshot_keeps_nested_names_order_and_complete_node_identity(self):
        fixture = self.work / 'nested fixture'
        fixture.mkdir()
        (fixture / 'z-directory').mkdir()
        (fixture / 'a-directory').mkdir()
        (fixture / 'a-file').write_bytes(b'payload\x00\xff')
        (fixture / 'a-file').chmod(0o705)
        (fixture / 'a-directory/empty').write_bytes(b'')
        (fixture / 'a-directory/empty').chmod(0o400)
        (fixture / 'z-directory/space name').write_bytes(b'nested')
        (fixture / 'z-directory').chmod(0o711)
        os.link(fixture / 'a-file', fixture / 'hard-link')
        outside = self.work / 'unrelated'
        outside.mkdir()
        (outside / 'untracked').write_bytes(b'never included')
        (fixture / 'directory-link').symlink_to(outside, target_is_directory=True)
        (fixture / 'dangling').symlink_to('missing')
        expected_names = ('a-directory', 'a-file', 'dangling', 'directory-link',
                          'hard-link', 'z-directory', 'z-directory/space name', 'a-directory/empty')
        expected = {}
        for name in expected_names:
            path = fixture / name
            metadata = path.lstat()
            entry = {'mode': stat.S_IMODE(metadata.st_mode), 'uid': metadata.st_uid,
                     'gid': metadata.st_gid, 'links': metadata.st_nlink}
            if path.is_symlink():
                entry.update(kind='symlink', target=os.readlink(path))
            elif path.is_dir():
                entry['kind'] = 'directory'
            else:
                entry.update(kind='file', size=metadata.st_size,
                             sha256=hashlib.sha256(path.read_bytes()).hexdigest())
            expected[name] = entry
        observed = execution.snapshot(fixture)
        self.assertEqual(list(observed), list(expected))
        self.assertEqual(observed, expected)
        self.assertEqual(json.dumps(observed), json.dumps(expected))
        (fixture / 'a-file').write_bytes(b'changed')
        self.assertNotEqual(execution.snapshot(fixture), observed)
        (fixture / 'z-directory').chmod(0o755)
        self.assertNotEqual(execution.snapshot(fixture)['z-directory'], observed['z-directory'])

    def test_digest_reuses_unchanged_files_and_rehashes_rewritten_ones(self):
        path = self.work / 'payload'
        path.write_bytes(b'payload')
        with patch.object(execution, 'RACY_WINDOW_NS', -1), patch.dict(execution._DIGESTS, clear=True):
            first = execution.digest(path)
            self.assertEqual(first, hashlib.sha256(b'payload').hexdigest())
            with patch.object(Path, 'open', side_effect=AssertionError('unchanged file reread')):
                self.assertEqual(execution.digest(path), first)
            recorded = path.stat()
            path.write_bytes(b'changed')
            os.utime(path, ns=(recorded.st_atime_ns, recorded.st_mtime_ns))
            self.assertEqual(execution.digest(path), hashlib.sha256(b'changed').hexdigest())
            replacement = self.work / 'replacement'
            replacement.write_bytes(b'payload')
            os.replace(replacement, path)
            self.assertEqual(execution.digest(path), first)

    def test_digest_does_not_reuse_files_changed_within_the_racy_window(self):
        path = self.work / 'payload'
        path.write_bytes(b'payload')
        with patch.dict(execution._DIGESTS, clear=True):
            execution.digest(path)
            self.assertEqual(execution._DIGESTS, {})

    def test_declared_leaf_must_be_unique_and_inside_exact_step_scratch(self):
        step = self.work / 'leaf'
        (step / 'tmp/retained').mkdir(parents=True)
        log = step / 'stdout'
        leaf = step / 'tmp/retained'
        log.write_text(f'evidence: {leaf}\nevidence: {leaf}\n')
        self.assertEqual(execution.leaf_directory(self.root, step, str(self.root)), leaf)
        (step / 'tmp/second').mkdir()
        log.write_text(f'evidence: {leaf}\nevidence: {step / "tmp/second"}\n')
        with self.assertRaisesRegex(execution.ExecutionError, 'one retained'):
            execution.leaf_directory(self.root, step, str(self.root))
        outside = self.work / 'unrelated'
        outside.mkdir()
        log.write_text(f'evidence: {outside}\n')
        with self.assertRaisesRegex(execution.ExecutionError, 'scratch'):
            execution.leaf_directory(self.root, step, str(self.root))

    def test_extra_undeclared_scratch_file_is_rejected(self):
        step = self.work / 'extra'
        leaf = step / 'tmp/retained'
        leaf.mkdir(parents=True)
        (step / 'stdout').write_text(f'evidence: {leaf}\n')
        (step / 'tmp/unsealed').write_bytes(b'not included in leaf snapshot')
        with self.assertRaisesRegex(execution.ExecutionError, 'undeclared'):
            execution.leaf_directory(self.root, step, str(self.root))

    def test_object_comparison_requires_all_three_products_and_every_role(self):
        records = {product: {'consumer': 'a' * 64, 'child': 'b' * 64}
                   for product in execution.PAIRS}
        execution.identical_objects(records)
        records['extracted']['child'] = 'c' * 64
        with self.assertRaisesRegex(execution.ExecutionError, 'object'):
            execution.identical_objects(records)
        records['extracted'].pop('child')
        with self.assertRaises(execution.ExecutionError):
            execution.identical_objects(records)
        records.pop('reproduction')
        with self.assertRaisesRegex(execution.ExecutionError, 'product'):
            execution.identical_objects(records)

    def test_frozen_spellings_bind_all_cells_and_keep_static_fork_explicit(self):
        import owned_posix_family_workloads as workloads
        records = {label: {workload.id: {'receipt': f'{label}/{workload.id}/receipt.json'}
                          for workload in workloads.WORKLOADS} for label in execution.PAIRS}
        result = execution.spelling_evidence(workloads.WORKLOADS, records)
        self.assertEqual(len(result['static']), 149)
        self.assertEqual(len(result['dynamic']), 149)
        self.assertEqual(result['static']['fork']['workload'], 'static-fork')
        self.assertEqual(result['dynamic']['fork']['workload'], 'fork')
        for record in result['static'].values():
            self.assertEqual(set(record['cells']), set(workloads.STATIC_CELLS))
        for record in result['dynamic'].values():
            self.assertEqual(set(record['cells']), set(workloads.DYNAMIC_CELLS))
        with self.assertRaisesRegex(execution.ExecutionError, 'static spelling workload is absent'):
            execution.spelling_evidence(tuple(item for item in workloads.WORKLOADS if item.id != 'static-fork'), records)


@dataclass(frozen=True)
class ObjectRole:
    role: str = 'application'
    source: str = 'fixture.c'
    object_path: str = 'workload.o'


@dataclass(frozen=True)
class Workload:
    id: str = 'fixture'
    script: str = 'runner.sh'
    dynamic_case: str = 'fork'
    source_object_roles: tuple = (ObjectRole(),)
    product_scope: str = 'both'
    required_supplementary_sources: tuple = ()
    primary_symbols: tuple = ('fork',)


class FamilyMatrixTests(unittest.TestCase):
    """Run the coordinator's real subprocess/receipt path in an isolated root.

    Product validity and C semantics have their own hard judges. Here those
    boundaries are explicit fixtures so receipt reconstruction, immutable
    objects, product scheduling and failure retention remain independently
    testable without rebuilding six toolchains.
    """
    def setUp(self):
        FamilyExecutionTests.setUp(self)
        self.source = {'revision': '1' * 40, 'content_sha256': '2' * 64}
        (self.root / 'fixture.c').write_text('source-bound workload\n')
        (self.root / 'runner.sh').write_text(
            '#!/bin/bash\nset -eu\n'
            'leaf="$TMPDIR/retained"\nmkdir "$leaf"\n'
            'printf "evidence: %s\\n" "$leaf"\n'
            'printf "one canonical object\\n" > "$leaf/workload.o"\n'
            'printf "observed runtime result\\n" > "$leaf/observation"\n'
        )
        self.products = {}
        for label in execution.PAIRS:
            self.products[label] = {}
            for kind in ('static', 'dynamic'):
                product = self.work / 'products' / label / kind
                product.mkdir(parents=True)
                self.products[label][kind] = product
        for name in ('static.json', 'dynamic.json'):
            (self.work / name).write_text('{}\n')
        self.inputs = {'source': self.source, 'dynamic_work': '.work/oracle', 'oracle': {}}
        self.run = self.work / 'execution'
        self.patch(execution, 'input_products', return_value=(self.inputs, self.products))
        self.patch(execution, 'workload_roster', return_value=(Workload(),))
        self.patch(execution.source_seal, 'seal', return_value=self.source)
        import owned_dynamic_qualification as dynamic
        self.patch(dynamic, 'require_live_oracle')
        import owned_posix_family_observations as observations
        def collect_observation(case, leaf, *, static_required, root):
            self.assertEqual(case, 'fixture')
            self.assertTrue(static_required)
            return {'observation_sha256': execution.digest(leaf / 'observation')}
        self.patch(observations, 'collect', side_effect=collect_observation)

    def patch(self, target, attribute, **kwargs):
        context = patch.object(target, attribute, **kwargs)
        value = context.start()
        self.addCleanup(context.stop)
        return value

    def execute(self):
        return execution.execute(self.root, self.run, self.work / 'static.json', self.work / 'dynamic.json')

    def test_complete_matrix_reconstructs_from_real_steps_and_stays_nonpromoting(self):
        path = self.execute()
        record = execution.validate_receipt(self.root, path)
        self.assertEqual(set(record['runs']), set(execution.PAIRS))
        self.assertIs(record['family_completion'], False)
        self.assertIs(record['native_aggregate_complete'], False)
        self.assertIs(record['public_support'], False)
        for label, dynamic in execution.PAIRS.items():
            invocation = execution.read(self.run / 'runs' / label / 'fixture/invocation.json')
            self.assertEqual(invocation['command'], ['bash', str(self.root / 'runner.sh'),
                '--static-sysroot', str(self.products[label]['static']), str(self.products[label]['dynamic'])])
            self.assertEqual(record['runs'][label]['fixture']['dynamic_product'], dynamic)

    def test_missing_product_or_changed_scalar_receipt_is_rejected(self):
        path = self.execute()
        record = execution.read(path)
        record['family_completion'] = 0
        path.write_text(json.dumps(record))
        with self.assertRaisesRegex(execution.ExecutionError, 'receipt changed'):
            execution.validate_receipt(self.root, path)
        import shutil
        shutil.rmtree(self.run / 'runs/reproduction')
        with self.assertRaisesRegex(execution.ExecutionError, 'product roster'):
            execution.collect(self.root, self.run)

    def test_a_receipt_revalidates_at_another_revision_of_the_same_product_source(self):
        path = self.execute()
        moved = {**self.source, 'revision': '3' * 40}
        self.inputs['source'] = moved
        execution.source_seal.seal.return_value = moved
        record = execution.revalidate_receipt(self.root, path)
        self.assertEqual(record['inputs']['source'], moved)

    def test_a_receipt_rejects_another_product_source(self):
        path = self.execute()
        changed = {'revision': '3' * 40, 'content_sha256': '4' * 64}
        self.inputs['source'] = changed
        execution.source_seal.seal.return_value = changed
        with self.assertRaisesRegex(execution.ExecutionError, 'execution source changed'):
            execution.revalidate_receipt(self.root, path)

    def test_one_product_recompiles_a_different_object_and_cannot_seal(self):
        runner = self.root / 'runner.sh'
        runner.write_text(runner.read_text() +
            'case "$TMPDIR" in *reproduction*) printf "different object\\n" > "$leaf/workload.o" ;; esac\n')
        with self.assertRaisesRegex(execution.ExecutionError, 'object bytes'):
            self.execute()
        self.assertFalse((self.run / 'execution.json').exists())
        self.assertTrue((self.run / 'source-after.json').exists())

    def test_leaf_failure_preserves_prior_results_without_matrix_receipt(self):
        runner = self.root / 'runner.sh'
        runner.write_text(runner.read_text() +
            'case "$TMPDIR" in *reproduction*) printf "contained failure\\n" >&2; exit 23 ;; esac\n')
        with self.assertRaisesRegex(execution.ExecutionError, 'exit status 23'):
            self.execute()
        self.assertTrue((self.run / 'runs/primary/fixture/receipt.json').exists())
        self.assertEqual((self.run / 'runs/reproduction/fixture/status').read_bytes(), b'23\n')
        self.assertEqual((self.run / 'runs/reproduction/fixture/stderr').read_bytes(), b'contained failure\n')
        self.assertFalse((self.run / 'execution.json').exists())

    def test_object_or_fixture_mutation_invalidates_retained_case_receipt(self):
        path = self.execute()
        leaf = self.run / 'runs/extracted/fixture/tmp/retained'
        (leaf / 'workload.o').write_bytes(b'changed')
        with self.assertRaisesRegex(execution.ExecutionError, 'workload receipt changed'):
            execution.validate_receipt(self.root, path)

    def test_product_mutation_after_last_observation_cannot_validate_matrix(self):
        payloads = []
        for pair in self.products.values():
            for kind, product in pair.items():
                payload = product / ('libc.a' if kind == 'static' else 'libc.so')
                payload.write_bytes(b'judged product bytes')
                payloads.append(payload)
        path = self.execute()
        collect_step = execution.collect_step

        def mutate_after_observation(root, work, label, workload, products, source_mount):
            result = collect_step(root, work, label, workload, products, source_mount)
            if label == 'extracted':
                payload.write_bytes(b'changed after the last semantic observation')
            return result

        for payload in payloads:
            with self.subTest(product=payload.relative_to(self.root).as_posix()):
                try:
                    with patch.object(execution, 'collect_step', side_effect=mutate_after_observation):
                        with self.assertRaisesRegex(execution.ExecutionError, 'product.*changed'):
                            execution.validate_receipt(self.root, path)
                finally:
                    payload.write_bytes(b'judged product bytes')

    def test_workload_product_mutation_stops_before_success_receipt(self):
        payload = self.products['primary']['static'] / 'libc.a'
        payload.write_bytes(b'judged product bytes')
        runner = self.root / 'runner.sh'
        runner.write_text(runner.read_text() + 'printf "changed archive\\n" > "$2/libc.a"\n')
        with self.assertRaisesRegex(execution.ExecutionError, 'product payload changed during workload execution'):
            self.execute()
        self.assertEqual((self.run / 'runs/primary/fixture/status').read_bytes(), b'0\n')
        self.assertFalse((self.run / 'runs/primary/fixture/receipt.json').exists())
        self.assertFalse((self.run / 'execution.json').exists())

    def test_container_mount_records_validate_on_host_without_reexecution(self):
        path = self.execute()
        request = execution.read(self.run / 'request.json')
        request['source_mount'] = '/workspace'
        (self.run / 'request.json').write_text(json.dumps(request))
        for label in execution.PAIRS:
            step = self.run / 'runs' / label / 'fixture'
            # These bytes model the original container-produced invocation and
            # declared leaf path, while files themselves stay in the host tree.
            for name in ('invocation.json', 'stdout'):
                item = step / name
                item.write_text(item.read_text().replace(str(self.root), '/workspace'))
            observed = execution.collect_step(self.root, self.run, label, Workload(),
                                               self.products[label], '/workspace')
            (step / 'receipt.json').write_text(json.dumps(observed))
        path.write_text(json.dumps(execution.collect(self.root, self.run)))
        with patch.object(execution.subprocess, 'Popen', side_effect=AssertionError('workload reexecuted')):
            record = execution.validate_receipt(self.root, path)
        self.assertEqual(set(record['runs']), set(execution.PAIRS))


class ValidatedInputProductsTests(unittest.TestCase):
    """Keep downstream phase recovery separate from producer revalidation."""

    def setUp(self):
        scratch = ROOT / '.work/x86_64/test-posix-validated-input-products'
        scratch.mkdir(parents=True, exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (self.root / '.work').mkdir()
        self.static_work = self.root / '.work/static'
        self.dynamic_work = self.root / '.work/dynamic'
        self.static_work.mkdir()
        self.dynamic_work.mkdir()
        self.static_receipt = self.static_work / 'preparation.json'
        self.dynamic_receipt = self.dynamic_work / 'qualification.json'
        self.static_receipt.write_text('{}\n')
        self.dynamic_receipt.write_text('{}\n')
        static = execution.static_products.product_paths(self.static_work)
        for label, product in static.items():
            (product / 'share/crabc').mkdir(parents=True)
            (product / 'share/crabc/manifest.json').write_text(json.dumps({
                'static': label, 'allocator_backend': 'accepted-c'}))
        dynamic = {}
        for label in ('installed', 'second', 'extracted'):
            product = self.dynamic_work / label
            (product / 'share/crabc').mkdir(parents=True)
            (product / 'share/crabc/manifest.json').write_text(json.dumps({'dynamic': label}))
            (product / 'share/crabc/dynamic-product-state.json').write_text(json.dumps({
                'allocator_backend': 'accepted-c'}))
            dynamic[label] = product
        self.request = {
            'schema': execution.SCHEMA, 'source_mount': '/workspace',
            'static_preparation': self.static_receipt.relative_to(self.root).as_posix(),
            'dynamic_qualification': self.dynamic_receipt.relative_to(self.root).as_posix(),
        }
        self.source = {'revision': '1' * 40, 'content_sha256': '2' * 64}
        self.evidence = {
            'static_preparation': execution.file_identity(self.root, self.static_receipt),
            'dynamic_qualification': execution.file_identity(self.root, self.dynamic_receipt),
            'source': self.source,
            'static_products': {
                label: execution.file_identity(self.root, product / 'share/crabc/manifest.json')
                for label, product in static.items()
            },
            'dynamic_products': {
                label: {
                    'path': dynamic[dynamic_label].relative_to(self.root).as_posix(),
                    'manifest_sha256': execution.digest(dynamic[dynamic_label] / 'share/crabc/manifest.json'),
                }
                for label, dynamic_label in execution.PAIRS.items()
            },
            'dynamic_work': self.dynamic_work.relative_to(self.root).as_posix(),
            'oracle': {'fixture': 'oracle'},
        }
        self.dynamic_products = dynamic

    def test_recovery_uses_sealed_identities_without_replaying_product_owners(self):
        import owned_dynamic_qualification as dynamic

        with patch.object(execution.static_products.source_seal, 'seal', return_value=self.source), \
                patch.object(execution.static_products, 'validate_receipt',
                             side_effect=AssertionError('static producer replayed')), \
                patch.object(dynamic, 'validate_receipt', side_effect=AssertionError('dynamic producer replayed')):
            recovered = execution._validated_input_products(self.root, self.request, self.evidence)
        self.assertEqual(recovered.products['primary']['dynamic'], self.dynamic_products['installed'])
        self.assertEqual(recovered.static_preparation, self.static_receipt)
        self.assertEqual(recovered.dynamic_work, self.dynamic_work)

    def test_copied_qualification_receipt_cannot_select_rehashed_product_inputs(self):
        import owned_dynamic_qualification as dynamic

        copied = self.root / '.work/copied-qualification.json'
        copied.write_bytes(self.dynamic_receipt.read_bytes())
        request = {**self.request, 'dynamic_qualification': copied.relative_to(self.root).as_posix()}
        evidence = {**self.evidence, 'dynamic_qualification': execution.file_identity(self.root, copied)}
        with patch.object(execution.static_products.source_seal, 'seal', return_value=self.source):
            with self.assertRaisesRegex(execution.ExecutionError, 'dynamic qualification receipt path differs'):
                execution._validated_input_products(self.root, request, evidence)

        static = {'source': self.source, 'products': {
            label: {'manifest': record} for label, record in self.evidence['static_products'].items()
        }}
        qualified = {'work': self.evidence['dynamic_work'],
                     'source_sha256': self.source['content_sha256'],
                     'family_completion': False, 'public_support': False,
                     'products': {dynamic_label: self.evidence['dynamic_products'][label]['manifest_sha256']
                                  for label, dynamic_label in execution.PAIRS.items()}}
        with patch.object(dynamic, 'ROOT', self.root), \
                patch.object(dynamic, 'validate_receipt', return_value=qualified), \
                patch.object(dynamic, 'read', return_value={'oracle': self.evidence['oracle']}), \
                patch.object(execution.static_products, 'validate_receipt', return_value=static), \
                patch.object(execution.static_products.source_seal, 'seal', return_value=self.source):
            valid, _ = execution.input_products(self.root, self.request)
            self.assertEqual(valid['dynamic_work'], self.evidence['dynamic_work'])
            with self.assertRaisesRegex(execution.ExecutionError, 'dynamic qualification receipt path differs'):
                execution.input_products(self.root, request)

    def test_mixed_allocator_backends_cannot_form_one_family_cohort(self):
        import owned_dynamic_qualification as dynamic

        static = {'source': self.source, 'products': {
            label: {'manifest': record} for label, record in self.evidence['static_products'].items()
        }}
        qualified = {'work': self.evidence['dynamic_work'],
                     'source_sha256': self.source['content_sha256'],
                     'family_completion': False, 'public_support': False,
                     'products': {dynamic_label: self.evidence['dynamic_products'][label]['manifest_sha256']
                                  for label, dynamic_label in execution.PAIRS.items()}}
        (self.dynamic_products['second'] / 'share/crabc/dynamic-product-state.json').write_text(json.dumps({
            'allocator_backend': 'native-shadow'}))
        with patch.object(dynamic, 'ROOT', self.root), \
                patch.object(dynamic, 'validate_receipt', return_value=qualified), \
                patch.object(dynamic, 'read', return_value={'oracle': self.evidence['oracle']}), \
                patch.object(execution.static_products, 'validate_receipt', return_value=static), \
                patch.object(execution.static_products.source_seal, 'seal', return_value=self.source):
            with self.assertRaisesRegex(execution.ExecutionError, 'allocator backend'):
                execution.input_products(self.root, self.request)

    def test_product_change_after_owner_judge_cannot_become_matrix_baseline(self):
        import owned_dynamic_qualification as dynamic

        static = {'source': self.source, 'products': {
            label: {'manifest': record} for label, record in self.evidence['static_products'].items()
        }}
        qualified = {'work': self.evidence['dynamic_work'],
                     'source_sha256': self.source['content_sha256'],
                     'family_completion': False, 'public_support': False,
                     'products': {dynamic_label: self.evidence['dynamic_products'][label]['manifest_sha256']
                                  for label, dynamic_label in execution.PAIRS.items()}}
        product = execution.static_products.product_paths(self.static_work)['primary']
        payload = product / 'libc.a'
        payload.write_bytes(b'judged archive bytes')

        def mutate_after_owner_judge(path):
            payload.write_bytes(b'changed after the complete product judge')
            return qualified

        with patch.object(dynamic, 'ROOT', self.root), \
                patch.object(dynamic, 'validate_receipt', side_effect=mutate_after_owner_judge), \
                patch.object(dynamic, 'read', return_value={'oracle': self.evidence['oracle']}), \
                patch.object(execution.static_products, 'validate_receipt', return_value=static), \
                patch.object(execution.static_products.source_seal, 'seal', return_value=self.source):
            with self.assertRaisesRegex(execution.ExecutionError, 'product.*changed'):
                execution.input_products(self.root, self.request)


if __name__ == '__main__':
    unittest.main()
