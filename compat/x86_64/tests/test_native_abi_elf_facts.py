#!/usr/bin/env python3
"""Closed, source-bound ELF supplement receipt and complete table regressions."""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location('native_abi_elf_facts_test', ROOT / 'compat/x86_64/native_abi_elf_facts.py')
assert SPEC is not None and SPEC.loader is not None
facts = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = facts
SPEC.loader.exec_module(facts)

sys.path.insert(0, str(ROOT))
from compat.x86_64.tests.test_native_abi_inventory import HEADER, SECTIONS, STATIC
import header_callable_inventory as header_authority


UAPI_FILES = {'linux/netlink.h': '1' * 64, 'linux/sockios.h': '2' * 64}
UAPI_MANIFEST_SHA256 = hashlib.sha256(''.join(
    f'{digest}  ./{name}\n' for name, digest in sorted(UAPI_FILES.items())).encode()).hexdigest()


class CompleteElfFactTests(unittest.TestCase):
    def test_authenticated_kernel_exports_are_classified_in_both_installed_products(self):
        project = {'usr/' + row['path'] for row in facts.inventory._header_tree_identity(ROOT / 'include')['files']}
        base = {'inputs': {}}
        for owner, key in (('candidate-static', 'static_product'), ('candidate-dynamic', 'dynamic_product')):
            payloads = dict.fromkeys((*facts.NON_ELF_REQUIRED[owner], *facts.NON_ELF_METADATA[owner],
                                     *(item.relative for item in facts.ARTIFACTS if item.owner == owner),
                                     *project), 'a' * 64)
            payloads.update({'usr/include/crabc-linux-uapi/' + name: digest for name, digest in UAPI_FILES.items()})
            base['inputs'][key] = {'payload_files': payloads}
        with mock.patch.object(header_authority, 'LINUX_UAPI_HEADER_MANIFEST_SHA256', UAPI_MANIFEST_SHA256):
            facts._require_product_artifact_rosters(base)
            for key in ('static_product', 'dynamic_product'):
                base['inputs'][key]['payload_files'][facts.inventory.product_evidence.mallocng.COPYRIGHT] = 'b' * 64
            facts._require_product_artifact_rosters(base)
            base['inputs']['static_product']['payload_files']['share/crabc/mimalloc.COPYRIGHT'] = 'c' * 64
            with self.assertRaisesRegex(facts.inventory.InventoryError,
                                        'candidate-static classified placement roster differs from manifest'):
                facts._require_product_artifact_rosters(base)

    def test_final_exec_and_pie_headers_keep_exact_distinct_type_contracts(self):
        descriptions = {'REL': 'REL (Relocatable file)', 'DYN': 'DYN (Shared object file)',
                        'EXEC': 'EXEC (Executable file)',
                        'PIE': 'DYN (Position-Independent Executable file)'}
        for selected, description in descriptions.items():
            header = HEADER.replace(descriptions['REL'], description)
            observed = facts.inventory.parse_elf_facts(header, SECTIONS, STATIC, expected_type=selected)
            self.assertEqual(observed['header']['identity']['Type'], description)
            self.assertEqual(observed['header_raw'], header)
            for crossed in descriptions:
                if crossed != selected:
                    with self.subTest(selected=selected, crossed=crossed):
                        with self.assertRaises(facts.inventory.InventoryError):
                            facts.inventory.parse_elf_facts(header, SECTIONS, STATIC, expected_type=crossed)
            with self.assertRaises(facts.inventory.InventoryError):
                facts.inventory.parse_elf_facts(header, SECTIONS, '', expected_type=selected)

    def test_complete_shared_fact_join_does_not_accept_an_omitted_symbol_table(self):
        header = HEADER.replace('REL (Relocatable file)', 'DYN (Shared object file)')
        observed = facts.inventory.parse_elf_facts(header, SECTIONS, STATIC, expected_type='DYN')
        self.assertEqual(len(observed['symbol_tables']), 1)
        self.assertEqual(observed['symbol_tables'][0]['section_index'], 3)
        with self.assertRaises(facts.inventory.InventoryError):
            facts.inventory.parse_elf_facts(header, SECTIONS, '', expected_type='DYN')

    def test_closed_roster_preserves_static_and_dynamic_placements(self):
        self.assertEqual(len(facts.ARTIFACTS), 17)
        self.assertEqual(len({row.key for row in facts.ARTIFACTS}), 17)
        self.assertEqual(sum(4 if row.kind == 'archive' else 3 for row in facts.ARTIFACTS), 55)
        for relative in ('usr/lib/crt1.o', 'usr/lib/Scrt1.o', 'usr/lib/crti.o', 'usr/lib/crtn.o', 'usr/lib/libcrabc-builtins.a'):
            owners = {row.owner for row in facts.ARTIFACTS if row.relative == relative}
            self.assertEqual(owners, {'candidate-static', 'candidate-dynamic'})

    def test_versioned_dso_addition_to_product_contract_and_manifest_is_unclassified(self):
        self.require_unclassified_contract_addition('usr/lib/libfuture.so.1')

    def test_arbitrary_elf_filename_addition_to_product_contract_and_manifest_is_unclassified(self):
        self.require_unclassified_contract_addition('usr/lib/runtime-image')

    def require_unclassified_contract_addition(self, relative):
        for owner, contract_name in (('static_product', 'STATIC_REQUIRED'), ('dynamic_product', 'DYNAMIC_REQUIRED')):
            base = {'inputs': {
                'static_product': {'payload_files': dict.fromkeys(facts.inventory.product_evidence.STATIC_REQUIRED, 'a' * 64)},
                'dynamic_product': {'payload_files': dict.fromkeys(facts.inventory.product_evidence.DYNAMIC_REQUIRED, 'b' * 64)},
            }}
            base['inputs'][owner]['payload_files'][relative] = 'c' * 64
            contract = getattr(facts.inventory.product_evidence, contract_name)
            with self.subTest(owner=owner), mock.patch.object(facts.inventory.product_evidence, contract_name, (*contract, relative)):
                with self.assertRaisesRegex(facts.inventory.InventoryError, 'product contract'):
                    facts._require_product_artifact_rosters(base)

    def test_shared_dynsym_and_symtab_both_require_independent_section_rows(self):
        header = HEADER.replace('REL (Relocatable file)', 'DYN (Shared object file)')
        header = header.replace('Number of section headers:         5', 'Number of section headers:         6')
        sections = SECTIONS.replace('5 section headers', '6 section headers')
        sections = sections.replace('.symtab', '.dynsym').replace('SYMTAB', 'DYNSYM')
        sections = sections.replace('Key to Flags:',
            '  [ 5] .symtab           SYMTAB          0000000000000000 000110 0000a8 18      4   3  8\nKey to Flags:')
        dynamic = STATIC.replace("'.symtab'", "'.dynsym'")
        observed = facts.inventory.parse_elf_facts(header, sections, dynamic + STATIC, expected_type='DYN')
        self.assertEqual([(t['name'], t['section_index']) for t in observed['symbol_tables']], [('.dynsym', 3), ('.symtab', 5)])
        with self.assertRaisesRegex(facts.inventory.InventoryError, 'counts differ'):
            facts.inventory.parse_elf_facts(header, sections, dynamic, expected_type='DYN')


# The v1 validation boundary is mocked in these receipt-unit tests; native
# acceptance independently invokes the real reader on sealed products. Artifact,
# raw stream, source-snapshot and supplement replay validation remain real here.
class ElfFactReceiptTests(unittest.TestCase):
    def setUp(self):
        pin = mock.patch.object(header_authority, 'LINUX_UAPI_HEADER_MANIFEST_SHA256', UAPI_MANIFEST_SHA256)
        pin.start()
        self.addCleanup(pin.stop)
        work = ROOT / '.work/x86_64/native-abi-elf-facts-tests'
        work.mkdir(parents=True, exist_ok=True)
        temporary = tempfile.TemporaryDirectory(dir=work)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.output = self.root / 'facts'
        self.output.mkdir()
        self.static = self.root / 'static'
        self.dynamic = self.root / 'dynamic'
        self.base_root = self.root / 'base'
        self.base_root.mkdir()
        self.base_path = self.base_root / 'report.json'
        self.preparation = self.root / 'preparation.json'
        self.preparation.write_text('{}\n')
        self.seal = {'revision': 'a' * 40, 'content_sha256': 'b' * 64, 'clean': True}
        self.base = {'image': 'crabc-core-evidence@sha256:' + 'c' * 64,
                     'collector_execution_source': self.seal,
                     'inputs': {'pinned_musl': {'regular_files': {}}}, 'tools': {},
                     'product_provenance': {'candidate_build': {'revision': 'd' * 40, 'source_content_sha256': 'e' * 64}},
                     'inventories': {'reference': {}, 'candidate': {}}}
        for owner, root, logical, key in (
            ('candidate-static', self.static, facts.inventory.STATIC_PRODUCT_PATH, 'static_product'),
            ('candidate-dynamic', self.dynamic, facts.inventory.DYNAMIC_PRODUCT_PATH, 'dynamic_product'),
        ):
            exported = {'usr/include/crabc-linux-uapi/' + name: digest for name, digest in UAPI_FILES.items()}
            payloads = dict.fromkeys((*facts.NON_ELF_REQUIRED[owner], *facts.NON_ELF_METADATA[owner],
                                      *facts._installed_header_placements(exported)), 'a' * 64)
            payloads.update(exported)
            for item in facts.ARTIFACTS:
                if item.owner != owner:
                    continue
                path = root / item.relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b'same fixture artifact bytes\n')
                payloads[item.relative] = facts.inventory.sha256(path)
            manifest = root / 'share/crabc/manifest.json'
            manifest.parent.mkdir(parents=True)
            manifest.write_text(json.dumps(payloads))
            self.base['inputs'][key] = {'payload_files': payloads,
                'manifest': facts.inventory.file_record(manifest, logical_path=str(logical / 'share/crabc/manifest.json'))}
        for item in facts.ARTIFACTS:
            if item.owner == 'reference':
                path = self.root / item.key
                path.write_bytes(b'reference fixture artifact bytes\n')
                self.base['inputs']['pinned_musl']['regular_files'][item.relative] = facts.inventory._snapshot_regular(
                    self.base_root, path, 'inputs/musl-1.2.6/' + item.relative, str(facts.inventory.MUSL_ROOT / item.relative))
        tool_records = {}
        for name in facts.TOOL_NAMES:
            path = self.root / ('tool-' + name)
            path.write_bytes(b'fixture tool bytes\n')
            path.chmod(0o755)
            logical = str(facts.inventory.TOOL_PATHS[name])
            self.base['tools'][name] = facts.inventory._snapshot_regular(self.base_root, path, 'inputs/tools/' + name, logical)
            tool_records[name] = facts.inventory._snapshot_regular(self.output, path, 'inputs/tools/' + name, logical)
        dynamic = STATIC.replace("'.symtab'", "'.dynsym'").replace('<OS specific>: 12', 'NOTYPE').replace('<processor specific>: 13', 'GLOBAL')
        public = facts.inventory.parse_dynamic_symbols(dynamic)
        self.base['inventories']['reference']['shared'] = {'dynamic_symbols': public}
        self.base['inventories']['candidate']['shared'] = {'dynamic_symbols': public}
        self.base['inventories']['candidate']['loader'] = {'dynamic_symbols': public}
        self.base_path.write_bytes(facts.inventory._stable_json(self.base))
        source_records = facts._snapshot_sources(self.output)
        base_snapshot = facts.inventory._snapshot_regular(self.output, self.base_path, 'inputs/base-inventory-report.json', str(facts.BASE_REPORT))
        artifacts = facts._artifact_records(self.base, self.static, self.dynamic)
        commands, projected = {}, {}
        for item in facts.ARTIFACTS:
            artifact = artifacts[item.key]
            if item.kind == 'archive':
                def wrap(text):
                    return ''.join(f"\nFile: {artifact['identity']['path']}(same.o)\n{text}" for _ in range(2))
                raw = {'members': 'same.o\nsame.o\n', 'header': wrap(HEADER), 'sections': wrap(SECTIONS), 'symbols': wrap(STATIC)}
            elif item.elf_type == 'DYN':
                raw = {'header': HEADER.replace('REL (Relocatable file)', 'DYN (Shared object file)'),
                       'sections': SECTIONS.replace('.symtab', '.dynsym').replace('SYMTAB', 'DYNSYM'), 'symbols': dynamic}
            else:
                raw = {'header': HEADER, 'sections': SECTIONS, 'symbols': STATIC}
            for suffix, tool, flag in facts._command_specs(item):
                key = f'{item.key}-{suffix}'
                commands[key] = {'key': key, 'tool': tool, 'tool_identity': tool_records[tool],
                    'argv': [str(facts.inventory.TOOL_PATHS[tool]), flag, artifact['identity']['path']],
                    'cwd': '/workspace', 'artifact_key': item.key, 'artifact_before': artifact['identity'],
                    'artifact_after': artifact['identity'], 'collector_execution_source': self.seal,
                    'environment': dict(facts.inventory.TOOL_ENVIRONMENT), 'returncode': 0,
                    'stdout': facts.inventory._write_raw(self.output, key + '.stdout', raw[suffix]),
                    'stderr': facts.inventory._write_raw(self.output, key + '.stderr', '')}
            projected[item.key] = facts._project(item, raw, artifact, self.base)
        self.report = {'schema': facts.SCHEMA, 'target': facts.inventory.TARGET, 'image': self.base['image'],
            'status': dict(facts.STATUS), 'collector_execution_source': self.seal, 'collector_sources': source_records,
            'base_inventory': facts._base_binding(self.output, base_snapshot, self.base_path, self.base),
            'artifacts': artifacts, 'tools': tool_records, 'commands': commands, 'facts': projected}
        self.path = self.output / 'report.json'
        self.source_mock = mock.patch.object(facts.inventory, 'collector_source_seal', return_value=self.seal)
        self.source_mock.start()
        self.addCleanup(self.source_mock.stop)
        self.real_base_reader = facts.inventory.validate_report
        self.base_mock = mock.patch.object(facts.inventory, 'validate_report', return_value=self.base)
        self.validated_base = self.base_mock.start()
        self.addCleanup(self.base_mock.stop)

    def replay(self, report=None):
        self.path.write_bytes(facts.inventory._stable_json(self.report if report is None else report))
        return facts.validate_report(self.path, base_inventory=self.base_path, static_product=self.static,
                                     dynamic_product=self.dynamic, static_preparation=self.preparation)

    def test_valid_report_replays_full_rows_and_duplicate_member_occurrences(self):
        observed = self.replay()
        self.assertEqual(len(observed['artifacts']), 17)
        self.assertEqual(len(observed['commands']), 55)
        self.assertEqual([m['member_occurrence'] for m in observed['facts']['candidate-static']], [0, 1])
        rows = observed['facts']['candidate-shared']['symbol_tables'][0]['rows']
        self.assertTrue(any(row['visibility'] == 'HIDDEN' for row in rows))
        self.assertTrue(any(row['section_index'] == 'UND' and row['name'] is not None for row in rows))
        self.validated_base.assert_called_once_with(self.base_path, static_product=self.static,
                                                     dynamic_product=self.dynamic, static_preparation=self.preparation)

    def test_entire_manifest_requires_exact_elf_non_elf_metadata_and_header_placements(self):
        for product in ('static_product', 'dynamic_product'):
            original = dict(self.base['inputs'][product]['payload_files'])
            for relative in ('usr/lib/libfuture.so.1', 'usr/lib/runtime-image',
                             'share/crabc/unclassified.json', 'usr/include/unclassified.h', 'usr/lib/crt1.o',
                             'usr/include/stdio.h', 'share/crabc/crt.provenance.json'):
                payloads = dict(original)
                if relative in payloads:
                    del payloads[relative]
                else:
                    payloads[relative] = 'f' * 64
                self.base['inputs'][product]['payload_files'] = payloads
                with self.subTest(product=product, relative=relative), self.assertRaisesRegex(
                        facts.inventory.InventoryError, 'classified placement roster differs from manifest'):
                    self.replay()
            self.base['inputs'][product]['payload_files'] = original

    def test_kernel_export_names_hashes_and_complete_roster_are_authenticated_per_product(self):
        for product in ('static_product', 'dynamic_product'):
            original = dict(self.base['inputs'][product]['payload_files'])
            for change in ('missing', 'renamed', 'added', 'bytes'):
                payloads = dict(original)
                relative = 'usr/include/crabc-linux-uapi/linux/netlink.h'
                if change == 'missing':
                    del payloads[relative]
                elif change == 'renamed':
                    payloads['usr/include/crabc-linux-uapi/linux/unclassified.h'] = payloads.pop(relative)
                elif change == 'added':
                    payloads['usr/include/crabc-linux-uapi/linux/unclassified.h'] = '3' * 64
                else:
                    payloads[relative] = '4' * 64
                self.base['inputs'][product]['payload_files'] = payloads
                with self.subTest(product=product, change=change), self.assertRaisesRegex(
                        facts.inventory.InventoryError, 'Linux UAPI export roster or bytes differ'):
                    self.replay()
            self.base['inputs'][product]['payload_files'] = original

    def test_duplicate_required_contract_placement_is_rejected(self):
        contract = facts.inventory.product_evidence.DYNAMIC_REQUIRED
        with mock.patch.object(facts.inventory.product_evidence, 'DYNAMIC_REQUIRED', (*contract, contract[0])):
            with self.assertRaisesRegex(facts.inventory.InventoryError, 'product contract'):
                self.replay()

    def test_rebound_numeric_base_status_is_rejected_by_real_v1_reader(self):
        base = copy.deepcopy(self.base)
        base.update(schema=facts.inventory.SCHEMA, target=facts.inventory.TARGET,
                    collector_sources={}, header_closure={}, commands={}, triage={})
        base['status'] = {'classification': 'measurement-only-not-compatibility-or-promotion',
                          'family_completion': False, 'promotion_ready': False, 'public_support': 0}
        self.base_path.write_bytes(facts.inventory._stable_json(base))
        retained = self.output / 'inputs/base-inventory-report.json'
        retained.write_bytes(self.base_path.read_bytes())
        snapshot = self.report['base_inventory']['report']
        snapshot['original'] = facts.inventory.file_record(self.base_path, logical_path=str(facts.BASE_REPORT))
        snapshot['retained'] = facts.inventory.file_record(retained, logical_path='inputs/base-inventory-report.json')
        with mock.patch.object(facts.inventory, 'validate_report', self.real_base_reader), mock.patch.object(
                facts.inventory, '_validate_collector_source_seal'):
            with self.assertRaisesRegex(facts.inventory.InventoryError, 'inventory status drifted'):
                self.replay()

    def test_json_boolean_and_numeric_substitutions_are_not_equivalent_receipts(self):
        for change in ('status', 'row-index', 'raw-size'):
            report = copy.deepcopy(self.report)
            if change == 'status':
                report['status']['public_support'] = 0
            elif change == 'row-index':
                report['facts']['candidate-shared']['symbol_tables'][0]['rows'][0]['row_index'] = False
            else:
                report['commands']['candidate-shared-header']['stderr']['size'] = False
            with self.subTest(change=change), self.assertRaises(facts.inventory.InventoryError):
                self.replay(report)

    def test_missing_extra_and_duplicate_fact_rosters_are_rejected(self):
        for change in ('artifact-missing', 'artifact-extra', 'command-missing', 'command-extra', 'facts-missing', 'member-duplicate', 'row-dropped'):
            report = copy.deepcopy(self.report)
            if change == 'artifact-missing':
                del report['artifacts']['dynamic-builtins']
            elif change == 'artifact-extra':
                report['artifacts']['unselected'] = report['artifacts']['candidate-static']
            elif change == 'command-missing':
                del report['commands']['dynamic-builtins-symbols']
            elif change == 'command-extra':
                report['commands']['invented-command'] = report['commands']['candidate-shared-symbols']
            elif change == 'facts-missing':
                del report['facts']['static-crti.o']
            elif change == 'member-duplicate':
                report['facts']['candidate-static'].append(report['facts']['candidate-static'][0])
            else:
                report['facts']['candidate-shared']['symbol_tables'][0]['rows'].pop(3)
            with self.subTest(change=change), self.assertRaises(facts.inventory.InventoryError):
                self.replay(report)

    def test_source_build_and_command_authority_substitutions_are_rejected(self):
        for change in ('collector', 'build', 'argv', 'environment', 'tool', 'placement', 'returncode', 'raw-path'):
            report = copy.deepcopy(self.report)
            command = report['commands']['static-crt1.o-header']
            if change == 'collector':
                command['collector_execution_source']['revision'] = 'f' * 40
            elif change == 'build':
                report['base_inventory']['candidate_build']['revision'] = self.seal['revision']
            elif change == 'argv':
                command['argv'][1] = '-sW'
            elif change == 'environment':
                command['environment']['LC_ALL'] = 'en_US.UTF-8'
            elif change == 'tool':
                command['tool_identity']['original']['sha256'] = '0' * 64
            elif change == 'placement':
                command['artifact_before'] = report['artifacts']['dynamic-crt1.o']['identity']
            elif change == 'returncode':
                command['returncode'] = 1
            else:
                command['stderr'] = report['commands']['dynamic-crt1.o-header']['stderr']
            with self.subTest(change=change), self.assertRaises(facts.inventory.InventoryError):
                self.replay(report)

    def test_raw_hash_rebinding_cannot_admit_a_truncated_legend(self):
        report = copy.deepcopy(self.report)
        key = 'candidate-shared-sections'
        path = self.output / report['commands'][key]['stdout']['path']
        lines = path.read_text().splitlines()
        title = lines.index('Key to Flags:')
        report['commands'][key]['stdout'] = facts.inventory._write_raw(self.output, key + '.stdout', '\n'.join(lines[:title + 2]) + '\n')
        with self.assertRaisesRegex(facts.inventory.InventoryError, 'legend'):
            self.replay(report)

    def test_nonempty_diagnostics_are_rejected_even_with_success_and_matching_hash(self):
        report = copy.deepcopy(self.report)
        key = 'candidate-static-header'
        report['commands'][key]['stderr'] = facts.inventory._write_raw(self.output, key + '.stderr', 'readelf: unsupported member\n')
        with self.assertRaisesRegex(facts.inventory.InventoryError, 'diagnostic'):
            self.replay(report)

    def test_stale_base_source_or_failed_v1_validation_cannot_be_resealed(self):
        stale = copy.deepcopy(self.base)
        stale['collector_execution_source']['content_sha256'] = 'f' * 64
        self.validated_base.return_value = stale
        with self.assertRaisesRegex(facts.inventory.InventoryError, 'same-current-collector'):
            self.replay()
        self.validated_base.side_effect = facts.inventory.InventoryError('base product receipt rejected')
        with self.assertRaisesRegex(facts.inventory.InventoryError, 'base product receipt rejected'):
            self.replay()

    def test_substituted_base_report_or_product_bytes_are_rejected(self):
        self.base_path.write_text('{}\n')
        with self.assertRaisesRegex(facts.inventory.InventoryError, 'base inventory report changed'):
            self.replay()
        self.base_path.write_bytes(facts.inventory._stable_json(self.base))
        (self.dynamic / 'usr/lib/crt1.o').write_bytes(b'different bytes')
        with self.assertRaisesRegex(facts.inventory.InventoryError, 'payload identity'):
            self.replay()

    def test_host_replay_never_runs_an_elf_inspection_command(self):
        with mock.patch.object(facts.subprocess, 'run', side_effect=AssertionError('native tool invoked by replay')):
            self.replay()

    def test_duplicate_json_keys_are_rejected_before_projection(self):
        self.path.write_text('{"schema":"first","schema":"second"}\n')
        with self.assertRaises(facts.inventory.InventoryError):
            facts.validate_report(self.path, base_inventory=self.base_path, static_product=self.static,
                                  dynamic_product=self.dynamic, static_preparation=self.preparation)


if __name__ == '__main__':
    unittest.main()
