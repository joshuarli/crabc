#!/usr/bin/env python3
"""Pinned ordinary-link regressions for ``owned_static_link_authority``.

The freestanding RuntimeV1 fixture supplies real normal and TLS links. The
merged-constant fixture supplies a selected archive member and its LLD output;
negative cases alter copies of those physical ELF bytes.
"""

from __future__ import annotations

import os
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

TEST_ENVIRONMENT = "image"

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from scripts.rust_toolchain import pinned_toolchain


SOURCE_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE_DIR))

from loader_debug_abi_evidence import ARCH, Elf
from owned_syscall_alias_authority import archive_members, require_static_function_map
from owned_syscall_alias_contract_reader import ALIASES
from owned_static_link_authority import (
    StaticFunctionContract,
    StaticLinkAuthorityError,
    elf_bytes,
    require_static_functions,
    section_name,
    static_undefined_bindings,
)


@unittest.skipUnless(Path('/opt/musl-1.2.6/.crabc-oracle').is_file(), 'requires the pinned native image')
class MoldStaticFunctionTests(unittest.TestCase):
    def test_mold_map_binds_source_and_final_function_bytes(self):
        compiler, linker = shutil.which('cc'), shutil.which('mold')
        if compiler is None or linker is None:
            self.skipTest('native compiler and mold are required')
        parent = SOURCE_DIR.parents[1] / '.work/x86_64/tmp'
        parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=parent) as temporary:
            root = Path(temporary)
            source, obj, executable, link_map = (root / name for name in ('probe.s', 'probe.o', 'probe', 'probe.map'))
            source.write_text('.text\n.globl selected\n.type selected,@function\nselected: ret\n.size selected,.-selected\n'
                              '.globl _start\n.type _start,@function\n_start: ret\n.size _start,.-_start\n')
            subprocess.run([compiler, '-c', str(source), '-o', str(obj)], check=True, capture_output=True)
            subprocess.run([linker, '-static', '-e', '_start', '-Map=' + str(link_map), str(obj), '-o', str(executable)],
                           check=True, capture_output=True)
            contract = StaticFunctionContract('selected', str(obj), 'GLOBAL', 'DEFAULT', 'LOCAL', 'DEFAULT')
            require_static_functions(link_map, executable, {str(obj): obj}, [contract])

            link_map.write_text(link_map.read_text().replace(str(obj) + ':(.text)', '/foreign.o:(.text)'))
            with self.assertRaisesRegex(StaticLinkAuthorityError, 'untraced input'):
                require_static_functions(link_map, executable, {str(obj): obj}, [contract])

    def test_mold_unrelaxed_initial_exec_tls_uses_the_selected_got_value(self):
        compiler, linker = shutil.which('cc'), shutil.which('mold')
        if compiler is None or linker is None:
            self.skipTest('native compiler and mold are required')
        parent = SOURCE_DIR.parents[1] / '.work/x86_64/tmp'
        parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=parent) as temporary:
            root = Path(temporary)
            source, obj, executable, link_map = (root / name for name in ('tls.s', 'tls.o', 'tls', 'tls.map'))
            arm = ('.section .tdata,"awT",%progbits\n.globl fixture_tls\n.type fixture_tls,%tls_object\n'
                   'fixture_tls: .quad 1\n.size fixture_tls,8\n.text\n.globl selected\n'
                   '.type selected,%function\nselected: adrp x0,:gottprel:fixture_tls\n'
                   'ldr x0,[x0,:gottprel_lo12:fixture_tls]\nret\n'
                   '.size selected,.-selected\n.globl _start\n.type _start,%function\n_start: ret\n'
                   '.size _start,.-_start\n')
            x86 = ('.section .tdata,"awT",@progbits\n.globl fixture_tls\n.type fixture_tls,@tls_object\n'
                              'fixture_tls: .quad 1\n.size fixture_tls,8\n.text\n.globl selected\n'
                              '.type selected,@function\nselected: mov fixture_tls@gottpoff(%rip),%rax\nret\n'
                              '.size selected,.-selected\n.globl _start\n.type _start,@function\n_start: ret\n'
                              '.size _start,.-_start\n')
            source.write_text(arm if ARCH == 'aarch64' else x86)
            subprocess.run([compiler, '-c', str(source), '-o', str(obj)], check=True, capture_output=True)
            subprocess.run([linker, '-static', '--no-relax', '-e', '_start', '-Map=' + str(link_map), str(obj), '-o', str(executable)],
                           check=True, capture_output=True)
            contract = StaticFunctionContract('selected', str(obj), 'GLOBAL', 'DEFAULT', 'LOCAL', 'DEFAULT')
            require_static_functions(link_map, executable, {str(obj): obj}, [contract])
            image = Elf(executable)
            got = next(section for section in image.sections if section_name(image, section) == '.got')
            data = bytearray(executable.read_bytes())
            data[got[4]:got[4] + got[5]] = bytes(got[5])
            executable.write_bytes(data)
            with self.assertRaisesRegex(StaticLinkAuthorityError, 'static TLS target lacks'):
                require_static_functions(link_map, executable, {str(obj): obj}, [contract])


@unittest.skipUnless(Path(f'/opt/rustup/toolchains/{pinned_toolchain()}-x86_64-unknown-linux-musl/bin/rustc').is_file(),
                     'requires the pinned native compiler and LLVM linker')
class StaticUndefinedBindingTests(unittest.TestCase):
    """Real TLS relaxation keeps metadata without a final symbol operand."""

    @classmethod
    def setUpClass(cls):
        cls.work = SOURCE_DIR.parents[1] / '.work/x86_64/static-undefined-bindings'
        cls.work.mkdir(parents=True, exist_ok=True)
        cls.commands = []
        sysroot = Path(subprocess.check_output(['rustc', '--print', 'sysroot'], text=True).strip())
        cls.linker = sysroot / 'lib/rustlib/x86_64-unknown-linux-musl/bin/gcc-ld/ld.lld'
        (cls.work / 'tls.c').write_text('__thread int fixture_value = 1;\n'
                                       'int fixture_tls_value(void) { return fixture_value; }\n')
        (cls.work / 'start.S').write_text('''.section .text.start,"ax",@progbits
.globl _start
.type _start,@function
_start: lea fixture_tls_value(%rip),%rax
mov $60,%eax
xor %edi,%edi
syscall
.size _start,.-_start
.section .text.dead,"ax",@progbits
.globl discarded_call
.type discarded_call,@function
discarded_call: call ordinary_unprovided
ret
.size discarded_call,.-discarded_call
.section .note.GNU-stack,"",@progbits
''')
        cls.run_command(['gcc', '-fPIC', '-ffunction-sections', '-fdata-sections', '-c',
                         str(cls.work / 'tls.c'), '-o', str(cls.work / 'tls.o')], 'compile-tls')
        cls.run_command(['gcc', '-c', str(cls.work / 'start.S'), '-o', str(cls.work / 'start.o')], 'compile-start')
        for mode in ('static', 'static-pie'):
            cls.run_command(cls.link_command(mode, ['start.o', 'tls.o']), 'link-' + mode)
            cls.run_command([str(cls.work / mode)], 'run-' + mode)
            for name in ('start.o', 'tls.o', mode):
                for option, label in (('-sW', 'symbols'), ('-rW', 'relocations'), ('-SW', 'sections'),
                                      ('-dW', 'dynamic'), ('-lW', 'programs')):
                    cls.run_command(['readelf', option, str(cls.work / name)], name + '-' + label)
        (cls.work / 'weak.S').write_text('''.text
.globl _start
.type _start,@function
.weak optional_unprovided
_start: call optional_unprovided
ret
.size _start,.-_start
.section .note.GNU-stack,"",@progbits
''')
        cls.run_command(['gcc', '-c', str(cls.work / 'weak.S'), '-o', str(cls.work / 'weak.o')], 'compile-weak')
        cls.run_command(cls.link_command('referenced-weak', ['weak.o']) + ['--emit-relocs'], 'link-weak')
        (cls.work / 'hidden-address.S').write_text('''.text
.globl _start
.type _start,@function
.weak optional_hidden_address
.hidden optional_hidden_address
_start: lea optional_hidden_address(%rip),%rax
test %rax,%rax
setne %dil
movzbl %dil,%edi
mov $60,%eax
syscall
.size _start,.-_start
.section .note.GNU-stack,"",@progbits
''')
        cls.run_command(['gcc', '-c', str(cls.work / 'hidden-address.S'),
                         '-o', str(cls.work / 'hidden-address.o')], 'compile-hidden-address')
        for mode in ('hidden-address', 'hidden-address-relocations'):
            command = cls.link_command(mode, ['hidden-address.o'])
            if mode.endswith('relocations'):
                command.append('--emit-relocs')
            cls.run_command(command, 'link-' + mode)
            cls.run_command(['readelf', '-sWr', str(cls.work / mode)], mode + '-metadata')
        export_source = (cls.work / 'start.S').read_text().split('.section .text.dead')[0]
        (cls.work / 'export-start.S').write_text(export_source + '.section .note.GNU-stack,"",@progbits\n')
        cls.run_command(['gcc', '-c', str(cls.work / 'export-start.S'), '-o', str(cls.work / 'export-start.o')],
                        'compile-export-start')
        command = cls.link_command('static-pie', ['export-start.o', 'tls.o'])
        command = [item.replace(str(cls.work / 'static-pie'), str(cls.work / 'exported-pie')) for item in command]
        cls.run_command(command + ['--export-dynamic'], 'link-exported-pie')
        inputs = {name: hashlib.sha256((cls.work / name).read_bytes()).hexdigest()
                  for name in ('start.S', 'start.o', 'tls.c', 'tls.o', 'weak.S', 'weak.o',
                               'export-start.S', 'export-start.o')}
        (cls.work / 'inputs.json').write_text(json.dumps(inputs, indent=2, sort_keys=True) + '\n')

    @classmethod
    def link_command(cls, mode, inputs):
        return [str(cls.linker), '-static', *(['-pie'] if mode == 'static-pie' else []),
                '--no-dynamic-linker', '--no-undefined', '--gc-sections', '-e', '_start', '--trace',
                '-Map=' + str(cls.work / (mode + '.map')),
                *[str(cls.work / name) for name in inputs], '-o', str(cls.work / mode)]

    @classmethod
    def run_command(cls, command, label):
        result = subprocess.run(command, capture_output=True, text=True)
        cls.commands.append({'argv': command, 'status': result.returncode,
                             'stdout': result.stdout, 'stderr': result.stderr})
        (cls.work / 'commands.json').write_text(json.dumps(cls.commands, indent=2) + '\n')
        if result.returncode:
            raise AssertionError(result.stderr)

    def test_relaxed_tls_rows_are_inert_in_both_static_modes(self):
        source = Elf(self.work / 'tls.o')
        source_calls = []
        for table in source.sections:
            if table[1] != 4: continue
            for offset in range(0, table[5], 24):
                _, info, _ = source.unpack('<QQq', table[4] + offset)
                row = source.symbol_row(table[6], info >> 32)
                if row['name'] == '__tls_get_addr': source_calls.append(info & 0xffffffff)
        self.assertEqual(source_calls, [4])
        for mode in ('static', 'static-pie'):
            with self.subTest(mode=mode):
                proof = static_undefined_bindings(self.work / mode)
                self.assertEqual(proof['required_bindings'], [])
                self.assertEqual([row['symbol']['name'] for row in proof['inert_symtab_rows']], ['__tls_get_addr'])
                self.assertEqual(proof['relocation_sections'], [])
                self.assertEqual(proof['dynamic_section'] is None, mode == 'static')
                self.assertEqual((self.work / (mode + '.map')).read_text().count('.text.dead'), 0)
                linked = next(row for row in self.commands if row['argv'] == self.link_command(mode, ['start.o', 'tls.o']))
                self.assertEqual(linked['stdout'].splitlines(), [str(self.work / name) for name in ('start.o', 'tls.o')])
                (self.work / (mode + '.bindings.json')).write_text(json.dumps(proof, indent=2, sort_keys=True) + '\n')

    def test_any_retained_undefined_relocation_requires_binding(self):
        proof = static_undefined_bindings(self.work / 'referenced-weak')
        self.assertEqual([row['symbol']['name'] for row in proof['required_bindings']], ['optional_unprovided'])
        self.assertEqual(proof['inert_symtab_rows'], [])
        self.assertTrue(proof['relocation_sections'])

    def test_local_hidden_undefined_address_is_inert_without_operands(self):
        image = Elf(self.work / 'hidden-address')
        symbols = [image.symbol_row(index, number)
                   for index, table in enumerate(image.sections) if table[1] == 2
                   for number in range(table[5] // 24)
                   if image.symbol_row(index, number)['name'] == 'optional_hidden_address']
        self.assertEqual([(row['binding'], row['visibility'], row['section'], row['value'], row['size'])
                          for row in symbols], [('LOCAL', 'HIDDEN', 0, 0, 0)])
        proof = static_undefined_bindings(self.work / 'hidden-address')
        self.assertEqual(proof['required_bindings'], [])
        self.assertEqual([row['symbol']['name'] for row in proof['inert_symtab_rows']],
                         ['optional_hidden_address'])
        self.run_command([str(self.work / 'hidden-address')], 'run-hidden-address')
        (self.work / 'hidden-address.bindings.json').write_text(json.dumps(proof, indent=2) + '\n')

    def test_local_hidden_undefined_relocation_stays_required(self):
        proof = static_undefined_bindings(self.work / 'hidden-address-relocations')
        self.assertEqual([(row['symbol']['name'], row['symbol']['binding'])
                          for row in proof['required_bindings']], [('optional_hidden_address', 'LOCAL')])
        self.assertEqual(proof['inert_symtab_rows'], [])
        self.assertTrue(proof['relocation_sections'])

    def test_strict_link_refuses_a_live_strong_undefined_call(self):
        source = (self.work / 'weak.S').read_text().replace('.weak optional_unprovided', '.globl optional_unprovided')
        (self.work / 'strong.S').write_text(source)
        self.run_command(['gcc', '-c', str(self.work / 'strong.S'), '-o', str(self.work / 'strong.o')], 'compile-strong')
        for mode in ('live-static', 'static-pie'):
            command = self.link_command(mode, ['strong.o'])
            command[command.index('-o') + 1] = str(self.work / ('rejected-' + mode))
            command = [('-Map=' + str(self.work / ('rejected-' + mode + '.map'))) if item.startswith('-Map=')
                       else item for item in command]
            result = subprocess.run(command, capture_output=True, text=True)
            self.commands.append({'argv': command, 'status': result.returncode,
                                  'stdout': result.stdout, 'stderr': result.stderr})
            (self.work / 'commands.json').write_text(json.dumps(self.commands, indent=2) + '\n')
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('undefined symbol: optional_unprovided', result.stderr)

    def test_undefined_dynamic_exposure_requires_binding_without_a_relocation(self):
        image = Elf(self.work / 'exported-pie')
        index, table = next((index, table) for index, table in enumerate(image.sections) if table[1] == 11)
        number = next(number for number in range(table[5] // 24)
                      if image.symbol_row(index, number)['name'] == '_start')
        changed = bytearray(image.data)
        offset = table[4] + number * 24
        struct.pack_into('<HQQ', changed, offset + 6, 0, 0, 0)
        output = self.work / 'undefined-dynamic-exposure'
        output.write_bytes(changed)
        proof = static_undefined_bindings(output)
        self.assertIn('_start', [row['symbol']['name'] for row in proof['required_bindings']])
        self.assertFalse(any(row['symbol']['name'] == '_start' for row in proof['inert_symtab_rows']))

    def test_missing_or_malformed_sections_never_prove_absence(self):
        for case in ('no sections', 'no names', 'truncated section', 'bad relocation link',
                     'bad relocation size', 'hidden relocation', 'missing dynamic section', 'wrong dynamic segment'):
            with self.subTest(case=case):
                path = self.work / ('referenced-weak' if 'relocation' in case else
                                    'static-pie' if 'dynamic' in case else 'static')
                image = Elf(path)
                changed = bytearray(image.data)
                section_offset = struct.unpack_from('<Q', changed, 40)[0]
                if case == 'no sections': struct.pack_into('<H', changed, 60, 0)
                elif case == 'no names': struct.pack_into('<H', changed, 62, len(image.sections))
                elif case == 'truncated section':
                    struct.pack_into('<Q', changed, section_offset + 64 + 32, len(changed) + 1)
                elif 'relocation' in case:
                    index, row = next((index, row) for index, row in enumerate(image.sections) if row[1] == 4)
                    offset = section_offset + index * 64
                    if case == 'bad relocation link': struct.pack_into('<I', changed, offset + 40, len(image.sections))
                    elif case == 'bad relocation size': struct.pack_into('<Q', changed, offset + 32, row[5] + 1)
                    else: struct.pack_into('<I', changed, offset + 4, 1)
                elif case == 'missing dynamic section':
                    index = next(index for index, row in enumerate(image.sections) if row[1] == 6)
                    struct.pack_into('<I', changed, section_offset + index * 64 + 4, 1)
                else:
                    index = next(index for index, row in enumerate(image.programs) if row[0] == 2)
                    offset = struct.unpack_from('<Q', changed, 32)[0] + index * 56
                    struct.pack_into('<Q', changed, offset + 8, image.programs[index][2] + 8)
                output = self.work / ('malformed-' + case.replace(' ', '-'))
                output.write_bytes(changed)
                with self.assertRaises(StaticLinkAuthorityError):
                    static_undefined_bindings(output)


class OwnedStaticLinkAuthorityTlsFreeTests(unittest.TestCase):
    """Exercise real LLD outputs, not edited ELF fields or relocation tables."""

    @classmethod
    def setUpClass(cls) -> None:
        value = os.environ.get("CRABC_STATIC_LINK_AUTHORITY_FIXTURE_DIR")
        if not value:
            raise unittest.SkipTest("set CRABC_STATIC_LINK_AUTHORITY_FIXTURE_DIR to a pinned LLD fixture")
        cls.fixture = Path(value).resolve()
        cls.container_fixture = os.environ.get(
            "CRABC_STATIC_LINK_AUTHORITY_CONTAINER_FIXTURE_DIR",
            "/workspace/.work/x86_64/static-link-authority-tls-free",
        )
        for name in (
            "normal", "normal.o", "normal.map", "normal-tls", "normal-tls.map", "tls.o",
            "absent", "absent.o", "absent.map",
            "unknown-weak", "unknown-weak.o", "unknown-weak.map",
            "wrong-relocation", "wrong-relocation.o", "wrong-relocation.map",
            "tls-relocation", "tls-relocation.o", "tls-relocation.map",
            "inputs/crabc-dynamic-attach.o",
        ):
            path = cls.fixture / name
            if not path.is_file() or path.is_symlink():
                raise AssertionError(f"ordinary static-link fixture is missing: {path}")

    @property
    def attachment_owner(self) -> str:
        return self.container_fixture + "/inputs/crabc-dynamic-attach.o"

    @property
    def contracts(self) -> tuple[StaticFunctionContract, ...]:
        return self.contracts_for(self.attachment_owner)

    @staticmethod
    def contracts_for(owner: str) -> tuple[StaticFunctionContract, ...]:
        return (
            StaticFunctionContract(
                "__crabc_x86_loader_tls_runtime_v1_attach", owner,
                "GLOBAL", "DEFAULT", "GLOBAL", "DEFAULT",
            ),
            StaticFunctionContract(
                "__crabc_x86_loader_tls_runtime_v1_record", owner,
                "GLOBAL", "HIDDEN", "LOCAL", "HIDDEN",
            ),
        )

    def admitted(self, include_tls: bool = False) -> dict[str, Path]:
        admitted = {
            self.container_fixture + "/normal.o": self.fixture / "normal.o",
            self.attachment_owner: self.fixture / "inputs/crabc-dynamic-attach.o",
        }
        if include_tls:
            admitted[self.container_fixture + "/tls.o"] = self.fixture / "tls.o"
        return admitted

    @staticmethod
    def tls_rows(path: Path) -> tuple[list[tuple[int, ...]], list[tuple[int, ...]]]:
        elf = Elf(path)
        return (
            [program for program in elf.programs if program[0] == 7],
            [section for section in elf.sections if section[2] & 0x400],
        )

    @staticmethod
    def named_symbols(path: Path, name: str) -> list[dict[str, object]]:
        elf = Elf(path)
        rows = []
        for table_index, table in enumerate(elf.sections):
            if table[1] != 2:
                continue
            for number in range(table[5] // 24):
                row = elf.symbol_row(table_index, number)
                if row["name"] == name:
                    rows.append(row)
        return rows

    def test_selected_normal_static_link_without_tls_is_proved(self) -> None:
        """A selected freestanding attach link has neither TLS form nor geometry."""
        programs, sections = self.tls_rows(self.fixture / "normal")
        self.assertEqual(programs, [])
        self.assertEqual(sections, [])
        with mock.patch("subprocess.Popen", side_effect=AssertionError("static authority spawned a process")):
            require_static_functions(
                self.fixture / "normal.map", self.fixture / "normal",
                self.admitted(), self.contracts,
            )

    def test_selected_static_tls_geometry_stays_required(self) -> None:
        """A genuine selected ``__thread`` input still uses the full TLS proof."""
        programs, sections = self.tls_rows(self.fixture / "normal-tls")
        self.assertEqual(len(programs), 1)
        self.assertTrue(sections)
        require_static_functions(
            self.fixture / "normal-tls.map", self.fixture / "normal-tls",
            self.admitted(include_tls=True), self.contracts,
        )

    def test_selected_tls_input_cannot_be_verified_against_a_tls_free_output(self) -> None:
        """TLS-free admission never skips geometry for a mapped TLS contribution."""
        with self.assertRaisesRegex(StaticLinkAuthorityError, "selected TLS input"):
            require_static_functions(
                self.fixture / "normal-tls.map", self.fixture / "normal",
                self.admitted(include_tls=True), self.contracts,
            )

    def test_selected_absent_weak_descriptor_proves_its_zero_got_slot(self) -> None:
        """The exact selected weak RuntimeV1 descriptor is an initialized zero GOT target."""
        descriptor = "__crabc_x86_64_loader_tls_runtime_v1"
        expected = [{
            "name": descriptor, "type": "0", "binding": "WEAK", "visibility": "DEFAULT",
            "section": 0, "value": 0, "size": 0, "version_index": 1,
        }]
        self.assertEqual(self.named_symbols(self.fixture / "inputs/crabc-dynamic-attach.o", descriptor), expected)
        self.assertEqual(self.named_symbols(self.fixture / "absent", descriptor), expected)
        require_static_functions(
            self.fixture / "absent.map", self.fixture / "absent", {
                self.container_fixture + "/absent.o": self.fixture / "absent.o",
                self.attachment_owner: self.fixture / "inputs/crabc-dynamic-attach.o",
            }, self.contracts,
        )

    def test_unknown_weak_undefined_target_is_not_a_zero_got_fallback(self) -> None:
        """A separate ordinary weak undefined name cannot inherit descriptor treatment."""
        owner = self.container_fixture + "/unknown-weak.o"
        with self.assertRaisesRegex(StaticLinkAuthorityError, "no unique selected definition"):
            require_static_functions(
                self.fixture / "unknown-weak.map", self.fixture / "unknown-weak", {
                    owner: self.fixture / "unknown-weak.o",
                }, self.contracts_for(owner),
            )

    def test_exact_weak_descriptor_requires_gotpcrel_minus_four(self) -> None:
        """The descriptor exception remains a zero GOT slot proof, never a direct zero target."""
        owner = self.container_fixture + "/wrong-relocation.o"
        with self.assertRaisesRegex(StaticLinkAuthorityError, "exact GOTPCREL relocation"):
            require_static_functions(
                self.fixture / "wrong-relocation.map", self.fixture / "wrong-relocation", {
                    owner: self.fixture / "wrong-relocation.o",
                }, self.contracts_for(owner),
            )

    def test_tls_relocation_cannot_use_tls_free_admission(self) -> None:
        """A mapped weak TLS relocation needs geometry even without a TLS input section."""
        owner = self.container_fixture + "/tls-relocation.o"
        programs, sections = self.tls_rows(self.fixture / "tls-relocation")
        self.assertEqual(programs, [])
        self.assertEqual(sections, [])
        with self.assertRaisesRegex(StaticLinkAuthorityError, "selected TLS relocation"):
            require_static_functions(
                self.fixture / "tls-relocation.map", self.fixture / "tls-relocation", {
                    owner: self.fixture / "tls-relocation.o",
                }, self.contracts_for(owner),
            )


class OwnedStaticLinkAuthorityCrossMemberTests(unittest.TestCase):
    """A selected function may reference hidden symbols from a sibling input.

    The installed static ``libc.a`` has one member per Rust module, so a
    selected body routinely calls a hidden helper or reads a hidden TLS object
    (whose Rust-mangled name LLD's map prints demangled) from another member.
    The fixture is one ordinary LLD static link of two C objects.
    """

    @classmethod
    def setUpClass(cls) -> None:
        value = os.environ.get("CRABC_STATIC_LINK_AUTHORITY_CROSS_MEMBER_FIXTURE_DIR")
        if not value:
            raise unittest.SkipTest("set CRABC_STATIC_LINK_AUTHORITY_CROSS_MEMBER_FIXTURE_DIR to the cross-member link")
        cls.fixture = Path(value).resolve()
        for name in ("cross-member", "cross-member.map", "caller.o", "callee.o"):
            path = cls.fixture / name
            if not path.is_file() or path.is_symlink():
                raise AssertionError(f"cross-member static-link fixture is missing: {path}")

    contracts = (StaticFunctionContract("selected_entry", "caller.o", "GLOBAL", "DEFAULT", "GLOBAL", "DEFAULT"),)

    def test_undefined_hidden_target_joins_its_sibling_definition(self) -> None:
        for name in ("sibling_hidden", "_RNvCs0_5crate11SIBLING_TLS"):
            caller = OwnedStaticLinkAuthorityTlsFreeTests.named_symbols(self.fixture / "caller.o", name)
            self.assertEqual([(row["section"], row["visibility"]) for row in caller], [(0, "HIDDEN")])
        # LLD's map spells the Rust-mangled TLS name demangled.
        link_map = (self.fixture / "cross-member.map").read_text()
        self.assertIn("crate::SIBLING_TLS", link_map)
        self.assertNotIn(" _RNvCs0_5crate11SIBLING_TLS\n", link_map)
        require_static_functions(self.fixture / "cross-member.map", self.fixture / "cross-member", {
            "caller.o": self.fixture / "caller.o", "callee.o": self.fixture / "callee.o",
        }, self.contracts)

    def test_hidden_target_from_an_unadmitted_sibling_is_rejected(self) -> None:
        with self.assertRaisesRegex(StaticLinkAuthorityError, "untraced input"):
            require_static_functions(self.fixture / "cross-member.map", self.fixture / "cross-member", {
                "caller.o": self.fixture / "caller.o",
            }, self.contracts)


class OwnedStaticLinkAuthorityMergedConstantTests(unittest.TestCase):
    """Replay the selected Rust archive member and ordinary LLD output."""

    TARGET_NAME = "anon.5030fea0625ac61d73023183e6bb3b4b.0.llvm.11517783602700916499"
    TARGET_MEMBER = "c.c.a4bf00fba12b58d3-cgu.0220.rcgu.o"

    @classmethod
    def setUpClass(cls) -> None:
        runner = os.environ.get("CRABC_STATIC_LINK_AUTHORITY_SYSCALL_RUNNER")
        product = os.environ.get("CRABC_STATIC_LINK_AUTHORITY_STATIC_PRODUCT")
        if not runner or not product:
            raise unittest.SkipTest("set the selected syscall runner and static product fixture paths")
        cls.runner, cls.product = Path(runner).resolve(), Path(product).resolve()
        cls.binary = cls.runner / "static-contract"
        cls.map = cls.runner / "static-contract.link.map"
        cls.archive = cls.product / "usr/lib/libc.a"
        cls.archive_owner = str(cls.archive) + "(" + cls.TARGET_MEMBER + ")"
        archives = {
            str(cls.archive): dict(archive_members(cls.archive.read_bytes())),
            str(cls.product / "usr/lib/libcrabc-builtins.a"):
                dict(archive_members((cls.product / "usr/lib/libcrabc-builtins.a").read_bytes())),
        }
        cls.admitted = {}
        for line in (cls.runner / "static-contract.link.trace").read_text().splitlines():
            if line in archives:
                continue
            matches = [(path, line[len(path) + 1:-1]) for path in archives
                       if line.startswith(path + "(") and line.endswith(")")]
            if matches:
                cls.admitted[line] = archives[matches[0][0]][matches[0][1]]
            else:
                cls.admitted[line] = Path(line)
        if cls.archive_owner not in cls.admitted:
            raise AssertionError("selected merged constant member is absent from the link trace")
        cls.scratch = SOURCE_DIR.parents[1] / ".work/x86_64/static-link-authority-merged"
        cls.scratch.mkdir(parents=True, exist_ok=True)

    @classmethod
    def symbol_location(cls, data: bytes, name: str) -> tuple[int, dict[str, object]]:
        elf = elf_bytes(data)
        found = []
        for index, table in enumerate(elf.sections):
            if table[1] == 2:
                for number in range(table[5] // 24):
                    row = elf.symbol_row(index, number)
                    if row["name"] == name:
                        found.append((table[4] + number * 24, row))
        if len(found) != 1:
            raise AssertionError("selected ELF has no unique merged constant symbol")
        return found[0]

    def prove(self, admitted=None, binary=None) -> None:
        require_static_function_map(
            self.map, self.binary if binary is None else binary,
            self.admitted if admitted is None else admitted,
            str(self.runner / "contract.o"), str(self.product / "usr/lib/crt1.o"),
            str(self.archive), [name for name, _body in ALIASES], False,
        )

    def test_selected_global_hidden_merged_constant_has_one_source_and_final_place(self) -> None:
        source = self.admitted[self.archive_owner]
        _position, before = self.symbol_location(source, self.TARGET_NAME)
        _position, after = self.symbol_location(self.binary.read_bytes(), self.TARGET_NAME)
        self.assertEqual((before["type"], before["binding"], before["visibility"], before["size"]),
                         ("OBJECT", "GLOBAL", "HIDDEN", 8))
        self.assertEqual((after["type"], after["binding"], after["visibility"], after["size"]),
                         ("OBJECT", "LOCAL", "HIDDEN", 8))
        self.prove()

    def test_other_source_bindings_and_visibility_still_reject(self) -> None:
        position, _symbol = self.symbol_location(self.admitted[self.archive_owner], self.TARGET_NAME)
        for info, visibility in ((0x21, 2), (0x11, 0), (0x11, 3)):
            with self.subTest(info=info, visibility=visibility):
                changed = bytearray(self.admitted[self.archive_owner])
                changed[position + 4] = info
                changed[position + 5] = visibility
                admitted = {**self.admitted, self.archive_owner: bytes(changed)}
                with self.assertRaisesRegex(ValueError, "unclassified merged static relocation target"):
                    self.prove(admitted=admitted)

    def test_final_symbol_cannot_claim_a_forged_constant_position(self) -> None:
        position, _symbol = self.symbol_location(self.binary.read_bytes(), self.TARGET_NAME)
        with tempfile.TemporaryDirectory(dir=self.scratch) as directory:
            changed = bytearray(self.binary.read_bytes())
            struct.pack_into("<Q", changed, position + 8, struct.unpack_from("<Q", changed, position + 8)[0] + 8)
            binary = Path(directory) / "static-contract"
            binary.write_bytes(changed)
            with self.assertRaisesRegex(ValueError, "merged static target final symbol placement differs"):
                self.prove(binary=binary)

    def test_source_position_and_bytes_must_match_the_selected_constant(self) -> None:
        original = self.admitted[self.archive_owner]
        position, symbol = self.symbol_location(original, self.TARGET_NAME)
        misplaced = bytearray(original)
        struct.pack_into("<Q", misplaced, position + 8, symbol["value"] + 8)
        with self.assertRaisesRegex(ValueError, "unclassified merged static relocation target"):
            self.prove(admitted={**self.admitted, self.archive_owner: bytes(misplaced)})
        source = elf_bytes(original)
        changed = bytearray(original)
        changed[source.sections[symbol["section"]][4] + symbol["value"]] ^= 1
        with self.assertRaisesRegex(ValueError, "merged static target lacks its unique selected constant"):
            self.prove(admitted={**self.admitted, self.archive_owner: bytes(changed)})

    def test_duplicate_final_constant_cannot_choose_a_second_position(self) -> None:
        line = next(line for line in self.map.read_text().splitlines()
                    if "<internal>:(.rodata.cst8)" in line)
        match = re.fullmatch(r"\s*([0-9a-f]+)\s+[0-9a-f]+\s+([0-9a-f]+)\s+\d+\s+<internal>:\(\.rodata\.cst8\)", line)
        self.assertIsNotNone(match)
        base, extent = (int(value, 16) for value in match.groups())
        self.assertEqual(extent, 16)
        _position, symbol = self.symbol_location(self.binary.read_bytes(), self.TARGET_NAME)
        other = base + 8 if symbol["value"] == base else base
        final = Elf(self.binary)
        rodata = next(section for section in final.sections if section[3] <= other < section[3] + section[5]
                      and section[2] & 2)
        source = elf_bytes(self.admitted[self.archive_owner])
        _position, target = self.symbol_location(self.admitted[self.archive_owner], self.TARGET_NAME)
        source_section = source.sections[target["section"]]
        constant = source.data[source_section[4] + target["value"]:
                               source_section[4] + target["value"] + target["size"]]
        with tempfile.TemporaryDirectory(dir=self.scratch) as directory:
            changed = bytearray(self.binary.read_bytes())
            offset = rodata[4] + other - rodata[3]
            changed[offset:offset + len(constant)] = constant
            binary = Path(directory) / "static-contract"
            binary.write_bytes(changed)
            with self.assertRaisesRegex(ValueError, "merged static target lacks its unique selected constant"):
                self.prove(binary=binary)

@unittest.skipUnless(Path('/opt/musl-1.2.6/.crabc-oracle').is_file(), 'requires the pinned native image')
class NativeAnonymousSymbolTests(unittest.TestCase):
    def test_unnamed_local_undefined_rows_remain_bounded(self):
        from loader_debug_abi_evidence import ARCH
        scratch = SOURCE_DIR.parents[1] / f'.work/{ARCH}/tmp'
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            root = Path(directory)
            source, binary = root / 'main.c', root / 'main'
            source.write_text('int main(void) { return 0; }\n')
            subprocess.run(['/usr/bin/gcc', '-specs=/opt/musl-1.2.6/lib/musl-gcc.specs',
                            '-static', '-no-pie', str(source), '-o', str(binary)], check=True, capture_output=True)
            image = Elf(binary)
            table = next(row for row in image.sections if row[1] == 2)
            self.assertGreater(table[7], 1)
            offset = table[4] + 24
            data = bytearray(image.data)
            data[offset:offset + 24] = bytes(24)
            binary.write_bytes(data)
            with self.assertRaisesRegex(StaticLinkAuthorityError, 'static undefined symbol metadata differs'):
                static_undefined_bindings(binary)

@unittest.skipUnless(Path('/opt/musl-1.2.6/.crabc-oracle').is_file(), 'requires the pinned native image')
class NativeArmAddressAuthorityTests(unittest.TestCase):
    def test_selected_address_and_tls_relocations_are_byte_bound(self):
        from loader_debug_abi_evidence import ARCH
        if ARCH != 'aarch64':
            self.skipTest('requires native AArch64 relocation instructions')
        scratch = SOURCE_DIR.parents[1] / '.work/aarch64/tmp'
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            root = Path(directory)
            source, obj, binary, link_map = (root / name for name in ('probe.s', 'probe.o', 'probe', 'probe.map'))
            source.write_text('''
.section .rodata.str1.8,"aMS",%progbits,1
.p2align 3
.Lstr: .asciz "selected-string"
.section .rodata.cst16,"aM",%progbits,16
.p2align 4
.Lconstant: .quad 0x12345678,0x87654321
.section .tdata,"awT",%progbits
.p2align 3
.globl selected_tls
.type selected_tls,%tls_object
selected_tls: .quad 23
.size selected_tls,.-selected_tls
.data
.globl selected_data
.type selected_data,%object
selected_data: .quad 42
.size selected_data,.-selected_data
.text
.globl _start
.type _start,%function
_start:
adrp x0,.Lstr
add x0,x0,:lo12:.Lstr
adrp x1,.Lconstant
ldr q1,[x1,:lo12:.Lconstant]
adrp x2,:gottprel:selected_tls
ldr x2,[x2,:gottprel_lo12:selected_tls]
adrp x3,:got:selected_data
ldr x3,[x3,:got_lo12:selected_data]
ret
.size _start,.-_start
''')
            subprocess.run(['/usr/bin/cc', '-c', str(source), '-o', str(obj)], check=True, capture_output=True)
            subprocess.run(['/usr/bin/mold', '-static', '--no-dynamic-linker', '-e', '_start',
                            '-Map=' + str(link_map), str(obj), '-o', str(binary)], check=True, capture_output=True)
            contract = StaticFunctionContract('_start', str(obj), 'GLOBAL', 'DEFAULT', 'LOCAL', 'DEFAULT')
            require_static_functions(link_map, binary, {str(obj): obj}, [contract])
            other_source, other_obj = root / 'other.s', root / 'other.o'
            other_source.write_text('.section .rodata.str1.8,"aMS",%progbits,1\n'
                                    '.asciz "selected-string"\n')
            subprocess.run(['/usr/bin/cc', '-c', str(other_source), '-o', str(other_obj)],
                           check=True, capture_output=True)
            ambiguous, ambiguous_map = root / 'ambiguous', root / 'ambiguous.map'
            subprocess.run(['/usr/bin/mold', '-static', '--no-dynamic-linker', '-e', '_start',
                            '-Map=' + str(ambiguous_map), str(obj), str(other_obj), '-o', str(ambiguous)],
                           check=True, capture_output=True)
            with self.assertRaisesRegex(StaticLinkAuthorityError, 'unique traced input owner'):
                require_static_functions(ambiguous_map, ambiguous,
                                         {str(obj): obj, str(other_obj): other_obj}, [contract])
            image = Elf(binary)
            symbol = image.symbol('_start', dynamic=False)
            section = image.sections[symbol['section']]
            offset = section[4] + symbol['value'] - section[3]
            changed = bytearray(binary.read_bytes())
            changed[offset + 4] ^= 4
            binary.write_bytes(changed)
            with self.assertRaises(StaticLinkAuthorityError):
                require_static_functions(link_map, binary, {str(obj): obj}, [contract])
