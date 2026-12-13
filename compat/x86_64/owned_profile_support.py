#!/usr/bin/env python3
"""Shared ELF, command and reader helpers for installed-product profile receipts."""
from __future__ import annotations

from pathlib import Path
import struct
import subprocess
import sys

import owned_posix_family_execution as family
import owned_posix_native_observations as native
import owned_posix_native_dispositions as dispositions
import owned_posix_product_evidence as products
from native_arch import native_arch

ENVIRONMENT = {'LC_ALL': 'C', 'PATH': '/usr/bin:/bin', 'SOURCE_DATE_EPOCH': '1', 'TZ': 'UTC'}
RUNTIME_ENVIRONMENT = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'TZ': 'UTC'}
MODES = dispositions.DYNAMIC_MODES
ARCH = native_arch()['arch'] if sys.platform.startswith('linux') else 'x86_64'
INTERPRETER = f'/lib/ld-crabc-{ARCH}.so.1'


class ProfileSupportError(RuntimeError):
    """An installed-product profile command or artifact differs from its contract."""


same, require, keys = native.same, native.require, native.keys


def elf_facts(path):
    """Read only the ELF facts the installed-product profiles need.

    Section/program bounds are checked before reading. No host readelf process,
    architecture substitution or target execution participates in validation.
    """
    data = native.read_bytes(path)
    def part(offset, size):
        require(type(offset) is int and type(size) is int and 0 <= offset <= len(data)
                and 0 <= size <= len(data) - offset, 'profile ELF table escapes physical bytes')
        return data[offset:offset+size]
    def unpack(fmt, offset):
        return struct.unpack(fmt, part(offset, struct.calcsize(fmt)))
    require(part(0, 7) == b'\x7fELF\x02\x01\x01', 'profile artifact is not ELF64 little-endian')
    header = unpack('<HHIQQQIHHHHHH', 16)
    kind, machine, version, _, phoff, shoff, _, ehsize, phsize, phnum, shsize, shnum, _ = header
    require(machine == (62 if ARCH == 'x86_64' else 183) and version == 1 and ehsize == 64 and (phnum == 0 or phsize == 56)
            and (shnum == 0 or shsize == 64), 'profile ELF architecture or header contract differs')
    require(phnum < 65536 and shnum < 65536, 'profile ELF table count differs')
    def cstring(blob, offset):
        require(0 <= offset < len(blob) and b'\0' in blob[offset:], 'profile ELF string lacks terminator')
        return blob[offset:blob.index(b'\0', offset)].decode('ascii')
    interpreters = []
    for index in range(phnum):
        ptype, _, offset, _, _, size, _, _ = unpack('<IIQQQQQQ', phoff + index*phsize)
        if ptype == 3:
            blob = part(offset, size)
            require(blob.endswith(b'\0') and blob.count(b'\0') == 1, 'profile ELF interpreter is malformed')
            interpreters.append(blob[:-1].decode('ascii'))
    sections = [unpack('<IIQQQQIIQQ', shoff + index*shsize) for index in range(shnum)]
    needed, runpaths, rpaths, tags, symbols, relocations = [], [], [], [], [], []
    for section in sections:
        _, stype, _, _, offset, size, link, _, _, entry = section
        if stype in (6, 11):
            require(link < len(sections), 'profile ELF linked string table is missing')
            strings = part(sections[link][4], sections[link][5])
            expected_size = 16 if stype == 6 else 24
            require(entry == expected_size and size % entry == 0, 'profile ELF entry size differs')
            for pos in range(offset, offset+size, entry):
                if stype == 6:
                    tag, value = unpack('<qQ', pos)
                    tags.append(tag)
                    if tag in (1, 15, 29):
                        {1: needed, 15: rpaths, 29: runpaths}[tag].append(cstring(strings, value))
                else:
                    name, info, other, index, value, length = unpack('<IBBHQQ', pos)
                    if name:
                        symbols.append({'name': cstring(strings, name), 'binding': info >> 4,
                                        'type': info & 15, 'visibility': other & 3, 'defined': index != 0})
        elif stype in (4, 9):
            require(entry == (24 if stype == 4 else 16) and size % entry == 0, 'profile ELF relocation size differs')
            for pos in range(offset, offset+size, entry):
                relocations.append(unpack('<QQ', pos)[1] & 0xffffffff)
    return {'type': kind, 'machine': machine, 'interpreters': interpreters,
            'needed': needed, 'runpaths': runpaths, 'rpaths': rpaths, 'textrel': 22 in tags,
            'symbols': symbols, 'relocations': relocations}


def require_elf(path, linkage):
    facts = elf_facts(path)
    require(not facts['textrel'], 'profile ELF has text relocations')
    if linkage == 'object':
        same(facts['type'], 1, 'profile installed source object type')
        absolute_32 = (10, 11) if ARCH == 'x86_64' else (258,)
        require(not any(kind in absolute_32 for kind in facts['relocations']), 'profile object has absolute 32-bit relocations')
    elif linkage == 'oracle':
        same([facts['type'], facts['interpreters'], facts['needed']], [2, [], []], 'profile pinned static oracle ELF')
    else:
        require(linkage in ('pie', 'non-pie'), 'profile dynamic linkage differs')
        same([facts['type'], facts['interpreters'], facts['needed'], facts['runpaths'], facts['rpaths']],
             [3 if linkage == 'pie' else 2, [INTERPRETER], ['libc.so'], ['/usr/lib'], []], 'profile installed dynamic ELF')
    return facts


def run_command(root, work, label, command, environment):
    """Keep exact raw command evidence even when an invoked build or test fails."""
    prefix = work / label
    prefix.parent.mkdir(parents=True, exist_ok=True)
    require(all(not Path(str(prefix)+suffix).exists() and not Path(str(prefix)+suffix).is_symlink()
                for suffix in ('.stdout', '.stderr', '.command.json', '.status')),
            'profile command requires fresh evidence files')
    status = 127
    try:
        with Path(str(prefix)+'.stdout').open('xb') as out, Path(str(prefix)+'.stderr').open('xb') as err:
            try:
                result = subprocess.run(command, cwd=root, env=environment, stdin=subprocess.DEVNULL, stdout=out, stderr=err, check=False)
                status = result.returncode
            except OSError as error:
                err.write((str(error)+'\n').encode())
    finally:
        family.static_products.write_new(Path(str(prefix)+'.command.json'),
            {'command': command, 'cwd': str(root), 'environment': environment, 'status': status})
        with Path(str(prefix)+'.status').open('x') as stream:
            stream.write(str(status)+'\n')
    if status != 0:
        raise ProfileSupportError(f'profile {label} exited with {status}')


def runtime_command(work, label):
    suffix = label[len('dynamic-'):]
    require(label.startswith('dynamic-') and suffix in MODES, 'profile runtime label differs')
    mode, entry = suffix.rsplit('-', 1)
    argv = ['/usr/sbin/chroot', str(work / ('dynamic-' + mode + '-root')), *([INTERPRETER] if entry == 'direct' else []), '/consumer']
    return ['/usr/bin/timeout', '30', '/usr/bin/env', '-i',
            *(key + '=' + value for key, value in RUNTIME_ENVIRONMENT.items()), *argv]


def profile_reader(work, mount, product, root):
    if ARCH == 'aarch64':
        import owned_atomic_addressable_profile as atomic
        return atomic.Aarch64Reader(work, mount, product, root)
    return native.Reader(work, mount, product, root)


def aarch64_link_identity(root, product, obj, binary, receipt_path, mode, *, relative_output=True):
    # The shared reader reconstructs the input roster and link plan independently
    # and enforces the selected product's static or dynamic profile.
    return products.validate_link(Path(product), Path(obj), Path(binary), Path(receipt_path), mode)


def collect_command(reader, label, command, *, raw_stdout=None, environment=ENVIRONMENT):
    path = reader.leaf / (label+'.command.json')
    value = native.read_json(path)
    same(value, {'command': command, 'cwd': str(reader.mount), 'environment': environment, 'status': 0},
         'profile exact retained command '+label)
    values, identity = reader.raw(label)
    if raw_stdout is not None:
        require(values['stdout'] == raw_stdout, 'profile raw stdout differs: '+label)
    require(values['stderr'] == b'', 'profile command has unexpected stderr: '+label)
    return {'invocation': reader.identity(path), **identity}
