import hashlib
import json
from pathlib import Path
import re
import sys
import tomllib

(contract_path, archive_provenance_path, libc_provenance_path, archive_path, archive_symbols_path,
 dynsym_path, symtab_path, libc_undefined_path, loader_undefined_path, caller_path) = map(Path, sys.argv[1:])
contract = tomllib.loads(contract_path.read_text(encoding='utf-8'))
names = [row['name'] for row in contract['helpers']]
expected = set(names)
policy = contract['shared_libc']
archive_contract = json.loads(json.dumps(contract))
for helper in archive_contract['helpers']:
    helper['metadata']['version'] = None
archive_sha = hashlib.sha256(archive_path.read_bytes()).hexdigest()
archive_provenance = json.loads(archive_provenance_path.read_text(encoding='utf-8'))
libc_provenance = json.loads(libc_provenance_path.read_text(encoding='utf-8'))
if archive_provenance['archive']['archive_sha256'] != archive_sha or archive_provenance['archive']['contract'] != archive_contract:
    raise SystemExit('installed archive provenance does not bind this exact helper contract and bytes')
expected_policy = {
    'source': libc_provenance.get('shared_compiler_helper_archive', {}).get('source'),
    'archive': 'libcrabc-builtins.a', 'member': 'crabc-builtins.o', **policy,
}
if libc_provenance.get('shared_compiler_helper_archive') != expected_policy:
    raise SystemExit('installed libc provenance helper placement differs')
exclude_prefix = '--exclude-libs='
linker_options = libc_provenance.get('libc_shared_link_command', [])
excluded_archives = {
    name
    for argument in linker_options
    if argument.startswith(exclude_prefix)
    for name in argument[len(exclude_prefix):].split(',')
}
if policy['linker_option'][len(exclude_prefix):] not in excluded_archives:
    raise SystemExit('installed libc link command omits exact helper localization')
defined = {line.split()[-1] for line in archive_symbols_path.read_text(encoding='utf-8').splitlines()
           if len(line.split()) >= 2 and not line.endswith(':')}
if defined != expected:
    raise SystemExit('installed archive definition roster differs')
def rows(path):
    result = []
    for line in path.read_text(encoding='utf-8').splitlines():
        fields = line.split()
        if len(fields) >= 8 and fields[0].endswith(':'):
            result.append(fields)
    return result
if any(row[-1] in expected for row in rows(dynsym_path)):
    raise SystemExit('private libc helper copy leaked into dynsym')
local = [row for row in rows(symtab_path) if row[-1] in expected]
metadata = [policy['type'], policy['binding'], policy['visibility']]
if (len(local) != len(expected) or {row[-1] for row in local} != expected
        or any(row[3:6] != metadata or row[6] in {'UND', 'ABS'} for row in local)):
    raise SystemExit('private libc helper symtab rows differ')
for path, label in ((libc_undefined_path, 'libc'), (loader_undefined_path, 'loader')):
    if any(line.split() and line.split()[-1] in expected for line in path.read_text(encoding='utf-8').splitlines()):
        raise SystemExit(label + ' has an unexpected helper import')
if libc_provenance['allocator_backend'] in {'accepted-c', 'pinned-c-evidence'}:
    caller = caller_path.read_text(encoding='utf-8', errors='replace')
    if re.search(r'call\S*\s+[^\n]*<__popcountdi2>', caller) is None:
        raise SystemExit('allocator bitmap caller does not retain its direct local __popcountdi2 transfer')
