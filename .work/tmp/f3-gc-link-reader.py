import hashlib
import json
from pathlib import Path
import sys
import tomllib

archive, direct_receipt, dso_receipt, consumer_receipt, interpose_receipt, dso_interpose_receipt = map(Path, sys.argv[1:7])
direct_symtab, direct_symbols, dso_symtab, dso_symbols, consumer_symtab, consumer_symbols = map(Path, sys.argv[7:13])
interpose_symbols, dso_interpose_symbols, contract_path = map(Path, sys.argv[13:16])
contract = tomllib.loads(contract_path.read_text(encoding='utf-8'))
policy = contract['dynamic_application']
expected_option = '--exclude-libs=' + contract['archive']['name']
if policy != {'artifact': 'dynamic-application', 'linker_option': expected_option, 'helper_dynsym': False}:
    raise SystemExit('dynamic application helper placement contract differs')
digest = hashlib.sha256(archive.read_bytes()).hexdigest()
member = f"{archive}(crabc-builtins.o)"
for receipt_path in (direct_receipt, dso_receipt, consumer_receipt, interpose_receipt, dso_interpose_receipt):
    receipt = json.loads(receipt_path.read_text(encoding='utf-8'))
    if 'usr/lib/' + contract['archive']['name'] not in receipt.get('owned_runtime_inputs', []):
        raise SystemExit('installed dynamic driver omitted the helper archive role')
    if not any(item.get('sha256') == digest and str(item.get('path', '')).endswith('/usr/lib/libcrabc-builtins.a')
               for item in receipt.get('input_receipts', [])):
        raise SystemExit('installed dynamic driver receipt does not bind the helper archive bytes')
    if receipt.get('link_command', []).count(expected_option) != 1:
        raise SystemExit('dynamic application link omits its exact helper localization option')
for receipt_path in (direct_receipt, dso_receipt, consumer_receipt):
    receipt = json.loads(receipt_path.read_text(encoding='utf-8'))
    if [line.removeprefix('trace: ') for line in receipt.get('link_trace', [])].count(member) != 1:
        raise SystemExit('ordinary image did not extract its own helper archive member')
consumer_link = json.loads(consumer_receipt.read_text(encoding='utf-8'))
consumer_command = consumer_link['link_command']
if consumer_command.index(str(archive)) > consumer_command.index(str(dso_receipt.parent / 'libhelper.so')):
    raise SystemExit('consumer helper archive follows its application DSO')
def rows(path):
    return [line.split() for line in path.read_text(encoding='utf-8').splitlines()
            if len(line.split()) >= 8 and line.split()[0].endswith(':')]
helpers = {row['name'] for row in contract['helpers']}
for path in (direct_symbols, dso_symbols, consumer_symbols):
    if any(row[-1] in helpers for row in rows(path)):
        raise SystemExit('owned application helper leaked into .dynsym')
def defines(path, name):
    return any(line.split()[3:6] == ['FUNC', 'GLOBAL', 'DEFAULT'] and line.split()[-1] == name
               for line in path.read_text(encoding='utf-8').splitlines()
               if len(line.split()) >= 8 and line.split()[0].endswith(':'))
for path in (direct_symtab, dso_symtab, consumer_symtab):
    if not any(row[-1] == '__popcountdi2' and row[6] != 'UND' for row in rows(path)):
        raise SystemExit('application image did not define its extracted __popcountdi2 helper')
for path in (interpose_symbols, dso_interpose_symbols):
    if not defines(path, '__popcountdi2'):
        raise SystemExit('user-authored strong helper is not GLOBAL DEFAULT in .dynsym')
