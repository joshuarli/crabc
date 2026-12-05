#!/usr/bin/env python3
"""Same installed-header object through owned DNS cancellation entry modes."""
from __future__ import annotations
import argparse
import fcntl
import json
import os
import re
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import time

from owned_classic_netdb import checked, fixture_module, physical
from owned_resolver_cancellation_root import execute_in_root, record_process_tree
import source_seal
from native_arch import native_arch

ROOT = Path(__file__).resolve().parents[2]
NATIVE = native_arch()
APIS = ('query', 'send', 'classic', 'modern', 'modern-dual', 'reverse')
SCENARIOS = ('udp', 'tcp', 'pending', 'disabled', 'masked',
             'masked-udp', 'masked-tcp', 'disabled-udp', 'disabled-tcp',
             'masked-udp-to-tcp', 'setup-pending', 'kernel-canceled',
             'masked-tcp-socket-failure', 'normal-udp', 'normal-tcp',
             'retry-udp', 'retry-cancel-udp', 'reuse-cancel-udp',
             'normal-dual-mixed-tcp', 'masked-dual-mixed-tcp')
POST_TCP_LATER_EAGAIN_CASE = ('modern-dual', 'masked-dual-post-tcp-later-eagain')
CASES = tuple((api, scenario) for api in APIS for scenario in SCENARIOS) + (POST_TCP_LATER_EAGAIN_CASE,)
# Preserve raw observations. Only these ordinary, non-consumed-cancellation
# errno differences are outside this slice; lifecycle and success still match.
ORDINARY_ERRNO_DIFFERENCES = frozenset(('disabled', 'disabled-udp', 'disabled-tcp',
                                      'kernel-canceled', 'normal-tcp'))
# These two source-specific cells share one stimulus and a scheduler-dependent
# final syscall residue: in the two-request batch the server cancels the
# witnessed poll, then sends the truncated A and the paired AAAA as separate
# datagrams. `res_msend.c` can consume MASKED cancellation, then hit a later
# empty nonblocking UDP recvmsg before the AAAA is queued. It is deliberately not an ordinary errno
# exclusion: both oracle and owned values must stay in this exact finite set,
# while every non-errno observation remains identical.
SOURCE_LATER_ERRNOS = {
    (api, scenario): frozenset(
        int(re.search(r'^#define\s+' + name + r'\s+(\d+)\s*$',
                      (ROOT / 'include/bits/errno.h').read_text(), re.MULTILINE).group(1))
        for name in ('ECANCELED', 'EAGAIN')
    )
    for api, scenario in (('modern-dual', 'masked-dual-mixed-tcp'),
                          ('modern-dual', 'masked-udp-to-tcp'))
}
CASE_TIMEOUT_SECONDS = 10
PROVIDERS = frozenset(('res_query', 'res_send', 'gethostbyname_r', 'getaddrinfo', 'getnameinfo'))


def prepare(work: Path) -> None:
    for kind, builder in (('static', 'build_x86_64_owned_sysroot.py'), ('dynamic', 'build_x86_64_owned_dynamic_sysroot.py')):
        architecture = [] if NATIVE['arch'] == 'x86_64' else ['--architecture', NATIVE['arch']]
        checked([sys.executable, '-B', ROOT / 'scripts' / builder, *architecture, '--output', work / f'{kind}-sysroot'], work / f'{kind}-build.log')


def providers(binary: Path, dynamic: bool, output: Path, *, local: bool = False) -> None:
    checked(['readelf', '--wide', '--dyn-syms' if dynamic else '--syms', binary], output)
    found = {}
    for line in output.read_text().splitlines():
        fields = line.split()
        if len(fields) == 8 and fields[6] != 'UND' and fields[7] in PROVIDERS:
            found[fields[7]] = fields
    if set(found) != PROVIDERS:
        raise RuntimeError(f'missing DNS cancellation providers: {sorted(PROVIDERS-set(found))}')
    for name, fields in found.items():
        if fields[3] != 'FUNC' or fields[4] not in (('GLOBAL', 'WEAK', 'LOCAL') if local else ('GLOBAL', 'WEAK')) or fields[5] != 'DEFAULT' or fields[6] == 'UND':
            raise RuntimeError(f'incorrect DNS cancellation provider: {name}: {fields}')


def observation(stdout: bytes) -> dict[str, int]:
    fields = dict(field.split('=', 1) for field in stdout.decode('ascii').split())
    expected = {'canceled', 'returned', 'cleanup', 'cleanup_fds', 'leaked', 'state', 'transmitted', 'success', 'errno'}
    if set(fields) != expected:
        raise RuntimeError(f'incomplete DNS cancellation observation: {fields}')
    return {key: int(value) for key, value in fields.items()}


def compare_observation(api: str, scenario: str, expected: dict[str, int], oracle_stderr: bytes,
                        current: dict[str, int], stderr: bytes) -> str | None:
    """Require lifecycle parity and return the narrowly admitted errno drift kind."""
    if stderr != oracle_stderr:
        raise RuntimeError(f'DNS cancellation stderr differs: {api}-{scenario}')
    if any(current[key] != expected[key] for key in expected.keys()-{'errno'}):
        raise RuntimeError(f'DNS cancellation observation differs: {api}-{scenario}: {current} != {expected}')
    source_later = SOURCE_LATER_ERRNOS.get((api, scenario))
    if source_later is not None:
        if expected['errno'] not in source_later:
            raise RuntimeError(f'DNS cancellation oracle errno is outside source contract: {api}-{scenario}: {expected}')
        if current['errno'] not in source_later:
            raise RuntimeError(f'DNS cancellation errno is outside source contract: {api}-{scenario}: {current}')
        return 'source-later-syscall' if current['errno'] != expected['errno'] else None
    if scenario in ORDINARY_ERRNO_DIFFERENCES:
        return 'ordinary' if current['errno'] != expected['errno'] else None
    if current['errno'] != expected['errno']:
        raise RuntimeError(f'DNS cancellation observation differs: {api}-{scenario}: {current} != {expected}')
    return None


def execute_case(execution: Path, work: Path, outcomes: list[dict[str, object]], label: str,
                 api: str, scenario: str, argv: list[str]) -> tuple[bytes, bytes]:
    """Run one case, retain its raw evidence and status, and fail on a nonzero exit."""
    name = f'{label}-{api}-{scenario}'
    state = work / (name+'.timeout-state.txt')
    captured: list[Path] = []
    started = time.monotonic()

    def capture(pid: int) -> None:
        record_process_tree(pid, state, time.monotonic()-started)
        captured.append(state)

    try:
        result = execute_in_root(execution, argv, timeout=CASE_TIMEOUT_SECONDS, on_timeout=capture)
        status, stdout, stderr = result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired as error:
        status, stdout, stderr = 124, error.stdout or b'', error.stderr or b''
    (work / (name+'.stdout')).write_bytes(stdout)
    (work / (name+'.stderr')).write_bytes(stderr)
    outcomes.append({'entry': label, 'api': api, 'scenario': scenario, 'exit_status': status})
    (work / 'execution-status.json').write_text(json.dumps(outcomes, indent=2)+'\n')
    if status:
        pointer = f'\ntimed-out process state: {state}' if captured and state.is_file() else ''
        raise RuntimeError(f'{name} exited {status}: {stderr.decode(errors="replace")}{pointer}')
    return stdout, stderr


def run(work: Path, static: Path | None, dynamic: Path | None) -> None:
    fixture = fixture_module()
    fixture.require_native_loopback_container()
    source_sha256 = source_seal.product_source_digest(ROOT)
    products = {kind: fixture.tree_identity(path) for kind, path in (('static', static), ('dynamic', dynamic)) if path is not None}
    proof = {'interfaces': sorted(line.split(':', 1)[0].strip() for line in Path('/proc/net/dev').read_text().splitlines()[2:] if ':' in line),
             'network_namespace': os.readlink('/proc/self/ns/net'), 'user_namespace': os.readlink('/proc/self/ns/user')}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        flags = fcntl.ioctl(control, 0x8913, struct.pack('16sH22x', b'lo', 0))
        proof['loopback_up'] = bool(struct.unpack_from('H', flags, 16)[0] & 1)
    if not proof['loopback_up']:
        raise RuntimeError('DNS cancellation loopback is down')
    proof['isolation'] = os.environ.get('CRABC_RESOLVER_CANCELLATION_ISOLATION', 'docker-network-none')
    proof['parent_network_namespace'] = os.environ.get('CRABC_RESOLVER_CANCELLATION_PARENT_NETNS')
    (work / 'network-isolation.json').write_text(json.dumps(proof, indent=2, sort_keys=True)+'\n')
    source = ROOT / 'compat/x86_64/owned_resolver_cancellation_probe.c'
    obj = work / 'workload.o'
    compiler = static / 'bin/crabc-cc' if static is not None else dynamic / 'bin/crabc-cc-dynamic'
    compile_mode = '--static-pie' if static is not None else '--dynamic-pie'
    checked([compiler, compile_mode, '-std=c11', '-fno-builtin', '-c', source, '-o', obj], work / 'compile.log')
    object_record = fixture.artifact_record(obj)
    checked([NATIVE['oracle'], '-static', '-fno-pie', '-no-pie', '-pthread', '-Wl,--export-dynamic', obj, '-o', work / 'oracle'], work / 'oracle-link.log')
    providers(work / 'oracle', False, work / 'oracle-symbols.txt')
    execution = work / 'execution-root'
    (execution / 'etc').mkdir(parents=True)
    shutil.copy2(work / 'oracle', execution / 'oracle')
    outcomes = []
    oracle = {}
    ordinary_differences = []
    source_later_differences = []
    audits = {'source_sha256': source_sha256, 'source': fixture.artifact_record(source),
              'object': object_record, 'products': products, 'artifacts': {}}

    def execute(label: str, entry: list[str]) -> None:
        for api, scenario in CASES:
            name = f'{label}-{api}-{scenario}'
            stdout, stderr = execute_case(execution, work, outcomes, label, api, scenario, [*entry, scenario, api])
            current = observation(stdout)
            if label == 'oracle':
                oracle[(api, scenario)] = (current, stderr)
            else:
                expected, oracle_stderr = oracle[(api, scenario)]
                difference = compare_observation(api, scenario, expected, oracle_stderr, current, stderr)
                if difference == 'ordinary':
                    ordinary_differences.append({'entry': label, 'api': api, 'scenario': scenario,
                                                 'oracle_errno': expected['errno'], 'owned_errno': current['errno']})
                elif difference == 'source-later-syscall':
                    source_later_differences.append({'entry': label, 'api': api, 'scenario': scenario,
                                                     'oracle_errno': expected['errno'], 'owned_errno': current['errno']})
            print(f'{name}: PASS', flush=True)

    # Separate oracle-only wrappers observe the real disabled fast-open and
    # fallback-connect phases. No owned consumer links these wrapper objects.
    transition_source = ROOT / 'compat/x86_64/owned_resolver_tcp_transition_probe.c'
    transition_obj = work / 'tcp-transition.o'
    checked([compiler, compile_mode, '-std=c11', '-fno-builtin', '-c', transition_source, '-o', transition_obj], work / 'tcp-transition-compile.log')
    checked([NATIVE['oracle'], '-static', '-fno-pie', '-no-pie', '-pthread', obj, transition_obj,
             '-Wl,--wrap=setsockopt,--wrap=connect,--wrap=sendmsg', '-o', execution / 'oracle-tcp-transition'], work / 'tcp-transition-link.log')
    for fallback in (False, True):
        label = 'oracle-connect-transition' if fallback else 'oracle-fastopen-transition'
        environment = os.environ.copy()
        if fallback: environment['CRABC_TEST_NO_FASTOPEN'] = '1'
        else: environment.pop('CRABC_TEST_NO_FASTOPEN', None)
        result = execute_in_root(execution, ['/oracle-tcp-transition', 'tcp', 'query'], timeout=10,
                                 environment=environment)
        (work / (label+'.stdout')).write_bytes(result.stdout)
        (work / (label+'.stderr')).write_bytes(result.stderr)
        lines = result.stderr.decode().splitlines()
        expected = ['tcp-fastopen-option state=1', 'tcp-connect state=1', 'tcp-sendmsg fastopen=0 state=0'] if fallback else ['tcp-fastopen-option state=1', 'tcp-sendmsg fastopen=1 state=1']
        if result.returncode or lines[:len(expected)] != expected or any(line != 'tcp-sendmsg fastopen=0 state=0' for line in lines[len(expected):]):
            raise RuntimeError(f'TCP source transition differs: {label}: {result.returncode}: {lines}')
    execute('oracle', ['/oracle'])
    if static is not None:
        providers(static / 'usr/lib/libc.a', False, work / 'static-archive-symbols.txt')
        for mode in ('static-et-exec', 'static-pie'):
            binary = work / mode
            receipt = work / (mode+'.receipt.json')
            checked([static / 'bin/crabc-cc', '--'+mode, '--link-receipt', receipt.name, obj, '-o', binary], work / (mode+'-link.log'), cwd=work)
            audits['artifacts'][mode] = {'receipt': fixture.static_receipt_audit(static, '--'+mode, obj, binary, receipt),
                                         'elf': fixture.elf_audit(binary, mode='static' if mode == 'static-et-exec' else mode, dynamic=False)}
            providers(binary, False, work / (mode+'-symbols.txt'), local=True)
            shutil.copy2(binary, execution / mode)
            execute(mode, ['/'+mode])
    if dynamic is not None:
        providers(dynamic / 'usr/lib/libc.so', True, work / 'dynamic-provider-symbols.txt')
        shutil.copytree(dynamic, execution, dirs_exist_ok=True, symlinks=True)
        for mode in ('pie', 'non-pie'):
            binary = work / ('dynamic-'+mode)
            checked([dynamic / 'bin/crabc-cc-dynamic', '--dynamic-'+mode, obj, '-o', binary], work / (mode+'-link.log'))
            audits['artifacts']['dynamic-'+mode] = {
                'receipt': fixture.dynamic_receipt_audit(dynamic, '--dynamic-'+mode, obj, binary, Path(str(binary)+'.crabc-link.json')),
                'elf': fixture.elf_audit(binary, mode='dynamic-'+mode, dynamic=True)}
            shutil.copy2(binary, execution / binary.name)
            execute('dynamic-'+mode+'-kernel', ['/'+binary.name])
            execute('dynamic-'+mode+'-direct', [f"/lib/ld-crabc-{NATIVE['arch']}.so.1", '/'+binary.name])
    if source_seal.product_source_digest(ROOT) != source_sha256 or fixture.artifact_record(obj) != object_record:
        raise RuntimeError('DNS cancellation source or same application object changed during execution')
    for kind, path in (('static', static), ('dynamic', dynamic)):
        if path is not None and fixture.tree_identity(path) != products[kind]:
            raise RuntimeError(f'supplied {kind} product changed during execution')
    expected_count = len(CASES)*(1+(2 if static is not None else 0)+(4 if dynamic is not None else 0))
    if len(outcomes) != expected_count:
        raise RuntimeError('incomplete DNS cancellation entry matrix')
    (work / 'ordinary-errno-differences.json').write_text(json.dumps(ordinary_differences, indent=2)+'\n')
    (work / 'masked-later-errno-differences.json').write_text(json.dumps(source_later_differences, indent=2)+'\n')
    (work / 'artifact-audits.json').write_text(json.dumps(audits, indent=2, sort_keys=True)+'\n')
    print(f'owned resolver cancellation: PASS ({len(outcomes)} same-object cases); evidence: {work}', flush=True)


# This read-only development check requires the full retained input and status
# rosters, but its single observation cannot establish component completion.
def replay_case(work: Path, static: Path | None, dynamic: Path | None, *,
                entry: str, api: str, scenario: str) -> None:
    import owned_resolver_cancellation_receipt as receipt

    if (api, scenario) not in CASES:
        raise RuntimeError(f'unknown DNS cancellation case: {api}-{scenario}')
    modes = tuple(mode for mode in receipt.ENTRY_MODES
                  if (static is not None if mode.startswith('static') else dynamic is not None))
    if entry not in modes:
        raise RuntimeError(f'DNS cancellation entry mode is not supplied: {entry}')
    work = receipt._below(ROOT, work, 'cancellation evidence directory', directory=True)
    supplied = {kind: receipt._below(ROOT, path, f'{kind} cancellation product', directory=True)
                for kind, path in (('static', static), ('dynamic', dynamic)) if path is not None}
    receipt.require(len({work, *supplied.values()}) == 1 + len(supplied),
                    'cancellation evidence and products must be distinct')
    source_before = source_seal.product_source_digest(ROOT)
    fixture = fixture_module()
    products = {kind: fixture.tree_identity(path) for kind, path in supplied.items()}
    audit = receipt.read_json(work / receipt.ARTIFACT_AUDIT, 'cancellation artifact audit')
    receipt.require(isinstance(audit, dict) and set(audit) == {
        'source_sha256', 'source', 'object', 'products', 'artifacts'}, 'cancellation artifact audit fields differ')
    receipt.require(audit['source_sha256'] == source_before, 'cancellation source identity differs')
    receipt.require(audit['source'] == receipt.artifact_record(ROOT / receipt.SOURCE),
                    'cancellation probe source differs')
    receipt.require(audit['object'] == receipt.artifact_record(work / 'workload.o'),
                    'cancellation workload object differs')
    receipt.require(audit['products'] == products, 'cancellation installed product tree differs')
    artifacts = {}
    for kind, specifications in (('static', receipt.STATIC_ARTIFACTS), ('dynamic', receipt.DYNAMIC_ARTIFACTS)):
        if kind not in supplied:
            continue
        for label, option, elf_mode in specifications:
            binary = receipt.physical_file(work / label, f'cancellation {label} binary')
            link_name = label + ('.receipt.json' if kind == 'static' else '.crabc-link.json')
            link = receipt.physical_file(work / link_name, f'cancellation {label} link receipt')
            linker_audit = fixture.static_receipt_audit if kind == 'static' else fixture.dynamic_receipt_audit
            artifacts[label] = {
                'receipt': linker_audit(supplied[kind], option, work / 'workload.o', binary, link),
                'elf': fixture.elf_audit(binary, mode=elf_mode, dynamic=kind == 'dynamic'),
            }
    receipt.require(audit['artifacts'] == artifacts, 'cancellation artifact audit no longer replays')
    for raw_name, binary_name, is_dynamic in receipt.PROVIDER_FILES:
        if binary_name.startswith('static') and 'static' not in supplied:
            continue
        if binary_name == 'dynamic-product':
            if 'dynamic' not in supplied:
                continue
            binary = supplied['dynamic'] / 'usr/lib/libc.so'
        else:
            binary = work / binary_name
        binary = receipt.physical_file(binary, f'cancellation provider {binary_name}')
        recorded = receipt._raw(work, raw_name, f'provider audit {binary_name}').read_bytes()
        replay = subprocess.run(['readelf', '--wide', '--dyn-syms' if is_dynamic else '--syms', str(binary)],
                                capture_output=True, timeout=20)
        receipt.require(replay.returncode == 0 and replay.stdout + replay.stderr == recorded,
                        f'cancellation provider audit differs: {binary_name}')
        receipt._provider_rows(recorded, PROVIDERS)
    receipt._verify_namespace(work)
    receipt._verify_dns_fixture(work)
    receipt._verify_transition(work, sys.modules[__name__], fallback=False)
    receipt._verify_transition(work, sys.modules[__name__], fallback=True)
    expected_status = [{'entry': label, 'api': case_api, 'scenario': case_scenario, 'exit_status': 0}
                       for label in ('oracle', *modes) for case_api, case_scenario in CASES]
    receipt.require(receipt.read_json(work / receipt.STATUS, 'cancellation status') == expected_status,
                    'cancellation execution status matrix differs')
    for row in expected_status:
        name = f"{row['entry']}-{row['api']}-{row['scenario']}"
        for suffix in ('.stdout', '.stderr'):
            receipt._raw(work, name + suffix, name + suffix)
    observations = []
    for label in ('oracle', entry):
        name = f'{label}-{api}-{scenario}'
        stdout = receipt._raw(work, name + '.stdout', name + ' stdout').read_bytes()
        stderr = receipt._raw(work, name + '.stderr', name + ' stderr').read_bytes()
        observations.append((receipt._strict_observation(sys.modules[__name__], stdout, name), stderr))
    compare_observation(api, scenario, *observations[0], *observations[1])
    receipt.require(source_seal.product_source_digest(ROOT) == source_before, 'source changed during cancellation diagnostic replay')
    receipt.require({kind: fixture.tree_identity(path) for kind, path in supplied.items()} == products,
                    'product changed during cancellation diagnostic replay')
    receipt.require(receipt.artifact_record(work / 'workload.o') == audit['object'],
                    'object changed during cancellation diagnostic replay')
    print(f'resolver cancellation {entry}-{api}-{scenario}: PASS (diagnostic only; no component receipt)')


def main() -> None:
    import owned_resolver_cancellation_receipt as receipt

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('prepare', 'run', 'replay-case'))
    parser.add_argument('--work', required=True, type=Path)
    parser.add_argument('--static-sysroot', type=Path)
    parser.add_argument('--dynamic-sysroot', type=Path)
    parser.add_argument('--entry', choices=receipt.ENTRY_MODES)
    parser.add_argument('--api', choices=APIS)
    parser.add_argument('--scenario', choices=(*SCENARIOS, POST_TCP_LATER_EAGAIN_CASE[1]))
    args = parser.parse_args()
    if args.action == 'replay-case':
        if any(value is None for value in (args.entry, args.api, args.scenario)):
            parser.error('replay-case requires --entry, --api, and --scenario')
    elif any(value is not None for value in (args.entry, args.api, args.scenario)):
        parser.error('case selection is diagnostic only; use replay-case')
    work = physical(args.work, 'resolver cancellation evidence')
    if args.action != 'replay-case':
        print(f'resolver cancellation evidence: {work}', flush=True)
    if args.action == 'prepare': prepare(work)
    else:
        if args.static_sysroot is None and args.dynamic_sysroot is None:
            raise RuntimeError('at least one supplied static or dynamic product is required')
        static = physical(args.static_sysroot, 'static product') if args.static_sysroot else None
        dynamic = physical(args.dynamic_sysroot, 'dynamic product') if args.dynamic_sysroot else None
        if args.action == 'replay-case':
            replay_case(work, static, dynamic, entry=args.entry, api=args.api, scenario=args.scenario)
        else:
            run(work, static, dynamic)


if __name__ == '__main__':
    try: main()
    except (RuntimeError, OSError, ValueError) as error:
        raise SystemExit(f'owned resolver cancellation: ERROR: {error}')
