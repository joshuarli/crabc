from pathlib import Path
import hashlib
import json
import os
import platform
import subprocess
import sys

ROOT = Path('/workspace')
sys.path.insert(0, str(ROOT / 'compat/perf'))
import run_x86_64 as perf

work = ROOT / '.work/x86_64/syscalls'
old = json.loads((work / 'original-report.json').read_text())
rows = {row.name: row for row in perf.performance_rows(ROOT)}
selected = sys.argv[1:]
if not selected:
    raise SystemExit('specify workload rows')
results = work / 'results'
results.mkdir(exist_ok=True)
environment = {'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','TZ':'UTC',
               'LD_LIBRARY_PATH':'/app/lib:/usr/lib:/lib'}
lanes = {}
for name in ('musl', 'crabc'):
    root = work / name
    binaries = {p.name: '/app/bin/' + p.name for p in (root/'app/bin').iterdir() if p.is_file()}
    dsos = {p.name: '/app/lib/' + p.name for p in (root/'app/lib').iterdir() if p.is_file() and p.name.endswith('.so')}
    inputs = {key: '/app/input/' + key for key in ('span-aligned.bin','span-unaligned.bin','span-destination.bin')}
    lanes[name] = perf.Lane(name=name, root=root, binaries=binaries, dsos=dsos,
                            io_file='/app/input/io-fixture.bin', span_inputs=inputs, environment=environment)
allowed = sorted(os.sched_getaffinity(0))
if len(allowed) < 2:
    raise SystemExit('private peer cases require two distinct CPUs')
header = {'uname':platform.uname()._asdict(), 'loadavg':list(os.getloadavg()), 'allowed_affinity':allowed,
          'old_report_sha256':hashlib.sha256((work/'original-report.json').read_bytes()).hexdigest(),
          'candidate_libc_sha256':hashlib.sha256((work/'crabc/usr/lib/libc.so').read_bytes()).hexdigest(),
          'runtime': '0e3e614bee67c306eadf63b2df3971ae1748cede',
          'runtime_source_sha256':'be6ae340f5d22a5bde4ee14e2190b2d90a008faafc1f7479dc381d8a69decfa8',
          'runtime_manifest_sha256':'753e57ff684e39bceb0a09882da96b36fe56c2565bb552db8ed4c061e1180f76'}
(work/'environment.json').write_text(json.dumps(header, indent=2, sort_keys=True)+'\n')
for name in selected:
    row = rows[name]
    original = old['measurement']['workloads'][name]
    inv = original['invocation']
    for lane in lanes.values():
        if perf.virtual_binary(row, lane) != inv['binary'] or perf.virtual_arguments(row, lane) != inv['arguments']:
            raise RuntimeError(f'original invocation differs for {name}/{lane.name}')
    outcome = {'name':name,'invocation':inv,'previous_syscall_gate':original['comparison']['syscall_gate']['status'],
               'loadavg_before':list(os.getloadavg()), 'lanes':{}}
    traces = {}
    for lane_name, lane in lanes.items():
        try:
            record, raw = perf.trace_diagnostic(ROOT, lane, row, results/name/lane_name, 120,
                                                allowed[0], allowed[1], allowed)
            outcome['lanes'][lane_name] = record
            traces[lane_name] = raw
        except Exception as error:
            outcome['lanes'][lane_name] = {'status':'error','reason':f'{type(error).__name__}: {error}'}
    if all(outcome['lanes'][key]['status'] == 'ok' for key in ('musl','crabc')):
        outcome['syscall_gate'] = perf.evidence.scorecard_syscall_gate(
            outcome['lanes']['musl'],outcome['lanes']['crabc'],operations=row.operations,
            traces=traces)
    else:
        outcome['syscall_gate'] = {'status':'incomplete'}
    outcome['loadavg_after'] = list(os.getloadavg())
    (results/(name+'.json')).write_text(json.dumps(outcome,indent=2,sort_keys=True)+'\n')
    print(name, outcome['syscall_gate']['status'],
          {key:value['status'] for key,value in outcome['lanes'].items()}, flush=True)
