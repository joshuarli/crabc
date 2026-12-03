from pathlib import Path
import importlib.util
import json
import sys
import time

sys.path.insert(0, 'compat/x86_64')
import source_seal as baseline

spec = importlib.util.spec_from_file_location('candidate_seal', '.work/tmp/source_seal.py')
candidate = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = candidate
spec.loader.exec_module(candidate)
path = Path(sys.argv[1])
raw = path.read_bytes()
retained = json.loads(raw)
observed = json.loads(raw)
del raw

def move_seals(node):
    if isinstance(node, dict):
        for value in node.values():
            move_seals(value)
        if candidate._is_seal(node):
            node['revision'] = '1' * 40
            seals.append(node['content_sha256'])
    elif isinstance(node, list):
        for value in node:
            move_seals(value)

for phase in ('identical', 'revised'):
    if phase == 'revised':
        seals = []
        move_seals(observed)
        print('revised seals', len(seals), flush=True)
        if not seals:
            break
    for index in range(5):
        variants = [baseline, candidate]
        if index % 2:
            variants.reverse()
        for module in variants:
            start = time.process_time()
            assert module.same_evidence(retained, observed)
            print(phase, module.__name__, round(time.process_time() - start, 4), flush=True)
