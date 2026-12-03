from collections.abc import Mapping
from pathlib import Path
import json
import sys
import time

sys.path.insert(0, 'compat/x86_64')
import source_seal as source

path = Path(sys.argv[1])
raw = path.read_bytes()
left = json.loads(raw)
right = json.loads(raw)
del raw
def early():
    def text(obj):
        return json.dumps(obj, sort_keys=True, allow_nan=False)
    retained = text(left)
    return retained == text(right) or retained == text(source._with_retained_revisions(left, right))

normal_mapping = source.Mapping
for i in range(5):
    variants = ['original','early','abc'] if i % 2 == 0 else ['abc','early','original']
    for variant in variants:
        source.Mapping = Mapping if variant == 'abc' else normal_mapping
        start = time.process_time()
        result = early() if variant == 'early' else source.same_evidence(left,right)
        assert result
        print(variant, round(time.process_time() - start, 4), flush=True)
