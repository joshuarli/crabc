import hashlib
from pathlib import Path
import runpy
import sys

peer = runpy.run_path(sys.argv[1])
payload = peer["_make_payload"]
digest = hashlib.sha256()
for sequence in range(1024):
    digest.update(payload(sequence))
print(digest.hexdigest())
