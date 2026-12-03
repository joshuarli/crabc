import hashlib,json
from pathlib import Path
root=Path('/workspace/.work/x86_64/syscalls')
report=json.loads((root/'original-report.json').read_text())
outputs={}
for lane in ('musl','crabc'):
    out={}
    for item in report['execution']['roots'][lane]['inventory']:
        name=item['path']
        if item['kind'] != 'file' or not name.startswith(('app/bin/','app/lib/','app/input/')):
            continue
        path=root/lane/name
        if not path.is_file(): raise RuntimeError(f'missing {path}')
        digest=hashlib.file_digest(path.open('rb'),'sha256').hexdigest()
        if digest != item['sha256']: raise RuntimeError(f'input changed: {path} {digest} != {item["sha256"]}')
        out[name]=digest
    outputs[lane]=out
runtime=root/'crabc/usr/lib/libc.so'
outputs['candidate_runtime_sha256']=hashlib.file_digest(runtime.open('rb'),'sha256').hexdigest()
(root/'input-digests.json').write_text(json.dumps(outputs,indent=2,sort_keys=True)+'\n')
print('matched original inventory', {lane:len(outputs[lane]) for lane in ('musl','crabc')}, 'runtime',outputs['candidate_runtime_sha256'])
