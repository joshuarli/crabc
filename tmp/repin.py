import tarfile, io, sys, tomllib, urllib.request, hashlib, re, json
man = tomllib.load(open(sys.argv[1], 'rb'))
base = man['repository']['base_url']
raw = urllib.request.urlopen(base + '/APKINDEX.tar.gz').read()
tf = tarfile.open(fileobj=io.BytesIO(raw))
text = tf.extractfile('APKINDEX').read().decode()
pk = {}
for block in text.strip().split('\n\n'):
    f = {}
    for line in block.splitlines():
        k, v = line.split(':', 1); f.setdefault(k, []).append(v)
    pk[f['P'][0]] = {'V': f['V'][0], 'D': ' '.join(f.get('D', [''])).split(), 'p': ' '.join(f.get('p', [''])).split()}
prov = {}
for n, r in pk.items():
    prov[n] = n
    for p in r['p']:
        prov.setdefault(p.split('=')[0], n)
def resolve(dep):
    if dep.startswith('!'): return None
    name = re.split('[<>=~]', dep)[0]
    return prov.get(name)
closure, todo = set(), list(man['direct_packages']) + ['musl']
while todo:
    n = todo.pop()
    if n is None or n in closure: continue
    closure.add(n)
    todo += [resolve(d) for d in pk[n]['D']]
roster = man['archive_roster']
names = {re.sub(r'-[^-]+-r\d+\.apk$', '', a): a for a in roster}
out = {'missing_from_roster': sorted(closure - set(names)), 'extra_in_roster': sorted(set(names) - closure), 'changed': {}}
for n, a in names.items():
    if n not in pk: out['changed'][n] = 'GONE'; continue
    new = f"{n}-{pk[n]['V']}.apk"
    if new != a: out['changed'][n] = [a, new]
for n in closure:
    out.setdefault('direct_versions', {})
for n in man['direct_packages']:
    if pk[n]['V'] != man['direct_packages'][n]: out.setdefault('direct_changed', {})[n] = [man['direct_packages'][n], pk[n]['V']]
out['index_sha256'] = hashlib.sha256(raw).hexdigest()
if len(sys.argv) > 2:
    dig = {}
    for n in sorted(closure):
        fn = f"{n}-{pk[n]['V']}.apk"
        data = urllib.request.urlopen(base + '/' + fn).read()
        dig[fn] = hashlib.sha256(data).hexdigest()
    out['roster'] = dig
print(json.dumps(out, indent=1))
if len(sys.argv) > 2 and sys.argv[2] == 'roster':
    dig = {}
    for n in names:
        fn = f"{n}-{pk[n]['V']}.apk"
        dig[fn] = hashlib.sha256(urllib.request.urlopen(base + '/' + fn).read()).hexdigest()
    json.dump({'roster': dig, 'direct': {n: pk[n]['V'] for n in man['direct_packages']}}, open(sys.argv[3], 'w'), indent=1)
