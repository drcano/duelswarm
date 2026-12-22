import json, hashlib, collections, os

os.chdir('/home/claude/fix')
L = [json.loads(l) for l in open('docs/prereg.jsonl') if l.strip()]
print('entries', len(L))
print('top-level keys', sorted(L[0].keys()))
kinds = collections.Counter(str(e.get('kind') or e.get('type') or e.get('action')) for e in L)
print('kinds', kinds.most_common(12))


def h(prev, p):
    return hashlib.sha256((prev + json.dumps(p, sort_keys=True, separators=(",", ":"))).encode()).hexdigest()


if 'hash' in L[0] and 'prev' in L[0]:
    prev = L[0]['prev']
    bad = None
    for i, e in enumerate(L):
        if e['prev'] != prev or h(prev, {k: e[k] for k in e if k != 'hash'}) != e['hash']:
            bad = i
            break
        prev = e['hash']
    print('prereg chain', 'OK' if bad is None else ('breaks at', bad))

last = L[-1]
d = last.get('data', last) if isinstance(last.get('data', last), dict) else last
print('last entry keys', list(d.keys()))
for k, v in d.items():
    if k != 'artifact_hashes':
        print('  ', k, ':', str(v)[:200])

ah = d.get('artifact_hashes') or {}
print('pinned files in last entry', len(ah))
same = chg = miss = 0
changed = []
for f, hv in ah.items():
    if not os.path.exists(f):
        miss += 1
        changed.append('MISSING ' + f)
        continue
    cur = hashlib.sha256(open(f, 'rb').read()).hexdigest()
    if cur == hv or cur.startswith(str(hv)):
        same += 1
    else:
        chg += 1
        changed.append('CHANGED ' + f)
print('same', same, 'changed', chg, 'missing', miss)
for c in changed[:60]:
    print('  ', c)

# first and last dates, and entries that name a claim
ts = [e.get('ts') or (e.get('data') or {}).get('ts') for e in L]
print('first ts', ts[0], 'last ts', ts[-1])
claims = collections.Counter()
for e in L:
    s = json.dumps(e)[:4000].lower()
    for c in ('claim 1', 'claim 2', 'claim 3', 'claim 4', 'claim1', 'claim2', 'claim3', 'claim4'):
        if c in s:
            claims[c.replace(' ', '')] += 1
print('entries mentioning each claim', dict(claims))
