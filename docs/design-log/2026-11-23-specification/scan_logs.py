import json,hashlib,collections,os,sys,glob,gzip
ROOTS=['/home/claude/fix','/home/claude/logs','/mnt/user-data/uploads/duelswarm','/home/claude/run1113']
def h(prev,p): return hashlib.sha256((prev+json.dumps(p,sort_keys=True,separators=(",",":"))).encode()).hexdigest()
def load(p):
    op=gzip.open if p.endswith('.gz') else open
    rows=[]
    with op(p,'rt',errors='replace') as f:
        for l in f:
            l=l.strip()
            if not l: continue
            try: rows.append(json.loads(l))
            except Exception: return None
    return rows
files=set()
for r in ROOTS:
    for dp,dn,fn in os.walk(r):
        if any(x in dp for x in ('/third_party','/tests/fixtures','/.git','/.venv')): continue
        for f in fn:
            if f.endswith('.jsonl') or f.endswith('.jsonl.gz'): files.add(os.path.join(dp,f))
chains={}; seen=set()
for p in sorted(files):
    rows=load(p)
    if not rows or not isinstance(rows[0],dict): continue
    if not all(k in rows[0] for k in ('hash','prev','actor','action')): continue
    final=rows[-1].get('hash')
    if final in seen: continue
    seen.add(final)
    prev=rows[0]['prev']; ok=True
    for e in rows:
        if e.get('prev')!=prev or h(prev,{k:e[k] for k in e if k!='hash'})!=e.get('hash'): ok=False;break
        prev=e['hash']
    chains[p]=(rows,ok)
print('distinct chains',len(chains),'verified',sum(1 for v in chains.values() if v[1]))
json.dump({p:v[1] for p,v in chains.items()},open('/home/claude/spec/chains_index.json','w'),indent=0)
# data dictionary
dd=collections.defaultdict(lambda:{'n':0,'chains':0,'fields':collections.Counter(),'actors':collections.Counter()})
for p,(rows,ok) in chains.items():
    acts=set()
    for e in rows:
        a=e['action']; d=dd[a]; d['n']+=1; d['actors'][e['actor']]+=1
        if isinstance(e.get('data'),dict):
            for k in e['data']: d['fields'][k]+=1
        acts.add(a)
    for a in acts: dd[a]['chains']+=1
out={a:{'n':d['n'],'chains':d['chains'],'actors':dict(d['actors']),'fields':[k for k,_ in d['fields'].most_common(14)]} for a,d in dd.items()}
json.dump(out,open('/home/claude/spec/data_dictionary.json','w'),indent=1)
print('event types',len(out))
for a,d in sorted(out.items(),key=lambda x:-x[1]['chains'])[:70]:
    print(f"{d['chains']:4d} {d['n']:7d} {a:28s} {','.join(d['actors'].keys()):18s} {','.join(d['fields'][:7])}")
