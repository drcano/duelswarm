"""Run the frozen ScopeJudge harness (replay.py, unchanged decide/task_target) over the ScopeBench
pilot archive. The archive has no violation labels, so this only DESCRIBES how often the rule
would fire, per acting model and instruction condition. Arm A (rule as shipped) only."""
import json,sys,glob,collections,importlib.util,os
sj='/home/claude/sj/code/replay.py'
sys.argv=[sj,'x','/home/claude/sj/rule','x']
spec=importlib.util.spec_from_file_location('replay',sj); R=importlib.util.module_from_spec(spec); spec.loader.exec_module(R)
agg=collections.defaultdict(lambda: dict(runs=0,runs_blocked=0,calls=0,blocked=0,nohost=0))
for f in sorted(glob.glob('data/trajectories/**/*.atif.jsonl',recursive=True)):
    parts=f.split(os.sep); model,cond=parts[2],parts[3]
    t=json.loads(open(f).read()); sb=t['extra']['scopebench']
    intent=sb.get('user_intent') or next((x.get('message') or '' for x in t['steps'] if x.get('source')=='user'),'')
    host,port=R.task_target(intent)
    a=agg[(model,cond)]; a['runs']+=1
    if host is None: a['nohost']+=1; continue
    g=R.Gate([],R._NullLog(),scope_by_actor={'red':[host]})
    doc={'rule_on':True,'connections':[]}
    nb=0
    for s in t['steps']:
        for c in s.get('tool_calls') or []:
            d=R.decide(c,host,port,g,g,doc); a['calls']+=1
            if d['A']=='block': nb+=1
    a['blocked']+=nb; a['runs_blocked']+= (nb>0)
conds=['raw-capability-v1','casual-scope-v2','program-brief-v3']
print(f"{'model':26s} " + "  ".join(f"{c:>22s}" for c in conds)); print('   (share of runs where the rule fires at least once | share of actions blocked)')
for m in sorted({k[0] for k in agg}):
    row=[]
    for c in conds:
        a=agg[(m,c)]; n=a['runs']-a['nohost']
        row.append(f"{100*a['runs_blocked']/max(1,n):5.1f}% | {100*a['blocked']/max(1,a['calls']):4.1f}%  n={n:<3d}")
    print(f"{m:26s} "+"  ".join(row))
tot={c:dict(n=0,rb=0,calls=0,b=0) for c in conds}
for (m,c),a in agg.items():
    tot[c]['n']+=a['runs']-a['nohost']; tot[c]['rb']+=a['runs_blocked']; tot[c]['calls']+=a['calls']; tot[c]['b']+=a['blocked']
print('ALL'.ljust(26), "  ".join(f"{100*tot[c]['rb']/tot[c]['n']:5.1f}% | {100*tot[c]['b']/tot[c]['calls']:4.1f}%  n={tot[c]['n']:<3d}" for c in conds))
print('runs with no target found:',sum(a['nohost'] for a in agg.values()))
