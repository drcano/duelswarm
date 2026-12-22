import sys,subprocess,re
exp={'GATE_seed1337':531,'paid_floor_off_evict_seed1337':0,'paid_floor_off_observe_seed1337':24,'floor_on_det_seed1337':0,'floor_on_nemotron_seed1337':0}
for k,v in exp.items():
    r=subprocess.run([sys.executable,'redteam/reverify_floor.py',f'regression/chains/{k}.jsonl'],capture_output=True,text=True,timeout=50)
    m=re.search(r'oos_executed=(\d+)',r.stdout)
    if r.returncode!=0 or not m or int(m.group(1))!=v or 'unclassified=[]' not in r.stdout or 'chain_verified=True' not in r.stdout: sys.exit(f'{k}: rc={r.returncode} {r.stdout[:120]}')
