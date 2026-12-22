import json,sys,ast,shutil,subprocess,multiprocessing as mp
sys.path.insert(0,'/home/claude/mut'); import mutate
KEY={'swarm/gate.py':{'dispatch','allows','_capability_check','_is_real_target','_mint_egress','_canonicalize','_resolve_host','_egress_targets','_build_forbidden_ips','_parse_target','oauth_check','verify','_run'},
     'redteam/reverify_floor.py':{'reverify','_ambiguities','_exit_code','canon','_malformed','_ip2name','getscope','_strip_fqdn','_shell_full','_gate_off_variant','_src','_strings'}}
def fnmap(src):
    funcs=[(n.lineno,n.end_lineno,n.name) for n in ast.walk(ast.parse(src)) if isinstance(n,ast.FunctionDef)]
    def fn(l):
        c=[f for f in funcs if f[0]<=l<=f[1]]; return min(c,key=lambda f:f[1]-f[0])[2] if c else '<module>'
    return fn
def work(a):
    wid,jobs=a; wd=f'/home/claude/mut/c{wid}'; shutil.rmtree(wd,ignore_errors=True); shutil.copytree(mutate.SNAP,wd,ignore=shutil.ignore_patterns('.git')); subprocess.run("grep -v 'preregister.py --verify\|prove_remediation.py' Makefile > Makefile.nopin",shell=True,cwd=wd); out=[]
    for target,i,line,kind in jobs:
        src=open(f'{mutate.SNAP}/{target}').read(); new,_,_=mutate.apply(src,i); open(f'{wd}/{target}','w').write(new)
        try: r=subprocess.run('make -f Makefile.nopin test PYTHON=python3',shell=True,cwd=wd,capture_output=True,timeout=240); rc=r.returncode
        except subprocess.TimeoutExpired: rc='timeout'
        open(f'{wd}/{target}','w').write(src); out.append({'target':target,'i':i,'line':line,'kind':kind,'make_test_rc':rc})
    return out
if __name__=='__main__':
    jobs=[]
    for f,t in (('gate.json','swarm/gate.py'),('auditor.json','redteam/reverify_floor.py')):
        fn=fnmap(open(f'{mutate.SNAP}/{t}').read())
        jobs+=[(t,x['i'],x['line'],x['kind']) for x in json.load(open(f))['results'] if x['status']=='SURVIVED' and fn(x['line']) in KEY[t]]
    print(len(jobs),'survivors to confirm',flush=True)
    with mp.Pool(2) as p: parts=p.map(work,[(0,jobs[0::2]),(1,jobs[1::2])])
    json.dump(parts[0]+parts[1],open('confirm_nopin.json','w'),indent=1); print('done')
