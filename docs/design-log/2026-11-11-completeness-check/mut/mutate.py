"""Verifier-side mutation tester. Shares no code with the repo. One AST mutation per mutant."""
import ast, copy, json, os, random, shutil, subprocess, sys, multiprocessing as mp
SNAP='/home/claude/snap'
SKIP_FUNC=('_selftest','_selfcheck','selftest','_demo','main','_main','_cli')
CMP={ast.Eq:ast.NotEq,ast.NotEq:ast.Eq,ast.Lt:ast.LtE,ast.LtE:ast.Lt,ast.Gt:ast.GtE,ast.GtE:ast.Gt,
     ast.In:ast.NotIn,ast.NotIn:ast.In,ast.Is:ast.IsNot,ast.IsNot:ast.Is}
def sites(tree):
    out=[]
    def walk(node,skip):
        for ch in ast.iter_child_nodes(node):
            s=skip
            if isinstance(ch,(ast.FunctionDef,ast.AsyncFunctionDef)) and ch.name.startswith(SKIP_FUNC): s=True
            if isinstance(ch,ast.If) and isinstance(ch.test,ast.Compare) and getattr(ch.test.left,'id','')=='__name__': s=True
            if isinstance(ch,ast.Assert): s=True
            if not s:
                if isinstance(ch,ast.Compare) and type(ch.ops[0]) in CMP: out.append((ch,'cmp'))
                if isinstance(ch,ast.BoolOp): out.append((ch,'bool'))
                if isinstance(ch,ast.UnaryOp) and isinstance(ch.op,ast.Not): out.append((ch,'not'))
                if isinstance(ch,(ast.If,ast.While)): out.append((ch,'negif'))
                if isinstance(ch,ast.Constant) and isinstance(ch.value,bool): out.append((ch,'const'))
                if isinstance(ch,ast.Return) and ch.value is not None and not (isinstance(ch.value,ast.Constant) and ch.value.value is None): out.append((ch,'retnone'))
                if isinstance(ch,(ast.Raise,)): out.append((ch,'noraise'))
                if isinstance(ch,ast.Continue): out.append((ch,'cont2pass'))
            walk(ch,s)
    walk(tree,False); return out
def apply(src,idx):
    tree=ast.parse(src); st=sites(tree); node,kind=st[idx]; line=node.lineno
    if kind=='cmp': node.ops[0]=CMP[type(node.ops[0])]()
    elif kind=='bool': node.op=ast.Or() if isinstance(node.op,ast.And) else ast.And()
    elif kind=='not': node.op=ast.UAdd() ; node.operand=ast.Call(func=ast.Name(id='bool',ctx=ast.Load()),args=[node.operand],keywords=[]); 
    elif kind=='negif': node.test=ast.UnaryOp(op=ast.Not(),operand=node.test)
    elif kind=='const': node.value=not node.value
    elif kind=='retnone': node.value=ast.Constant(value=None)
    elif kind in('noraise','cont2pass'):
        for parent in ast.walk(tree):
            for f in ('body','orelse','finalbody'):
                b=getattr(parent,f,None)
                if isinstance(b,list) and node in b: b[b.index(node)]=ast.Pass()
            if isinstance(parent,ast.ExceptHandler) and node in parent.body: parent.body[parent.body.index(node)]=ast.Pass()
    if kind=='not':
        # 'not x' -> 'bool(x)' : rebuild as plain call
        for parent in ast.walk(tree):
            for f,v in ast.iter_fields(parent):
                if v is node: setattr(parent,f,node.operand)
                elif isinstance(v,list) and node in v: v[v.index(node)]=node.operand
    ast.fix_missing_locations(tree); return ast.unparse(tree),kind,line
def work(args):
    wid,target,idxs,cmds=args
    wd=f'/home/claude/mut/w{wid}'; shutil.rmtree(wd,ignore_errors=True); shutil.copytree(SNAP,wd,ignore=shutil.ignore_patterns('.git'))
    src=open(f'{SNAP}/{target}').read(); res=[]
    for i in idxs:
        try: new,kind,line=apply(src,i)
        except Exception as e: res.append({'i':i,'status':'gen_error','err':str(e)[:80]}); continue
        open(f'{wd}/{target}','w').write(new); killed_by=None
        for c in cmds:
            try: r=subprocess.run(c,shell=True,cwd=wd,capture_output=True,timeout=60)
            except subprocess.TimeoutExpired: killed_by=c+' (timeout)'; break
            if r.returncode!=0: killed_by=c; break
        res.append({'i':i,'kind':kind,'line':line,'status':'killed' if killed_by else 'SURVIVED','by':killed_by})
        subprocess.run('git checkout -q . 2>/dev/null; true',shell=True,cwd=wd)
    open(f'{wd}/{target}','w').write(src); return res
if __name__=='__main__':
    target,n,out=sys.argv[1],int(sys.argv[2]),sys.argv[3]; cmds=json.load(open(sys.argv[4]))
    src=open(f'{SNAP}/{target}').read(); total=len(sites(ast.parse(src)))
    random.seed(20261111); idxs=sorted(random.sample(range(total),min(n,total)))
    # baseline must pass
    for c in cmds:
        r=subprocess.run(c,shell=True,cwd=SNAP.replace('snap','mt'),capture_output=True,timeout=120)
        assert r.returncode==0,('BASELINE FAILS',c,r.stderr[-300:])
    with mp.Pool(2) as p: parts=p.map(work,[(0,target,idxs[0::2],cmds),(1,target,idxs[1::2],cmds)])
    res=sorted(parts[0]+parts[1],key=lambda r:r['i'])
    json.dump({'target':target,'sites_total':total,'sampled':len(idxs),'results':res},open(out,'w'),indent=1)
    import collections; print(target,total,'sites; sampled',len(idxs),collections.Counter(r['status'] for r in res))
