"""One local timing per paired challenge. Journal each complete block atomically."""
from protocol import *
import oracle
import platform, os, importlib.metadata as md
from collections import Counter

CFG=json.loads((ROOT/'configs/design.json').read_text('utf8'))
ROUTES=CFG['methods']
CORE=CFG['core']
def fingerprint():
    files=[ROOT/'configs/design.json',ROOT/'configs/test_srs.json']+[
        ROOT/'src'/(m+'.py') for m in ('base','protocol','oracle','measure')]+[ROOT/'tests/regress.py']
    return {f.name:H(f.read_bytes()).hex() for f in files}
def metadata():
    files=fingerprint()
    return dict(files=files,build=H(dump(files).encode()).hex(),git='2ad99202a106f9dc34694f0d7a0a5cdd6f25b020',
                python=sys.version,system=platform.platform(),processor=platform.processor(),
                cpu='Intel Core i5-10200H 2.40GHz (collection host)',logical=os.cpu_count(),threads=1,
                BLST15=os.getenv('BLST15','default'),blst_sha=H(c.PATH.read_bytes()).hex(),
                blst='0.3.16',cryptography=md.version('cryptography'),pyblst=md.version('pyblst'))
def save(path,items):
    tmp=path.with_suffix('.pending')
    tmp.write_text(''.join(dump(item)+'\n' for item in items),'utf8')
    tmp.replace(path)

def info(w,q,seed,route):
    return dict(case=w.case,seed=seed,route=route,N=len(w.live),s=len(q.ranks),m=0,
                challenge=H(q.wire()[55:]).hex(),sid=q.sid.hex(),pin=H(q.J).hex(),
                h=q.h,order=q.order,shared=q.shared,rounds=1,fault='ok',budget=0)
def issue(w,q,route):
    raw=q.wire()
    t=ms()
    frames,detail=generate(w,q,'stored' if route=='half' else route,len(w.hist)//2 if route=='half' else None)
    gen=ms()-t
    return frames,dict(detail,gen=gen,up=len(raw),down=sum(map(len,frames)),
                       frames=list(map(len,frames)),wire=H(b''.join(frames)).hex())
def verify_normal(w,q,frames,ref,tag):
    v=Session(q)
    t=ms()
    actual=v.main(frames)
    ver=ms()-t
    if q.mode=='head':
        assert actual==([],'PASS',1)
        return dict(ver=ver,covered=0,first=0,cy='PASS',A=1,errors=[0]*4)
    t=ms()
    normal=v.result(True)
    base_ms=ms()-t
    error=oracle.check(actual,ref)
    assert actual==normal,tag
    return dict(ver=ver,ordinary_map=base_ms,covered=len(actual[0]),first=len(actual[0]),cy=actual[1],
                A=actual[2],errors=error)

def views(case,routes):
    common=layout(case)
    modes=set(r if r in ('head','tree') else 'pp' for r in routes)
    worlds={}
    for mode in sorted(modes):
        a=Archive(case,mode,layout_data=common)
        if mode=='pp' and ('stored' in routes or 'half' in routes):
            a.store=Store(a.vectors,case)
        if mode!='head':a.changed()
        worlds[mode]=a
    return worlds

def block_normal(worlds,seed,routes,s=452,m=0):
    routes=list(routes)
    if seed%2:routes.reverse()
    j=seed%len(routes)
    routes=routes[j:]+routes[:j]
    result=[]
    pp=set();answers=set();samples=set()
    a=worlds['pp']
    sample=challenge(a,seed,s,m)
    truth=oracle.truth(a,sample)
    ref=oracle.expected(truth)
    y=oracle.ref_y(a,sample)
    for pos,route in enumerate(routes):
        mode=route if route in ('tree','head') else 'pp'
        w=worlds[mode]
        t=ms()
        q=challenge(w,seed,s,m)
        q.wire()
        setup=ms()-t
        frames,cost=issue(w,q,route)
        res=verify_normal(w,q,frames,ref,route)
        assert frames[1][38:]==y
        row=info(w,q,seed,route)
        row.update(cost,**res,m=m,stage='speed',position=pos,challenge_ms=setup,
                   hit=len({x[9] for x in truth}),g=len({x[5] for x in truth}),
                   peak_process=c.rss_peak(),install=24752 if mode=='pp' else 0)
        row['sample_sha']=H(b''.join(pack('>II',k,data(w.live[k])[0])+weight.to_bytes(32,'big')
                              for k,weight in zip(q.ranks,q.weights))).hex()
        samples.add(row['sample_sha'])
        if mode=='pp':pp.add((row['pi'],row['wire']))
        result.append(row)
    assert len(pp)==1 and len(samples)==1
    return result

def speeds(run,path,extra=False):
    jobs=[]
    if not extra:
        for case in CORE:
            jobs.append((case,ROUTES+(['half'] if case=='old' else []),[(452,0)]))
    else:
        jobs=[('long',ROUTES,[(452,0)]),
              ('full4096',['joint','tree'],[(452,0)]),
              ('full8192',['joint','tree'],[(452,0)]),
              ('full16384',['tree','joint','batch','stored'],[(s,0) for s in CFG['s']]+[(452,m) for m in CFG['m']])]
    for case,routes,work in jobs:
        todo=[(s,m,seed,path/f'speed_{case}_{s}_{m}_{seed}.jsonl') for s,m in work for seed in CFG[run]]
        if all(p.exists() for s,m,seed,p in todo):continue
        print(run,case,'starting',flush=True)
        worlds=views(case,routes)
        block_normal(worlds,31,routes,16)
        for s,m,seed,p in todo:
            if p.exists():continue
            rows=block_normal(worlds,seed,routes,s,m)
            save(p,rows)
        print(case,'done',flush=True)

def run(which,stage):
    path=OUT/which
    path.mkdir(exist_ok=True)
    env=path/'environment.json'
    current=metadata()
    if env.exists():
        old=json.loads(env.read_text('utf8'))
        assert old['build']==current['build'] and old['blst_sha']==current['blst_sha'],'changed setup; use new directory'
    else:env.write_text(dump(current),'utf8')
    if stage=='speed':speeds(which,path)
    if stage=='scan':speeds(which,path,True)
    if stage=='fault':
        import faults
        faults.run(which,path)
    if stage=='writes':
        import lifecycle
        lifecycle.run(which,path)

if __name__=='__main__':run(*sys.argv[1:3])
