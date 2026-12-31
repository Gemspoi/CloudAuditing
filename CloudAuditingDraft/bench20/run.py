"""Single-process benchmark of complete, verified messages. See README for the design."""
from native import *
import hashlib, platform, importlib.metadata as meta, datetime, gc
from struct import pack
from dataclasses import replace

def trial(w,name,seed,s,h=1,m=0,fault=False,warm=False):
    q=p.challenge(w,seed,s=s,h=h,m=m,order='sorted')
    challenge=q.wire()
    assert len(challenge)==55+34*s
    t=tick()
    frames,trace=p.generate(w,q,name)
    a=tick()
    session=p.Session(q)
    got=session.main(frames)
    end=tick()
    truth=oracle.truth(w,q) if w.mode!='head' else []
    oracle.check(got,oracle.expected(truth))
    assert not session.reason
    ns=[b.data(w.live[i])[2] for i in q.ranks]
    cnt=Counter(ns)
    if m: assert len(cnt)==m
    if warm:
        neg=list(frames)
        neg[1]=neg[1][:-1]+bytes([neg[1][-1]^1])
        assert p.Session(q).main(neg)[1]=='REJECT'
        if w.mode=='pp':
            op.check=plain_check
            try:oracle.check(p.Session(q).main(frames),got)
            finally:op.check=verify_pp
    result=dict(case=w.case,N=len(w.live),s=s,seed=seed,h=h,m=m,route=name,
                hits=len(cnt),up=len(challenge),down=sum(map(len,frames)),gen_ns=a-t,ver_ns=end-a,
                opening_ms=trace['opening'],proof_hash=H(b''.join(frames)).hex(),
                ranks_hash=H(challenge[55:]).hex(),accepted=got[2],content=got[1])
    if fault:
        missing=min(cnt,key=lambda x:(-cnt[x],x))
        damaged=frames[:]
        loss=set()
        for j,unit in enumerate(oracle.units(q,truth)):
            if any(ns[i]==missing for i in unit):
                loss.update(unit)
                damaged[3+j]=b''
        sess=p.Session(q)
        oracle.check(sess.main(damaged),oracle.expected(truth,bad={i:'MISSING' for i in loss}))
        before=len(sess.got)
        req=sess.request()
        retry=p.supply(w,q,req,unavailable=missing)
        oracle.check(sess.complete(retry),oracle.expected(truth,bad={i:'MISSING' for i,z in enumerate(ns) if z==missing},closed=True))
        result.update(missing=missing,missing_rows=cnt[missing],first=before,after=len(sess.got),
                      first_down=sum(map(len,damaged)),retry_up=len(req),retry_down=sum(map(len,retry)))
    return result

def mode(r):
    return r if r in ['tree','head'] else 'pp'
def sweep(path,case,configs,tests,reps,stored=False):
    dest=RAW/path
    prior=[json.loads(z) for z in dest.read_text('utf8').splitlines()] if dest.exists() else []
    done=Counter((r['case'],r['s'],r['m'],r['seed']) for r in prior)
    if all(done[str(case),s,m,seed]==len(tests) for s,m in configs for seed in range(100,100+reps)): return
    ws=world(case,sorted(set(mode(r) for r,h in tests)),stored)
    if stored:
        inf=ws['pp'].store.info
        (RAW/f'cache_{case}.json').write_text(b.dump(inf)+'\n','utf8')
    for s,m in configs:
        print(path,case,s,m,'start',datetime.datetime.now().isoformat(),flush=True)
        for seed in range(99,100+reps):
            if done[str(case),s,m,seed]==len(tests):continue
            assert not done[str(case),s,m,seed]
            order=list(tests)
            j=(seed-100)%len(order)
            order=order[j:]+order[:j]
            if (seed-100)//len(order)%2:order.reverse()
            gc.collect()
            rows=[trial(ws[mode(name)],name,seed,s,h,m,
                        fault=path=='groups.jsonl' and case=='full16384' and s==452,warm=seed==99)
                  for name,h in order]
            assert len({r['ranks_hash'] for r in rows})==1
            if stored:assert len({r['proof_hash'] for r in rows if mode(r['route'])=='pp'})==1
            if seed!=99:
                emit(path,rows)
                if seed%5==4:print('finished',seed,flush=True)

def machine():
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r'HARDWARE\DESCRIPTION\System\CentralProcessor\0') as key:
        cpu=winreg.QueryValueEx(key,'ProcessorNameString')[0]
    machine=dict(cpu=cpu,logical=os.cpu_count(),os=platform.platform(),python=sys.version,
        libs={k:meta.version(k) for k in ['pyblst','cryptography','matplotlib','numpy']},
        blst='0.3.16',dll=H(Path(os.environ['BLST15']).read_bytes()).hex(),clock='perf_counter_ns',
        workers=1,params=op.PARAM_ID.hex(),points=H(b''.join(cache())).hex())
    f=RAW/'machine.json'
    if f.exists():assert json.loads(f.read_text('utf8'))==machine
    f.write_text(json.dumps(machine,ensure_ascii=False,indent=2)+'\n','utf8')
if __name__=='__main__':
    machine()
    five=[(r,1) for r in ('head','tree','batch','joint','stored')]
    actions=sys.argv[1:] or ['scale','batches','groups','backends','updates','external']
    if 'scale' in actions:
        for n in (16384,8192,4096):
            sweep('scale.jsonl',n,[(452,0)],five,30 if n==16384 else 10,True)
            if n==16384:sweep('scale.jsonl',n,[(s,0) for s in (64,128,256)],five,10,True)
    if 'batches' in actions:
        sweep('batches.jsonl','full16384',[(452,m) for m in (4,8,16,32,64)],[(r,1) for r in ['head','tree','joint']],10)
    if 'groups' in actions:
        for n in (16384,8192,4096):
            sweep('groups.jsonl','full'+str(n),[(s,0) for s in ((452,64,128,256) if n==16384 else (452,))],
                  [('joint',h) for h in (1,2,4,8,16)],10)
    if 'backends' in actions:
        for case in (16384,'mixed','cross','single'):
            sweep('backends.jsonl',case,[(452,0)],[('tree',4),('joint',4)],10)
    if 'updates' in actions:
        from updates import run
        run()
    if 'external' in actions:
        from external import run
        run()
