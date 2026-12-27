"""Secondary controls after the primary run: native batches, or retransmit same opening.
No simulator fault label is available inside request() or the grouping decision.
"""
from measure import *
sys.path.insert(0,str(ROOT/'src'))
from faults import trial,inject

def batch_unit(w,q,seed,tab):
    q=replace(q,order='batch')
    frames,stats=issue(w,q,'joint')
    bs=sorted({r[9] for r in tab})
    out=[]
    for what in ['ok','missing','drop']:
        body=list(frames)
        missing={}
        target=None
        if what!='ok':
            target=min(bs,key=lambda b:(-sum(x[9]==b for x in tab),b))
            k=bs.index(target)+3
            body[k]=None if what=='drop' else b''
            missing={i:'TIMEOUT' if what=='drop' else 'MISSING' for i,r in enumerate(tab) if r[9]==target}
        v=Session(q)
        t=ms()
        got=v.main(body)
        ver=ms()-t
        assert got==v.result(True)
        errors=oracle.check(got,oracle.expected(tab,bad=missing))
        rx=sum(len(x) for x in body if x)
        out.append(dict(dict(info(w,q,seed,'by_batch'),**stats),stage='extra',fault=what,ver=ver,
             covered=len(tab)-len(missing),first=len(tab)-len(missing),down=rx if what=='missing' else stats['down'],
             received=rx,cy=got[1],A=got[2],errors=errors,unavailable=target,units=len(bs)))
    return out

def repeat(w,q,seed,tab):
    frames,stats=issue(w,q,'joint')
    out=[]
    for what in ['drop','missing']:
        first,bad,cy,target,lost=inject(frames,what,q,tab)
        v=Session(q)
        t=ms()
        got=v.main(first)
        req=v.request()
        # Deterministic policy: resend the same failed unit, whatever the cause.
        failed=[ids for ids in partition(q,v.rows) if all(i not in v.got for i in ids)]
        assert sorted(sum(failed,[]))==sorted(i for i in range(len(tab)) if i not in v.got)
        v.pending=H(req),failed
        t_first=ms()-t
        oracle.check(got,oracle.expected(tab,bad=bad))
        t=ms()
        refs=[]
        rows=c.verify(w.tree.root,q.ranks,c.prove(w.tree,q.ranks)[0],boundary=refs)
        again=[]
        for j,ids in enumerate(failed):
            if target in {rows[i][2] for i in ids}:again.append(b'')
            else:again.append(frame(H(req),j,make_unit(w,rows,ids,refs,'joint',False)[0]))
        extra=ms()-t
        t=ms()
        got=v.complete(again)
        ver=t_first+ms()-t
        left=bad if target is not None else {}
        err=oracle.check(got,oracle.expected(tab,bad=left,closed=True))
        assert got==v.result(True)
        rx=sum(len(x) for x in first if x)
        d=sum(map(len,again))
        out.append(dict(dict(info(w,q,seed,'repeat'),**stats),stage='extra',budget=1,fault=what,ver=ver,
             first=len(tab)-len(bad),covered=len(tab)-len(left),down=d+(rx if target is not None else stats['down']),
             received=d+rx,rounds=2,up=len(req)+stats['up'],gen=stats['gen']+extra,retry_down=d,retry_up=len(req),
             cy=got[1],A=got[2],errors=err,unavailable=target,units=q.h))
    return out

def run(stage):
    for case in ('mixed','cross'):
        path=OUT/stage
        if all((path/f'extra_{case}_{seed}.jsonl').exists() for seed in CFG[stage]):continue
        a=views(case,['joint'])['pp']
        for seed in [51]+CFG[stage]:
            name=path/f'extra_{case}_{seed}.jsonl'
            if name.exists():continue
            q=challenge(a,seed,16 if seed==51 else 452)
            tab=oracle.truth(a,q)
            arms=[(batch_unit,q),(repeat,q),(repeat,replace(q,h=4,order='sorted'))]
            if seed%2:arms.reverse()
            rows=[]
            for fn,task in arms:rows.extend(fn(a,task,seed,tab))
            if seed!=51:save(name,rows)
        print(stage,case,'supplemental controls OK',flush=True)
if __name__=='__main__':run(sys.argv[1])
