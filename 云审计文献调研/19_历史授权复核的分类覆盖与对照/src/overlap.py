"""Exploratory constant-weight 1-cover-free control, separate from the locked primary experiment."""
from experiment import *
from itertools import combinations

class CoverQuery(Request):
    def wire(self):
        raw=Query.wire(replace(self,order='sorted'))
        return raw[:52]+bytes([5])+raw[53:]

def cover(rows,h=8):
    batches=sorted({x[2] for x in rows})
    weight=2 if len(batches)<=28 else 3
    labels=list(combinations(range(h),weight))
    require(len(batches)<=len(labels),'too many batches')
    # Deterministic cyclic ordering spreads occurrences. No grade/availability input.
    def key(t):
        return min(tuple(sorted((v-i)%h for v in t)) for i in t),t
    codes=dict(zip(batches,sorted(labels,key=key)))
    parts=[[i for i,x in enumerate(rows) if j in codes[x[2]]] for j in range(h)]
    require(all(parts),'empty pool')
    return parts

def create(w,q):
    proof,rows,refs=directory(w,q)
    tag=q.tag
    y=answer([source(FILE,i,r) for i,r,b,d in rows],q.weights,[list(range(len(rows)))])
    parts=cover(rows)
    return [frame(tag,65535,w.header+proof),frame(tag,65534,y)]+[
        frame(tag,j,make_unit(w,rows,ids,refs,'joint',False)[0]) for j,ids in enumerate(parts)],parts

def verify(q,p):
    require(q.h==8 and len(p)==10,'shape')
    rows,refs=inspect_head(q,p[0])
    check_content(rows,q.weights,unframe(q.tag,65534,p[1]),False,False)
    got={}
    for j,ids in enumerate(cover(rows)):
        if not p[j+2]:continue
        try:
            proof=unframe(q.tag,j,p[j+2])
            new=validate_unit(q,rows,ids,refs,proof)
        except (ValueError,InvalidSignature):
            continue
        require(all(got.get(i,x)==x for i,x in new.items()),'inconsistent')
        got.update(new)
    lines=reports(q,got,['MISSING']*len(rows))
    return lines,'PASS',int(all(p) and all(t[8]=='PASS' for t in lines))

def execute_overlap(pair):
    case,seed=pair
    path=OUT/'overlap'/f'{case}_{seed}.jsonl'
    if path.exists():return
    w=fixture(case,'pp',3)
    q=challenge(w,seed)
    q=CoverQuery(q.J,q.mode,q.sid,q.ranks,q.weights,8,'cover',False)
    tab=oracle.truth(w,q)
    t=ms()
    wire,parts=create(w,q)
    gen=ms()-t
    results=[]
    labels=[{tab[i][9] for i in ids} for ids in parts]
    # Check every single erasure in the dependency model independently.
    for b in set.union(*labels):
        remain=set.union(*(set(ids) for ids,l in zip(parts,labels) if b not in l))
        assert remain=={i for i,r in enumerate(tab) if r[9]!=b}
    for fault,bs in [('ok',[]),('max',choices(tab,seed)['max']),('multi',choices(tab,seed)['multi'])]:
        mask=[not set(bs)&l for l in labels]
        pkt=wire[:2]+[z if keep else b'' for z,keep in zip(wire[2:],mask)]
        t=ms()
        got=verify(q,pkt)
        ver=ms()-t
        loss=set(range(len(tab)))-set(i for p,k in zip(parts,mask) if k for i in p)
        intrinsic={i for i,r in enumerate(tab) if r[9] in bs}
        assert intrinsic<=loss
        if fault!='multi':assert intrinsic==loss
        ref=oracle.expected(tab,bad=dict.fromkeys(loss,'MISSING'))
        oracle.check(got,ref)
        results.append(dict(case=case,seed=seed,challenge=H(q.wire()[55:]).hex(),fault=fault,missing=bs,
            first=len(tab)-len(loss),intrinsic=len(intrinsic),extra=len(loss-intrinsic),wire=H(b''.join(wire)).hex(),
            cost=len(q.wire())+sum(map(len,pkt)),maxunit=max(map(len,wire[2:])),maxrows=max(map(len,parts)),
            copies=sum(map(len,labels)),g0=gen,v0=ver,grades=class_n(tab,set(range(len(tab)))-loss)))
    jsonlines(path,results)
    return pair
if __name__=='__main__':
    cfg=json.loads((ROOT/'configs/locked.json').read_text('utf8'))
    pairs=[(name,s) for name,k in {**cfg['main'],**cfg['holdout']}.items() for s in range(k,k+30)]
    with ProcessPoolExecutor(4) as pool:
        for i,k in enumerate(pool.map(execute_overlap,pairs)):
            if (i+1)%10==0:print(i+1,k,flush=True)
