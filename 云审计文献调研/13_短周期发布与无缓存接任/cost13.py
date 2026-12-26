"""Charge the reference tree in full. Charge the ring only for coalesced group updates."""
from statistics import median
from base13 import (entries,initial_refs,changes,output,N,rt,now,SEEDS,PATTERNS)
from rank13 import tree,apply,items
from paged import Pages
from opening import commit,change,scalar
from traces import initial,add
from joint import make


def local(xs,k,cap,ops):
    v = tree(xs,cap)
    mark = N-1
    v.root(cap,mark)
    t = now()
    for j in range(0,len(ops),k):
        batch = ops[j:j+k]
        v,root,_,_ = apply(v,mark,batch,cap)
        mark = batch[-1][2]
    return now()-t,items(v),root


def ring_only(start,old_cs,field,points,ops,k,check_full):
    p = Pages(start,258,False)
    before = {z:(tuple(z.vec),c) for z,c in zip(p.pages,old_cs)}
    elapsed = 0
    count = 0
    for j,(d,i,x) in enumerate(ops):
        p.edit(d,None)
        p.edit(i,add(points,j,1))
        if (j+1)%k:
            continue
        after = {}
        for page in p.pages:
            z = tuple(page.vec)
            if page in before:
                prev,c = before[page]
                if z==prev:
                    after[page] = (prev,c)
                    continue
                differences = [(t,field[a],field[b]) for t,(a,b) in enumerate(zip(prev,z)) if a!=b]
            if page not in before or len(differences)>=page.n:
                values = [field[a] for a in z]
                count += page.n
                t = now()
                c = commit(values)
            else:
                count += len(differences)
                t = now()
                c = change(c,differences)
            elapsed += now()-t
            after[page] = (z,c)
        before = after
    if check_full:
        for vec,c in before.values():
            assert c==commit([field[a] for a in vec])
    return elapsed,count,p


def compare():
    pts = entries()
    start = initial(pts)
    xs = initial_refs()
    fields = {a.data:scalar(b"leaf12P",a.data) for a in start+[add(pts,j,1) for j in range(512)]}
    fields[0] = 0
    old_cs = [commit([fields[a] for a in z.vec]) for z in Pages(start,258,False).pages]
    for pattern in PATTERNS:
        for seed in SEEDS:
            ops = list(changes(pattern,512,seed,1))
            table = dict(zip(xs,start))
            full = make(start)
            t = now()
            for j,(d,i,x) in enumerate(ops):
                table[x] = add(pts,j,1)
                full = rt.change(rt.change(full,d,"delete"),i,"insert",table[x])
            avl = now()-t
            baseline = {}
            for k in (1,4,16,64):
                group,count,p = ring_only(start,old_cs,fields,pts,ops,k,seed==SEEDS[0] and k==16)
                for cap in (32,128):
                    trials = [local(xs,k,cap,ops) for _ in range(3)]
                    _,seq,root = trials[0]
                    assert all(r==root for _,_,r in trials) and baseline.setdefault(cap,root)==root
                    p.confirm([table[x] for x in seq])
                    yield dict(pattern=pattern,seed=seed,cap=cap,k=k,pairs=512,
                               full_avl_immediate_ms=avl,ring_terms=count,ring_group_ms=group,
                               ref_ms=median(t for t,_,_ in trials))


if __name__=="__main__":
    result = []
    for row in compare():
        result.append(row)
        if len(result)%8==0:
            output("同周期计时",result)
            print(row["pattern"],row["seed"],len(result),flush=True)
