"""One signed directory header per pair, even while page rebuilding is deferred."""
from statistics import median
from base13 import (entries,changes,output,N,rt,now,PATTERNS,DOMAIN)
from base12 import Issuer
from paged import Pages
from opening import commit,change,scalar,PARAM_ID
from traces import initial,add,percentile
from joint import make
from overlay13 import advance,encode,MODE,descriptor


def freeze(p,fields,before,full=False):
    after = {}
    count = 0
    leaves = []
    for z in p.pages:
        v = tuple(z.vec)
        delta = None
        if z in before:
            old,c = before[z]
            delta = [(i,fields[x],fields[y]) for i,(x,y) in enumerate(zip(old,v)) if x!=y]
        if delta is None or len(delta)>=z.n:
            c = commit([fields[a] for a in v])
            count += z.n
        elif delta:
            c = change(c,delta)
            count += len(delta)
        z.c = c
        after[z] = (v,c)
        leaves.append(z.node())
        if full:
            assert c==commit([fields[a] for a in v])
    return after,make(leaves).root,count


def run(rows,fields,old_cs,pattern,period,immediate,owner,mode=258):
    # Reuse the precomputed initial commitments, only the edit pipeline is timed.
    ops = list(changes(pattern,512,41172,1))
    start = rows[:N]
    p = Pages(start,mode,False)
    before = {z:(tuple(z.vec),c) for z,c in zip(p.pages,old_cs)}
    before,base,_ = freeze(p,fields,before)
    if immediate:
        for z in p.pages:
            z.timed = True
            z.vec = [fields[x] for x in z.vec]
        p.timed = True
        p.tree = make([z.node() for z in p.pages])
    prior = bytes(32)
    times,commits,ordinary = [],[],[]
    meter = 0
    mark = N-1
    state = rt.digest(b"frozen258",DOMAIN,base,mark.to_bytes(4,"big"))
    pending = []
    for j,(d,i,x) in enumerate(ops):
        t = now()
        if immediate:
            p.edit(d,None)
            p.edit(i,rows[N+j])
            root = p.tree.root
        else:
            pending.append((d,i,x))
            if len(pending)==period:
                for k,(a,b,_) in enumerate(pending,j+1-period):
                    p.edit(a,None)
                    p.edit(b,rows[N+k])
                before,base,steps = freeze(p,fields,before)
                meter += steps
                pending.clear()
                mark = x
                state = rt.digest(b"frozen258",DOMAIN,base,mark.to_bytes(4,"big"))
            else:
                state = advance(state,encode((d,i,x)))
            root = rt.ref(N,rt.digest(b"end13",rt.u(len(pending)),state))
        # The same two-stage owner signs at every publication.
        operation = rt.digest(b"dir12",PARAM_ID,rt.u(mode if immediate else MODE))
        ctx = owner.context(3,j+1,prior,operation)
        sig = owner.sign(ctx,root)
        prior = rt.digest(b"signed13",ctx.message(owner.master,root,False),sig)
        elapsed = now()-t
        times.append(elapsed)
        (ordinary if pending else commits).append(elapsed)
        if not immediate:
            assert descriptor(base,mark,pending)[0]==root
    model = start[:]
    for j,(d,i,x) in enumerate(ops):
        model.pop(d)
        model.insert(i,rows[N+j])
    p.confirm(model)
    if not immediate and period==64:
        assert freeze(p,fields,before,True)[1]==base
    return dict(pattern=pattern,kind=str(mode) if immediate else "overlay",period=period,
                pairs=512,publications=len(times),terms=sum(p.writes) if immediate else meter,
                rebase=len(commits),total_ms=sum(times),median_ms=median(times),
                regular_ms=median(ordinary) if ordinary else "",boundary_ms=median(commits),
                p95_ms=percentile(times,95),p99_ms=percentile(times,99),max_ms=max(times))


if __name__=="__main__":
    pts = entries()
    rows = initial(pts)+[add(pts,j,1) for j in range(512)]
    fields = {a.data:scalar(b"leaf12P",a.data) for a in rows}
    fields[0] = 0
    cs = [commit([fields[a] for a in z.vec]) for z in Pages(rows[:N],258,False).pages]
    alt = [commit([fields[a] for a in z.vec]) for z in Pages(rows[:N],256,False).pages]
    owner = Issuer(9,257)
    results = []
    for pattern in PATTERNS:
        for k in (-2,-1,0,16,64,256):
            mode = {-2:256,-1:259}.get(k,258)
            row = run(rows,fields,alt if mode==256 else cs,pattern,max(k,1),k<=0,owner,mode)
            results.append(row)
            output("逐对签头与重建",results)
            print(pattern,k,round(row["total_ms"],1),flush=True)
