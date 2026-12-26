"""Equal persistent payload budgets. No history of audit verdicts is stored."""
from heapq import heappop,heappush
from base13 import (SEEDS,PATTERNS,N,now,output,initial_refs,changes)
from rank13 import tree,apply,stub,retained,transmit,demand
from traces import percentile


def trim(root,budget,policy,last):
    if retained(root)<=budget:
        return root
    if policy=="reset":
        return stub(root)
    if policy not in ("coverage","last","blend"):
        raise ValueError("policy")
    # Largest live interval first. Optionally favor intervals that contain
    # either/both of the two just-edited ranks. Ties use a deterministic index.
    kept = stub(root)
    left = budget-38
    queue = []

    def offer(x,y,lo):
        if x.left is None and x.items is None:
            return
        cost = 39 if x.left is not None else retained(x)-38
        locality = sum(lo<=i<lo+x.n for i in last)
        weight = {"coverage":0,"last":N+1,"blend":N//32}[policy]
        score = x.n+weight*locality
        heappush(queue,(-score,lo,cost,x,y))
    offer(root,kept,0)
    while queue:
        _,lo,cost,x,y = heappop(queue)
        if cost>left:
            continue
        left -= cost
        if x.items is not None:
            y.items = x.items
        else:
            y.left,y.right = stub(x.left),stub(x.right)
            offer(x.left,y.left,lo)
            offer(x.right,y.right,lo+x.left.n)
    return kept


def compare(pattern,seed,budget,cap=32,n=512):
    policies = ("reset","coverage","last","blend")
    ops = list(changes(pattern,n,seed,1))
    v = tree(initial_refs(),cap)
    mark = N-1
    root = v.root(cap,mark)
    state = {p:(stub(v),stub(v),[]) for p in policies}
    for op in ops:
        seen = set()
        a,new,_,_ = apply(v,mark,[op],cap,seen)
        for p,(shadow,h,stats) in state.items():
            shadow,data = transmit(v,seen,shadow,cap,mark,[op])
            t = now()
            h,got = demand(h,root,cap,mark,[op],data)
            h = trim(h,budget,p,op[:2])
            elapsed = now()-t
            shadow = trim(shadow,budget,p,op[:2])
            assert got==new==h.root(cap,op[-1])==shadow.root(cap,op[-1])
            stats.append((len(data),elapsed,retained(h)))
            state[p] = shadow,h,stats
        v,root,mark = a,new,op[-1]
    for p,(_,_,stats) in state.items():
        data,ms,peak = zip(*stats)
        assert max(peak)<=budget
        yield dict(pattern=pattern,seed=seed,pairs=n,cap=cap,budget_B=budget,policy=p,
                   total_B=sum(data),p95_B=percentile(data,95),zero=data.count(0),
                   peak_B=max(peak),writer_ms=sum(ms))


if __name__=="__main__":
    rows = []
    for pattern in PATTERNS:
        for seed in SEEDS:
            for budget in (1024,4096,8192):
                rows.extend(compare(pattern,seed,budget))
            output("等额保留",rows)
            print(pattern,seed,len(rows),flush=True)
