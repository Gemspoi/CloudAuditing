"""Online writer, no delay across releases. Reset fully if retained bytes exceed quota."""
from base13 import (SEEDS, PATTERNS, initial_refs, changes, output, now, N)
from rank13 import tree, apply, witness, demand, stub, retained, transmit
from traces import percentile


def one(pattern,seed,k,cap,n,width):
    ops = list(changes(pattern,n,seed,width))
    v = tree(initial_refs(),cap)
    root = v.root(cap,N-1)
    limits = (1024,4096,8192,16384,32768)
    held,shadow,m = {},{},{}
    for lim in limits:
        held[lim],shadow[lim],m[lim] = stub(v),stub(v),[]
    mark = N-1
    full = []
    times = []
    for j in range(0,n,k):
        batch = ops[j:j+k]
        seen = set()
        a,new,_,_ = apply(v,mark,batch,cap,seen)
        whole = witness(v,seen)
        full.append(len(whole))
        t = now()
        _,r = demand(stub(v),root,cap,mark,batch,whole)
        times.append(now()-t)
        assert r==new
        for lim in limits:
            t = now()
            shadow[lim],frame = transmit(v,seen,shadow[lim],cap,mark,batch)
            send = now()-t
            t = now()
            h,got = demand(held[lim],root,cap,mark,batch,frame)
            used = retained(h)
            held[lim] = stub(h) if used>lim else h
            elapsed = now()-t
            if used>lim:
                shadow[lim] = stub(a)
            assert got==new and len(frame)<=len(whole)
            assert held[lim].stamp()==shadow[lim].stamp()
            m[lim].append((len(frame),elapsed,send,used,retained(held[lim]),int(used>lim)))
        v,root,mark = a,new,batch[-1][2]
    for lim,rows in m.items():
        data,ms,send,work,kept,reset = zip(*rows)
        yield dict(pattern=pattern,seed=seed,width=width,pairs=n,cap=cap,k=k,budget_B=lim,
                   snapshots=n//k,full_B=sum(full),demand_B=sum(data),p95_B=percentile(data,95),
                   reset=sum(reset),peak_B=max(kept),temp_B=max(work),zero=data.count(0),
                   full_ms=sum(times),demand_ms=sum(ms),sender_extra_ms=sum(send))


if __name__=="__main__":
    data = []
    for pattern in PATTERNS:
        for seed in SEEDS:
            for k in (1,4,16):
                data.extend(one(pattern,seed,k,32,512,1))
        output("限额补证",data)
        print(pattern,len(data),flush=True)
