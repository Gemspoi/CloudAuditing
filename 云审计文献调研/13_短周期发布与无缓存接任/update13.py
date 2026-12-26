"""Short releases. k counts delete/insert PAIRS. Only final roots are published."""
from statistics import median
from random import Random
from base13 import (SEEDS, PATTERNS, initial_refs, changes, output, now, N)
from rank13 import tree, items, apply, witness, replay, delta, extend, stub, retained
from traces import percentile


def one(xs,ops,cap,k,window):
    mark = N-1
    v = tree(xs,cap)
    root = v.root(cap,mark)
    meter = []
    sizes,carry,peak = [],[],[]
    local,recv,with_state = [],[],[]
    for j in range(0,len(ops),k):
        batch = ops[j:j+k]
        seen = set()
        t = now()
        a,new,c,s = apply(v,mark,batch,cap,seen)
        local.append(now()-t)
        proof = witness(v,seen)
        t = now()
        assert replay(root,mark,batch,cap,proof)==new
        recv.append(now()-t)
        raw = witness(v,seen,False)
        assert replay(root,mark,batch,cap,raw,False)==new
        if j%(window*k)==0:
            held = stub(v)
        frame = delta(v,seen,held)
        t = now()
        held,agreed = extend(held,root,cap,mark,batch,frame)
        with_state.append(now()-t)
        assert agreed==new
        carry.append(len(frame))
        peak.append(retained(held))
        sizes.append(len(proof))
        meter.append(c+s+[len(raw)])
        v,root,mark = a,new,batch[-1][2]
    nh,inp,sp,mg,rot,raw = map(sum,zip(*meter))
    return v,root,dict(snapshots=len(meter),hashes=nh,input_B=inp,splits=sp,merges=mg,rebalance=rot,
                       raw_B=raw,stateless_B=sum(sizes),p95_B=percentile(sizes,95),
                       window=window,carry_B=sum(carry),carry_p95_B=percentile(carry,95),
                       peak_B=max(peak),apply_ms=sum(local),replay_ms=sum(recv),
                       carry_ms=sum(with_state),p95_ms=percentile(recv,95))


def run(pattern,n,seed,width,cap,shuffle,periods):
    ops = list(changes(pattern,n,seed,width))
    xs = initial_refs()
    if shuffle:
        Random(seed).shuffle(xs)
    v = tree(xs,cap)
    v.root(cap,N-1)
    t = now()
    v,root,c,stats = apply(v,N-1,ops,cap,eager=True)
    eager_ms = now()-t
    model = xs[:]
    for d,i,z in ops:
        model.pop(d)
        model.insert(i,z)
    assert model==items(v)
    for k in periods:
        assert k%width==0 and n%k==0
        w,r,row = one(xs,ops,cap,k,16)
        assert r==root and items(w)==model
        assert stats==[row[f] for f in ("splits","merges","rebalance")]
        yield dict(pattern=pattern,pairs=n,seed=seed,width=width,cap=cap,shuffle=int(shuffle),k=k,
                   eager_hashes=c[0],eager_input_B=c[1],eager_ms=eager_ms,**row)


if __name__=="__main__":
    data = []
    for pattern in PATTERNS:
        for seed in SEEDS:
            for cap in (8,32,128):
                data.extend(run(pattern,512,seed,1,cap,False,(1,4,16,64)))
            if pattern=="uniform":
                data.extend(run(pattern,512,seed,1,32,True,(1,4,16,64)))
        print(pattern,len(data),flush=True)
        output("短周期更新",data)
    for seed in SEEDS:
        data.extend(run("switch",8192,seed,16,32,False,(16,64)))
    output("短周期更新",data)
