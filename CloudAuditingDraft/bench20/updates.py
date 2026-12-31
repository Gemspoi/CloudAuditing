"""C1. Single-edit transactions. Prefixes of the same paired traces, wall times in ns."""
from native import *
from copy import copy
import gc
N=16384
def append(w,j):
    x=w.log
    x[0][j]=b.rt.digest(b'v',b.R,b.rt.u(j),w.records[j])
    for bottom,upper in zip(x,x[1:]):
        j//=2
        upper[j]=b.rt.digest(b'n',b.R,bottom[j*2],bottom[j*2+1])
def clone(w):
    z=copy(w)
    for name in ['hist','live','positions','vectors','trees','records','status','truth']:
        setattr(z,name,copy(getattr(w,name)))
    z.log=[r[:] for r in w.log]
    return z

def changes(action,seed,count):
    rng=random.Random(700000+seed)
    # Modify and delete distinct original identities. Insert fresh blocks at random legal ranks.
    ids=rng.sample(range(N),count)
    positions=list(range(N))
    for k,i in enumerate(ids):
        if action=='insert':
            j=rng.randrange(N+k+1)
            yield j,N+k,0,content.block(N+k)
        elif action=='delete':
            j=positions.index(i)
            positions.pop(j)
            yield j,i,0,None
        else:yield i,i,1,content.block(i,1)

def measure(base,action,seed,trace):
    w=clone(base)
    gc.collect()
    marks=[]
    start=tick()
    for k,(rank,i,rev,buf) in enumerate(trace,1):
        e=None
        if action!='delete':
            bid=63+k
            e=b.rt.leaf(i,rev,bid,content.commit(buf))
            w.positions[i,rev]=0
            w.hist[bid]=[e]
            w.seal(bid)
            append(w,bid)
        w.tree=b.rt.change(w.tree,rank,action,e)
        if action=='insert':w.live.insert(rank,e)
        elif action=='replace':w.live[rank]=e
        else:w.live.pop(rank)
        w.version+=1
        w.seq+=1
        w.publish()
        w.J=H(b.FILE+w.header)+w.log[-1][0]+w.policy[-1][0]+b.rt.u(w.seq)
        if k%100==0 or k==len(trace):marks.append((k,tick()-start))
    # Outside the clock, independently rebuild the registry and check every old signature byte.
    assert w.log==b.merkle(b.R,b.LOG_N,w.records)
    assert all(w.records[j]==rec for j,rec in base.records.items())
    assert len(w.records)==64+(len(trace) if action!='delete' else 0)
    assert w.status==base.status and w.tree.size==len(w.live)
    assert [b.data(x) for x in w.live]==b.c.verify(w.tree.root,list(range(len(w.live))),
                                                   b.c.prove(w.tree,list(range(len(w.live))))[0])
    p.source=source
    q=p.challenge(w,seed,s=452,order='sorted')
    oracle.check(p.Session(q).main(p.generate(w,q)[0]),oracle.expected(oracle.truth(w,q)))
    return [dict(route=base.mode,action=action,seed=seed,N=N,count=k,elapsed_ns=elapsed,
                 appended=0 if action=='delete' else k,old_records_unchanged=True,verified=True)
            for k,elapsed in marks]
def run():
    path=RAW/'updates.jsonl'
    if path.exists():raise FileExistsError(path)
    ws=world('full16384',['tree','pp'])
    for action in ['insert','delete','replace']:
        print('updates',action,flush=True)
        for seed in range(99,110):
            trace=list(changes(action,seed,10 if seed==99 else 500))
            names=['tree','pp'] if seed%2 else ['pp','tree']
            rows=[r for name in names for r in measure(ws[name],action,seed,trace)]
            if seed!=99:emit('updates.jsonl',rows)
if __name__=='__main__':run()
