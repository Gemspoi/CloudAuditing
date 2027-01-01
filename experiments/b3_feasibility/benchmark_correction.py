"""Experiment 2. Six ratios, 30 complete independent 50-transition traces each.
A: re-grade a verified fixed sample. B: new challenge, no previous evidence cache.
"""
from runtime import *
from benchmark_m import elapsed, rotate
from policy import change, reissue, bootstrap, incremental, apply_delta
import gc

ARMS = ['B1-Tree','B2-Tree','B3-A','B3-B']


def make_views(w, objects):
    for route,(v,hist) in objects.items():
        hist.policy, hist.status = w.policy, w.status
        root = w.receipt_tree[-1][0] if route=='B3-A' else w.J[32:64]
        v.J = w.J[:32]+root+w.J[64:]


def init(w, objects, sample):
    caches, fees = {}, {}
    reference = oracle.truth(w,sample)
    for route in ARMS:
        v,h = objects[route]
        q = replace(sample,J=v.J)
        # The cache must be populated by the receiving verifier, not the oracle.
        service,client = client_parts(route,v,h,q)
        wire = service.first(q.wire())
        got = client.main(wire)
        oracle.check(got,oracle.expected(reference))
        book = NS(J=v.J,policy=h.policy,status=h.status)
        caches[route],fees[route] = bootstrap(v,book,got[0],q.sid)
    return caches,fees


def trial(archive0, objects, rep, ratio, length, warm, dest, worker):
    w = protocol21.clone(archive0)
    make_views(w,objects)
    fixed = challenge(w,SEED+50000+rep)
    caches, costs = init(w,objects,fixed)
    tags = H(b''.join(w.records.values()))
    prior = oracle.truth(w,fixed)
    for t in range(1,length+1):
        # Common random numbers across ratios. Nested changed sets, different each round.
        seed = SEED+100000+rep*100+t
        fresh = challenge(w,seed)
        chosen = set(Random(seed+91100).sample(range(100),ratio))
        delta, fee = change(w,chosen)
        fee.update(reissue(w,chosen))
        assert w.J[:64] == archive0.J[:64] and w.header == archive0.header
        assert H(b''.join(w.records.values())) == tags
        make_views(w,objects)
        q = replace(fresh,J=w.J,sid=H(pack('>QQQ',seed,ratio,t))[:16])
        expected = oracle.truth(w,q)
        a_truth = oracle.truth(w,replace(fixed,J=w.J))
        hit = sum(r[5] in chosen for r in a_truth)
        assert hit == sum(x[8]!=y[8] for x,y in zip(prior,a_truth,strict=True))
        prior = a_truth
        hits = [k for k,(a,*_) in w.truth.items() if a in chosen]
        record = dict(rep=rep,r=ratio,t=t,worker=worker,seed=seed,order=rotate(ARMS,rep+t+ratio),
                      corrected=sorted(chosen),batches=len(hits),blocks=sum(len(w.hist[k]) for k in hits),
                      fixed_affected=hit,fresh_affected=sum(x[5] in chosen for x in expected),
                      fixed_counts=old.counts(a_truth),fresh_counts=old.counts(expected),
                      fixed_digest=old.digest(a_truth),fresh_digest=old.digest(expected),update=fee,
                      A={},B={})
        if t == 1:
            record.update(bootstrap=costs,fixed_challenge=H(fixed.wire()[55:]).hex(),original=tags.hex())
        if warm:
            from test_correctness import rejected
            c = caches['B3-B']
            J = objects['B3-B'][0].J
            req = q.sid+c.J[64:]+H(J)
            rejected(lambda:apply_delta(c,J,req,p.frame(H(req),0,b'\0\0')))
            rejected(lambda:apply_delta(c,J,req,p.frame(H(req),0,delta[:-1])))
            rejected(lambda:apply_delta(c,J,req,p.frame(H(req),0,delta+b'!')))
            assert c.J != J
        gc.disable()
        for route in record['order']:
            v,h = objects[route]
            record['A'][route]=incremental(route,v,caches[route],seed+ratio*10**6,delta,w,a_truth,warm)
            record['B'][route]=elapsed(route,(v,h),w,q,expected,fields=False)
        gc.enable()
        assert record['B']['B1-Tree']['proof']==record['B']['B2-Tree']['proof']
        assert len({x['challenge'] for x in record['B'].values()})==1
        assert len({x['down'] for x in record['A'].values()})==1
        if not warm:
            write(dest,record)
            dest.flush()
        if t % 10 == 0:
            gc.collect(0)


def run(dest,start=0,step=1):
    count()
    layout, blobs = dataset(CORRECT)
    w = build(layout,100,'tree')
    reg = register_all(w)
    objects = dict(bundle({'tree': w},blobs))
    if start==0:
        (dest/'reg.json').write_bytes(json.dumps(reg,indent=2).encode())
    jobs = [(rep,r) for rep in range(REPS) for r in RATIOS]
    Random(230215).shuffle(jobs)
    with (dest/f'correction-{start}.jsonl').open('x',encoding='utf8',newline='\n') as fp:
        for r in RATIOS:
            trial(w,objects,100,r,1,True,None,start)
        for i,(rep,r) in enumerate(jobs[start::step]):
            gc.collect()
            trial(w,objects,rep,r,max(ROUNDS),False,fp,start)
            print('correction',start,i+1,len(jobs[start::step]),rep,r,flush=True)


if __name__ == '__main__':
    if sys.argv[1]=='--test':
        count()
        layout, blobs = dataset(CORRECT)
        w = build(layout,100,'tree')
        register_all(w)
        objects = dict(bundle({'tree': w},blobs))
        trial(w,objects,101,50,2,True,None,0)
        print('policy guard: two transitions, all 4 routes, full and cached, reference and errors OK')
    else:
        run(Path(sys.argv[1]),*map(int,sys.argv[2:]))
