"""Exploratory writer, policy, proof retention and cold-loader costs."""
from protocol import *
import oracle,subprocess
sys.path.insert(0,str(ROOT/'src'))
from measure import info,issue,verify_normal,save,CFG

def checkpoint(a):
    t=ms()
    a.log=merkle(R,LOG_N,a.records)
    a.seq+=1
    a.reset()
    return ms()-t

def timed_edit(a,seed):
    rng=Random(seed)
    out={}
    a.version+=1
    for opn in ['insert','replace','delete']:
        i=rng.randrange(len(a.live))
        start=ms()
        if opn!='delete':
            ident,r=(len(a.live),0) if opn=='insert' else data(a.live[i])[:2]
            if opn=='replace':r+=1
            b=len(a.hist)
            new=rt.leaf(ident,r,b,commit(source(FILE,ident,r)))
            a.hist[b]=[new]
            a.positions[ident,r]=0
        else:new=None
        t=ms()
        if new:a.seal(b)
        z=ms()
        if opn=='insert':a.live.insert(i,new)
        elif opn=='replace':a.live[i]=new
        else:a.live.pop(i)
        a.tree=rt.change(a.tree,i,opn,new)
        a.version+=1
        a.publish()
        elapsed=ms()-z
        ck=checkpoint(a)
        out[opn]=[t-start,z-t,elapsed,ck]
        q=challenge(a,seed,3)
        if new:q=replace(q,ranks=tuple(sorted([i]+[k for k in range(len(a.live)) if k!=i][:2])))
        packet=generate(a,q)[0]
        oracle.check(Session(q).main(packet),oracle.expected(oracle.truth(a,q)))
    return out

def observe(a,seed,stage,**params):
    t=ms()
    q=challenge(a,seed)
    q.wire()
    query_time=ms()-t
    ref=oracle.expected(oracle.truth(a,q))
    method=params.pop('method','tree' if a.mode=='tree' else 'joint')
    wire,cost=issue(a,q,method)
    check=verify_normal(a,q,wire,ref,method)
    assert oracle.ref_y(a,q)==wire[1][38:]
    return dict(info(a,q,seed,method),stage=stage,challenge_ms=query_time,**params,**cost,**check)

def run(which,path):
    if which!='pilot':raise ValueError("exploratory")
    points()
    for seed in CFG[which]:
        name=path/f'writes_{seed}.jsonl'
        if name.exists():continue
        out=[]
        for n in CFG['N']:
            for mode in (('pp','tree') if seed%2==0 else ('tree','pp')):
                a=Archive('full'+str(n),mode)
                out.append(observe(a,seed,'edit',edits=timed_edit(a,seed),**a.stats))
        for reuse in [1,4,16]:
            for mode in ['tree','pp']:
                a=Archive('full4096',mode,reuse)
                original=a.header,a.log[-1][0]
                for fraction in [0,.5,1]:
                    take=round(len(a.status)*fraction)
                    t=ms()
                    changed={g:(50,50) for g in sorted(a.status)[:take]}
                    a.correct(changed)
                    elapsed=ms()-t
                    assert original==(a.header,a.log[-1][0])
                    tab=oracle.truth(a,challenge(a,seed))
                    out.append(observe(a,seed,'policy',reuse=reuse,fraction=fraction,
                        revoked=take,affected=sum(x[8]=='DENY' for x in tab),policy_ms=elapsed))
        for retired in [0,256,768]:
            hist,live,tree=layout('mixed')
            for k in range(retired//256):
                hist[22+k]=[leaf(768+k*256+i,0,22+k) for i in range(256)]
            for mode in ['tree','pp']:
                a=Archive('retain',mode,layout_data=(hist,live,tree))
                if mode=='pp':
                    a.store=Store(a.vectors,('retain'+str(retired)) if retired else 'mixed')
                for method in (['joint','stored'] if mode=='pp' else ['tree']):
                    out.append(observe(a,seed,'retention',method=method,retired=retired,
                        offline=a.store.info['ms'] if method=='stored' else 0,
                        disk=a.store.info['disk'] if method=='stored' else 0,**a.stats))
        save(name,out)
        print(name.name,len(out),flush=True)
    dest=path/'cold.jsonl'
    if not dest.exists():
        cold=[]
        for seed in CFG['pilot']:
            for store in ('mixed','old'):
                # Separate processes measure file load/verification only, OS cache not flushed.
                raw=subprocess.check_output([sys.executable,'-B',str(Path(__file__)),store])
                cold.append(dict(seed=seed,case=store,**json.loads(raw)))
        save(dest,cold)

if __name__=='__main__':
    case=sys.argv[1]
    info=json.loads((OUT/('slots_'+case+'.json')).read_text('utf8'))
    t=ms()
    blob=(OUT/('slots_'+case+'.bin')).read_bytes()
    assert H(blob).hex()==info['sha']
    cold_ms=ms()-t
    t=ms()
    assert blob==(OUT/('slots_'+case+'.bin')).read_bytes()
    repeated=ms()-t
    print(dump(dict(bytes=len(blob),read_hash_ms=cold_ms,read_compare_ms=repeated,
                    process_peak=c.rss_peak())))
