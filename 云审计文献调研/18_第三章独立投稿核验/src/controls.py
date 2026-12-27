"""Secondary, exploratory controls. No changes to primary engine or stored observations."""
from measure import *
from collections import defaultdict
from math import ceil
import copy,tracemalloc

def prefix(store,n):
    # Same offsets as the full file but only n whole batches are persisted.
    part=copy.copy(store)
    part.path=LOCAL/f'prefix{n}.bin'
    part.num=n
    sizes=[len(store.vectors[i]) for i in range(n)]
    end=sum(sizes)
    idx=[sum(sizes[:i]) for i in range(n+1)]
    part.path.write_bytes(store.path.read_bytes()[:48*end]+pack('>'+str(n+1)+'I',*idx))
    part.info=dict(store.info,index=4*len(idx))
    return part

def fixed_groups():
    w=Archive("mixed")
    w.changed()
    q=challenge(w,90210,h=4)
    tab=oracle.truth(w,q)
    by=defaultdict(list)
    for i,t in enumerate(tab):by[t[9]].append(i)
    lists=sorted(by.values(),key=len,reverse=True)
    assert [len(x) for x in lists]==[163,147,76,33,16,7]+[1]*10
    a,b,c0,d,e,f,*singles=lists
    alternative=[b[:113],a[:113],b[113:]+c0+sum(singles[:3],[]),a[113:]+d+e+f+sum(singles[3:],[])]
    rows=[data(w.live[k]) for k in q.ranks]
    stats=[]
    for label,ix in [('cycle',oracle.units(q,tab)),('sorted',oracle.units(replace(q,order='sorted'),tab)),('example',alternative)]:
        assert sorted(sum(ix,[]))==list(range(452)) and set(map(len,ix))=={113}
        for shared in [False,True]:
            bs=sorted(by)
            pref=w.prefix(bs) if shared else b''
            if pref:
                reader=Reader(pref)
                memo=authenticate(q,bs,reader)
                reader.end()
            else:memo=None
            sizes=[];hits=[];facts={}
            # Pre-agreed assignment, no dynamic partition map sent.
            for ids in ix:
                raw,t,k,size=make_unit(w,rows,ids,[],'joint',shared)
                facts.update(validate_unit(q,rows,ids,[],raw,memo))
                sizes.append(38+len(raw));hits.append(k)
            assert reports(q,facts,['']*452)==reports(q,facts,['']*452,True)==tab
            stats.append(dict(groups=label,shared=shared,unit_bytes=sizes,counts=hits,records=len(bs) if shared else sum(hits),
                              history_bytes=sum(sizes)+len(pref)+38*shared,lower=sum(ceil(len(x)/113) for x in lists),
                              ids=ix,challenge=q.tag.hex()))
    assert [r['records'] for r in stats]==[34,16,19,16,18,16]
    save(OUT/'group_example.jsonl',stats)

def run():
    if not (OUT/'group_example.jsonl').exists():fixed_groups()
    folder=OUT/'pilot'
    if all((folder/f'cost_{seed}.jsonl').exists() for seed in CFG['pilot']):return
    worlds=views('old',['joint','stored'])
    a=worlds['pp']
    whole=a.store
    stores={n:prefix(whole,n) for n in [32,64]}
    for seed in CFG['pilot']:
        dest=folder/f'cost_{seed}.jsonl'
        if dest.exists():continue
        q=challenge(a,seed)
        rows=[]
        routes=['joint','batch','stored','prefix32','prefix64','direct']
        if seed%2:routes.reverse()
        for route in routes:
            n=int(route[6:]) if route.startswith("prefix") else None
            a.store=stores[n] if n else whole
            mode='stored' if n else route
            small=challenge(a,50,8)
            issue(a,small,mode)
            frames,stats=issue(a,q,mode)
            truth=oracle.expected(oracle.truth(a,q))
            result=verify_normal(a,q,frames,truth,route)
            npoints=sum(len(a.vectors[b]) for b in range(n)) if n else (whole.info["points"] if mode=='stored' else 0)
            # Additional allocation sample excludes archive and native process baseline.
            tracemalloc.start()
            if mode!='direct':issue(a,q,mode)
            mem=tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
            rows.append(dict(info(a,q,seed,route),stage="budget",disk=a.store.path.stat().st_size if npoints else 0,
                        npoints=npoints,python_peak=mem if route!='direct' else None,**stats,**result))
        assert len({r['wire'] for r in rows})==1
        save(dest,rows)
        print(dest.name,flush=True)
if __name__=='__main__':run()
