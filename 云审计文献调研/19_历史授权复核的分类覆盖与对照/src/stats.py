"""Read-only input analysis. Stratify by signed fixture. No pooled bootstrap across fixtures."""
from pathlib import Path
import sys,os,math,csv,json,hashlib,gzip
from collections import defaultdict,Counter
from statistics import median,mean
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'local/lib'))
import numpy as np
OUT=ROOT/'results'
PRIOR=next(ROOT.parent.glob('18_*'))
CFG=json.loads((ROOT/'configs/locked.json').read_text('utf8'))
DST=Path(os.environ.get('REPORT19',OUT/'summary'))
cases=list(CFG['main'])+list(CFG['holdout'])
routes=['global','sorted','whole','batch']
levels=['PASS','HOLD','DENY']
faults=['max','uniform','weighted','multi',*levels]
def read(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]
def write(name,items):
    DST.mkdir(parents=True,exist_ok=True)
    items=list(items)
    assert items
    with (DST/(name+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=items[0],lineterminator='\n')
        writer.writeheader()
        writer.writerows(items)
def pct(a,b):
    return 100*a/b if b else None
def attributes(r):
    a0=r['first_up']+r['first_down']
    a1=r['req']+r['supp']
    data=dict(first=r['first'],final=r['final'],coverage=pct(r['first'],r['s']),coverage_f=pct(r['final'],r['s']),
       recovered=r['final']-r['first'],intrinsic=sum(r['intrinsic']),extra=sum(r['extra']),
       extra_f=r['s']-r['final']-sum(r['intrinsic']),B0=a0,Bf=a0+a1,Br=a1,
       reserved=r['planned']+r['first_up'],posted=r['maxsent'],peak_sent=max(r['maxsent'],r['largest_retry']),
       compute0=r['g0']+r['v0'],compute=r['g0']+r['v0']+r['g1']+r['v1'],
       gen=r['g0']+r['g1'],verify=r['v0']+r['v1'],duplicate=r['copies']-r['batches']+(len(r['missing']) if r['strategy']=='subset' else 0))
    for k in ['maxunit','maxrows','first_up','first_down','req','supp','rounds','copies','g0','v0','g1','v1',
              'cache_B','archive_B','aux_tree_B','unit_count','credentials','batches']:data[k]=r[k]
    for j,g in enumerate(levels):
        v=r['ref'][j]
        data.update({g+'_n':v,g+'_i':r['intrinsic'][j],g+'_e':r['extra'][j],g+'_0':r['before'][j],
          g+'_f':r['after'][j],g:pct(r['before'][j],v),g+'_final':pct(r['after'][j],v),
          g+'_recover':r['after'][j]-r['before'][j]})
    return data
from functools import lru_cache
def stats(v):
    return cached_stats(tuple(v))
@lru_cache(maxsize=60000)
def cached_stats(v):
    raw=[x for x in v if x is not None]
    if not raw:return dict(n=0,median='NA',q1='NA',q3='NA',iqr='NA',mean='NA',lo='NA',hi='NA',zero='NA')
    q1,m,q3=np.percentile(raw,[25,50,75])
    lo=hi='NA'
    if len(raw)>=10 and min(raw)==max(raw):
        lo=hi=m
    elif len(raw)>=10:
        rng=np.random.default_rng(CFG['rng'])
        ix=rng.integers(len(raw),size=(CFG['bootstrap'],len(raw)))
        lo,hi=np.percentile(np.median(np.asarray(raw)[ix],axis=1),[2.5,97.5])
    return dict(n=len(raw),median=m,q1=q1,q3=q3,iqr=q3-q1,mean=mean(raw),lo=lo,hi=hi,zero=raw.count(0))
def load(stages):
    records=[]
    for stage in stages:
        for path in sorted((OUT/stage).glob('*.jsonl')):
            z=read(path)
            assert all(not any(r['errors']) for r in z)
            records+=z
    return records
def tables(records):
    group=defaultdict(dict)
    flat=[]
    index={}
    for r in records:
        key=tuple(r[k] for k in ('stage','case','mode','s','epoch','strategy','h','timing','fault','retry'))
        vals=attributes(r)
        assert r['seed'] not in group[key]
        group[key][r['seed']]=vals
        flat.append(dict(zip(KEY,key),seed=r['seed'],cy=r['cy'],A=r['A'],**{k:'NA' if v is None else v for k,v in vals.items()}))
        if r['stage'] in ('main','holdout'):
            index.setdefault((r['case'],r['strategy'],r['timing'],r['fault'],r['retry']),{})[r['seed']]=vals
    write('observations',flat)
    def summary():
        for key,data in sorted(group.items()):
            for k in next(iter(data.values())):
                yield dict(zip(KEY,key),metric=k,**stats([x[k] for x in data.values()]))
    write('metrics',summary())
    return index
KEY=('stage','case','mode','s','epoch','strategy','h','timing','fault','retry')
def get(idx,c,a,f='max',t=None,r=None):
    if t is None:t='early' if a=='subset' else 'normal' if f=='ok' else 'transport' if f=='frame' else 'late'
    if r is None:r='none' if t=='early' else 'split'
    return idx[c,a,t,f,r]
def paired(x,y,metric):
    assert set(x)==set(y)
    return [x[i][metric]-y[i][metric] if x[i][metric]!=None and y[i][metric]!=None else None for i in sorted(x)]
def comparisons(idx):
    for c in cases:
        for a,b in [('whole','sorted'),('sorted','global'),('batch','whole'),('batch','global')]:
            for f in ['ok',*faults,'frame']:
                if (c,a,'late',f,'split') not in idx and f not in ('ok','frame'):continue
                yield c,f,a,b,get(idx,c,a,f),get(idx,c,b,f)
        for b in routes:
            yield c,'early_max','subset',b,get(idx,c,'subset'),get(idx,c,b,t='early')
        for r in ['split','regen']:
            yield c,'frame','cache',r,get(idx,c,'sorted','frame',r='cache'),get(idx,c,'sorted','frame',r=r)
def diffs(idx):
    for c,f,a,b,x,y in comparisons(idx):
        for k in ['first','final',*levels,'extra','intrinsic','recovered','B0','Bf','Br','compute0','compute','g0','v0','g1','v1','maxrows','maxunit','copies','rounds','cache_B']:
            v=paired(x,y,k)
            yield dict(case=c,fault=f,positive=a,negative=b,metric=k,**stats(v),
                       gt=sum(i>0 for i in v if i is not None),lt=sum(i<0 for i in v if i is not None))
def budgets(idx):
    for c in cases:
        for field,cap in [('unit_count',4),('maxrows',113),('maxunit',4096),('maxunit',8192),('reserved',65536),('reserved',73728)]:
            feasible={}
            for a in routes:
                group=get(idx,c,a,'ok')
                feasible[a]={i for i,r in group.items() if (r[field]==cap if field=='unit_count' else r[field]<=cap)}
            common=feasible['sorted']&feasible['whole']
            for a in routes:
                keep=feasible[a]
                z=get(idx,c,a)
                yield dict(case=c,field=field,limit=cap,strategy=a,n=len(keep),infeasible=30-len(keep),
                    all30=int(len(keep)==30),conditional_first=median(z[i]['first'] for i in keep) if keep else 'NA',
                    matched_n=len(common),matched_whole_minus_sorted=median(get(idx,c,'whole')[i]['first']-get(idx,c,'sorted')[i]['first'] for i in common) if common else 'NA')
def crosspoint(a,b):
    return -100*a/(b-a) if a*b<0 else 'NA'
def old():
    for c in cases[:2]:
        A=[];B=[]
        for i in range(100,130):
            path=PRIOR/'results/main'/f'fault_{c}_pp_{i}.jsonl'
            group=[r for r in read(path) if r['budget']==1 and not r['shared'] and r['order']==('cycle' if r['h']==1 else 'sorted')]
            for label,store in [('ok',A),('missing',B)]:
                x,y=sorted([r for r in group if r['fault']==label],key=lambda r:-r['h'])
                store.append(x['up']+x['down']-y['up']-y['down'])
        a,b=mean(A),mean(B)
        yield dict(case=c,normal=a,missing=b,equal_pct=crosspoint(a,b),strictly_less=sum(x<0 for x in B))
def weights(idx):
    # Complete grid, independent of all pilot labels; q is share of fault states due to frame loss.
    for c in cases:
        for f in ['max','uniform','weighted','multi']:
            for budget in (0,1):
                for a in routes:
                    med=[]
                    for fault in ('ok',f,'frame'):
                        rows=get(idx,c,a,fault)
                        med.append([mean(r[k] for r in rows.values()) for k in
                           (['Bf','compute','rounds','final'] if budget else ['B0','compute0','rounds','first'])])
                    for frac in [0,.25,1.]:
                        for j in range(21):
                            p=j/20
                            size,ms,rtt,n=np.array([1-p,p*(1-frac),p*frac])@np.array(med)
                            if not budget:rtt=1
                            yield dict(case=c,fault=f,budget=budget,strategy=a,loss_share=frac,p=p,B=size,ms=ms,rounds=rtt,known=n,
                                serial_1Mbps_100ms=ms+size*.008+100*rtt,serial_10Mbps_10ms=ms+size*.0008+10*rtt)
def threshold(idx):
    for c in cases:
        for f in ['max','uniform','weighted','multi','frame']:
            for budget in (0,1):
                a,b=[mean(paired(get(idx,c,'sorted',g),get(idx,c,'global',g),'Bf' if budget else 'B0')) for g in ('ok',f)]
                yield dict(case=c,fault=f,budget=budget,ok=a,failed=b,equal_pct=crosspoint(a,b))
def scan(idx):
    rows=[]
    for stage in ('main','holdout'):
        for file in sorted((OUT/stage).glob('*.scan')):
            seen=defaultdict(list)
            c=file.name.split('_')[0]
            for seed,a,b,n,g,first,p,h,d in read(file):
                seen[a].append([n,first,p,h,d])
            for a,v in seen.items():
                m=np.array(v)
                assert m[:,0].sum()==452
                assert (m[:,0]+m[:,1]+m[:,2:].sum(axis=1)==452).all()
                for u in (True,False):
                    w=np.ones(len(m)) if u else m[:,0]
                    _,known,p,h,d=np.average(m,weights=w,axis=0)
                    rows.append(dict(case=c,seed=seed,strategy=a,dist='uniform' if u else 'weighted',batches=len(m),
                               expected_first=known,extra_P=p,extra_H=h,extra_D=d))
    return rows
def overlap(idx):
    groups=defaultdict(list)
    for f in sorted((OUT/'overlap').glob('*.jsonl')):
        for r in read(f):
            v=get(idx,r['case'],'batch',r['fault'])[r['seed']]
            groups[r['case'],r['fault']].append(dict(first=r['first'],extra=r['extra'],B=r['cost'],
                g0=r['g0'],v0=r['v0'],maxunit=r['maxunit'],copies=r['copies'],maxrows=r['maxrows'],
                minus_batch=r['cost']-v['B0'],lost_vs_batch=v['first']-r['first']))
    for (c,f),group in sorted(groups.items()):
        for k in group[0]:
            yield dict(case=c,fault=f,metric=k,**stats([r[k] for r in group]))
def available(idx):
    """Post-hoc adjudication: did zero mean no evidence, or zero among still available rows?"""
    for (c,a,t,f,method),cell in sorted(idx.items()):
        if t!='late' or f not in faults or method!='split':continue
        for g in levels:
            given=[(r[g+'_n']-r[g+'_i'],r[g+'_0']) for r in cell.values() if r[g+'_n']>0]
            remaining=[u for u,x in given if x==0 and u>0]
            yield dict(case=c,strategy=a,fault=f,grade=g,nonempty=len(given),
                 none_available=sum(u==0 for u,x in given),zero_with_source=len(remaining),
                 min_recover=min(remaining,default='NA'),median_recover=median(remaining) if remaining else 'NA',
                 max_recover=max(remaining,default='NA'),**stats([pct(x,u) for u,x in given]))
def conditional(idx):
    """Post hoc, NOT new trials. Enumerate missing batches first, then weight each challenge equally."""
    for stage in ('main','holdout'):
        for file in sorted((OUT/stage).glob('*.scan')):
            c=file.name.split('_')[0]
            grouped=defaultdict(list)
            for seed,a,b,hits,g,known,*loss in read(file):
                if a in routes:
                    grouped[a].append((b,hits,g,known,loss))
            for a,items in grouped.items():
                r=get(idx,c,a,'ok')[seed]
                assert len(items)==r['batches']
                assert sum(x[1] for x in items)==452
                for i,g in enumerate(levels):
                    total=r[g+'_n']
                    own=np.array([hits if owner==g else 0 for b,hits,owner,known,loss in items])
                    extra=np.array([loss[i] for b,hits,owner,known,loss in items])
                    u=total-own
                    z=u-extra
                    assert min(z)>=0 and sum(own)==total
                    for dist in ('uniform','weighted'):
                        w=np.array([1 if dist=='uniform' else x[1] for x in items])
                        def avg(v):return float(np.average(v,weights=w))
                        def rate(v):return avg(v)*100 if total else 'NA'
                        yield dict(case=c,seed=seed,strategy=a,dist=dist,grade=g,n=total,
                            batches=len(w),expected_first=avg(z),expected_intrinsic=avg(own),
                            expected_extra=avg(extra),coverage=pct(avg(z),total) if total else 'NA',
                            zero=rate(z==0),zero_no_source=rate(u==0),zero_with_source=rate((z==0)&(u>0)))

def conditional_means(rows):
    groups=defaultdict(list)
    for row in rows:
        key=tuple(row[k] for k in ('case','strategy','dist','grade'))
        groups[key].append(row)
    for key,group in sorted(groups.items()):
        assert len(group)==len(set(r['seed'] for r in group))==30
        for k in ('expected_first','expected_intrinsic','expected_extra','coverage','zero','zero_no_source','zero_with_source'):
            vals=np.array([r[k] for r in group if r[k]!='NA'])
            if not len(vals):
                m=lo=hi='NA'
            else:
                m=np.mean(vals)
                lo=hi='NA'
                if len(vals)>=10:
                    indices=np.random.default_rng(CFG['rng']).integers(len(vals),size=(CFG['bootstrap'],len(vals)))
                    lo,hi=np.percentile(vals[indices].mean(axis=1),[2.5,97.5])
            yield dict(zip(('case','strategy','dist','grade'),key),metric=k,n=len(vals),mean=m,lo=lo,hi=hi)
def main():
    data=load(['main','holdout','pilot','scale','controls','drift'])
    idx=tables(data)
    write('paired',diffs(idx));write('constraints',budgets(idx));write('sensitivity',weights(idx))
    write('thresholds',threshold(idx));write('prior',old());write('enumeration',scan(idx))
    write('overlap',overlap(idx))
    write('available',available(idx))
    risks=list(conditional(idx))
    write('conditional',risks)
    write('risk',conditional_means(risks))
    write('errors',[dict(stage=s,n=len(group),matched18=sum(r.get('matched18',False) for r in group),
        checks=sum(2*r['s'] for r in group),miss=sum(r['errors'][0]+r['errors'][4] for r in group),
        spurious=sum(r['errors'][1]+r['errors'][5] for r in group),misbound=sum(r['errors'][2]+r['errors'][6] for r in group),
        wrong_grade=sum(r['errors'][3]+r['errors'][7] for r in group))
        for s in sorted({r['stage'] for r in data}) for group in [[r for r in data if r['stage']==s]]])
    print(len(data),'records,',len(idx),'primary cells')
if __name__=='__main__':main()
