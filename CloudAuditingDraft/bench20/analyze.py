"""Offline reduction: exact pairing, per-condition summary, generated TeX and publication plots."""
import csv, json, os, sys
from pathlib import Path
from collections import defaultdict,Counter
import numpy as np
HERE=Path(__file__).resolve().parent
RAW=Path(os.environ.get('BENCH20_OUT',HERE/'raw'))
PAPER=HERE.parent
OUT=HERE/'summary'
OUT.mkdir(exist_ok=True)
FIVE=('head','tree','batch','joint','stored')
EXT=('oruta','pascd','bbsta','yin','li')
CITE={'pascd':'tian','li':'lilocal'}
# Block insertion/deletion/edit, historical tracing, policy re-evaluation, local handling.
CAPS={'head':(1,0,0,0),'oruta':(1,0,0,1),'pascd':(1,1,0,0),'bbsta':(0,1,0,0),
      'yin':(1,0,0,0),'li':(0,0,0,1),**{r:(1,1,1,1) for r in FIVE[1:]}}
assert set(CAPS)==set(FIVE+EXT)
NAMES={'tree':'本文-双树','joint':'本文-共同基PP','head':'仅当前签头(基线)',
       'batch':'按批PP','stored':'全预存PP(参考)',
       'oruta':'Oruta','pascd':'PASCD','bbsta':'BBSTA','yin':'殷新春等','li':'Li 等'}
# Keep the calculation order of FIVE unchanged. Only the presentation order differs.
DISPLAY=('tree','joint','batch','head')
Ns=(4096,8192,16384)
ss=(64,128,256,452)
hs=(1,2,4,8,16)
ms=(4,8,16,32,64)
ds=(100,200,300,400,500)
cases={'mixed':'混合','cross':'交错','16384':'删插','single':'单项'}
actions=('insert','delete','replace')
points=[(n,452) for n in Ns]+[(16384,s) for s in ss[:-1]]
def read(key,count):
    path=RAW/(key+'.jsonl')
    if '--partial' in sys.argv and (not path.exists() or len(path.read_bytes().splitlines())<count):return []
    rows=[json.loads(s) for s in path.read_text('utf8').splitlines()]
    assert len(rows)==count,(key,len(rows))
    return rows
def save_csv(path,rows):
    with (OUT/path).open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]),lineterminator='\n')
        w.writeheader()
        w.writerows(rows)
def tex(name,rows):
    (PAPER/'tables'/('r20-'+name+'.tex')).write_text(''.join(' & '.join(x)+r' \\'+'\n' for x in rows),'utf8')
def fmt(x):
    return f'{x:,.1f}'.removesuffix('.0')
def q(x):return np.percentile(x,[25,50,75],method='linear')
def med(x):return float(np.median(x))
def cost(r):return (r['gen_ns']+r['ver_ns'])/1e6
def speed(r):return r['gen_ns']/1e6
def key(r):return r['case'],r['s'],r.get('h',1),r.get('m',0),r['route']
series=defaultdict(dict)
summary=[]
def add(label,rows,expected):
    group=defaultdict(list)
    for r in rows:group[key(r)].append(r)
    assert set(group)==set(expected),label
    for k,g in sorted(group.items()):
        c,s,h,m,name=k
        seed=sorted(g,key=lambda r:r['seed'])
        n=expected[k]
        assert [x['seed'] for x in seed]==list(range(100,100+n)),k
        for r in seed:
            assert r['down']>0 and cost(r)>0
            if name not in EXT:
                assert r['content']=='PASS' and r['up']==55+34*s
            if name in EXT+FIVE and (c.isnumeric() or c.startswith('full')):assert r['accepted']
        series[label][k]=seed
        vals={'gen_ms':[speed(x) for x in seed],'ver_ms':[x['ver_ns']/1e6 for x in seed],
              'total_ms':[cost(x) for x in seed],'down_B':[x['down'] for x in seed]}
        for a in ('first','after','hits','retry_up','retry_down'):
            if a in seed[0]:vals[a]=[r[a] for r in seed]
        for a,x in vals.items():
            u,v,w=q(x)
            summary.append(dict(dataset=label,case=c,s=s,h=h,m=m,route=name,n=n,metric=a,q25=u,median=v,q75=w))

def view(label,c,s,route,h=1,m=0):
    return series[label][str(c),s,h,m,route]
def v(x):return np.array([[speed(r),r['ver_ns']/1e6,r['down']/1024,cost(r)] for r in x])
def stats(x):return np.median(v(x),axis=0)
def paired(keys):
    groups=list(zip(*keys,strict=True))
    for items in groups:
        assert len({r['seed'] for r in items})==len({r['ranks_hash'] for r in items})==1
    return groups
add('scale',read('scale',400),{(str(n),s,1,0,r):30 if (n,s)==(16384,452) else 10 for n,s in points for r in FIVE})
for n,s in points:
    for items in paired(view('scale',n,s,r) for r in FIVE):
        assert len({r['proof_hash'] for r in items[2:]})==len({r['down'] for r in items[2:]})==1
        assert len({r['hits'] for r in items})==1
def main(r):return view('scale' if r in FIVE else 'external',16384,452,r)
reps=np.random.default_rng(20261230).integers(0,30,size=(4000,30))
contrast=[]
def boot(label,x):
    low,high=np.percentile(np.median(np.array(x)[reps],axis=1),[2.5,97.5])
    a,b,c=q(x)
    contrast.append(dict(metric=label,q25=a,median=b,q75=c,lo95=low,hi95=high))
    return b
A,B,C,D,E=[v(main(r)) for r in FIVE]
boot('batch_over_joint',C[:,0]/D[:,0])
boot('joint_minus_stored_ms',D[:,0]-E[:,0])
boot('tree_extra_ms',B[:,3]-A[:,3])
boot('tree_extra_B',1024*(B[:,2]-A[:,2]))
boot('joint_extra_ms',D[:,3]-A[:,3])
boot('joint_extra_B',1024*(D[:,2]-A[:,2]))
def breaks(tree,joint):
    dt=joint[:,3]-tree[:,3]
    db=(tree[:,2]-joint[:,2])*1024
    assert np.all(dt>0) and np.all(db>0),(dt,db)
    return .008*db/dt
boot('pp_minus_tree_ms',D[:,3]-B[:,3])
boot('saved_B',1024*(B[:,2]-D[:,2]))
boot('saved_pct',100*(1-D[:,2]/B[:,2]))
boot('break_Mbps',breaks(B,D))
save_csv('main-pairs.csv',contrast)
def main_row(r):
    g,t,l,z=stats(main(r))
    key=CITE.get(r,r)
    label=NAMES[r]+(r'~\cite{'+key+'}' if r in EXT else '')
    if r=='batch':label+=r'(文献\cite{pp}聚合)'
    caps=[r'\yes' if yes else '--' for yes in CAPS[r]]
    return [label,*caps,f'{g:.2f}',f'{t:.2f}',f'{z:.2f}',f'{l:.2f}']
tex('main',[main_row(r) for r in (*DISPLAY,'stored')])
for k in Ns:
    f=json.loads((RAW/f'cache_{k}.json').read_text('utf8'))
    assert f['points']==k+k//32 and f['disk']==f['index']+48*f['points']
add('batches',read('batches',150),{('full16384',452,1,m,r):10 for r in ('head','tree','joint') for m in ms})
mcost={}
bound=[]
for m in ms:
    sets=[view('batches','full16384',452,r,m=m) for r in ('head','tree','joint')]
    for items in paired(sets):assert all(r['hits']==m for r in items)
    a,b,c=map(v,sets)
    rates=breaks(b,c)
    mcost[m]=(a-a,b-a,c-a,rates)
    for name,x in [('tree_ms',(b-a)[:,3]),('pp_ms',(c-a)[:,3]),('tree_KiB',(b-a)[:,2]),('pp_KiB',(c-a)[:,2]),('threshold_Mbps',rates)]:
        lo,center,hi=q(x)
        bound.append(dict(hits=m,metric=name,q25=lo,median=center,q75=hi))
save_csv('history.csv',bound)
g=read('groups',300)
if g:
    add('groups',g,{('full'+str(n),s,h,0,'joint'):10 for n,s in points for h in hs})
    for n,s in points:
        for items in paired(view('groups','full'+str(n),s,'joint',h) for h in hs):
            if (n,s)==(16384,452):
                assert len({r['missing'] for r in items})==1
                assert all(r['first']<=r['after']==452-r['missing_rows'] for r in items)
    table=[]
    for h in hs:
        x=view('groups','full16384',452,'joint',h)
        table.append([str(h),*[f'{a:.2f}' for a in stats(x)[:3]],*[fmt(med([r[t] for r in x])) for t in ('first','after')]])
    tex('groups',table)
be=read('backends',80)
if be:
    add('backends',be,{(c,452,4,0,r):10 for c in cases for r in ['tree','joint']})
    table=[]
    for case in cases:
        sets=[view('backends',case,452,r,h=4) for r in ['tree','joint']]
        paired(sets)
        x,y=map(stats,sets)
        table.append([cases[case],*[f'{t:.2f}' for backend in (x,y) for t in backend[:3]]])
    tex('backend',table)
ext=read('external',180)
pas=read('pascd',60)
li=read('li30',120)  # Replacement series only. The 60 original Li observations are archived.
if ext and pas and li:
    add('external',ext+pas+li,{('16384',s,1,0,r):30 if r=='li' or s==452 else 10 for r in EXT for s in ss})
    # Preserve the prior summary unchanged. Export the new route and stack inputs separately.
    new=[r for r in summary if r['route']=='pascd']
    li_stats=[r for r in summary if r['route']=='li']
    summary[:]=[r for r in summary if r['route'] not in ('li','pascd')]
    splits=[]
    for s in ss:
        groups=[view('scale',16384,s,r) for r in ('head','tree','joint')]
        others=[view('external',16384,s,r) for r in EXT if r!='li']
        # Li has 30 samples at *every* size. Only cross-route checks use
        # the common seed range; all 30 enter the Li statistics and bars.
        li_series=view('external',16384,s,'li')
        assert len(li_series)==30
        for row in li_series:
            assert row['tree_B']==(2*16384-1)*32 and row['other_B']==48+32+2*96
            assert row['down']==row['tree_B']+row['other_B'] and row['up']==34*s+1+32*16384
        paired([groups[0],li_series[:len(groups[0])]])
        for _,_,_,o,pasrow,b,y in paired(groups+others):
            assert o['down']==(133+4)*48+133*32+s*24 and b['down']==4*133*32+48 and y['down']==48+32+32+96+64
            assert (pasrow['u'],pasrow['r'],pasrow['down'])==(4,s//20,4*576+64)
        base=stats(groups[0])[2]*1024
        for name,route in zip(('tree','joint'),groups[1:]):
            full=stats(route)[2]*1024
            ratios=v(others[1])[:,0]/v(route)[:,0]
            splits.append(dict(s=s,route=name,n=len(route),base_B=base,increment_B=full-base,
                               total_B=full,paired_delta_B=med([a['down']-b['down'] for a,b in zip(route,groups[0])]),
                               pascd_over_route_median=med(ratios)))
    save_csv('pascd.csv',[dict(**r,u=4,r=r['s']//20) for r in new])
    save_csv('li30.csv',[dict(**r,iqr=r['q75']-r['q25']) for r in li_stats])
    save_csv('fig7.csv',splits)
    tex('external',[main_row(r) for r in ('li','oruta','pascd','bbsta','yin')])
u=read('updates',300)
update={}
if u:
    for action in actions:
        for name in ['tree','pp']:
            for size in ds:
                z=sorted([r for r in u if (r['action'],r['route'],r['count'])==(action,name,size)],key=lambda r:r['seed'])
                assert [r['seed'] for r in z]==list(range(100,110))
                assert all(r['verified'] and r['old_records_unchanged'] and r['appended']==(0 if action=='delete' else size) for r in z)
                x=update[action,name,size]=np.array([r['elapsed_ns']/1e6 for r in z])
                lo,c,hi=q(x)
                summary.append(dict(dataset='updates',case=action,s='',h='',m=size,route=name,n=10,metric='elapsed_ms',q25=lo,median=c,q75=hi))
                if size>100:assert np.all(x>update[action,name,size-100])
f=read('faults',210)
if f:
    table=[]
    total=[]
    for label,name in zip(('全局','连续四组','整批均衡','按批独立','预知缺批','缓存重发','同帧重建'),
                          ('global','sorted','whole','batch','subset','cache','regen')):
        z=[r for r in f if (r['retry'] if r['fault']=='frame' else r['strategy'])==name]
        assert sorted(r['seed'] for r in z)==list(range(100,130))
        assert all(not any(r['errors']) and r['first_up']==15423 for r in z)
        for r in z:
            r.update(B0=r['first_up']+r['first_down'],Bf=r['first_up']+r['first_down']+r['req']+r['supp'],
                     delta=r['req']+r['supp'],down_total=r['first_down']+r['supp'])
        m={k:med([r[k] for r in z]) for k in ('first','final','first_up','first_down','req','supp','down_total','B0','Bf','delta','g1')}
        total.append(dict(strategy=name,**m))
        if name in ('global','sorted','whole','batch'):
            table.append([label,*[fmt(m[k]) for k in ('first','final','first_down','req','supp','Bf')]])
    z=next(r for r in f if r['seed']==106 and r['strategy']=='sorted' and r['timing']=='late')
    assert z['delta']==14747 and z['first']==226 and z['final']==304
    assert total[-1]['delta']==total[-2]['delta']==1240
    tex('retry',table)
    save_csv('faults.csv',total)
save_csv('metrics.csv',summary)
print('Verified',len(summary)+(len(new)+len(li_stats) if ext and pas and li else 0),'statistics. Main paired speedup',contrast[0])
if __name__=='__main__' and '--no-plots' not in sys.argv:
    from charts import draw
    draw(globals())
