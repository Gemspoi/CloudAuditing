"""Pure read of paired records. All differences are left minus right."""
from pathlib import Path
import sys,json,csv
from statistics import median
from collections import defaultdict
from functools import lru_cache
import numpy as np
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'results'
CFG=json.loads((ROOT/'configs/design.json').read_text('utf8'))

def readset(run):
    for file in sorted((OUT/run).glob('*.jsonl')):
        for i,raw in enumerate(file.read_text('utf8').splitlines(),1):
            x=json.loads(raw)
            x.update(run=run,raw=file.name+'#'+str(i))
            if file.name=='cold.jsonl':
                x.update(stage='cold',route='process')
            else:
                x['total']=x['gen']+x['ver']
                x['bytes']=x['down']+x['up']
                x['cold_bytes']=x['bytes']+x.get('install',0)
                if x['stage']=='edit':
                    x['build']=sum(x[z] for z in ['directory_ms','seal_ms','head_ms','registry_policy_ms'])
                    for op,values in x['edits'].items():x[op]=sum(values)
                if x['stage']=='fault':x['units']=x['h']
                for v in ['first','covered']:
                    if v in x:x['first_rate' if v=='first' else 'rate']=x[v]/x['s']
                if 'errors' in x:
                    for idx,label in enumerate(['omitted','unproved','misplaced','grade_error']):
                        x[label]=x['errors'][idx]
                if x['stage'] in ('fault','extra'):
                    x['max_unit']=max(x['frames'][3:])
                    x['shared_bytes']=x['frames'][2]
            yield x

def arm(x):
    route=x['route']
    if x['stage'] not in ['fault','extra']:return route
    if route=='by_batch':return 'by_batch'
    return f"{route}-{x['h']}{x['order'][0]}{'S' if x['shared'] else 'I'}"

def group_key(x):
    return tuple(str(x.get(k,'')) for k in FIELD)
FIELD=['run','stage','case','s','m','fault','budget','fraction','reuse','retired']
ATTRS='challenge_ms opening gen ver total up down bytes install cold_bytes first covered first_rate rate received rounds retry_gen retry_ver retry_up retry_down affected policy_ms build directory_ms seal_ms head_ms registry_policy_ms insert replace delete disk python_peak read_hash_ms read_compare_ms peak_process ordinary_map open_bytes'.split()
ATTRS+=['omitted','unproved','misplaced','grade_error','A','max_unit','shared_bytes','hit','g','first_down','first_ver','process_peak','revoked']
@lru_cache(None)
def resamples(n):
    return np.random.default_rng(CFG['bootseed']).integers(n,size=(CFG['bootstrap'],n))
def stat(xs):
    a=np.array(xs,dtype=float)
    q1,med,q3=np.quantile(a,[.25,.5,.75])
    low,high=np.quantile(np.median(a[resamples(len(a))],axis=1),[.025,.975])
    return [len(xs),*map(lambda x:round(float(x),6),[med,q1,q3,q3-q1,low,high])]
def write(folder,name,header,data):
    with (folder/(name+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
        writer=csv.writer(f)
        writer.writerow(header)
        writer.writerows(data)
def summarise(folder):
    folder.mkdir(exist_ok=True,parents=True)
    groups=defaultdict(lambda:defaultdict(dict))
    data=list(readset('pilot'))+list(readset('main'))
    stats=[];deltas=[];sources=[];costs=[];life=[]
    for row in data:
        k=group_key(row);a=arm(row);seed=row['seed']
        assert seed not in groups[k][a],(k,a,seed)
        groups[k][a][seed]=row
        sources.append([*k,a,seed,row['raw']])
        if row['stage']=='speed' and row['route'] in ('tree','joint','stored','batch'):
            case=row['case']
            offline=0
            if a=='stored':
                offline=json.loads((OUT/f'slots_{case}.json').read_text('utf8'))['ms']
            for n in [1,10,100]:
                life.append([*k,a,seed,n,offline,row['gen']+offline/n,row['total']+offline/n])
    fields=['n','median','q1','q3','iqr','lo','hi']
    for k,arms in sorted(groups.items()):
        for a,s in sorted(arms.items()):
            assert set(s)==set(CFG[k[0]]),(k,a,s.keys())
            for metric in ATTRS:
                if next(iter(s.values())).get(metric) is not None:
                    stats.append([*k,a,metric,*stat([s[i][metric] for i in sorted(s)])])
        pairs=[]
        if k[1] in ('speed','budget','retention'):
            pairs=[(a,'joint') for a in arms if a!='joint']
            pairs+= [('stored','batch'),('joint','head'),('tree','head'),('stored','tree')]
        if k[1]=='fault':
            pairs=[(a,a.split('-')[0]+'-1cI') for a in arms if not a.endswith('1cI')]
            for a in arms:
                if 'sI' in a:pairs.append((a,a.replace('sI','cI')))
                if 'sS' in a:pairs.append((a,a.replace('sS','sI')))
        if k[1]=='extra':
            pairs=[('repeat-4sI','repeat-1cI')]
        if k[1] in ('edit','policy'):pairs=[('tree','joint')]
        for l,r in sorted(set(pairs)):
            if l not in arms or r not in arms:continue
            L,T=arms[l],arms[r]
            assert set(L)==set(T)
            for i in L:assert L[i]['challenge']==T[i]['challenge']
            for metric in ['gen','opening','ver','total','down','up','bytes','first','covered','received','rounds','build','policy_ms','insert','delete','replace']:
                if metric not in next(iter(L.values())):continue
                xs=[L[i][metric]-T[i][metric] for i in sorted(L)]
                deltas.append([*k,l,r,metric,*stat(xs)])
            if k[1] in ('fault','extra'):
                for i in sorted(L):
                    a,b=L[i],T[i]
                    gain=a['covered']-b['covered']
                    diff=a['bytes']-b['bytes']
                    dt=a['total']-b['total']
                    costs.append([*k,l,r,i,diff,dt,gain,diff/gain if gain else '',dt/gain if gain else ''])
    # Compare the late controls to the same first challenge, outside primary pairs.
    for k,arms in sorted(groups.items()):
        if k[1]!='extra':continue
        ref=groups[(k[0],'fault',*k[2:])]
        for l,L in arms.items():
            for r in (['joint-1cI','joint-4sI','joint-4sS'] if l=='by_batch' else [l.replace('repeat','joint')]):
                T=ref[r]
                assert L.keys()==T.keys()
                for i in L:
                    a,b=L[i],T[i]
                    assert (a['challenge'],a['pin'])==(b['challenge'],b['pin'])
                    if k[5]=='missing':assert a['unavailable']==b['unavailable']
                    if l!='by_batch':assert a['wire']==b['wire'] and a['first']==b['first']
                    gain=a['covered']-b['covered']
                    diff=a['bytes']-b['bytes']
                    dt=a['total']-b['total']
                    costs.append([*k,l,r,i,diff,dt,gain,diff/gain if gain else '',dt/gain if gain else ''])
                for metric in ['gen','ver','total','down','up','bytes','first','covered','received','rounds']:
                    xs=[L[i][metric]-T[i][metric] for i in sorted(L)]
                    deltas.append([*k,l,r,metric,*stat(xs)])
    extra=[]
    for k,arms in sorted(groups.items()):
        if k[:2]!=('main','speed'):continue
        a=arms['joint']; t=arms['tree']; b=arms['batch']; v=arms['stored']
        for label,fn in [
            ('batch_over_joint_gen',lambda i:b[i]['gen']/a[i]['gen']),
            ('pp_down_saving_pct',lambda i:100*(t[i]['down']-a[i]['down'])/t[i]['down']),
            ('tree_minus_pp_first_bytes',lambda i:t[i]['cold_bytes']-a[i]['cold_bytes']),
            ('tree_minus_pp_B',lambda i:t[i]['down']-a[i]['down']),
            ('joint_minus_stored_gen',lambda i:a[i]['gen']-v[i]['gen'])]:
            extra.append([k[2],label,*stat([fn(i) for i in sorted(a)])])
    write(folder,'effects',['case','effect']+fields,extra)
    write(folder,'summary',FIELD+['arm','metric']+fields,stats)
    write(folder,'paired',FIELD+['left','right','metric']+fields,deltas)
    write(folder,'per_row',FIELD+['left','right','seed','bytes_diff','ms_diff','coverage_diff','bytes_per_row','ms_per_row'],costs)
    write(folder,'lifetime',FIELD+['arm','seed','r','offline_ms','gen_avg','total_avg'],life)
    write(folder,'sources',FIELD+['arm','seed','raw'],sources)
    print('raw observations',len(data),'aggregate rows',len(stats),'paired rows',len(deltas))
if __name__=='__main__':summarise(Path(sys.argv[1]) if len(sys.argv)>1 else OUT/'summary')
