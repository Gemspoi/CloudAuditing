"""Offline audit of the raw paired traces. Never starts a benchmark or imports native code."""
from collections import Counter, defaultdict
from pathlib import Path
from random import Random
import argparse, csv, hashlib, json
import numpy as np
from theory import (SEED, MS, RATIOS, REPS, ROUNDS, ROUTES, CORRECT, bounds,
                    order, allocation, frontier, N, S)

HERE = Path(__file__).resolve().parent
ARMS = ['B1-Tree','B2-Tree','B3-A','B3-B']
BOOT = np.random.default_rng(230711).integers(0,REPS,(4000,REPS))
PAIRS = [('B3-A','B2-Tree'),('B3-B','B2-Tree'),('B3-B','B1-Tree'),
         ('B3-A','B3-B'),('B3-B','B1-compact'),('B3-B','B2-PP'),
         ('B3-A','B2-PP'),('B1-Tree','B2-Tree'),('B1-PP','B2-PP'),
         ('B3-B','B1-PP'),('B3-A','B1-Tree'),('B3-A','B1-compact')]


def digest(f):
    return hashlib.sha256(f.read_bytes()).hexdigest()


def inputs(folder, tag):
    env = json.loads((folder/'environment.json').read_bytes())
    assert env['N'] == N and env['s'] == S and env['reps']==REPS
    for name,val in env['source'].items():
        assert digest(HERE/name) == val, ('source mismatch', name)
    for i in range(env['workers']):
        if tag=='policy':
            # Policy replay follows the same shard but orders trajectories anew.
            # Its input hash is in environment.json, no duplicate worker field.
            source=folder.parent/'correction'/f'correction-{i}.jsonl'
            with source.open(encoding='utf8') as fp:
                keys={(x['rep'],x['r'],x['t']) for x in map(json.loads,fp)}
        with (folder/f'{tag}-{i}.jsonl').open(encoding='utf8') as fp:
            for line in fp:
                row=json.loads(line)
                if tag=='policy':
                    keys.remove((row['rep'],row['r'],row['t']))
                else:
                    assert row['worker']==i
                yield row
        if tag=='policy':
            assert not keys


def csvout(path, records):
    with path.open('w',newline='',encoding='utf8') as fp:
        recs = iter(records)
        first = next(recs)
        writer = csv.DictWriter(fp,fieldnames=list(first),lineterminator='\n')
        writer.writeheader()
        writer.writerow(first)
        writer.writerows(recs)


def summary(vals, interval=False):
    x = np.asarray(vals,dtype=float)
    assert len(x)==REPS and np.isfinite(x).all()
    lo,center,hi = np.quantile(x,[.25,.5,.75])
    out = dict(n=len(x),q1=round(lo,7),median=round(center,7),q3=round(hi,7))
    if interval:
        low,high = np.quantile(np.median(x[BOOT],axis=1),[.025,.975]) if np.ptp(x) else (center,center)
        out.update(low95=round(low,7),high95=round(high,7))
    return out


def summarize(groups, meta, metrics, pair_metrics, path, pairs=None):
    cells, contrasts = [], []
    for group in sorted(groups):
        series = groups[group]
        fixed = dict(zip(meta,group))
        for arm, inner in sorted(series.items()):
            assert len(inner)==REPS
            for metric in metrics:
                vals = [inner[j][metric] for j in range(REPS)]
                cells.append(dict(fixed,route=arm,metric=metric,**summary(vals)))
        for a,b in (PAIRS+[('B1-new','B1-Tree')] if pairs is None else pairs):
            if a not in series or b not in series:
                continue
            for metric in pair_metrics:
                ds = [series[a][j][metric]-series[b][j][metric] for j in range(REPS)]
                contrasts.append(dict(fixed,left=a,right=b,metric=metric,**summary(ds,True)))
    csvout(path.with_suffix('.csv'),cells)
    csvout(path.with_name(path.name+'-paired.csv'),contrasts)


def verify_calls(x,route):
    op=x['ops']
    m,g=x['m'],x['g']
    pp = int(route.endswith('PP'))
    assert op['verify']==3+(0 if route=='B0' else g+(0 if route=='B3-A' else 2*m))
    assert op['ml']==(m+2)*pp and op['fe']==op['e1']==op['open_msm']==pp
    assert op['msm2']==m*pp and op['msm2_terms']==S*pp and op['pair']==0
    assert op['msm1']==2 and op['msm1_terms']==S+133
    assert x['cy']=='PASS' and x['total_ns']==x['gen_ns']+x['ver_ns']
    assert x['up']==15423 and (x['bb_up'],x['bb_down'])==(65,176)
    assert x['bb_sign']==x['pin_verify']==1
    assert all(x[k]>0 for k in ('bb_ns','pin_ns','gen_ns','ver_ns'))


def challenge_body(seed, ranks):
    """Reconstruct ranks and nonzero coefficients without importing the CSP."""
    rng = Random(seed+1800000)
    p = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
    return hashlib.sha256(b''.join(i.to_bytes(2,'big')+rng.randrange(1,p).to_bytes(32,'big')
                                   for i in ranks)).hexdigest()


def cost(x):
    return dict(gen=x['gen_ns']/1e6,ver=x['ver_ns']/1e6,total=x['total_ns']/1e6,
                pin=x['pin_ns']/1e6,bb=x['bb_ns']/1e6,
                all_ms=(x['total_ns']+x['pin_ns']+x['bb_ns'])/1e6,
                up=x['up'],down=x['down'],audit_bytes=x['up']+x['down']+241)


def check_m(folder,out):
    groups = defaultdict(lambda:defaultdict(dict))
    wires = defaultdict(dict)
    for x in inputs(folder/'m','m'):
        arm=x['route']
        m, grow, j=x['m'], int(x['grow']), x['seed']-SEED
        assert m in MS and 0<=j<REPS and arm in ROUTES
        assert x['g']==(m if grow else 4)
        verify_calls(x,arm)
        k=(grow,m,j)
        assert arm not in wires[k]
        wires[k][arm]=x
        assert x['down']==sum(x[f] for f in ['directory','y','head','frames','batch_records',
                                              'tickets','log_path','policy_path','slots_opening'])
        groups[(grow,m)][arm][j]=dict(cost(x), **x['ops'], **{f:x[f] for f in (
            'directory','batch_records','tickets','log_path','policy_path','slots_opening','signatures','receipts','g','Af')})
    assert len(wires)==2*len(MS)*REPS
    shapes=[]
    for (grow,m,j), items in sorted(wires.items()):
        assert set(items)==set(ROUTES)
        assert sorted(x['pos'] for x in items.values())==list(range(len(ROUTES)))
        assert len({x['challenge'] for x in items.values()})==1
        assert items['B0']['challenge']==wires[0,m,j]['B0']['challenge']
        assert items['B0']['challenge']==challenge_body(SEED+j,allocation(m,SEED+j)[0])
        assert len({x['report'] for x in items.values() if x['route']!='B0'})==1
        expect = bounds(m,SEED+j,grow)
        shapes.append(dict(grow=grow,rep=j,**expect))
        mapping = {'B1-Tree':'Tree','B2-Tree':'Tree','B1-PP':'PP','B2-PP':'PP',
                   'B3-A':'A','B3-B':'B','B1-compact':'B','B0':'B0'}
        for name,x in items.items():
            assert x['down']==expect[mapping[name]]
            assert x['directory']==expect['dir'] and x['Af']==expect['Af']
            if name.endswith('PP'):
                assert x['ops']['open_terms']==expect['G']
        for a,z in [('B1-Tree','B2-Tree'),('B1-PP','B2-PP'),('B1-compact','B3-B')]:
            assert items[a]['proof']==items[z]['proof']
    metrics=list(groups[(0,4)]['B0'][0])
    csvout(out/'bounds.csv',shapes)
    summarize(groups,['grow','m'],metrics,['gen','ver','total','down','all_ms'],out/'m')
    crosses, growth = [], []
    for grow in range(2):
        for arm in ROUTES:
            for field in ('gen','ver','total','down'):
                def step(route,j):
                    return groups[grow,256][route][j][field]-groups[grow,4][route][j][field]
                vals=[step(arm,j) for j in range(REPS)]
                delta=[vals[j]-step('B2-Tree',j) for j in range(REPS)]
                growth.append(dict(grow=grow,route=arm,metric=field,change=summary(vals)['median'],
                                   **summary(delta,True)))
        for m in MS:
            ms=groups[grow,m]
            for arm in ('B3-A','B3-B','B1-compact','B2-Tree'):
                x=[ms['B2-PP'][j]['total']-ms[arm][j]['total'] for j in range(REPS)]
                y=[ms[arm][j]['down']-ms['B2-PP'][j]['down'] for j in range(REPS)]
                # Serial CPU + transmission time, same request and common link.
                # Do not divide by tiny sample times, use paired median differences.
                delay=summary(x)['median']
                wire=summary(y)['median']
                crosses.append(dict(grow=grow,m=m,tree=arm,pp='B2-PP',pp_extra_ms=delay,
                    tree_extra_bytes=wire,model_mbps=round(8*wire/(1000*delay),6) if delay*wire>0 else '',
                    positive_pairs=sum(a>0 and b>0 for a,b in zip(x,y))))
    csvout(out/'bandwidth-model.csv',crosses)
    csvout(out/'growth.csv',growth)
    print('Validated',len(wires),'challenges,',len(wires)*len(ROUTES),'measured routes')


def check_correction(folder,out):
    groups = defaultdict(lambda:defaultdict(dict))
    traces = defaultdict(list)
    origins=set()
    breaks=defaultdict(set)
    resumptions=folder/'correction'/'resumptions.jsonl'
    if resumptions.exists():
        for rec in resumptions.read_bytes().splitlines():
            log=json.loads(rec)
            assert digest(HERE/'resume.py')==log['driver']
            for file,x in log['prefix'].items():
                assert file.startswith('correction-') and Path(file).name==file
                prefix=(folder/'correction'/file).read_bytes()[:x['bytes']]
                assert hashlib.sha256(prefix).hexdigest()==x['sha256']
                assert len(prefix.splitlines())==x['rows']
                breaks[int(Path(file).stem.split('-')[1])].add(x['rows'])
    index=Counter()
    for line in inputs(folder/'correction','correction'):
        i=line['worker']
        line['stage']=sum(index[i]>=k for k in breaks[i])
        index[i]+=1
        traces[line['rep'],line['r']].append(line)
    assert set(traces)=={(j,r) for j in range(REPS) for r in RATIOS}
    # Calculate the expected grades in a separate integer model. The second batch
    # of a corrected credential is always DENY, the first is HOLD iff even.
    ids = order(N)
    owners = [k for k,n in enumerate(CORRECT) for _ in range(n)]
    draws={}
    def sample(seed):
        if seed not in draws:
            ranks=sorted(Random(seed).sample(range(N), S))
            draws[seed]=[owners[ids[i]] for i in ranks],challenge_body(seed,ranks)
        return draws[seed]
    def truth(bs,changed):
        n=sum(k%100 in changed for k in bs)
        h=sum(k<100 and k%2==0 and k in changed for k in bs)
        return [S-n,h,n-h]
    def fees(up,new):
        do = up['do_ns']+new*up['reissue_do_ns']
        bb = up['update_bb_ns']+new*up['reissue_bb_ns']
        return (do/1e6,bb/1e6,up['do_up']+up['do_down']+
                new*(up['reissue_up']+up['reissue_down']))
    paired_challenges={}
    cum, effects, first=[],[],[]
    phases=defaultdict(list)
    for (j,r), seq in sorted(traces.items()):
        assert [x['t'] for x in seq]==list(range(1,51))
        # Keep the four mixed traces in all primary analyses. Only the separate
        # restart comparison uses trajectories wholly in a single time period.
        if seq[0]['stage']==seq[-1]['stage']:
            for task in 'AB':
                for arm in ['B1-Tree','B3-A','B3-B']:
                    vals=[(x[task][arm]['total_ns']-x[task]['B2-Tree']['total_ns'])/1e6 for x in seq]
                    phases[seq[0]['stage'],task,arm].append(float(np.median(vals)))
        first.append(dict(rep=j,r=r,**seq[0]['bootstrap']['B2-Tree']))
        origins.add(seq[0]['original'])
        fixed,body=sample(SEED+50000+j)
        assert seq[0]['fixed_challenge']==body
        changed=set()
        acc=defaultdict(Counter)
        for x in seq:
            t=x['t']
            seed=SEED+100000+j*100+t
            assert seed==x['seed']
            fresh,fresh_body=sample(seed)
            chosen=set(Random(seed+91100).sample(range(100),r))
            assert x['corrected']==sorted(chosen)
            changed ^= chosen
            for bs,mode in [(fixed,'fixed'),(fresh,'fresh')]:
                assert x[mode+'_affected']==sum(k%100 in chosen for k in bs)
                assert x[mode+'_counts']==truth(bs,changed)
            assert x['batches']==2*r and x['blocks']==sum(CORRECT[a]+CORRECT[100+a] for a in chosen)
            fee=x['update']
            assert fee['new_tags']==fee['signed_batches']==0 and fee['reissue_sig']==4*r
            assert fee['do_up']==138+18*r and fee['do_down']==40 and fee['reissue_up']==74+260*r
            assert fee['reissue_store']==fee['reissue_up'] and fee['reissue_down']==32
            assert fee['do_sign']==fee['update_verify']==1
            assert set(x['order'])==set(ARMS)
            assert x['B']['B1-Tree']['proof']==x['B']['B2-Tree']['proof']
            m,g=len(set(fresh)),len({k%100 for k in fresh})
            effects.append(dict(rep=j,r=r,t=t,stage=x['stage'],changed=r,batches=2*r,blocks=x['blocks'],
                fixed=x['fixed_affected'],fresh=x['fresh_affected'],m=m,g=g))
            for task in 'AB':
                assert set(x[task])==set(ARMS)
                for name in ARMS+['B1-new']:
                    new = int(name=='B1-new')
                    arm = 'B1-Tree' if new else name
                    raw=x[task][arm]
                    if task=='A':
                        assert raw['up']==88 and raw['down']==40+18*r
                        assert raw['signatures']==raw['new_tags']==0
                        assert raw['total_ns']==raw['gen_ns']+raw['ver_ns']
                        assert (raw['bb_up'],raw['bb_down'],raw['bb_sign'],raw['pin_verify'])==(65,176,1,1)
                    else:
                        verify_calls(raw,arm)
                        assert raw['g']==g and raw['m']==m
                        assert raw['challenge']==paired_challenges.setdefault((j,t),fresh_body)
                        saving = {'B3-A':169,'B3-B':41}.get(arm,0)
                        assert raw['down']==x['B']['B2-Tree']['down']-m*saving
                        assert raw['ok']==int(x['fresh_counts'][0]==S)
                    do,bb,wire = fees(fee,new)
                    z=cost(raw)
                    z.update(do=do,update_bb=bb,update_bytes=wire,extra_sigs=4*r*new,
                        combined_ms=do+bb+z['all_ms'],combined_bytes=wire+z['audit_bytes'],
                        new_tags=0,update_sig=1,extra_store=fee['reissue_store']*new,
                        bootstrap_ms=0.,bootstrap_bytes=0.,cache_bytes=0.)
                    if task=='A':
                        init=seq[0]['bootstrap'][arm]
                        assert (init['cache_bytes'],init['init_cache_up'],init['init_cache_down'])==(61570,250,19466)
                        z['cache_bytes']=init['cache_bytes']*int(t==1)
                        z['bootstrap_bytes']=(init['init_cache_up']+init['init_cache_down'])*int(t==1)
                        z['bootstrap_ms']=(init['prepare_ns']+init['verify_cache_ns'])*int(t==1)/1e6
                    z['with_init_ms']=z['combined_ms']+z['bootstrap_ms']
                    z['with_init_bytes']=z['combined_bytes']+z['bootstrap_bytes']
                    acc[task,name].update(z)
                    if t in ROUNDS:
                        val=dict(acc[task,name])
                        groups[task,r,t][name][j]=val
                        cum.append(dict(task=task,r=r,R=t,rep=j,route=name,
                            **{k:round(v,7) for k,v in val.items()}))
    assert len(origins)==1 and len(set(paired_challenges.values()))==REPS*50
    metrics=list(groups['A',1,1]['B1-Tree'][0])
    csvout(out/'cumulative.csv',cum)
    csvout(out/'effects.csv',effects)
    csvout(out/'bootstrap.csv',first)
    if phases:
        csvout(out/'restart.csv',(dict(stage=k[0],task=k[1],left=k[2],right='B2-Tree',
              trajectories=len(x),**dict(zip(['q1_ms','median_ms','q3_ms'],np.quantile(x,[.25,.5,.75]))))
              for k,x in sorted(phases.items())))
    summarize(groups,['task','r','R'],metrics,
              ['gen','ver','total','combined_ms','combined_bytes'],out/'correction')
    print('Validated',len(traces),'trajectories,',len(effects),'fresh and cached rounds,',len(cum),'prefixes')
    return {(j,r,x['t']):x['fixed_digest'] for (j,r),seq in traces.items() for x in seq}


def check_policy(folder,out,expected):
    meta=json.loads((folder/'policy'/'environment.json').read_bytes())
    for name,sha in meta['inputs'].items():
        assert digest(folder/'correction'/name)==sha
    ids=order(N)
    owners=[i%100 for i,n in enumerate(CORRECT) for _ in range(n)]
    hits={}
    for j in range(REPS):
        hits[j]=sorted({owners[ids[i]] for i in Random(SEED+50000+j).sample(range(N),S)})
    groups=defaultdict(lambda:defaultdict(dict))
    seen=set()
    acc=defaultdict(Counter)
    for x in inputs(folder/'policy','policy'):
        j,r,t=x['rep'],x['r'],x['t']
        key=(j,r,t)
        assert key not in seen and x['digest']==expected[key]
        assert t==1 or (j,r,t-1) in seen
        seen.add(key)
        g=len(hits[j])
        assert g==x['g'] and (x['bb_up'],x['bb_down'])==(65,176)
        assert x['order']==(['full','delta'] if (j+t+r)%2 else ['delta','full'])
        lens={'full':(50+2*g,38+193*g+32*len(frontier(256,hits[j]))),'delta':(88,40+18*r)}
        for arm in x['order']:
            z=x[arm]
            assert (z['up'],z['down'])==lens[arm] and z['total_ns']==z['gen_ns']+z['ver_ns']
            data=acc[j,r,arm]
            if t==1:
                fees=x['bootstrap']
                assert x['full_cache']==452*93+104+177*g and fees['cache_bytes']==61570
                data.update(cache_bytes=x['full_cache'] if arm=='full' else fees['cache_bytes'],
                            init_bytes=0 if arm=='full' else fees['init_cache_up']+fees['init_cache_down'],
                            init_ms=0 if arm=='full' else (fees['prepare_ns']+fees['verify_cache_ns'])/1e6)
            data.update(cost(dict(z,bb_ns=x['bb_ns'],pin_ns=x['pin_ns'])))
            if t in ROUNDS:
                groups[r,t][arm][j]=dict(data,with_init_bytes=data['init_bytes']+data['audit_bytes'],
                                         with_init_ms=data['init_ms']+data['all_ms'])
    assert seen==set(expected)
    summarize(groups,['r','R'],list(groups[1,1]['full'][0]),
              ['total','audit_bytes','with_init_bytes','with_init_ms','cache_bytes'],
              out/'policy',pairs=[('delta','full')])
    print('Validated',len(seen),'same-sample policy query pairs')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--m-only',action='store_true')
    parser.add_argument('--raw',type=Path,default=HERE/'results')
    parser.add_argument('--out',type=Path,required=True,help='new summary folder')
    args=parser.parse_args()
    if not __debug__:
        raise RuntimeError('enable assertions')
    args.out.mkdir(parents=True,exist_ok=False)
    check_m(args.raw,args.out)
    if not args.m_only:
        expected=check_correction(args.raw,args.out)
        if (args.raw/'policy').is_dir():
            check_policy(args.raw,args.out,expected)
