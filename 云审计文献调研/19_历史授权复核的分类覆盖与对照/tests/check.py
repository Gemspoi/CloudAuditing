"""Read-only integrity and record consistency check. Standard library only, no regeneration."""
import csv,gzip,hashlib,json
from collections import Counter
from pathlib import Path
from statistics import median

if not __debug__:
    raise SystemExit('Run without -O')
D=Path(__file__).resolve().parents[1]
P=next(D.parent.glob('18_*'))
R=D/'results'
lock=json.loads((D/'configs/locked.json').read_bytes())
grades=['PASS','HOLD','DENY']

def digest(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()

def inventory(base):
    src=base/'results/sha256.txt'
    lines=src.read_text('utf-8-sig').splitlines()
    for line in lines:
        h,n=line.split('  ',1)
        file=base/n
        assert file.resolve().is_relative_to(base.resolve()) and digest(file)==h,n
    return len(lines)

def read(file):
    return [json.loads(t) for t in file.read_bytes().splitlines()]

def trace_check(file,r):
    with gzip.open(file.with_suffix('.csv.gz'),'rt',encoding='utf8',newline='') as fp:
        lines=list(csv.DictReader(fp))
    assert len(lines)==r['s']
    lost,=r['missing']
    units={v['unit'] for v in lines if int(v['batch'])==lost}
    assert [int(v['row']) for v in lines]==list(range(1,r['s']+1))
    assert len({v['rank'] for v in lines})==r['s']
    assert len({(v['batch'],v['slot']) for v in lines})==r['s']
    for v in lines:
        own=int(v['batch'])==lost
        absent=v['unit'] in units
        assert v['dependency']==('own' if own else 'shared' if absent else 'ok')
        assert v['failed']==(str(lost) if absent else '')
        assert v['round']==('0' if own else '2' if absent else '1')
        for label,failed in [('initial',absent),('final',own)]:
            assert v[label]==('MISSING' if failed else 'OK')
            assert v[label+'_grade']==('' if failed else v['grade'])
    for k,j in [('ref','grade'),('before','initial_grade'),('after','final_grade')]:
        c=Counter(v[j] for v in lines)
        assert [c[g] for g in grades]==r[k]
    return len(lines)

def old_check(r):
    path=P/'results/main'/('fault_%s_pp_%s.jsonl'%(r['case'],r['seed']))
    o,=[a for a in read(path) if a['fault']=='missing' and a['budget']==1 and a['order']=='sorted'
        and not a['shared'] and a['h']==4]
    for k in ('wire','pin','challenge','first','first_down'):
        assert r[k]==o[k],k
    assert (r['missing'],r['final'],r['req'],r['supp'])==([o['unavailable']],o['covered'],o['retry_up'],o['retry_down'])

def audit():
    if (P/'results/sha256.txt').exists():assert inventory(P)==379
    if (R/'sha256.txt').exists():print('R19 SHA-256 files',inventory(D))
    for f,h in lock['scripts'].items():
        assert digest(D/'src'/f)==h,f
    for f,h in lock['pilot'].items():
        assert digest(R/'pilot'/f)==h,f
    if (D/'local/points.bin').exists():assert digest(D/'local/points.bin')==lock['points']
    assert len(read(R/'pilot_counts.ndjson'))==54
    counts=Counter()
    traces=checks=matched=0
    cases={}
    mixed={}
    for stage,njobs in [('pilot',9),('main',60),('holdout',90),('scale',18),('drift',36),('controls',24)]:
        files=list((R/stage).glob('*.jsonl'))
        assert len(files)==njobs,stage
        for file in files:
            records=read(file)
            selected,=[r for r in records if r['timing']=='late' and r['strategy']=='sorted' and r['h']==4 and r['fault']=='max']
            traces+=trace_check(file,selected)
            if stage=='main':
                assert selected['matched18']
                old_check(selected)
                matched+=1
                if selected['case']=='mixed':mixed[selected['seed']]=selected
            if stage in ('main','holdout'):
                cases[selected['case'],selected['seed']]=selected
            scan={}
            for seed,a,b,hits,g,known,*loss in read(file.with_suffix('.scan')):
                assert seed==selected['seed'] and g in grades and hits+known+sum(loss)==selected['s']
                scan[a,b]=[hits,known,loss]
            for r in records:
                assert r['stage']==stage and r['challenge']==selected['challenge'] and r['pin']==selected['pin']
                assert not any(r['errors']) and len(r['errors'])==8
                assert sum(r['ref'])==r['s'] and sum(r['before'])==r['first'] and sum(r['after'])==r['final']
                for t,b,a,i,e in zip(r['ref'],r['before'],r['after'],r['intrinsic'],r['extra']):
                    assert t==b+i+e and 0<=b<=a<=t-i
                    if r['req']:assert a==t-i
                assert r['rounds']==1+int(bool(r['req']))
                assert r['received']<=r['first_down']<=r['planned']
                if r['A']:assert r['before'][0]==r['s'] and r['cy']=='PASS'
                if r['strategy'] in ('batch','subset'):assert not any(r['extra']) or r['fault']=='frame'
                if r['timing']=='late' and len(r['missing'])==1 and (stage!='scale' or r['h']==4):
                    assert scan[r['strategy'],r['missing'][0]]==[sum(r['intrinsic']),r['first'],r['extra']]
                counts[stage]+=1
                checks+=2*r['s']
    assert counts==dict(pilot=486,main=3240,holdout=4140,scale=180,drift=72,controls=96)
    assert checks==7370976 and matched==60 and len(cases)==150
    assert set(mixed)==set(range(100,130))
    assert Counter(r['missing'][0] for r in mixed.values())=={0:16,21:14}
    assert all(r['first']==226 and r['intrinsic'][1:]==[0,0] for r in mixed.values())
    assert [round(median(r['before'][i]*100/r['ref'][i] for r in mixed.values()),2) for i in (1,2)]==[27.05,95.56]
    assert sorted(s for s,r in mixed.items() if not r['before'][2])==[106,118,123]
    print(sum(counts.values()),'scenarios,',checks,'reported row comparisons,',traces,'traced rows,',matched,'R18 matches')
    overlap=[r for f in (R/'overlap').glob('*.jsonl') for r in read(f)]
    assert len(overlap)==450 and len({(r['case'],r['seed'],r['fault']) for r in overlap})==450
    for r in overlap:
        assert cases[r['case'],r['seed']]['challenge']==r['challenge']
        assert sum(r['grades'])==r['first']==452-r['intrinsic']-r['extra']
        assert r['fault']=='multi' or r['extra']==0
    tests=read(R/'tests.ndjson')
    assert len(tests)==48 and all(x['pass_check'] for x in tests)
    print('450 overlap observations, 48 archived functional checks. OK')
    if (R/'summary/conditional.csv').exists():
        with (R/'summary/conditional.csv').open(encoding='utf-8-sig',newline='') as f:
            data=list(csv.DictReader(f))
        assert len(data)==3600
        for r in data:
            assert abs(sum(float(r[k]) for k in ('expected_first','expected_intrinsic','expected_extra'))-int(r['n']))<1e-8
            if int(r['n'])==0:
                assert r['zero']==r['coverage']=='NA'
            else:
                assert abs(float(r['zero'])-float(r['zero_no_source'])-float(r['zero_with_source']))<1e-8
                assert abs(float(r['expected_first'])*100/int(r['n'])-float(r['coverage']))<1e-8
            if r['strategy']=='batch':assert float(r['expected_extra'])==0
        print('3600 conditional grade rows. OK')
if __name__=='__main__':audit()
