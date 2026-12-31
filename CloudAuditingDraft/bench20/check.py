"""Read-only integrity, pairing and R19 regression checks. No native library required."""
import csv,hashlib,json,sys
from pathlib import Path
from collections import Counter
from statistics import median
HERE=Path(__file__).resolve().parent
raw=HERE/'raw'
assert __debug__
def data(name):
    with (HERE.parent/'data'/name).open(encoding='utf-8-sig') as f:return list(csv.DictReader(f))
def rows(name):
    return [json.loads(z) for z in (raw/(name+'.jsonl')).read_text('utf8').splitlines()]
def ints(x,fields):
    return tuple(int(x[k]) for k in fields.split())
inventory={f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(raw.glob('*.json*'))}
assert inventory==json.loads((HERE/'hashes.json').read_text('utf8'))
n={k:len(rows(k)) for k in ('scale','groups','backends','batches','updates','external','faults')}
assert list(n.values())==[400,300,80,150,300,180,210]
pas=rows('pascd')
n['pascd']=len(pas)
pa=json.loads((raw/'pascd-machine.json').read_text('utf8'))
host=json.loads((raw/'machine.json').read_text('utf8'))
assert pa['same_host_profile'] and all(host[k]==v for k,v in pa['environment'].items())
assert pa['gt_bytes']==576 and pa['block_bytes']==4096 and pa['u']==4
assert set(pa['warm'])=={'64','128','256','452'}
import random
challenges={(s,i) for s in [64,128,256,452] for i in range(100,130 if s==452 else 110)}
assert len(pas)==60 and {(x['s'],x['seed']) for x in pas}==challenges
assert len({x['proof_hash'] for x in pas})==60
assert len(set(pa['revoked_ranks']))==22
allroutes=rows('scale')+rows('external')
for r in pas:
    s,i=r['s'],r['seed']
    assert (r['N'],r['u'],r['r'],r['down'])==(16384,4,max(1,s//20),4*pa['gt_bytes']+2*32)
    assert r['accepted'] and r['gen_ns']>0 and r['ver_ns']>0 and r['route']=='pascd'
    idx=sorted(random.Random(i).sample(range(16384),s))
    assert not set(idx).intersection(pa['revoked_ranks'][:r['r']])
    weights=random.Random(i+1800000)
    order=int('73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001',16)
    tape=b''.join(x.to_bytes(2,'big')+weights.randrange(1,order).to_bytes(32,'big') for x in idx)
    assert hashlib.sha256(tape).hexdigest()==r['ranks_hash']
    same=[x for x in allroutes if (x['N'],x['s'],x['seed'])==(16384,s,i)]
    assert len(same)==8 and all(x['ranks_hash']==r['ranks_hash'] for x in same)
li=rows('li')
n['li']=len(li)
lh=json.loads((raw/'li-machine.json').read_text('utf8'))
assert lh['same_host_profile'] and lh['environment']==pa['environment']
assert (lh['file_sha256'],lh['layout_seed'],lh['n'],lh['block_bytes'])==(pa['file_sha256'],41172,16384,4096)
assert len(li)==60 and {(x['s'],x['seed']) for x in li}==challenges
assert len({x['proof_hash'] for x in li})==60 and set(lh['warm'])==set(pa['warm'])
assert len(set(lh['reference_sha256']))==lh['gamma']==4
tapes={(x['s'],x['seed']):x['ranks_hash'] for x in pas}
for r in li:
    s,i,N=r['s'],r['seed'],r['N']
    assert N==16384 and r['accepted'] and r['gen_ns']>0 and r['ver_ns']>0 and r['route']=='li'
    assert r['ranks_hash']==tapes[s,i] and r['weight_bits']==255
    assert r['row']==random.Random(2300000+1000*s+i).randrange(lh['gamma'])
    assert r['tree_sha256']==lh['reference_sha256'][r['row']]
    assert r['tree_B']==(2*N-1)*32 and r['other_B']==48+32+2*96
    assert r['up']==34*s+1+32*N and r['down']==r['tree_B']+r['other_B']
print('Checked 60 Li responses, paired tapes, full tree digests, wire lengths and machine profile.')
repeat=rows('li30')
n['li30']=len(repeat)
lm=json.loads((raw/'li30-machine.json').read_text('utf8'))
for name in ('environment','file_sha256','layout_seed','block_bytes','n','gamma','reference_sha256','encoding'):
    assert lm[name]==lh[name],name
assert lm['same_host_profile'] and all(lm['source_sha256'][k]==v for k,v in lh['source_sha256'].items())
grid=(64,128,256,452)
assert lm['seeds']==list(range(100,130)) and lm['warm_seeds']==list(range(95,100))
for s in grid:
    warm=lm['warm'][str(s)]
    assert len(warm)==5 and warm[-1]==lh['warm'][str(s)]
previous={(x['s'],x['seed']):x for x in li}
assert len(repeat)==120 and len({x['proof_hash'] for x in repeat})==120
for offset,r in enumerate(repeat):
    rnd,pos=divmod(offset,4)
    s,i=grid[(rnd+pos)%4],100+rnd
    assert (r['s'],r['seed'],r['round'],r['position'])==(s,i,rnd+1,pos+1)
    assert r['route']=='li' and r['N']==16384 and r['accepted'] and r['gen_ns']>0 and r['ver_ns']>0
    assert r['weight_bits']==255 and r['row']==random.Random(2300000+1000*s+i).randrange(4)
    assert r['tree_sha256']==lm['reference_sha256'][r['row']]
    assert (r['up'],r['down'],r['tree_B'],r['other_B'])==(34*s+1+32*16384,1048816,1048544,272)
    idx=sorted(random.Random(i).sample(range(16384),s))
    weights=random.Random(i+1800000)
    tape=b''.join(x.to_bytes(2,'big')+weights.randrange(1,order).to_bytes(32,'big') for x in idx)
    assert r['ranks_hash']==hashlib.sha256(tape).hexdigest()
    if (s,i) in previous:
        assert all(r[k]==v for k,v in previous[s,i].items() if k not in ('gen_ns','ver_ns'))
print('Checked 120 Li observations in 30 rotating rounds, 20 untimed warm-ups and 60 matching prior proofs.')
from cover import summary as cover_summary
print('Checked 60 PASCD responses and 8 matching routes per seed. Coverage family:',cover_summary())
old=data('measurements.csv')
prior={(x['strategy'],int(x['seed'])):x for x in old if x['stage']=='main' and x['case']=='mixed'
       and x['timing']=='late' and x['fault']=='max'}
cond=data('conditions19.csv')
more={(x['strategy'],int(x['seed']),x['retry']):x for x in cond if x['case']=='mixed' and x['stage']=='main'}
fault=rows('faults')
for r in fault:
    z=(prior[r['strategy'],r['seed']] if r['timing']=='late' else more[r['strategy'],r['seed'],r['retry']])
    b0=r['first_up']+r['first_down']
    assert (r['first'],r['final'],r['ref'][2],r['before'][2],r['after'][2],b0,b0+r['req']+r['supp'])==ints(z,'first final DENY_n DENY_0 DENY_f B0 Bf')
    assert not any(r['errors']) and r['cy']=='PASS' and r['A']==0
for seed in range(100,130):
    pair=[r for r in fault if r['timing']=='transport' and r['seed']==seed]
    assert len(pair)==2 and pair[0]['full_retry']==pair[1]['full_retry']
assert [ints(r,'first final DENY_n DENY_0 DENY_f') for r in sorted(cond,key=lambda r:r['epoch']) if r['stage']=='drift']==[
    (226,300,0,0,0),(226,300,108,73,108),(226,300,187,153,187),(226,300,157,0,5)]
for seed,cases in [(100,(226,35,35,35)),(106,(226,37,0,37))]:
    assert ints(prior['sorted',seed],'first DENY_n DENY_0 DENY_f')==cases
for seed,z in [(19103,[185,151]),(19127,[133,169])]:
    assert [ints(r,'maxrows first DENY_0') for r in sorted(cond,key=lambda x:x['strategy']) if r['case']=='flat'
            and r['timing']=='late' and r['seed']==str(seed)]==[(113,339,x) for x in z]
for case,dt,dc in [('skew',96,28.5),('cross',0,-21.07)]:
    group={(int(r['seed']),r['strategy']):r for r in old if r['case']==case and r['timing']=='late' and r['fault']=='max'}
    twins=[(group[i,'whole'],group[i,'sorted']) for i in sorted({k[0] for k in group})]
    assert len(twins)==30
    assert median([int(a['first'])-int(c['first']) for a,c in twins])==dt
    assert round(median([float(a['DENY'])-float(c['DENY']) for a,c in twins if a['DENY'] and c['DENY']]),2)==dc
print(sum(n.values()),'rows. 210 R19 replays match coverage and bytes. Policy, class and capacity examples OK.')
