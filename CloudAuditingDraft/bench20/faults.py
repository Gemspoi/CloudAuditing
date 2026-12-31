"""Native replay of the mixed archive's late/early loss and transport experiments."""
from native import *
import csv
sys.path.insert(0,str(next(STUDY.glob('19_*'))/'src'))
import experiment as x, rules
def run(test=False):
    path=RAW/'faults.jsonl'
    if not test and path.exists():raise FileExistsError(path)
    w=world('mixed',['pp'])['pp']
    rules.source=p.source
    assert rules.P is p and x.base.engine is E
    with (HERE.parent/'data'/'conditions19.csv').open(encoding='utf-8-sig') as f:
        ref={(int(r['seed']),r['strategy'],r['retry']):r for r in csv.DictReader(f)
             if r['case']=='mixed' and r['stage']=='main' and (r['strategy']=='subset' or r['fault']=='frame')}
    for seed in range(100,101 if test else 130):
        q=p.challenge(w,seed,452)
        tab=oracle.truth(w,q)
        targets=x.choices(tab,seed)
        rows=[]
        for name in ('global','sorted','whole','batch','subset'):
            qc=x.plan(q,name)
            pre=name=='subset'
            t=b.ms()
            frames=x.generate19(w,qc,targets['max'],True) if pre else x.generate19(w,qc)
            gen=b.ms()-t
            parts=([[i for i,r in enumerate(tab) if r[9] not in targets['max']]] if pre else x.reference_parts(tab,name,4))
            rows.append(x.run_case(w,qc,tab,name,parts,frames,gen,targets,'max',
                                   'early' if pre else 'late','none' if pre else 'split'))
            if name=='sorted':
                for retry in (['cache','regen'] if seed%2 else ['regen','cache']):
                    rows.append(x.run_case(w,qc,tab,name,parts,frames,gen,targets,'frame','transport',retry))
        for r in rows:
            r.update(seed=seed,case='mixed',s=452)
            if r['timing']!='late':
                z=ref[seed,r['strategy'],r['retry']]
                assert (r['first'],r['final'],r['first_up']+r['first_down'],r['req']+r['supp'])==tuple(int(z[k]) for k in ('first','final','B0','Br'))
        if test:print([(r['strategy'],r['retry'],r['first'],r['final']) for r in rows])
        else:emit('faults.jsonl',rows)
if __name__=='__main__':run('--check' in sys.argv)
