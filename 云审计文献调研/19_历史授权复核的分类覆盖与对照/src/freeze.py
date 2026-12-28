"""Only after a pilot. Keep the archived lock intact on reanalysis."""
from experiment import *
if __name__=='__main__':
    files=fingerprint()
    assert len(files)==9
    stats=[]
    for f in files:
        r=[json.loads(line) for line in (OUT/'pilot'/f).read_bytes().splitlines()]
        assert len(r)==54
        for a in r:
            if a['fault']=='max' and a['timing']=='late':
                stats.append({k:a[k] for k in ('case','seed','strategy','first','maxrows','maxunit','planned','first_up')})
    jsonlines(OUT/'pilot_counts.ndjson',stats)
    lock=dict(pilot=files,main={'mixed':100,'cross':100},holdout={'flat':19100,'skew':19200,'mirror':19300},
        routes=['global','sorted','whole','batch'],trials=30,workers=4,
        primary=['max','uniform','weighted','multi'],stress=['PASS','HOLD','DENY'],
        pair='whole - sorted, within archive/challenge; independent archive validation, no pooling',
        bootstrap=4000,rng=192811,budgets=dict(exact_units=4,rows=113,bytes=[4096,8192],request_plus_response=[65536,73728]),
        budget_basis='normal first round reserved. Loss does not free capacity. Headers and content count in the total.',
        development={'dev':67},versions={n:md.version(n) for n in ('cryptography','pyblst','numpy')},
        system=platform.platform(),cpu=platform.processor(),logical=os.cpu_count(),python=sys.version,
        points=H((LOCAL/'points.bin').read_bytes()).hex(),baseline='46389e9c3e2fe292b0a10031d921915a06c8a5e7',
        scripts={n:H((ROOT/'src'/n).read_bytes()).hex() for n in ['prepare.py','rules.py','base.py','experiment.py','freeze.py']})
    with (ROOT/'configs/locked.json').open('x',encoding='utf8') as f:json.dump(lock,f,indent=2)
    print('Locked',len(stats),'pilot cells')
