"""Make, then replay, four R18 examples. Reading packets requires no source file or archive."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from experiment import *

def replay(seed,create=False):
    path=OUT/'examples'/f'{seed}.json.gz'
    [profile]=[json.loads(s) for s in (OUT/'main'/f'mixed_{seed}_pp_452_3.jsonl').read_bytes().splitlines()
             if (lambda d:d['timing']=='late' and d['strategy']=='sorted' and d['fault']=='max')(json.loads(s))]
    if create:
        w=world('mixed')
        q=challenge(w,seed,h=4,order='sorted')
        frames=generate19(w,q)
        assert H(b''.join(frames)).hex()==profile['wire']
        tab=oracle.truth(w,q)
        for j,ids in enumerate(oracle.units(q,tab)):
            if any(tab[i][9] in profile['missing'] for i in ids):frames[3+j]=b''
        v=Verify(q)
        v.main(frames)
        req=v.request()
        r=P.supply(w,q,req,unavailable=profile['missing'][0])
        assert r==respond(w,q,req,'split',set(profile['missing']),None)
        doc=dict(seed=seed,pin=q.J.hex(),request=q.wire().hex(),frames=[x.hex() for x in frames],
                 ask=req.hex(),reply=[x.hex() for x in r])
        save(path,gzip.compress(dump(doc).encode(),mtime=0))
    doc=json.loads(gzip.decompress(path.read_bytes()))
    raw=bytes.fromhex(doc['request'])
    assert H(raw[55:]).hex()==profile['challenge']
    seq=[raw[i:i+34] for i in range(55,len(raw),34)]
    q=P.Query(bytes.fromhex(doc['pin']),'pp',raw[:16],tuple(int.from_bytes(x[:2],'big') for x in seq),
              tuple(int.from_bytes(x[2:],'big') for x in seq),4,'sorted',False)
    assert q.wire()==raw and H(q.J).hex()==profile['pin']
    v=P.Session(q)
    first=v.main(list(map(bytes.fromhex,doc['frames'])))
    assert v.request().hex()==doc['ask']
    final=v.complete(list(map(bytes.fromhex,doc['reply'])))
    for stage,x in [('first',first),('final',final)]:
        assert H(dump(x).encode()).hex()==profile[stage+'_out']
        assert sum(t[2]=='OK' for t in x[0])==profile[stage]
    print(seed,profile['first'],profile['before'],profile['ref'],profile['after'])
if __name__=='__main__':
    for s in (100,106,118,123):replay(s,'create' in sys.argv)
