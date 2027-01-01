"""Experiment 2A only. Full policy multiproof vs changed endpoints on the SAME
previously verified sample. Run after collection, on exactly the saved edits.
This layer has no historical backend or original signing keys at the verifier.
"""
from pathlib import Path
from random import Random
from dataclasses import replace
import datetime, gc, json, os, subprocess, sys

from runtime import (CORRECT, REPS, RATIOS, SEED, HERE, H, b, p, cached, oracle,
                     old, protocol21, dataset, build, count, register_all, bundle,
                     challenge, client_parts, pin, meta, tick, write, pack)
from policy import bootstrap, change, apply_delta
from test_correctness import rejected


def start(archive, blobs, rep):
    w = protocol21.clone(archive)
    v, hist = dict(bundle({'tree':w},blobs))['B1-Tree']
    q = challenge(w,SEED+50000+rep)
    server, client = client_parts('B1-Tree', v, hist, q)
    packet = server.first(q.wire())
    result = client.main(packet)
    oracle.check(result,oracle.expected(oracle.truth(w,q)))
    rows = result[0]
    # Extract only authenticated tickets already present in the original packet.
    keys = sorted({x[5] for x in rows})
    raw = p.unframe(q.tag,0,packet[3])
    offset = 220*len({x[9] for x in rows})
    tickets = {a:raw[i:i+177] for a,i in zip(keys,range(offset,offset+193*len(keys),193),strict=True)}
    cache, fees = bootstrap(v,w,rows,q.sid)
    assert all(cache.states[a][:-16]==tickets[a] for a in keys)
    return w,v,q,rows,tickets,cache,fees


def one(which, w, q0, q, rows, tickets, cache, edits, warm):
    start = tick()
    if which=='full':
        req = cached.ask(q, sorted(tickets))
        ready = tick()
        reply = cached.respond(w,req)
        sent = tick()
        got = cached.refresh(q0,q,rows,tickets,req,reply)
    else:
        req = q.sid+cache.J[64:]+H(q.J)
        ready = tick()
        b.require(req[56:]==H(w.J),'view')
        reply = p.frame(H(req),0,edits)
        sent = tick()
        got = apply_delta(cache,q.J,req,reply)
    end = tick()
    if warm and which=='full':
        rejected(lambda:cached.refresh(q0,q,rows,tickets,req,reply[:-1]))
    return got,dict(up=len(req),down=len(reply),gen_ns=sent-ready,
                    ver_ns=end-sent+ready-start,total_ns=end-start)


def trace(base, blobs, records, out, warm=False):
    j, r = records[0]['rep'], records[0]['r']
    w, v, q0, rows, tickets, cache, fees = start(base,blobs,j)
    assert H(q0.wire()[55:]).hex()==records[0]['fixed_challenge']
    for t,x in enumerate(records,1):
        assert (x['rep'],x['r'],x['t'])==(j,r,t)
        payload, update = change(w,set(x['corrected']))
        assert update['new_root']==x['update']['new_root']
        v.J = w.J
        J, bb = pin(v,'B1-Tree',x['seed']+r*10**6,w.seq,w.version)
        q = replace(q0,J=J,sid=H(b'policy-pair'+pack('>III',j,r,t))[:16])
        order = ['full','delta'] if (j+t+r)%2 else ['delta','full']
        result = dict(rep=j,r=r,t=t,g=len(tickets),order=order,**bb)
        if t==1:
            result.update(bootstrap=fees,full_cache=fees['sample_bytes']+len(q0.J)+177*len(tickets))
        gc.disable()
        try:
            outputs = {}
            for mode in order:
                outputs[mode],result[mode] = one(mode,w,q0,q,rows,tickets,cache,payload,warm)
        finally:
            gc.enable()
        assert outputs['full']==outputs['delta']
        result['digest']=old.digest(outputs['full'])
        assert result['digest']==x['fixed_digest']
        assert result['delta']['down']==x['A']['B1-Tree']['down']
        if not warm:
            write(out,result)
            out.flush()


def worker(src, dest, i):
    count()
    layout, blobs = dataset(CORRECT)
    archive = build(layout,100,'tree')
    register_all(archive)
    records = [json.loads(line) for line in (src/f'correction-{i}.jsonl').read_bytes().splitlines()]
    assert len(records)%50==0
    jobs = [records[j:j+50] for j in range(0,len(records),50)]
    Random(230317+i).shuffle(jobs)
    for r in RATIOS:
        job = next((z for z in jobs if z[0]['r']==r),None)
        if job:
            trace(archive,blobs,job[:2],None,True)
    with (dest/f'policy-{i}.jsonl').open('x',encoding='utf8',newline='\n') as out:
        for j,job in enumerate(jobs):
            gc.collect()
            trace(archive,blobs,job,out)
            if (j+1)%10==0:
                print('policy',i,j+1,len(jobs),flush=True)


if __name__=='__main__':
    src, dest = (Path(s).resolve() for s in sys.argv[1:3])
    env = json.loads((src/'environment.json').read_bytes())
    n = env['workers']
    if len(sys.argv)>3:
        worker(src,dest,int(sys.argv[3]))
    else:
        assert all(H((HERE/f).read_bytes()).hex()==sha for f,sha in env['source'].items())
        assert all(env[k]==v for k,v in meta().items() if k!='os')
        assert meta()['os'].removesuffix('-SP0')==env['os'].removesuffix('-SP0')
        inputs = sorted(src.glob('correction-*.jsonl'))
        assert len(inputs)==n and sum(len(f.read_bytes().splitlines()) for f in inputs)==50*REPS*len(RATIOS)
        dest.mkdir(parents=True,exist_ok=False)
        info = dict(meta(),phase='policy',workers=n,start=datetime.datetime.now().isoformat(),
                    source={**env['source'],'policy_pair.py':H(Path(__file__).read_bytes()).hex()},
                    inputs={f.name:H(f.read_bytes()).hex() for f in inputs})
        (dest/'environment.json').write_text(json.dumps(info,indent=2)+'\n',encoding='utf8',newline='\n')
        settings = dict(os.environ,OPENBLAS_NUM_THREADS='1',OMP_NUM_THREADS='1',MKL_NUM_THREADS='1')
        children=[subprocess.Popen([sys.executable,'-B','-X','utf8',__file__,str(src),str(dest),str(i)],
                                   env=settings) for i in range(n)]
        assert all(c.wait()==0 for c in children)
        print('Complete',datetime.datetime.now())
