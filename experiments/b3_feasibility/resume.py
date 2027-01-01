"""Resume a clean, line-flushed correction run. Never replaces a prior observation.
Rebuild the interrupted trajectory from the same origin; verify the deterministic
prefix, discarding replay times. Completed trajectories never run a second time.
"""
from benchmark_correction import (RATIOS, REPS, ROUNDS, Random, count, dataset, CORRECT, build,
                                  register_all, bundle, trial, meta, HERE)
from pathlib import Path
import subprocess, os, sys, gc, datetime, json, hashlib, time


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Continue:
    def __init__(self,fp,existing):
        self.fp, self.existing = fp, existing
    def write(self, line):
        x = json.loads(line)
        if x['t']<=len(self.existing):
            old = self.existing[x['t']-1]
            for key in ('seed','worker','t','rep','r','order','corrected','fixed_digest','fresh_digest'):
                assert old[key]==x[key]
            assert old['update']['new_root']==x['update']['new_root']
            for route in x['B']:
                for key in ('challenge','proof','up','down','ops'):
                    assert old['B'][route][key]==x['B'][route][key]
        else:
            self.fp.write(line)
    def flush(self):
        self.fp.flush()


def worker(out,i,n):
    jobs=[(rep,r) for rep in range(REPS) for r in RATIOS]
    Random(230215).shuffle(jobs)
    jobs=jobs[i::n]
    path=out/f'correction-{i}.jsonl'
    rows=[json.loads(line) for line in path.read_bytes().splitlines()]
    R=max(ROUNDS)
    for k,x in enumerate(rows):
        assert (x['rep'],x['r'])==jobs[k//R] and x['t']==k%R+1 and x['worker']==i
    if len(rows)==len(jobs)*R:
        return
    count()
    layout,blobs=dataset(CORRECT)
    w=build(layout,100,'tree')
    register_all(w)
    objects=dict(bundle({'tree': w},blobs))
    for r in RATIOS:
        trial(w,objects,100,r,1,True,None,i)
    with path.open('a',encoding='utf8',newline='\n') as fp:
        for j in range(len(rows)//R,len(jobs)):
            gc.collect()
            rep,r=jobs[j]
            trial(w,objects,rep,r,R,False,Continue(fp,rows[j*R:]),i)
            print('verified',i,j+1,len(jobs),rep,r,flush=True)


if __name__=='__main__':
    dest=Path(sys.argv[1]).resolve()
    env=json.loads((dest/'environment.json').read_bytes())
    n=env['workers']
    if len(sys.argv)==3:
        worker(dest,int(sys.argv[2]),n)
    else:
        assert env['phase']=='correction'
        assert all(sha(HERE/f)==v for f,v in env['source'].items())
        current=meta()
        # Windows 10 can report the same build with an explicit zero service pack.
        assert current['os'].removesuffix('-SP0')==env['os'].removesuffix('-SP0')
        assert all(env[k]==v for k,v in current.items() if k!='os')
        before={}
        for i in range(n):
            path=dest/f'correction-{i}.jsonl'
            raw=path.read_bytes()
            assert not raw or raw.endswith(b'\n')
            before[path.name]=dict(bytes=len(raw),rows=len(raw.splitlines()),sha256=sha(path))
        log=dest/'resumptions.jsonl'
        with log.open('a',encoding='utf8',newline='\n') as f:
            f.write(json.dumps(dict(start=datetime.datetime.now().isoformat(),prefix=before,
                               os=current['os'],driver=sha(Path(__file__))))+'\n')
        settings=dict(os.environ,OPENBLAS_NUM_THREADS='1',OMP_NUM_THREADS='1',MKL_NUM_THREADS='1')
        children=[subprocess.Popen([sys.executable,'-B','-X','utf8',__file__,str(dest),str(i)],
                                   env=settings) for i in range(n)]
        while any(p.poll() is None for p in children):
            time.sleep(1)
        assert all(p.returncode==0 for p in children)
        print('All prefixes verified, collection complete',datetime.datetime.now())
