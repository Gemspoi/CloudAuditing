"""Recompute the analysis and article outside the archived outputs and compare every file."""
from pathlib import Path
import os,subprocess,sys
D=Path(__file__).resolve().parents[1]
W=D/'recheck'
if not __debug__:
    raise SystemExit('Run without -O')
if __name__=='__main__':
    pairs=[('stats',D/'results/summary',W/'summary','*.csv',13),
           ('figures',D/'figures',W/'figures','fig*',12),
           ('paper',D,W,'06*.pdf',1)]
    env=dict(os.environ,REPORT19=str(W/'summary'),FIG19=str(W/'figures'),PAPER19=str(W),PYTHONUTF8='1')
    for name,src,dst,pattern,n in pairs:
        subprocess.run([sys.executable,'-B','-X','utf8',str(D/'src'/(name+'.py'))],env=env,check=True)
        originals=sorted(src.glob(pattern))
        assert len(originals)==n,(name,len(originals))
        for f in originals:
            assert f.read_bytes()==(dst/f.name).read_bytes(),f.name+' differs'
        print(name,n,'byte-identical',flush=True)
