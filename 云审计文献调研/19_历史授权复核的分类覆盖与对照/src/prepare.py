"""One-time creation of the R10 public commitments. No old directory is writable here."""
from pathlib import Path
import sys, hashlib
from concurrent.futures import ProcessPoolExecutor
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'local/lib'),str(next(ROOT.parent.glob('10_*')))]
from content import commit,block,N
def chunk(k):
    return b''.join(commit(block(j)) for j in range(k,k+256))
if __name__=='__main__':
    dest=ROOT/'local/points.bin'
    dest.parent.mkdir(parents=True,exist_ok=True)
    if not dest.exists():
        with ProcessPoolExecutor(5) as pool:
            raw=b''.join(pool.map(chunk,range(0,N,256)))
        assert len(raw)==48*N
        dest.write_bytes(raw)
    print(hashlib.sha256(dest.read_bytes()).hexdigest())
