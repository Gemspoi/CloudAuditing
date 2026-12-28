"""Public test fixtures and reusable opening engine. Never deploy these keys."""
from pathlib import Path
import json, sys, hashlib, ctypes as ct
from time import perf_counter_ns
from struct import pack, unpack
from functools import lru_cache
from random import Random

ROOT = Path(__file__).resolve().parents[1]
if not __debug__:
    raise SystemExit("Assertions must be enabled")
OUT = ROOT/'results'
LOCAL = ROOT/'local'
PRIOR=next(ROOT.parent.glob("18_*"))
sys.path[:0]=[str(LOCAL/"proof"),str(LOCAL/"lib"),str(PRIOR/"src")]
for directory in [OUT, LOCAL]:
    directory.mkdir(exist_ok=True)
sys.path.insert(0,str(next(ROOT.parent.glob("15_*"))))
import compare15 as c
from compare15 import op, rt, Reader, Native
from content import block, commit, encode, D, ORDER, PARAMS, entries
from audit import Key, Public, pk, check_content, answer
from evidence import merkle, siblings, rebuild, check_archive, R, S, LOG_N, GRANTS
from cryptography.exceptions import InvalidSignature

def H(x):
    return hashlib.sha256(x).digest()

def dump(x):
    return json.dumps(x, ensure_ascii=False,sort_keys=True,separators=(',',':'))

def ms():
    return perf_counter_ns()/1e6

def require(test,msg):
    if not test:
        raise ValueError(msg)

# R19: reuse the archived public parameters, no R15 DLL and no writes to R18.
def init():
    a,b,k=json.loads((PRIOR/'configs/test_srs.json').read_text('utf8'))
    c.restore_params(([bytes.fromhex(x) if x else None for x in a],
                      [bytes.fromhex(x) for x in b],bytes.fromhex(k)))
    class Portable:
        def prove(self,method,claims,vectors):
            require(method in ('joint','batch'),'method')
            return op.opening(claims,vectors,method=='joint')
    return Portable()
engine=init()
FILE=H(b"synthetic/18/F1"+PARAMS)
def key(name):
    return Key.from_private_bytes(H(b"PUBLIC TEST ONLY "+str(name).encode()))
authority=key("authority")
publisher=key("publisher")
reviewer=key("review")
MASTER=pk(authority)
PUB=pk(publisher)+pk(reviewer)
CERT=PUB+authority.sign(b"publish"+FILE+PUB)

@lru_cache(maxsize=1)
def points():
    raw=(LOCAL/'points.bin').read_bytes()
    assert len(raw)==48*16384 and all(raw[i*48:(i+1)*48]==commit(block(i)) for i in [0,1,8192,16383])
    return [raw[i:i+48] for i in range(0,len(raw),48)]
def source(f,i,rev):
    require(f==FILE,"file")
    return block(i%16384,rev)

def leaf(i,r,b):
    return rt.leaf(i,r,b,points()[i%16384] if r==0 else commit(source(FILE,i,r)))

def data(node):
    return unpack(">QQQ48s",node.data)

WIDTHS={'mixed':[256,128,64,32,16]+[1]*16+[256], 'single':[1]*768,
        'long':[256]*3, 'cross':[32]*24, 'v4':[2,1,1,1,1]}
def layout(case):
    if case=="v4":
        hist={0:[leaf(0,0,0),leaf(1,0,0)],1:[leaf(2,0,1)],2:[leaf(0,1,2)],
              3:[leaf(0,2,3)],4:[leaf(3,0,4)]}
        live=hist[0]+hist[1]
        live.pop(2)
        live[0]=hist[2][0]
        live[0]=hist[3][0]
        live.insert(1,hist[4][0])
        return hist,live,c.make(live)
    if case.startswith("old"):
        n=int(case[3:] or 512)
        live=[leaf(i,0,i%64) for i in range(16384)]
        hist={b:live[b::64] for b in range(64)}
        tree=c.make(live)
        rng=Random(41172)
        for j in range(n):
            d,k=rng.randrange(len(live)),rng.randrange(len(live))
            e=leaf(16384+j,0,64+j)
            hist[64+j]=[e]
            live.pop(d)
            live.insert(k,e)
            tree=rt.change(rt.change(tree,d,'delete'),k,'insert',e)
        return hist,live,tree
    if case=="cross":
        # Three successive revisions of 16 identities replace 48 old slots.
        hist={b:[leaf(32*b+j,0,b) for j in range(32)] for b in range(24)}
        live=sum(hist.values(),[])
        for r in (1,2,3):
            hist[23+r]=[leaf(i,r,23+r) for i in range(16)]
            live[:16]=hist[23+r]
        Random(180).shuffle(live)
        return hist,live,c.make(live)
    sizes=[256]*(int(case[4:])//256) if case.startswith("full") else WIDTHS[case]
    live,hist=[],{}
    for b,n in enumerate(sizes):
        hist[b]=[leaf(len(live)+j,0,b) for j in range(n)]
        live+=hist[b]
    return hist,live,c.make(live)

