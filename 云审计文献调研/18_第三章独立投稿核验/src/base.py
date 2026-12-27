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

def init():
    path = ROOT/'configs'/'test_srs.json'
    if path.exists():
        a,b,k = json.loads(path.read_text('utf8'))
        c.restore_params(([bytes.fromhex(x) if x else None for x in a],
                          [bytes.fromhex(x) for x in b],bytes.fromhex(k)))
    else:
        a,b,k=c.publish_params()
        path.write_text(dump([[x.hex() if x else None for x in a],
                              [x.hex() for x in b],k.hex()]),'utf8')
    return Native()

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
    # The historical content cache is immutable. Build a local one if absent.
    try:
        return entries()
    except FileNotFoundError:
        target=LOCAL/'points.bin'
        if not target.exists():
            target.write_bytes(b''.join(commit(block(i)) for i in range(16384)))
        raw=target.read_bytes()
        assert len(raw)==16384*48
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

def vec(hist):
    return {b:[op.value(x,b"A") for x in bat] for b,bat in hist.items()}

def affine(raw):
    # Native affine decoding and subgroup check. No unchecked input to the MSM.
    typ=type(engine.aff[0])
    q=typ()
    decode=engine.lib.blst_p1_uncompress
    ingroup=engine.lib.blst_p1_affine_in_g1
    require(len(raw)==48 and decode(q,raw)==0 and ingroup(q),"compressed point")
    return q

def combine(items):
    # One native Pippenger on authenticated, precomputed opening points.
    if not items:
        return op.ZERO.compress()
    n=len(items)
    pts=[affine(raw) for raw,w in items]
    ptrs=(ct.c_void_p*n)(*(ct.addressof(p) for p in pts))
    buf=b''.join(w.to_bytes(32,'little') for raw,w in items)
    scalars=(ct.c_void_p*2)(ct.cast(ct.c_char_p(buf),ct.c_void_p).value,None)
    require(engine.size(n)<=engine.capacity,'scratch')
    acc=engine.projective()
    engine.msm(acc,ptrs,n,scalars,255,engine.scratch)
    return engine.encode(acc)

def one(vector,j):
    a=engine.projective()
    if len(vector)>1:
        start=257-j
        coeff=[0]*(start+len(vector))
        coeff[start:]=vector
        coeff[257]=0
        engine.add_msm(a,coeff)
    return engine.encode(a)

class Store:
    """Offsets are point indices. A prefix budget caches whole batches."""
    def __init__(self, vectors, name):
        tag=H(op.PARAM_ID+b''.join(pack(">HH",b,len(v))+b''.join(x.to_bytes(32,"big") for x in v)
                                  for b,v in vectors.items())).hex()
        self.path=OUT/('slots_'+name+'.bin')
        meta=OUT/('slots_'+name+'.json')
        if not meta.exists():
            start=ms()
            idx,by_batch=[],[]
            tmp=self.path.with_suffix('.tmp')
            with tmp.open('wb') as f:
                for b,v in vectors.items():
                    assert len(idx)==b
                    idx.append(f.tell()//48)
                    t=ms()
                    f.write(b''.join(one(v,i) for i in range(len(v))))
                    f.flush()
                    by_batch.append(ms()-t)
                idx.append(f.tell()//48)
                f.write(pack(">"+str(len(idx))+"I",*idx))
            tmp.replace(self.path)
            cost=ms()-start
            meta.write_text(dump(dict(tag=tag,ms=cost,batch_ms=by_batch,points=idx[-1],
                disk=self.path.stat().st_size,index=4*len(idx),sha=H(self.path.read_bytes()).hex(),
                peak_process=c.rss_peak(),srs=op.PARAM_ID.hex())),'utf8')
        self.info=json.loads(meta.read_text('utf8'))
        assert self.info["tag"]==tag and H(self.path.read_bytes()).hex()==self.info['sha']
        self.num=len(vectors)
        self.vectors=vectors

    def open(self,batches,claims,limit=None):
        limit=self.num if limit is None else limit
        stored,rest=[],engine.projective()
        coeff=[0]*513
        with self.path.open("rb") as f:
            f.seek(-self.info["index"],2)
            idx=unpack(">"+str(self.num+1)+"I",f.read())
            for b,terms in zip(batches,op.weights(claims)):
                v=self.vectors[b]
                for j,x,w in terms:
                    require(v[j]==x,'slot')
                    if b<limit:
                        f.seek((idx[b]+j)*48)
                        stored.append((f.read(48),w))
                    else:
                        for k,z in enumerate(v):
                            if k!=j:
                                coeff[257-j+k]+=w*z
        point=combine(stored)
        if any(coeff):
            engine.add_msm(rest,coeff)
            point=(op.decode(point)+op.decode(engine.encode(rest))).compress()
        return point

if __name__=="__main__":
    for case in sys.argv[1:]:
        print(case,flush=True)
        v=vec(layout(case)[0])
        store=Store(v,case)
        print(store.info['disk'],store.info['ms'],flush=True)
