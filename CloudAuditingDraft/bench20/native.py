"""Round 20 adapters. Public fixtures only. No changes to archived modules on disk."""
from pathlib import Path
import os, sys, ctypes as ct, json, random
from functools import lru_cache
from collections import Counter
from time import perf_counter_ns as tick
HERE=Path(__file__).resolve().parent
REPO=HERE.parents[1]
STUDY=REPO/'云审计文献调研'
CACHE=REPO/'.build'/'bench20'
CACHE.mkdir(parents=True,exist_ok=True)
RAW=Path(os.environ.get('BENCH20_OUT',HERE/'raw'))
RAW.mkdir(parents=True,exist_ok=True)
os.environ.setdefault('BLST15',str(CACHE/'blst.dll'))
sys.path.insert(0,str(next(STUDY.glob('18_*'))/'src'))
import base as b, protocol as p, oracle, content, audit
from pyblst import BlstP1Element as G1, BlstP2Element as G2, miller_loop, final_verify
b.OUT=CACHE
E=b.engine
P=b.ORDER
H=b.H
V,S=ct.c_void_p,ct.c_size_t
def bind(name,result,*args):
    f=getattr(E.lib,'blst_'+name)
    f.restype,f.argtypes=result,args
    return f

class Multi:
    """Use validated pyblst points. Convert to native affine points without rechecking subgroups."""
    def __init__(self,n,T):
        self.T=T
        k='p'+str(n)
        self.A=ct.c_uint64*(12*n)
        self.J=ct.c_uint64*(18*n)
        self.out=ct.c_ubyte*(48*n)
        self.decode=bind(k+'_uncompress',ct.c_int,V,V)
        self.pack=bind(k+'_compress',None,V,V)
        self.mult=bind(k+'s_mult_pippenger',None,V,V,S,V,S,V)
        self.size=bind(k+'s_mult_pippenger_scratch_sizeof',S,S)
        self.space=(ct.c_uint64*((max(self.size(i) for i in range(1,513))+7)//8))()
    def convert(self,pt):
        a=self.A()
        if self.decode(a,pt.compress()): raise ValueError('point conversion')
        return a
    def affine(self,points):
        return tuple(self.convert(pt) for pt in points)
    def run(self,pts,w):
        n=len(pts)
        assert n==len(w) and 0<n<=512 and self.size(n)<=ct.sizeof(self.space)
        ptr=(V*n)(*(ct.addressof(x) for x in pts))
        data=b''.join((x%P).to_bytes(32,'little') for x in w)
        scalars=(V*2)(ct.cast(ct.c_char_p(data),V).value,None)
        j=self.J()
        self.mult(j,ptr,n,scalars,255,self.space)
        raw=self.out()
        self.pack(raw,j)
        return self.T.uncompress(bytes(raw))
    def __call__(self,pts,w):
        return self.run(self.affine(pts),w)
M1=Multi(1,G1)
M2=Multi(2,G2)
BASIS=M1.affine(content.BASIS)
def msm(pts,w):
    return M1.run(BASIS,w) if pts is content.BASIS else M1(pts,w)
op=b.op
R2={i:M2.convert(op.R[i]) for i in range(1,257)}
def verify_pp(claims,pi):
    prod=None
    dot=0
    for (raw,_),terms in zip(claims,op.weights(claims),strict=True):
        dot+=sum(c*x for i,x,c in terms)
        q=M2.run([R2[256-i] for i,x,c in terms],[c for i,x,c in terms])
        a=miller_loop(op.decode(raw),q)
        prod=a if prod is None else prod*a
    rhs=miller_loop(op.decode(pi),op.H)*miller_loop(op.L[1].scalar_mul(dot%P),op.R[256])
    if prod is None or not final_verify(prod,rhs): raise ValueError('opening')
def ppcommit(v):
    assert 0<len(v)<=256
    acc=E.projective()
    E.add_msm(acc,[0]+list(v))
    return op.decode(E.encode(acc))
plain_msm,plain_check,plain_commit=content.msm,op.check,op.commit
content.msm=audit.msm=msm
op.commit,op.check=ppcommit,verify_pp
@lru_cache(None)
def cache():
    old=next(STUDY.glob('19_*'))/'local'/'points.bin'
    path=old if old.exists() else CACHE/'points.bin'
    if not path.exists():
        path.write_bytes(b''.join(content.commit(content.block(i)) for i in range(16384)))
    data=path.read_bytes()
    assert len(data)==16384*48
    pts=[data[i:i+48] for i in range(0,len(data),48)]
    for i in (0,1,8192,16383):assert pts[i]==content.commit(content.block(i))
    return pts
def source(f,i,r):
    assert f==b.FILE
    return content.block(i,r)
def leaf(i,r,j):
    x=cache()[i] if not r and i<16384 else content.commit(content.block(i,r))
    return b.rt.leaf(i,r,j,x)
b.leaf,b.source,p.source=leaf,source,source

def layout(n):
    """Initially interleave full batches by id, then replace n/32 random ranks by fresh singletons."""
    width=n//256
    live=[leaf(i,0,i%width) for i in range(n)]
    hist={j:live[j::width] for j in range(width)}
    tree=b.c.make(live)
    rng=random.Random(41172)
    for j in range(n//32):
        d,k=rng.randrange(n),rng.randrange(n)
        e=leaf(n+j,0,width+j)
        hist[width+j]=[e]
        live.pop(d)
        live.insert(k,e)
        tree=b.rt.change(b.rt.change(tree,d,'delete'),k,'insert',e)
    return hist,live,tree

def world(case,modes,store=False):
    data=layout(case) if type(case)==int else b.layout(case)
    bodies={b.data(x)[:2]:content.block(*b.data(x)[:2]) for x in data[1]}
    p.source=lambda f,i,r:bodies[i,r] if f==b.FILE else None
    worlds={}
    for mode in modes:
        w=p.Archive(str(case),mode,layout_data=data)
        if type(case)==int:
            w.version=case//32
            w.publish()
            w.reset()
        w.changed()
        if store and mode=='pp':
            w.store=b.Store(w.vectors,'n'+str(case))
        worlds[mode]=w
    return worlds

def emit(path,rows):
    with (RAW/path).open('a',encoding='utf8',newline='\n') as fp:
        for r in rows: fp.write(b.dump(r)+'\n')
def check():
    for n,T,M,points in [(1,G1,M1,content.BASIS),(2,G2,M2,list(op.R[1:]))]:
        for k in (1,5,51):
            w=[12+j**4 for j in range(k)]
            assert sum((pt.scalar_mul(x) for pt,x in zip(points,w)),T())==M(points[:k],w)
    assert ppcommit([1,0,9])==plain_commit([1,0,9])
    assert content.commit(content.block(11))==plain_msm(content.BASIS,content.encode(content.block(11))).compress()
    print('native G1/G2 equivalence and cache OK',H(b''.join(cache())).hex(),flush=True)
if __name__=='__main__':
    check()
    for n in (16384,8192,4096):
        print('preparing',n,flush=True)
        w=world(n,['pp'],True)['pp']
        print(n,w.store.info['ms'],w.store.info['disk'],flush=True)
