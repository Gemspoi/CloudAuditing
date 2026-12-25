"""KZG group-operation pilot on synthetic field elements, research use only.
One-time local setup, not a secure ceremony. No production wire decoder.
Requires py-ecc==8.0.0. Timing excludes setup, inputs, and decoding.
"""
import csv, sys, random
from pathlib import Path
from statistics import median
from time import perf_counter
OUT=Path(__file__).resolve().parent
if (OUT.parents[1]/'.build/crypto/py_ecc').is_dir():
    sys.path.insert(0,str(OUT.parents[1]/'.build/crypto'))
from py_ecc.optimized_bls12_381 import (G1,G2,Z1,add,neg,multiply,eq,curve_order as P,
                                        pairing,final_exponentiate,FQ12)
from py_ecc.bls.point_compression import compress_G1
from secrets import randbelow
R=3
rng=random.Random(7082026)
def f(): return randbelow(P)
def draw(n): return [rng.randrange(P) for _ in range(n)]
def enc(x): return x.to_bytes(32,'big')
def point(g): return compress_G1(g).to_bytes(48,'big')
def check(ok):
    if not ok: raise ValueError("failed test")
def save(name,header,rows):
    with (OUT/name).open('w',encoding='utf-8-sig',newline='') as o:
        w=csv.writer(o)
        w.writerow(header.split())
        w.writerows(rows)
def timed(fun,r=R):
    arr=[]
    for _ in range(r):
        t=perf_counter()
        out=fun()
        arr.append(round(1000*(perf_counter()-t),4))
    return out,median(arr),';'.join(map(str,arr))
def msm(gs,xs):
    assert len(gs)==len(xs)
    v=Z1
    for g,x in zip(gs,xs):
        v=add(v,multiply(g,x%P))
    return v
def val(a,z):
    y=0
    for v in a[::-1]: y=(y*z+v)%P
    return y
def combine(A,r):
    assert len(A)==len(r)>0 and all(len(a)==len(A[0]) for a in A)
    return [sum(x*w for x,w in zip(col,r))%P for col in zip(*A)]
def dot(y,r):
    assert len(y)==len(r)
    return sum(a*b for a,b in zip(y,r))%P
class PC:
    def __init__(self,b):
        t=1+randbelow(P-1)
        self.g=[multiply(G1,pow(t,i,P)) for i in range(b)]
        self.h=multiply(G2,t)
        self.b=b
    def commit(self,a):
        assert len(a)<=self.b
        return msm(self.g[:len(a)],a)
    def open(self,a,z):
        assert 0<len(a)<=self.b
        v=a[-1]
        quotient=[]
        for c in a[-2::-1]:
            quotient.append(v)
            v=(v*z+c)%P
        return v,self.commit(quotient[::-1])
    def verify(self,C,z,y,W):
        if not 0<=y<P: return False
        L=add(add(C,neg(multiply(G1,y))),multiply(W,z))
        x=pairing(G2,L,final_exponentiate=False)
        y=pairing(self.h,neg(W),final_exponentiate=False)
        return final_exponentiate(x*y)==FQ12.one()
    def verify_fold(self,C,z,Y,r,W):
        if not len(C)==len(Y)==len(r)>0 or any(not 0<=v<P for v in Y): return False
        return self.verify(msm(C,r),z,dot(Y,r),W)

def exp1():
    pc=PC(8)
    z=f()
    a=draw(8)
    check(pc.verify(pc.commit(a),z,*pc.open(a,z)))
    rows=[]
    tests=[]
    for k in [1,4,16]:
        A=[draw(8) for _ in range(k)]
        C=[pc.commit(a) for a in A]
        z=f()
        Y=[val(a,z) for a in A]
        r=[f() for _ in A]   # after Y, fixed for timing repetitions
        sep,p1,p1r=timed(lambda:[pc.open(a,z) for a in A])
        check([y for y,w in sep]==Y)
        def folded():
            values=[val(a,z) for a in A]
            y,w=pc.open(combine(A,r),z)
            return values,y,w
        (values,y,W),p2,p2r=timed(folded)
        check(y==dot(Y,r) and values==Y)
        W0=[w for _,w in sep]
        check(eq(W,msm(W0,r)))
        def full():
            return all(pc.verify(c,z,y,w) for c,(y,w) in zip(C,sep))
        def one():
            return pc.verify_fold(C,z,Y,r,msm(W0,r))
        def two():
            return pc.verify_fold(C,z,Y,r,W)
        for key,fn,proof,prover,raw in [('separate',full,W0,p1,p1r),('batch',one,W0,p1,p1r),('fold',two,[W],p2,p2r)]:
            ok,v,vr=timed(fn)
            check(ok)
            resp=b''.join(map(enc,Y))+b''.join(map(point,proof))
            extra=(32*k if key=='fold' else 0)
            rows.append([k,key,2*k if key=='separate' else 2,len(resp),extra,len(resp)+extra,prover,v,raw,vr])
        if k==4:
            tests.extend([('I correct',two(),True),
                          ('I missing y',pc.verify_fold(C,z,Y[:-1],r,W),False),
                          ('I wrong y',pc.verify_fold(C,z,[(Y[0]+1)%P]+Y[1:],r,W),False),
                          ('I mismatched order',pc.verify_fold(C[::-1],z,Y,r,W),False)])
        print('I',k,flush=True)
    save('聚合.csv','t mode miller_terms response_B extra_challenge_B subtotal_B prove_ms verify_ms prove_runs verify_runs',rows)
    return tests

def layout(a,b,pc):
    assert len(a)%b==0
    A=[a[i:i+b] for i in range(0,len(a),b)]
    return A,[pc.commit(v) for v in A]
def eq_open(pc,A,z):
    w=[pow(z,i*pc.b,P) for i in range(len(A))]
    return pc.open(combine(A,w),z)
def eq_verify(pc,C,z,y,W):
    w=[pow(z,i*pc.b,P) for i in range(len(C))]
    return pc.verify(msm(C,w),z,y,W)
def same(pc,A,C,p2,B,D,z,proof):
    (y,w),(v,u)=proof
    if not len(C)*pc.b==len(D)*p2.b>0 or y!=v: return False
    return eq_verify(pc,C,z,y,w) and eq_verify(p2,D,z,y,u)
def exp3():
    rows=[]
    tests=[]
    pc,p2=PC(8),PC(16)
    for n in [32,128,512]:
        # 31-byte, injectively represented data words. Fixed full segments.
        a=[rng.getrandbits(248) for _ in range(n)]
        A,C=layout(a,8,pc)
        (B,D),gen,rg=timed(lambda:layout(a,16,p2))
        z=f()
        pr,prove,rp=timed(lambda:(eq_open(pc,A,z),eq_open(p2,B,z)))
        check(val(a,z)==pr[0][0]==pr[1][0])
        ok,verify,rv=timed(lambda:same(pc,A,C,p2,B,D,z,pr))
        check(ok)
        # Separate one-point audit of every polynomial is a correctness control.
        def independent():
            return [pc.open(b,z) for b in A],[p2.open(b,z) for b in B]
        base,p_base,prb=timed(independent)
        def check_all():
            def evaluate(p,L,w):
                if not all(p.verify(c,z,y,pi) for c,(y,pi) in zip(L,w)): raise ValueError
                return sum(y*pow(z,i*p.b,P) for i,(y,_) in enumerate(w))%P
            return evaluate(pc,C,base[0])==evaluate(p2,D,base[1])
        if n<=128:
            ok,v_base,vrb=timed(check_all)
            check(ok)
        else: v_base=vrb='NA'
        sz=len(enc(pr[0][0])+point(pr[0][1])+point(pr[1][1]))
        k=len(C)+len(D)
        rows.append([n,n*31,len(C),len(D),len(D)*48,sz,80*k,4,2*k,gen,prove,verify,p_base,v_base,rg,rp,rv,prb,vrb])
        if n==32:
            tests.append(('III same words new width',ok,True))
            a2=a[:]
            a2[8]+=1
            B2,D2=layout(a2,16,p2)
            pr2=(pr[0],eq_open(p2,B2,z))
            tests.extend([('III changed data',same(pc,A,C,p2,B2,D2,z,pr2),False),
                          ('III incomplete',same(pc,A,C,p2,B,D[:-1],z,pr),False),
                          ('III wrong order',same(pc,A,C,p2,B,D[::-1],z,pr),False),
                          ('III different challenge',same(pc,A,C,p2,B,D,(z+1)%P,pr),False)])
        print('III',n,flush=True)
    save('换段.csv','words data_B old_t new_t new_C_B joint_B separate_B miller_joint miller_separate new_commit_ms joint_prove_ms joint_check_ms sep_prove_ms sep_check_ms commit_runs joint_prove_runs joint_check_runs sep_prove_runs sep_check_runs',rows)
    return tests
if __name__=='__main__':
    tests=exp1()+exp3()
    save('承诺判例.csv','case actual expected',tests)
    check(all(x==y for _,x,y in tests))
