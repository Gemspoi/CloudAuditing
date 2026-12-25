"""Private-auditor comparison on generated field data. Not production cryptography.
No real secrets, disclosure tests, or leakage instrumentation. Group reference built with
hash-to-curve. Only chronological state and acceptance checks are simulated.
"""
from pathlib import Path
import sys,csv,random
from statistics import median
from time import perf_counter_ns
from secrets import randbelow
from hashlib import sha256
OUT=Path(__file__).resolve().parent
sys.path.insert(0,str(OUT.parents[1]/'.build/crypto'))
from py_ecc.optimized_bls12_381 import add,multiply,eq,curve_order as P,Z1,G1
from py_ecc.bls.hash_to_curve import hash_to_G1
from py_ecc.bls.point_compression import compress_G1
D=8
U=[hash_to_G1(j.to_bytes(4,'big'),b'PILOT09_REF_BLS12381G1_XMD:SHA-256_SSWU_RO_',sha256) for j in range(D)]
rng=random.Random(9217)
def rand():return randbelow(P)
def vector(): return tuple(rand() for _ in range(D))
def dot(x,y):
    if len(x)!=len(y):raise ValueError('dimension')
    return sum(a*b for a,b in zip(x,y))%P
def point(g): return compress_G1(g).to_bytes(48,'big')
def msm(gs,xs):
    if len(gs)!=len(xs):raise ValueError('size')
    g=Z1
    for b,x in zip(gs,xs):
        g=add(g,multiply(b,x%P))
    return g
def com(row):return msm(U,row)
def response(rows,w):return tuple(dot(col,w) for col in zip(*rows))
def vcheck(C,w,y):return len(y)==D and eq(msm(C,w),com(y))
def timer(fn,n=3):
    runs=[]
    for i in range(n):
        start=perf_counter_ns()
        value=fn()
        runs.append((perf_counter_ns()-start)/1e6)
    return value,round(median(runs),6),'|'.join(f'{t:.6f}' for t in runs)
def save(name,head,rows):
    with (OUT/name).open('w',encoding='utf-8-sig',newline='') as fp:
        wr=csv.writer(fp)
        wr.writerow(head.split())
        wr.writerows(rows)
cases=[]
def check(name,value,want=True):
    assert bool(value)==want,name
    cases.append((name,int(bool(value)),int(want)))
def groups(epochs,exposed):
    result={}
    for i,a in enumerate(epochs):result.setdefault('public' if a in exposed else a,[]).append(i)
    return result
def prove(rows,w,plan):
    return {j:response([rows[i] for i in inds],[w[i] for i in inds]) for j,inds in plan.items()}
def verify(C,tags,w,plan,ys,keys):
    if set(ys)!=set(plan):return False
    for j,I in plan.items():
        v=[w[i] for i in I]
        if len(ys[j])!=D:return False
        if j=='public':
            if not vcheck([C[i] for i in I],v,ys[j]):return False
        elif dot(ys[j],keys[j])!=dot([tags[i] for i in I],v):return False
    return True
def data(n):return [tuple(rng.randrange(P) for _ in range(D)) for j in range(n)]
def auditbench(M,C):
    s=32
    rows=M[:s]; C=C[:s]
    w=[rand() for _ in range(s)]
    results=[]
    for k in (1,4,16):
        keys=[vector() for _ in range(k)]
        e=[i%k for i in range(s)]
        tags=[dot(x,keys[a]) for a,x in zip(e,rows)]
        for label,exp in [('private',set()),('one_expired',{0}),('half_expired',set(range((k+1)//2))),('all_reference',set(range(k)))]:
            plan=groups(e,exp)
            ys,ct,craw=timer(lambda:prove(rows,w,plan),21)
            valid,vt,vraw=timer(lambda:verify(C,tags,w,plan,ys,keys),3 if exp else 21)
            check(f'audit-{k}-{label}',valid)
            results.append([s,D,k,label,len(exp),len(plan),len(plan)*32*D,len(plan.get('public',[])),ct,vt,craw,vraw])
            if k==4:
                cut=ys.copy()
                a=next(iter(cut))
                x=cut.pop(a)
                check('missing-'+label,verify(C,tags,w,plan,cut,keys),False)
                cut[a]=((x[0]+1)%P,)+x[1:]
                check('altered-'+label,verify(C,tags,w,plan,cut,keys),False)
    save('混合审计.csv','s d k mode retired replies bytes ref_blocks cloud_ms verify_ms cloud_runs verify_runs',results)
def refresh(M,C):
    # Fresh weights are internal to auditor, after all proposed tags are fixed.
    # An untrusted server supplies the linear answer once. Real transport not timed.
    result=[]
    for b in (1,4,16,32):
        rows=M[:b]
        ref=C[:b]
        a=vector()
        t,tm,tr=timer(lambda:[dot(x,a) for x in rows],21)
        w=[rand() for _ in rows]
        y,ym,yr=timer(lambda:response(rows,w),21)
        def accept(t,y):
            return len(t)==b and vcheck(ref,w,y) and dot(w,t)==dot(a,y)
        ok,vm,vr=timer(lambda:accept(t,y))
        check('recover-'+str(b),ok)
        ok,dm,dr=timer(lambda:all(eq(com(x),c) for x,c in zip(rows,ref)))
        check('direct-point-'+str(b),ok)
        # Compare pre-stored, independently authenticated byte hashes too.
        def h(x):return sha256(b''.join(i.to_bytes(32,'big') for i in x)).digest()
        hashes=list(map(h,rows))
        ok,hm,hr=timer(lambda:all(h(x)==c for x,c in zip(rows,hashes)),21)
        check('hash-read-'+str(b),ok)
        if b==16:
            bad=[(t[0]+1)%P]+t[1:]
            check('wrong-projection',accept(bad,y),False)
            check('changed-response',accept(t,((y[0]+1)%P,)+y[1:]),False)
            check('missing-projection',accept(t[:-1],y),False)
        result.append([b,D,b*D*32,32*b,32*b,32*D,tm,ym,vm,dm,hm,tr,yr,vr,dr,hr])
        print('recover',b,flush=True)
    save('投影恢复.csv','b d owner_read_B proposal_B weights_B response_B project_ms respond_ms check_ms direct_points_ms hash_read_ms proj_runs reply_runs check_runs point_runs hash_runs',result)
def main():
    M=data(64)
    C=[com(x) for x in M]
    print('references ready',flush=True)
    auditbench(M,C)
    refresh(M,C)
    save('核心判例.csv','case actual expected',cases)
if __name__=='__main__':main()
