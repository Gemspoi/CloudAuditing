"""Synthetic authenticated writes, move, batch check and re-tag on a shared in-memory list.
The trusted state service receives all data, a deliberately expensive reference control.
No identity privacy, secure erasure, fault tolerance or end-to-end leakage claim.
"""
from ppadt import unit,hg,hs
from fold import add,multiply,eq,enc,point,P,G2,msm,timed,save,check,FQ12,final_exponentiate,neg
from switch import record,approved,digest,batch,pair,Ed25519PrivateKey
from dataclasses import dataclass
U=hg(b'life/u')
key=[unit() for _ in range(3)]
pub=[multiply(G2,x) for x in key]
auth=[Ed25519PrivateKey.generate() for _ in range(3)]
apk=[x.public_key() for x in auth]
@dataclass(frozen=True)
class Block:
    i:int
    rev:int
    a:int
    m:int
    tag:object
    entry:bytes
def lab(i,r): return hg(b'life/f/'+enc(i)+enc(r))
def make(i,r,a,m):
    base=add(lab(i,r),multiply(U,m))
    X=multiply(base,key[a])
    return Block(i,r,a,m,X,enc(i)+enc(r)+enc(a)+digest(point(X)))
def root(A):
    return digest(b'life/f/'+enc(len(A))+b''.join(b.entry for b in A))
def edit(A,op,pos,e,newid,m):
    # Every timed call operates on the same initial input, not a series of live writes.
    B=A.copy()
    b=B[pos]
    if op=='replace':
        B[pos]=make(b.i,b.rev+1,e,m)
    elif op=='insert':
        B.insert(pos,make(newid,0,e,m))
    elif op=='delete':
        del B[pos]
    elif op=='retag_all':
        B[pos]=make(b.i,b.rev+1,e,m)
        B=[make(z.i,z.rev,e,z.m) if j!=pos else z for j,z in enumerate(B)]
    else: raise ValueError(op)
    return B
def tx(A,B,e,v,op,i):
    R=root(A)
    msg=record(e,v,R,op.encode(),enc(i)+root(B))
    sig=auth[e].sign(msg)
    check(approved((e,v,R),apk[e],msg,sig))
    return msg,sig
def move(A,e,v):
    R=root(A)
    m=record(e,v,R,b'move',enc(e+1)+R)
    check(all(approved((e,v,R),apk[j],m,auth[j].sign(m)) for j in [e,e+1]))
    return e+1,v+1
def audit(A):
    # Trust registered positions, group membership, and issuer public keys.
    w=[unit() for _ in A]
    terms=[]
    for a in sorted(set(b.a for b in A)):
        jj=[i for i,b in enumerate(A) if b.a==a]
        ww=[w[i] for i in jj]
        r=unit()
        R=multiply(U,r)
        d=hs(b'life/'+enc(a)+point(R))
        mu=(sum(w[i]*A[i].m for i in jj)-r*d)%P
        left=msm([A[i].tag for i in jj],ww)
        right=add(msm([lab(A[i].i,A[i].rev) for i in jj],ww),
                  add(multiply(U,mu),multiply(R,d)))
        terms.append((left,right,pub[a]))
    rr=[unit() for _ in terms]
    D=pair(msm([g for g,b,p in terms],rr),G2)
    for (g,b,p),f in zip(terms,rr):
        D*=pair(neg(multiply(b,f)),p)
    return final_exponentiate(D)==FQ12.one(),len(terms)
def main():
    rows=[]
    for n in (8,32,128):
        A=[make(i,0,0,unit()) for i in range(n)]
        pos=n//2
        m=unit()
        for op in ('replace','insert','delete','retag_all'):
            def action():
                B=edit(A,op,pos,1,n,m)
                tx(A,B,1,1,op,pos)
                return B
            B,t,tr=timed(action,3)
            count=sum(b.a==1 for b in B)
            check(len(B)==n+(op=='insert')-(op=='delete'))
            check(count=={'replace':1,'insert':1,'delete':0,'retag_all':n}[op])
            check(len(set(b.i for b in B))==len(B))
            rows.append([n,op,count,n+len(B),t,tr])
        print(n,flush=True)
    save('动态标签.csv','n op tags entries_hashed total_ms runs',rows)
    A=[make(i,0,0,unit()) for i in range(8)]
    e,v=move(A,0,0)
    trace=[]
    def case(name,r):
        check(r)
        trace.append([name,len(A),e,v,len(set(b.a for b in A)),int(r)])
    case('A_to_B',e==1)
    for op,pos in [('replace',1),('insert',3),('delete',6)]:
        B=edit(A,op,pos,e,8,unit())
        m,s=tx(A,B,e,v,op,pos)
        A=B
        v+=1
        case('B_'+op,not approved((e,v,root(A)),apk[e],m,s))
    case('after_edits',audit(A)==(True,2))
    e,v=move(A,e,v)
    case('B_to_C',e==2 and not approved((e,v,root(A)),apk[e],m,s))
    B=edit(A,'replace',5,e,9,unit())
    tx(A,B,e,v,'replace',5)
    A=B
    v+=1
    case('three_sources',audit(A)==(True,3))
    ids=[j for j,b in enumerate(A) if b.a==1]
    B=A.copy()
    for j in ids:
        b=A[j]
        B[j]=make(b.i,b.rev,e,b.m)
    tx(A,B,e,v,'rebind_all_source',1)
    X=[A[j].tag for j in ids]
    Y=[B[j].tag for j in ids]
    case('R_check',batch(X,Y,[list(range(len(ids)))],[pub[1]],pub[e],[unit() for _ in ids]))
    case('content_and_order',[(b.i,b.rev,b.m) for b in A]==[(b.i,b.rev,b.m) for b in B])
    A=B
    v+=1
    case('two_sources_after',audit(A)==(True,2))
    save('动态贯通.csv','step n epoch sequence sources passed',trace)
if __name__=='__main__': main()
