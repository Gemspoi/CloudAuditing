"""Strong controls and a single-state end-to-end functional example for the three pilots."""
from fold import (PC,msm,multiply,G1,G2,FQ12,neg,add,eq,final_exponentiate,pairing,
                  check,layout,val,combine,same,eq_open,point,draw,P,f,enc,save,timed)
from refresh import tag,wire
from secrets import randbelow
from hashlib import sha256
from hmac import compare_digest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

def powers(r,n): return [pow(r,j,P) for j in range(n)]
def geometric():
    pc=PC(8)
    rows=[]
    for k in (1,4,16):
        A=[draw(8) for _ in range(k)]
        C=[pc.commit(a) for a in A]
        z=f()
        Y=[val(a,z) for a in A]
        u=f()
        # One new public field element, after Y. No extra challenge for k=1.
        def answer():
            ys=[val(a,z) for a in A]
            _,w=pc.open(combine(A,powers(u,k)),z)
            return ys,w
        (ys,W),p,pr=timed(answer)
        check(ys==Y)
        ok,v,vr=timed(lambda:pc.verify_fold(C,z,ys,powers(u,k),W))
        check(ok)
        rows.append([k,32*k+48,32*int(k>1),p,v,pr,vr])
    save('单系数.csv','t response_B extra_challenge_B prove_ms verify_ms prove_runs verify_runs',rows)
def same_setup():
    # A common SRS with one extra G2 power. Only the direction 8+8 -> 16.
    t=randbelow(P-1)+1
    p=PC(16)
    p.g=[multiply(G1,pow(t,i,P)) for i in range(16)]
    p.h=multiply(G2,t)
    h8=multiply(G2,pow(t,8,P))
    del t
    rows=[]
    for n in (32,128,512):
        a=[x>>7 for x in draw(n)]
        _,C=layout(a,8,p)
        (_,D),build,br=timed(lambda:layout(a,16,p))
        rho=[f() for _ in D]
        def verify(D):
            if len(D)*2!=len(C): return False
            L=msm([add(d,neg(c)) for d,c in zip(D,C[::2])],rho)
            R=msm(C[1::2],rho)
            a=pairing(G2,L,final_exponentiate=False)
            b=pairing(h8,neg(R),final_exponentiate=False)
            return final_exponentiate(a*b)==FQ12.one()
        ok,v,vr=timed(lambda:verify(D))
        check(ok)
        if n==32:
            check(not verify([add(D[0],G1)]+D[1:]))
            check(not verify(D[:-1]))
        rows.append([n,n*31,len(D)*48,0,build,v,br,vr])
    save('同参合段.csv','n readback_B new_C_B additional_proof_B rebuild_ms check_ms rebuild_runs check_runs',rows)
def root(groups):
    return sha256(wire(*(point(c) for c in groups))).digest()
def flow():
    # Single window, known position for local update. Trusted directory and current state.
    p,q=PC(8),PC(16)
    a=draw(32)
    A,C=layout(a,8,p)
    old=list(C)
    ver=1
    epoch=1
    i=14
    value=f()
    C1=list(C)
    C1[i//8]=add(C[i//8],multiply(p.g[i%8],(value-a[i])%P))
    key=(f(),f(),f())
    payload=wire(b'U',b'file',b'A',enc(epoch),enc(ver),root(C),root(C1),enc(i),enc(value),enc(1))
    auth=tag(key,payload)
    check(compare_digest(auth,tag(key,payload)))
    key=None
    C=C1
    a[i]=value
    ver+=1
    A,C_ref=layout(a,8,p)
    check(root(C)==root(C_ref))
    def produce(pc,V):
        z=f()
        ys=[val(a,z) for a in V]
        r=powers(f(),len(V))
        _,w=pc.open(combine(V,r),z)
        return z,ys,r,w
    tr=produce(p,A)
    tests=[('updated stage accepts',p.verify_fold(C,*tr),True),
           ('prior directory rejected',p.verify_fold(old,*tr),False)]
    B,D=layout(a,16,q)
    sa,sb=[Ed25519PrivateKey.generate() for _ in range(2)]
    def ticket(e,v,d):
        return wire(b'X',b'file',b'A',b'B',enc(e),enc(e+1),enc(v),root(C),root(d),
                    b'key8',b'key16',enc(32),enc(777))
    msg=ticket(epoch,ver,D)
    sigs=(sa.sign(msg),sb.sign(msg))
    z=f()
    cert=(eq_open(p,A,z),eq_open(q,B,z))
    def accept(msg,sigs,active,D):
        if active!=(1,2,root(C)) or msg!=ticket(1,2,D): return False
        try:
            sa.public_key().verify(sigs[0],msg)
            sb.public_key().verify(sigs[1],msg)
        except InvalidSignature: return False
        return same(p,A,C,q,B,D,z,cert)
    before=(epoch,ver,root(C))
    tests.extend([('cutover approved',accept(msg,sigs,before,D),True),
                  ('changed state',accept(msg,sigs,(1,3,root(C)),D),False),
                  ('target absent',accept(msg,(sigs[0],b''),before,D),False),
                  ('new root mismatch',accept(msg,sigs,before,D[::-1]),False)])
    check(accept(msg,sigs,before,D))
    active=(epoch+1,ver,root(D))
    tests.append(('consumed transaction',accept(msg,sigs,active,D),False))
    tests.append(('new audit',q.verify_fold(D,*produce(q,B)),True))
    save('贯通判例.csv','case actual expected',tests)
    check(all(x==y for _,x,y in tests))
if __name__=='__main__':
    geometric()
    flow()
    same_setup()
    print("controls completed")
