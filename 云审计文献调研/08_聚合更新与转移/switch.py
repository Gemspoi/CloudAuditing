"""Private test vectors, no production secrets. No exposure simulation.
The public checker needs an authentic current record and registered keys.
Timed figures cover core checks and signing only; see note 05 for limitations.
"""
from ppadt import unit,hg
from fold import (enc,point,G1,G2,multiply,eq,msm,timed,save,check,add,
                  final_exponentiate,pairing,neg,FQ12)
from hashlib import sha256
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
def digest(b): return sha256(b).digest()
def record(e,v,root,kind,body):
    return b'test/asset-1/v1/'+enc(e)+enc(v)+root+kind+digest(body)
def approved(state,pub,msg,sig):
    e,v,root=state
    if not msg.startswith(b'test/asset-1/v1/'+enc(e)+enc(v)+root):
        return False
    try:
        pub.verify(sig,msg)
        return True
    except InvalidSignature:
        return False
def pair(P,Q): return pairing(Q,P,final_exponentiate=False)
def batch(X,Y,groups,PK,V,w):
    # All data, including all new tags, are fixed before weights are sampled.
    # Per-index grouping is prescribed by the authenticated old records.
    lhs=pair(msm(X,w),V)
    for i,inds in enumerate(groups):
        rhs=msm([Y[j] for j in inds],[w[j] for j in inds])
        lhs*=pair(neg(rhs),PK[i])
    return final_exponentiate(lhs)==FQ12.one()
def run():
    tests=[]
    def case(name,r,expected):
        check(r==expected)
        tests.append([name,int(expected),int(r)])
    rows=[]
    for h in (1,16,64,256):
        def generate():
            return [Ed25519PrivateKey.generate() for _ in range(h)]
        auth,tm,tr=timed(generate,5)
        pubs=[sk.public_key() for sk in auth]
        root=digest(b'initial')
        req=[record(j,0,root,b'replace',enc(j)) for j in range(h)]
        def sign_check():
            for j,m in enumerate(req):
                check(approved((j,0,root),pubs[j],m,auth[j].sign(m)))
        _,cm,cr=timed(sign_check,5)
        rows.append([h,32*h,64*h,tm,cm,tr,cr])
    save('公开授权.csv','epochs public_B signature_B keygen_ms sign_verify_ms keygen_runs auth_runs',rows)
    # Prototype keeps all test keys for independent checks. No protection or erasure.
    v=7
    e=9
    n=16
    YK=unit()
    YP=multiply(G2,YK)
    u=hg(b'TEST:U')
    msgs=[unit() for _ in range(n)]
    base=[add(hg(b'asset-1/'+enc(j)+enc(2)),multiply(u,m)) for j,m in enumerate(msgs)]
    # New holder locally has these data. No old-to-new scalar is distributed.
    Y,cm,cr=timed(lambda:[multiply(z,YK) for z in base])
    rows=[]
    for k in (1,2,4,8,16):
        keys=[unit() for _ in range(k)]
        PK=[multiply(G2,t) for t in keys]
        X=[multiply(z,keys[j%k]) for j,z in enumerate(base)]
        groups=[list(range(i,n,k)) for i in range(k)]
        # Fixed file order, revision=2 for this batch. Public keys pre-registered.
        oldentries=[enc(j)+enc(2)+enc(j%k)+digest(point(x)) for j,x in enumerate(X)]
        root=digest(b'old/'+b''.join(oldentries))
        state=(e,v,root)
        def plan(A):
            return record(e,v,root,b'bind',enc(e)+b''.join(enc(j)+enc(2)+digest(point(y)) for j,y in enumerate(A)))
        m=plan(Y)
        sig=auth[e].sign(m)
        def protocol(A,B,state0,approval):
            if len(A)!=n or len(B)!=n: return False
            if any(digest(point(x))!=p[-32:] for x,p in zip(A,oldentries)): return False
            if not approved(state0,pubs[e],plan(B),approval): return False
            return batch(A,B,groups,PK,YP,[unit() for _ in A])
        case('accept_'+str(k),protocol(X,Y,state,sig),True)
        if k==2:
            case('old_epoch',protocol(X,Y,(e+1,v,root),sig),False)
            case('changed_version',protocol(X,Y,(e,v+1,root),sig),False)
            case('changed_root',protocol(X,Y,(e,v,digest(b'next')),sig),False)
            case('wrong_authority',protocol(X,Y,state,auth[e-1].sign(m)),False)
            case('missing_entry',protocol(X,Y[:-1],state,sig),False)
            XX=[X[1],X[0]]+X[2:]
            case('old_order',protocol(XX,Y,state,sig),False)
            YY=[add(Y[0],G1)]+Y[1:]
            case('changed_after_approval',protocol(X,YY,state,sig),False)
            case('authorized_but_different',protocol(X,YY,state,auth[e].sign(plan(YY))),False)
        ok,bt,br=timed(lambda:batch(X,Y,groups,PK,YP,[unit() for _ in X]))
        check(ok)
        if k==1:
            ok,ind,ir=timed(lambda:all(final_exponentiate(pair(x,YP)*pair(neg(y),PK[0]))==
                                          FQ12.one() for x,y in zip(X,Y)))
            check(ok)
        rows.append([n,k,k+1,cm,bt,ind if k==1 else '',cr,br,ir if k==1 else ''])
        print('batch',k,bt,flush=True)
    save('局部换签.csv','B source_keys miller_terms new_tags_ms batch_ms individual_ms new_runs batch_runs individual_runs',rows)
    save('换签判例.csv','case expected result',tests)
if __name__=='__main__': run()
