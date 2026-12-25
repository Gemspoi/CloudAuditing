"""Honest functional and cost controls. Type-3 analogue of Fig.3, not a port of the proof.
No secret export. No production keys. Times deliberately isolate core operations.
"""
from fold import G1,G2,P,Z1,point,enc,f,msm,multiply,add,eq,check,timed,save
from fold import pairing,final_exponentiate,neg,FQ12
from py_ecc.bls.hash_to_curve import hash_to_G1
from secrets import randbelow
from hashlib import sha256
from math import comb

def unit(): return 1+randbelow(P-1)
def hg(m): return hash_to_G1(m,b'PILOT_BLS12381G1_XMD:SHA-256_SSWU_RO_',sha256)
def hs(m): return 1+int.from_bytes(sha256(m).digest(),'big')%(P-1)
def plus(gs):
    out=Z1
    for g in gs: out=add(out,g)
    return out
def shift(old,new):
    # One honest authorized handover. All participants in the same process.
    t=unit()
    part1=pow(t,-1,P)
    part2=t*pow(old,-1,P)%P
    receipt=part2*new%P
    return receipt*part1%P
def verify(G,B,PK):
    x=pairing(G2,G,final_exponentiate=False)
    return final_exponentiate(x*pairing(PK,neg(B),final_exponentiate=False))==FQ12.one()

def run():
    fid=b'demo'
    u=hg(b'public-u')
    S=16
    blocks=[unit() for _ in range(S)]
    labels=[hg(fid+enc(i+1)) for i in range(S)]
    bases=[add(g,multiply(u,x)) for g,x in zip(labels,blocks)]
    weights=[unit() for _ in range(S)]
    total=sum(x*w for x,w in zip(blocks,weights))%P
    r=unit()
    R=multiply(u,r)
    d=hs(fid+point(R))
    mu=(total-r*d)%P
    def right():
        return add(msm(labels,weights),add(multiply(u,mu),multiply(R,d)))
    B=right()
    check(eq(B,msm(bases,weights)))
    # One source and one authorized new user. Public key generation is abstracted.
    a,b=unit(),unit()
    transfer,t_ms,t_raw=timed(lambda:shift(a,b),31)
    tags=[multiply(x,a) for x in bases]
    gamma=msm(tags,weights)
    pubold,pubnew=multiply(G2,a),multiply(G2,b)
    check(verify(gamma,B,pubold))
    check(verify(multiply(gamma,transfer),B,pubnew))
    check(eq(multiply(gamma,transfer),multiply(B,b)))
    og,gen,raw=timed(lambda:msm(tags,weights))
    def old(): return verify(gamma,right(),pubold)
    def new(): return verify(multiply(gamma,transfer),right(),pubnew)
    rows=[['transfer_scalar',t_ms,t_raw],['gamma_only',gen,raw]]
    for name,func in [('verify_old',old),('verify_new',new)]:
        good,t,runs=timed(func)
        check(good)
        rows.append([name,t,runs])
    save('PPADT单次.csv','operation ms runs',rows)
    # Controlled direct comparison for mixed-origin data. Public-key versions are
    # all historical, i.e. the current holder has no new blocks in this fixed test.
    bench=[]
    for k in (1,2,4,8,16):
        signers=[unit() for _ in range(k)]+[b]
        tau=[shift(x,y) for x,y in zip(signers,signers[1:])]
        # Group conversion using pre-authorized transition records, no extra keys sent to cloud.
        def compose():
            t=1
            out=[]
            for w in reversed(tau):
                t=t*w%P
                out.append(t)
            return out[::-1]
        rhos=compose()
        tag=[multiply(v,signers[i%k]) for i,v in enumerate(bases)]
        def aggregate():
            return [msm(tag[j::k],weights[j::k]) for j in range(k)]
        gs,ag,ar=timed(aggregate)
        convert,cv,cr=timed(lambda:msm(gs,rhos),5)
        check(eq(convert,multiply(B,b)) and verify(convert,B,pubnew))
        full,cb,br=timed(lambda:verify(msm(gs,rhos),right(),pubnew))
        check(full)
        pre,pre_ms,pr=timed(lambda:[multiply(x,rhos[i%k]) for i,x in enumerate(tag)])
        check(eq(msm(pre,weights),convert))
        bench.append([S,k,32+48*(1+k),ag,cv,cb,pre_ms,ar,cr,br,pr])
        print('origins',k,flush=True)
    save('PPADT混合来源.csv','s k proof_B group_aggregate_ms tpa_convert_ms tpa_check_total_ms eager_equiv_ms aggregate_runs convert_runs check_runs eager_runs',bench)
    # Expected distinct groups on uniform block sampling, no performance extrapolation.
    n=16384
    out=[]
    for k in [1,2,4,8,16,32,64,128,256]:
        for s in [16,64,448]:
            g=k*(1-comb(n-n//k,s)/comb(n,s))
            out.append([n,k,s,round(g,6),round(80+48*g,3)])
    save('PPADT触及来源.csv','n equal_origins samples expected_origins expected_response_B',out)
if __name__=='__main__': run()
