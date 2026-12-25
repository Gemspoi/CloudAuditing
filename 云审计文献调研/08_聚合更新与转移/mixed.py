"""A common-source control for the three proposed games. Synthetic data only.
Public per-source pairing batch vs trusted normalisation. Not a PKG implementation.
"""
from ppadt import unit,hg,hs,verify,shift
from fold import G1,G2,msm,add,multiply,enc,point,neg,check,timed,save,P,FQ12,final_exponentiate
from switch import pair
def run():
    n=16
    u=hg(b'TEST:mixed:u')
    H=[hg(b'test-fid/'+enc(j)+enc(2)) for j in range(n)]
    m=[unit() for _ in H]
    co=[unit() for _ in H]
    base=[add(x,multiply(u,v)) for x,v in zip(H,m)]
    target=unit()
    V=multiply(G2,target)
    rows=[]
    tests=[]
    def case(name,r,expected):
        check(r==expected)
        tests.append([name,int(expected),int(r)])
    for k in (1,2,4,8,16):
        keys=[unit() for _ in range(k)]
        pubs=[multiply(G2,key) for key in keys]
        rho=[shift(key,target) for key in keys]
        # Independent masked response for each source and fixed canonical order.
        pairs=[]
        for i in range(k):
            ids=list(range(i,n,k))
            labels=[multiply(base[j],keys[i]) for j in ids]
            w=[co[j] for j in ids]
            gamma=msm(labels,w)
            mask=unit()
            R=multiply(u,mask)
            d=hs(b'test-fid/'+enc(i)+point(R))
            mu=(sum(co[j]*m[j] for j in ids)-mask*d)%P
            A=add(msm([H[j] for j in ids],w),add(multiply(u,mu),multiply(R,d)))
            pairs.append((gamma,A))
        # Core only, excluding common reconstruction of right-hand bases and parsing.
        def core(vector,mode):
            if len(vector)!=k: return False
            gs,As=zip(*vector)
            if mode=='individual':
                return all(verify(g,b,pk) for g,b,pk in zip(gs,As,pubs))
            w=[unit() for _ in range(k)] if k>1 else [1]
            if mode=='public':
                lhs=pair(msm(gs,w),G2)
                for b,pk,r in zip(As,pubs,w):
                    lhs*=pair(neg(multiply(b,r)),pk)
                return final_exponentiate(lhs)==FQ12.one()
            if mode=='trusted':
                G=msm(gs,[x*y%P for x,y in zip(rho,w)])
                return verify(G,msm(As,w),V)
            raise ValueError(mode)
        for mode in ('individual','public','trusted'):
            ok,t,tr=timed(lambda:core(pairs,mode))
            case('valid_'+mode+'_'+str(k),ok,True)
            if mode!='individual' and k==4:
                case('missing_'+mode,core(pairs[:-1],mode),False)
                changed=[(add(pairs[0][0],G1),pairs[0][1])]+pairs[1:]
                case('inconsistent_'+mode,core(changed,mode),False)
            terms={'individual':2*k,'public':k+1,'trusted':2}[mode]
            rows.append([n,k,mode,128*k,terms,k if mode=='individual' else 1,t,tr])
        print(k,flush=True)
    save('分来源批验.csv','s k mode payload_B miller_terms final_exp core_ms runs',rows)
    save('分来源判例.csv','case expected result',tests)
if __name__=='__main__': run()
