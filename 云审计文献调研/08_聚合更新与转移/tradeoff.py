"""What-if cost model for whole-source consolidation. All costs in abstract units."""
from schedule import hist,hit,save
from itertools import product
def choose(n,s,a,B,Q,c,g,fixed):
    # entry for each feasible capacity: value after variable costs and choices
    dp=[(0.,()) for _ in range(B+1)]
    for j,m in enumerate(a):
        v=Q*hit(n,m,s)-c*m-g
        if v<=0: continue
        for b in range(B,m-1,-1):
            val,sel=dp[b-m]
            if val+v>dp[b][0]:
                dp[b]=(val+v,sel+(j,))
    score,ids=dp[B]
    return (score-fixed,ids) if score>fixed else (0.,())
def validate():
    t=0
    for a in ((1,1,3,7),(2,5,6),(1,3,6,9,10)):
        n=sum(a)+1
        for B,Q,c in product(range(n),[1,8,64],[1,3]):
            val,ids=choose(n,3,a,B,Q,c,2,4)
            assert sum(a[j] for j in ids)<=B
            best=max([0]+[sum(Q*hit(n,m,3)-c*m-2 for m,z in zip(a,mask) if z)-4
                         for mask in product([0,1],repeat=len(a)) if sum(m*z for m,z in zip(a,mask))<=B])
            assert abs(best-val)<1e-8
            t+=1
    return t
def main():
    print('checks',validate())
    rows=[]
    for typ,hot in [('uniform',16384),('hot',1638)]:
        n,s,h,B=16384,452,64,1638
        a,_=hist(n,h,0.01,hot,91327)
        for c,g,F in [(1,0,0),(3,7,30),(10,7,30)]:
            for Q in (16,64,128,256,512,1024,2048):
                net,ids=choose(n,s,a,B,Q,c,g,F)
                amount=sum(a[j] for j in ids)
                saving=sum(hit(n,a[j],s) for j in ids)
                rows.append([typ,B,c,g,F,Q,amount,len(ids),round(saving,4),round(net,4),'|'.join(str(a[j]) for j in ids)])
    save('整组换签取舍.csv','history B per_block per_source once Q used groups E_saved_old net_units migrated_sizes',rows)
if __name__=='__main__': main()
