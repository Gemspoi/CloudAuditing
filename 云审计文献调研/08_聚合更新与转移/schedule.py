"""Source-aware controls for a frozen audit window. No keys, no protocol timing.
All Monte Carlo numbers use synthetic histories, not external service traces.
"""
from functools import lru_cache
from math import comb, ceil
from random import Random
from itertools import product, combinations
from collections import Counter
import csv
from pathlib import Path
out=Path(__file__).resolve().parent
def save(name,head,rows):
    with (out/name).open("w",encoding="utf-8-sig",newline="") as fp:
        w=csv.writer(fp)
        w.writerow(head.split())
        w.writerows(rows)

def miss(n,d,s):
    return comb(n-d,s)/comb(n,s)
@lru_cache(None)
def hit(n,m,s):
    return 1-miss(n,m,s)
def cost(n,a,s):
    return sum(hit(n,m,s) for m in a)
def clear(a,b,reverse=False):
    rem=[]
    for x in sorted(a, reverse=reverse):
        t=min(b,x)
        b-=t
        if x>t: rem.append(x-t)
    return rem
def cap_min(K,r):
    # To hit the union of every r origins with prob >=.99, there
    # cannot be a deterministic cap on touched origins smaller than this.
    return next(i for i in range(K+1) if 100*comb(K-i,r)<=comb(K,r))
def check():
    tests=0
    for a in product(range(1,5),repeat=3):
        n=sum(a)+1
        for s in range(1,n+1):
            opts=[(sum(a)-sum(b),cost(n,b,s)) for b in product(*(range(v+1) for v in a))]
            for B in range(sum(a)+1):
                best=min(c for j,c in opts if j==B)
                assert abs(cost(n,clear(a,B),s)-best)<1e-10
                tests+=1
    # Counting identity used for the cap lower bound.
    for K in range(2,9):
        for r in range(1,K+1):
            for j in range(K+1):
                assert sum(not set(range(j)).intersection(S)
                           for S in combinations(range(K),r))==comb(K-j,r)
    return tests
def hist(n,h,frac,hot,seed):
    # h transfers, initial full writer followed by h new signing keys.
    rng=Random(seed)
    v=[0]*n
    for t in range(1,h+1):
        for i in rng.sample(range(hot),round(n*frac)):
            v[i]=t
    count=Counter(v)
    cur=count.pop(h,0)
    return sorted(count.values()),cur
def main():
    n=16384
    d=ceil(n/100)
    s=next(j for j in range(n+1) if 100*comb(n-d,j)<=comb(n,j))
    print("checks",check(),"n,d,s",n,d,s,"miss",miss(n,d,s),"s-1",miss(n,d,s-1))
    rows=[]
    for K in [4,8,16,32,64,128,256,512,1024]:
        b=n//K
        r=ceil(d/b)
        cap=cap_min(K,r)
        ek=K*hit(n,b,s)
        rows.append([n,d,s,K,b,r,cap,round(ek,4),round(comb(K-cap+1,r)/comb(K,r),7)])
    save("来源覆盖下界.csv","n d s sources equal_size r cap_min uniform_E_k lower_miss_at_cap_minus_1",rows)
    rows=[]
    for name,h,w,hot in [('none',64,0,n),('sparse',16,0.001,n),('sparse',64,0.001,n),
                         ('uniform',16,0.01,n),('uniform',64,0.01,n),('uniform',64,0.10,n),
                         ('hot',64,0.01,n//10),('hot',64,0.10,n//10),('uniform',256,0.01,n)]:
        a,cur=hist(n,h,w,hot,91327)
        idx=cost(n,a,s)
        for B in [0,n//100,n//10,n//4]:
            B=min(B,sum(a))
            small=clear(a,B)
            large=clear(a,B,True)
            ksmall=cost(n,small,s)
            # Shuffle the same archived entries, then take the first B.
            v=[i for i,c in enumerate(a) for _ in range(c)]
            rng=Random(1701)
            rand=0
            for _ in range(25):
                rng.shuffle(v)
                rand+=cost(n,Counter(v[B:]).values(),s)/25
            gain=idx-ksmall
            rows.append([name,h,round(n*w),hot,len(a),cur,B,len(small),round(idx+hit(n,cur,s),4),
                         round(idx,4),round(ksmall,4),round(cost(n,large,s),4),round(rand,4),
                         round(ksmall+hit(n,cur+B,s),4),round(gain,4),
                         round(B/gain,2) if gain>1e-10 else "NA","|".join(map(str,a))])
    save("改写与整备.csv","history h writes_per_epoch pool_size old_keys current_blocks B remaining_keys E_all_before E_old_before small_first large_first shuffled_mean E_all_after_small E_saved_old unit_break_even_Q initial_old_sizes",rows)
if __name__=="__main__": main()
