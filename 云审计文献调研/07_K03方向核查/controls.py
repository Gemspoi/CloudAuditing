"""Stronger comparisons for the same trust model and the same difference statement."""
from k03_pilot import (dump,timed,u,h,require,tree,leaves,build,inorder,prep,enc,
                       shake_256,resolve,diff,pair,random,SIZE)
from bisect import bisect_left

def indexes(i): return i.to_bytes(4,'big')
def pack(s,t,n,which):
    # True differing indices supplied by a preprocessing traversal, same as diff.
    def walk(l,r,start,end,lo,hi):
        if lo==hi: return l.value
        if end-start==1: return l.value+r.value
        mid=(start+end)//2
        p=bisect_left(which,mid,lo,hi)
        return walk(l.l,r.l,start,mid,lo,p)+walk(l.r,r.r,mid,end,p,hi)
    return indexes(len(which))+b''.join(map(indexes,which))+walk(s,t,0,n,0,len(which))
def verify(n,expected,observed,buf):
    off=0
    def take(nbytes):
        nonlocal off
        off+=nbytes
        require(off<=len(buf))
        return buf[off-nbytes:off]
    k=int.from_bytes(take(4),'big')
    require(k<=n)
    which=[int.from_bytes(take(4),'big') for _ in range(k)]
    require(all(x<n for x in which) and all(x<y for x,y in zip(which,which[1:])))
    def walk(a,b,lo,hi):
        if hi==lo:
            one=take(32)
            return one,one
        if b-a==1:
            x,y=take(32),take(32)
            require(x!=y)
            return x,y
        mid=(a+b)//2
        p=bisect_left(which,mid,lo,hi)
        x,y=walk(a,mid,lo,p)
        z,w=walk(mid,b,p,hi)
        return pair(x,z),pair(y,w)
    require(walk(0,n,0,k)==(expected,observed) and off==len(buf))
    return which

def compare(data):
    gen=random.Random(126)
    rows=[]
    for n in (64,256,4096):
        xs=leaves(13,data[:n],0)
        good=tree(xs)
        for d,kind in ((0,'none'),(1,'one'),(8,'cluster'),(8,'scatter'),(n//4,'scatter'),(n,'all')):
            bad=sorted(gen.sample(range(n),d)) if kind=='scatter' else list(range(d))
            ys=xs.copy()
            for i in bad: ys[i]=h(b'L',ys[i])
            obs=tree(ys)
            p=diff(good,obs)
            q=pack(good,obs,n,bad)
            a,ma,tra=timed(lambda:resolve(n,good.value,obs.value,p))
            b,mb,trb=timed(lambda:verify(n,good.value,obs.value,q))
            require(a==b==bad)
            rows.append([n,d,kind,len(p),len(q),min(len(q),64*n),ma,mb,tra,trb])
    dump('定位强对照.csv','n 差异块数 布局 双根遍历B 共享兄弟索引B 索引或全叶较小值B 遍历核验ms 索引核验ms 遍历七次ms 索引七次ms',rows)

def table(data):
    tx=enc(b'F',b'A',b'B',u(7),u(8),u(1))
    ds=[x.tag for x in inorder(build(data,64))]
    # Uniform inner_ok assumed true; no cost for the K03 conversion or final audit.
    def ledger():
        return {(tx,d):True for d in ds}
    def signed():
        return {d:prep(tx,d) for d in ds}
    def ready(m):
        return set(m)=={(tx,d) for d in ds} and all(m.values())
    live,a,ta=timed(ledger)
    check,b,tb=timed(lambda:ready(live))
    got,c,tc=timed(signed)
    require(check and set(got)==set(ds))
    dump('转移强对照.csv','段数 可信表创建ms 集合核对ms 签收并自验ms 可信表七次ms 核对七次ms 签收七次ms',[[len(ds),a,b,c,ta,tb,tc]])
if __name__=='__main__':
    data=tuple(shake_256(u(i)).digest(SIZE) for i in range(16384))
    compare(data)
    table(data)
