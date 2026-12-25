"""Three reproducible component experiments. No implementation of the K03 pairing scheme."""
from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha256, shake_256
from pathlib import Path
from itertools import count
from math import comb, ceil, log2
from statistics import median
from time import perf_counter_ns
import csv, platform, random, sys
import cryptography
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

OUT=Path(__file__).resolve().parent
R=7
G=4
SIZE=4096
def dump(name, fields, rows):
    with (OUT/name).open("w",encoding="utf-8-sig",newline="") as f:
        w=csv.writer(f)
        w.writerow(fields.split())
        w.writerows(rows)

def timed(f):
    f()
    times=[]
    for _ in range(R):
        t=perf_counter_ns()
        ans=f()
        times.append((perf_counter_ns()-t)/1e6)
    return ans, round(median(times),5), ';'.join(f'{x:.5f}' for x in times)
def u(i):
    return i.to_bytes(8,'big')
def h(*xs):
    return sha256(b''.join(xs)).digest()
def enc(*xs):
    return b''.join(u(len(x))+x for x in xs)
def require(ok):
    if not ok:
        raise ValueError("rejected")
checks=[]
def test(label,fn,expected=True):
    try:
        ok=bool(fn())
    except (InvalidSignature, ValueError, IndexError):
        ok=False
    checks.append((label,expected,ok))
    if ok!=expected:
        raise RuntimeError(label)

# A domain-separated tree over 32-byte commitments, unpadded, split at floor(n/2).
def pair(x,y):
    return h(b'N',x,y)
def root(xs):
    n=len(xs)
    if n==1:
        return xs[0]
    return pair(root(xs[:n//2]),root(xs[n//2:]))
def leaves(sid,items,j):
    # Fixed fixture to make measurements comparable. Not protocol randomness.
    a=shake_256(b'test'+u(sid)+u(j)).digest(len(items)*20)
    return [h(b'L',u(sid),u(i),a[20*i:20*i+20],m) for i,m in enumerate(items)]
serial=count(1)
@dataclass(frozen=True,slots=True)
class Seg:
    sid:int
    data:tuple
    tag:bytes
    priority:bytes
def make(items,sid=None):
    require(len(items)>0)
    if sid is None:
        sid=next(serial)
    rr=[root(leaves(sid,items,j)) for j in range(G)]
    return Seg(sid,tuple(items),h(b'D',u(sid),u(len(items)),*rr),h(b'priority',u(sid)))

# Implicit treap, storing both the number of segments and the number of blocks.
empty=h(b'E')
def length(t): return 0 if t is None else t.n
def cnt(t): return 0 if t is None else t.k
def digest(t): return empty if t is None else t.d
class Node:
    __slots__=('x','l','r','n','k','d')
    def __init__(self,x,l=None,r=None):
        self.x,self.l,self.r=x,l,r
        self.n=length(l)+len(x.data)+length(r)
        self.k=cnt(l)+1+cnt(r)
        self.d=h(b'T',u(self.k),u(self.n),digest(l),x.tag,digest(r))
def join(l,r):
    if not l: return r
    if not r: return l
    if l.x.priority>r.x.priority: return Node(l.x,l.l,join(l.r,r))
    return Node(r.x,join(l,r.l),r.r)
def split(t,k):
    if t is None: return None,None
    if k<=cnt(t.l):
        a,b=split(t.l,k)
        return a,Node(t.x,b,t.r)
    a,b=split(t.r,k-cnt(t.l)-1)
    return Node(t.x,t.l,a),b
def locate(t,i):
    require(0<=i<length(t))
    k=0
    while t:
        if i<length(t.l):
            t=t.l
            continue
        k+=cnt(t.l)
        i-=length(t.l)
        if i<len(t.x.data): return k,t.x,i
        k+=1
        i-=len(t.x.data)
        t=t.r
def inorder(t):
    if t:
        yield from inorder(t.l)
        yield t.x
        yield from inorder(t.r)
def build(items,b):
    t=None
    for i in range(0,len(items),b):
        t=join(t,Node(make(items[i:i+b])))
    return t
def edit(t,i,op,m,b):
    require(op in ('M','I','D'))
    if t is None:
        require(i==0 and op=='I')
        return Node(make([m])),1
    tail=(i==t.n and op=='I')
    k,x,r=locate(t,i-1 if tail else i)
    arr=list(x.data)
    if op=='M': arr[r]=m
    if op=='I': arr.insert(r+int(tail),m)
    if op=='D': arr.pop(r)
    num=1
    if len(arr)<b//2 and t.k>1:
        if k+1<t.k: arr+=list(locate(t,i-r+len(x.data))[1].data)
        else:
            arr=list(locate(t,i-r-1)[1].data)+arr
            k-=1
        num=2
    left,rest=split(t,k)
    _,right=split(rest,num)
    if len(arr)>b:
        a=len(arr)//2
        mid=join(Node(make(arr[:a])),Node(make(arr[a:])))
    else: mid=Node(make(arr)) if arr else None
    return join(join(left,mid),right),len(arr)
def edit_test():
    gen=random.Random(106)
    ref=[]
    t=None
    for z in range(600):
        op=gen.choice(['I','I','M','D']) if ref else 'I'
        i=gen.randrange(len(ref)+(op=='I'))
        m=u(z)
        t,_=edit(t,i,op,m,8)
        if op=='I': ref.insert(i,m)
        if op=='D': ref.pop(i)
        if op=='M': ref[i]=m
        require([v for x in inorder(t) for v in x.data]==ref)
        require(length(t)==len(ref))
        require(all(cnt(t)==1 or 4<=len(x.data)<=8 for x in inorder(t)))
        if ref:
            a=gen.randrange(len(ref))
            _,x,r=locate(t,a)
            require(x.data[r]==ref[a])
    return True
def touched(n,b,c):
    return n/b*(1-(comb(n-b,c)/comb(n,c) if n-b>=c else 0))
def exp1(data):
    test("I 600 edits vs list",edit_test)
    rows=[]
    workload=[]
    for n in (4096,16384):
        for b in (n,1,64,256):
            t=build(data[:n],b)
            for op in 'MID':
                # In monolithic control, always rebuild one sequence even on insertion.
                def run():
                    if b==n:
                        a=list(t.x.data)
                        if op=='M': a[n//2]=data[-1]
                        if op=='I': a.insert(n//2,data[-1])
                        if op=='D': a.pop(n//2)
                        return Node(make(a)),len(a)
                    return edit(t,n//2,op,data[-1],b)
                (new,q),ms,runs=timed(run)
                require(new.n==n+int(op=='I')-int(op=='D'))
                rows.append((n,b,op,q,G*q,G*q*20,new.k,ms,runs))
            for c in (32,448):
                et=touched(n,b,c)
                workload.append((n,b,c,n//b,round(et,4),round(et*b*20,2),20*n,
                                 160*(n//b),round(et*b/n,6)))
    dump('更新.csv','n b op 重建块数 随机标量数 矩阵新增字节 更新后段数 哈希与目录中位ms 七次ms',rows)
    dump('审计账目.csv','n b c 段数 期望触段数 触段行期望B 全范围行B 逐段转换消息估算B 触段比例',workload)

# II. Signed preparation receipts for a trusted checker; the inner proof predicate
# is an explicit input. Only metadata operations are timed.
A,B,T=[Ed25519PrivateKey.generate() for _ in range(3)]
def sign(k,*xs): return k.sign(enc(*xs))
def verify(k,sig,*xs):
    k.public_key().verify(sig,enc(*xs))
    return True
def prep(tx,d,inner_ok=True):
    require(inner_ok)
    s=sign(T,b'ready',tx,d)
    verify(T,s,b'ready',tx,d)
    return s
def final(tx,version,t):
    msg=enc(b'freeze',tx,u(version),digest(t),u(cnt(t)),u(length(t)))
    return msg,sign(A,msg),sign(B,msg)
def accept(tx,ver,t,auth,receipts,live,nonce,results):
    # live is the trusted current transaction/version tuple at CAS.
    msg,sa,sb=auth
    require(msg==enc(b'freeze',tx,u(ver),digest(t),u(cnt(t)),u(length(t))))
    verify(A,sa,msg)
    verify(B,sb,msg)
    want=[x.tag for x in inorder(t)]
    require(bool(want) and len(set(want))==len(want))
    require(set(want)==set(receipts))
    require(set(results)==set(want))
    for d in want:
        verify(T,receipts[d],b'ready',tx,d)
        require(results[d]==(h(b'check',msg,nonce,d),True))
    require(live==(tx,ver,digest(t)))
    return True
def exp2(data):
    tx=enc(b'F',b'A',b'B',u(7),u(8),u(1))
    nonce=u(999)
    t=build(data,64)
    old=[x.tag for x in inorder(t)]
    saved={d:prep(tx,d) for d in old}
    rows=[]
    for k in (0,1,16,64,256):
        changed=t
        for j in range(k):
            changed,_=edit(changed,64*j,'M',b'W'*SIZE,64)
        want=[x.tag for x in inorder(changed)]
        auth=final(tx,k,changed)
        live=(tx,k,digest(changed))
        results={d:(h(b'check',auth[0],nonce,d),True) for d in want}
        def freeze(cache):
            return {d:cache[d] if d in cache else prep(tx,d) for d in want}
        unc,base,base_raw=timed(lambda:freeze({}))
        got,inc,inc_raw=timed(lambda:freeze(saved))
        require(unc==got and len(set(want)-set(saved))==k)
        def validate(**kw):
            params=dict(tx=tx,ver=k,t=changed,auth=auth,receipts=got,live=live,nonce=nonce,results=results)
            params.update(kw)
            return accept(**params)
        _,seal,seal_raw=timed(validate)
        rows.append((k,len(want),len(old)+k,k*64,base,inc,seal,base_raw,inc_raw,seal_raw))
        if k==1:
            d=want[0]
            test("II current",validate)
            test("II missing",lambda:validate(receipts={x:s for x,s in got.items() if x!=d}),False)
            test("II old manifest",lambda:validate(receipts=saved),False)
            test("II wrong session",lambda:validate(receipts={**got,d:prep(tx+b'2',d)}),False)
            test("II old approval",lambda:validate(auth=final(tx,0,t)),False)
            test("II changed state",lambda:validate(live=(tx,k+1,digest(t))),False)
            test("II cancelled",lambda:validate(live=None),False)
            test("II stale check",lambda:validate(nonce=u(998)),False)
            test("II inner failed",lambda:validate(results={**results,d:(results[d][0],False)}),False)
    dump('转移.csv','变更段数 冻结后待验段数 预备累计段次 冻结后重备块数 冷备ms 复用后补备ms 最终验回执ms 冷备七次ms 补备七次ms 验回执七次ms',rows)
    # Hypergeometric examples. A "bad" block here always fails its own check.
    def miss(n,d,s): return comb(n-d,s)/comb(n,s)
    probs=[]
    for d in [1,16,64,164]:
        for a in (1,2,8,32,64):
            q,r=divmod(d,256)
            # worst miss for per-segment equal quotas when bad blocks are spread evenly
            weak=miss(64,q,a)**(256-r)*miss(64,q+1,a)**r
            full,last=divmod(d,64)
            clust=miss(64,64,a)**full*miss(64,last,a)
            probs.append((d,a,256*a,miss(16384,d,256*a),weak,clust))
    dump('漏检概率.csv','缺失块数 每段抽查 总抽查 全局均匀漏检 分散漏检 集中漏检',probs)

def update_checks():
    t=build([u(i) for i in range(128)],8)
    new,_=edit(t,9,'I',u(888),8)
    def request(v,idx,out):
        return enc(b'edit',b'F',b'B',u(8),u(v),t.d,b'I',u(idx),h(u(888)),u(out.n),out.d)
    sig=sign(B,request(1,9,new))
    test('I current signed request',lambda:verify(B,sig,request(1,9,new)))
    test('I stale version',lambda:verify(B,sig,request(2,9,new)),False)
    test('I wrong rank',lambda:verify(B,sig,request(1,8,new)),False)
    test('I wrong root',lambda:verify(B,sig,request(1,9,t)),False)
    test('I old owner',lambda:verify(A,sig,request(1,9,new)),False)
    test('I past last',lambda:edit(t,128,'D',b'',8),False)

# III. Shape determined by the length. A verifier knows only the authenticated
# pair of roots and length. Internal comparison rounds and signatures are excluded.
@dataclass(slots=True)
class Tree:
    value:bytes
    l:Tree|None=None
    r:Tree|None=None
def tree(xs):
    n=len(xs)
    if n==1: return Tree(xs[0])
    l=tree(xs[:n//2])
    r=tree(xs[n//2:])
    return Tree(pair(l.value,r.value),l,r)
def diff(s,t):
    if s.value==t.value: return b'='+s.value
    if s.l is None: return b'!'+s.value+t.value
    return b'('+diff(s.l,t.l)+diff(s.r,t.r)
def resolve(n,known,seen,wire):
    pos=0
    out=[]
    def take(k):
        nonlocal pos
        require(pos+k<=len(wire))
        chunk=wire[pos:pos+k]
        pos+=k
        return chunk
    def read(i,size):
        tag=take(1)
        if tag==b'=':
            v=take(32)
            return v,v
        if size==1:
            require(tag==b'!')
            a,b=take(32),take(32)
            require(a!=b)
            out.append(i)
            return a,b
        require(tag==b'(')
        x,y=read(i,size//2)
        z,w=read(i+size//2,size-size//2)
        a,b=pair(x,z),pair(y,w)
        require(a!=b)
        return a,b
    require(n>0 and read(0,n)==(known,seen) and pos==len(wire))
    return out
def exp3(data):
    rows=[]
    gen=random.Random(126)
    for n in (64,256,4096):
        xs=leaves(13,data[:n],0)
        good=tree(xs)
        for d,style in ((0,'none'),(1,'one'),(8,'cluster'),(8,'scatter'),(n//4,'scatter'),(n,'all')):
            bad=sorted(gen.sample(range(n),d)) if style=='scatter' else list(range(d))
            ys=xs.copy()
            for i in bad: ys[i]=h(b'L',ys[i])
            obs=tree(ys)
            proof,gen_ms,gen_raw=timed(lambda:diff(good,obs))
            def parse(p): return resolve(n,good.value,obs.value,p)
            out,parse_ms,parse_raw=timed(lambda:parse(proof))
            require(out==bad)
            def full():
                require(root(xs)==good.value and root(ys)==obs.value)
                return [i for i,(a,b) in enumerate(zip(xs,ys)) if a!=b]
            fullout,full_ms,full_raw=timed(full)
            require(fullout==bad)
            rows.append((n,d,style,len(proof),n*64,d*4,gen_ms,parse_ms,full_ms,gen_raw,parse_raw,full_raw))
            if n==64 and d==1:
                test('III exact',lambda:parse(proof)==bad)
                test('III omission',lambda:parse(b'='+good.value)==[],False)
                test('III truncation',lambda:parse(proof[:-1])==bad,False)
                test('III extra tail',lambda:parse(proof+b'X')==bad,False)
                test('III reversed roots',lambda:resolve(n,obs.value,good.value,proof)==bad,False)
                test('III wrong mark',lambda:parse(b'?'+proof[1:])==bad,False)
    def odd():
        xs=[h(u(i)) for i in range(11)]
        s=tree(xs)
        for mask in range(1<<11):
            expected=[i for i in range(11) if mask>>i&1]
            t=tree([h(x) if i in expected else x for i,x in enumerate(xs)])
            require(resolve(11,s.value,t.value,diff(s,t))==expected)
        return True
    test('III all 2048 subsets n=11',odd)
    dump('定位.csv','n 差异块数 布局 双根证据B 两套叶摘要B 受信清单索引B 生成ms 核验ms 全量核验ms 生成七次ms 核验七次ms 全量七次ms',rows)

if __name__=='__main__':
    print(platform.platform(),sys.version,cryptography.__version__)
    data=tuple(shake_256(u(i)).digest(SIZE) for i in range(16385))
    exp1(data)
    update_checks()
    exp2(data[:16384])
    exp3(data)
    dump('判例.csv','case expected observed',checks)
    print('checks',len(checks))

