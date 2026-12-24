"""Reference implementation, trusted process with typed local points. Not a network parser."""
import csv, os, json, math, platform, statistics as st, hashlib as hl
from pathlib import Path
from time import perf_counter as now
from secrets import randbelow, token_bytes
from py_ecc.optimized_bls12_381 import (Z1,G2,curve_order as q,add,neg,multiply as mul,
                                      pairing,final_exponentiate,FQ12)
from py_ecc.bls.hash_to_curve import hash_to_G1
from py_ecc.bls.point_compression import compress_G1
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
base=Path(__file__).resolve().parent
def enc(*v):
    return json.dumps(v,ensure_ascii=True,separators=(',',':')).encode()
def H(*v): return hl.sha256(enc(*v)).digest()
def hg(*v):return hash_to_G1(enc(*v),b'RESEARCH_CLOUD_V2_BLS12381G1_XMD:SHA-256_SSWU_RO_',hl.sha256)
def rnd():return randbelow(q-1)+1
def plus(a,b):return (add(a[0],b[0]),add(a[1],b[1]))
def scale(t,a):return (mul(a[0],t),mul(a[1],t))
def comp(a):return int(compress_G1(a)).to_bytes(48,'big').hex()
def res(pair):
    S,T=pair
    return final_exponentiate(pairing(G2,S,final_exponentiate=False)*pairing(X,neg(T),final_exponentiate=False))
def good(rec):return res(rec[1:])==FQ12.one()
def rootpair(tag,level,a,b):return H(tag,level,a.hex(),b.hex())
def layers(leaves,tag):
    out=[leaves]
    while len(leaves)>1:
        leaves=[rootpair(tag,len(out),a,b) for a,b in zip(leaves[::2],leaves[1::2])]
        out.append(leaves)
    return out
def path(tree,j):
    return [v[(j>>i)^1] for i,v in enumerate(tree[:-1])]
def recover(x,j,p,tag):
    for i,y in enumerate(p):
        x=rootpair(tag,i+1,y,x) if (j>>i)&1 else rootpair(tag,i+1,x,y)
    return x
ds="demo-01"; x=rnd();X=mul(G2,x);U=hg("U",ds)
sk=Ed25519PrivateKey.generate();pk=sk.public_key()
def issue(j,v=1,live=True):
    m=[randbelow(2**248) for _ in range(4)] if live else []
    meta=(j,"f"+str(j),v,live,token_bytes(32).hex(),len(m))
    return meta,m,[mul(add(hg("block",ds,meta,i),mul(U,y)),x) for i,y in enumerate(m)]
def challenge(data,ids,e,R):
    from secrets import SystemRandom
    tasks=[(j,[(i,rnd()) for i in sorted(SystemRandom().sample(range(len(data[j][1])),2))]) for j in ids]
    return H(ds,e,R.hex(),token_bytes(32).hex(),tasks),tasks
def respond(data,tasks):
    recs=[]
    for j,cs in tasks:
        meta,m,tags=data[j];sig=Z1;mu=0
        for i,a in cs:
            sig=add(sig,mul(tags[i],a));mu=(mu+a*m[i])%q
        recs.append((mu,sig))
    return recs
def prepare(data,tasks,replies):
    assert len(tasks)==len(replies)
    for (j,cs),(mu,sig) in zip(tasks,replies):
        z=mul(U,mu)
        for i,a in cs:z=add(z,mul(hg("block",ds,data[j][0],i),a))
        yield mu,sig,z
def tree(records,budget=None,reuse=True):
    n=len(records);L=[scale(rnd(),a[1:]) for a in records];v=[None]*n+L
    for i in reversed(range(1,n)):v[i]=plus(v[i*2],v[i*2+1])
    used=1;bad=[];todo=[];stack=[(1,res(v[1]),0,n)]
    while stack:
        i,r,a,b=stack.pop()
        if r==FQ12.one():continue
        if b-a==1:bad.append(a);continue
        cost=1 if reuse else 2
        if budget is not None and used+cost>budget:
            todo.append((a,b));continue
        left=res(v[i*2]);right=r/left if reuse else res(v[i*2+1]);used+=cost
        stack.extend(((2*i+1,right,(a+b)//2,b),(2*i,left,a,(a+b)//2)))
    return bad,todo,used
def leaf(c,n,j,row):
    mu,s,z=row
    return H("leaf",c.hex(),n,j,mu,comp(s),comp(z))
def archive(c,rec):
    n=len(rec);m=1<<(n-1).bit_length()
    return layers([leaf(c,n,j,v) for j,v in enumerate(rec)]+[H("pad",c.hex(),i) for i in range(n,m)],"node")
def ticket(c,n,records):
    r=rnd();power=1;S=(Z1,Z1);peaks={};m=1<<(n-1).bit_length()
    def feed(y):
        h=0
        while h in peaks:
            y=rootpair("node",h+1,peaks.pop(h),y);h+=1
        peaks[h]=y
    count=0
    for j,rec in enumerate(records):
        feed(leaf(c,n,j,rec));S=plus(S,scale(power,rec[1:]));power=power*r%q;count+=1
    assert count==n>0
    for j in range(n,m):feed(H("pad",c.hex(),j))
    return [c,n,peaks.popitem()[1],r,S,False]
def check(t,c,bundle):
    if t[-1]:return False
    t[-1]=True
    ctx,n,R,r,S,_=t
    if c!=ctx:return False
    prev=-1
    for j,rec,p in bundle:
        if not prev<j<n or len(p)!=(n-1).bit_length():return False
        prev=j
        if recover(leaf(c,n,j,rec),j,p,"node")!=R or good(rec):return False
        S=plus(S,scale(-pow(r,j,q)%q,rec[1:]))
    return res(S)==FQ12.one()
def reread(c,rec,bad,R):
    # Full re-read of authenticated archived (mu,sigma,Z), with a known list.
    if archive(c,rec)[-1][0]!=R:return False
    S=(Z1,Z1)
    for j,v in enumerate(rec):
        if j in bad:
            if good(v):return False
        else:S=plus(S,scale(rnd(),v[1:]))
    return res(S)==FQ12.one()
def mle(k,v):return H("meta",ds,k,v)
def directory(data):return layers([mle(j,v[0]) for j,v in enumerate(data)],"dir")
def head(e,R):return e,R,sk.sign(enc("signed",ds,e,R.hex()))
def verify_head(z,expected):
    e,R,s=z
    if e!=expected:return False
    try:pk.verify(s,enc("signed",ds,e,R.hex()));return True
    except InvalidSignature:return False
def update(old,items,tree0):
    data=old[:];r=tree0[-1][0];tr=tree0
    for j,live in items:
        a=data[j][0];p=path(tr,j)
        assert recover(mle(j,a),j,p,"dir")==r and (a[3] or live)
        data[j]=issue(j,a[2]+1,live)
        r=recover(mle(j,data[j][0]),j,p,"dir")
        tr=directory(data)  # local full directory used as an independent reference
        assert tr[-1][0]==r
    return data,tr
def diff(t,u,a,b,i,h):
    if t[h][i]==u[h][i]:return ('s',t[h][i].hex())
    if not h:return ('d',a[i][0],b[i][0])
    return ('b',diff(t,u,a,b,i*2,h-1),diff(t,u,a,b,i*2+1,h-1))
def verifydiff(p,A,B,epochs,height):
    if not verify_head(A,epochs[0]) or not verify_head(B,epochs[1]):return None
    D={}
    def rec(p,i,h):
        if p[0]=='s' and len(p)==2:
            z=bytes.fromhex(p[1])
            if len(z)!=32:raise ValueError
            return z,z
        if h==0 and p[0]=='d' and len(p)==3:
            a,b=p[1:]
            if a[0]!=i or b[0]!=i or a==b or b[2]<=a[2]:raise ValueError
            D[i]=b;return mle(i,a),mle(i,b)
        if h<=0 or p[0]!='b' or len(p)!=3:raise ValueError
        x,y=rec(p[1],i*2,h-1);z,w=rec(p[2],i*2+1,h-1)
        return rootpair("dir",h,x,z),rootpair("dir",h,y,w)
    try:return D if rec(p,0,height)==(A[1],B[1]) else None
    except (ValueError,IndexError,TypeError):return None
def timed(f):
    t=now();a=f();return a,round(1000*(now()-t),2)
def save(fn,rows):
    with open(base/fn,'w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
def run():
    results=[];tests=[];timediff=[];n=8
    def test(name,val):
        tests.append(dict(test=name,passed=bool(val)))
        assert val,name
    data=[issue(j) for j in range(n)]+[issue(j,0,False) for j in range(8,16)]
    t=directory(data);A=head(1,t[-1][0])
    for case,D in [('clean',[]),('one',[2]),('near',[2,3]),('far',[2,6])]:
        for run in range(1,4):
            c,tasks=challenge(data,list(range(n)),1,A[1]);raw=respond(data,tasks)
            for i in D:raw[i]=((raw[i][0]+1)%q,raw[i][1])
            rec,pre=timed(lambda:list(prepare(data,tasks,raw)))
            ids,full=timed(lambda:[i for i,z in enumerate(rec) if not good(z)])
            (bb,_,nb),bn=timed(lambda:tree(rec,reuse=False))
            (bt,_,nt),tr=timed(lambda:tree(rec))
            partial,todo,used=tree(rec,2)
            assert used<=2 and set(partial)<=set(D) and all(any(a<=j<b for j in D) for a,b in todo)
            assert all(j in partial or any(a<=j<b for a,b in todo) for j in D)
            assert D==ids==bt==bb
            tk,recv=timed(lambda:ticket(c,n,rec))
            buf=archive(c,rec)
            assert buf[-1][0]==tk[2]
            def opening(z):return [(j,rec[j],path(buf,j)) for j in z]
            ev=opening(D)
            same,read=timed(lambda:reread(c,rec,set(D),tk[2]))
            ok,judge=timed(lambda:check(tk,c,ev))
            assert same and ok
            results.append(dict(case=case,trial=run,k=len(D),prepare_ms=pre,single_ms=full,binary_ms=bn,binary_tests=nb,
                reuse_ms=tr,reuse_tests=nt,budget2_pending=sum(b-a for a,b in todo),ingest_ms=recv,
                replay_ms=read,review_ms=judge,combined_ms=round(recv+judge,2),opening_bytes=232*len(D)))
            save('trials.csv',results)
            print(case,run,nt,judge,flush=True)
            if case=='far' and run==1:
                def attempt(lst,cc=c):return check(ticket(c,n,rec),cc,lst)
                test('reuse rejected',not check(tk,c,ev))
                test('omission rejected',not attempt(ev[:1]))
                test('false alarm rejected',not attempt(opening([0]+D)))
                test('duplicate rejected',not attempt(ev[:1]+ev))
                test('other context rejected',not attempt(ev,bytes(32)))
                badpath=opening(D);badpath[0][2][0]=bytes(32)
                test('changed path rejected',not attempt(badpath))
                test('budget 2 keeps both groups pending',todo==[(0,4),(4,8)])
            if case=='clean' and run==1:test('empty correct list accepted',ok)
    for case in ['clean','one','near','far']:
        group=[a for a in results if a['case']==case]
        timediff.append(dict(case=case,**{k:st.median([a[k] for a in group]) for k in results[0] if k not in ['case','trial']}))
    save('median.csv',timediff)
    # Prior accepted list D=[2,6]. Change 1, delete 2, add 8, keep 6.
    b,u=update(data,[(1,True),(2,False),(8,True)],t);B=head(2,u[-1][0])
    def policy(delta):
        # A real owner gets and checks current paths for unchanged former failures.
        out={i for i,m in delta.items() if m[3]}
        for i in set(D)-set(delta):
            z=b[i][0]
            assert recover(mle(i,z),i,path(u,i),"dir")==B[1] and z[3]
            out.add(i)
        return sorted(out)
    def vd(p,aa=A,bb=B):return verifydiff(p,aa,bb,(1,2),4)
    proof=diff(t,u,data,b,0,4);delta=vd(proof)
    test('exact changes and scope',sorted(delta)==[1,2,8] and policy(delta)==[1,6,8])
    test('older signed epoch rejected',vd(proof,A,A) is None)
    test('substituted root rejected',vd(proof,A,(2,A[1],B[2])) is None)
    test('suppressed change rejected',vd(('b',proof[1],('s',t[3][1].hex()))) is None)
    J=policy(delta);test('omitted prior failure rejected',sorted([1,8])!=J)
    c,cs=challenge(b,J,2,B[1]);r=respond(b,cs)
    newrec=list(prepare(b,cs,r))
    test('new scope reviewed',tree(newrec)[0]==[] and check(ticket(c,len(J),newrec),c,[]))
    oldr=respond(data,cs[:1])
    test('old version fails current challenge',not good(next(prepare(b,cs[:1],oldr))))
    save('checks.csv',tests)
    size=[]
    for m in (16,256,4096):
        a=[(j,'s'+str(j),1,True,'00'*32,4) for j in range(m)]
        v=layers([mle(j,z) for j,z in enumerate(a)],"dir");h=len(v)-1
        for count in sorted({0,1,m//16,m//2,m}):
            for kind in ['near','spread']:
                ii=list(range(count)) if kind=='near' else [j*m//count for j in range(count)]
                z=a[:]
                for j in ii:z[j]=(j,'s'+str(j),2,True,'11'*32,4)
                w=layers([mle(j,val) for j,val in enumerate(z)],"dir")
                aa=head(1,v[-1][0]);bb=head(2,w[-1][0])
                p=diff(v,w,[(item,) for item in a],[(item,) for item in z],0,h)
                dx,tm=timed(lambda:verifydiff(p,aa,bb,(1,2),h));assert sorted(dx)==ii
                size.append(dict(slots=m,changed=count,layout=kind,proof_json_bytes=len(enc(p)),two_snapshots_json_bytes=len(enc(a,z)),verify_ms=tm))
    save('changes.csv',size)
    print(platform.platform(),platform.python_version(),len(tests),'checks passed')
if __name__=='__main__':run()
