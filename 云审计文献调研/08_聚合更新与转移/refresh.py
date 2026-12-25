"""One-time update authorization with a trusted auditor. Run with fold.py available.
Simulated storage, in-memory state, no actual key erasure or secure provision.
"""
from fold import (OUT,PC,P,G1,add,multiply,eq,draw,f,point,enc,val,save,timed,check)
from hashlib import sha256
from hmac import digest, compare_digest
from math import log2
from dataclasses import dataclass
from secrets import token_bytes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

def wire(*xs):
    return b''.join(len(x).to_bytes(4,'big')+x for x in xs)
def fmt(owner,epoch,v,slot,old,new,i,value):
    # A single live segment in this isolated microbenchmark
    return wire(b'update',b'file-A',owner,enc(epoch),enc(v),enc(slot),
                b'segment-42',old,new,enc(i),enc(value))
def tag(key,m):
    a,b,c=key
    h=sha256(m).digest()
    return enc((a*int.from_bytes(h[:16],'big')+b*int.from_bytes(h[16:],'big')+c)%P)
@dataclass
class Journal:
    owner:bytes
    epoch:int
    version:int
    root:bytes
    slot:int
    key:tuple|None
    def issue(self,slot,key):
        check(slot>self.slot and self.key is None)
        self.slot,self.key=slot,key
    def commit(self,owner,epoch,version,slot,old,new,i,value,auth):
        if self.key is None or (owner,epoch,version,slot,old)!=(self.owner,self.epoch,self.version,self.slot,self.root):
            return False
        k=self.key
        self.key=None  # first current-slot attempt consumes it even if invalid
        if not compare_digest(auth,tag(k,fmt(owner,epoch,version,slot,old,new,i,value))):
            return False
        self.version+=1
        self.root=new
        return True
def experiment():
    rows=[]
    tests=[]
    for b in (8,32,128):
        p=PC(b)
        a=draw(b)
        old=p.commit(a)
        i=b//2
        value=f()
        a2=a.copy()
        a2[i]=value
        new,d,dr=timed(lambda:add(old,multiply(p.g[i],(value-a[i])%P)),5)
        rebuilt,r,rr=timed(lambda:p.commit(a2),3)
        check(eq(rebuilt,new))
        z=f()
        y,w=p.open(a2,z)
        check(p.verify(new,z,y,w))
        rows.append([b,d,r,dr,rr])
        tests.append((f'II full recomputation and opening {b}',True,True))
    save('更新.csv','width delta_ms rebuild_ms delta_runs rebuild_runs',rows)
    params=(b'B',8,1,21,point(old),point(new),i,value)
    msg=fmt(*params)
    keys=[(f(),f(),f()) for _ in range(256)]
    msgs=[fmt(b'B',8,1,j,point(old),point(new),i,value) for j in range(256)]
    # Independent valid test fixtures. Repetition times the same bytes and ignores setup.
    key=token_bytes(32)
    sk=Ed25519PrivateKey.generate()
    pk=sk.public_key()
    def mac():
        for k,x in zip(keys,msgs):
            sig=tag(k,x)
            check(compare_digest(sig,tag(k,x)))
    def hmac():
        for x in msgs:
            sig=digest(key,x,'sha256')
            check(compare_digest(sig,digest(key,x,'sha256')))
    def sign():
        for x in msgs: pk.verify(sk.sign(x),x)
    controls=[]
    for name,fn,ks,ts in [('hmac',hmac,32,32),('ed25519',sign,32,64),('ticket',mac,96*256,32)]:
        fn()
        _,m,raw=timed(fn,7)
        controls.append([name,256,ks,ts,len(msg),m,raw])
    save('授权.csv','mode msgs owner_key_material_B tag_B msg_B sign_check_256_ms runs',controls)
    def state(): return Journal(b'B',8,1,point(old),21,keys[0])
    auth=tag(keys[0],msg)
    s=state()
    tests.append(('II valid',s.commit(*params,auth),True))
    tests.append(('II replay',s.commit(*params,auth),False))
    for idx,alt in enumerate([b'A',7,0,20,point(new),point(old),i+1,(value+1)%P]):
        v=list(params)
        v[idx]=alt
        tests.append((f'II mismatch field {idx}',state().commit(*v,auth),False))
    s=state()
    tests.append(('II fail once',s.commit(*params,b''),False))
    tests.append(('II burned',s.commit(*params,auth),False))
    s.issue(22,keys[1])
    args=(*params[:3],22,*params[4:])
    tests.append(('II new slot',s.commit(*args,tag(keys[1],fmt(*args))),True))
    save('更新判例.csv','case actual expected',tests)
    check(all(got==exp for _,got,exp in tests))
    budgets=[]
    for q in [1,2**12,2**20]:
        for ell in [0,32,64,96,106,107,112,128,192]:
            budgets.append([q,ell,96*q,round(max(0,log2(P)-log2(q)-ell),5)])
    save('预算.csv','tickets leakage_bits_each material_B negative_log2_MAC_term',budgets)
    print('II tests',len(tests))
if __name__=='__main__': experiment()
