"""Synthetic authenticated metadata operations with an in-memory trusted auditor.
Two linked neighbours per block. Verification checks local edits, not cloud persistence.
The signing key only authenticates application messages. Secret projections never
leave the owner/verifier pair; the simulated link is not a network protocol.
"""
from pilot import *
from dataclasses import dataclass,replace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
from math import log2

@dataclass(frozen=True)
class Entry:
    left:int
    right:int
    rev:int
    epoch:int
    val:object
    t:int
class State:
    def __init__(self,blocks):
        self.keys={0:vector()}
        self.writer=Ed25519PrivateKey.generate()
        self.version,self.author,self.ep=0,0,0
        self.frozen=False
        self.retired=set()
        self.history=[]
        self.entries={}
        self.values={}
        self.uid=0
        for row in blocks:
            self.apply('insert',self.uid,row)
    def msg(self,kind,i,x):
        return b'asset9/'+kind.encode()+b'/'+b''.join(j.to_bytes(8,'big') for j in
            (self.author,self.ep,self.version,i))+sha256(b''.join(v.to_bytes(32,'big') for v in x)).digest()
    def apply(self,kind,i,x):
        if self.frozen or (kind!='insert' and i not in self.entries):return False
        m=self.msg(kind,i,x)
        if not self.signed(m,self.writer.sign(m)):return False
        if kind!='delete':
            c,t=com(x),dot(self.keys[self.ep],x)
        if kind=='insert':
            if i and i not in self.entries:return False
            # 0 sentinel for first initial entry; later inserts are after known i.
            if not i and self.entries:return False
            right=self.entries[i].right if i else 0
            self.uid+=1
            j=self.uid
            if i:self.entries[i]=replace(self.entries[i],right=j)
            if right:self.entries[right]=replace(self.entries[right],left=j)
            self.entries[j]=Entry(i,right,1,self.ep,c,t)
            self.values[j]=x
        elif kind=='replace':
            old=self.entries[i]
            self.entries[i]=Entry(old.left,old.right,old.rev+1,self.ep,c,t)
            self.values[i]=x
        elif kind=='delete':
            if x:return False
            old=self.entries.pop(i)
            if old.left:self.entries[old.left]=replace(self.entries[old.left],right=old.right)
            if old.right:self.entries[old.right]=replace(self.entries[old.right],left=old.left)
            del self.values[i]
        else:return False
        self.history.append((self.version,m))
        self.version+=1
        return True
    def signed(self,m,sig):
        try:self.writer.public_key().verify(sig,m)
        except InvalidSignature:return False
        return True
    def expire(self,a):
        self.retired.add(a)
        self.version+=1
        if self.ep==a:self.frozen=True
    def activate(self):
        # Trusted, independent registration. No data re-tagged here.
        self.writer=Ed25519PrivateKey.generate()
        self.author+=1
        self.ep+=1
        self.keys[self.ep]=vector()
        self.version+=1
        self.frozen=False
    def cap(self):return self.version,self.author,self.ep
    def try_reissue(self,ids,cap,S,weights,y):
        if self.frozen or self.cap()!=cap or not ids or len(ids)!=len(set(ids)):return False
        if len(S)!=len(ids) or len(weights)!=len(ids):return False
        if not all(i in self.entries and self.entries[i].epoch in self.retired for i in ids):return False
        if not vcheck([self.entries[i].val for i in ids],weights,y):return False
        if dot(S,weights)!=dot(self.keys[self.ep],y):return False
        for j,i in enumerate(ids):self.entries[i]=replace(self.entries[i],epoch=self.ep,t=S[j])
        self.version+=1
        return True
    def audit(self,ids):
        r=[self.entries[j] for j in ids]
        w=[rand() for j in ids]
        pg=groups([a.epoch for a in r],self.retired)
        return verify([a.val for a in r],[a.t for a in r],w,pg,prove([self.values[j] for j in ids],w,pg),self.keys)
def life():
    st=State(data(8))
    check('first-audit',st.audit(list(st.entries)))
    st.activate()
    check('edit',st.apply('replace',3,vector()))
    check('insert',st.apply('insert',4,vector()))
    check('stable-links',st.entries[9].left==4 and st.entries[9].right==5 and st.entries[5].left==9)
    check('delete',st.apply('delete',9,()))
    check('link-restore',st.entries[4].right==5 and st.entries[5].left==4)
    check('two-epochs',st.audit(list(st.entries)))
    m=st.msg('replace',4,st.values[1])
    sig=st.writer.sign(m)
    st.expire(1)
    check('frozen',st.apply('replace',4,vector()),False)
    check('audit-quarantine',st.audit(list(st.entries)))
    st.activate()
    check('new-writer',st.signed(m,sig),False)
    st.expire(0)
    check('audit-old-refs',st.audit(list(st.entries)))
    ids=[2,3,7]
    rows=[st.values[i] for i in ids]
    tags=[dot(x,st.keys[st.ep]) for x in rows]
    cap=st.cap()
    w=[rand() for i in ids]
    y=response(rows,w)
    bad=[(tags[0]+1)%P]+tags[1:]
    check('duplicate',st.try_reissue([2,2,7],cap,tags,w,y),False)
    check('bad-projection',st.try_reissue(ids,cap,bad,w,y),False)
    st.apply('replace',5,vector())
    check('interleaved',st.try_reissue(ids,cap,tags,w,y),False)
    cap=st.cap()
    w=[rand() for i in ids]
    y=response(rows,w)
    check('partial-reissue',st.try_reissue(ids,cap,tags,w,y))
    check('replay',st.try_reissue(ids,cap,tags,w,y),False)
    check('keep-old',st.entries[1].epoch==0 and st.entries[3].epoch==st.ep)
    check('resume',st.audit(list(st.entries)))
    save('状态判例.csv','case actual expected',cases)
def bench():
    rows=[]
    for n in (16,64,256):
        M=data(n)
        a=vector()
        x=vector()
        enc=lambda v:b''.join(t.to_bytes(32,'big') for t in v)
        for label,fn,reps in [('private_one',lambda:dot(a,x),201),('private_all',lambda:[dot(a,m) for m in M],31),
             ('public_one',lambda:com(x),5),('private_plus_public',lambda:(dot(a,x),com(x)),5),
             ('encoded_sha256',lambda:sha256(enc(x)).digest(),201),
             ('hash_all',lambda:[sha256(enc(m)).digest() for m in M],21)]:
            _,med,rr=timer(fn,reps)
            rows.append([n,label,reps,med,rr])
    save('生成与改写.csv','n mode repeats median_ms runs',rows)
    st=State(data(8))
    vals=[]
    for kind in ['replace','insert','delete']:
        tmp=[]
        for i in range(5):
            arg=() if kind=='delete' else vector()
            val,ms,_=timer(lambda:st.apply(kind,1 if kind!='delete' else 9+i,arg),1)
            assert val
            tmp.append(ms)
        vals.append([kind,median(tmp),'|'.join(map(str,tmp))])
    save('链式编辑.csv','op median_ms runs',vals)
    save('泄漏界.csv','ell q_log2 neg_log2_upper',[[ell,20,round(log2(P)-20-ell,3)] for ell in (0,32,64,96,106,107,128)])
if __name__=='__main__':life();bench()
