"""Round 18 binary proof units, policy views and stateless public verification."""
from base import *
from dataclasses import dataclass,replace
from collections import defaultdict
from types import SimpleNamespace

def suite(mode):
    return {'pp':b'P'+op.PARAM_ID,'tree':b'M'+bytes(32),'head':b'C'+bytes(32)}[mode]

def tickets(g,a,b,start,end,scope,allow):
    return b'ticket18'+scope+pack('>HQQB',g,start,end,allow)+a+b

def issue(mode,b,prefix,ticket):
    # U is observed by the registry after both signatures.
    return b'issue18'+suite(mode)+FILE+rt.u(b)+prefix[:12]+prefix[20:]+H(ticket[:-16])

def sign2(msg,first,second):
    a=first.sign(b'first'+msg)
    return a+second.sign(b'second'+msg+a)

def check2(pub,msg,sigs):
    Public.from_public_bytes(pub[:32]).verify(sigs[:64],b'first'+msg)
    Public.from_public_bytes(pub[32:64]).verify(sigs[64:],b'second'+msg+sigs[:64])

class Archive:
    def __init__(self,case,mode='pp',reuse=1,invalid='',layout_data=None):
        self.case,self.mode,self.reuse=case,mode,reuse
        t=ms()
        self.hist,self.live,self.tree=layout_data or layout(case)
        self.positions={(data(x)[0],data(x)[1]):j for batch in self.hist.values() for j,x in enumerate(batch)}
        assert len(self.positions)==sum(map(len,self.hist.values()))
        self.stats={'directory_ms':ms()-t}
        self.vectors,self.trees,self.records,self.status,self.truth={},{},{},{},{}
        t=ms()
        if mode!='head':
            for b in self.hist:
                self.seal(b,invalid)
        self.stats['seal_ms']=ms()-t
        self.version=4 if case=='v4' else (512 if case=='old' else 0)
        self.seq=10001
        t=ms()
        self.publish()
        self.stats['head_ms']=ms()-t
        t=ms()
        self.log=merkle(R,LOG_N,self.records)
        self.reset()
        self.stats['registry_policy_ms']=ms()-t
        self.store=None

    def seal(self,b,invalid=''):
        batch=self.hist[b]
        require(0<=b<LOG_N and 0<len(batch)<=256,'batch')
        require([data(x)[:2] for x in batch]==sorted(set(data(x)[:2] for x in batch)),'order')
        if self.case=='v4':
            g=1
            l,e=2,20
            lo,hi=[(3,4),(4,5),(5,6),(7,8),(9,10)][b]
        else:
            g=(b%6 if self.case=='cross' else 4*((b//self.reuse)%64))
            l,e,lo,hi=50,5000,100+4*b,102+4*b
        if invalid=='reverse': hi=lo-1
        if invalid=='before':l=4
        scope=bytes(32) if invalid=='wrongfile' else FILE
        allow=int(invalid!='action')
        a,z=key(('s',g)),key(('a',g))
        if g not in self.status:
            tab=tickets(g,pk(a),pk(z),l,e,scope,allow)
            self.status[g]=pk(a)+pk(z)+authority.sign(tab)+scope+pack('>BQQQQ',allow,l,e,e,e)
        if self.mode=='pp':
            v=self.vectors[b]=[op.value(x,b"A") for x in batch]
            root=rt.u(len(batch))+op.commit(v).compress()
        else:
            self.trees[b]=c.make(batch)
            root=self.trees[b].root
        prefix=pack('>HHQQ',b,g,lo,hi)+H(b'test challenge'+FILE+rt.u(b)+root)+root
        self.records[b]=prefix+sign2(issue(self.mode,b,prefix,self.status[g]),a,z)
        self.truth[b]=(g,lo,hi,l,e,allow)
    def publish(self):
        head=suite(self.mode)+rt.u(self.version)+self.tree.root
        self.header=head+CERT+sign2(b'head18'+FILE+head,publisher,reviewer)
    def reset(self):
        self.policy=merkle(S,GRANTS,self.status)
        self.J=H(FILE+self.header)+self.log[-1][0]+self.policy[-1][0]+rt.u(self.seq)
    def correct(self,changes):
        for g,(z,u) in changes.items():
            self.status[g]=self.status[g][:-16]+pack('>QQ',z,u)
        self.seq+=1
        self.reset()
    def changed(self):
        if self.case=='v4':
            self.correct({1:(10,12)})
        elif self.case=='mixed':
            self.correct({g:(z,z) for b,(g,lo,*_) in self.truth.items() for z in [(5000,lo+1,lo)[b%3]]})
        elif self.case=='cross':
            self.correct({g:(149+4*g,149+4*g) for g in self.status})
    def prefix(self,bs):
        gs=sorted({self.truth[b][0] for b in bs})
        return (b''.join(self.records[b] for b in bs)+b''.join(self.status[g] for g in gs)
                +siblings(self.log,bs)+siblings(self.policy,gs))

@dataclass(frozen=True)
class Query:
    J:bytes
    mode:str
    sid:bytes
    ranks:tuple
    weights:tuple
    h:int=1
    order:str='cycle'
    shared:bool=False
    def wire(self):
        require(self.order in ('cycle','sorted','batch'),'strategy')
        return (self.sid+H(self.J)+suite(self.mode)[:1]+pack('>HBBH',self.h,int(self.shared),
                ('cycle','sorted','batch').index(self.order),len(self.ranks))+
                b''.join(pack('>H',k)+a.to_bytes(32,'big') for k,a in zip(self.ranks,self.weights,strict=True)))
    @property
    def tag(self):
        return H(self.wire())

def challenge(w,seed,s=452,m=0,**options):
    rng=Random(seed)
    if m:
        ids=rng.sample(range(64),m)
        a,b=divmod(s,m)
        ranks=sorted(i*256+j for k,i in enumerate(ids) for j in rng.sample(range(256),a+(k<b)))
    else:
        ranks=sorted(rng.sample(range(len(w.live)),s))
    a=Random(2449 if seed==90210 else seed+1800000)
    return Query(w.J,w.mode,H(rt.u(seed))[:16],tuple(ranks),tuple(a.randrange(1,ORDER) for _ in ranks),**options)

def partition(q,rows,indices=None):
    ar=list(range(len(rows))) if indices is None else list(indices)
    if q.order=='cycle':
        return [ar[j::q.h] for j in range(q.h)]
    ar.sort(key=lambda i:(rows[i][2],rows[i][:2]))
    if q.order=='batch':
        d=defaultdict(list)
        for i in ar: d[rows[i][2]].append(i)
        return list(d.values())
    div,r=divmod(len(ar),q.h)
    edge=[j*div+min(j,r) for j in range(q.h+1)]
    return [ar[a:b] for a,b in zip(edge,edge[1:])]

def group(rows,indices):
    return c.group([rows[i] for i in indices])

def make_unit(w,rows,ids,refs,method,shared,limit=None):
    grouped=group(rows,ids)
    batch=list(grouped)
    prefix=b'' if shared else w.prefix(batch)
    t=ms()
    if w.mode=='tree':
        slots={x[0]:w.positions[x[:2]] for i in ids for x in [rows[i]]}
        a,b,_,_=c.archive_body(w.trees,grouped,slots,refs)
        opart=min(b'0'+a,b'1'+b,key=len)
    else:
        claims=[(w.records[b][60:108],[(w.positions[x[:2]],op.value(rt.leaf(*x),b'A'))
                 for x in part]) for b,part in grouped.items()]
        v=[w.vectors[b] for b in batch]
        if method=='stored':
            pi=w.store.open(batch,claims,limit)
        else:
            pi=engine.prove(method,claims,v)[0]
        opart=bytes(j for raw,terms in claims for j,_ in terms)+pi
    return prefix+opart,ms()-t,len(batch),len(opart)

def frame(tag,num,payload):
    return tag+pack('>HI',num,len(payload))+payload

def unframe(tag,num,body):
    require(body[:38]==tag+pack('>HI',num,len(body)-38) if len(body)>=38 else False,'frame')
    return body[38:]

def generate(w,q,method='joint',limit=None):
    tag=q.tag
    cur=c.prove(w.tree,q.ranks)[0]
    refs=[]
    rows=c.verify(w.tree.root,q.ranks,cur,boundary=refs)
    bodies=[source(FILE,i,r) for i,r,b,d in rows]
    y=answer(bodies,q.weights,[list(range(len(rows)))])
    units=[]; sizes=[]; counts=[]; elapsed=0.
    if q.mode!='head':
        parts=partition(q,rows)
        for j,ids in enumerate(parts):
            unit,t,n,o=make_unit(w,rows,ids,refs,method,q.shared,limit)
            units.append(frame(tag,j,unit))
            sizes.append(o); counts.append(n);elapsed+=t
    shared=w.prefix(sorted({x[2] for x in rows})) if q.shared else b''
    return [frame(tag,65535,w.header+cur),frame(tag,65534,y),
            frame(tag,65533,shared) if shared else b'']+units,dict(
            opening=elapsed,open_bytes=sum(sizes),counts=counts,pi=H(b''.join(x[-48:] for x in units)).hex()
            if q.mode=='pp' else None)

def inspect_head(q,frame0,master=MASTER):
    require(len(q.J)==104 and len(q.sid)==16 and 0<q.h<=len(q.ranks) and
            len(q.ranks)==len(q.weights) and all(0<a<ORDER for a in q.weights),'query')
    packet=unframe(q.tag,65535,frame0)
    header=packet[:337]
    require(len(header)==337 and header[:33]==suite(q.mode) and H(FILE+header)==q.J[:32],'head')
    pub=header[81:145]
    Public.from_public_bytes(master).verify(header[145:209],b'publish'+FILE+pub)
    check2(pub,b'head18'+FILE+header[:81],header[209:])
    refs=[]
    return c.verify(header[41:81],q.ranks,packet[337:],boundary=refs),refs

def authenticate(q,bs,r,master=MASTER):
    logs={b:r.get(236 if q.mode=='pp' else 220) for b in bs}
    gs=sorted({int.from_bytes(x[2:4],"big") for x in logs.values()})
    states={g:r.get(193) for g in gs}
    require(rebuild(R,LOG_N,logs,r)==q.J[32:64] and rebuild(S,GRANTS,states,r)==q.J[64:96],'register')
    info={}
    for g,v in states.items():
        allow,l,e,z,u=unpack('>BQQQQ',v[160:])
        require(v[128:160]==FILE and allow in (0,1) and l<=z<=u<=e,'scope or thresholds')
        Public.from_public_bytes(master).verify(v[64:128],tickets(g,v[:32],v[32:64],l,e,FILE,allow))
    for b,rec in logs.items():
        slot,g,lo,hi=unpack('>HHQQ',rec[:20])
        n=int.from_bytes(rec[52:60],'big')
        require(slot==b and 0<n<=256 and lo<=hi<=int.from_bytes(q.J[96:],'big'),'batch window')
        v=states[g]
        check2(v,issue(q.mode,b,rec[:-128],v),rec[-128:])
        info[b]=(rec[52:-128],g,lo,hi,*unpack('>BQQQQ',v[160:]))
    return info

def grade(f):
    _,g,lo,hi,allow,l,e,z,u=f
    if not allow or hi<l or lo>=u:return "DENY"
    if l<=lo and hi<z:return "PASS"
    return "HOLD"

def validate_unit(q,rows,ids,refs,raw,memo=None):
    r=Reader(raw)
    grouped=group(rows,ids)
    meta=authenticate(q,list(grouped),r) if memo is None else memo
    slots={}
    claims=[]
    if q.mode=='tree':
        flag=r.get(1)
        require(flag in (b'0',b'1'),'tree mode')
    for b,part in grouped.items():
        root=meta[b][0]
        if q.mode=='tree':
            start=r.pos
            js=[r.number() for x in part]
            r.pos=start
            check_archive(root,part,r,refs if flag==b'1' else None)
        else:
            js=list(r.get(len(part)))
            rt.ranks_ok(js,int.from_bytes(root[:8],'big'))
            claims.append((root[8:],[(j,op.value(rt.leaf(*x),b'A')) for x,j in zip(part,js)]))
        slots.update({x:j for x,j in zip(part,js)})
    if q.mode=='pp':
        pi=r.get(48)
        try:
            op.check(claims,pi)
        except RuntimeError as exc:
            if 'BLST' in str(exc) or 'uncompress' in str(exc):raise ValueError('point') from exc
            raise
    r.end()
    return {i:(rows[i],slots[rows[i]],meta[rows[i][2]]) for i in ids}

def empty(q,i,state):
    return (i+1,q.ranks[i],state,None,None,None,None,None,None,None)
def fill(q,i,x,j,f,level):
    return (i+1,q.ranks[i],'OK',(*x[:3],x[3].hex()),j,f[1],f[2],f[3],level,x[2])

def reports(q,got,states,ordinary=False):
    if ordinary:
        # Equivalence control: compute per authenticated fact, then join by row.
        levels={f:grade(f) for f in {v[2] for v in got.values()}}
        return [fill(q,i,*got[i],levels[got[i][2]]) if i in got else empty(q,i,state)
                for i,state in enumerate(states)]
    lines=[empty(q,i,state) for i,state in enumerate(states)]
    for i,(x,j,f) in got.items():
        lines[i]=fill(q,i,x,j,f,grade(f))
    return lines

def absence(obj):
    return 'TIMEOUT' if obj is None else ('MISSING' if not obj else 'REJECT')

class Session:
    """Only query, public inputs and received bytes. No writer or reference data."""
    def __init__(self,q):
        self.q=q
        self.states=['MISSING']*len(q.ranks)
        self.got={}
        self.cy='INCOMPLETE'
        self.rows=None
        self.accept=0
        self.started=self.closed=False
        self.pending=None
        self.reason=[]
    def result(self,ordinary=False):
        return reports(self.q,self.got,self.states,ordinary),self.cy,self.accept
    def main(self,wire):
        require(not self.started and not self.closed,'spent')
        self.started=True
        q=self.q
        def all_fail(code):
            self.states=[code]*len(q.ranks)
            return self.result()
        if len(q.J)!=104:return all_fail('MISSING')
        if not wire:return all_fail(absence(wire))
        if len(wire)<3:return all_fail('REJECT')
        try:
            if not wire[0]:return all_fail(absence(wire[0]))
            self.rows,self.refs=inspect_head(q,wire[0])
        except (ValueError,InvalidSignature) as exc:
            self.reason.append(str(exc))
            return all_fail('REJECT')
        if wire[1]:
            try:
                check_content(self.rows,q.weights,unframe(q.tag,65534,wire[1]),False,False)
                self.cy='PASS'
            except ValueError as exc:
                self.cy='REJECT';self.reason.append(str(exc))
        if q.mode=='head':
            self.accept=int(len(wire)==3 and wire[2]==b'' and self.cy=='PASS')
            return [],self.cy,self.accept
        parts=partition(q,self.rows)
        if len(parts)!=len(wire)-3 or (not q.shared and wire[2]!=b''):
            return all_fail('REJECT')
        memo=None
        if q.shared:
            if not wire[2]:return all_fail(absence(wire[2]))
            try:
                reader=Reader(unframe(q.tag,65533,wire[2]))
                memo=authenticate(q,sorted({x[2] for x in self.rows}),reader)
                reader.end()
            except (ValueError,InvalidSignature) as exc:
                self.reason.append(str(exc))
                return all_fail('REJECT')
        for j,ids in enumerate(parts):
            self.unit(ids,wire[3+j],j,q.tag,memo)
        result=self.result()
        self.accept=int(self.cy=='PASS' and all(line[8]=='PASS' for line in result[0]))
        return result[0],self.cy,self.accept
    def unit(self,ids,body,num,tag,memo=None):
        if body:
            try:
                new=validate_unit(self.q,self.rows,ids,self.refs,unframe(tag,num,body),memo)
                self.got.update(new)
                return
            except (ValueError,InvalidSignature) as exc:
                self.reason.append(str(exc) or type(exc).__name__)
        for i in ids:self.states[i]=absence(body)
    def request(self):
        require(self.started and not self.closed and self.pending is None and self.rows is not None,'session')
        ids=[i for i in range(len(self.rows)) if i not in self.got]
        require(ids,'nothing missing')
        req=self.q.tag+pack(">H",len(ids))+b''.join(pack(">H",i+1) for i in ids)
        self.pending=(H(req),partition(replace(self.q,order='batch'),self.rows,ids))
        return req
    def complete(self,wire):
        require(not self.closed and self.pending is not None,'no outstanding request')
        tag,parts=self.pending
        self.closed=True
        if len(wire)!=len(parts):return self.result()
        for j,ids in enumerate(parts):
            self.unit(ids,wire[j],j,tag)
        return self.result()

def supply(w,q,request,method='joint',unavailable=None):
    r=Reader(request)
    require(r.get(32)==q.tag,'context')
    ids=[int.from_bytes(r.get(2),'big')-1 for _ in range(int.from_bytes(r.get(2),'big'))]
    rt.ranks_ok(ids,len(q.ranks))
    r.end()
    refs=[]
    rows=c.verify(w.tree.root,q.ranks,c.prove(w.tree,q.ranks)[0],boundary=refs)
    parts=partition(replace(q,order='batch'),rows,ids)
    return [frame(H(request),j,make_unit(w,rows,ix,refs,method,False)[0])
            if rows[ix[0]][2]!=unavailable else b'' for j,ix in enumerate(parts)]
