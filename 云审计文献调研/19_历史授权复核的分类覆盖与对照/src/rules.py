"""Independent R19 packet strategies. All signature and commitment checks come from R18."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import base
import protocol as P
from protocol import *
from dataclasses import replace
from collections import Counter

class Request(Query):
    def wire(self):
        if self.order not in ('whole','subset'):
            return super().wire()
        require(not self.shared,'shared mode')
        # Two unused one-byte order codes in the fixed R18 transcript.
        raw=Query.wire(replace(self,order='sorted'))
        return raw[:52]+bytes([3 if self.order=='whole' else 4])+raw[53:]

def groups(q,rows,omit=()):
    if q.order=='whole':
        by=P.partition(replace(q,order='batch'),rows)
        a=[[] for _ in range(min(q.h,len(by)))]
        for ids in sorted(by,key=lambda v:(-len(v),rows[v[0]][2])):
            min(a,key=len).extend(ids)
        return a
    if q.order=='subset':
        part=[i for i,x in enumerate(rows) if x[2] not in omit]
        return [part] if part else []
    return P.partition(q,rows)

def plan(q,name):
    order,h,share={'global':('cycle',1,False),'sorted':('sorted',4,False),
                   'batch':('batch',1,False),'whole':('whole',4,False),
                   'cycle':('cycle',4,False),'shared':('sorted',4,True),
                   'subset':('subset',1,False)}[name]
    return Request(q.J,q.mode,q.sid,q.ranks,q.weights,h,order,share)

def directory(w,q):
    proof=c.prove(w.tree,q.ranks)[0]
    refs=[]
    rows=c.verify(w.tree.root,q.ranks,proof,boundary=refs)
    return proof,rows,refs

def unique(xs):
    return sorted(set(xs))

def generate19(w,q,absent=(),early=False):
    """Fixed late runs include total construction. Early runs never open an absent batch."""
    if not early and q.order not in ('whole','subset'):
        return P.generate(w,q)[0]
    proof,rows,refs=directory(w,q)
    tag=q.tag
    y=answer([source(FILE,i,r) for i,r,b,d in rows],q.weights,[list(range(len(rows)))])
    omitted=unique(absent) if q.order=='subset' else []
    hit={x[2] for x in rows}
    require(set(omitted)<=hit,'non-hit')
    pre=b''
    if q.order=='subset':
        pre=frame(tag,65532,pack('>H',len(omitted))+b''.join(pack('>H',b) for b in omitted))
        tag=H(tag+pre)
    elif q.shared and not set(absent).intersection(hit):
        pre=frame(tag,65533,w.prefix(sorted(hit)))
    out=[frame(q.tag,65535,w.header+proof),frame(q.tag,65534,y),pre]
    for j,ids in enumerate(groups(q,rows,omitted)):
        unavailable=any(rows[i][2] in absent for i in ids)
        out.append(b'' if unavailable else frame(tag,j,make_unit(w,rows,ids,refs,'joint',q.shared)[0]))
    return out

class Verify(Session):
    """No access to world, class labels, failure choice or the evaluator."""
    def main(self,wire):
        q=self.q
        if q.order not in ('whole','subset'):
            return super().main(wire)
        require(not self.started and not self.closed,'spent')
        self.started=True
        if not wire or not wire[0]:
            return self.result()
        try:
            self.rows,self.refs=inspect_head(q,wire[0])
        except (ValueError,InvalidSignature):
            self.states=['REJECT']*len(q.ranks)
            return self.result()
        if len(wire)<3:
            return self.result()
        if wire[1]:
            try:
                check_content(self.rows,q.weights,unframe(q.tag,65534,wire[1]),False,False)
                self.cy='PASS'
            except ValueError:
                self.cy='REJECT'
        try:
            tag=q.tag
            omitted=[]
            if q.order=='subset':
                require(bool(wire[2]),'manifest')
                r=Reader(unframe(tag,65532,wire[2]))
                count=unpack('>H',r.get(2))[0]
                require(count<=len(self.rows),'count')
                omitted=[unpack('>H',r.get(2))[0] for _ in range(count)]
                r.end()
                require(omitted==unique(omitted) and set(omitted)<={x[2] for x in self.rows},'manifest')
                tag=H(tag+wire[2])
            else:
                require(wire[2]==b'','unexpected')
            parts=groups(q,self.rows,omitted)
            require(len(wire)==3+len(parts),'range')
        except (InvalidSignature,ValueError):
            self.states=['REJECT']*len(q.ranks)
            return self.result()
        for j,ids in enumerate(parts):
            self.unit(ids,wire[j+3],j,tag)
        self.accept=int(self.cy=='PASS' and len(self.got)==len(self.rows)
                        and all(grade(f)=='PASS' for x,j,f in self.got.values()))
        return self.result()
    def retry_request(self,method):
        if method=='split':
            return self.request()
        require(self.started and self.rows is not None and not self.closed and self.pending is None,'state')
        parts=groups(self.q,self.rows)
        todo=[j for j,ids in enumerate(parts) if all(i not in self.got for i in ids)]
        require(todo and self.q.order!='subset' and not self.q.shared,'unit retry')
        self.pending=[(j,parts[j]) for j in todo]
        return self.q.tag+pack('>H',len(todo))+b''.join(pack('>H',j) for j in todo)
    def finish(self,wire,method):
        if method=='split':
            return self.complete(wire)
        require(self.pending is not None and not self.closed,'state')
        self.closed=True
        require(len(self.pending)==len(wire),'frames')
        for (j,ids),p in zip(self.pending,wire):
            self.unit(ids,p,j,self.q.tag)
        return self.result()

def respond(w,q,raw,method,missing,cache):
    # No verifier observations beyond request bytes. Constant frame order.
    require(raw[:32]==q.tag and len(raw)>=34,'tag')
    n=unpack('>H',raw[32:34])[0]
    require(n>0 and len(raw)==34+2*n,'count')
    ix=list(unpack('>'+str(n)+'H',raw[34:]))
    require(ix==unique(ix),'indices')
    if method=='cache':
        require(ix[-1]<len(cache),'replay')
        return [cache[j] for j in ix]
    _,rows,refs=directory(w,q)
    if method=='split':
        require(ix[0]>0 and ix[-1]<=len(rows),'rows')
        retry=P.partition(replace(q,order='batch'),rows,[i-1 for i in ix])
        tag=H(raw)
        return [b'' if rows[ids[0]][2] in missing else
                frame(tag,j,make_unit(w,rows,ids,refs,'joint',False)[0]) for j,ids in enumerate(retry)]
    parts=groups(q,rows)
    require(ix[-1]<len(parts),'units')
    return [frame(q.tag,j,make_unit(w,rows,parts[j],refs,'joint',False)[0]) for j in ix]
