"""Functional cross-checks, synthetic approvals, and fail-closed parsing."""

from struct import pack
from base13 import (entries,initial_refs,changes,N,SEEDS,PATTERNS,challenge,Reader)
from cryptography.exceptions import InvalidSignature
from rank13 import tree,apply,items,witness,replay,audit,recover,stub,demand
from wire13 import Trace,view,assemble,inspect,MODE
from overlay13 import route,descriptor,decode_current
from route13 import spans
from cold13 import issue,compact,expand,verify,reference
from window13 import Windows,verify_window,LAYOUTS


def rejected(f,*args):
    try:
        f(*args)
    except (ValueError,InvalidSignature):
        return
    raise AssertionError(f.__name__)


def changed(x,i):
    return x[:i]+bytes([x[i]^1])+x[i+1:]


def trees():
    tests = 0
    for p in PATTERNS:
        for seed in SEEDS:
            ops = list(changes(p,512,seed,1))
            for n in (1,4,16,128,512):
                seg = ops[:n]
                refs = initial_refs()
                model = list(range(N))
                for d,i,z in seg:
                    model.pop(d)
                    model.insert(i,-1-z)
                ranks = sorted(set(challenge(452)[0]+[0,N-1,seg[-1][1]]))
                prior,fresh,order = route(ranks,seg)
                assert (prior,fresh,order)==spans(ranks,seg)
                a,b = iter(prior),iter(fresh)
                assert [(-1-next(b) if q else next(a)) for q in order]==[model[k] for k in ranks]
                tests += 1
            for cap in (2,7,32,127,256):
                t = tree(refs,cap)
                root = t.root(cap,N-1)
                seen = set()
                v,new,_,_ = apply(t,N-1,ops,cap,seen)
                proof = witness(t,seen)
                assert new==replay(root,N-1,ops,cap,proof)
                assert new==demand(stub(t),root,cap,N-1,ops,proof)[1]
                assert items(v)==[refs[x] if x>=0 else -1-x for x in model]
                data,_ = audit(v,ranks)
                expected = [refs[model[k]] if model[k]>=0 else -1-model[k] for k in ranks]
                assert recover(new,cap,ops[-1][-1],ranks,data)==expected
                rejected(replay,root,N-1,ops,cap,proof[:-1])
                rejected(replay,root,N-1,ops,cap,proof+b"x")
                rejected(replay,root,N-2,ops,cap,proof)
                rejected(recover,new,cap,ops[-1][-1]-1,ranks,data)
                rejected(recover,new,cap,ops[-1][-1],ranks,data+b"x")
                rejected(recover,new,cap,ops[-1][-1],ranks,changed(data,len(data)-1))
                rejected(apply,t,N-1,[(1,0,N-1)],cap)
                rejected(apply,t,N-1,[(N,0,N)],cap)
                rejected(demand,stub(t),root,cap,N-1,ops,b"")
                tests += 1
    print("routing and tree cross-checks",tests)


def credentials_test():
    n = 16
    trace = Trace(entries(),"uniform",n,41172,1)
    snap = view("uniform",n,41172,1,32)
    l = trace.log = issue(trace.log,0,64,64)
    l.publish(snap[1],MODE+32,n)
    ids = [0,1,63,64,66,79]
    raw = l.packet(ids)[0]
    data = compact(l,ids,0,64)
    assert expand(l.master,ids,data,0,64)==raw
    trust = reference(l.trusted,0,64)
    verify64 = verify(0,64)
    args = l.master,l.message,trust,l.seq,ids
    assert set(verify64(*args,data)[0].values())=={"PASS"}
    for i in (0,32,64,100,len(data)-1):
        rejected(verify64,*args,changed(data,i))
    rejected(verify64,*args,data[:-1])
    rejected(verify(0,16),*args,data)
    ranks,weights = challenge(32)
    wire,_ = assemble(trace,snap,ranks,weights,lambda z:compact(l,z,0,64))
    assert set(inspect(l.master,trust,ranks,weights,wire,verify64).values())=={"PASS"}
    cl = int.from_bytes(wire[434:438],"big")
    for pos in (100,442,446,446+cl+5,len(wire)-4320,len(wire)-1):
        rejected(inspect,l.master,trust,ranks,weights,changed(wire,pos),verify64)
    for kind in LAYOUTS:
        obj = Windows(l,kind,16)
        body,_ = obj.send(ids)
        check = verify_window(kind,16)
        ar = l.master,l.message,obj.trust,l.seq,ids
        assert set(check(*ar,body)[0].values())=={"PASS"}
        for off in (2,89,len(body)-1):
            rejected(check,*ar,changed(body,off))
        rejected(check,*ar,body+b"x")
    keep = dict(l.records)
    for q,(safe,invalid,decision) in enumerate(((101,102,"HOLD"),(100,100,"DENY"),(5000,5000,"PASS"))):
        l.status[0] = l.status[0][:-16]+pack(">QQ",safe,invalid)
        l.publish(snap[1],MODE+32,n+1+q)
        current = reference(l.trusted,0,64)
        packet = compact(l,ids,0,64)
        assert keep==l.records and (q==2 or packet!=data)
        rejected(verify64,l.master,l.message,trust,l.seq,ids,packet)
        res,_ = verify64(l.master,l.message,current,l.seq,ids,packet)
        assert res[0]==decision
    ops = list(changes("head",2,41172,1))
    root,data = descriptor(snap[1],N-1,ops)
    rejected(decode_current,root,[0],changed(data,45))
    print("checkpoint, receipt, current page, content, correction and manifest checks OK")


if __name__=="__main__":
    trees()
    credentials_test()
