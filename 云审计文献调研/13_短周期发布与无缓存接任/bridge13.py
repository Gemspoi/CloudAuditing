"""Run I, I+II and I+II+III on the same sequence of references. One archive at a time."""
from struct import pack,unpack
from base13 import (entries,initial_refs,changes,N,rt,Reader,challenge,output,ORDER,
                    archive_claims,opening,check,check_content,qualify,header)
from rank13 import tree,apply,items,witness,replay,audit,recover
from overlay13 import descriptor,route,spans,BOUND
from wire13 import Trace,parse,samples,legacy
from compare12 import current_source
from cold13 import issue,compact,reference,verify

MODE,CAP = 14014,32


def check_current(master,trust,wire,ranks,weights,history):
    if not ranks or len(ranks)!=len(weights) or not all(0<x<ORDER for x in weights):
        raise ValueError("weights")
    r = Reader(wire)
    h = r.get(424)
    seq,m,cl,pl = unpack(">QHII",r.get(18))
    if m!=MODE:
        raise ValueError("mode")
    root,msg = header(master,h,m)
    cur = Reader(r.get(cl))
    base = cur.get(40)
    mark,t = unpack(">IH",cur.get(6))
    if t>BOUND:
        raise ValueError("tail")
    ops = [(*unpack(">HH",cur.get(4)),int.from_bytes(cur.get(3),"big")) for _ in range(t)]
    if root!=descriptor(base,mark,ops,b"frozenRef32")[0]:
        raise ValueError("suffix")
    prior,fresh,order = (spans if len(ranks)>=128 else route)(ranks,ops)
    if prior:
        old = iter(recover(base,CAP,mark,prior,cur.get(len(cur.data)-cur.pos)))
    else:
        old = iter(())
    new = iter(fresh)
    cur.end()
    refs = [next(new) if f else next(old) for f in order]
    if len(set(refs))!=len(refs):
        raise ValueError("repeated reference")
    out,groups,slots = parse(refs,r)
    verdicts,roots = history(master,msg,trust,seq,list(groups),r.get(pl))
    check(archive_claims(groups,roots,slots),r.get(48))
    check_content(out,weights,r.get(4256),False,False)
    r.end()
    return verdicts


def run(trace,ops,tail,s):
    ranks,weights = challenge(s)
    base = tree(initial_refs(),CAP)
    root = base.root(CAP,N-1)
    j = len(ops)-tail
    mark = N-1
    if j:
        base,root,_,_ = apply(base,mark,ops[:j],CAP)
        mark = ops[j-1][2]
    suffix = ops[j:]
    state,head = descriptor(root,mark,suffix,b"frozenRef32")
    seen = set()
    proof = b""
    v = base
    if suffix:
        v,expected,_,_ = apply(base,mark,suffix,CAP,seen)
        proof = witness(base,seen)
        assert replay(root,mark,suffix,CAP,proof)==expected
    prior,fresh,order = route(ranks,suffix)
    assert spans(ranks,suffix)==(prior,fresh,order)
    path,sizes = audit(base,prior) if prior else (b"",[])
    old = iter(recover(root,CAP,mark,prior,path) if prior else [])
    latest = iter(fresh)
    refs = [next(latest) if f else next(old) for f in order]
    seq = items(v)
    assert refs==[seq[k] for k in ranks]
    l = trace.log
    l.publish(state,MODE,len(ops))
    body = samples(trace,refs)
    out,groups,slots = parse(refs,Reader(body))
    assert [rt.leaf(*x) for x in out]==[trace.model[i] for i in ranks]
    roots = {b:(len(l.archive[b]),l.records[b][60:108]) for b in groups}
    pi,_ = opening(archive_claims(groups,roots,slots),[l.archive[b] for b in groups])
    y = current_source(trace,ranks,weights)
    cur = head+path
    values = []
    for hist,trust,verify_hist in (
            (l.packet(groups)[0],l.trusted,legacy),
            (compact(l,list(groups),0,1),l.trusted,verify(0,1)),
            (compact(l,list(groups),0,64),reference(l.trusted,0,64),verify(0,64))):
        wire = l.head+pack(">QHII",l.seq,MODE,len(cur),len(hist))+cur+body+hist+pi+y
        verdict = check_current(l.master,trust,wire,ranks,weights,verify_hist)
        assert set(verdict.values())=={"PASS"}
        values.append(len(wire))
    return dict(s=s,tail=tail,settle_B=len(proof),log_B=len(head),path_B=len(path),
                extra_refs=sum(sizes)-len(prior),raw_B=values[0],packed_B=values[1],chain_B=values[2])


if __name__=="__main__":
    pts = entries()
    rows = []
    for n,width in ((512,1),(8192,16)):
        trace = Trace(pts,"uniform",n,41172,width)
        trace.log = issue(trace.log,0,64,64)
        ops = list(changes("uniform",n,41172,width))
        for t in (0,16,64,256):
            for s in (32,452):
                rows.append(dict(pairs=n,width=width,**run(trace,ops,t,s)))
            output("三级联测",rows)
            print(n,t,rows[-1]["chain_B"],flush=True)
