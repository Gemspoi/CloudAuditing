"""Publish each edit pair against a frozen PP page tree. Rebase is a separate cost."""
from statistics import median
from struct import pack,unpack
from base13 import (N,rt,Reader,now,output,DOMAIN,ORDER,entries,changes,challenge,group,
                    archive_claims,header,qualify,opening,check,check_content,inserted)
from wire13 import Trace,samples
from compare12 import current_source
from paged import Pages,prove_pages,read_pages
from traces import initial
from cold13 import issue,compact,reference,verify
from route13 import spans

MODE,BOUND = 14013,512


def encode(op):
    d,i,x = op
    if not (0<=d<N and 0<=i<N and 0<=x<2**18):
        raise ValueError("record")
    return pack(">HH",d,i)+x.to_bytes(3,"big")


def advance(prev,data):
    return rt.digest(b"step13",prev,data)


def descriptor(base,mark,ops,label=b"frozen258"):
    if int.from_bytes(base[:8],"big")!=N or len(base)!=40 or len(ops)>BOUND or not N-1<=mark<2**18:
        raise ValueError("base")
    start = base+pack(">I",mark)
    state = rt.digest(label,DOMAIN,start)
    records = bytearray()
    for op in ops:
        if op[2]<=mark:
            raise ValueError("new reference")
        mark = op[2]
        data = encode(op)
        records.extend(data)
        state = advance(state,data)
    return rt.ref(N,rt.digest(b"end13",rt.u(len(ops)),state)),start+pack(">H",len(ops))+records


def route(ranks,ops):
    rt.ranks_ok(ranks,N)
    prior,fresh,order = [],[],[]
    for k in ranks:
        for d,i,x in reversed(ops):
            if k==i:
                fresh.append(x)
                order.append(True)
                break
            k -= int(k>i)
            k += int(k>=d)
        else:
            prior.append(k)
            order.append(False)
    if prior:
        rt.ranks_ok(prior,N)
    return prior,fresh,order


def decode_current(root,ranks,cur):
    r = Reader(cur)
    base = r.get(40)
    mark,n = unpack(">IH",r.get(6))
    if n>BOUND:
        raise ValueError("log limit")
    ops = [(*unpack(">HH",r.get(4)),int.from_bytes(r.get(3),"big")) for _ in range(n)]
    if root!=descriptor(base,mark,ops)[0]:
        raise ValueError("edit log")
    prior,fresh,order = (spans if len(ranks)>=128 else route)(ranks,ops)
    length = int.from_bytes(r.get(4),"big")
    path = r.get(length)
    old,claims = read_pages(base,prior,path,258) if prior else ([],[])
    if not prior and path:
        raise ValueError("unexpected path")
    opened,positions = [],{}
    ai,bi = iter(old),iter(fresh)
    for is_new in order:
        if is_new:
            ref = next(bi)
            x = (r.number(),r.number(),ref>>8,r.get(48))
            slot = ref&255
        else:
            x = next(ai)
            slot = r.get(1)[0]
            if ((x[2]<<8)|slot)>mark:
                raise ValueError("old allocation")
        if x in positions:
            raise ValueError("duplicate revision")
        positions[x] = slot
        opened.append(x)
    r.end()
    by_batch = group(opened)
    slots = bytes(positions[x] for part in by_batch.values() for x in part)
    return opened,by_batch,slots,claims


def inspect(master,trust,wire,ranks,weights,history):
    if len(ranks)!=len(weights) or not all(0<x<ORDER for x in weights):
        raise ValueError("challenge")
    r = Reader(wire)
    h = r.get(424)
    seq,m,cl,pl = unpack(">QHII",r.get(18))
    if m!=MODE:
        raise ValueError("layout")
    root,msg = header(master,h,m)
    out,groups,slots,claims = decode_current(root,ranks,r.get(cl))
    results,roots = history(master,msg,trust,seq,list(groups),r.get(pl))
    check(claims+archive_claims(groups,roots,slots),r.get(48))
    check_content(out,weights,r.get(4256),False,False)
    r.end()
    return results


def test(trace,frozen,mark,ops,s):
    ranks,weights = challenge(s)
    l = trace.log
    root,head = descriptor(frozen.tree.root,mark,ops)
    l.publish(root,MODE,len(trace.ops))
    times = []
    for _ in range(5):
        t = now()
        prior,fresh,order = route(ranks,ops)
        times.append(now()-t)
    t = now()
    fast = []
    for _ in range(5):
        t = now()
        result = spans(ranks,ops)
        fast.append(now()-t)
        assert result==(prior,fresh,order)
    t = now()
    path,vecs = prove_pages(frozen,prior) if prior else (b"",[])
    cur = bytearray(head+pack(">I",len(path))+path)
    added = iter(fresh)
    for k,v in zip(ranks,order):
        if v:
            cur.extend(samples(trace,[next(added)]))
        else:
            cur.append(trace.slots[int.from_bytes(trace.model[k].data[:8],"big")])
    out,groups,slots,claims = decode_current(root,ranks,bytes(cur))
    assert [rt.leaf(*x) for x in out]==[trace.model[i] for i in ranks]
    hist = compact(l,list(groups),0,64)
    roots = {b:(len(l.archive[b]),l.records[b][60:108]) for b in groups}
    ac = archive_claims(groups,roots,slots)
    pi,count = opening(claims+ac,vecs+[l.archive[b] for b in groups])
    y = current_source(trace,ranks,weights)
    wire = l.head+pack(">QHII",l.seq,MODE,len(cur),len(hist))+cur+hist+pi+y
    server = now()-t
    t = now()
    verdict = inspect(l.master,reference(l.trusted,0,64),wire,ranks,weights,verify(0,64))
    elapsed = now()-t
    assert set(verdict.values())=={"PASS"}
    return dict(s=s,tail=len(ops),new_hits=len(fresh),hit=len(groups),pages=len(claims),
                header_log_B=len(head)+4,path_B=len(path),dir_slots_B=len(cur),
                hist_B=len(hist),total_B=len(wire),route_ms=median(times),span_ms=median(fast),ops=count,
                server_ms=server,verify_ms=elapsed)


if __name__=="__main__":
    pts = entries()
    rows = []
    for n,width in ((512,1),(8192,16)):
        trace = Trace(pts,"uniform",n,41172,width)
        trace.log = issue(trace.log,0,64,64)
        ops = list(changes("uniform",n,41172,width))
        frozen = Pages(initial(pts),258)
        cursor = 0
        for tail in (512,256,128,64,16,4,1,0):
            if tail%width:
                continue
            while cursor<n-tail:
                d,i,leaf = trace.ops[cursor]
                frozen.edit(d,None)
                frozen.edit(i,leaf)
                cursor += 1
            mark = inserted(cursor-1,width) if cursor else N-1
            for s in (32,452):
                row = test(trace,frozen,mark,ops[cursor:],s)
                rows.append(dict(pairs=n,width=width,**row))
            print(n,tail,rows[-1]["total_B"],flush=True)
            output("基准页与编辑记录",rows)
