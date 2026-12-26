"""Audit only immutable archive openings. No current-page point commitments."""
from random import Random
from struct import pack, unpack
from statistics import median
from zlib import compress
from base13 import (N,rt,now,Reader,entries,block,answer,check_content,challenge,output,SEEDS,
                    initial_refs,changes,ORDER,qualify,header,archive_claims,opening,check)
from rank13 import tree,apply,audit,recover,items
from compare12 import Trace

MODE = 13000


def view(pattern,n,seed,width,cap,shuffle=False):
    xs = initial_refs()
    if shuffle:
        Random(seed).shuffle(xs)
    v = tree(xs,cap)
    v.root(cap,N-1)
    ops = list(changes(pattern,n,seed,width))
    mark = ops[-1][2]
    node,root,_,_ = apply(v,N-1,ops,cap)
    for d,i,x in ops:
        xs.pop(d)
        xs.insert(i,x)
    assert items(node)==xs
    return node,root,mark,xs


def parse(refs,r):
    out,groups,offsets = [],{},bytearray()
    for x in refs:
        out.append((r.number(),r.number(),x>>8,r.get(48)))
    for ref,row in sorted(zip(refs,out)):
        groups.setdefault(ref>>8,[]).append(row)
        offsets.append(ref&255)
    return out,groups,bytes(offsets)


def samples(trace,refs):
    data = bytearray()
    for ref in refs:
        b = ref>>8
        row = trace.history[b][ref&255].data
        ident,rev,batch = unpack(">QQQ",row[:24])
        assert b==batch
        data.extend(rt.varint(ident)+rt.varint(rev)+row[24:])
    return bytes(data)


def assemble(trace,snapshot,ranks,weights,make_history):
    node,root,mark,xs = snapshot
    l = trace.log
    refs = [xs[i] for i in ranks]
    cur,sizes = audit(node,ranks)
    records = samples(trace,refs)
    out,groups,slots = parse(refs,Reader(records))
    hist = make_history(list(groups))
    roots = {b:(len(l.archive[b]),l.records[b][60:108]) for b in groups}
    ac = archive_claims(groups,roots,slots)
    pi,ops = opening(ac,[l.archive[b] for b in groups])
    y = answer([block(x[0]%N) for x in out],weights,[list(range(len(out)))])
    wire = l.head+pack(">QHIII",l.seq,l.mode,len(cur),len(hist),mark)+cur+records+hist+pi+y
    detail = dict(hit=len(groups),pages=len(sizes),extra_refs=sum(sizes)-len(ranks),
                  dir_B=len(cur),sample_B=len(records),hist_B=len(hist),ops=ops,total_B=len(wire))
    return wire,detail


def legacy(master,msg,trusted,seq,batches,buf):
    return qualify(master,msg,trusted,seq,batches,buf)[:2]


def inspect(master,trusted,ranks,weights,wire,verify_history=legacy):
    if not ranks or len(ranks)!=len(weights) or not all(0<x<ORDER for x in weights):
        raise ValueError("challenge")
    r = Reader(wire)
    hd = r.get(424)
    seq,m,cl,hl,mark = unpack(">QHIII",r.get(22))
    root,msg = header(master,hd,m)
    refs = recover(root,m-MODE,mark,ranks,r.get(cl))
    out,groups,slots = parse(refs,r)
    verdicts,roots = verify_history(master,msg,trusted,seq,list(groups),r.get(hl))
    check(archive_claims(groups,roots,slots),r.get(48))
    check_content(out,weights,r.get(4256),False,False)
    r.end()
    return verdicts


def measure(trace,snapshot,cap,s):
    ranks,weights = challenge(s)
    l = trace.log
    l.publish(snapshot[1],MODE+cap,len(trace.ops))
    times = []
    for _ in range(3):
        t = now()
        wire,detail = assemble(trace,snapshot,ranks,weights,lambda z:l.packet(z)[0])
        u = now()
        res = inspect(l.master,l.trusted,ranks,weights,wire)
        times.append((u-t,now()-u))
        assert set(res.values())=={"PASS"}
    return dict(**detail,server_ms=median(x for x,y in times),verify_ms=median(y for x,y in times))


def sizes13():
    rows = []
    for n,width in ((512,256),(512,1),(8192,16)):
        for seed in SEEDS:
            for shuffle in (0,1):
                for cap in (4,8,16,32,64,128,256):
                    node,root,mark,xs = view("uniform",n,seed,width,cap,shuffle)
                    for s in (32,452):
                        ranks,_ = challenge(s)
                        proof,sizes = audit(node,ranks)
                        raw,_ = audit(node,ranks,False)
                        refs = recover(root,cap,mark,ranks,proof)
                        assert [xs[i] for i in ranks]==refs==recover(root,cap,mark,ranks,raw,False)
                        rows.append(dict(pairs=n,width=width,seed=seed,shuffle=shuffle,cap=cap,s=s,
                                         pages=len(sizes),extra_refs=sum(sizes)-s,raw_B=len(raw),
                                         zip_B=len(compress(raw,9)),dir_B=len(proof),
                                         zip_codec_B=len(compress(proof,9))))
        output("位置开口",rows)
        print("sizes",n,width,flush=True)


if __name__=="__main__":
    sizes13()
    results = []
    pts = entries()
    for n,width in ((512,256),(512,1),(8192,16)):
        trace = Trace(pts,"uniform",n,41172,width)
        for cap in (16,32,128):
            snap = view("uniform",n,41172,width,cap)
            assert all(trace.history[x>>8][x&255]==trace.model[j] for j,x in enumerate(snap[3]))
            for s in (32,452):
                results.append(dict(pairs=n,width=width,cap=cap,s=s,**measure(trace,snap,cap,s)))
            print(n,width,cap,results[-1]["total_B"],flush=True)
            output("单侧开口审计",results)
