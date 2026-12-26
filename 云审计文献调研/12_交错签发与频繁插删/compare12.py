"""End-to-end functional comparison. A checkpoint snapshot is an independent fixture."""
from random import Random
from struct import pack, unpack
from statistics import median
from base12 import (N,rt,now,entries,output,block,answer,check_content,prove,verify,Reader)
from admission import Ledger, header, qualify, archive_claims, group
from opening import opening, check, B, ORDER
from paged import Pages, prove_pages, read_pages
from traces import initial, events, add
from joint import archive_body, make
from evidence import World, verify_history
from bench import challenge


class Trace:
    def __init__(self,points,pattern,count,seed,batch):
        self.model = initial(points)
        self.old = make(self.model)
        self.history = {j:self.model[j::64] for j in range(64)}
        self.slots = {i:i//64 for i in range(N)}
        self.log = Ledger()
        self.ops = []
        for j,(d,i) in enumerate(events(pattern,count,seed)):
            leaf = add(points,j,batch)
            self.ops.append((d,i,leaf))
            self.old = rt.change(rt.change(self.old,d,"delete"),i,"insert",leaf)
            self.model.pop(d)
            self.model.insert(i,leaf)
            arc = self.history.setdefault(64+j//batch,[])
            self.slots[N+j] = len(arc)
            arc.append(leaf)
        self.merkle = {b:make(items) for b,items in self.history.items()}
        start = now()
        for b,v in self.history.items():
            self.log.seal(b,v)
        self.seal_ms = now()-start
        self.points = points

    def build(self,m):
        p = Pages(initial(self.points),m)
        for d,i,leaf in self.ops:
            p.edit(d,None)
            p.edit(i,leaf)
        p.confirm(self.model)
        return p


def current_source(trace,ranks,weights):
    ids = [int.from_bytes(trace.model[i].data[:8],"big") for i in ranks]
    return answer([block(i%N) for i in ids],weights,[list(range(len(ranks)))])


def assemble(trace,view,ranks,weights):
    l = trace.log
    if view is None:
        root = trace.old.root
        cur = prove(trace.old,ranks)[0]
        out = verify(root,ranks,cur)
        claims,vecs = [],[]
    else:
        root = view.tree.root
        cur,vecs = prove_pages(view,ranks)
        out,claims = read_pages(root,ranks,cur,view.m)
    assert [rt.leaf(*x) for x in out] == [trace.model[x] for x in ranks]
    groups = group(out)
    slots = bytes(trace.slots[row[0]] for part in groups.values() for row in part)
    prefix,rp,sp,gids = l.packet(groups)
    roots = {b:(len(l.archive[b]),l.records[b][60:108]) for b in groups}
    ac = archive_claims(groups,roots,slots)
    vectors = vecs+[l.archive[b] for b in groups]
    t = now()
    pi,ops = opening(claims+ac,vectors)
    gen = now()-t
    y = current_source(trace,ranks,weights)
    head = l.head+pack(">QHII",l.seq,l.mode,len(cur),len(prefix))
    wire = head+cur+prefix+slots+pi+y
    fact = dict(hit=len(groups),keys=gids,pages=len(claims),dir_B=len(cur),
                log_path_B=rp,status_path_B=sp,records_B=len(prefix)-rp-sp,extra_B=len(prefix),
                archive_B=len(slots)+len(pi),body_B=len(y),total_B=len(wire),ops=ops)
    return wire,fact,claims+ac,vectors,gen


def inspect(master,trusted,ranks,weights,wire,verify_open=check):
    if len(ranks)!=len(weights) or not all(0<x<ORDER for x in weights):
        raise ValueError("challenge")
    t = now()
    r = Reader(wire)
    hd = r.get(424)
    seq,m,cl,pl = unpack(">QHII",r.get(18))
    root,msg = header(master,hd,m)
    cur = r.get(cl)
    if m:
        opened,claims = read_pages(root,ranks,cur,m)
    else:
        opened,claims = verify(root,ranks,cur),[]
    groups = group(opened)
    verdicts,roots,_ = qualify(master,msg,trusted,seq,groups,r.get(pl))
    claims += archive_claims(groups,roots,r.get(len(ranks)))
    mid = now()
    verify_open(claims,r.get(48))
    end = now()
    check_content(opened,weights,r.get(4256),False,False)
    r.end()
    return verdicts,(mid-t,end-mid,now()-end)


def baseline(trace,ranks,weights):
    w = World(trace.merkle,trace.points,64,"near",trace.old)
    t = now()
    proof,_ = prove(trace.old,ranks)
    ref = []
    opened = verify(trace.old.root,ranks,proof,boundary=ref)
    groups = group(opened)
    prefix,_,_, = w.prefix(groups)
    raw,zipped,z,idx = archive_body(trace.merkle,groups,trace.slots,ref)
    packet = min(b"0"+raw,b"1"+zipped,key=len)
    y = current_source(trace,ranks,weights)
    server = now()-t
    times = []
    for _ in range(3):
        start = now()
        from base12 import check_signatures
        check_signatures(w.master,w.ctx,w.tree.root,False,w.head)
        refs = []
        out = verify(trace.old.root,ranks,proof,boundary=refs)
        verdict = verify_history(w.master,w.message,w.trusted,w.seq,out,prefix+packet[1:],
                                 refs=refs if packet[:1]==b"1" else None)
        check_content(out,weights,y,False,False)
        times.append(now()-start)
        assert all(z=="PASS" for z in verdict.values())
    return dict(old_dir_B=len(proof),old_prefix_B=len(prefix),old_archive_B=len(packet),
                old_matches=z.reused,old_B=442+len(proof)+len(prefix)+len(packet)+len(y),
                old_gen_ms=server,old_verify_ms=median(times))


def test_case(trace,view,ranks,weights,compare_direct):
    w = trace.log
    mode = 0 if view is None else view.m
    w.publish(trace.old.root if not mode else view.tree.root,mode,len(trace.ops))
    durations = []
    for rep in range(3):
        t = now()
        wire,fields,claims,vecs,gen = assemble(trace,view,ranks,weights)
        u = now()
        results,(parts,pair,body) = inspect(w.master,w.trusted,ranks,weights,wire)
        v = now()
        assert set(results.values())=={"PASS"}
        durations.append((u-t,v-u,gen,parts,pair,body))
    if compare_direct:
        first = now()
        separate,n = opening(claims,vecs,False)
        direct = now()-first
        assert separate == wire[-4304:-4256]
        check(claims,separate)
    else:
        direct,n = "", ""
    tm = dict(zip(("server_ms","verifier_ms","opening_ms","header_auth_ms","pair_ms","body_ms"),
                  (median(a) for a in zip(*durations))))
    return dict(lanes=mode,**fields,**tm,direct_ops=n,direct_ms=direct)


if __name__ == "__main__":
    pts = entries()
    results = []
    runs = [("uniform",512,256,(0,1,16,256,257,258)),
            ("uniform",512,1,(0,258)),("hot",2048,16,(0,258)),
            ("uniform",8192,16,(0,258))]
    for pattern,num,batch,layouts in runs:
        trace = Trace(pts,pattern,num,41172,batch)
        sizes = (32,452)
        merkle_cases = {s:baseline(trace,*challenge(s)) for s in sizes}
        for m in layouts:
            page = trace.build(m) if m else None
            for s in sizes:
                row = test_case(trace,page,*challenge(s),s==452 and m in (0,258) and batch==256)
                results.append(dict(pattern=pattern,pairs=num,batch=batch,s=s,
                                    **merkle_cases[s],**row,seal_ms=trace.seal_ms))
                print(pattern,num,batch,s,m,results[-1]["old_B"],row["total_B"],
                      round(row["verifier_ms"],1),flush=True)
            output("联合报文",results)
