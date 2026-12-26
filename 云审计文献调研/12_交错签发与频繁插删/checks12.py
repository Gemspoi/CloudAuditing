"""Regression checks for the joint verifier and the resource-constrained schedules."""
import gc
import tracemalloc
from itertools import product
from struct import unpack
from base12 import N, entries, output, rt, check_content, check_signatures, prove, verify
from admission import header, save_cache, load_cache, qualify, group
from compare12 import Trace, assemble, inspect, current_source
from paged import Pages, positions, prove_pages, read_pages
from schedule12 import centers, schedule, calibration
from opening import check
from traces import initial, add, events
from evidence import World, verify_history
from joint import archive_body
from bench import challenge
from cryptography.exceptions import InvalidSignature


def reject(func,*args):
    try:
        func(*args)
    except (InvalidSignature,ValueError):
        return
    raise AssertionError("invalid input accepted")


def exhaustive():
    for mask in range(1,512):
        rows = [[i for i in range(3) if mask>>(3*j+i)&1] for j in range(3)]
        for k,delta in ((1,0),(4,1),(2,5)):
            def expense(cols):
                rest = [[v for v in row if v not in cols] for row in rows]
                return k*(len(cols)+sum(bool(row) for row in rest))+delta*sum(map(len,rest))
            best = min(expense({i for i in range(3) if z>>i&1}) for z in range(8))
            assert expense(centers(rows,k,delta))==best
    print("1533 small graph checks passed")


def view_checks(pts):
    # Independent list model, including wraparound, split, merge, redistribution.
    for mode in (1,16,256,257,258):
        model = initial(pts[:768])
        p = Pages(model,mode)
        for j in range(500):
            model.pop(0)
            p.edit(0,None)
            x = add(pts,j,16)
            model.append(x)
            p.edit(len(model)-1,x)
        p.confirm(model,True)
        assert p.splits and p.merges and p.balance
        print("structure",mode,p.splits,p.merges,p.balance)
    reject(positions,2,b"\x00"+bytes(32),258)
    reject(positions,3,b"\x11"+bytes(9),16)


def peak(f):
    f()
    gc.collect()
    tracemalloc.start()
    f()
    val = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    return val


def oldrun(trace,ranks,w):
    t = World(trace.merkle,trace.points,64,"near",trace.old)
    path = prove(trace.old,ranks)[0]
    refs = []
    g = group(verify(trace.old.root,ranks,path,boundary=refs))
    pre = t.prefix(g)[0]
    raw,zipped,_,_ = archive_body(trace.merkle,g,trace.slots,refs)
    archive = min(b"0"+raw,b"1"+zipped,key=len)
    history = pre+archive[1:]
    y = current_source(trace,ranks,w)

    def run():
        check_signatures(t.master,t.ctx,t.tree.root,False,t.head)
        refs = []
        out = verify(t.tree.root,ranks,path,boundary=refs)
        v = verify_history(t.master,t.message,t.trusted,t.seq,out,history,
                           refs=refs if archive[:1]==b"1" else None)
        check_content(out,w,y,False,False)
        assert set(v.values())=={"PASS"}
    return 442+len(path)+len(pre)+len(archive)+len(y),peak(run)


def verification(trace,view,size,unit):
    l = trace.log
    mode = view.m if view else 0
    l.publish(view.tree.root if view else trace.old.root,mode,512)
    ranks,w = challenge(size)
    wire,_,claims,_,_ = assemble(trace,view,ranks,w)
    if size==32 and mode:
        _,_,cl,pl = unpack(">QHII",wire[424:442])
        root,msg = header(l.master,l.head,mode)
        cur = wire[442:442+cl]
        groups = group(read_pages(root,ranks,cur,mode)[0])
        prefix = wire[442+cl:442+cl+pl]
        v,roots,fresh = qualify(l.master,msg,l.trusted,l.seq,groups,prefix,kind="memo")
        state,tag = save_cache(l.master,"memo",fresh)
        reject(load_cache,l.master,"memo",state,bytes(32))
        reject(load_cache,l.master,"memo",state[:-1],tag)
        saved = load_cache(l.master,"memo",state,tag)
        warm = l.packet(groups,saved)[0]
        assert qualify(l.master,msg,l.trusted,l.seq,groups,warm,saved,"memo")[:2]==(v,roots)
        reject(inspect,l.master,bytes(32),ranks,w,wire)
        reject(inspect,l.master,l.trusted,ranks,w[:-1],wire)
        reject(inspect,l.master,l.trusted,ranks,[0]+w[1:],wire)
        reject(inspect,l.master,l.trusted,ranks,w,wire+b"x")
        reject(inspect,l.master,l.trusted,ranks,w,wire[:-1])
        for offset in (165,431,442,442+cl-1,442+cl,442+cl+pl,-1):
            i = offset%len(wire)
            reject(inspect,l.master,l.trusted,ranks,w,wire[:i]+bytes([wire[i]^1])+wire[i+1:])
        print("checkpoint, challenge, body, slot, cache, framing controls passed")
    for method in ("stream","row","col","cover","cost"):
        callback = check if method=="stream" else lambda c,p:schedule(c,p,method,unit)

        def run():
            verdict,parts = inspect(l.master,l.trusted,ranks,w,wire,callback)
            assert set(verdict.values())=={"PASS"}
        yield dict(s=size,mode=mode,method=method,wire_B=len(wire),python_peak_B=peak(run))


if __name__=="__main__":
    exhaustive()
    points = entries()
    trace = Trace(points,"uniform",512,41172,256)
    data = []
    unit = calibration()
    for size in (32,452):
        b,h = oldrun(trace,*challenge(size))
        data.append(dict(s=size,mode=-1,method="merkle",wire_B=b,python_peak_B=h))
    for view in (None,trace.build(258)):
        for size in (32,452):
            data.extend(verification(trace,view,size,unit))
            print(size,data[-1])
    view_checks(points)
    output("临时内存",data)
