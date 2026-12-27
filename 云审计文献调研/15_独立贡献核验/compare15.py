"""Four fixed snapshots, one challenge each. Only public fixtures go to the workers."""
import ctypes as ct
import gc
import json
import multiprocessing as mp
import platform
import sys
import tracemalloc
from collections import Counter
from hashlib import sha256
from pathlib import Path
from random import Random
from struct import pack, unpack
from time import perf_counter_ns
from types import FunctionType, SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(next(HERE.parent.glob("13_*"))))
from base13 import entries, rt, N, challenge, Reader, check_content, ORDER
import admission
import compare12 as old
import opening as op
from audit import Context, check_signatures
from evidence import World, group, payload, verify_history
from joint import make, archive_body
from positions import prove, verify
from msm15 import Native, PATH

S = 452
SIZES = {"long": [256]*3, "mixed": [256,128,64,32,16]+[1]*16+[256],
         "single": [1]*768}
METHODS = ("direct", "batch", "joint", "merkle")


def digest(raw):
    return sha256(raw).hexdigest()


def elapsed(t):
    return (perf_counter_ns()-t)/1e6


def archive(case, pts):
    if case == "old":
        tr = old.Trace(pts, "uniform", 512, 41172, 1)
    else:
        # Independent complete files. Batch boundaries fixed before the challenge.
        tr = SimpleNamespace(log=admission.Ledger(), history={}, model=[], slots={}, ops=[])
        for b, n in enumerate(SIZES[case]):
            batch = []
            for j in range(n):
                i = len(tr.model)
                leaf = rt.leaf(i, 0, b, pts[i])
                tr.slots[i] = j
                tr.model.append(leaf)
                batch.append(leaf)
            tr.history[b] = batch
            tr.log.seal(b, batch)
        tr.old = make(tr.model)
        tr.merkle = {b: make(rows) for b, rows in tr.history.items()}
    tr.log.publish(tr.old.root, 0, len(tr.ops))
    return tr


def sample(tr):
    ranks, alpha = challenge(S)
    if len(tr.model) != N:
        ranks = sorted(Random(90210).sample(range(len(tr.model)), S))
    opened = [unpack(">QQQ48s", tr.model[k].data) for k in ranks]
    hit = group(opened)
    gids = {int.from_bytes(tr.log.records[b][2:4], "big") for b in hit}
    counts = Counter()
    for b, rows in hit.items():
        for row in rows:
            j = tr.slots[row[0]]
            assert tr.history[b][j].data == rt.leaf(*row).data
            counts[len(tr.history[b])] += 1
    info = dict(N=len(tr.model), s=S, batches=len(hit), credentials=len(gids),
                widths=dict(Counter(map(len,tr.history.values()))),
                hit_widths=dict(Counter(len(tr.history[b]) for b in hit)),
                sample_by_width=dict(counts), rank_seed=90210, weight_seed=1997+S,
                sample_digest=digest(b"".join(pack(">II", k, row[0])+a.to_bytes(32,"big")
                                             for k,row,a in zip(ranks,opened,alpha))))
    if len(tr.model) == N:
        assert counts == {256:441, 1:11} and len(hit) == 75 and len(gids) == 64
    return ranks, alpha, info


def merkle_fixture(tr):
    # Separate counterfactual archive. Same keys, clocks, ticket table and logical X.
    w, l = World.__new__(World), tr.log
    w.master, w.seq, w.status, w.records = l.master, l.seq, l.status, {}
    ctx = l.owner.context(3, len(tr.ops), bytes(32), rt.digest(b"root15-merkle"))
    root = tr.old.root
    w.message = ctx.message(l.master, root, False)
    w.head = (pack(">QQQQ",ctx.user,ctx.generation,ctx.period,ctx.seq)+ctx.prev+
              ctx.operation+ctx.credential+root+l.owner.sign(ctx,root))
    assert len(w.head) == 424
    for b, raw in l.records.items():
        slot, g, lo, hi = unpack(">HHQQ",raw[:20])
        cred = w.status[g]
        start, end = unpack(">QQ",cred[128:144])
        root = tr.merkle[b].root
        msg = payload(w.master,g,slot,b,cred[:128],start,end,lo,raw[20:52],root)
        key = l.signers[g]
        u = key.user.sign(b"first"+msg)
        w.records[b] = raw[:52]+root+u+key.extra.sign(b"second"+msg+u)
    w.checkpoint()
    assert w.auth[-1] == l.auth[-1]
    return w


def merkle_generate(tr, ranks, weights):
    w, refs = tr.world, []
    cur = prove(tr.old,ranks)[0]
    rows = verify(tr.old.root,ranks,cur,boundary=refs)
    assert [rt.leaf(*x) for x in rows] == [tr.model[k] for k in ranks]
    groups = group(rows)
    prefix = w.prefix(groups)[0]
    start = perf_counter_ns()
    raw, zipped, _, _ = archive_body(tr.merkle,groups,tr.slots,refs)
    part = min(b"0"+raw,b"1"+zipped,key=len)
    opening_ms = elapsed(start)
    y = old.current_source(tr,ranks,weights)
    head = w.head+pack(">QHII",w.seq,15,len(cur),len(prefix))
    wire = head+cur+prefix+part+y
    return wire, dict(dir_B=len(cur), extra_B=len(prefix), archive_B=len(part),
                      total_B=len(wire), ops=None), None, None, opening_ms


def merkle_verify(master, trusted, ranks, weights, wire):
    if len(ranks)!=len(weights) or not all(0 < k < ORDER for k in weights):
        raise ValueError("challenge")
    r = Reader(wire)
    hd = r.get(424)
    seq, mode, d, h = unpack(">QHII",r.get(18))
    ctx = Context(*unpack(">QQQQ",hd[:32]),hd[32:64],hd[64:96],hd[96:128])
    if mode != 15 or ctx.operation != rt.digest(b"root15-merkle"):
        raise ValueError("mode")
    root, refs = hd[128:168], []
    check_signatures(master,ctx,root,False,hd[168:])
    rows = verify(root,ranks,r.get(d),boundary=refs)
    prefix, selector = r.get(h), r.get(1)
    if selector not in (b"0",b"1"):
        raise ValueError("format")
    tail = r.get(len(wire)-r.pos-4256)
    out = verify_history(master,ctx.message(master,root,False),trusted,seq,rows,prefix+tail,
                         refs=refs if selector==b"1" else None)
    check_content(rows,weights,r.get(4256),False,False)
    r.end()
    return out


def publish_params():
    return ([p.compress() if p is not None else None for p in op.L],
            [p.compress() for p in op.R], op.PARAM_ID)


def restore_params(params):
    left, right, ident = params
    op.L = [op.decode(x) if x is not None else None for x in left]
    op.R = [op.G2.uncompress(x) for x in right]
    op.G, op.H = op.L[0], op.R[0]
    op.PARAM_ID = admission.PARAM_ID = ident
    assert publish_params() == params
    assert sha256(b"12-v1"+b"".join(x for x in left+right if x)).digest() == ident


def rss_peak():
    if sys.platform != "win32":
        import resource
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*(1 if sys.platform=="darwin" else 1024)
    class Info(ct.Structure):
        _fields_ = [("cb",ct.c_uint32),("fault",ct.c_uint32),("peak",ct.c_size_t),
                    ("tail",ct.c_size_t*8)]
    h = ct.windll.kernel32.GetCurrentProcess
    h.restype = ct.c_void_p
    info = Info()
    info.cb = 8+8*ct.sizeof(ct.c_size_t)
    if not ct.windll.psapi.GetProcessMemoryInfo(ct.c_void_p(h()),ct.byref(info),info.cb):
        raise ct.WinError()
    return info.peak


def tracked(call):
    gc.collect()
    tracemalloc.start()
    try:
        call()
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def worker(pipe, tr, params, ranks, alpha, mode, repetitions):
    restore_params(params)
    if mode == "merkle":
        w = tr.world
        generate = lambda: merkle_generate(tr,ranks,alpha)
        check = lambda wire: merkle_verify(w.master,w.trusted,ranks,alpha,wire)
    else:
        native = Native()
        def prove_as(claims,vecs):
            return native.prove(mode,claims,vecs)
        assemble = FunctionType(old.assemble.__code__,dict(vars(old),opening=prove_as))
        generate = lambda: assemble(tr,None,ranks,alpha)
        w = tr.log
        check = lambda wire: old.inspect(w.master,w.trusted,ranks,alpha,wire)[0]
    gc.collect()
    before = rss_peak()
    trials = []
    for _ in range(repetitions):
        st = perf_counter_ns()
        wire, parts, claims, vecs, opening_ms = generate()
        ms = elapsed(st)
        start = perf_counter_ns()
        result = check(wire)
        verify_ms = elapsed(start)
        assert result and set(result.values()) == {"PASS"}
        trials.append([round(x,4) for x in (opening_ms,ms,verify_ms)])
    after = rss_peak()
    row = dict(method=mode, trials_ms=trials, proc_before_B=before, proc_peak_B=after,
               gen_alloc_peak_B=tracked(generate), verify_alloc_peak_B=tracked(lambda:check(wire)),
               sizes_B=[parts[k] for k in ("dir_B","extra_B","archive_B","total_B")],
               terms=parts["ops"], wire_sha=digest(wire), y_sha=digest(wire[-4256:]),
               verdicts=result)
    if mode != "merkle":
        pi = wire[-4304:-4256]
        row.update(pi=pi.hex(), calls=native.calls, scratch_B=native.used, reserved_B=native.capacity)
        if mode=="direct":
            t = perf_counter_ns()
            ref, n = op.opening(claims,vecs,False)
            row["pyblst_open_ms"] = round(elapsed(t),4)
            assert (ref,n) == (pi,parts["ops"])
            assert op.opening(claims,vecs,True)[0] == pi
    pipe.send(row)
    pipe.close()


def run(case, pts, repetitions):
    tr = archive(case,pts)
    ranks, alpha, info = sample(tr)
    tr.world = merkle_fixture(tr)
    # Strip all signing keys and unused construction objects before spawn.
    del tr.log.owner, tr.log.signers, tr.history, tr.ops
    if hasattr(tr,"points"):
        del tr.points
    ctx = mp.get_context("spawn")
    rows = []
    for mode in METHODS:
        read, write = ctx.Pipe(duplex=False)
        p = ctx.Process(target=worker,args=(write,tr,publish_params(),ranks,alpha,mode,repetitions))
        p.start()
        write.close()
        try:
            rows.append(read.recv())
        finally:
            read.close()
            p.join()
        assert not p.exitcode
    assert len({r["wire_sha"] for r in rows[:3]}) == 1
    assert len({r["pi"] for r in rows[:3]}) == 1
    assert len({r["y_sha"] for r in rows}) == 1
    assert all(r["verdicts"] == rows[0]["verdicts"] for r in rows)
    assert len(rows[0]["verdicts"]) == info["batches"]
    if case == "old":
        assert [r["sizes_B"][-1] for r in rows]==[127411]*3+[188315]
    for r in rows:
        del r["verdicts"]
    return dict(case=case, **info, same_pi_and_wire=True, all_pass_same_y=True, rows=rows)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O")
    fixtures = entries()
    cases = sys.argv[1:] or ["old",*SIZES]
    print(json.dumps(dict(python=platform.python_version(), platform=platform.platform(),
                          blst_sha=digest(PATH.read_bytes()), params=op.PARAM_ID.hex(),
                          times="opening,generate,verify in ms",
                          sizes="directory,qualification,archive,total in B")),flush=True)
    for case in cases:
        print(json.dumps(run(case,fixtures,3),separators=(",",":")),flush=True)
