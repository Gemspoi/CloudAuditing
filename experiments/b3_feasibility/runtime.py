"""Bindings and counters for the existing public test environment."""
from pathlib import Path
from time import perf_counter_ns as tick
from struct import pack, unpack
import os, sys, hashlib, platform, json
from random import Random
from types import SimpleNamespace as NS
from copy import copy
from collections import Counter
from dataclasses import replace

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
if not __debug__:
    raise SystemExit("assertions required")
os.environ.setdefault('BLST15', str(ROOT/'.build/round15/native/blst.dll'))
sys.path.insert(0, str(ROOT/'.build/round10/lib'))
sys.path.insert(0, str(ROOT/'CloudAuditingDraft/review22'))
import compare as old
from compare import b, p, native, oracle, F, H, content
import protocol21, audit, cached
from theory import N, S, SEED, WIDTHS, CORRECT, MS, RATIOS, REPS, ROUNDS, ROUTES, order, allocation

BB = b.key("b3-bb-test")
BBPK = b.pk(BB)
OPS = Counter()


class CounterKey:
    @staticmethod
    def from_public_bytes(raw):
        OPS['verify'] += 1
        return b.Public.from_public_bytes(raw)


def count():
    # Hook actual calls. Use an independent pass/fail check against the formula.
    p.Public = CounterKey
    def wrap(obj, name, op):
        fn = getattr(obj, name)
        def measured(*args):
            OPS[op] += 1
            if op.startswith("msm"):
                OPS[op+'_terms'] += len(args[1])
            return fn(*args)
        setattr(obj, name, measured)
    wrap(native, 'miller_loop', 'ml')
    wrap(native, 'final_verify', 'fe')
    wrap(native.M1, 'run', 'msm1')
    wrap(native.M2, 'run', 'msm2')
    add = b.engine.add_msm
    def observe(acc, coeff):
        terms = add(acc, coeff)
        OPS['open_terms'] += terms
        OPS['open_msm'] += int(terms > 0)
        return terms
    b.engine.add_msm = observe
    # Only the PP equation calls one external G1 scalar multiplication.
    class Point:
        def __init__(self, point):
            self.point = point
        def scalar_mul(self, x):
            OPS['e1'] += 1
            return self.point.scalar_mul(x)
        def __getattr__(self, name):
            return getattr(self.point, name)
    if isinstance(b.op.L, tuple):
        b.op.L = list(b.op.L)
    b.op.L[1] = Point(b.op.L[1])


def challenge(w, seed, ranks=None, h=1):
    q = p.challenge(w, seed, min(S, len(w.live)), order='sorted', h=h)
    return replace(q, ranks=tuple(ranks)) if ranks is not None else q


def archive(w, delegated=False):
    rows = [b.data(x) for batch in w.hist.values() for x in batch]
    index = {old.key(x)[:3]: x for x in rows}
    assert len(index) == len(rows)
    hist = old.History(**{a: getattr(w, a) for a in
                "mode positions trees vectors records status log policy".split()}, index=index)
    if delegated:
        hist.records, hist.log = w.receipts, w.receipt_tree
    return hist


def client_parts(route, v, hist, q):
    from prototype import Direct, Independent, Compact
    split = route.startswith('B1')
    if route == 'B0':
        server = old.Service(v, None, False)
        server.issue = lambda parts, tag: []
        return server, p.Session(q)
    if route.startswith('B3') or route == 'B1-compact':
        server = Compact(v, hist, split)
        client = Independent(q) if split else Direct(q)
        client.delegated = server.delegated = route == 'B3-A'
        return server, client
    return old.Service(v, hist, split), old.LogAudit(q) if split else p.Session(q)


def bundle(worlds, blobs):
    saved = {}
    for route in ROUTES:
        mode = 'head' if route == 'B0' else 'pp' if route.endswith('PP') else 'tree'
        if mode not in worlds:
            continue
        w = worlds[mode]
        a = route == 'B3-A'
        J = w.J if not a else w.J[:32]+w.receipt_tree[-1][0]+w.J[64:]
        v = NS(J=J, mode=mode, header=w.header, blocks=blobs, tree=w.tree)
        if (mode, a) not in saved:
            saved[mode, a] = archive(w, a)
        yield route, (v, saved[mode, a])


def pin(v, route, seed, floor, version):
    """Fresh nonce, suite and floor on the request. Return signed J and N."""
    domain = {'tree':b'T', 'head':b'H', 'pp':b'P'}[v.mode]
    if route == 'B3-A':
        domain = b'A'
    t = tick()
    req = H(b'bb'+pack('>Q', seed)+route.encode())[:16]+F+pack('>QQ', version, floor)+domain
    ready = tick()
    assert req[16:48] == F and req[64:] == domain
    b.require(int.from_bytes(v.header[33:41],'big') == version and
              int.from_bytes(v.J[-8:],'big') >= floor, 'not available')
    buf = v.J+v.header[41:49]
    rep = buf+BB.sign(b'pin'+req+buf)
    sent = tick()
    b.Public.from_public_bytes(BBPK).verify(rep[112:], b'pin'+req+rep[:112])
    b.require(len(rep) == 176 and int.from_bytes(rep[96:104],'big') >= floor, 'stale')
    assert len(req) == 65 and int.from_bytes(rep[104:112],'big') == v.tree.size
    end = tick()
    return rep[:104], dict(bb_ns=sent-ready, pin_ns=ready-t+end-sent,
                           bb_up=len(req), bb_down=len(rep), bb_sign=1, pin_verify=1)


def dataset(widths):
    hist, nodes, blobs = {}, [], {}
    for k, width in enumerate(widths):
        hist[k] = []
        for _ in range(width):
            i = len(nodes)
            x = native.leaf(i, 0, k)
            blobs[i, 0] = content.block(i)
            hist[k].append(x)
            nodes.append(x)
    live = [nodes[i] for i in order(len(nodes))]
    return (hist, live, b.c.make(live)), blobs


def build(layout, gcount, mode='tree'):
    """Use original archive routines for trees, PP, header, and signature suite.
    Re-issue test records for the chosen credential assignment before publication."""
    w = p.Archive("b3", mode, layout_data=layout)
    if mode == 'head':
        return w
    old_records = w.records
    w.status, w.records, w.truth, w.reservations = {}, {}, {}, {}
    for k in w.hist:
        a = k % gcount
        x, y = b.key(('s', a)), b.key(('a', a))
        if a not in w.status:
            ticket = p.tickets(a, b.pk(x), b.pk(y), 50, 5000, F, 1)
            w.status[a] = b.pk(x)+b.pk(y)+b.authority.sign(ticket)+F+pack('>BQQQQ',1,50,5000,5000,5000)
        L = 100+4*k
        nu, root = old_records[k][20:52], old_records[k][52:-128]
        w.reservations[k] = a, L, nu, root
        prefix = pack('>HHQQ', k, a, L, L+2)+nu+root
        w.records[k] = prefix+p.sign2(p.issue(mode, k, prefix, w.status[a]), x, y)
        w.truth[k] = a, L, L+2, 50, 5000, 1
    w.log = b.merkle(b.R, b.LOG_N, w.records)
    w.reset()
    return w


def register_all(w):
    from prototype import RA, register
    receipts = {}
    times = Counter()
    OPS.clear()
    for k, rec in w.records.items():
        a, L, nu, root = w.reservations[k]
        v = w.status[a]
        t = tick()
        b.require(k not in receipts, 'duplicate')
        if w.mode == 'tree':
            receipts[k] = register(k, rec, v, w.reservations[k], L+2)
        else:
            from prototype import check_ticket
            b.require(rec[:-128] == pack('>HHQQ', k,a,L,L+2)+nu+root, 'reservation')
            check_ticket(a, v)
            p.check2(v[:64], p.issue('pp', k, rec[:-128], v), rec[-128:])
            receipts[k] = b''
        times['bb_checks_ns'] += tick()-t
    assert OPS['verify'] == 3*len(receipts)
    t = tick()
    w.log = b.merkle(b.R, b.LOG_N, w.records)
    times['log_ns'] = tick()-t
    if w.mode == 'tree':
        t = tick()
        w.receipts = receipts
        w.receipt_tree = b.merkle(RA, b.LOG_N, receipts)
        times['receipt_tree_ns'] = tick()-t
    times.update(verify=OPS['verify'], batches=len(receipts),
                 registration_up=sum(len(x)+193 for x in w.records.values()),
                 archive_bytes=sum(map(len,w.records.values())),
                 receipt_bytes=sum(map(len, receipts.values())))
    return dict(times)


def meta():
    return dict(python=sys.version, os=platform.platform(), cpu=os.getenv('PROCESSOR_IDENTIFIER'),
                logical_cpus=os.cpu_count(), pyblst=old.md.version('pyblst'),
                cryptography=old.md.version('cryptography'), blst=H(Path(os.environ['BLST15']).read_bytes()).hex(),
                params=b.op.PARAM_ID.hex(), file=F.hex(), N=N, s=S, d=133, Q=256, reps=REPS,
                seed=SEED, ms=MS, ratio=RATIOS, rounds=ROUNDS, mode='single-thread per worker',
                units='bytes, ns', commit_base='9264a0c', widths=WIDTHS, correction=CORRECT)


def write(fp, item):
    fp.write(json.dumps(item, sort_keys=True, separators=(',',':'))+'\n')
