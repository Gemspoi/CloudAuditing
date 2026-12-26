"""Synthetic, pinned time and authorization service. Real Ed25519 and Merkle checks.
No secret leakage experiment, consensus, timestamp server or real incident data.
"""
from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
from secrets import token_bytes
from struct import pack, unpack
from common import N, Reader, rt
from audit import FILE, PARAMS, Issuer, Public, credentials, check_signatures, check_content, answer
from content import block, ORDER
from history import path
from positions import prove, verify

BATCHES, LOG_N, GRANTS = 64, 1024, 256
SCOPE = b"audit11-write-whole-file" + FILE + PARAMS
R, S = b"log", b"status"
RECORD, STATUS = 220, 160


def merkle(domain, n, rows):
    # Other slots are opaque commitments. This fixture does not execute unrelated events.
    bottom = [rt.digest(b"v", domain, rt.u(i), rows[i]) if i in rows
              else rt.digest(b"opaque", domain, rt.u(i)) for i in range(n)]
    layers = [bottom]
    while len(layers[-1]) > 1:
        x = layers[-1]
        layers.append([rt.digest(b"n", domain, x[i], x[i+1]) for i in range(0, len(x), 2)])
    return layers


def siblings(layers, indices):
    out = bytearray()
    for level in layers[:-1]:
        parents = sorted({i//2 for i in indices})
        for child in indices:
            if child ^ 1 not in indices:
                out.extend(level[child ^ 1])
        indices = parents
    return bytes(out)


def rebuild(domain, n, leaves, r):
    rt.ranks_ok(sorted(leaves), n)
    data = {i: rt.digest(b"v", domain, rt.u(i), raw) for i, raw in leaves.items()}
    while n > 1:
        up = {}
        for p in sorted({i//2 for i in data}):
            l = data[2*p] if 2*p in data else r.get(32)
            rr = data[2*p+1] if 2*p+1 in data else r.get(32)
            up[p] = rt.digest(b"n", domain, l, rr)
        n //= 2
        data = up
    return data[0]


def branch(domain, n, items, r, single):
    if not single:
        return rebuild(domain, n, items, r)
    roots = {rebuild(domain, n, {i: items[i]}, r) for i in sorted(items)}
    if len(roots) != 1:
        raise ValueError("inconsistent roots")
    return roots.pop()


def classify(start, expiry, safe, invalid, lo, hi):
    # Signing time belongs to [lo, hi]. Known valid [start, safe).
    if not (start <= safe <= invalid <= expiry and lo <= hi):
        raise ValueError("timeline")
    if start <= lo and hi < safe:
        return "PASS"
    if hi < start or lo >= invalid:
        return "DENY"
    return "HOLD"


def payload(master, gid, slot, b, ticket, start, expiry, lo, rnd, root):
    return (SCOPE + master + pack(">HHQQQQ", gid, slot, b, start, expiry, lo)
            + rt.digest(b"ticket", ticket) + rnd + root)


def identity(gid):
    return 10 + gid % 8


def group(opened):
    by_batch = defaultdict(list)
    for x in opened:
        by_batch[x[2]].append(x)
    return {b: sorted(by_batch[b]) for b in sorted(by_batch)}


def mk_archives(points, retention):
    # The active and retired leaves match the round-10 fixture.
    def make(xs):
        if len(xs) == 1:
            return xs[0]
        m = len(xs)//2
        return rt.join(make(xs[:m]), make(xs[m:]))

    archives = {}
    for b in range(BATCHES):
        ids = range(b, N, BATCHES)
        active = [rt.leaf(i, 0, b, points[i]) for i in ids]
        retired = [rt.leaf(i+N, 0, b, points[N-1-i]) for i in ids]
        if retention == "alternating":
            nodes = [item for both in zip(active, retired) for item in both]
        elif retention == "suffix":
            nodes = active + retired
        elif retention == "all":
            nodes = active
        else:
            raise ValueError("retention")
        archives[b] = make(nodes)
    return archives


def archive_bytes(archives, groups, retention):
    out = bytearray()
    slots = 0
    for b, rows in groups.items():
        ids = [x[0] // BATCHES * (1 + (retention == "alternating")) for x in rows]
        old = path(archives[b], ids)
        offsets = b"".join(map(rt.varint, ids))
        slots += len(offsets)
        out.extend(offsets + old[8*len(ids):])
    return bytes(out), slots


def check_archive(root, rows, r, refs=None):
    n = unpack(">Q", root[:8])[0]
    if not rows or len(rows) > n:
        raise ValueError("archive count")
    slots = [r.number() for x in rows]
    rt.ranks_ok(slots, n)

    def walk(size, low, a, b):
        if a == b:
            if refs is not None and r.bit():
                k = r.number()
                if k >= len(refs) or refs[k][:8] != rt.u(size):
                    raise ValueError("cross-tree reference")
                return refs[k]
            return rt.ref(size, r.get(32))
        if size == 1:
            if slots[a] != low or b != a+1:
                raise ValueError("original slot")
            return rt.leaf(*rows[a]).root
        mid = low + size//2
        j = bisect_left(slots, mid, a, b)
        return rt.ref(size, rt.digest(b"I", walk(size//2, low, a, j),
                                      walk(size-size//2, mid, j, b)))
    if walk(n, 0, 0, len(rows)) != root:
        raise ValueError("archive mismatch")


def pin(message, seq, logroot, statusroot):
    return rt.digest(b"checkpoint11", message, rt.u(seq), logroot, statusroot)


class World:
    """The caller authenticates the independent pin. Verification never reads this object's tables."""
    def __init__(self, archives, points, keys, layout, tree=None):
        self.owner = Issuer(1, GRANTS+1)
        self.master = self.owner.master
        self.tree = tree or rt.build(points, BATCHES)
        self.ctx = self.owner.context(3, 2048, bytes(32), sha256(b"accepted file").digest())
        self.head = self.owner.sign(self.ctx, self.tree.root)
        self.message = self.ctx.message(self.master, self.tree.root, False)
        self.records, self.status, people = {}, {}, {}
        self.keys = keys
        self.seq = 10001
        for b in sorted(archives):
            slot = b if layout == "near" else b*(LOG_N//BATCHES)
            gid = ((b%BATCHES)*keys//BATCHES)*(GRANTS//keys)
            start, expiry = 50, 5000
            if gid not in people:
                people[gid] = Issuer(identity(gid), gid, self.owner.authority)
            signer = people[gid]
            self.status[gid] = signer.ticket + pack(">QQQQ", start, expiry, expiry, expiry)
            lo = 100 + 4*slot
            hi = lo + 2
            rnd = token_bytes(32)
            root = archives[b].root
            msg = payload(self.master, gid, slot, b, signer.ticket, start, expiry, lo, rnd, root)
            u = signer.user.sign(b"first" + msg)
            v = signer.extra.sign(b"second" + msg + u)
            self.records[b] = pack(">HHQQ", slot, gid, lo, hi) + rnd + root + u + v
            assert len(self.records[b]) == RECORD and len(self.status[gid]) == STATUS
        self.checkpoint()

    def checkpoint(self):
        slots = {unpack(">H", rec[:2])[0]: rt.u(b) + rec for b, rec in self.records.items()}
        self.log = merkle(R, LOG_N, slots)
        self.auth = merkle(S, GRANTS, self.status)
        self.trusted = pin(self.message, self.seq, self.log[-1][0], self.auth[-1][0])

    def correct(self, gid, safe, invalid):
        self.status[gid] = self.status[gid][:-16] + pack(">QQ", safe, invalid)
        self.seq += 1
        self.checkpoint()

    def prefix(self, groups, single=False):
        records = [self.records[b] for b in groups]
        slots, keys = zip(*(unpack(">HH", item[:4]) for item in records))
        keys = sorted(set(keys))

        def proof(layers, ids):
            if single:
                return b"".join(siblings(layers, [i]) for i in sorted(ids))
            return siblings(layers, sorted(ids))

        rp = proof(self.log, slots)
        sp = proof(self.auth, keys)
        prefix = (b"".join(records) + b"".join(self.status[k] for k in keys) + rp + sp)
        return prefix, len(rp), len(sp)

def verify_history(master, message, trusted, seq, opened, packet, single=False, refs=None,
                   covered=None, catalogue=False):
    groups = group(opened)
    r = Reader(packet)
    log, records = {}, {}
    for b in (range(BATCHES) if catalogue else groups):
        raw = r.get(RECORD)
        slot, gid, lo, hi = unpack(">HHQQ", raw[:20])
        if slot in log or slot >= LOG_N or gid >= GRANTS or hi > seq:
            raise ValueError("coordinates")
        log[slot] = rt.u(b) + raw
        records[b] = (slot, gid, lo, hi, raw[20:52], raw[52:92], raw[92:156], raw[156:])
    status = {gid: r.get(STATUS) for gid in sorted({e[1] for e in records.values()})}
    lr = branch(R, LOG_N, log, r, single)
    sr = branch(S, GRANTS, status, r, single)
    if pin(message, seq, lr, sr) != trusted:
        raise ValueError("checkpoint mismatch")
    if not groups.keys() <= records.keys():
        raise ValueError("catalogue missing requested batch")
    for gid in {records[b][1] for b in groups}:
        data = status[gid]
        note = credentials(identity(gid), gid, data[:32], data[32:64])
        Public.from_public_bytes(master).verify(data[64:128], note)
    verdicts = {}
    for b in groups:
        slot, gid, lo, hi, rnd, root, u, v = records[b]
        cred = status[gid]
        start, expiry, safe, invalid = unpack(">QQQQ", cred[128:])
        msg = payload(master, gid, slot, b, cred[:128], start, expiry, lo, rnd, root)
        Public.from_public_bytes(cred[:32]).verify(u, b"first" + msg)
        Public.from_public_bytes(cred[32:64]).verify(v, b"second" + msg + u)
        if covered is None or covered.get(b) != root:
            check_archive(root, groups[b], r, refs)
        verdicts[b] = classify(start, expiry, safe, invalid, lo, hi)
    r.end()
    return verdicts


def current(w, ranks, weights, indices=None, boundary=None):
    """Functional control, including the signed current head and one content answer."""
    proof, _ = prove(w.tree, ranks)
    response = answer([block(i if indices is None else indices[i]) for i in ranks], weights,
                      [list(range(len(ranks)))])
    head = (pack(">QQQQ", w.ctx.user, w.ctx.generation, w.ctx.period, w.ctx.seq)
            + w.ctx.prev + w.ctx.operation + w.ctx.credential + w.tree.root + w.head)
    assert len(head) == 424 and len(response) == 4256
    if len(weights) != len(ranks) or not all(0 < a < ORDER for a in weights):
        raise ValueError("challenge")
    from audit import Context
    ctx = Context(*unpack(">QQQQ", head[:32]), head[32:64], head[64:96], head[96:128])
    root = head[128:168]
    check_signatures(w.master, ctx, root, False, head[168:])
    assert ctx.message(w.master, root, False) == w.message
    opened = verify(root, ranks, proof, boundary=boundary)
    check_content(opened, weights, response, False, False)
    return opened, len(head)+len(proof)+len(response)


def patch(previous, new):
    """Changed runs, absolute offsets. Prefer a full packet when the delta grows."""
    fresh = b"F" + new
    if not previous or len(previous) != len(new):
        return fresh
    if previous == new:
        return b"C"
    out = bytearray(b"D")
    i = 0
    while i < len(new):
        if previous[i] == new[i]:
            i += 1
            continue
        j = i+1
        while j < len(new) and previous[j] != new[j]:
            j += 1
        out.extend(rt.varint(i) + rt.varint(j-i) + new[i:j])
        i = j
    return bytes(out) if len(out) < len(fresh) else fresh


def restore(previous, wire):
    r = Reader(wire)
    mode = r.get(1)
    if mode == b"F":
        return wire[1:]
    if not previous:
        raise ValueError("empty cache")
    if mode == b"C":
        r.end()
        return previous
    if mode != b"D":
        raise ValueError("patch")
    new = bytearray(previous)
    last = -1
    while r.pos < len(wire):
        begin, size = r.number(), r.number()
        if not size or begin <= last or begin+size > len(new):
            raise ValueError("patch range")
        new[begin:begin+size] = r.get(size)
        last = begin+size
    return bytes(new)
