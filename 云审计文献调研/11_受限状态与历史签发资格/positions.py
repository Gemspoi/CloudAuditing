"""Authenticated current ranks, wire comparisons on the same round-10 edit traces."""
from bisect import bisect_left
import csv
from random import Random
from struct import unpack
from common import N, PREV, Reader, challenge, entries, output, read_leaf, rt, small
from sync import replay

CUTS = (None, 6, 8, 10, 11, 12, 14)
GAPS = (0, 3, 30, 300)


class Writer:
    def __init__(self):
        self.buf = bytearray()
        self.used = 0
        self.reused = 0
        self.border = 0
        self.extra = 0

    def bit(self, value):
        if self.used % 8 == 0:
            self.current = len(self.buf)
            self.buf.append(0)
        self.buf[self.current] |= int(value) << (self.used % 8)
        self.used += 1


def prove(t, ranks, cache=None, depth=None, *, fixed=False, tiny=True):
    """cache maps a path at ONE specified depth to a 32 byte hash hint."""
    rt.ranks_ok(ranks, t.size)
    w = Writer()

    def walk(x, lo, a, b, d, index):
        if a == b:
            w.border += 1
            if d == depth:
                hit = cache.get(index) == x.root[8:]
                w.bit(hit)
                if hit:
                    w.reused += 1
                    return
            w.buf.extend(x.root[8:])
        elif x.size == 1:
            w.buf.extend(small(x.data) if tiny else x.data)
        else:
            left = x.l.size
            implicit = left == x.size // 2
            if fixed:
                if not implicit:
                    raise ValueError("not a canonical midpoint tree")
            else:
                w.bit(implicit)
                if not implicit:
                    v = rt.varint(left)
                    w.extra += len(v)
                    w.buf.extend(v)
            j = bisect_left(ranks, lo + left, a, b)
            walk(x.l, lo, a, j, d+1, 2*index)
            walk(x.r, lo + left, j, b, d+1, 2*index+1)

    walk(t, 0, 0, len(ranks), 0, 0)
    return bytes(w.buf), w


def verify(root, ranks, packet, cache=None, depth=None, *, fixed=False, tiny=True,
           boundary=None, limit=None, anchors=None):
    if len(root) != 40:
        raise ValueError("root")
    n = unpack(">Q", root[:8])[0]
    rt.ranks_ok(ranks, n)
    r = Reader(packet)
    opened, changes, refs, chunks = [], {}, [], []

    def walk(size, lo, a, b, d, index):
        if d > 96:
            raise ValueError("depth")
        if a == b:
            if d == depth and r.bit():
                if index not in cache:
                    raise ValueError("missing cache entry")
                h = cache[index]
            else:
                h = r.get(32)
            value = rt.ref(size, h)
            if boundary is not None and (limit is None or len(refs) < limit):
                refs.append(value)
        elif size == 1:
            if b != a+1 or ranks[a] != lo:
                raise ValueError("rank")
            leaf = read_leaf(r) if tiny else rt.leaf(*unpack(">QQQ48s", r.get(72)))
            value = leaf.root
            opened.append(unpack(">QQQ48s", leaf.data))
        else:
            implicit = fixed or r.bit()
            left = size // 2 if implicit else r.number()
            if not 0 < left < size or (not implicit and left == size // 2):
                raise ValueError("split")
            j = bisect_left(ranks, lo + left, a, b)
            l = walk(left, lo, a, j, d+1, 2*index)
            right = walk(size-left, lo+left, j, b, d+1, 2*index+1)
            value = rt.ref(size, rt.digest(b"I", l, right))
        if d == depth:
            changes[index] = value[8:]
        if anchors is not None and a < b and size == 256:
            chunks.append((value, a, b))
        return value

    actual = walk(n, 0, 0, len(ranks), 0, 0)
    r.end()
    if actual != root or len(opened) != len(ranks):
        raise ValueError("opening")
    if depth is not None:
        cache.update(changes)  # commit only after verification of this root
    if boundary is not None:
        boundary.extend(refs)
    if anchors is not None:
        anchors.extend(chunks)
    return opened


def breakdown(points):
    ranks = [2, 3, 8, 13]
    little = rt.build(points[:16], 1)
    pi, w = prove(little, ranks, fixed=True)
    assert w.border == 6 and len(verify(little.root, ranks, pi, fixed=True)) == 4
    t = rt.build(points, 64)
    rows = []
    for s in (1, 32, 128, 452):
        for label, ranks in (("random", challenge(s)[0]),
                             ("run", list(range(7900, 7900+s))),
                             ("even", [j*N//s for j in range(s)])):
            old = rt.prove(t, ranks)
            expected = rt.verify(t.root, ranks, old)
            sizes = []
            for fixed in (True, False):
                for tiny in (False, True):
                    pi, w = prove(t, ranks, fixed=fixed, tiny=tiny)
                    assert verify(t.root, ranks, pi, fixed=fixed, tiny=tiny) == expected
                    sizes.append(len(pi))
            boundary = 32*w.border
            assert sizes[0] == boundary + 72*s and w.extra == 0
            assert w.used == s + w.border - 1
            rows.append(dict(pattern=label, s=s, disclosed_B=72*s, points_B=48*s,
                             tiny_disclosed_B=sizes[1]-boundary, siblings=w.border,
                             digest_B=boundary, split_B=len(old)-sizes[0], old_B=len(old),
                             fixed_B=sizes[0], fixed_tiny_B=sizes[1], bitmap_B=sizes[2],
                             bitmap_tiny_B=sizes[3]))
    output("位置分解.csv", rows)


def replay_small(cache, packet):
    r = Reader(packet)
    while r.pos < len(packet):
        op, rank = r.get(1), r.number()
        if op == b"-":
            cache = rt.change(cache, rank, "delete")
        elif op in (b"+", b"="):
            cache = rt.change(cache, rank, "insert" if op == b"+" else "replace", read_leaf(r))
        else:
            raise ValueError("op")
    r.end()
    return cache


def initial_small(packet):
    r = Reader(packet)

    def read(n):
        if n == 1:
            return read_leaf(r)
        return rt.join(read(n//2), read(n - n//2))

    root = read(N)
    r.end()
    return root

def run(points, actions, reference):
    model = [rt.leaf(i, 0, i % 64, stamp) for i, stamp in enumerate(points)]
    t = rt.build(points, 64)
    init = b"".join(small(x.data) for x in model)
    compact = initial_small(init)
    rng, next_id = Random(1495), N
    states = {d: {} for d in CUTS}
    rows = []
    for trial in range(1, 25):
        original, delta = bytearray(), bytearray()
        for j in range(actions if trial > 1 else 0):
            rank = rng.randrange(len(model))
            op = (b"=", b"+", b"-")[j%3]
            original.extend(op + rt.u(rank))
            delta.extend(op + rt.varint(rank))
            if op == b"-":
                model.pop(rank)
            else:
                stamp = points[rng.randrange(N)]
                if op == b"=":
                    i, rev, _ = unpack(">QQQ", model[rank].data[:24])
                    node = rt.leaf(i, rev+1, 64, stamp)
                    model[rank] = node
                else:
                    node = rt.leaf(next_id, 0, 64, stamp)
                    next_id += 1
                    model.insert(rank, node)
                original.extend(node.data)
                delta.extend(small(node.data))
        t = replay(t, bytes(original))
        compact = replay_small(compact, bytes(delta))
        assert compact.root == t.root and t.size == N
        ranks = sorted(Random(90209 + trial).sample(range(N), 452))
        old = rt.prove(t, ranks)
        ref = reference[actions, trial]
        assert int(ref["path_B"]) == len(old)
        assert int(ref["cache_sync_B"]) == (72*N if trial == 1 else len(original))
        expected = rt.verify(t.root, ranks, old)
        assert [rt.leaf(*z) for z in expected] == [model[i] for i in ranks]
        wire_full = len(init) if trial == 1 else len(delta)
        for d in CUTS:
            cache = states[d]
            pi, w = prove(t, ranks, cache, d)
            assert verify(t.root, ranks, pi, cache, d) == expected
            capacity = 0 if d is None else (1 << d)
            # Direct array of 32 byte hashes plus a validity bitmap. Excludes runtime objects.
            cached = capacity*32 + (capacity+7)//8
            rows.append(dict(actions=actions, audit=trial, cut=d or 0, state_B=cached,
                             filled=len(cache), hits=w.reused, siblings=w.border,
                             flags_B=(w.used+7)//8, exceptional_B=w.extra,
                             opened_B=sum(len(small(model[i].data)) for i in ranks),
                             old_B=len(old), path_B=len(pi), sync_B=wire_full,
                             common_B=ref["common_B"]))
    return rows


def main():
    with (PREV / "重复审计与同步.csv").open(encoding="utf-8-sig") as f:
        reference = {(int(x["actions_per_gap"]), int(x["audit"])): x for x in csv.DictReader(f)}
    points = entries()
    breakdown(points)
    results = []
    for gap in GAPS:
        rows = run(points, gap, reference)
        results.extend(rows)
        print(gap, [sum(x["path_B"] for x in rows if x["cut"]==d)
                    for d in (0,) + CUTS[1:]], sum(x["sync_B"] for x in rows if not x["cut"]))
    output("缓存与交接.csv", results)


if __name__ == "__main__":
    main()
