"""Metadata-only trace. Compare streaming C with a prefix oracle for D, no CSV output."""
import json
import sys
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(next(HERE.parent.glob("13_*"))))
import base13  # reuse the same sibling modules
from paged import Pages
from rank13 import apply, replay, tree, witness

B, P, N = 64, 256, 768
OPS = [(N-1, 0, N+P*i) for i in range(3*B+1)]


def edit(v, op):
    d, i, x = op
    v.pop(d)
    v.insert(i, x)


truth = [list(range(N))]
for op in OPS:
    v = truth[-1].copy()
    edit(v, op)
    truth.append(v)


class Layout:
    def __init__(self, mode):
        self.view = Pages([SimpleNamespace(data=k+1) for k in truth[0]], mode, False)
        self.ids = {}
        self.dirty = set()

    def snap(self):
        ans = {}
        for p in self.view.pages:
            key = self.ids.setdefault(p, len(self.ids))
            meta = p.layout() if p.m > 256 else b""
            ans[key] = (p.m, meta, tuple(p.vec), p.n)
        return ans

    def step(self, op):
        d, i, x = op
        for pos, leaf in ((d, None), (i, SimpleNamespace(data=x+1))):
            before = self.snap()
            self.view.edit(pos, leaf)
            after = self.snap()
            self.dirty.update(k for k in after if before.get(k) != after[k])
            self.dirty.intersection_update(after)


def terms(old, new, k):
    if k not in old:
        return new[k][3]
    return min(new[k][3], sum(a != b for a, b in zip(old[k][2], new[k][2])))


def inverse(base, tail, rank):
    for d, i, x in reversed(tail):
        if rank == i:
            return x
        rank -= rank > i
        rank += rank >= d
    return base[rank]


def full(mode):
    # D reference by version, with a separately evolved persistent prefix table.
    d = Layout(mode)
    versions, queues = [d.snap()], [()]
    for t, op in enumerate(OPS, 1):
        d.step(op)
        versions.append(d.snap())
        queues.append(tuple(sorted(d.dirty)))
        if t % B == 0:
            d.dirty.clear()
    # C shadow advances in chunks, with a separate sealed / live segment.
    c = Layout(mode)
    base, a, done, paid = c.snap(), 0, 0, 0
    sealed, live, bills, trace = [], [], [], []
    for t, op in enumerate(OPS, 1):
        live.append(op)
        if sealed:
            if done < B:
                for item in sealed[done:done+2]:
                    c.step(item)
                done += 2
            else:
                paid = min(paid+8, len(c.dirty))
        if len(live) == B:
            if sealed:
                assert done == B and paid == len(c.dirty)
                alt = truth[a+B].copy()
                for item in live:
                    edit(alt, item)
                assert alt == truth[t]
                cost = {k: terms(base, c.snap(), k) for k in sorted(c.dirty)}
                expected = {k: terms(versions[a], versions[a+B], k) for k in queues[a+B]}
                assert cost == expected
                bills.append(dict(t=t, terms=cost, total=sum(cost.values())))
                base = c.snap()
                a += B
            sealed, live = live, []
            done = paid = 0
            c.dirty.clear()
        # Project D from the global stream, without consuming C's scheduling state.
        da = max(0, t//B-1)*B
        dc = da+B if t >= B else 0
        du = da+min(dc-da, 2*(t-dc))
        dq = queues[du] if du > da else ()
        dp = min(len(dq), max(0, t-dc-B//2)*8)
        assert (a, a+len(sealed), a+done, paid) == (da, dc, du, dp)
        assert sealed == OPS[da:dc] and live == OPS[dc:t]
        assert base == versions[da] and c.snap() == versions[du]
        assert tuple(sorted(c.dirty)) == dq
        assert [row.data-1 for page in c.view.pages for row in page.rows()] == truth[du]
        observed = truth[a].copy()
        for item in sealed + live:
            edit(observed, item)
        assert observed == truth[t]
        if t in (B, B+1, 96, 97, 127, 128, 129, 191, 192, 193):
            assert [inverse(truth[da], OPS[da:t], k) for k in range(N)] == observed
            trace.append([t, da, dc, du, t-da, len(dq), dp])
    return dict(mode=mode, bills=bills, trace=trace, splits=c.view.splits)


def root_only():
    # Immediate and delayed replay of the same stream, including terminal drain.
    def walk(delay):
        node, mark, records = tree(truth[0], P), N-1, []
        for t in range(1, len(OPS)+delay+1):
            if t <= delay:
                continue
            op = OPS[t-delay-1]
            prev = node.root(P, mark)
            seen = set()
            new, root, _, _ = apply(node, mark, [op], P, seen)
            proof = witness(node, seen)
            assert replay(prev, mark, [op], P, proof) == root
            records.append((prev, proof, root))
            node, mark = new, op[2]
        return records

    one, two = walk(0), walk(B)
    assert one == two
    sizes = [len(proof) for _, proof, _ in one]
    return dict(equal_records=len(one), bytes_per_pair=sizes, immediate=sum(sizes),
                delayed_before_drain=sum(sizes[:-B]), drain=sum(sizes[-B:]), delayed=sum(sizes))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O")
    result = dict(B=B, P=P, N=N, versions=len(OPS), operations="delete last, insert first",
                  columns="t a c u tail dirty refreshed", full=[full(m) for m in (256,258,259)],
                  root=root_only())
    print(json.dumps(result, separators=(",", ":")))
