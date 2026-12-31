"""Matched size series on edited directories, history complete. Public fixtures."""
from compare import (b, p, native, oracle, key, History, SimpleNamespace, content,
                     invoke, counts, digest, H, Path, sys, Random, replace)
import gzip

POINTS = [(4096, 452), (8192, 452)] + [(16384, s) for s in (64, 128, 256, 452)]


def fixture(n):
    layout = native.layout(n)
    revisions = [b.data(x) for seq in layout[0].values() for x in seq]
    index = {key(x)[:3]: x for x in revisions}
    assert len(index) == len(revisions)
    blocks = {b.data(x)[:2]: content.block(*b.data(x)[:2]) for x in layout[1]}
    for mode in ("tree", "pp"):
        w = p.Archive(str(n), mode, layout_data=layout)
        w.version = n//32
        w.publish()
        w.reset()
        original = w.J[:64]
        # For each credential, use the first issuance window, or leave it unchanged.
        limits = {}
        for g, lo, *_ in w.truth.values():
            cut = [5000, lo+1, lo][(g//4) % 3]
            limits.setdefault(g, (cut, cut))
        w.correct(limits)
        assert w.J[:64] == original
        v = SimpleNamespace(J=w.J, header=w.header, tree=w.tree, blocks=blocks, mode=mode)
        h = History(**{k: getattr(w, k) for k in
                       "mode positions trees vectors records status log policy".split()}, index=index)
        yield mode, (w, v, h)


def measure(fixtures, n, s, seed, timed):
    shared = None
    for mode in (("tree", "pp") if seed % 4 < 2 else ("pp", "tree")):
        w, v, h = fixtures[mode]
        q = p.challenge(w, seed, s, h=4, order="sorted")
        q = replace(q, sid=H(b.pack(">III", n, s, seed)+w.J)[:16])
        tab = oracle.truth(w, q)
        order = bool(seed % 2)
        result = {k: invoke(k, v, h, q, "ok", None, timed) for k in (order, not order)}
        a, f, wire, req, extra, _ = result[False]
        assert not req and not extra and a == f and result[True][:-1] == result[False][:-1]
        oracle.check(a, oracle.expected(tab))
        assert shared is None or shared == a
        shared = a
        yield dict(N=n, s=s, mode=mode, seed=seed, J=w.J.hex(), log_first=order,
                   challenge=H(q.wire()[55:]).hex(), wire=H(b"".join(wire)).hex(),
                   output=digest(a), truth=counts(tab), cy=a[1], A=a[2],
                   up=len(q.wire()), down=sum(map(len, wire)), rounds=1,
                   joint=result[False][-1], log=result[True][-1]), a


if __name__ == "__main__":
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=False)
    native.check()
    with (out/"scale.jsonl").open("x", encoding="utf8", newline="\n") as fp, \
            gzip.open(out/"scale.json.gz", "xt", encoding="utf8", newline="\n") as trace:
        for n in (4096, 8192, 16384):
            fixtures = dict(fixture(n))
            sizes = [s for size, s in POINTS if size == n]
            for s in sizes:
                list(measure(fixtures, n, s, 42, False))
            jobs = [(s, i) for i in range(100, 110) for s in sizes]
            Random(n+22).shuffle(jobs)
            for s, i in jobs:
                for row, detail in measure(fixtures, n, s, i, True):
                    fp.write(b.dump(row)+"\n")
                    trace.write(b.dump(detail)+"\n")
            print(n, len(jobs)*2, "timed pairs matched", flush=True)
