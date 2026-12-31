"""Paired replay of integrated audit vs. conventional content audit + authenticated log.

Synthetic records only. Shared primitive implementations, two orchestrations. The
untrusted archive does not get the block store. The TPA gets bytes and q only.
"""
from pathlib import Path
from collections import Counter
from dataclasses import replace
from functools import lru_cache
from types import SimpleNamespace
from time import perf_counter_ns as now
from random import Random
import gzip, json, sys, os, platform, importlib.metadata as md

DRAFT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(DRAFT / "lifecycle21"))
from protocol21 import b, p, content, initial, decode, Snapshot, F, H
import native, oracle
sys.path.insert(0, str(next(native.STUDY.glob("19_*"))/"src"))
from experiment import world, reference_parts

if not __debug__:
    raise RuntimeError("enable assertions")
LABELS = ("PASS", "HOLD", "DENY")


def key(x):
    return F, *x  # id, rev, b, D


def frames(v, rows, refs, parts, tag):
    """The same batch/multiproof encoder, including directory-boundary references."""
    return [p.frame(tag, j, p.make_unit(v, rows, part, refs, "joint", False)[0])
            if all(rows[i][2] in v.records for i in part) else b""
            for j, part in enumerate(parts)]


class History(Snapshot):
    def lookup(self, queries, refs, parts, tag):
        # Persistent (F,id,rev) -> full immutable record index. No data blocks.
        hits = {}
        for i, k in queries:
            x = self.index.get(k[:3])
            if x is not None and key(x) == k:
                hits[i] = x
        ok = [part for part in parts if all(i in hits for i in part)]
        b.require(len(ok) == len(parts), "revision index")  # fixture index is complete
        return frames(self, hits, refs, parts, tag)


class Service:
    """One request, one common directory proof, one batched historical lookup."""
    def __init__(self, current, archive, split):
        self.current, self.archive, self.split = current, archive, split

    def issue(self, parts, tag):
        if self.split:
            ids = (i for part in parts for i in part)
            return self.archive.lookup(((i, key(self.rows[i])) for i in ids),
                                       self.refs, parts, tag)
        return frames(self.archive, self.rows, self.refs, parts, tag)

    def first(self, raw):
        v = self.current
        q = self.q = decode(raw, v)
        tag = q.tag
        proof = b.c.prove(v.tree, q.ranks)[0]
        self.refs = []
        self.rows = b.c.verify(v.tree.root, q.ranks, proof, boundary=self.refs)
        y = b.answer([v.blocks[x[:2]] for x in self.rows], q.weights,
                     [list(range(len(self.rows)))])
        self.parts = p.partition(q, self.rows)
        return [p.frame(tag, 65535, v.header+proof), p.frame(tag, 65534, y),
                b""] + self.issue(self.parts, tag)

    def retry(self, req):
        # Same authenticated session. Both services cache public first-round material.
        q = self.q
        b.require(req[:32] == q.tag and len(req) >= 34, "retry")
        n = int.from_bytes(req[32:34], "big")
        b.require(n > 0 and len(req) == 34+2*n, "length")
        ids = [int.from_bytes(req[i:i+2], "big")-1 for i in range(34, len(req), 2)]
        b.rt.ranks_ok(ids, len(q.ranks))
        return self.issue(p.partition(replace(q, order="batch"), self.rows, ids), H(req))


class LogAudit:
    """Authenticate the current response, then join log facts by full revision key."""
    def __init__(self, q):
        self.q, self.used, self.pending = q, False, None
        self.states, self.facts, self.accept = ["MISSING"]*len(q.ranks), {}, 0
        self.cy, self.rows = "INCOMPLETE", None

    def result(self):
        levels = {f: p.grade(f) for x, j, f in self.facts.values()}
        lines = []
        for i, state in enumerate(self.states):
            hit = self.facts.get(key(self.rows[i])) if self.rows is not None else None
            lines.append(p.empty(self.q, i, state) if hit is None else
                         p.fill(self.q, i, *hit, levels[hit[2]]))
        return lines, self.cy, self.accept

    def collect(self, tag, parts, packets):
        b.require(len(parts) == len(packets), "history count")
        for j, (part, raw) in enumerate(zip(parts, packets, strict=True)):
            if raw:
                try:
                    facts = p.validate_unit(self.q, self.rows, part, self.refs,
                                            p.unframe(tag, j, raw))
                    additions = {key(x): (x, slot, f) for x, slot, f in facts.values()}
                    expected = {key(self.rows[i]) for i in part}
                    b.require(len(additions) == len(part) and expected == additions.keys()
                              and expected.isdisjoint(self.facts), "join")
                    self.facts.update(additions)
                    continue
                except (ValueError, b.InvalidSignature):
                    pass
            for i in part:
                self.states[i] = p.absence(raw)

    def main(self, wire):
        b.require(not self.used, "spent")
        self.used = True
        q = self.q
        try:
            self.rows, self.refs = p.inspect_head(q, wire[0])
        except (ValueError, b.InvalidSignature):
            self.states = ["REJECT"]*len(q.ranks)
            return self.result()
        if wire[1]:
            try:
                b.check_content(self.rows, q.weights, p.unframe(q.tag, 65534, wire[1]),
                                False, False)
                self.cy = "PASS"
            except ValueError:
                self.cy = "REJECT"
        b.require(wire[2] == b"", "unauthorized prefix")
        self.collect(q.tag, p.partition(q, self.rows), wire[3:])
        lines = self.result()[0]
        self.accept = int(self.cy == "PASS" and all(x[8] == "PASS" for x in lines))
        return lines, self.cy, self.accept

    def request(self):
        b.require(self.used and self.pending is None and self.rows is not None, "retry")
        ids = [i for i, x in enumerate(self.rows) if key(x) not in self.facts]
        b.require(ids, "complete")
        req = self.q.tag + b.pack(">H", len(ids)) + b"".join(b.pack(">H", i+1) for i in ids)
        self.pending = H(req), p.partition(replace(self.q, order="batch"), self.rows, ids)
        return req

    def complete(self, wire):
        b.require(bool(self.pending), "unsolicited")
        self.collect(*self.pending, wire)
        self.pending = False
        return self.result()


@lru_cache(8)
def fixture(case, mode, epoch, sample):
    if case == "eight":
        blocks = [Random(21000+8*sample+i).randbytes(4096) for i in range(8)]
        w, blobs = initial(blocks, mode)
        if epoch:
            w.correct({0: (100, 100), 4: (105, 105)})
    else:
        w = world(case, mode, epoch)
        blobs = {b.data(x)[:2]: content.block(*b.data(x)[:2]) for x in w.live}
    current = SimpleNamespace(J=w.J, header=w.header, tree=w.tree, blocks=blobs, mode=w.mode)
    revs = [b.data(x) for batch in w.hist.values() for x in batch]
    index = {key(x)[:3]: x for x in revs}
    assert len(index) == len(revs)
    archive = History(**{a: getattr(w, a) for a in
                         "mode positions trees vectors records status log policy".split()},
                      index=index)
    return w, current, archive


def invoke(split, v, hist, q, fault, missing, timed):
    server = Service(v, History(**vars(hist)), split)
    raw = q.wire()
    av = LogAudit if split else p.Session
    tick = now if timed else lambda: 0
    t = tick()
    wire = server.first(raw)
    g = tick()-t
    # Gate at release, before transmission. Discard affected frames, never count
    # missing material as sent. Only the fault injector knows the missing batch.
    if fault == "loss":
        server.archive.records = {i: rec for i, rec in hist.records.items() if i != missing}
        for j, part in enumerate(server.parts):
            if any(server.rows[i][2] == missing for i in part):
                wire[3+j] = b""
    elif fault in ("bad-y", "bad-history", "directory"):
        i = {"bad-y": 1, "bad-history": 3, "directory": 0}[fault]
        wire[i] = wire[i][:-1]+bytes([wire[i][-1]^1])
    elif fault == "timeout":
        wire[3] = None
    t = tick()
    client = av(q)
    first = client.main(wire)
    retry = client.rows is not None and any(r[2] != "OK" for r in first[0])
    verify = tick()-t
    req, extra, final, gs, vs = b"", [], first, 0, 0
    if retry:
        t = tick()
        req = client.request()
        vs = tick()-t
        t = tick()
        extra = server.retry(req)
        gs = tick()-t
        t = tick()
        final = client.complete(extra)
        vs += tick()-t
    return first, final, wire, req, extra, dict(g=g, v=verify, gs=gs, vs=vs)


def counts(lines):
    c = Counter(x[8] for x in lines)
    return [c[k] for k in LABELS]


def digest(x):
    return H(b.dump(x).encode()).hex()


def pair(job, order, timed):
    case, mode, seed, epoch, fault = job
    small = case == "eight"
    w, v, hist = fixture(case, mode, epoch, seed if small else 0)
    q = p.challenge(w, seed, 8 if small else 452, order="sorted", h=2 if small else 4)
    q = replace(q, sid=H(b.dump(job).encode())[:16])
    tab = oracle.truth(w, q)
    parts = reference_parts(tab, "sorted", q.h)
    hits = Counter(x[9] for x in tab)
    missing = min(hits, key=lambda k: (-hits[k], k)) if fault == "loss" else None
    bad = {i: "MISSING" for part in parts if any(tab[j][9] == missing for j in part)
           for i in part}
    still = {i: "MISSING" for i, r in enumerate(tab) if r[9] == missing}
    if fault in ("bad-history", "timeout"):
        bad = dict.fromkeys(parts[0], "REJECT" if fault == "bad-history" else "TIMEOUT")
    if fault == "directory":
        bad = still = dict.fromkeys(range(len(tab)), "REJECT")
    cy = {"bad-y": "REJECT", "directory": "INCOMPLETE"}.get(fault, "PASS")
    results = {s: invoke(s, v, hist, q, fault, missing, timed) for s in (order, not order)}
    first, final, wire, req, extra, _ = results[False]
    assert results[False][:-1] == results[True][:-1]
    oracle.check(first, oracle.expected(tab, cy, bad))
    oracle.check(final, oracle.expected(tab, cy, still, bool(req)))
    assert first[1:] == final[1:]
    assert all(x == y for x, y in zip(first[0], final[0]) if x[2] == "OK")
    record = dict(case=case, mode=mode, seed=seed, epoch=epoch, fault=fault, log_first=order,
                  J=w.J.hex(), challenge=H(q.wire()[55:]).hex(), sid=q.sid.hex(),
                  s=len(tab), lost=missing, absent=hits[missing], truth=counts(tab),
                  first=counts(first[0]), final=counts(final[0]), cy=cy, A=first[2],
                  up=len(q.wire()), down=sum(len(x or b"") for x in wire),
                  retry_up=len(req), retry_down=sum(map(len, extra)), rounds=1+bool(req),
                  wire=digest([None if x is None else x.hex() for x in wire+[req]+extra]),
                  output=digest([first, final]), joint=results[False][-1], log=results[True][-1])
    if case == "mirror" and seed == 0:
        assert (record["truth"][2], record["first"][2], record["final"][2]) == (
            (0, 0, 0), (108, 73, 108), (187, 153, 187), (157, 0, 5))[epoch]
    if case == "mixed" and fault == "loss" and mode == "pp" and seed == 106:
        assert sum(record["first"]) == 226 and sum(record["final"]) == 304
        assert len(req)+sum(map(len, extra)) == 14747
    return record, [tab, first, final]


def schedule(pilot):
    for m in ("tree", "pp"):
        for i in range(1 if pilot else 12):
            for e in (0, 1):
                yield "eight", m, i, e, "ok"
        if pilot:
            for f in ("bad-y", "bad-history", "directory", "timeout", "loss"):
                yield "eight", m, 0, 1, f
        for i in range(1 if pilot else 16):
            for e in range(4):
                yield "mirror", m, i, e, "loss"
        for i in ([100, 106] if pilot else range(100, 130)):
            for f in ("ok", "loss"):
                yield "mixed", m, i, 3, f


def run(target):
    target.mkdir(parents=True, exist_ok=False)
    env = dict(python=sys.version, platform=platform.platform(), cpu=os.getenv("PROCESSOR_IDENTIFIER"),
               packages={pkg: md.version(pkg) for pkg in ("pyblst", "cryptography")},
               dll=H(Path(os.environ["BLST15"]).read_bytes()).hex(),
               driver=H(Path(__file__).read_bytes()).hex(), unit="ns")
    (target/"machine.json").write_text(json.dumps(env, indent=2)+"\n", "utf8")
    native.check()
    for pilot in (True, False):
        jobs = list(schedule(pilot))
        if not pilot:
            Random(2207).shuffle(jobs)
        with (target/("guards.jsonl" if pilot else "pairs.jsonl")).open("x", encoding="utf8",
                 newline="\n") as fp, gzip.open(target/("guards.json.gz" if pilot else
                 "rows.json.gz"), "xt", encoding="utf8", newline="\n") as trace:
            orders = Counter()
            for i, job in enumerate(jobs):
                k = job[:2]+job[3:]
                orders[k] += 1
                row, detail = pair(job, orders[k] % 2 == 0, not pilot)
                fp.write(b.dump(row)+"\n")
                trace.write(b.dump(detail)+"\n")
                if not i or i % 20 == 19:
                    print("functional" if pilot else "timed", i+1, "/", len(jobs), job, flush=True)
                    fp.flush()
            print(len(jobs), "matched pairs", flush=True)


if __name__ == "__main__":
    run(Path(sys.argv[1]))
