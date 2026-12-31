"""In-process outsourcing and audit. Test keys only, authenticated control calls assumed.

The CSP receives detached snapshots and actual block bytes. No data source,
signing operation, oracle or previous auditor is passed to the verifier.
"""
from dataclasses import dataclass
from pathlib import Path
from struct import pack, unpack
from copy import deepcopy
from secrets import SystemRandom
from types import SimpleNamespace
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bench20"))
from native import b, p, H, content  # loads the archived public validator
from updates import clone

F = b.FILE
require = b.require


def initial(blocks, mode, width=2):
    """Writer, signers and registry prepare a candidate. Fixed-length file fixture."""
    require(mode in ("tree", "pp") and 1 <= width <= 256 and 0 < len(blocks) <= 65536,
            "initial parameters")
    hist, live, data = {}, [], {}
    for i, buf in enumerate(blocks):
        require(len(buf) == 4096, "block")
        bid = i // width
        x = b.rt.leaf(i, 0, bid, content.commit(buf))
        hist.setdefault(bid, []).append(x)
        live.append(x)
        data[i, 0] = bytes(buf)
    return p.Archive("life21", mode, layout_data=(hist, live, b.c.make(live))), data


def edit(w, previous, action, k, old, buf=None):
    """Trusted writer. Caller passes the confirmed head and expected old leaf."""
    require(previous == w.header and action in ("replace", "insert", "delete"), "previous")
    if action == "insert":
        require(0 <= k <= len(w.live) < 65536 and old is None, "gap")
        uid, rev = max(i for i, _ in w.positions) + 1, 0
    else:
        require(0 <= k < len(w.live) and old == b.data(w.live[k]), "old revision")
        uid, rev = old[0], old[1] + 1
    v, leaf, delta = clone(w), None, {}
    if action != "delete":
        require(buf is not None and len(buf) == 4096, "block")
        bid = max(v.hist) + 1
        leaf = b.rt.leaf(uid, rev, bid, content.commit(buf))
        delta[uid, rev] = bytes(buf)
        v.hist[bid], v.positions[uid, rev] = [leaf], 0
        # A test credential may recur. Never reset an existing corrected policy.
        v.seal(bid)
        v.log = b.merkle(b.R, b.LOG_N, v.records)
    else:
        require(buf is None and len(w.live) > 1, "empty file outside sample domain")
    v.tree = b.rt.change(w.tree, k, action, leaf)
    if action == "replace":
        v.live[k] = leaf
    elif action == "insert":
        v.live.insert(k, leaf)
    else:
        v.live.pop(k)
    v.version += 1
    v.seq += 1
    v.publish()
    v.reset()
    return v, delta


@dataclass(frozen=True)
class Task:
    file: bytes
    t: int
    minimum: int
    s: int
    mode: str
    h: int = 1
    order: str = "sorted"

    def encode(self):
        require(self.file == F and self.mode in ("pp", "tree") and
                self.order in ("sorted", "batch") and 1 <= self.h <= self.s <= 65535
                and 0 <= self.t < 2**64 and 0 <= self.minimum < 2**64, "task")
        return self.file + pack(">QQHcHBB", self.t, self.minimum, self.s,
                                p.suite(self.mode)[:1], self.h, self.order == "batch", 0)


def check_head(task, J, header):
    """Pin before drawing any ranks. The service authenticates the three roots."""
    task.encode()
    require(len(J) == 104 and len(header) == 337 and H(F + header) == J[:32]
            and int.from_bytes(J[-8:], "big") >= task.minimum
            and header[:41] == p.suite(task.mode) + b.rt.u(task.t), "pin")
    pub = header[81:145]
    b.Public.from_public_bytes(b.MASTER).verify(header[145:209], b"publish"+F+pub)
    p.check2(pub, b"head18"+F+header[:81], header[209:])
    n = int.from_bytes(header[41:49], "big")
    require(task.s <= n <= 65536, "sample")
    return n


class Checkpoints:
    """Independent service fixture. No storage receipt is used to derive a root."""
    def __init__(self):
        self.views = {}

    def announce(self, w):
        key = F, w.version
        if key in self.views:
            old, head = self.views[key]
            require(w.header == head and w.J[:64] == old[:64] and w.J[-8:] > old[-8:],
                    "correction")
        self.views[key] = w.J, w.header

    def pin(self, task):
        require((task.file, task.t) in self.views, "unknown version")
        return self.views[task.file, task.t]


class Snapshot(SimpleNamespace):
    def prefix(self, batches):
        gs = sorted({int.from_bytes(self.records[k][2:4], "big") for k in batches})
        return (b"".join(self.records[k] for k in batches) +
                b"".join(self.status[g] for g in gs) + b.siblings(self.log, batches)
                + b.siblings(self.policy, gs))


def snapshot(w):
    fields = "mode version tree header J trees vectors records positions status log policy"
    return Snapshot(**deepcopy({k: getattr(w, k) for k in fields.split()}))


def decode(raw, view):
    require(len(raw) >= 55 and raw[16:48] == H(view.J)
            and raw[48:49] == p.suite(view.mode)[:1], "request")
    h, shared, order, s = unpack(">HBBH", raw[49:55])
    require(1 <= h <= s and not shared and order in (1, 2) and len(raw) == 55+34*s,
            "mode or length")
    ranks = tuple(int.from_bytes(raw[i:i+2], "big") for i in range(55, len(raw), 34))
    weights = tuple(int.from_bytes(raw[i+2:i+34], "big") for i in range(55, len(raw), 34))
    b.rt.ranks_ok(ranks, view.tree.size)
    require(all(0 < a < b.ORDER for a in weights), "weight")
    return p.Query(view.J, view.mode, raw[:16], ranks, weights, h, ("sorted", "batch")[order-1])


class Cloud:
    def __init__(self):
        self.views, self.latest = {}, None

    def upload(self, v, delta, previous=None):
        """Full metadata image and block delta. Commit only after all checks."""
        last = self.latest
        try:
            require((last is None and previous is None and v.version == 0) or
                    (last is not None and previous == last.header and v.version == last.version+1
                     and v.mode == last.mode and v.J[-8:] > last.J[-8:]), "predecessor")
            n = check_head(Task(F, v.version, 0, 1, v.mode), v.J, v.header)
            require(v.tree.root == v.header[41:81], "directory")
            ranks = list(range(n))
            rows = b.c.verify(v.tree.root, ranks, b.c.prove(v.tree, ranks)[0])
            keys = {x[:2] for x in rows}
            require(len({x[0] for x in rows}) == n and set(delta) <= keys, "identity")
            if last:
                require(all(v.records.get(k) == val for k, val in last.records.items()), "archive")
            data = {} if not last else {k: val for k, val in last.blocks.items() if k in keys}
            data.update({k: bytes(x) for k, x in delta.items()})
            require(set(data) == keys, "missing block")
            for i, r, _, D in rows:
                require(len(data[i, r]) == 4096 and content.commit(data[i, r]) == D, "commitment")
            # Check the active original slots, signed records and paths against these roots.
            v.blocks = data
            q = p.Query(v.J, v.mode, bytes(16), tuple(ranks), (1,)*n)
            refs = []
            b.c.verify(v.tree.root, ranks, b.c.prove(v.tree, ranks)[0], boundary=refs)
            for ids in p.partition(p.replace(q, order="batch"), rows):
                unit = p.make_unit(v, rows, ids, refs, "joint", False)[0]
                p.validate_unit(q, rows, ids, refs, unit)
        except (ValueError, b.InvalidSignature, KeyError, IndexError) as err:
            return False, str(err) or type(err).__name__
        self.views[H(v.J)] = self.latest = v
        return True, (F, v.version, H(v.header))

    def refresh(self, w):
        """Retain prior policy snapshots for in-flight requests."""
        old = self.latest
        require(old.header == w.header and w.J[:64] == old.J[:64] and w.J[-8:] > old.J[-8:],
                "policy")
        v = snapshot(w)
        v.blocks = dict(old.blocks)
        self.views[H(v.J)] = self.latest = v

    def resolve(self, raw):
        v = self.views.get(raw[16:48])
        require(v is not None, "unknown view")
        return v, decode(raw, v)

    def prove(self, raw):
        v, q = self.resolve(raw)
        refs = []
        cur = b.c.prove(v.tree, q.ranks)[0]
        rows = b.c.verify(v.tree.root, q.ranks, cur, boundary=refs)
        try:
            blocks = [v.blocks[x[:2]] for x in rows]
            y = b.answer(blocks, q.weights, [list(range(len(rows)))])
            body = p.frame(q.tag, 65534, y)
        except KeyError:
            body = b""
        frames = [p.frame(q.tag, 65535, v.header+cur), body, b""]
        for j, ids in enumerate(p.partition(q, rows)):
            if any(rows[i][2] not in v.records for i in ids):
                frames.append(b"")
            else:
                unit = p.make_unit(v, rows, ids, refs, "joint", False)[0]
                frames.append(p.frame(q.tag, j, unit))
        return frames

    def supplement(self, raw, request):
        v, q = self.resolve(raw)
        require(len(request) >= 34 and request[:32] == q.tag, "context")
        count = int.from_bytes(request[32:34], "big")
        require(count > 0 and len(request) == 34+2*count, "indices")
        ids = [int.from_bytes(request[i:i+2], "big")-1 for i in range(34, len(request), 2)]
        b.rt.ranks_ok(ids, len(q.ranks))
        refs = []
        rows = b.c.verify(v.tree.root, q.ranks, b.c.prove(v.tree, q.ranks)[0], boundary=refs)
        parts = p.partition(p.replace(q, order="batch"), rows, ids)
        return [p.frame(H(request), j, p.make_unit(v, rows, ix, refs, "joint", False)[0])
                if rows[ix[0]][2] in v.records else b"" for j, ix in enumerate(parts)]


class Owner:
    """One outstanding delegation per authenticated call. Private keys stay with roles."""
    def __init__(self):
        self.heads, self.receipts, self.reports, self.pending = {}, {}, {}, None

    def deliver(self, w, delta, cloud, cp):
        previous = self.heads.get(w.version-1)
        ok, ack = cloud.upload(snapshot(w), delta, previous)
        require(ok and ack == (F, w.version, H(w.header)), "receipt")
        self.heads[w.version] = w.header
        self.receipts[w.version] = ack
        cp.announce(w)

    def delegate(self, task, auditor, cp):
        require(self.pending is None and task.t in self.heads and task.file == F, "job")
        raw = auditor.start(task, cp)
        self.pending = (task, auditor.q.J, auditor.q.sid)
        return raw

    def receive(self, report):
        require(self.pending is not None, "no delegation")
        task, J, sid = self.pending
        check_head(task, J, self.heads[task.t])
        require(report[:4] == (F, task.t, H(J), sid) and len(report[5]) == task.s
                and sid not in self.reports, "report context")
        self.reports[sid] = report
        self.pending = None


class Auditor:
    def __init__(self, rng=None):
        self.rng = SystemRandom() if rng is None else rng
        self.session = None

    def start(self, task, cp):
        require(self.session is None, "outstanding")
        task.encode()
        J, header = cp.pin(task)
        n = check_head(task, J, header)
        ranks = tuple(sorted(self.rng.sample(range(n), task.s)))
        weights = tuple(self.rng.randrange(1, b.ORDER) for _ in ranks)
        self.task = task
        self.q = p.Query(J, task.mode, self.rng.randbytes(16), ranks, weights, task.h, task.order)
        self.session = p.Session(self.q)
        return self.q.wire()

    def verify(self, wire):
        # inspect_head authenticates ranks. check_content tests the independent vector equation.
        return self.session.main(wire)

    def request(self):
        return self.session.request()

    def complete(self, reply):
        return self.session.complete(reply)

    def feedback(self):
        state = self.session
        require(state is not None and state.started and (state.pending is None or state.closed),
                "unfinished")
        lines, cy, accepted = state.result()
        state.closed = True
        self.session = None
        return F, self.task.t, H(self.q.J), self.q.sid, cy, lines, accepted


def report_bytes(report):
    file, t, digest, sid, cy, lines, accepted = report
    return file + b.rt.u(t) + digest + sid + b.dump([cy, lines, accepted]).encode("utf8")
