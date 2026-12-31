"""Functional experiments on actual block, signature, proof and report bytes."""
from pathlib import Path
from collections import Counter
from random import Random
from dataclasses import replace
import sys
from protocol21 import (b, F, H, Task, Owner, Cloud, Checkpoints, Auditor, initial,
                        snapshot, edit, report_bytes)


def reject(fn):
    try:
        fn()
    except (ValueError, b.InvalidSignature):
        return
    raise AssertionError("invalid operation succeeded")


def flip(v):
    return v[:-1]+bytes([v[-1] ^ 1])


def experiment(mode):
    # Deterministic public *test* data and audit coins, not production randomness.
    def block(k):
        return Random(21000+k).randbytes(4096)
    w, delta = initial([block(i) for i in range(8)], mode)
    do, cp, c = Owner(), Checkpoints(), Cloud()
    res, guards = [], []
    bad = dict(delta)
    bad[0, 0] = flip(bad[0, 0])
    assert not c.upload(snapshot(w), bad)[0] and c.latest is None
    s = snapshot(w)
    s.records[0] = flip(s.records[0])
    assert not c.upload(s, delta)[0] and c.latest is None
    do.deliver(w, delta, c, cp)
    assert do.receipts[0] == (F, 0, H(w.header))
    assert not c.upload(snapshot(w), delta)[0]
    guards.extend(["upload-body", "upload-record", "replay-upload"])
    job = Task(F, 0, w.seq, 8, mode, 2)
    for invalid in [replace(job, file=flip(F)), replace(job, minimum=w.seq+1),
                    replace(job, t=3), replace(job, s=9)]:
        reject(lambda: do.delegate(invalid, Auditor(), cp))
    tampered = Checkpoints()
    tampered.views[F, 0] = w.J, flip(w.header)
    reject(lambda: do.delegate(job, Auditor(), tampered))
    reject(lambda: edit(w, flip(w.header), "delete", 0, b.data(w.live[0])))
    reject(lambda: edit(w, w.header, "replace", 0, b.data(w.live[1]), block(10)))
    guards.extend(["file", "watermark", "target", "sample", "header", "stale-edit", "leaf"])

    def start(spec=job):
        auditor = Auditor(Random(21100+len(res)))
        raw = do.delegate(spec, auditor, cp)
        assert raw == c.resolve(raw)[1].wire()
        assert len(set(auditor.q.ranks)) == spec.s
        reject(lambda: c.resolve(raw[:-32]+bytes(32)))
        return auditor, raw

    def finish(name, audit, wire, expected, first, final=None, retry=False):
        q = audit.q
        lines, cy, accept = audit.verify(wire)
        def counts(rows):
            return dict(Counter(l[8] or l[2] for l in rows))
        assert (cy, accept) == expected and counts(lines) == first, (name, cy, accept, counts(lines))
        request, extra = b"", []
        if retry:
            request = audit.request()
            reject(audit.request)
            extra = c.supplement(q.wire(), request)
            new, cy2, a2 = audit.complete(extra)
            assert (cy, accept) == (cy2, a2)
            assert all(new[i] == row for i, row in enumerate(lines) if row[2] == "OK")
            reject(lambda: audit.complete(extra))
        report = audit.feedback()
        assert counts(report[5]) == (final or first)
        assert (report[4], report[6]) == expected
        reject(lambda: do.receive((*report[:3], flip(report[3]), *report[4:])))
        do.receive(report)
        reject(lambda: do.receive(report))
        for i, row in enumerate(report[5]):
            assert row[:2] == (i+1, q.ranks[i])
            if row[2] == "OK":
                leaf = b.data(w.live[row[1]])
                assert row[3] == (*leaf[:3], leaf[3].hex())
                assert row[4] == w.positions[leaf[:2]]
        res.append(dict(mode=mode, case=name, t=report[1], seed=21100+len(res), s=len(lines),
                        sid=q.sid.hex(), J=q.J.hex(), req=q.wire().hex(),
                        first=lines, final=report[5], cy=cy, accepted=accept,
                        first_counts=first, final_counts=final or first,
                        task_B=len(audit.task.encode()), proof_B=sum(len(x or b"") for x in wire),
                        retry_up_B=len(request), retry_down_B=sum(len(x) for x in extra),
                        report_B=len(report_bytes(report)), report_sha256=H(report_bytes(report)).hex()))

    ok = ("PASS", 1)
    partial = ("PASS", 0)
    good = {"PASS": 8}
    a, raw = start()
    wire0 = c.prove(raw)
    finish("normal", a, wire0, ok, good)
    a, raw = start()
    wire = c.prove(raw)
    wire[1] = flip(wire[1])
    finish("wrong-y", a, wire, ("REJECT", 0), good)
    a, raw = start()
    buf = c.latest.blocks.pop((2, 0))
    finish("missing-block", a, c.prove(raw), ("INCOMPLETE", 0), good)
    c.latest.blocks[2, 0] = flip(buf)
    a, raw = start()
    finish("changed-block", a, c.prove(raw), ("REJECT", 0), good)
    c.latest.blocks[2, 0] = buf
    a, raw = start()
    wire = c.prove(raw)
    wire[0] = flip(wire[0])
    finish("directory", a, wire, ("INCOMPLETE", 0), {"REJECT": 8})
    a, raw = start()
    finish("other-session", a, wire0, ("INCOMPLETE", 0), {"REJECT": 8})
    for case, val in [("late-frame", None), ("bad-unit", False)]:
        a, raw = start()
        wire = c.prove(raw)
        wire[3] = flip(wire[3]) if val is False else val
        finish(case, a, wire, partial, {"PASS": 4, "REJECT" if val is False else "TIMEOUT": 4},
               good, retry=True)
    a, raw = start()
    rec = c.latest.records.pop(0)
    finish("missing-batch", a, c.prove(raw), partial, {"PASS": 4, "MISSING": 4},
           {"PASS": 6, "MISSING": 2}, retry=True)
    c.latest.records[0] = rec
    a, raw = start(replace(job, s=4))
    finish("successor", a, c.prove(raw), ok, {"PASS": 4})
    # Correct the policy while the previous view is pinned. The next TPA sees the new view.
    a, raw = start()
    saved = w.header, w.J[:64]
    w.correct({0: (100, 100), 4: (105, 105)})
    cp.announce(w)
    c.refresh(w)
    assert saved == (w.header, w.J[:64])
    finish("in-flight", a, c.prove(raw), ok, good)
    a, raw = start(replace(job, minimum=w.seq))
    corrected = {"PASS": 4, "HOLD": 2, "DENY": 2}
    finish("correction", a, c.prove(raw), partial, corrected)
    for action, rank, data, levels in [
            ("replace", 0, block(10), {"PASS": 5, "HOLD": 2, "DENY": 1}),
            ("insert", 1, block(11), {"PASS": 6, "HOLD": 2, "DENY": 1}),
            ("delete", 2, None, {"PASS": 6, "HOLD": 2})]:
        old = None if action == "insert" else b.data(w.live[rank])
        v, delta = edit(w, w.header, action, rank, old, data)
        assert all(v.records[k] == val for k, val in w.records.items())
        assert all(v.positions[k] == val for k, val in w.positions.items())
        assert len(v.hist) == len(w.hist)+(action != "delete")
        do.deliver(v, delta, c, cp)
        w = v
        a, raw = start(Task(F, w.version, w.seq, len(w.live), mode, 2))
        finish(action, a, c.prove(raw), partial, levels)
    assert len(res) == len(do.reports)
    guards.extend(["nonzero", "wrong-report", "repeated-report", "retry-once", "immutable"])
    return res, guards


def updates_without_correction(mode):
    """Same file contents and edit order as the policy case, in a fresh execution."""
    def block(k):
        return Random(21000+k).randbytes(4096)
    do, cp, c = Owner(), Checkpoints(), Cloud()
    w, delta = initial([block(i) for i in range(8)], mode)
    do.deliver(w, delta, c, cp)
    rows = []
    for action, rank, buf in (("replace", 0, block(10)), ("insert", 1, block(11)),
                              ("delete", 2, None)):
        old = None if action == "insert" else b.data(w.live[rank])
        v, delta = edit(w, w.header, action, rank, old, buf)
        do.deliver(v, delta, c, cp)
        n = len(v.live)
        seed = 21111+v.version
        a = Auditor(Random(seed))
        raw = do.delegate(Task(F, v.version, v.seq, n, mode, 2), a, cp)
        wire = c.prove(raw)
        lines, cy, accepted = a.verify(wire)
        assert (cy, accepted) == ("PASS", 1)
        assert len(lines) == n and all(l[8] == "PASS" for l in lines)
        report = a.feedback()
        do.receive(report)
        rows.append(dict(mode=mode, case=action, t=v.version, s=n, seed=seed, req=raw.hex(),
                         J=v.J.hex(), cy=cy, accepted=accepted, final=lines,
                         proof_B=sum(map(len, wire)), report_sha256=H(report_bytes(report)).hex()))
        w = v
    return rows


if __name__ == "__main__":
    target = Path(sys.argv[1])
    target.mkdir(exist_ok=True, parents=True)
    rows, checks, controls = [], {}, []
    for fmt in ("tree", "pp"):
        observations, checks[fmt] = experiment(fmt)
        rows.extend(observations)
        controls.extend(updates_without_correction(fmt))
    assert [(r["case"], r["cy"], r["accepted"], r["final"]) for r in rows[:15]] == [
        (r["case"], r["cy"], r["accepted"], r["final"]) for r in rows[15:]]
    for c in controls:
        twin, = [r for r in rows if r["case"] == c["case"] and r["mode"] == c["mode"]]
        assert twin["seed"] == c["seed"] and twin["J"][:128] == c["J"][:128]
        assert twin["req"][96:] == c["req"][96:] and twin["req"][:32] == c["req"][:32]
        assert [x[:8] for x in twin["final"]] == [x[:8] for x in c["final"]]
    for name, entries in [("sessions", rows), ("guards", [checks]), ("controls", controls)]:
        (target/(name+".jsonl")).write_bytes("".join(b.dump(r)+"\n" for r in entries).encode())
    print(len(rows)+len(controls), "sessions, two backends agree.", checks)
