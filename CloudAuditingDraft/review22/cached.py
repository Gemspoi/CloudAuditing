"""Upper-cache control: re-evaluate a previously verified sample, no fresh content claim."""
from compare import (b, p, F, H, fixture, invoke, oracle, counts, digest, Path, sys,
                     now, replace, Random, json)
from struct import pack, unpack


def ask(q, gs):
    return q.sid+H(q.J)+pack(">H", len(gs))+b"".join(pack(">H", g) for g in gs)


def respond(view, raw):
    b.require(raw[16:48] == H(view.J), "wrong checkpoint")
    n = int.from_bytes(raw[48:50], "big")
    b.require(n > 0 and len(raw) == 50+2*n, "length")
    gs = list(unpack(">"+str(n)+"H", raw[50:]))
    b.require(sorted(set(gs)) == gs, "order")
    payload = b"".join(view.status[g] for g in gs)+b.siblings(view.policy, gs)
    return p.frame(H(raw), 0, payload)


def refresh(q0, q, cached, tickets, req, packet):
    b.require(q0.J[:64] == q.J[:64] and q0.J[96:] < q.J[96:] and q0.ranks == q.ranks,
              "wrong archive")
    gs = sorted(tickets)
    b.require(req == ask(q, gs), "request")
    r = b.Reader(p.unframe(H(req), 0, packet))
    states = {g: r.get(193) for g in gs}
    b.require(b.rebuild(b.S, b.GRANTS, states, r) == q.J[64:96], "policy")
    r.end()
    for g, v in states.items():
        allow, l, e, z, u = unpack(">BQQQQ", v[160:])
        b.require(v[:-16] == tickets[g] and l <= z <= u <= e, "ticket or boundaries")
    result = []
    for row in cached:
        g, lo, hi = row[5:8]
        f = (None, g, lo, hi, *unpack(">BQQQQ", states[g][160:]))
        result.append((*row[:8], p.grade(f), row[9]))
    return result


def trial(m, seed):
    w, v, h = fixture("mirror", m, 0, 0)
    q0 = p.challenge(w, seed, 452, h=4, order="sorted")
    # The cache comes from ordinary successful historical checks, not an oracle.
    _, result, wire, _, _, _ = invoke(True, v, h, q0, "ok", None, False)
    oracle.check(result, oracle.expected(oracle.truth(w, q0)))
    cached = result[0]
    gs = sorted({r[5] for r in cached})
    # Recover the static ticket bytes from actual verified unit payloads.
    rows, _ = p.inspect_head(q0, wire[0])
    tickets = {}
    for j, part in enumerate(p.partition(q0, rows)):
        raw = p.unframe(q0.tag, j, wire[3+j])
        length = (220 if m == "tree" else 236)*len({rows[i][2] for i in part})
        for g in sorted({cached[i][5] for i in part}):
            t = raw[length:length+177]
            assert tickets.setdefault(g, t) == t
            length += 193
    assert sorted(tickets) == gs
    for epoch in (1, 2, 3):
        new, _, _ = fixture("mirror", m, epoch, 0)
        q = replace(q0, J=new.J, sid=H(b"cached"+q0.sid+new.J)[:16])
        start = now()
        raw = ask(q, gs)
        ready = now()
        packet = respond(new, raw)
        sent = now()
        current = refresh(q0, q, cached, tickets, raw, packet)
        end = now()
        truth = oracle.truth(new, q)
        assert current == truth
        old = respond(w, ask(q0, gs))
        try:
            refresh(q0, q, cached, tickets, raw, p.frame(H(raw), 0, old[38:]))
        except ValueError as err:
            assert str(err) == "policy"
        else:
            raise AssertionError("old policy accepted")
        yield dict(mode=m, seed=seed, epoch=epoch, archive=q.J[:64].hex(),
                   challenge=H(q.wire()[55:]).hex(), J=q.J.hex(), output=digest(current),
                   before=counts(cached), after=counts(current), credentials=len(gs),
                   down=len(packet), up=len(raw), g=sent-ready, v=ready-start+end-sent,
                   stale_rejected=True)


if __name__ == "__main__":
    jobs = [(m, s) for s in range(16) for m in ("tree", "pp")]
    Random(2234).shuffle(jobs)
    for mode in ("tree", "pp"):
        assert len(list(trial(mode, 21))) == 3
    with Path(sys.argv[1]).open("x", encoding="utf8", newline="\n") as output:
        for m, s in jobs:
            for rec in trial(m, s):
                output.write(b.dump(rec)+"\n")
    print("96 cached policy updates matched, old policy rejected")
