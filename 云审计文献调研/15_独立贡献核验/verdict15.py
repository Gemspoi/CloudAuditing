"""Qualification is per authenticated item. One weighted answer is checked separately."""
from collections import Counter
import json
from struct import pack, unpack
from cryptography.exceptions import InvalidSignature
from compare15 import (Reader, S, archive, sample, entries, old, check_content, group,
                       merkle_fixture, merkle_generate, merkle_verify, op)
from admission import header, qualify, archive_claims
from evidence import GRANTS, S as STATUS, merkle, pin, classify
from positions import verify

TIMEOUT = object()


def reference(state, lo, hi):
    start, end, safe, invalid = state
    if not (start <= safe <= invalid <= end and lo <= hi):
        raise ValueError("invalid timeline")
    def at(t):
        if t < start:
            return "BEFORE"
        if t >= invalid:
            return "AFTER"
        return "PASS" if t < safe else "HOLD"
    # Exact piecewise reference for integer test clocks, including endpoints.
    values = {at(t) for t in range(lo,hi+1)}
    if values in ({"BEFORE"},{"AFTER"}):
        return "DENY"
    return "PASS" if values == {"PASS"} else "HOLD"


def expected(tr, ranks):
    items = {}
    for k in ranks:
        i, rev, b, stamp = unpack(">QQQ48s",tr.model[k].data)
        assert tr.history[b][tr.slots[i]].data == tr.model[k].data
        _, g, lo, hi = unpack(">HHQQ",tr.log.records[b][:20])
        items[k] = reference(unpack(">QQQQ",tr.log.status[g][-32:]),lo,hi)
    return items


def read_evidence(master, trusted, ranks, packet):
    if packet is TIMEOUT:
        return "TIMEOUT", {}, None
    if packet is None:
        return "MISSING", {}, None
    try:
        r = Reader(packet)
        hd = r.get(424)
        seq, mode, d, h = unpack(">QHII", r.get(18))
        if mode != 0:
            raise ValueError("mode")
        root, msg = header(master,hd,mode)
        rows = verify(root,ranks,r.get(d))
        groups = group(rows)
        by_batch, roots, _ = qualify(master,msg,trusted,seq,groups,r.get(h))
        claims = archive_claims(groups,roots,r.get(len(ranks)))
        op.check(claims,r.get(48))
        y = r.get(4256)
        r.end()
        return "OK", {k:by_batch[x[2]] for k,x in zip(ranks,rows)}, (rows,y)
    except (ValueError, RuntimeError, InvalidSignature):
        return "REJECT", {}, None


def decide(tr, ranks, alpha, packet):
    state, items, body = read_evidence(tr.log.master,tr.log.trusted,ranks,packet)
    if state != "OK":
        return state, items
    try:
        check_content(body[0],alpha,body[1],False,False)
    except ValueError:
        return "CONTENT_REJECT", items
    return ("PASS" if all(v=="PASS" for v in items.values()) else "NOT_ALL_PASS"), items


def mixed():
    tr = archive("mixed",entries())
    ranks, weights, _ = sample(tr)
    tr.world = merkle_fixture(tr)
    tr.log.status = tr.log.status.copy()
    pp = lambda: old.assemble(tr,None,ranks,weights)[0]
    legacy = pp()
    status, clean = decide(tr,ranks,weights,legacy)
    assert status == "PASS" and clean == expected(tr,ranks)
    sealed = (tr.log.head, tr.log.log[-1][0], tr.world.head, tr.world.log[-1][0])
    for b, raw in tr.log.records.items():
        _, g, lo, hi = unpack(">HHQQ",raw[:20])
        cut = (5000,lo+1,lo)[b%3]
        tr.log.status[g] = tr.log.status[g][:-16]+pack(">QQ",cut,cut)
    # Only S and the checkpoint change. Both views keep the same t, archive and header.
    tr.log.auth = merkle(STATUS, GRANTS, tr.log.status)
    tr.log.seq += 1
    tr.log.trusted = pin(tr.log.message,tr.log.seq,tr.log.log[-1][0],tr.log.auth[-1][0])
    tr.world.status, tr.world.seq = tr.log.status, tr.log.seq
    tr.world.checkpoint()
    assert sealed == (tr.log.head,tr.log.log[-1][0],tr.world.head,tr.world.log[-1][0])
    reference_items = expected(tr,ranks)
    packet = pp()
    status, got = decide(tr,ranks,weights,packet)
    assert status=="NOT_ALL_PASS" and got==reference_items and len(got)==S
    assert set(got.values())=={"PASS","HOLD","DENY"}
    by_batch = old.inspect(tr.log.master,tr.log.trusted,ranks,weights,packet)[0]
    wire = merkle_generate(tr,ranks,weights)[0]
    other = merkle_verify(tr.world.master,tr.world.trusted,ranks,weights,wire)
    assert by_batch == other
    assert {k:other[unpack(">Q",tr.model[k].data[16:24])[0]] for k in ranks} == got
    altered = packet[:-1]+bytes([packet[-1]^1])
    assert decide(tr,ranks,weights,altered)==("CONTENT_REJECT",got)
    assert decide(tr,ranks,weights,legacy)==("REJECT",{})
    # A damaged common proof has no usable coverage. Independently verifiable
    # supplemental proofs use disjoint, locally specified subsets under the same J.
    broken = packet[:-4304]+bytes([packet[-4304]^1])+packet[-4303:]
    assert decide(tr,ranks,weights,broken)==("REJECT",{})
    subsets = [list(range(i,S,4)) for i in range(4)]
    recovered, statuses = {}, []
    for j, indexes in enumerate(subsets):
        ks, al = [ranks[i] for i in indexes], [weights[i] for i in indexes]
        sub = old.assemble(tr,None,ks,al)[0] if j in (0,1) else None
        sample_packet = (sub, sub[:-1] if sub else None, None, TIMEOUT)[j]
        outcome, detail, _ = read_evidence(tr.log.master,tr.log.trusted,ks,sample_packet)
        statuses.append(outcome)
        assert not recovered.keys() & detail.keys()
        recovered.update(detail)
    assert statuses == ["OK","REJECT","MISSING","TIMEOUT"]
    assert recovered == {ranks[i]:got[ranks[i]] for i in subsets[0]}
    return dict(clean=len(clean), mixed=dict(Counter(got.values())), pp_merkle_equal=True,
                overall=status, retained_after_y_error=len(got), old_checkpoint="REJECT",
                damaged_common_proof="REJECT", independent_subsets=statuses,
                recovered_items=len(recovered))


if __name__ == "__main__":
    count = crossing_empty = 0
    for safe in range(2,9):
        for invalid in range(safe,9):
            for lo in range(11):
                for hi in range(lo,11):
                    state = (2,8,safe,invalid)
                    assert classify(*state,lo,hi)==reference(state,lo,hi)
                    if safe == invalid == 2 and lo < 2 <= hi:
                        assert classify(*state,lo,hi) == "HOLD"
                        crossing_empty += 1
                    count += 1
    print(json.dumps(dict(windows=count, crossing_empty=crossing_empty, **mixed())))
