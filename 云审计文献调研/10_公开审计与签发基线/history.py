"""Additional public evidence for original issuance. Histories and checkpoints are fixtures.
This is a baseline for the number of signatures, not a Hu implementation.
"""
from bisect import bisect_left
from hashlib import sha256
from statistics import median
from struct import unpack
from time import perf_counter_ns

from content import N, block, entries
from audit import Issuer, answer, check, check_signatures, grouping
from bench import challenge, write_csv
import ranktree as tree


def archive_leaf(node, offset):
    if node.size == 1:
        return node
    if offset < node.l.size:
        return archive_leaf(node.l, offset)
    return archive_leaf(node.r, offset - node.l.size)


def path(node, indices):
    """Static median-split tree. Reuse the current openings as leaf values."""
    tree.ranks_ok(indices, node.size)
    output = bytearray()

    def build(x, low, begin, end):
        if begin == end:
            output.extend(x.root[8:])
        elif x.size != 1:
            split = low + x.l.size
            j = bisect_left(indices, split, begin, end)
            build(x.l, low, begin, j)
            build(x.r, split, j, end)

    build(node, 0, 0, len(indices))
    return b"".join(map(tree.u, indices)) + output


def validate_path(root, known, pi):
    start = len(known) * 8
    if len(pi) < start:
        raise ValueError("slot count")
    indices = unpack(f">{len(known)}Q", pi[:start])
    n = unpack(">Q", root[:8])[0]
    tree.ranks_ok(indices, n)

    def rebuild(size, low, begin, end):
        nonlocal start
        if begin == end:
            if start + 32 > len(pi):
                raise ValueError("short historical path")
            start += 32
            return tree.ref(size, pi[start-32:start])
        if size == 1:
            return tree.leaf(*known[begin]).root
        split = low + size // 2
        j = bisect_left(indices, split, begin, end)
        left = rebuild(size // 2, low, begin, j)
        right = rebuild(size - size // 2, split, j, end)
        return tree.ref(size, tree.digest(b"I", left, right))

    if rebuild(n, 0, 0, len(known)) != root or start != len(pi):
        raise ValueError("historical opening")


def verify(master, opened, pins, tickets, packets):
    """The separate authorization/time service pins context and receipt, not leaf contents."""
    groups = grouping([o[2] for o in opened], True)
    if len(packets) != len(groups):
        raise ValueError("batch count")
    for g, packet in zip(groups, packets):
        tag = opened[g[0]][2]
        ctx, receipt = pins[tag]
        root, signatures = packet[:40], packet[40:168]
        if sha256(ctx.message(master, root, False)).digest() != receipt:
            raise ValueError("history receipt")
        check_signatures(master, ctx, root, False, tickets[ctx.period] + signatures)
        # Retained items are linked in stable-id order, even if current ranks changed.
        validate_path(root, sorted(opened[j] for j in g), packet[168:])


def trial(points, batches, epochs, retired):
    owner = Issuer(9, epochs + 1)
    founders = [Issuer(1, j, owner.authority) for j in range(epochs)]
    archives, receipts, signed = {}, {}, {}
    # Consecutive batches can use the same period key. Include deleted leaves in their own slots.
    for b in range(batches):
        person = founders[b * epochs // batches]
        stamps = points[b::batches]
        size = len(stamps) * (1 + retired)
        base = tree.build([points[0]] * size, 1)
        for slot, stamp in enumerate(stamps):
            id0 = b + batches * slot
            base = tree.change(base, slot * (1 + retired), "replace",
                               tree.leaf(id0, 0, b, stamp))
            if retired:
                base = tree.change(base, slot * 2 + 1, "replace",
                                   tree.leaf(id0 + N, 0, b, points[N-1-id0]))
        ctx = person.context(0, b, bytes(32), sha256(b"batch" + tree.u(b)).digest())
        archives[b] = base
        signed[b] = base.root + person.sign(ctx, base.root)[128:]
        receipts[b] = (ctx, sha256(ctx.message(person.master, base.root, False)).digest())

    current = tree.build(points, batches)
    ctx = owner.context(1, 101, bytes(32), sha256(b"current").digest())
    packet = owner.sign(ctx, current.root)
    ranks, weights = challenge(452)
    proof = tree.prove(current, ranks)
    payload = answer([block(i) for i in ranks], weights, [list(range(len(ranks)))])
    opened = check(owner.master, ctx, current.root, packet, ranks, weights, proof, payload, "one")
    groups = grouping([item[2] for item in opened], True)
    evidence, tickets = [], {}
    for group in groups:
        b = opened[group[0]][2]
        indices = sorted(opened[j][0] // batches * (1 + retired) for j in group)
        wanted = sorted(opened[j] for j in group)
        assert [archive_leaf(archives[b], pos) for pos in indices] == [tree.leaf(*x) for x in wanted]
        evidence.append(signed[b] + path(archives[b], indices))
        period = receipts[b][0].period
        tickets[period] = founders[period].ticket
    times = []
    for rep in range(6):
        start = perf_counter_ns()
        verify(owner.master, opened, receipts, tickets, evidence)
        end = perf_counter_ns()
        if rep:
            times.append((end - start) / 1e6)
    try:
        verify(owner.master, opened, receipts, tickets, evidence[:-1] + [evidence[-1][:-1]])
    except ValueError:
        pass
    else:
        raise AssertionError("incomplete historical evidence")
    assert len(groups) == batches and len(tickets) == epochs
    extra = sum(map(len, evidence)) + sum(map(len, tickets.values()))
    wire = len(proof) + len(packet) + len(current.root) + len(payload)
    assert wire == 103047
    return dict(epochs=epochs, batches=batches, retained="1/2" if retired else "1/1",
                current_B=wire, historical_B=extra, both_B=wire + extra,
                single_answer_B=len(payload), tickets_B=128 * epochs,
                signed_roots_B=168 * batches, slot_B=8 * len(opened),
                hashes_B=extra - 128 * epochs - 168 * batches - 8 * len(opened),
                verify_history_ms=median(times),
                **{f"run{i+1}_ms": t for i, t in enumerate(times)})


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run without -O")
    points = entries()
    rows = [trial(points, b, k, retired) for retired in (0, 1)
            for k, b in ((1, 1), (1, 4), (1, 64), (4, 64), (16, 64), (64, 64))]
    write_csv("来源复核.csv", rows)
    print(len(rows), "sets of historical proofs verified")
