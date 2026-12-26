"""Metadata traffic with one returning verifier. Timings are deliberately omitted."""
from hashlib import sha256
from random import Random
from struct import unpack

from content import N, block, entries
from audit import Issuer, answer, check, check_content, check_signatures
from bench import write_csv
import ranktree as tree


def initial(body, lo, hi):
    if hi - lo == 1:
        return tree.leaf(*unpack(">QQQ48s", body[lo * 72:(lo + 1) * 72]))
    mid = (lo + hi) // 2
    return tree.join(initial(body, lo, mid), initial(body, mid, hi))


def replay(cached, delta):
    start = 0
    while start < len(delta):
        op, rank = unpack(">cQ", delta[start:start + 9])
        start += 9
        if op == b"-":
            cached = tree.change(cached, rank, "delete")
        elif op in (b"=", b"+"):
            node = tree.leaf(*unpack(">QQQ48s", delta[start:start + 72]))
            start += 72
            cached = tree.change(cached, rank, "insert" if op == b"+" else "replace", node)
        else:
            raise ValueError("unknown operation")
    return cached


def run(points, actions):
    data_for = {stamp: block(i) for i, stamp in enumerate(points)}
    issuer = Issuer()
    model = [tree.leaf(i, 0, i % 64, points[i]) for i in range(N)]
    actual = tree.build(points, 64)
    body = b"".join(x.data for x in model)
    cached = initial(body, 0, N)
    assert cached.root == actual.root
    prev = bytes(32)
    rng = Random(1495)
    next_id = N
    savings = 0
    rows = []
    for iteration in range(1, 25):
        delta = bytearray()
        if iteration > 1:
            for j in range(actions):
                rank = rng.randrange(len(model))
                if j % 3 == 2:
                    model.pop(rank)
                    delta.extend(b"-" + tree.u(rank))
                    actual = tree.change(actual, rank, "delete")
                else:
                    stamp = points[rng.randrange(N)]
                    if j % 3 == 0:
                        i, rev, _ = unpack(">QQQ", model[rank].data[:24])
                        node = tree.leaf(i, rev + 1, 64, stamp)
                        model[rank] = node
                        actual = tree.change(actual, rank, "replace", node)
                        delta.extend(b"=" + tree.u(rank) + node.data)
                    else:
                        node = tree.leaf(next_id, 0, 64, stamp)
                        next_id += 1
                        model.insert(rank, node)
                        actual = tree.change(actual, rank, "insert", node)
                        delta.extend(b"+" + tree.u(rank) + node.data)
        if iteration == 1 or actions:
            ctx = issuer.context(1, iteration, prev, sha256(delta).digest())
            packet = issuer.sign(ctx, actual.root)
            prev = sha256(ctx.message(issuer.master, actual.root, False)).digest()
            assert sha256(delta).digest() == ctx.operation
            candidate = replay(cached, delta)
            check_signatures(issuer.master, ctx, candidate.root, False, packet)
            cached = candidate
        assert cached.root == actual.root and cached.size == N
        ranks = sorted(Random(90209 + iteration).sample(range(N), 452))
        w = [j + 1 for j in range(len(ranks))]  # synthetic functional comparison only
        payload = answer([data_for[model[i].data[24:]] for i in ranks], w, [list(range(452))])
        direct = tree.prove(actual, ranks)
        opened = check(issuer.master, ctx, actual.root, packet, ranks, w, direct, payload, "one")
        # The local path is generated from the verified tree, not sent over the network.
        local = tree.verify(cached.root, ranks, tree.prove(cached, ranks))
        check_content(local, w, payload, False, False)
        assert opened == local and [tree.leaf(*z) for z in local] == [model[i] for i in ranks]
        transferred = len(body) if iteration == 1 else len(delta)
        savings += len(direct) - transferred
        rows.append(dict(actions_per_gap=actions, audit=iteration, path_B=len(direct),
                         cache_sync_B=transferred, common_B=len(packet)+40+len(payload),
                         cumulative_saving_B=savings))
    return rows


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run without -O")
    points = entries()
    results = []
    for actions in (0, 3, 30, 300):
        rows = run(points, actions)
        print(actions, "first positive", next((r["audit"] for r in rows
              if r["cumulative_saving_B"] > 0), None), "last", rows[-1])
        results.extend(rows)
    write_csv("重复审计与同步.csv", results)
