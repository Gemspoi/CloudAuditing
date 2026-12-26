"""Cross references into the authenticated current proof, no persistent verifier cache."""
from bisect import bisect_left
from random import Random
from common import N, challenge, entries, output, rt
from positions import Writer, prove, verify
from evidence import BATCHES, World, current, group, verify_history

WIDTH = N//BATCHES
STEPS = (0, 1, 8, 64, 512, 2048, 8192)


def make(items):
    if len(items) == 1:
        return items[0]
    m = len(items)//2
    return rt.join(make(items[:m]), make(items[m:]))


def archive_body(archives, groups, slots, refs):
    # Compare a raw packet with one carrying a selector bit per omitted subtree.
    by_ref = {v: i for i, v in enumerate(refs)}
    shared = Writer()
    raw = bytearray()
    idx_bytes = 0

    def walk(node, low, a, b):
        if a == b:
            shared.border += 1
            raw.extend(node.root[8:])
            found = node.root in by_ref
            shared.bit(found)
            if found:
                shared.reused += 1
                idx = rt.varint(by_ref[node.root])
                shared.extra += len(idx)
                shared.buf.extend(idx)
            else:
                shared.buf.extend(node.root[8:])
        elif node.size > 1:
            mid = low+node.l.size
            j = bisect_left(indices, mid, a, b)
            walk(node.l, low, a, j)
            walk(node.r, mid, j, b)

    for batch, rows in groups.items():
        indices = [slots[x[0]] for x in rows]
        rt.ranks_ok(indices, archives[batch].size)
        ids = b"".join(map(rt.varint, indices))
        idx_bytes += len(ids)
        raw.extend(ids)
        shared.buf.extend(ids)
        walk(archives[batch], 0, 0, len(rows))
    return bytes(raw), bytes(shared.buf), shared, idx_bytes


def limited(w, ranks, opened, archives, slots, groups, prefix, direct, cur, layout, edits):
    # A subtree exactly matching one signed batch can discharge its membership queries.
    # All openings for the batch must actually lie in that authenticated subtree.
    proof, _ = prove(w.tree, ranks)
    base = (w.master, w.message, w.trusted, w.seq, opened)
    for cap in (0, 4096, 16384, 32768, 65536, 98304):
        refs, chunks, covered = [], [], {}
        actual = verify(w.tree.root, ranks, proof, boundary=refs, limit=cap//40, anchors=chunks)
        assert actual == opened and len(chunks) <= 64 and 40*len(refs) <= cap
        for root, a, b in chunks:
            batch = actual[a][2]
            if sorted(actual[a:b]) == groups[batch]:
                covered[batch] = root
        pending = {b: rows for b, rows in groups.items() if covered.get(b) != archives[b].root}
        raw, zipped, z, _ = archive_body(archives, pending, slots, refs)
        assert verify_history(*base, prefix+raw, covered=covered) == direct
        if cap:
            packet = min(b"0"+raw, b"1"+zipped, key=len)
            assert verify_history(*base, prefix+packet[1:], refs=refs if packet[:1] == b"1" else None,
                                  covered=covered) == direct
        else:
            packet = raw
        yield dict(layout=layout, pairs=edits, cap_B=cap, held_B=40*len(refs),
                   chunks=len(chunks), whole=len(groups)-len(pending), hits=len(groups),
                   rest_siblings=z.border, reusable=z.reused, whole_only_B=len(raw),
                   chosen_B=len(packet), total_B=cur+8+len(prefix)+len(packet))


def run(points, layout, caps):
    per_batch = {b: [] for b in range(BATCHES)}
    slots, leaves = {}, []
    for i in range(N):
        b = i//WIDTH if layout == "contiguous" else i%BATCHES
        leaf = rt.leaf(i, 0, b, points[i])
        slots[i] = len(per_batch[b])
        per_batch[b].append(leaf)
        leaves.append(leaf)
    archives = {b: make(items) for b, items in per_batch.items()}
    t = make(leaves)
    model = list(range(N))
    ranks, weights = challenge(452)
    rng = Random(41172)
    last = 0
    for edits in STEPS:
        # Every step is a separate snapshot. Inserted leaves in each new batch
        # are ordered by stable id in that archive, irrespective of current rank.
        for start in range(last, edits, WIDTH):
            b = len(archives)
            extra = []
            for j in range(start, min(start+WIDTH, edits)):
                d, i = rng.randrange(N), rng.randrange(N)
                t = rt.change(t, d, "delete")
                model.pop(d)
                leaf = rt.leaf(N+j, 0, b, points[j])
                slots[N+j] = len(extra)
                extra.append(leaf)
                model.insert(i, N+j)
                t = rt.change(t, i, "insert", leaf)
            archives[b] = make(extra)
        last = edits
        w = World(archives, points, 64, "near", t)
        refs = []
        opened, cur = current(w, ranks, weights, [j%N for j in model], refs)
        assert [row[0] for row in opened] == [model[i] for i in ranks]
        groups = group(opened)
        prefix, _, _ = w.prefix(groups)
        raw, zipped, z, idx = archive_body(archives, groups, slots, refs)
        base = (w.master, w.message, w.trusted, w.seq, opened)
        direct = verify_history(*base, prefix+raw)
        via_ref = verify_history(*base, prefix+zipped, refs=refs)
        assert direct == via_ref and set(direct.values()) == {"PASS"}
        assert len(raw) == 32*z.border + idx
        packet = min(b"0"+raw, b"1"+zipped, key=len)
        assert verify_history(*base, prefix+packet[1:],
                              refs=refs if packet[:1] == b"1" else None) == direct
        common = cur+8+len(prefix)
        caps.extend(limited(w, ranks, opened, archives, slots, groups, prefix, direct,
                            cur, layout, edits))
        yield dict(layout=layout, pairs=edits, batches_hit=len(groups), current_B=cur,
                   current_siblings=len(refs), prefix_seq_B=8+len(prefix), slots_B=idx,
                   archive_siblings=z.border, reused=z.reused, ref_B=z.extra,
                   flags_B=(z.used+7)//8, raw_archive_B=len(raw), shared_archive_B=len(zipped),
                   chosen_archive_B=len(packet), total_B=common+len(raw),
                   chosen_total_B=common+len(packet), saved_B=len(raw)-len(packet))


if __name__ == "__main__":
    pts = entries()
    caps = []
    rows = [case for profile in ("contiguous", "interleaved") for case in run(pts, profile, caps)]
    output("临时空间.csv", caps)
    output("跨树复用.csv", rows)
    for x in rows:
        print(x["layout"], x["pairs"], x["reused"], x["archive_siblings"], x["saved_B"])
