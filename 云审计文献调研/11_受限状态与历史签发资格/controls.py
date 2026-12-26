"""Functional regression cases for the encodings and the history decision rules."""
from common import Reader, challenge, entries, rt
from evidence import (World, archive_bytes, classify, current, group, mk_archives, patch,
                      restore, verify_history)
from positions import prove, verify
from joint import archive_body, make
from cryptography.exceptions import InvalidSignature


def bad(label, operation):
    try:
        operation()
    except (ValueError, InvalidSignature):
        return 1
    raise AssertionError(label)


def tests():
    pts = entries()
    t = rt.build(pts[:16], 1)
    cnt = 0
    sample = [2, 3, 8, 13]
    for n in range(1, 10):
        tiny = rt.build(pts[:n], 1)
        for mask in range(1, 1 << n):
            ranks = [j for j in range(n) if mask & 1 << j]
            for fixed in (True, False):
                pi, _ = prove(tiny, ranks, fixed=fixed)
                op = verify(tiny.root, ranks, pi, fixed=fixed)
                assert [x[0] for x in op] == ranks
                cnt += 1
    print("small-tree cases", cnt)
    reject = 0
    packet, _ = prove(t, sample)
    for ranks in ([], [-1], [16], [1, 1], [3, 1], [0, 1, 8, 13]):
        reject += bad("rank", lambda: verify(t.root, ranks, packet))
    for raw in (packet[:-1], packet + b"!", bytes([packet[0]^1])+packet[1:]):
        reject += bad("encoding", lambda: verify(t.root, sample, raw))
    reject += bad("varint", lambda: Reader(bytes([129, 0])).number())
    changed = rt.change(t, 0, "insert", rt.leaf(99, 0, 1, pts[9]))
    reject += bad("fixed layout", lambda: prove(changed, [0], fixed=True))
    cache = {}
    pi, _ = prove(t, sample, cache, 2)
    verify(t.root, sample, pi, cache, 2)
    saved = cache.copy()
    pi, _ = prove(changed, sample, cache, 2)
    reject += bad("cache rollback", lambda: verify(t.root, sample, pi, cache, 2))
    assert cache == saved
    pi, _ = prove(t, [1], saved, 2)
    reject += bad("missing cache", lambda: verify(t.root, [1], pi, {}, 2))
    print("current proof rejection cases", reject)

    archives = mk_archives(pts, "alternating")
    w = World(archives, pts, 64, "near")
    opened, _ = current(w, *challenge(452))
    g = group(opened)
    old, _, _ = w.prefix(g)
    h, _ = archive_bytes(archives, g, "alternating")

    def val(stream, rows=opened):
        return verify_history(w.master, w.message, w.trusted, w.seq, rows, stream)

    assert set(val(old+h).values()) == {"PASS"}
    block = opened[0]
    wrong = [(block[0], block[1]+1, *block[2:])] + opened[1:]
    rep = 0
    rep += bad("different revision", lambda: val(old+h, wrong))
    for data in (old+h[:-1], old+h+b"?", old[:-1]+h):
        rep += bad("length", lambda: val(data))
    for off in (0, 5, 20, 55, 93, 160, 64*220+65, len(old)-1, len(old)+2):
        x = bytearray(old+h)
        x[off] ^= 1
        rep += bad("field", lambda: val(bytes(x)))
    w.correct(0, 101, 102)
    rep += bad("previous status", lambda: val(old+h))
    new, _, _ = w.prefix(g)
    assert val(restore(old, patch(old, new))+h)[0] == "HOLD"
    w.correct(0, 100, 100)
    final, _, _ = w.prefix(g)
    assert val(restore(old, patch(old, final))+h)[0] == "DENY"
    rep += bad("missed status", lambda: val(restore(old, b"C")+h))
    for data in (b"Q", b"C!", b"D"+bytes([0, 1]), b"D"+bytes([5, 1, 0])):
        rep += bad("bad delta", lambda: restore(b"x", data))

    # Reauthenticate a fixture containing a malformed signature. The signature check is separate.
    w.records[0] = w.records[0][:-1] + bytes([w.records[0][-1]^1])
    w.checkpoint()
    new, _, _ = w.prefix(g)
    rep += bad("signature", lambda: val(new+h))
    print("history rejection cases", rep)

    # Histories in this fixture agree with contiguous runs in the verified current tree.
    leaves = [rt.leaf(i, 0, i//256, stamp) for i, stamp in enumerate(pts)]
    archives = {i: make(leaves[256*i:256*(i+1)]) for i in range(64)}
    w = World(archives, pts, 64, "near", make(leaves))
    refs = []
    opened, _ = current(w, *challenge(452), boundary=refs)
    g = group(opened)
    prefix, _, _ = w.prefix(g)
    _, zipped, _, _ = archive_body(archives, g, {i:i%256 for i in range(len(pts))}, refs)
    args = (w.master, w.message, w.trusted, w.seq, opened)
    assert set(verify_history(*args, prefix+zipped, refs=refs).values()) == {"PASS"}
    cross = bad("no references", lambda: verify_history(*args, prefix+zipped, refs=[]))
    cross += bad("wrong reference", lambda: verify_history(*args, prefix+zipped,
                                                           refs=list(reversed(refs))))
    cross += bad("no authenticated subtree", lambda: verify_history(*args, prefix))
    print("cross-tree rejection cases", cross)

    decisions = [(10, 19, "PASS"), (19, 20, "HOLD"), (20, 20, "HOLD"),
                 (20, 30, "HOLD"), (30, 30, "DENY"), (1, 9, "DENY"), (9, 10, "HOLD")]
    for lo, hi, expect in decisions:
        assert classify(10, 40, 20, 30, lo, hi) == expect
    assert classify(10, 40, 20, 20, 20, 20) == "DENY"
    assert bad("reversed", lambda: classify(10, 40, 20, 19, 15, 15))
    assert bad("out of order", lambda: classify(10, 40, 20, 30, 19, 15))
    print("time policy cases", len(decisions)+3)


if __name__ == "__main__":
    tests()
