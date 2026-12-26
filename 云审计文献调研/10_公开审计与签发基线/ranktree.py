"""A full, ordered AVL tree. The writer keeps local metadata, not the blocks.
The audit proof conveys the size of a left child, with no implicit perfect-tree rule.
"""
from bisect import bisect_left
from dataclasses import dataclass
from hashlib import sha256
from struct import pack, unpack


def u(n):
    return pack(">Q", n)


def ref(n, h):
    return u(n) + h


def digest(tag, *parts):
    return sha256(tag + b"".join(parts)).digest()


@dataclass(frozen=True, slots=True)
class Node:
    size: int
    h: int
    root: bytes
    data: bytes = b""
    l: object = None
    r: object = None


def leaf(i, rev, epoch, stamp):
    data = pack(">QQQ", i, rev, epoch) + stamp
    return Node(1, 1, ref(1, digest(b"L", data)), data)


def join(l, r):
    n = l.size + r.size
    return Node(n, 1 + max(l.h, r.h), ref(n, digest(b"I", l.root, r.root)), b"", l, r)


def balance(a, b):
    if a.h > b.h + 1:
        if a.l.h >= a.r.h:
            return join(a.l, join(a.r, b))
        c = a.r
        return join(join(a.l, c.l), join(c.r, b))
    if b.h > a.h + 1:
        if b.r.h >= b.l.h:
            return join(join(a, b.l), b.r)
        c = b.l
        return join(join(a, c.l), join(c.r, b.r))
    return join(a, b)


def build(stamps, versions, start=0, stop=None):
    stop = len(stamps) if stop is None else stop
    if stop <= start:
        raise ValueError("empty snapshot")
    if stop - start == 1:
        return leaf(start, 0, start % versions, stamps[start])
    mid = (start + stop) // 2
    return join(build(stamps, versions, start, mid), build(stamps, versions, mid, stop))


def change(t, idx, op, value=None):
    if op not in ("replace", "insert", "delete") or not 0 <= idx < t.size + (op == "insert"):
        raise ValueError("action or rank")
    if t.size == 1:
        if op == "delete":
            return None
        if op == "insert":
            return join(t, value) if idx == 1 else join(value, t)
        return value
    l, r = t.l, t.r
    if idx < l.size:
        l = change(l, idx, op, value)
    else:
        r = change(r, idx - l.size, op, value)
    if l is None or r is None:
        return l or r
    return balance(l, r)


def ranks_ok(ranks, size):
    if (not ranks or ranks[0] < 0 or ranks[-1] >= size
            or list(ranks) != sorted(set(ranks)) or not 0 < size < 2**63):
        raise ValueError("non-canonical rank list")


def varint(x):
    out = bytearray()
    while x >= 128:
        out.append(128 | (x & 127))
        x >>= 7
    out.append(x)
    return bytes(out)


def prove(t, ranks, raw=False, legacy=False):
    """Raw mode omits a leaf hash recoverable from a returned block."""
    ranks_ok(ranks, t.size)
    out = bytearray()

    def walk(x, lo, a, b):
        if a == b:
            out.extend(b"P" + x.root if legacy else x.root[8:])
        elif x.size == 1:
            if legacy:
                out.extend(b"L" + x.data)
            else:
                out.extend(x.data[:24] if raw else x.data)
        else:
            out.extend(b"I" if legacy else varint(x.l.size))
            split = lo + x.l.size
            j = bisect_left(ranks, split, a, b)
            walk(x.l, lo, a, j)
            walk(x.r, split, j, b)

    walk(t, 0, 0, len(ranks))
    return bytes(out)


def verify(root, ranks, proof, raw_digests=None):
    """Reconstruct the full signed size/hash pair, independent of the prover tree."""
    if len(root) != 40:
        raise ValueError("root")
    n = unpack(">Q", root[:8])[0]
    ranks_ok(ranks, n)
    if raw_digests is not None and len(raw_digests) != len(ranks):
        raise ValueError("digest count")
    pos = 0
    opened = []

    def read(length):
        nonlocal pos
        part = proof[pos:pos + length]
        if len(part) != length:
            raise ValueError("truncated")
        pos += length
        return part

    def getsize():
        start = pos
        size = 0
        for shift in range(0, 63, 7):
            value = read(1)[0]
            size += (value & 127) << shift
            if value < 128:
                if proof[start:pos] != varint(size):
                    raise ValueError("non-canonical length")
                return size
        raise ValueError("excess length")

    def walk(size, lo, a, b, depth):
        if depth > 96:
            raise ValueError("depth")
        if a == b:
            return ref(size, read(32))
        if size == 1:
            meta = read(24)
            stamp = read(48) if raw_digests is None else raw_digests[a]
            if raw_digests is not None and len(stamp) != 32:
                raise ValueError("digest width")
            if b != a + 1 or ranks[a] != lo:
                raise ValueError("rank mismatch")
            opened.append((*unpack(">QQQ", meta), stamp))
            return ref(1, digest(b"L", meta, stamp))
        left = getsize()
        if not 1 <= left < size:
            raise ValueError("split")
        j = bisect_left(ranks, lo + left, a, b)
        l = walk(left, lo, a, j, depth + 1)
        r = walk(size - left, lo + left, j, b, depth + 1)
        return ref(size, digest(b"I", l, r))

    actual = walk(n, 0, 0, len(ranks), 0)
    if actual != root or pos != len(proof) or len(opened) != len(ranks):
        raise ValueError("wrong opening")
    return opened
