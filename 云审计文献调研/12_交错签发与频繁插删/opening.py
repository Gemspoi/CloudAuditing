"""Functional, non-hiding Pointproofs equations (2020/419, 4.1 and 4.2).
Uses an ephemeral local test setup. Never deploy test parameters or use real records.
"""
from hashlib import sha256, shake_256
from secrets import randbelow
from struct import pack
from base12 import ORDER, Point, rt, now
from pyblst import BlstP2Element as G2, miller_loop, final_verify

B = 256
ZERO = Point()
G = Point.hash_to_group(b"g1", b"ROUND12_G1_XMD:SHA-256_SSWU_RO_")
H = G2.hash_to_group(b"g2", b"ROUND12_G2_XMD:SHA-256_SSWU_RO_")


def scalar(domain, data):
    return int.from_bytes(shake_256(domain+data).digest(48), "big") % ORDER


def value(leaf, domain):
    if leaf is None:
        return 0
    x = scalar(b"leaf12"+domain, leaf.data)
    if x == 0:
        raise ValueError("reserved empty coordinate")
    return x


def public_test_setup():
    # No scalar from setup is retained by the proof or verification procedures.
    secret = 1 + randbelow(ORDER-1)
    left, right = [G], [H]
    v = 1
    for i in range(1, 2*B+1):
        v = v*secret % ORDER
        left.append(G.scalar_mul(v) if i != B+1 else None)
        if i <= B:
            right.append(H.scalar_mul(v))
    return left, right


L, R = public_test_setup()
PARAM_ID = sha256(b"12-v1"+b"".join(x.compress() for x in L+R if x is not None)).digest()


def decode(raw):
    p = Point.uncompress(raw)
    if p.compress() != raw:
        raise ValueError("noncanonical commitment")
    return p


def commit(vec):
    if len(vec) > B:
        raise ValueError("capacity")
    c = ZERO
    for i, x in enumerate(vec, 1):
        if x:
            c = c + L[i].scalar_mul(x)
    return c


def change(c, edits):
    for i, old, new in edits:
        if old != new:
            c = c + L[i+1].scalar_mul((new-old) % ORDER)
    return c


def weights(claims):
    # Ordered, fixed-width transcript. Inputs contain the WHOLE claim, including values.
    if not claims:
        raise ValueError("empty")
    seeds = []
    for raw, items in claims:
        keys = [pos for pos, val in items]
        rt.ranks_ok(keys, B)
        if len(raw) != 48 or any(not 0 < x < ORDER for _, x in items):
            raise ValueError("claim")
        seeds.append(sha256(PARAM_ID+raw+pack(">H",len(keys))+
                            b"".join(bytes([i])+x.to_bytes(32,"big") for i, x in items)).digest())
    transcript = sha256(PARAM_ID+rt.u(len(seeds))+b"".join(seeds)).digest()
    for j, ((_, items), seed) in enumerate(zip(claims, seeds)):
        outer = scalar(b"cross12", rt.u(j)+transcript)
        yield [(pos, x, outer*scalar(b"same12", bytes([pos])+seed) % ORDER) for pos,x in items]


def opening(claims, vectors, together=True):
    # Combine public-basis coefficients before G1 operations. This is the very same
    # opening as generating each group's proof separately and weighting by its outer scalar.
    if len(claims) != len(vectors):
        raise ValueError("statement count")
    z = ZERO
    ops = 0
    acc = [0]*(2*B+1)
    for j, (terms, vec) in enumerate(zip(weights(claims), vectors)):
        if len(vec) > B:
            raise ValueError("width")
        for i, x, w in terms:
            if vec[i] != x:
                raise ValueError("wrong field element")
            offset = B+1-i
            for k, v in enumerate(vec):
                if k != i and v:
                    acc[offset+k] += w*v
        if not together or j+1 == len(claims):
            assert acc[B+1] == 0
            for k, y in enumerate(acc):
                if y:
                    ops += 1
                    z = z + L[k].scalar_mul(y % ORDER)
            acc = [0]*(2*B+1)
    return z.compress(), ops


def check(claims, pi):
    # Only R, H, L[1] (for the constant pairing), and PARAM_ID are read here.
    prod = None
    dot = 0
    for (raw, items), terms in zip(claims, weights(claims)):
        q = G2()
        for i, x, coeff in terms:
            dot += coeff*x
            q = q + R[B-i].scalar_mul(coeff)
        a = miller_loop(decode(raw), q)
        prod = a if prod is None else prod*a
    rhs = miller_loop(decode(pi), H)*miller_loop(L[1].scalar_mul(dot % ORDER), R[B])
    if prod is None or not final_verify(prod, rhs):
        raise ValueError("aggregated opening")


if __name__ == "__main__":
    for m in (1,2,12):
        vectors = [[scalar(b"test",pack(">HH",j,k)) for k in range(16)] for j in range(m)]
        claims = [(commit(v).compress(),[(i,v[i]) for i in (0,3,4,15)]) for v in vectors]
        a, n = opening(claims,vectors)
        b, n2 = opening(claims,vectors,False)
        assert a == b
        check(claims,a)
        print(m, len(a), n, n2, "OK")
