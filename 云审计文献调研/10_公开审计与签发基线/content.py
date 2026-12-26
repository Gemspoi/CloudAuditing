"""Synthetic 4 KiB blocks and public G1 commitments for the round 10 cost controls.

Only generated public metadata is cached. Never pass user data or secrets here.
"""
from hashlib import sha256, shake_256
from pathlib import Path
import sys
from time import perf_counter
import struct

OUT = Path(__file__).resolve().parent
WORK = OUT.parents[1] / ".build" / "round10"
sys.path.insert(0, str(WORK / "lib"))
from pyblst import BlstP1Element as Point

ORDER = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
SIZE = 4096
WIDTH = 31
D = (SIZE + WIDTH - 1) // WIDTH
N = 16384
DST = b"PUBLIC-AUDIT-10-BLS12381G1_XMD:SHA-256_SSWU_RO_"
BASIS = tuple(Point.hash_to_group(j.to_bytes(4, "big"), DST) for j in range(D))
SEED = b"synthetic-blocks-10-v1"
PARAMS = sha256(DST + SEED + struct.pack(">III", N, SIZE, WIDTH)
                + b"".join(p.compress() for p in BASIS)).digest()
CACHE = WORK / ("g1-" + PARAMS.hex()[:20] + ".bin")


def block(i, rev=0):
    return shake_256(SEED + struct.pack(">QQ", i, rev)).digest(SIZE)


def encode(data):
    if len(data) != SIZE:
        raise ValueError("only complete 4096 byte blocks")
    return tuple(int.from_bytes(data[j:j + WIDTH], "big") for j in range(0, SIZE, WIDTH))


def msm(points, weights):
    if len(points) != len(weights) or not weights:
        raise ValueError("dimension")
    acc = Point()
    for base, w in zip(points, weights):
        acc = acc + base.scalar_mul(w)
    return acc


def commit(data):
    return msm(BASIS, encode(data)).compress()


def prepare(fresh=False):
    WORK.mkdir(parents=True, exist_ok=True)
    if CACHE.exists() and not fresh:
        entries()
        print("Already prepared. Use --fresh to time a new run.")
        return
    start = perf_counter()
    output = bytearray()
    for i in range(N):
        output.extend(commit(block(i)))
        if (i + 1) % 2048 == 0:
            print(i + 1, round(perf_counter() - start, 2), "seconds", flush=True)
    seconds = perf_counter() - start
    body = PARAMS + output
    CACHE.write_bytes(body + sha256(body).digest())
    print("Built", N, "public commitments in", round(seconds, 3), "s, excluding disk.")
    entries()


def entries():
    raw = CACHE.read_bytes()
    if (len(raw) != 64 + 48 * N or raw[:32] != PARAMS
            or sha256(raw[:-32]).digest() != raw[-32:]):
        raise ValueError("incorrect cache")
    points = [raw[i:i + 48] for i in range(32, len(raw) - 32, 48)]
    if any(points[i] != commit(block(i)) for i in (0, 1, N // 2, N - 1)):
        raise ValueError("incorrect parameters")
    return points


if __name__ == "__main__":
    prepare("--fresh" in sys.argv)
