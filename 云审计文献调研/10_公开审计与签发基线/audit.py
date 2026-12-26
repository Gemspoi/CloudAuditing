"""Functional controls, not a leakage-resistant implementation.
Use ordinary Ed25519 for the public credential interface. No real keys or tokens.
"""
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
from secrets import randbelow
from struct import pack

from content import BASIS, D, ORDER, PARAMS, SIZE, Point, encode, msm
import ranktree as tree
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as Key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as Public

FILE = sha256(b"controlled study, file 1").digest()


def pk(sk):
    return sk.public_key().public_bytes_raw()


@dataclass(frozen=True)
class Context:
    user: int
    generation: int
    period: int
    seq: int
    prev: bytes
    operation: bytes
    credential: bytes

    def message(self, master, root, raw):
        if (len(root) != 40 or len(self.prev) != 32 or len(self.operation) != 32
                or len(self.credential) != 32 or len(master) != 32):
            raise ValueError("context width")
        return (b"snapshot-10" + FILE + PARAMS + master + bytes([raw])
                + pack(">QQQQ", self.user, self.generation, self.period, self.seq)
                + self.prev + self.operation + self.credential + root)


def credentials(uid, period, owner, second):
    return b"credential-10" + pack(">QQ", uid, period) + owner + second


class Issuer:
    def __init__(self, uid=1, period=64, authority=None):
        self.authority = authority or Key.generate()
        self.master = pk(self.authority)
        self.uid, self.period = uid, period
        self.user, self.extra = Key.generate(), Key.generate()
        first, second = pk(self.user), pk(self.extra)
        self.note = credentials(uid, period, first, second)
        self.ticket = first + second + self.authority.sign(self.note)
        self.fingerprint = sha256(self.note).digest()

    def context(self, generation, seq, prev, operation):
        return Context(self.uid, generation, self.period, seq, prev, operation, self.fingerprint)

    def sign(self, ctx, root, raw=False):
        msg = ctx.message(self.master, root, raw)
        u = self.user.sign(b"user" + msg)
        return self.ticket + u + self.extra.sign(b"issuer-share" + msg + u)


def check_signatures(master, ctx, root, raw, packet):
    # ctx is provided independently. This call does not implement a registry.
    if len(packet) != 256:
        raise ValueError("credential size")
    first, second = packet[:32], packet[32:64]
    note = credentials(ctx.user, ctx.period, first, second)
    if sha256(note).digest() != ctx.credential:
        raise ValueError("credential differs from trusted context")
    Public.from_public_bytes(master).verify(packet[64:128], note)
    msg = ctx.message(master, root, raw)
    first_sig = packet[128:192]
    Public.from_public_bytes(first).verify(first_sig, b"user" + msg)
    Public.from_public_bytes(second).verify(packet[192:], b"issuer-share" + msg + first_sig)


def grouping(epochs, separate):
    groups = defaultdict(list)
    for j, epoch in enumerate(epochs):
        groups[epoch if separate else 0].append(j)
    return [groups[group] for group in sorted(groups)]


def answer(data, weights, groups):
    vectors = [encode(x) for x in data]
    buf = bytearray()
    for group in groups:
        y = [0] * D
        for j in group:
            w = weights[j]
            y = [x + w * v for x, v in zip(y, vectors[j])]
        for x in y:
            buf.extend((x % ORDER).to_bytes(32, "big"))
    return bytes(buf)


def unpack_point(encoded):
    try:
        p = Point.uncompress(encoded)
    except (ValueError, RuntimeError) as e:
        raise ValueError("point encoding") from e
    if p.compress() != encoded:
        raise ValueError("point encoding")
    return p


def check_content(opened, weights, payload, separate, batch):
    groups = grouping([x[2] for x in opened], separate)
    if len(payload) != len(groups) * D * 32:
        raise ValueError("response count")
    values = [int.from_bytes(payload[i:i+32], "big") for i in range(0, len(payload), 32)]
    if any(v >= ORDER for v in values):
        raise ValueError("non-canonical field element")
    points = [unpack_point(x[3]) for x in opened]
    if batch and len(groups) > 1:
        # The whole response is fixed before drawing independent verifier coins.
        coeff = list(weights)
        folded = [0] * D
        for j, group in enumerate(groups):
            factor = randbelow(ORDER)
            for i in group:
                coeff[i] = weights[i] * factor % ORDER
            folded = [(old + factor * x) % ORDER
                      for old, x in zip(folded, values[j*D:(j+1)*D])]
        if msm(points, coeff) != msm(BASIS, folded):
            raise ValueError("batch mismatch")
    else:
        for j, group in enumerate(groups):
            lhs = msm([points[i] for i in group], [weights[i] for i in group])
            if lhs != msm(BASIS, values[j*D:(j+1)*D]):
                raise ValueError("response mismatch")


def check(master, ctx, root, packet, ranks, weights, proof, payload, mode):
    if mode not in ("raw", "one", "groups", "batch"):
        raise ValueError("mode")
    if len(ranks) != len(weights) or not all(0 < w < ORDER for w in weights):
        raise ValueError("challenge")
    check_signatures(master, ctx, root, mode == "raw", packet)
    if mode == "raw":
        if len(payload) != len(ranks) * SIZE:
            raise ValueError("block count")
        h = [sha256(payload[i:i+SIZE]).digest() for i in range(0, len(payload), SIZE)]
        return tree.verify(root, ranks, proof, h)
    opened = tree.verify(root, ranks, proof)
    check_content(opened, weights, payload, mode != "one", mode == "batch")
    return opened
