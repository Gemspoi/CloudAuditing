"""Single-threaded public opening work with one blst DLL (not for signing)."""
import ctypes as ct
import os
from pathlib import Path
from types import FunctionType
import opening as op

V, S = ct.c_void_p, ct.c_size_t
DEFAULT = Path(__file__).resolve().parents[2]/".build"/"round15"/"native"/"blst.dll"
PATH = Path(os.environ.get("BLST15", DEFAULT)).resolve()


class Native:
    def __init__(self):
        self.lib = ct.CDLL(str(PATH))

        def fn(name, ret, *args):
            f = getattr(self.lib, "blst_p1"+name)
            f.argtypes, f.restype = args, ret
            return f

        self.projective = ct.c_uint64 * (fn("_sizeof", S)()//8)
        affine = ct.c_uint64 * (fn("_affine_sizeof", S)()//8)
        assert ct.sizeof(affine) == 96 and ct.sizeof(self.projective) == 144
        decode = fn("_uncompress", ct.c_int, V, V)
        in_group = fn("_affine_in_g1", ct.c_bool, V)
        convert = fn("_from_affine", None, V, V)
        self.pack = fn("_compress", None, V, V)
        self.mul = fn("_mult", None, V, V, V, S)
        self.plus = fn("_add_or_double", None, V, V, V)
        self.size = fn("s_mult_pippenger_scratch_sizeof", S, S)
        self.msm = fn("s_mult_pippenger", None, V, V, S, V, S, V)
        self.aff, self.proj = {}, {}
        for k, p in enumerate(op.L):
            if p is None:
                continue
            a, j = affine(), self.projective()
            if decode(a, p.compress()) or not in_group(a):
                raise ValueError("basis")
            convert(j, a)
            self.aff[k], self.proj[k] = a, j
        self.addr = {k: ct.addressof(p) for k, p in self.aff.items()}
        # Same workspace reservation for every PP method, including the direct control.
        self.capacity = max(self.size(i) for i in range(1, 2*op.B+1))
        self.scratch = (ct.c_uint64 * ((self.capacity+7)//8))()
        self.zero = DirectPoint(self, self.projective())
        env = dict(vars(op), L={k: DirectPoint(self, p) for k, p in self.proj.items()},
                   ZERO=self.zero)
        self.direct = FunctionType(op.opening.__code__, env, "direct")
        self.reset()

    def reset(self):
        self.used = self.calls = 0

    def encode(self, p):
        buf = (ct.c_ubyte*48)()
        self.pack(buf, p)
        return bytes(buf)

    def add_msm(self, acc, coeffs):
        terms = [(k, x % op.ORDER) for k, x in enumerate(coeffs) if x]
        if not terms:
            return 0
        n = len(terms)
        ptrs = (V*n)(*(self.addr[k] for k, _ in terms))
        data = b"".join(x.to_bytes(32, "little") for _, x in terms)
        # blst accepts an explicit pointer array or one contiguous buffer followed by NULL.
        buf = ct.c_char_p(data)
        scalars = (V*2)(ct.cast(buf, V).value, None)
        part = self.projective()
        self.used = max(self.used, self.size(n))
        self.calls += 1
        if self.used > self.capacity:
            raise ValueError("MSM workspace")
        self.msm(part, ptrs, n, scalars, 255, self.scratch)
        self.plus(acc, acc, part)
        return n

    def prove(self, mode, claims, vectors):
        self.reset()
        if mode == "direct":
            return self.direct(claims, vectors, False)
        if mode not in ("batch", "joint") or len(claims) != len(vectors):
            raise ValueError("opening")
        out, count = self.projective(), 0
        acc = [0]*(2*op.B+1)
        for terms, vec in zip(op.weights(claims), vectors):
            if not 0 < len(vec) <= op.B:
                raise ValueError("batch size")
            for i, x, w in terms:
                if vec[i] != x:
                    raise ValueError("statement")
                for k, v in enumerate(vec):
                    if k != i and v:
                        acc[op.B+1-i+k] += w*v
            if mode == "batch" and len(vec) > 1:
                count += self.add_msm(out, acc)
                acc = [0]*len(acc)
        if mode == "joint":
            count += self.add_msm(out, acc)
        return self.encode(out), count


class DirectPoint:
    """Adapter for the unmodified round-12 opening(False) loop."""
    def __init__(self, backend, point):
        self.b, self.p = backend, point

    def scalar_mul(self, x):
        out = self.b.projective()
        self.b.mul(out, self.p, x.to_bytes(32, "little"), 255)
        return DirectPoint(self.b, out)

    def __add__(self, other):
        out = self.b.projective()
        self.b.plus(out, self.p, other.p)
        return DirectPoint(self.b, out)

    def compress(self):
        return self.b.encode(self.p)
