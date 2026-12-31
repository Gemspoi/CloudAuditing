"""Tian et al., Information Sciences 472, 2019, pp. 114–117, Fig. 4.

Public benchmark fixtures. Run separately from the archived routes. The only
timed functions are PASCD.prove and PASCD.verify. No reuse of GT pairings.
"""
import ctypes as ct
import gc
import hashlib
import importlib.metadata as meta
import json
import os
import platform
import random
import sys
import winreg
from datetime import datetime, timezone
from pathlib import Path
from struct import pack
from types import SimpleNamespace

from native import (HERE, RAW, CACHE, M1, M2, H, P, V, S, b, p, op,
                    tick, bind, cache, content, layout)
from external import N, U, g, g2, h1, word, unpack_fields

# pyblst has Miller products/final_verify, but no GT power or serialization.
# Use the same blst 0.3.16 handle bound by native.py, including the GT codec.
GT = ct.c_uint64 * 72
WIDTH = bind('fp12_sizeof', S)()
assert __debug__ and WIDTH == ct.sizeof(GT) == 12 * 48
ONE = bind('fp12_one', V)()
loop = bind('miller_loop', None, V, V, V)
finish = bind('final_exp', None, V, V)
mul = bind('fp12_mul', None, V, V, V)
sqr = bind('fp12_cyclotomic_sqr', None, V, V)
same = bind('fp12_is_equal', ct.c_bool, V, V)
in_gt = bind('fp12_in_group', ct.c_bool, V)
encode_gt = bind('bendian_from_fp12', None, V, V)
load_fp = bind('fp_from_bendian', None, V, V)
helper = CACHE / 'gt_window.dll'
power = ct.CDLL(str(helper)).gt_window
power.argtypes = (V, V, V, V, V, V)
power.restype = None
WIRE = 4 * WIDTH + 2 * 32
GRID = (64, 128, 256, 452)
fixtures = HERE / 'raw'


def pair(left, right):
    tmp, out = GT(), GT()
    loop(tmp, right, left)
    finish(out, tmp)
    return out


def exp(x, n):
    out = GT()
    power(out, x, word(n % P), ONE, sqr, mul)
    return out


def product(x, y):
    out = GT()
    mul(out, x, y)
    return out


def wire(x):
    buf = (ct.c_ubyte * WIDTH)()
    encode_gt(buf, x)
    return bytes(buf)


def decode(buf):
    # Inverse of blst/src/fp12_tower.c:blst_bendian_from_fp12:
    # wire traverses i,j,k; memory uses fp6[j].fp2[i].fp[k].
    if len(buf) != WIDTH:
        raise ValueError('GT length')
    x = GT()
    for i in range(3):
        for j in range(2):
            for k in range(2):
                pos = 48 * (4*i + 2*j + k)
                load_fp(ct.byref(x, 48 * (6*j + 2*i + k)), buf[pos:pos+48])
    if wire(x) != buf or not in_gt(x):
        raise ValueError('GT encoding/subgroup')
    return x


def check_gt():
    a, c = M1.convert(g), M2.convert(g2)
    base = pair(a, c)
    assert not same(base, ONE) and same(decode(wire(base)), base)
    for n in (0, 1, 15, 16, 33, P-1, int.from_bytes(H(b'check'), 'big') % P):
        assert same(exp(base, n), pair(M1.convert(g.scalar_mul(n)), c))
    assert same(exp(base, -1), exp(base, P-1))
    print('GT bytes', WIDTH, 'round-trip and G1/GT consistency OK', flush=True)


def nonzero(blob):
    return int.from_bytes(H(blob), 'big') % (P-1) + 1


def tag_proof(tags, owners, points, terms):
    # (2) or (4): each block has a full pairing and an independent GT power.
    agg = None
    for i, coef in terms:
        z = exp(pair(tags[i], points[owners[i]]), coef)
        agg = z if agg is None else product(agg, z)
    return agg


class PASCD:
    def __init__(self, live, reserved):
        assert len(live) == N and U == 4
        self.blocks = [content.block(*b.data(z)[:2]) for z in live]
        assert all(len(blob) == 4096 for blob in self.blocks)
        self.file_digest = hashlib.sha256(b''.join(self.blocks)).hexdigest()
        # EDHT version and synthetic operation time of each surviving block.
        self.meta = [pack('>IQ', b.data(z)[1]+1, b.data(z)[0]+1) for z in live]
        self.mu = h1(b'PASCD', b'mu')
        self.g1 = M1.convert(g)
        # 0 = manager, 1 and 2 = active writers, 3 = revoked writer.
        self.keys = [nonzero(b'PASCD-user' + bytes([j])) for j in range(U)]
        a = self.keys[0]
        self.y1 = g2.scalar_mul(a)
        self.public = M2.convert(self.y1)
        self.proxies = [g2.scalar_mul(a * pow(x, -1, P) % P) for x in self.keys]
        self.default = [1 + i % 2 for i in range(N)]
        self.active = [self.tag(i, j) for i, j in enumerate(self.default)]
        self.alternative = {i: self.tag(i, 3) for i in reserved}

    def tag(self, i, j):
        # (1) block is one big-endian integer reduced in the scalar field.
        mi = int.from_bytes(self.blocks[i], 'big') % P
        pt = self.mu.scalar_mul(nonzero(self.meta[i])) + g.scalar_mul(mi)
        return M1.convert(pt.scalar_mul(self.keys[j]))

    def revoke(self, D):
        # The four configurations share bytes and ranks, not the number of RU-blocks.
        self.tags, self.owners = self.active.copy(), self.default.copy()
        for i in D:
            self.tags[i], self.owners[i] = self.alternative[i], 3
        assert self.owners.count(3) == len(D)
        rng = random.Random(22500 + len(D))
        q, rho = rng.randrange(1, P), rng.randrange(1, P)
        theta = [(i, rng.randrange(1, P)) for i in D]
        # (11)–(14), executed before any online timing.
        src = {3: M2.convert(self.proxies[3].scalar_mul(q))}
        self.lam = [(i, q*rho*t % P) for i, t in theta]
        self.auth = exp(tag_proof(self.tags, self.owners, src, theta), rho)

    def challenge(self, ref, seed):
        idx = list(zip(ref.ranks, ref.weights, strict=True))
        assert all(self.owners[i] != 3 for i, _ in idx)
        coins = random.Random(22520000 + 1000 * len(idx) + seed)
        eta, eps, omega = (coins.randrange(1, P) for _ in range(3))
        rev = [(i, t * pow(eta, -1, P) % P) for i, t in self.lam]
        users = [M2.convert(y.scalar_mul(omega if j != 3 else omega * pow(eps, -1, P) % P))
                 for j, y in enumerate(self.proxies)]
        # Challenge-only exponents are known to the verifier before ProofGen.
        he = eta * eps % P
        verifier = (idx, eta, he, he * pow(omega, -1, P) % P, omega, omega*(1+eta) % P)
        return (idx, rev, users, coins), verifier

    def response(self, terms, mask):
        # (3),(5): beta is defined on D. Sum over D as in (4),(8) and p.116.
        return (mask + sum(int.from_bytes(self.blocks[i], 'big') * v for i, v in terms)) % P

    def prove(self, request):
        idx, rev, users, coins = request
        mask = coins.randrange(1, P)
        phi = tag_proof(self.tags, self.owners, users, idx)
        om1 = self.response(idx, mask)
        t = tag_proof(self.tags, self.owners, users, rev)
        om2 = self.response(rev, mask)
        aux = exp(pair(self.g1, self.public), -mask)  # (6)
        return wire(phi) + wire(t) + word(om1) + word(om2) + wire(self.auth) + wire(aux)

    def verify(self, state, raw):
        if len(raw) != WIRE:
            return False
        idx, eta, he, div, omega, scale = state
        phi, t = decode(raw[:WIDTH]), decode(raw[WIDTH:2*WIDTH])
        cut = 2*WIDTH+64
        om1, om2 = unpack_fields(raw[2*WIDTH:cut], 2)
        auth, aux = decode(raw[cut:cut+WIDTH]), decode(raw[cut+WIDTH:])
        if not same(auth, exp(t, div)):  # (7)
            return False
        total = sum(nonzero(self.meta[i]) * v for group in (idx, self.lam) for i, v in group)
        pt = self.mu.scalar_mul(total % P) + g.scalar_mul((om1 + eta*om2) % P)
        lhs = product(phi, exp(t, he))
        rhs = product(exp(pair(M1.convert(pt), self.public), omega), exp(aux, scale))
        return same(lhs, rhs)  # (8)


def host():
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                        r'HARDWARE\DESCRIPTION\System\CentralProcessor\0') as key:
        cpu = winreg.QueryValueEx(key, 'ProcessorNameString')[0]
    old = json.loads((fixtures/'machine.json').read_text('utf8'))
    current = dict(cpu=cpu, logical=os.cpu_count(), os=platform.platform(), python=sys.version,
                   libs={k: meta.version(k) for k in old['libs']},
                   dll=H(Path(os.environ['BLST15']).read_bytes()).hex(),
                   params=op.PARAM_ID.hex(), points=H(b''.join(cache())).hex())
    match = all(old[k] == v for k, v in current.items())
    if RAW.resolve() == fixtures.resolve():
        assert match, current
    print('same archived environment', match, current['os'], current['cpu'], current['dll'], flush=True)
    return dict(environment=current, same_host_profile=match, gt_bytes=WIDTH,
                native_window_sha256=H(helper.read_bytes()).hex(), clock='perf_counter_ns',
                source_sha256={f: H((HERE/f).read_bytes()).hex() for f in
                               ('pascd.py', 'gt_window.c', 'native.py', 'external.py')})


def warm_check(scheme, request, state):
    # Count actual operations on the untimed warm-up path only.
    from collections import Counter
    from contextlib import ExitStack
    from unittest.mock import patch
    with ExitStack() as ctx:
        counts = Counter()
        def counter(name, func):
            def record(*args):
                counts[name] += 1
                return func(*args)
            return record
        for fn in ('pair', 'exp', 'product', 'nonzero'):
            ctx.enter_context(patch(__name__ + '.' + fn, counter(fn, globals()[fn])))
        k = len(request[0]) + len(request[1])
        frame = scheme.prove(request)
        assert counts == Counter(pair=k+1, exp=k+1, product=k-2), counts
        counts.clear()
        assert scheme.verify(state, frame)
        assert counts == Counter(pair=1, exp=4, product=2, nonzero=k), counts
    # Reject a changed ordinary scalar, RU scalar and a valid but different GT authenticator.
    for offset in (2*WIDTH, 2*WIDTH+32):
        v = (int.from_bytes(frame[offset:offset+32], 'big') + 1) % P
        assert not scheme.verify(state, frame[:offset]+word(v)+frame[offset+32:])
    assert not scheme.verify(state, frame[:-2*WIDTH]+wire(exp(scheme.auth, 2))+frame[-WIDTH:])
    assert not scheme.verify(state, frame[:-1])
    return H(frame).hex()


def run():
    out, info = RAW/'pascd.jsonl', RAW/'pascd-machine.json'
    if out.exists() or info.exists():
        raise FileExistsError('Select a new BENCH20_OUT to repeat PASCD')
    check_gt()
    record = host()
    record.update(start_utc=datetime.now(timezone.utc).isoformat(), warm={})
    live = layout(N)[1]
    w = SimpleNamespace(J=b'', mode='pp', live=live)
    queries = {(s, seed): p.challenge(w, seed, s=s, order='sorted') for s in GRID
               for seed in range(99, 130 if s == 452 else 110)}
    # Fix D independently of timing, outside every challenge (including warm-ups).
    used = {i for z in queries.values() for i in z.ranks}
    reserved = random.Random(22051).sample(sorted(set(range(N)) - used), max(GRID)//20)
    record.update(revoked_ranks=reserved, n=N, layout_seed=41172, u=U, block_bytes=4096)
    # Check the exact ordinary challenge tape against all eight archived routes.
    saved = {}
    for name in ('scale', 'external'):
        for line in (fixtures/(name+'.jsonl')).read_text('utf8').splitlines():
            row = json.loads(line)
            if row['N'] == N:
                key = row['s'], row['seed']
                assert row['ranks_hash'] == H(queries[key].wire()[55:]).hex()
                saved.setdefault(key, set()).add(row['route'])
    assert len(saved) == 60 and all(len(val) == 8 for val in saved.values())
    print('60 tapes match; building 16384 offline tags', flush=True)
    scheme = PASCD(live, reserved)
    record['file_sha256'] = scheme.file_digest
    results = []
    for s in GRID:
        r = max(1, s//20)
        scheme.revoke(reserved[:r])
        warm = scheme.challenge(queries[s, 99], 99)
        record['warm'][str(s)] = warm_check(scheme, *warm)
        print('warm OK', s, r, flush=True)
        for seed in range(100, 130 if s == 452 else 110):
            ref = queries[s, seed]
            req, state = scheme.challenge(ref, seed)
            gc.collect()
            start = tick()
            msg = scheme.prove(req)
            middle = tick()
            ok = scheme.verify(state, msg)
            stop = tick()
            assert ok and len(msg) == WIRE
            results.append(dict(case=str(N), N=N, route='pascd', seed=seed, s=s, u=U, r=r,
                                gen_ns=middle-start, ver_ns=stop-middle, accepted=ok,
                                down=len(msg), proof_hash=H(msg).hex(), weight_bits=255,
                                ranks_hash=H(ref.wire()[55:]).hex()))
        print('measured', s, len(results), 'cumulative rows', flush=True)
    assert len(results) == 60
    record['end_utc'] = datetime.now(timezone.utc).isoformat()
    with out.open('x', encoding='utf8', newline='\n') as f:
        f.writelines(b.dump(row)+'\n' for row in results)
    with info.open('x', encoding='utf8', newline='\n') as f:
        f.write(json.dumps(record, indent=2)+'\n')


if __name__ == '__main__':
    if sys.argv[1:] == ['--check-gt']:
        check_gt()
        host()
    elif not sys.argv[1:]:
        run()
    else:
        raise SystemExit('pascd.py [--check-gt]')
