"""Li et al., IEEE TCC 10.1109/TCC.2026.3759303, author's pp. 5, 7–10.
Honest public fixtures. Normal response is the explicit five-tuple in V-A(7),
including TC_j. No key or permission updates are timed. One process only.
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

from native import (HERE, RAW, M1, M2, H, P, V, S, G2, b, p, op,
                    tick, bind, cache, content, layout)
from external import N, g2, h1, word, point, fid

assert __debug__ and N == 16384 and N & (N-1) == 0
GRID = (64, 128, 256, 452)
GAMMA = 4
DIGEST = 32
TBYTES = (2*N-1) * DIGEST
# Type-3 placement: source g, PK, X, Ppub, C1, C2 in G2; g1, g2, H2, H3, delta in G1.
# 'g2' imported from external.py denotes the G2 generator (g in Li's notation).
G = g2
G1_BASE = h1(b'Li_g1', b'g1')
DATA_BASE = h1(b'Li_g2', b'g2')
OWNER = b'bench20.current.owner'
GT = ct.c_uint64 * 72
assert bind('fp12_sizeof', S)() == ct.sizeof(GT) == 576
loop = bind('miller_loop', None, V, V, V)
finish = bind('final_exp', None, V, V)
mul = bind('fp12_mul', None, V, V, V)
encode_gt = bind('bendian_from_fp12', None, V, V)


def pair(left, right):
    t, out = GT(), GT()
    loop(t, M2.convert(right), M1.convert(left))
    finish(out, t)
    return out


def product(a, b):
    z = GT()
    mul(z, a, b)
    return z


def fun(x):
    buf = (ct.c_ubyte * 576)()
    encode_gt(buf, x)
    return H(bytes(buf))


def scalar(blob):
    return 1 + int.from_bytes(H(blob), 'big') % (P-1)


def identity_hash():
    return h1(b'Li_H2', OWNER)


def base_hash(i):
    return h1(b'Li_H3', fid + pack('>H', i+1))


def certify(pk):
    return scalar(OWNER + pk.compress())


def tree(messages, row):
    """Leaves at heap indices N..2N-1 in current rank order. No cached cloud hashes."""
    assert len(row) == N * 32 and len(messages) == N
    nodes = [b''] * N
    nodes.extend(H(fid + pack('>H', i+1) + word(m) + row[32*i:32*(i+1)])
                 for i, m in enumerate(messages))
    for k in range(N-1, 0, -1):
        nodes[k] = H(nodes[2*k] + nodes[2*k+1])
    return b''.join(nodes)  # index zero is empty; root is first on the wire


def reference(messages, row):
    """Owner builds a separate bottom-up tree before the audit."""
    nodes = [H(fid + pack('>H', i+1) + word(m) + row[32*i:32*i+32]) for i,m in enumerate(messages)]
    layers = [b''.join(nodes)]
    while len(nodes) > 1:
        nodes = [H(l+r) for l,r in zip(nodes[::2],nodes[1::2],strict=True)]
        layers.append(b''.join(nodes))
    return b''.join(reversed(layers))


def locate(actual, expected):
    """V-A(8): inspect only differing branches, checking both child hashes."""
    def node(data, k):
        return data[(k-1)*DIGEST:k*DIGEST]
    errors = []
    def visit(k):
        parent = node(actual, k)
        if parent == node(expected, k):
            return
        if k >= N:
            errors.append(k - N + 1)  # 1-based file index
            return
        if H(node(actual, 2*k).tobytes()+node(actual, 2*k+1).tobytes()) != parent:
            raise ValueError('inconsistent TC_j')
        visit(2*k)
        visit(2*k + 1)
    visit(1)
    return tuple(errors)


def second(buf):
    pt = G2.uncompress(buf)
    if pt.compress() != buf:
        raise ValueError('G2 encoding')
    return pt


class Li:
    def __init__(self, blocks):
        # V-A(1)–(5), current-owner fixture. No leakage experiments.
        self.blocks = blocks
        s1, s2, alpha, x, r2 = (scalar(b'Li-fixture'+bytes([i])) for i in range(5))
        sk = (s1+s2) % P
        self.pk = G.scalar_mul(sk)
        self.pub = G.scalar_mul(alpha)
        self.X = G.scalar_mul(x)
        y = (x + alpha * certify(self.pk)) % P
        assert G.scalar_mul(y) == self.X + self.pub.scalar_mul(certify(self.pk))
        u = identity_hash().scalar_mul(sk)
        self.c2 = G.scalar_mul(r2)
        msgs = list(map(scalar, blocks))
        self.tags, self.first = [], []
        for i, m in enumerate(msgs):
            r1 = scalar(b'Li-r1'+pack('>H', i+1))
            A = base_hash(i) + DATA_BASE.scalar_mul(m)
            sig = G1_BASE.scalar_mul(r1) + u + A.scalar_mul((y+r2) % P)
            self.tags.append(M1.convert(sig))
            self.first.append(M2.convert(G.scalar_mul(r1)))
        self.salts = [b''.join(word(scalar(b'Li-salt' + pack('>BH', j,i+1))) for i in range(N))
                      for j in range(GAMMA)]
        self.ref = [reference(msgs,row) for row in self.salts]

    def challenge(self, ref, seed):
        # V-A(6). Archive ranks/weights, independent row index. Prepare before timing.
        j = random.Random(2300000+1000*len(ref.ranks)+seed).randrange(GAMMA)
        buf = (b''.join(pack('>H',i+1)+word(c) for i,c in zip(ref.ranks,ref.weights,strict=True))
               +bytes([j])+self.salts[j])
        return (ref.ranks, ref.weights, j, self.salts[j]), buf

    def prove(self, chal):
        # V-A(7). Re-read all 4 KiB blocks and form one fresh tree per ordinary response.
        idx, weights, _, row = chal
        delta = M1.run([self.tags[i] for i in idx], weights)
        c1 = M2.run([self.first[i] for i in idx], weights)
        msg = list(map(scalar, self.blocks))
        total = sum(msg[i]*v for i,v in zip(idx,weights,strict=True)) % P
        tc = tree(msg, row)
        return b''.join((delta.compress(),word(total),tc,c1.compress(),self.c2.compress()))

    def verify(self, chal, raw):
        # V-A(8) and IV-B(8). Check the algebraic digest and the selected root.
        idx, weights, j, _ = chal
        if len(raw) != 48+32+TBYTES+2*96:
            return False, ()
        delta = point(raw[:48])
        total = int.from_bytes(raw[48:80], 'big')
        if total >= P:
            return False, ()
        tc = memoryview(raw)[80:-192]
        c1, c2 = second(raw[-192:-96]), second(raw[-96:])
        af = M1([base_hash(i) for i in idx],weights) + DATA_BASE.scalar_mul(total)
        scaled_pk = self.pk.scalar_mul(sum(weights) % P)
        cert = self.X + self.pub.scalar_mul(certify(self.pk))
        v = product(pair(G1_BASE,c1),pair(identity_hash(),scaled_pk))
        v = product(v,pair(af,cert))
        v = product(v,pair(af,c2))
        ok = fun(pair(delta,G)) == fun(v)
        ref = self.ref[j]
        if tc[:DIGEST] != ref[:DIGEST]:
            return False, locate(tc,ref)
        return ok, ()


def warm_check(obj, chal):
    good = obj.prove(chal)
    j = chal[2]
    assert good[80:-192] == obj.ref[j] and obj.verify(chal,good) == (True,())
    assert obj.verify(chal,good[:-1]) == (False,())
    val = (int.from_bytes(good[48:80],'big')+1) % P
    assert obj.verify(chal,good[:48]+word(val)+good[80:]) == (False,())
    # Verified response to changed synthetic data. Restore the original blocks before timing.
    for ids in ((chal[0][0],),(chal[0][0],chal[0][-1])):
        saved = {i:obj.blocks[i] for i in ids}
        try:
            for i,block in saved.items():
                obj.blocks[i] = bytes([block[0]^1])+block[1:]
            assert obj.verify(chal,obj.prove(chal)) == (False,tuple(i+1 for i in ids))
        finally:
            for i,block in saved.items():
                obj.blocks[i] = block
    return H(good).hex()


fixtures = HERE/'raw'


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
    return dict(environment=current, same_host_profile=match, clock='perf_counter_ns',
                source_sha256={f: H((HERE/f).read_bytes()).hex() for f in
                               ('li.py', 'native.py', 'external.py')})


def run():
    out, info = RAW/'li.jsonl', RAW/'li-machine.json'
    if out.exists() or info.exists():
        raise FileExistsError('Select a new BENCH20_OUT to repeat Li')
    record = host()
    record.update(start_utc=datetime.now(timezone.utc).isoformat(), warm={}, n=N,
                  layout_seed=41172, block_bytes=4096, gamma=GAMMA, encoding='complete TC_j, BFS',
                  paper='10.1109/TCC.2026.3759303 V-A(6)-(8)')
    live = layout(N)[1]
    blocks = [content.block(*b.data(x)[:2]) for x in live]
    assert all(len(v) == 4096 for v in blocks)
    record['file_sha256'] = hashlib.sha256(b''.join(blocks)).hexdigest()
    assert record['file_sha256'] == json.loads((fixtures/'pascd-machine.json').read_text('utf8'))['file_sha256']
    w = SimpleNamespace(J=b'', mode='pp', live=live)
    queries = {(s, seed): p.challenge(w, seed, s=s, order='sorted') for s in GRID
               for seed in range(99, 130 if s == 452 else 110)}
    saved = {}
    for name in ('scale', 'external', 'pascd'):
        for line in (fixtures/(name+'.jsonl')).read_text('utf8').splitlines():
            row = json.loads(line)
            if row['N'] == N:
                key = row['s'], row['seed']
                assert row['ranks_hash'] == H(queries[key].wire()[55:]).hex()
                saved.setdefault(key, set()).add(row['route'])
    assert len(saved) == 60 and all(len(val) == 9 for val in saved.values())
    print('file and 60 reference tapes match, building offline tags and trees', flush=True)
    obj = Li(blocks)
    record['reference_sha256'] = [H(buf).hex() for buf in obj.ref]
    results = []
    for s in GRID:
        warm, _ = obj.challenge(queries[s,99], 99)
        record['warm'][str(s)] = warm_check(obj, warm)
        print('warm and localization OK', s, flush=True)
        for seed in range(100, 130 if s == 452 else 110):
            ref = queries[s,seed]
            req, buf = obj.challenge(ref, seed)
            gc.collect()
            start = tick()
            msg = obj.prove(req)
            middle = tick()
            ok, errors = obj.verify(req, msg)
            stop = tick()
            j = req[2]
            tc = msg[80:-192]
            assert ok and not errors and tc == obj.ref[j]
            assert len(buf) == s*34 + 1 + 32*N
            results.append(dict(case=str(N), N=N, route='li', seed=seed, s=s, row=j,
                                gen_ns=middle-start, ver_ns=stop-middle, accepted=ok,
                                up=len(buf), down=len(msg), tree_B=len(tc), other_B=len(msg)-len(tc),
                                proof_hash=H(msg).hex(), tree_sha256=H(tc).hex(), weight_bits=255,
                                ranks_hash=H(ref.wire()[55:]).hex()))
        print('measured', s, len(results), 'cumulative rows', flush=True)
    assert len(results) == 60
    record['end_utc'] = datetime.now(timezone.utc).isoformat()
    with out.open('x', encoding='utf8', newline='\n') as f:
        f.writelines(b.dump(row)+'\n' for row in results)
    with info.open('x', encoding='utf8', newline='\n') as f:
        f.write(json.dumps(record, indent=2)+'\n')


if __name__ == '__main__':
    run()
