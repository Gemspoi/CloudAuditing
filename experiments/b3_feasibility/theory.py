"""Shape-only packet accounting. No crypto or timing. Slots/indices are zero-based."""
from bisect import bisect_left
from functools import lru_cache
from itertools import accumulate
from random import Random
from statistics import median

N, S, Q, D = 16384, 452, 256, 133
MS = [4, 16, 64, 128, 256]
RATIOS = [1, 5, 10, 20, 30, 50]
ROUNDS = [1, 5, 10, 20, 50]
WIDTHS = [128]*8+[64]*232+[32]*16
CORRECT = [82]*184+[81]*16
REPS = 30
assert sum(WIDTHS) == sum(CORRECT) == N
SEED = 230100
ROUTES = ['B0', 'B1-Tree', 'B2-Tree', 'B1-PP', 'B2-PP', 'B3-A', 'B3-B', 'B1-compact']


def order(n):
    a = list(range(n))
    Random(23001).shuffle(a)
    return a


@lru_cache(1)
def indices():
    ids = order(N)
    pos = {u: k for k, u in enumerate(ids)}
    ends = list(accumulate(WIDTHS, initial=0))
    return ids, pos, ends


def allocation(m, seed):
    """Equal numbers of batches per residue, near-equal draw per batch."""
    ids, pos, ends = indices()
    rng = Random(seed)
    pool = 8 if m == 4 else 256
    batches = [b for c in range(4) for b in rng.sample(range(c, pool, 4), m//4)]
    rng.shuffle(batches)
    a, r = divmod(S, m)
    slots = {b: sorted(rng.sample(range(WIDTHS[b]), a+(i < r))) for i, b in enumerate(batches)}
    ranks = sorted(pos[ends[b]+j] for b, js in slots.items() for j in js)
    return ranks, slots


def frontier(size, hits):
    def walk(lo, n, a, b):
        if a == b:
            yield lo, n
        elif n > 1:
            k = bisect_left(hits, lo+n//2, a, b)
            yield from walk(lo, n//2, a, k)
            yield from walk(lo+n//2, n-n//2, k, b)
    return list(walk(0, size, 0, len(hits)))


def vi(x):
    return max(1, (x.bit_length()+6)//7)


def bounds(m, seed, growing):
    ids, _, ends = indices()
    ranks, slots = allocation(m, seed)
    batches = sorted(slots)
    grants = sorted({b if growing else b % 4 for b in batches})
    g = len(grants)
    border = frontier(N, ranks)
    refs = {tuple(ids[k:k+n]): j for j, (k, n) in enumerate(border)}
    # All trees here are canonical. Equality of ordered leaf lists determines subtree reuse.
    L = sum(vi(ids[k])+1+vi(bisect_left(ends, ids[k]+1)-1)+48 for k in ranks)
    directory = L+32*len(border)+(S+len(border)-1+7)//8
    cuts = [tuple(range(ends[b]+k, ends[b]+k+n)) for b in batches
            for k, n in frontier(WIDTHS[b], slots[b])]
    raw = 32*len(cuts)
    compressed = (len(cuts)+7)//8+sum(vi(refs[x]) if x in refs else 32 for x in cuts)
    tree = 1+sum(vi(j) for js in slots.values() for j in js)+min(raw, compressed)
    wR, wS = len(frontier(1024, batches)), len(frontier(256, grants))
    base = 337+2*38+directory+32*D
    prefix = 38+193*g+32*(wR+wS)
    B = base+prefix
    G = max(js[-1] for js in slots.values())+max(WIDTHS[b]-1-js[0] for b, js in slots.items())
    return dict(g=g, m=m, dir=directory, dir_edges=len(border), slots=tree, wR=wR, wS=wS,
                G=G, Af=sum((WIDTHS[b]-1)*len(js) for b, js in slots.items()),
                B0=base, Tree=B+220*m+tree, PP=B+236*m+S+48,
                A=B+51*m+tree, B=B+179*m+tree)


def table():
    out = ['|凭据分布|m|g|B0|B1/B2 Tree|B1/B2 PP|B3-A|B3-B / B1-compact|',
           '|---|---:|---:|---:|---:|---:|---:|---:|']
    for grow in (False, True):
        for m in MS:
            cells = [bounds(m, SEED+j, grow) for j in range(REPS)]
            out.append('|'+('随批' if grow else '固定')+'|'+'|'.join(
                f'{median(x[k] for x in cells):g}' for k in ('m','g','B0','Tree','PP','A','B'))+'|')
    return '\n'.join(out)


if __name__ == '__main__':
    print(table())
