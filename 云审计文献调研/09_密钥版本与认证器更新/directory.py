"""One signed snapshot. Measures rank multiproofs only, never leakage security.
48-byte fields stand in for encoded commitments. Ed25519 models an ordinary
authentic header, with an independently supplied latest revision. No key queries.
"""
from pathlib import Path
import sys, csv, random
from hashlib import sha256, sha384
from dataclasses import dataclass
from time import perf_counter_ns
from statistics import median
from bisect import bisect_left
OUT = Path(__file__).resolve().parent
sys.path.insert(0, str(OUT.parents[1] / '.build/crypto'))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

def u(x):
    return x.to_bytes(8, 'big')

@dataclass(frozen=True)
class Tree:
    size: int
    digest: bytes
    body: bytes = b''
    left: object = None
    right: object = None
    def ref(self):
        return u(self.size) + self.digest

def leaf(body):
    if len(body) != 72:
        raise ValueError('bad leaf')
    return Tree(1, sha256(b'L' + body).digest(), body)

def join(l, r):
    return Tree(l.size+r.size, sha256(b'I'+l.ref()+r.ref()).digest(), b'', l, r)

def entry(i, rev, k):
    return u(i)+u(rev)+u(i % k)+sha384(u(i)+u(rev)).digest()

def build(i, n, k):
    if n == 1:
        return leaf(entry(i, 0, k))
    return join(build(i, n//2, k), build(i+n//2, n-n//2, k))

def touches(ranks, lo, n):
    j = bisect_left(ranks, lo)
    return j < len(ranks) and ranks[j] < lo+n

def proof(t, ranks, lo=0):
    if not touches(ranks, lo, t.size):
        return b'P'+t.ref()
    if t.size == 1:
        return b'L'+t.body
    return b'I'+proof(t.left, ranks, lo)+proof(t.right, ranks, lo+t.left.size)

def head(revision, t):
    return b'demo-file-v1'+u(revision)+t.ref()

def verify(pub, rev, n, ranks, blob, sig):
    if not ranks or list(ranks) != sorted(set(ranks)) or ranks[0]<0 or ranks[-1]>=n:
        raise ValueError('bad ranks')
    cur, found = 0, {}
    def take(m):
        nonlocal cur
        cur += m
        if cur > len(blob):
            raise ValueError('short proof')
        return blob[cur-m:cur]
    def parse(lo, depth=0):
        if depth > 64:
            raise ValueError('depth cap')
        op = take(1)
        if op == b'P':
            size = int.from_bytes(take(8), 'big')
            if not 0 < size <= n or touches(ranks, lo, size):
                raise ValueError('missing selected leaf')
            return Tree(size, take(32))
        if op == b'L' and touches(ranks, lo, 1):
            t = leaf(take(72))
            found[lo] = t.body
            return t
        if op != b'I':
            raise ValueError('unexpected node')
        l = parse(lo, depth+1)
        r = parse(lo+l.size, depth+1)
        if not touches(ranks, lo, l.size+r.size):
            raise ValueError('redundant path')
        return join(l, r)
    t = parse(0)
    if cur != len(blob) or t.size != n or sorted(found) != list(ranks):
        raise ValueError('wrong snapshot')
    pub.verify(sig, head(rev, t))
    return t, found

def edit(t, j, action, body=None):
    if t.size == 1:
        if j != 0 or not t.body:
            raise ValueError('leaf was not opened')
        if action == 'drop':
            return None
        if action == 'insert':
            return join(leaf(body), t)
        if action == 'replace':
            return leaf(body)
        raise ValueError(action)
    if j < t.left.size:
        l = edit(t.left, j, action, body)
        return t.right if l is None else join(l, t.right)
    r = edit(t.right, j-t.left.size, action, body)
    return t.left if r is None else join(t.left, r)

def timed(f):
    runs = []
    for _ in range(11):
        t = perf_counter_ns()
        f()
        runs.append(round((perf_counter_ns()-t)/1e6, 6))
    return median(runs), '|'.join(map(str, runs))

def rejected(fn):
    try:
        fn()
    except (ValueError, InvalidSignature):
        return 1
    return 0

def save(name, lines):
    with (OUT/name).open('w', encoding='utf-8-sig', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=lines[0].keys())
        writer.writeheader()
        writer.writerows(lines)

def main():
    key = Ed25519PrivateKey.generate()
    pub = key.public_key()
    n, rev = 16384, 99
    rows, checks = [], []
    for k in (1, 4, 16, 64):
        t = build(0, n, k)
        sig = key.sign(head(rev,t))
        for s in (1,32,128,452):
            ranks = sorted(random.Random(90210).sample(range(n),s))
            blob = proof(t, ranks)
            run = lambda: verify(pub, rev, n, ranks, blob, sig)
            opened, selected = run()
            assert opened.ref() == t.ref()
            assert all(selected[j] == entry(j,0,k) for j in ranks)
            ms, runs = timed(run)
            visited = len({j%k for j in ranks})
            rows.append(dict(n=n,s=s,k=k,visited=visited,proof_B=len(blob),sig_B=len(sig),
                with_response_B=len(blob)+len(sig)+4256,check_ms=ms,runs=runs))
        # One rank path suffices to compute each new root locally in this test.
        j = n//2
        path = proof(t,[j])
        partial, _ = verify(pub,rev,n,[j],path,sig)
        def record(name, ok):
            checks.append(dict(k=k,case=name,expected=1,actual=int(ok)))
        for action, body in [('replace',entry(j,1,k)), ('insert',entry(n,0,k)), ('drop',None)]:
            full = edit(t,j,action,body)
            new = edit(partial,j,action,body)
            new_sig = key.sign(head(rev+1,new))
            new_ranks = [j-1,j,j+1]
            _, vals = verify(pub,rev+1,new.size,new_ranks,proof(full,new_ranks),new_sig)
            expect = {'replace':[entry(j-1,0,k),body,entry(j+1,0,k)],
                      'insert':[entry(j-1,0,k),body,entry(j,0,k)],
                      'drop':[entry(j-1,0,k),entry(j+1,0,k),entry(j+2,0,k)]}[action]
            record(action,new.ref()==full.ref() and list(vals.values())==expect)
        record('different revision rejected',rejected(lambda:verify(pub,rev+1,n,[j],path,sig)))
        record('different rank rejected',rejected(lambda:verify(pub,rev,n,[j+1],path,sig)))
        record('short proof rejected',rejected(lambda:verify(pub,rev,n,[j],path[:-1],sig)))
    save('目录多重证明.csv',rows)
    save('目录判例.csv',checks)
    assert all(r['actual']==r['expected'] for r in checks)
    print(len(checks), 'checks passed')
if __name__ == '__main__':
    main()
