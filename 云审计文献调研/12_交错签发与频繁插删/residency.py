"""Admission-cache alternatives with an explicit byte budget and no saved decisions."""
from functools import lru_cache
from math import comb
from struct import pack
from base12 import N, Reader, now
from admission import save_cache, RAW, MEMO, qualify


@lru_cache(None)
def probability(n,s):
    return 1-comb(N-n,s)/comb(N,s)


def choose(s,cap,available):
    # Here the birth widths are known from the trace format. No future samples are read.
    order = sorted(available)
    sums = [0.]
    for b in order:
        sums.append(sums[-1]+probability(256 if b<64 else 16,s))
    best = (-1.,0,0)
    for m in range(1+min(len(order),(cap-32)//142)):
        n = min(len(order),m+(cap-32-142*m)//34)
        best = max(best,(140*sums[m]+96*sums[n],m,n))
    _,m,n = best
    return order[:m],order[m:n]


def mixed_state(master,d):
    # High bit of the two-byte id denotes a hash entry (log capacity 1024).
    return save_cache(master,"mix",{b+32768*(len(v)==32):v for b,v in sorted(d.items())})


def mixed_read(master,state):
    r = Reader(state[0])
    d = {}
    while r.pos<len(state[0]):
        code = int.from_bytes(r.get(2),"big")
        d[code%32768] = r.get(32 if code>=32768 else MEMO)
    if mixed_state(master,d)!=state:
        raise ValueError("mixed local tag")
    return d


def mixed_trial(l,msg,groups,cached,cap,size,token,projected):
    cache = mixed_read(l.master,cached)
    hits = sorted(set(groups)&set(cache))
    w = b"".join(projected(l,b) for b in hits if len(cache[b])==32)+l.packet(groups,cache)[0]
    start = now()
    d = mixed_read(l.master,cached)
    r = Reader(w)
    for b in hits:
        if len(d[b])==32:
            val = r.get(MEMO)
            if token(b,val)!=d[b]:
                raise ValueError("memo identity")
            d[b] = val
    verdict,roots,new = qualify(l.master,msg,l.trusted,l.seq,groups,w[r.pos:],d,"memo")
    duration = now()-start
    d.update(new)
    memo,hashes = choose(size,cap,d)
    # A hash cannot be promoted until the associated projection has been received.
    nxt = {b:d[b] for b in memo}
    for b in hashes:
        nxt[b] = d[b] if len(d[b])==32 else token(b,d[b])
    num = sum(len(cache[b])==MEMO for b in hits)
    return verdict,roots,mixed_state(l.master,nxt),len(w),len(hits),num,duration


def status_trial(l,msg,groups,cache,cap,cold,rp,sp):
    # Strong alternative for this layout. Each credential owns two disjoint siblings.
    # The server knows the last acknowledged cache, including the previous version.
    g = sorted({int.from_bytes(l.records[b][2:4],"big") for b in groups})
    n = len(g)
    assert all(x%4==0 for x in g) and sp>=64*n
    r = Reader(cold)
    receipts = r.get(len(groups)*RAW)
    states = {i:r.get(160) for i in g}
    rp_raw = r.get(rp)
    for _ in range(2):
        for i in g:
            states[i] += r.get(32)
    rest = r.get(sp-64*n)
    r.end()
    hits = {i for i in g if cache.get(i)==states[i]}
    flags = sum(1<<j for j,i in enumerate(g) if i in hits).to_bytes((n+7)//8,"little")
    w = receipts+flags+b"".join(states[i] for i in g if i not in hits)+rp_raw+rest
    start = now()
    r = Reader(w)
    rebuilt = r.get(len(groups)*RAW)
    bits = int.from_bytes(r.get((n+7)//8),"little")
    assert bits>>n==0
    data = {i:cache[i] if (bits>>j)&1 else r.get(224) for j,i in enumerate(g)}
    rebuilt += b"".join(data[i][:160] for i in g)+r.get(rp)
    rebuilt += b"".join(data[i][a:a+32] for a in (160,192) for i in g)+r.get(sp-64*n)
    r.end()
    assert rebuilt==cold
    result,roots,_ = qualify(l.master,msg,l.trusted,l.seq,groups,rebuilt)
    elapsed = now()-start
    cache.update(data)
    # This lossless cache is reauthenticated each time and has no protected tag.
    nxt = {i:cache[i] for i in sorted(cache)[:cap//226]}
    length = len(b"".join(pack(">H",i)+v for i,v in nxt.items()))
    return result,roots,nxt,len(w),len(hits),length,elapsed
