"""Same logical traces for dense pages, 16 lanes, 256 one-slot lanes, and rank AVL."""
from random import Random
from statistics import mean
from base12 import N, rt, now, output, entries
from paged import Pages, LANES
from joint import make

PATTERNS = ("uniform","head","hot","drain")
SCALE = (512,2048,8192)
SEEDS = (41172,70219,28370)


def events(pattern,k,seed):
    rng = Random(seed)
    for j in range(k):
        d,i = rng.randrange(N), rng.randrange(N)
        if pattern == "head":
            i = 0
        elif pattern == "hot":
            i = N//2 + rng.randrange(-48,49)
        elif pattern == "drain":
            d,i = 0,N-1
        yield d,i


def initial(points):
    return [rt.leaf(i,0,i%64,pts) for i,pts in enumerate(points)]


def add(points,j,batch):
    return rt.leaf(N+j,0,64+j//batch,points[j%N])


def percentile(data,p):
    return sorted(data)[(len(data)*p+99)//100-1]


def replay(points,pattern,edits,seed,cap=256,real=False,lanes=LANES):
    rows = initial(points)
    old = make(rows) if real else None
    pages = {m:Pages(rows,m,timed=real) for m in lanes}
    old_ms = []
    for j,(d,i) in enumerate(events(pattern,edits,seed)):
        leaf = add(points,j,cap)
        rows.pop(d)
        rows.insert(i,leaf)
        if real:
            start = now()
            old = rt.change(old,d,"delete")
            old_ms.append(now()-start)
            start = now()
            old = rt.change(old,i,"insert",leaf)
            old_ms.append(now()-start)
        for p in pages.values():
            p.edit(d,None)
            p.edit(i,leaf)
        if j+1 in SCALE or j+1 == edits:
            for p in pages.values():
                p.confirm(rows)
            yield j+1, rows, old, pages, old_ms


def stats(p):
    return dict(pages=len(p.pages),splits=p.splits,merges=p.merges,redistributions=p.balance,
                terms=sum(p.writes),mean_terms=mean(p.writes),p95_terms=percentile(p.writes,95),
                p99_terms=percentile(p.writes,99),max_terms=max(p.writes))


if __name__ == "__main__":
    pts = entries()
    data = []
    for pattern in PATTERNS:
        for seed in SEEDS:
            for num, _, _, pages, _ in replay(pts,pattern,max(SCALE),seed):
                for key,p in pages.items():
                    data.append(dict(pattern=pattern,seed=seed,pairs=num,lanes=key,**stats(p)))
        print(pattern,[round(x["mean_terms"],2) for x in data[-5:]])
    output("编辑轨迹",data)
