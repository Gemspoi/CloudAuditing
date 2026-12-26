"""Adaptive layout at page rebuilds, without future-trace information."""
from statistics import mean
from base12 import output, entries, N, rt
from paged import Pages, prove_pages, read_pages
from opening import opening, check
from traces import SEEDS, PATTERNS, SCALE, initial, events, add, stats
from compare12 import Trace, test_case
from bench import challenge


def sequence(pattern,seed):
    if pattern=="switch":
        for i,name in enumerate(("uniform","head","hot","drain")):
            yield from events(name,2048,seed+i)
    else:
        yield from events(pattern,8192,seed)


def test_trajectory(pts,pattern,seed):
    model = initial(pts)
    modes = (257,258,259) if pattern=="switch" else (259,)
    views = [Pages(model,m,timed=False) for m in modes]
    for j,(d,i) in enumerate(sequence(pattern,seed)):
        leaf = add(pts,j,16)
        model.pop(d)
        model.insert(i,leaf)
        for p in views:
            p.edit(d,None)
            p.edit(i,leaf)
        if j+1 in SCALE:
            for p in views:
                p.confirm(model)
                dense = sum(z.m==257 for z in p.pages)
                yield dict(pattern=pattern,seed=seed,pairs=j+1,lanes=p.m,dense=dense,**stats(p))


if __name__=="__main__":
    pts = entries()
    data,full = [],[]
    for pattern in PATTERNS+("switch",):
        for seed in SEEDS:
            data.extend(test_trajectory(pts,pattern,seed))
        print(pattern,data[-1]["mean_terms"],flush=True)
        output("重建选页",data)
    for pattern in PATTERNS:
        trace = Trace(pts,pattern,512,41172,256)
        for mode in (259,257,258):
            view = trace.build(mode)
            if mode==259:
                view.confirm(trace.model,True)
            row = test_case(trace,view,*challenge(452),False)
            full.append(dict(pattern=pattern,mean_edit_ms=mean(view.times),
                             dense=sum(p.m==257 for p in view.pages),**row))
            print(pattern,mode,round(mean(view.times),2),row["total_B"],flush=True)
            output("重建报文",full)
