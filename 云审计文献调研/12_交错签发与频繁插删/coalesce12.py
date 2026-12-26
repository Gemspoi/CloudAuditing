"""Count only work visible at publish boundaries, including page rebuilds."""
from base12 import entries, output
from traces import initial, add, SEEDS, PATTERNS
from paged import Pages
from adaptive12 import sequence

INTERVALS = (1,16,32,64,128,256,512,1024,2048)


def delta(old,new):
    changed = cheaper = fresh = 0
    for page,vec in new.items():
        if page not in old:
            fresh += 1
            cost = page.n
        elif old[page]==vec:
            continue
        else:
            cost = sum(a!=b for a,b in zip(old[page],vec))
        changed += cost
        cheaper += min(cost,page.n)
    return changed,cheaper,fresh


def count(pts,pattern,seed,mode):
    model = initial(pts)
    view = Pages(model,mode,False)
    initial_view = {p:tuple(p.vec) for p in view.pages}
    last = {k:initial_view for k in INTERVALS}
    cost = {k:[0,0,0] for k in INTERVALS}
    for j,(d,i) in enumerate(sequence(pattern,seed)):
        x = add(pts,j,16)
        model.pop(d)
        model.insert(i,x)
        view.edit(d,None)
        view.edit(i,x)
        if (j+1)%16==0:
            current = {p:tuple(p.vec) for p in view.pages}
            for k in INTERVALS[1:]:
                if (j+1)%k==0:
                    cost[k] = [a+b for a,b in zip(cost[k],delta(last[k],current))]
                    last[k] = current
    view.confirm(model)
    # The first row is the immediate single-edit policy for reference.
    for k in INTERVALS:
        c,low,fresh = cost[k]
        if k==1:
            c,low,fresh = sum(view.writes),"",""
        yield dict(pattern=pattern,seed=seed,lanes=mode,pairs=8192,interval=k,
                   snapshots=16384 if k==1 else 8192//k,terms=c,
                   cheaper_terms=low,new_pages=fresh,mean_terms=c/16384)


if __name__=="__main__":
    pts = entries()
    data = []
    for pattern in PATTERNS+("switch",):
        for seed in SEEDS:
            for mode in (257,258,259):
                data.extend(count(pts,pattern,seed,mode))
        output("合并发布",data)
        print(pattern,flush=True)
