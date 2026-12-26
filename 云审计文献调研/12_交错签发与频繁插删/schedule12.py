"""Verify the same public pairing equation with row, column or mixed grouping."""
from collections import Counter, deque
from statistics import median
from random import Random
from base12 import entries, now, output, rt, ORDER, Point
from opening import B, R, H, G, L, G2, miller_loop, final_verify, decode, weights, value, commit, opening, check
from bench import challenge
from compare12 import Trace, assemble


def centers(adj,k=1,delta=0):
    """Cost k per center plus delta per edge whose column is not selected.
    Return selected columns. An edge goes to its column whenever available.
    """
    m = len(adj)
    s,t = m+B,m+B+1
    graph = [{} for _ in range(t+1)]

    def link(i,j,v):
        graph[i][j] = v
        graph[j][i] = 0

    freq = Counter(i for row in adj for i in row)
    huge = k*(m+B+1)+sum(freq.values())*delta+1
    for j,row in enumerate(adj):
        link(s,j,k)
        for i in row:
            link(j,m+i,huge)
    for i,n in freq.items():
        link(m+i,t,k)
        link(s,m+i,delta*n)
    flow = 0
    while True:
        level = {s:0}
        q = deque([s])
        while q:
            u = q.popleft()
            for v,b in graph[u].items():
                if b and v not in level:
                    level[v] = level[u]+1
                    q.append(v)
        if t not in level:
            cols = {i for i in freq if m+i in level}
            rows = sum(any(i not in cols for i in row) for row in adj)
            assert flow == k*(rows+len(cols))+delta*sum(n for i,n in freq.items() if i not in cols)
            return cols
        # Blocking flow in the level graph. The smaller partition has at most B vertices.
        children = {u:[v for v,b in graph[u].items() if b and level[v]==d+1]
                    for u,d in level.items()}

        def send(u,amount):
            if u==t:
                return amount
            while children[u]:
                v = children[u][-1]
                sent = send(v,min(amount,graph[u][v]))
                if sent:
                    graph[u][v] -= sent
                    graph[v][u] += sent
                    if not graph[u][v]:
                        children[u].pop()
                    return sent
                children[u].pop()
            return 0

        while True:
            f = send(s,huge)
            if not f:
                break
            flow += f


def schedule(claims,pi,mode,unit):
    w = list(weights(claims))
    points = [decode(c) for c,_ in claims]
    adj = [[i for i,x,c in row] for row in w]
    if mode=="row":
        cols = set()
    elif mode=="col":
        cols = set(i for row in adj for i in row)
    elif mode=="cover":
        cols = centers(adj)
    elif mode=="cost":
        cols = centers(adj,*unit)
    else:
        raise ValueError("unknown grouping")
    left = {i:Point() for i in cols}
    prod = None
    nrow = dot = edges = e2 = 0
    for p,terms in zip(points,w):
        q = None
        for i,x,c in terms:
            dot += c*x
            edges += 1
            if i in cols:
                left[i] = left[i]+p.scalar_mul(c)
            else:
                q = (G2() if q is None else q)+R[B-i].scalar_mul(c)
                e2 += 1
        if q is not None:
            a = miller_loop(p,q)
            prod = a if prod is None else prod*a
            nrow += 1
    for i,p in left.items():
        a = miller_loop(p,R[B-i])
        prod = a if prod is None else prod*a
    rhs = miller_loop(decode(pi),H)*miller_loop(L[1].scalar_mul(dot % ORDER),R[B])
    if prod is None or not final_verify(prod,rhs):
        raise ValueError("grouped verification")
    return dict(rows=nrow,columns=len(cols),loops=nrow+len(cols)+2,g1=edges-e2,g2=e2)


def calibration():
    scalars = challenge(452)[1][:100]

    def cost(f):
        runs = []
        for _ in range(3):
            start = now()
            for a in scalars:
                f(a)
            runs.append((now()-start)*1e6/len(scalars))
        return round(median(runs))
    a = cost(lambda x:G.scalar_mul(x))
    b = cost(lambda x:H.scalar_mul(x))
    p = cost(lambda x:miller_loop(G,H))
    return (p,max(0,b-a))


def mixed(pts,width,seed):
    # Exactly 16,384 live coordinates in 256-wide old batches and 512 newer batches.
    lengths = [256]*(64-width*2)+[width]*512
    requested = set(Random(seed).sample(range(len(pts)),452))
    cur = 0
    vectors,claims = [],[]
    for b,n in enumerate(lengths):
        keep = [j for j in range(n) if j+cur in requested]
        if keep:
            vec = [value(rt.leaf(i,0,b,pts[i]),b"A") for i in range(cur,cur+n)]
            vectors.append(vec)
            claims.append((commit(vec).compress(),[(j,vec[j]) for j in keep]))
        cur += n
    assert cur==len(pts) and sum(len(x) for c,x in claims)==452
    return claims,opening(claims,vectors)[0]


def compare(label,seed,claims,pi,unit):
    check(claims,pi)
    out = []
    for mode in ("row","col","cover","cost"):
        durations = []
        for _ in range(3):
            start = now()
            cnt = schedule(claims,pi,mode,unit)
            durations.append(now()-start)
        out.append(dict(case=label,seed=seed,claims=len(claims),method=mode,**cnt,
                        median_ms=median(durations),pair_ns=unit[0],diff_ns=unit[1]))
    assert out[2]["loops"]<=min(x["loops"] for x in out)
    def model(x):
        return x["loops"]*unit[0]+x["g2"]*unit[1]
    assert model(out[3])==min(map(model,out))
    print(label,seed,[(x["loops"],round(x["median_ms"],1)) for x in out],flush=True)
    return out


if __name__=="__main__":
    pts = entries()
    unit = calibration()
    data = []
    for width in (1,8,16):
        for seed in (41172,70219,28370):
            data.extend(compare("width"+str(width),seed,*mixed(pts,width,seed),unit))
        output("配对调度",data)
    for count,cap in ((512,256),(8192,16)):
        trace = Trace(pts,"uniform",count,41172,cap)
        for mode in (0,258):
            page = trace.build(mode) if mode else None
            trace.log.publish(trace.old.root if not mode else page.tree.root,mode,count)
            wire,_,claims,_,_ = assemble(trace,page,*challenge(452))
            data.extend(compare("u"+str(count)+"m"+str(mode),41172,claims,wire[-4304:-4256],unit))
        output("配对调度",data)
