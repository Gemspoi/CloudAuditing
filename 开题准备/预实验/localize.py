"""Ideal group tests, no cryptographic operations. Run with Python 3.10+."""
import csv, random, statistics, math, sys
from pathlib import Path
from functools import lru_cache
N, TRIALS, SEED = 256, 200, 20261224
METHODS = ('individual', 'binary', 'cut4', 'adaptive')

@lru_cache(None)
def should_stop(m, failed_groups, slope):
    """Infer occupancy from this level only. The root test is already paid for."""
    occupancy = (failed_groups + 0.5) / (N // m + 1)
    p = 1 - (1 - occupancy)**(1/m)
    c = 0.0  # remaining cost for a known failed singleton
    t = 2
    while t <= m:
        h = t // 2
        expected_failed_children = 2 / (1 + (1 - p)**h)
        split = 2*(1+slope*h) + expected_failed_children*c
        direct = t*(1+slope)
        c = min(split, direct)
        t *= 2
    return direct <= split

def locate(bad, method, slope):
    # Only test() sees the hidden set. The strategy can read only its Boolean replies.
    tests = mass = 0
    def test(lo, m):
        nonlocal tests, mass
        tests += 1
        mass += m
        return not bad.isdisjoint(range(lo, lo+m))
    found = set()
    # All policies operate after the common root failure; exclude that cost.
    queue, m = [0], N
    while queue:
        if m == 1:
            found.update(queue)
            break
        if (method == 'individual' or (method == 'cut4' and m<=4)
                or (method=='adaptive' and should_stop(m,len(queue),slope))):
            for lo in queue:
                found.update(i for i in range(lo,lo+m) if test(i,1))
            break
        m //= 2
        queue = [j for lo in queue for j in (lo,lo+m) if test(j,m)]
    assert found == bad, (found,bad)
    return tests, mass, tests+slope*mass

def main(out):
    out.mkdir(exist_ok=True,parents=True)
    rng = random.Random(SEED)
    rows=[]
    for k in (1,4,16,32,64,128):
        for mode in ('random','run'):
            samples=[]
            for _ in range(TRIALS):
                if mode=='run':
                    i=rng.randrange(N-k+1)
                    samples.append(set(range(i,i+k)))
                else:
                    samples.append(set(rng.sample(range(N),k)))
            for slope in (0.01,0.05,0.20):
                for method in METHODS:
                    result=[locate(s,method,slope) for s in samples]
                    calls,mass,cost=zip(*result)
                    rows.append([N,k,mode,slope,method,TRIALS,*[round(x,4) for x in
                        (statistics.mean(calls),statistics.mean(mass),statistics.mean(cost),
                         sorted(cost)[math.ceil(.95*TRIALS)-1],statistics.stdev(cost))]])
    with (out/'summary.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.writer(f)
        w.writerow(['n','invalid','layout','slope','policy','trials','mean_tests','mean_items','mean_cost','p95_cost','sd_cost'])
        w.writerows(rows)
    print('Python',sys.version.split()[0],len(rows)*TRIALS,'correct set checks; fixed synthetic seed',SEED)
    for r in rows:
        if r[3]==0.05 and r[1] in (1,4,16,64,128) and (r[2]=='random' or r[1] in (16,64)):
            print(*r[1:9])
if __name__=='__main__':
    main(Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parent)
