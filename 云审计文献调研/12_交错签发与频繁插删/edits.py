"""Real group operations on representative edits, separate from the longer cost counts."""
from statistics import mean
from traces import SEEDS, PATTERNS, replay, stats, percentile
from base12 import entries, output, now
from paged import Pages
from opening import B, value, commit
from traces import initial


if __name__ == "__main__":
    points = entries()
    data = []
    for workload in PATTERNS:
        for count,model,tree,pages,baseline in replay(points, workload, 512, SEEDS[0],real=True):
            for kind, p in pages.items():
                assert count == 512
                data.append(dict(workload=workload,lanes=kind,ops=len(p.times),
                                 avl_ms=mean(baseline),mean_ms=mean(p.times),
                                 p95_ms=percentile(p.times,95),p99_ms=percentile(p.times,99),
                                 max_ms=max(p.times),**stats(p)))
                print(workload,kind,round(mean(p.times),3),p.splits,p.merges,flush=True)
        output("更新计时",data)
