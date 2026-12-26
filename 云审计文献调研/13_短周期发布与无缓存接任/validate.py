"""Read-only, standard-library consistency checks for the round-13 measurement tables."""
import csv
from math import isfinite
from pathlib import Path

HERE = Path(__file__).resolve().parent
if not __debug__:
    raise RuntimeError("Run without -O")


def read(name,n,fields):
    with (HERE/(name+".csv")).open(encoding="utf-8-sig",newline="") as f:
        rows = list(csv.DictReader(f))
    assert len(rows)==n and len({tuple(x[a] for a in fields.split()) for x in rows})==n,name
    for row in rows:
        for k,v in row.items():
            if k not in ("kind","pattern","policy") and v!="":
                row[k] = float(v) if k.endswith("_ms") else int(v)
                assert isfinite(row[k]) and row[k]>=0
    return rows


def key(x):
    return tuple(x[c] for c in ("pattern","seed","cap","k"))


def audit(x):
    return x["pairs"],x["width"],x["s"]


def test():
    update = read("短周期更新",162,"pattern seed cap k shuffle")
    stateless = {key(x):x for x in update if not x["shuffle"]}
    for x in update:
        assert x["k"]*x["snapshots"]==x["pairs"] and x["k"]%x["width"]==0
        assert x["hashes"]<=x["eager_hashes"]
    assert sum(r["merges"] for r in update)>0
    carry = read("限额补证",180,"pattern seed k budget_B")
    saved = {}
    for x in carry:
        assert x["peak_B"]<=x["budget_B"]
        assert x["demand_B"]<=x["full_B"]==stateless[key(x)]["stateless_B"]
        if x["k"]==1:
            saved[x["pattern"],x["seed"],x["budget_B"]] = x["demand_B"]
    cache = read("等额保留",144,"pattern seed policy budget_B")
    for x in cache:
        assert x["peak_B"]<=x["budget_B"]
        if x["policy"]=="reset":
            assert x["total_B"]==saved[x["pattern"],x["seed"],x["budget_B"]]
    local = read("同周期计时",96,"pattern seed cap k")
    for x in local:
        assert key(x) in stateless and min(x["ring_group_ms"],x["ref_ms"])>0
    size = read("位置开口",252,"pairs width seed shuffle cap s")
    proof = {(audit(x),x["cap"]):x for x in size if not x["shuffle"] and x["seed"]==41172}
    single = read("单侧开口审计",18,"pairs width s cap")
    cost = {}
    for x in single:
        t = proof[audit(x),x["cap"]]
        assert all(t[c]==x[c] for c in ("dir_B","pages","extra_refs"))
        assert x["total_B"]==446+x["dir_B"]+x["hist_B"]+x["sample_B"]+48+4256
        if x["cap"]==32:
            cost[audit(x)] = x["total_B"]-x["hist_B"]
    cold = read("冷接任时间挑战",84,"pairs width q start w s")
    events = {}
    for x in cold:
        assert x["raw_B"]==236*x["hit"]+160*x["keys"]+x["paths_B"]
        assert x["signatures_B"]==128*x["hit"]
        assert 0<x["segments"]<=x["hit"]
        assert x["sent_B"]==x["packed_B"]-32*(x["hit"]-x["segments"])
        if x["total_B"]!="":
            assert x["total_B"]==x["sent_B"]+cost[audit(x)]
        if x["w"]==64 and not x["start"] and x["q"]==64:
            events[audit(x)] = x
    shared = read("同期清单",72,"q kind w s")
    for x in shared:
        each = {"Ed":64,"Key48":96,"Sig48":48}[x["kind"]]
        assert x["sigs_B"]==each*(x["checked_roles"] if x["kind"]=="Ed" else 2*x["windows"])
        assert x["hist_B"]>sum(x[i] for i in ("paths_B","cert_B","inner_B","sigs_B"))
        assert x["delay_ticks"]==4*(x["w"]-1) and x["base_hold"]<=x["held"]
        if x["total_B"]!="":
            assert x["total_B"]==x["hist_B"]+cost[8192,16,x["s"]]
    runs = read("逐对签头与重建",24,"pattern kind period")
    for x in runs:
        assert x["publications"]==x["pairs"]==512==x["period"]*x["rebase"]
        assert x["median_ms"]<=x["p95_ms"]<=x["p99_ms"]<=x["max_ms"]
    pp = read("基准页与编辑记录",28,"pairs s tail")
    for x in pp:
        assert x["header_log_B"]==50+7*x["tail"]
        assert x["total_B"]==442+x["dir_slots_B"]+x["hist_B"]+48+4256
        assert x["hist_B"]==events[audit(x)]["sent_B"]
        assert x["new_hits"]<=min(x["s"],x["tail"])
    joint = read("三级联测",16,"pairs s tail")
    for x in joint:
        row = events[audit(x)]
        assert x["raw_B"]-row["raw_B"]==x["packed_B"]-row["packed_B"]==x["chain_B"]-row["sent_B"]
        assert x["log_B"]==46+7*x["tail"]
        if not x["tail"]:
            assert x["raw_B"]==cost[audit(x)]+row["raw_B"]+42
        assert (x["settle_B"]==0)==(x["tail"]==0)
    tables = [update,carry,cache,local,size,single,cold,shared,runs,pp,joint]
    print("verified",len(tables),"tables,",sum(map(len,tables)),"rows")


if __name__=="__main__":
    test()
