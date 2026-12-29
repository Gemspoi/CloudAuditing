"""Recheck the archived adaptation of a 1-cover-free family, without timing.

Read-only. Paired measurements use Ed25519. The *saving* fields are
counterfactual wire estimates, not results from a BLS implementation.
"""
from itertools import combinations
import csv
import gzip
import json
from pathlib import Path
from statistics import median

BASE = (Path(__file__).resolve().parents[2] / "云审计文献调研" /
        "19_历史授权复核的分类覆盖与对照")
DATA = BASE / "results"


def read(path):
    return [json.loads(line) for line in path.read_text("utf8").splitlines()]


def pools(batches):
    # Same cyclic ordering as src/overlap.py, reimplemented on per-batch
    # counts from the independent .scan file. This sample needs weight 2 only.
    pairs = list(combinations(range(8), 2))
    assert len(batches) <= len(pairs)

    def order(pair):
        i, j = pair
        return (min(j-i, 8-j+i), pair)

    return dict(zip(sorted(batches), map(frozenset, sorted(pairs, key=order))))


def check(stage, case, seed):
    src = DATA / stage / f"{case}_{seed}_pp_452_3.jsonl"
    rows = read(src)
    ov = read(DATA / "overlap" / f"{case}_{seed}.jsonl")
    assert len(ov) == 3 and len({r["wire"] for r in ov}) == 1
    table = {r["fault"]: r for r in ov}

    def regular(strategy, fault):
        [r] = [r for r in rows if r["strategy"] == strategy and r["fault"] == fault
               and r["timing"] == ("normal" if fault == "ok" else "late")
               and r["retry"] == "split"]
        assert not any(r["errors"]) and r["cy"] == "PASS"
        assert r["N"] == 768 and r["s"] == 452 and r["mode"] == "pp" and not r["prefix"]
        assert (r["case"], r["seed"]) == (case, seed)
        return r

    b, g = regular("batch", "ok"), regular("global", "ok")
    assert b["challenge"] == g["challenge"] and b["pin"] == g["pin"]
    counts = {x[2]: (x[3], x[4]) for x in read(src.with_suffix(".scan"))
              if x[1] == "batch" and x[0] == seed}
    m, a = b["batches"], b["credentials"]
    assert len(counts) == m == g["batches"] == b["unit_count"] == b["copies"]
    assert a == g["credentials"] and g["unit_count"] == 1
    assert sum(v[0] for v in counts.values()) == 452
    assert sorted(b["sizes"]) == sorted(v[0] for v in counts.values())
    assert b["first_down"] - sum(b["frames"]) == g["first_down"] - sum(g["frames"])
    assert len(b["frames"]) == m and b["first_up"] == g["first_up"] == 15423
    # Each batch belongs to exactly one credential. Repeated tickets count
    # once per batch frame, even if the public key is the same in other frames.
    for size, length in zip(b["sizes"], b["frames"]):
        boundary = length - 86 - 236 - 193 - size
        assert boundary >= 0 and boundary % 32 == 0
    boundary = sum(g["frames"]) - 86 - 236*m - 193*a - 452
    assert boundary >= 0 and boundary % 32 == 0

    labels = pools(counts)
    loads = [sum(counts[i][0] for i in labels if j in labels[i]) for j in range(8)]
    assert min(loads) > 0 and sum(loads) == 904
    with gzip.open(src.with_suffix(".csv.gz"), "rt", encoding="utf8") as f:
        trace = list(csv.DictReader(f))
    assert len(trace) == len({x["row"] for x in trace}) == 452
    keys = {int(x["batch"]): int(x["credential"]) for x in trace}
    assert set(keys) == set(counts) and len(set(keys.values())) == a
    assert all(keys[int(x["batch"])] == int(x["credential"]) for x in trace)
    assert all(counts[int(x["batch"])][1] == x["grade"] for x in trace)
    # Derive independent per-unit ticket counts from the recorded challenge.
    sorted4 = regular("sorted", "ok")
    assert b["challenge"] == sorted4["challenge"] and sorted4["unit_count"] == 4
    units = [{int(x["batch"]) for x in trace if int(x["unit"]) == j} for j in range(4)]
    assert sum(map(len,units)) == sorted4["copies"] and set.union(*units) == set(keys)
    sa = [len({keys[i] for i in u}) for u in units]
    for u, tickets, length in zip(units, sa, sorted4["frames"]):
        boundary = length - 86 - 236*len(u) - 193*tickets - 113
        assert boundary >= 0 and boundary % 32 == 0
    oa = sum(len({keys[i] for i in labels if j in labels[i]}) for j in range(8))
    common = g["first_up"] + g["first_down"] - sum(g["frames"])
    boundary = table["ok"]["cost"] - common - 8*86 - 236*2*m - 193*oa - 904
    assert boundary >= 0 and boundary % 32 == 0
    for victim in labels:
        assert {i for i in labels if labels[i] <= labels[victim]} == {victim}
    for fault, n in (("ok", 0), ("max", 1), ("multi", 3)):
        r, o = regular("batch", fault), table[fault]
        assert (o["case"], o["seed"]) == (case, seed)
        assert b["challenge"] == r["challenge"] == o["challenge"]
        assert max(loads) == o["maxrows"] and o["copies"] == 2*m
        missing = set(o["missing"])
        assert len(missing) == n and missing == set(r["missing"])
        dead = frozenset().union(*(labels[i] for i in missing))
        keep = {i for i, label in labels.items() if label - dead}
        assert sum(counts[i][0] for i in missing) == o["intrinsic"] == sum(r["intrinsic"])
        assert sum(counts[i][0] for i in keep) == o["first"]
        assert o["grades"] == [sum(counts[i][0] for i in keep if counts[i][1] == k)
                               for k in ("PASS", "HOLD", "DENY")]
        assert r["first"] == 452 - o["intrinsic"] and sum(r["extra"]) == 0
        assert r["first"] - o["first"] == o["extra"]
        if n < 2:
            assert not o["extra"] and r["before"] == o["grades"]
    fail_g, fail_b = regular("global", "max"), regular("batch", "max")
    assert fail_g["first"] == 0 and fail_g["missing"] == table["max"]["missing"]
    assert fail_g["final"] == table["max"]["first"]
    byte_b = b["first_up"] + b["first_down"]
    byte_o = table["ok"]["cost"]
    return dict(m=m, a=a, batch=byte_b, overlap=byte_o, diff=byte_o-byte_b,
                fail_diff=table["max"]["cost"]-fail_b["first_up"]-fail_b["first_down"],
                max_load=max(loads), single_kept=table["max"]["first"],
                loss3=table["multi"]["extra"],
                sort_m=sorted4["copies"], sort_a=sum(sa), overlap_a=oa,
                sorted_saving=128*sorted4["copies"]-64*sum(sa)-48*4-80,
                overlap_saving=256*m-64*oa-48*8-80,
                global_saving=128*m-64*a-128, batch_saving=16*m-80,
                keep_first_saving=-32*m-80)


if __name__ == "__main__":
    config = json.loads((BASE / "configs/locked.json").read_text("utf8"))
    names = {"mixed": "混合", "cross": "交错", "flat": "均匀", "skew": "偏斜", "mirror": "重排"}
    tex = (Path(__file__).resolve().parents[1] / "sections/evaluation.tex").read_text("utf8")
    table = tex.split(r"\label{tab:covercontrol}", 1)[1].split(r"\bottomrule", 1)[0]
    reported = {}
    for line in table.splitlines():
        fields = line.replace("$", "").rstrip("\\").split(" & ")
        if fields[0] in names.values():
            reported[fields[0]] = [float(x) for x in fields[1:]]
    assert set(reported) == set(names.values())
    with (DATA / "summary/overlap.csv").open(encoding="utf-8-sig") as f:
        ref = {(r["case"], r["fault"], r["metric"]): float(r["median"])
               for r in csv.DictReader(f)}
    totals = [0, 0]
    for stage in ("main", "holdout"):
        for case, start in config[stage].items():
            data = [check(stage, case, s) for s in range(start, start+30)]
            totals[0] += len(data)
            totals[1] += sum(r["m"] for r in data)
            med = {k: median(r[k] for r in data) for k in data[0]}
            for label, fault, key in (("diff","ok","minus_batch"), ("fail_diff","max","minus_batch"),
                                      ("single_kept","max","first"), ("loss3","multi","extra")):
                assert ref[case, fault, key] == med[label]
            assert reported[names[case]] == [med[k] for k in ("diff", "fail_diff", "single_kept", "loss3")]
            print(case, med,
                  "overlap smaller", sum(r["diff"] < 0 for r in data))
    assert totals == [150, 2851] and str(totals[1]) in tex
    print("challenges, single-batch cases checked structurally:", totals)
