"""Read-only arithmetic checks. Standard library only, no rebuild of the cryptographic fixtures."""
import csv
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
if not __debug__:
    raise RuntimeError("Run without -O")


def load(name, size):
    with (HERE / (name+".csv")).open(encoding="utf-8-sig") as f:
        data = [{k: int(v) if v.lstrip("-").isdigit() else v for k, v in r.items()}
                for r in csv.DictReader(f)]
    assert len(data) == size
    return data


def total(rows, key):
    return sum(r[key] for r in rows)


def first(rows):
    return next(i for i in range(1, len(rows)+1)
                if total(rows[:i], "sync_B") < total(rows[:i], "path_B"))


ps = load("位置分解", 12)
for r in ps:
    s = r["s"]
    assert r["points_B"] == 48*s and r["disclosed_B"] == 72*s
    assert r["digest_B"] == 32*r["siblings"]
    assert r["old_B"]-r["split_B"] == r["fixed_B"] == r["digest_B"]+72*s
    assert r["fixed_tiny_B"] == r["digest_B"]+r["tiny_disclosed_B"]
    assert r["bitmap_tiny_B"]-r["fixed_tiny_B"] == r["bitmap_B"]-r["fixed_B"] == (
        s+r["siblings"]-1+7)//8
assert next(r for r in ps if r["pattern"] == "random" and r["s"] == 452)["bitmap_tiny_B"] == 87197

traces = load("缓存与交接", 672)
for g in (0, 3, 30, 300):
    for d in (0, 6, 8, 10, 11, 12, 14):
        a = [r for r in traces if r["actions"] == g and r["cut"] == d]
        assert [r["audit"] for r in a] == list(range(1, 25))
        assert a[0]["hits"] == 0 and a[0]["sync_B"] == 851840
        for r in a:
            cap = 1 << d if d else 0
            assert r["state_B"] == 32*cap+(cap+7)//8 and r["filled"] <= cap
            assert r["path_B"] == (r["opened_B"]+32*(r["siblings"]-r["hits"])
                                   +r["flags_B"]+r["exceptional_B"])
        if d in (0, 12):
            print("edits", g, "depth", d, "whole directory first smaller", first(a))

history = load("历史复核", 48)
for r in history:
    assert r["credential_B"] == 160*r["keys"] and r["record_B"] == 220*r["batches"]
    assert r["current_B"] == 91877 and r["total_B"] == r["extra_B"] + r["current_B"]
    assert r["extra_B"] == sum(r[x+"_B"] for x in (
        "seq", "record", "credential", "log_path", "status_path", "slot", "archive_path"))
    assert r["archive_path_B"] == {"all": 61824, "suffix": 63872, "alternating": 76288}[r["retention"]]
    assert float(r["median_ms"]) == median(float(r[f"run{i}_ms"]) for i in range(1, 6))
    if r["method"] == "individual":
        assert r["log_path_B"] == 10*32*r["batches"] and r["status_path_B"] == 8*32*r["keys"]
    else:
        assert r["log_path_B"] == {"near": 128, "spread": 8192}[r["layout"]]
        assert r["status_path_B"] == {1: 256, 4: 768, 16: 2048, 64: 4096}[r["keys"]]

warm = load("资格缓存", 48)
for r in warm:
    i = r["audit"]
    base = r["seq_B"]+r["current_B"]+r["archived_B"]
    assert r["no_cache_B"] == base + r["cache_B"]
    assert r["cached_B"] == base + r["sent_prefix_B"]
    assert r["verdict0"] == ("PASS" if i < 9 else "HOLD" if i < 17 else "DENY")
    assert r["sent_prefix_B"] == {1:r["cache_B"]+1, 9:11, 17:9}.get(i,1)
    ref = next(x for x in traces if x["actions"] == 0 and x["cut"] == 0 and x["audit"] == i)
    assert ref["path_B"]+4680 == r["current_B"]
assert sum(r["no_cache_B"]-r["cached_B"] for r in warm if r["layout"] == "near") == 656470

windows = load("时间边界", 36)
for r in windows:
    t, u, lag = r["cadence"], r["unknown"], r["lag"]
    assert r["phases"] == t and t*r["releases"] == 128
    assert r["PASS"] == (64-lag)*t
    assert r["DENY"] == sum(max(0, 64-u-w) for w in range(t))
    assert r["PASS"] + r["HOLD"] + r["DENY"] == t*128

joint = load("跨树复用", 14)
bounded = load("临时空间", 84)
for r in joint:
    common = r["current_B"]+r["prefix_seq_B"]
    assert r["raw_archive_B"] == r["slots_B"]+32*r["archive_siblings"]
    assert r["shared_archive_B"] == r["raw_archive_B"]-32*r["reused"]+r["ref_B"]+r["flags_B"]
    assert r["chosen_archive_B"] == 1+min(r["raw_archive_B"], r["shared_archive_B"])
    assert r["total_B"] == r["raw_archive_B"]+common
    assert r["chosen_total_B"] == r["total_B"]-r["saved_B"] == common+r["chosen_archive_B"]
    cand = [q for q in bounded if (q["layout"],q["pairs"]) == (r["layout"],r["pairs"])]
    assert [q["cap_B"] for q in cand] == [0,4096,16384,32768,65536,98304]
    for q in cand:
        assert q["held_B"] == 40*min(q["cap_B"]//40, r["current_siblings"])
        assert q["whole"] <= q["chunks"] <= 64 and q["whole"] <= q["hits"] == r["batches_hit"]
        assert q["reusable"] <= q["rest_siblings"] <= r["archive_siblings"]
        assert q["total_B"] == common+q["chosen_B"]
        if not q["whole"]:
            assert q["whole_only_B"] == r["raw_archive_B"]
            if q["cap_B"] >= 98304:
                assert q["total_B"] == r["chosen_total_B"]
switch = load("抽样变化", 96)
for s in (1,32,128,452):
    viewed = [r for r in switch if r["s"] == s]
    assert [r["audit"] for r in viewed] == list(range(1,25))
    for r in viewed:
        i = r["audit"]
        base = r["current_B"] + r["archive_seq_B"]
        assert r["full_state_B"] == 28544 and r["last_state_B"] <= 32896
        assert r["last_state_B"] == r["on_demand_B"] == r["on_demand_total_B"] - base
        assert r["full_total_B"] == base + {1:28545, 9:11, 17:9}.get(i,1)
        assert r["last_total_B"] <= r["on_demand_total_B"]+1
        if s == 452:
            ref = next(x for x in warm if x["layout"] == "near" and x["audit"] == i)
            assert ref["no_cache_B"] == r["on_demand_total_B"]
            assert ref["cached_B"] == r["full_total_B"] == r["last_total_B"]
            assert r["affected"] == ref["verdict0"]
    print("s", s, "prefetch cumulative saving", total(viewed,"on_demand_total_B")
          -total(viewed,"full_total_B"))
print("8 tables,", sum(map(len,(ps,traces,history,warm,windows,joint,bounded,switch))), "rows reconciled")
