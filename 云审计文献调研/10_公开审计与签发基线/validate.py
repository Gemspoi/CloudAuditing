"""Independently reconcile the checked-in tables. Uses Python's standard library."""
from collections import defaultdict
from csv import DictReader
from pathlib import Path
from statistics import median
import random


def read(name, expected):
    with (Path(__file__).resolve().parent / name).open(encoding="utf-8-sig", newline="") as f:
        reader = DictReader(f)
        rows = list(reader)
        assert reader.fieldnames and len(set(reader.fieldnames)) == len(reader.fieldnames)
        assert len(rows) == expected and all(None not in row and all(row.values()) for row in rows)
        return rows


def key(row):
    return int(row["s"]), int(row["k"]), row["mode"]


def validate():
    records = defaultdict(list)
    for row in read("逐次审计.csv", 320):
        records[key(row)].append(row)
    summary = read("审计中位数.csv", 64)
    required = {(s, k, mode) for s in (1, 32, 128, 452) for k in (1, 4, 16, 64)
                for mode in ("raw", "one", "groups", "batch")}
    assert set(records) == {key(r) for r in summary} == required
    bykey = {key(r): r for r in summary}
    for row in summary:
        s, k, mode = key(row)
        runs = records[key(row)]
        assert sorted(int(r["rep"]) for r in runs) == [1, 2, 3, 4, 5]
        ranks = random.Random(90210).sample(range(16384), s)
        hit = len({i % k for i in ranks})
        assert hit == int(row["hit"])
        payload = 4096 * s if mode == "raw" else 4256 * (1 if mode == "one" else hit)
        assert payload == int(row["body_B"])
        assert int(row["header_B"]) == 296
        assert int(row["path_B"]) + 296 + payload == int(row["total_B"])
        assert int(row["old_C_path_B"]) == {1: 661, 32: 13413, 128: 42273, 452: 116649}[s]
        assert int(row["path_B"]) == int(bykey[s, 1, "one"]["path_B"]) - 48*s*(mode == "raw")
        for r in runs:
            assert abs(float(r["serial_ms"]) - float(r["server_ms"]) - float(r["verifier_ms"])) < 1e-5
        for field in row:
            if field.endswith("_ms"):
                assert median(float(r[field]) for r in runs) == float(row[field]) > 0
            else:
                assert all(r[field] == row[field] for r in runs)
    assert int(bykey[452, 64, "one"]["total_B"]) == 103047
    assert int(bykey[452, 64, "raw"]["total_B"]) == 1928487
    for s in (32, 128, 452):
        r, c = (bykey[s, 64, m] for m in ("raw", "one"))
        rate = 0.008 * (int(r["total_B"]) - int(c["total_B"])) / (
            float(c["serial_ms"]) - float(r["serial_ms"]))
        print("Downlink crossover", s, round(rate, 2), "Mbit/s")

    tests = read("功能核对.csv", 39)
    assert len({x["case"] for x in tests}) == 39 and all(x["result"] == "PASS" for x in tests)
    edits = read("连续编辑.csv", 34)
    assert {(int(x["step"]), x["target"]) for x in edits} == {
        (i, name) for i in range(0, 2049, 128) for name in ("固定秩", "固定块号")}
    for x in edits:
        step = int(x["step"])
        assert int(x["n"]) == 16384 + min(step, 2048-step)
        assert 98495 <= int(x["path_B"]) <= 98597 and int(x["height"]) <= 16

    history = read("来源复核.csv", 12)
    assert {(x["retained"], int(x["epochs"]), int(x["batches"])) for x in history} == {
        (h, k, b) for h in ("1/1", "1/2")
        for k, b in ((1,1), (1,4), (1,64), (4,64), (16,64), (64,64))}
    for x in history:
        assert int(x["single_answer_B"]) == 4256 and int(x["current_B"]) == 103047
        assert int(x["tickets_B"]) == 128 * int(x["epochs"])
        assert int(x["signed_roots_B"]) == 168 * int(x["batches"])
        assert int(x["slot_B"]) == 8 * 452 and int(x["hashes_B"]) % 32 == 0
        assert int(x["historical_B"]) == sum(int(x[f]) for f in
            ("tickets_B", "signed_roots_B", "slot_B", "hashes_B"))
        assert int(x["both_B"]) == int(x["current_B"]) + int(x["historical_B"])
        assert median(float(x[f"run{i}_ms"]) for i in range(1,6)) == float(x["verify_history_ms"])
    traffic = read("重复审计与同步.csv", 96)
    for events, first in ((0,12), (3,12), (30,13), (300,15)):
        gap = [x for x in traffic if int(x["actions_per_gap"]) == events]
        assert [int(x["audit"]) for x in gap] == list(range(1,25))
        cumulative = 0
        for i, x in enumerate(gap, start=1):
            assert int(x["common_B"]) == 4552
            assert int(x["cache_sync_B"]) == (1179648 if i == 1 else 57 * events)
            cumulative += int(x["path_B"]) - int(x["cache_sync_B"])
            assert cumulative == int(x["cumulative_saving_B"])
            assert (cumulative > 0) == (i >= first)
    print("All six tables reconciled.")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run without -O")
    validate()
