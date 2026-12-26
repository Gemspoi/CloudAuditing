"""Round 10. Run content.py first. Timings exclude disk, keygen and state distribution."""
import csv
from hashlib import sha256
import random
from statistics import median
from time import perf_counter_ns

from content import D, N, ORDER, OUT, SIZE, block, entries
from audit import Issuer, answer, check, grouping
import ranktree as tree

SAMPLES = (1, 32, 128, 452)
LABELS = (1, 4, 16, 64)
REPS = 5
MODES = ("raw", "one", "groups", "batch")


def write_csv(name, rows):
    with (OUT / name).open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=rows[0], lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def challenge(s):
    ranks = sorted(random.Random(90210).sample(range(N), s))
    rng = random.Random(1997 + s)  # reproducible workload only
    return ranks, [rng.randrange(1, ORDER) for _ in ranks]


def run_cell(s, k, data, writer, ctx, trees, packets, records):
    ranks, weights = challenge(s)
    sources = [i % k for i in ranks]
    g = len(set(sources))
    old = len(tree.prove(trees[False], ranks, legacy=True))
    if s == 452:
        assert old == 116649 and g == k
    rng = random.Random(377 * s + k)
    for rep in range(REPS + 1):
        modes = list(MODES)
        rng.shuffle(modes)
        for mode in modes:
            raw = mode == "raw"
            t = trees[raw]
            packet = packets[raw]
            start = perf_counter_ns()
            proof = tree.prove(t, ranks, raw)
            selected = [data[i] for i in ranks]
            if raw:
                payload = b"".join(selected)
            else:
                plan = grouping([i % k for i in ranks], mode != "one")
                payload = answer(selected, weights, plan)
            middle = perf_counter_ns()
            opened = check(writer.master, ctx, t.root, packet,
                           ranks, weights, proof, payload, mode)
            end = perf_counter_ns()
            assert [(i, r, a) for i, r, a, _ in opened] == [(i, 0, i % k) for i in ranks]
            expected = SIZE * s if raw else D * 32 * (1 if mode == "one" else g)
            assert len(payload) == expected
            if rep:
                size = len(t.root) + len(packet) + len(proof) + len(payload)
                records.append(dict(s=s, k=k, hit=g, mode=mode, rep=rep,
                                    old_C_path_B=old, path_B=len(proof), body_B=len(payload),
                                    header_B=len(t.root) + len(packet), total_B=size,
                                    server_ms=(middle-start)/1e6, verifier_ms=(end-middle)/1e6,
                                    serial_ms=(end-start)/1e6))


def summarize(records):
    rows = []
    for s in SAMPLES:
        for k in LABELS:
            for mode in MODES:
                runs = [r for r in records if (r["s"], r["k"], r["mode"]) == (s, k, mode)]
                assert len(runs) == REPS
                row = {field: runs[0][field] for field in runs[0]
                       if field != "rep" and not field.endswith("_ms")}
                for field in row:
                    assert all(r[field] == row[field] for r in runs)
                for field in ("server_ms", "verifier_ms", "serial_ms"):
                    row[field] = median(r[field] for r in runs)
                rows.append(row)
            raw, one, groups, batched = rows[-4:]
            assert one["path_B"] == raw["path_B"] + 48 * s
            assert groups["total_B"] == batched["total_B"]
            assert groups["total_B"] - one["total_B"] == 32 * D * (groups["hit"]-1)
    return rows


def main():
    points = entries()
    data = [block(i) for i in range(N)]
    hashes = [sha256(x).digest() for x in data]
    writer = Issuer()
    ctx = writer.context(1, 99, bytes(32), sha256(b"accept current snapshot").digest())
    records = []
    for k in LABELS:
        trees = {True: tree.build(hashes, k), False: tree.build(points, k)}
        packets = {raw: writer.sign(ctx, t.root, raw) for raw, t in trees.items()}
        for s in SAMPLES:
            run_cell(s, k, data, writer, ctx, trees, packets, records)
            print("checked", k, s, len(records), flush=True)
    summary = summarize(records)
    write_csv("逐次审计.csv", records)
    write_csv("审计中位数.csv", summary)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run without -O")
    main()
