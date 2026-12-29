"""Rebuild paired measurements and supporting tables without rerunning benchmarks."""
import argparse
import csv
import json
from pathlib import Path
from statistics import median

import numpy as np

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
CASES = {"old": "删插", "cross": "交错", "mixed": "混合", "single": "单项"}
LABELS = {"head": "仅当前签头", "tree": "双 Merkle 树", "batch": "按批 MSM 的 PP",
          "joint": "共同基 PP", "stored": "全预存 PP"}


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def extract_csv(path, fields, rows):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fields.split(), extrasaction="ignore", lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def extract(base):
    p = next(base.glob("18_*")) / "results/main"
    q = next(base.glob("19_*")) / "results"
    speed = []
    for case in CASES:
        paths = sorted(p.glob(f"speed_{case}_452_0_*.jsonl"))
        assert len(paths) == 30
        for path in paths:
            rows = [json.loads(line) for line in path.read_text("utf8").splitlines()]
            assert len({(x['sample_sha'], x['challenge'], x['seed']) for x in rows}) == 1
            assert len({(x['wire'], x['pi']) for x in rows if x['route'] not in ('tree', 'head')}) == 1
            assert all(x["h"] == 1 and x["cy"] == "PASS" and not any(x["errors"]) for x in rows)
            speed.extend(x for x in rows if x["route"] in LABELS)
    assert len(speed) == 600
    extract_csv(DATA / "speed18.csv", "case seed N s h route gen ver up down", speed)

    # Scope the auxiliary data to the policy example, the capacity filter and the early declaration and retransmission.
    evidence = []
    for x in read_csv(q / "summary/observations.csv"):
        if x["mode"] != "pp" or x["s"] != "452":
            continue
        if (x["stage"] == "drift" and x["case"] == "mirror" and x["seed"] == "0"
                and x["fault"] == "max" and x["strategy"] == "sorted"):
            evidence.append(x)
        elif (x["stage"] == "holdout" and x["case"] == "flat"
              and x["strategy"] in ("sorted", "whole")
              and (x["timing"], x["fault"]) in (("late", "max"), ("normal", "ok"))):
            evidence.append(x)
        elif (x["stage"] == "main" and x["case"] == "mixed" and x["timing"] == "early"
              and x["strategy"] == "subset" and x["fault"] == "max"):
            evidence.append(x)
        elif (x["stage"] == "main" and x["case"] == "mixed" and x["strategy"] == "sorted"
              and x["timing"] == "transport" and x["fault"] == "frame"):
            evidence.append(x)
    assert len(evidence) == 244
    extracts = {}
    for x in evidence:
        path = q / x["stage"] / "{case}_{seed}_pp_452_{epoch}.jsonl".format(**x)
        rs = [json.loads(line) for line in path.read_text("utf8").splitlines()]
        row, = [r for r in rs if all(r[k] == x[k] for k in ("strategy", "timing", "fault", "retry"))]
        assert not any(row["errors"])
        assert [row["ref"][2], row["before"][2], row["after"][2]] == [
            int(x[k]) for k in ("DENY_n", "DENY_0", "DENY_f")]
        key = x["stage"], x["seed"], x["timing"]
        signature = [row[k] for k in ("head", "log", "challenge", "missing")]
        if x["stage"] != "drift":
            signature.extend([row["policy"], row["ref"]])
        assert extracts.setdefault(key, signature) == signature
    extract_csv(DATA / "conditions19.csv",
                "stage case seed epoch strategy timing fault maxrows cy A first final intrinsic extra "
                "DENY_n DENY_i DENY_0 DENY_f B0 Bf retry g1 Br", evidence)


def tex_table(name, rows):
    text = "".join(" & ".join(map(str, row)) + r" \\" + "\n" for row in rows)
    (ROOT / "tables" / f"{name}.tex").write_text(text, encoding="utf8", newline="\n")


def interval(values):
    # Same percentile bootstrap as the archived summaries. Resample paired challenges as units.
    draws = np.random.default_rng(1862).integers(30, size=(4000, 30))
    lo, hi = np.quantile(np.median(np.array(values)[draws], axis=1), [.025, .975])
    return median(values), lo, hi


def paired():
    rows = read_csv(DATA / "speed18.csv")
    assert len(rows) == 600
    plot = []
    for j, (case, title) in enumerate(CASES.items()):
        arms = {}
        for x in rows:
            if x['case'] == case:
                assert (x["s"], x["h"], x["up"]) == ("452", "1", "15423")
                gen, ver = float(x["gen"]), float(x["ver"])
                arms.setdefault(x["route"], {})[int(x["seed"])] = [gen, ver, gen+ver, int(x["down"])]
        assert set(arms) == set(LABELS)
        assert all(set(a) == set(range(100, 130)) for a in arms.values())
        head, tree, batch, joint, stored = [
            np.array([arms[k][seed] for seed in range(100, 130)]) for k in LABELS]
        assert np.array_equal(batch[:, 3], joint[:, 3])
        ratio = interval(batch[:, 0] / joint[:, 0])
        gain = interval(tree[:, 3] - joint[:, 3])
        print(case, "speedup", ratio, "downlink saving (B)", gain)
        plot.append((title, ratio[0], gain[0]))
        if case == "old":
            table = []
            for k, arm in zip(LABELS, (head, tree, batch, joint, stored)):
                g, v, total, down = np.median(arm, axis=0)
                table.append([LABELS[k], f"{g:.2f}", f"{v:.2f}", f"{total:.2f}",
                              f"{down:,.1f}".removesuffix(".0")])
            tex_table("speed", table)
            for label, delta in [("joint-head", joint-head), ("tree-head", tree-head),
                                 ("joint-tree", joint-tree), ("joint-stored", joint-stored)]:
                print(label, "generation, verification, sum, downlink", np.median(delta, axis=0))
            print("downlink saving %", interval(100*(tree[:, 3]-joint[:, 3])/tree[:, 3]))
            assert round(ratio[0], 2) == 7.12 and gain[0] == 60852
    # Plot in the paper's own Chinese fonts. Positions and labels both come from the paired medians.
    content = "".join(
        "\\contrastrow{%d}{%s}{%.5f}{%.2f}{%.6f}{%s}\n" % (
            i, title, ratio, ratio, savings * 0.000069, f"{savings:,.0f}") for i, (title, ratio, savings) in enumerate(plot))
    (ROOT / "figures" / "contrasts.tex").write_text(content, encoding="utf8", newline="\n")


def coverage():
    rows = read_csv(DATA / "conditions19.csv")
    drift = sorted((x for x in rows if x["stage"] == "drift"), key=lambda x: x["epoch"])
    assert [x["epoch"] for x in drift] == list("0123")
    assert all((x["cy"], x["A"], x["first"], x["final"]) == ("PASS", "0", "226", "300")
               for x in drift)
    tex_table("policy", [[lab, x["DENY_n"], x["DENY_0"], x["DENY_f"], x["DENY_i"]]
                         for lab, x in zip(("初始", "更正一", "更正二", "更正三"), drift)])
    pairs = {(int(r["seed"]), r["timing"], r["strategy"]): r
             for r in rows if r["stage"] == "holdout"}
    assert len(pairs) == 120
    diffs, eligible, both = [], 0, 0
    for seed in range(19100, 19130):
        a, b = [pairs[seed, "late", k] for k in ("sorted", "whole")]
        if max(int(r["maxrows"]) for r in (a, b)) > 113:
            continue
        eligible += 1
        both += max(int(pairs[seed, "normal", k]["B0"]) for k in ("sorted", "whole")) <= 65536
        if a["first"] == b["first"]:
            assert a["first"] == "339" and a["DENY_f"] == b["DENY_f"]
            diffs.append(int(b["DENY_0"]) - int(a["DENY_0"]))
    print("matched capacity, equal first, deltas, capacity and 64KiB", eligible, len(diffs), diffs, both)
    assert (eligible, len(diffs), min(diffs), max(diffs), both) == (10, 9, -34, 36, 3)
    aux = [x for x in rows if x['strategy'] == 'subset']
    assert len(aux) == 30
    print("early subset", [median(int(x[k]) for x in aux) for k in ("first", "B0")])
    for retry in ("cache", "regen", "split"):
        rs = [x for x in rows if x["timing"] == "transport" and x["retry"] == retry]
        assert len(rs) == 30 and all(x["final"] == "452" for x in rs)
        print("frame", retry, [median(float(x[k]) for x in rs) for k in ("g1", "Br")])
    main = read_csv(DATA / "measurements.csv")
    timing = []
    for name, title in [("global", "全局"), ("sorted", "连续四组"), ("whole", "整批均衡"), ("batch", "按批独立")]:
        selected = [x for x in main if x["case"] == "mixed" and x["stage"] == "main"
                    and x["strategy"] == name]
        assert len(selected) == 30
        stats = [median(int(x[k]) for x in selected) for k in ("first", "final", "B0", "Bf")]
        timing.append([title] + [f"{v:,.1f}".removesuffix(".0") for v in stats])
    tex_table("retry", timing)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, help="parent directory of the archived 18_* and 19_* folders")
    args = parser.parse_args()
    if args.archive:
        extract(args.archive)
    paired()
    coverage()
