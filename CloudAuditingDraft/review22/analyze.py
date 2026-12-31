"""Offline checks and paired summaries. Standard library only, no timing or network."""
import gzip
import hashlib
import json
from collections import Counter
from pathlib import Path
from random import Random
from statistics import median
import sys

ROOT = Path(__file__).resolve().parent
sha = lambda buf: hashlib.sha256(buf).hexdigest()


def check(folder, pilot):
    lines = (folder/("guards.jsonl" if pilot else "pairs.jsonl")).read_text("utf8")
    rows = [json.loads(s) for s in lines.splitlines()]
    assert len(rows) == (30 if pilot else 296)
    seen = set()
    paired = {}
    with gzip.open(folder/("guards.json.gz" if pilot else "rows.json.gz"), "rt") as records:
        for r in rows:
            tab, a, f = json.loads(next(records))
            data = json.dumps([a, f], sort_keys=True, separators=(",", ":"))
            assert sha(data.encode()) == r["output"]
            assert (r["case"], r["seed"], r["mode"], r["epoch"], r["fault"]) not in seen
            seen.add((r["case"], r["seed"], r["mode"], r["epoch"], r["fault"]))
            assert r["s"] == len(tab) == len(a[0]) == len(f[0])
            assert r["cy"] == a[1] == f[1] and a[2] == r["A"] == f[2]
            assert r["A"] == int(a[1] == "PASS" and all(x[8] == "PASS" for x in a[0]))
            assert r["up"] == 55+34*r["s"] and r["rounds"] == 1+bool(r["retry_up"])
            for label, values in zip(["truth", "first", "final"], [tab, a[0], f[0]]):
                c = Counter(x[8] for x in values)
                assert r[label] == [c[z] for z in ("PASS", "HOLD", "DENY")]
            if not pilot:
                assert r["cy"] == "PASS"
                assert r["retry_up"] == (34+2*(len(tab)-sum(r["first"])) if r["lost"] is not None else 0)
                assert r["absent"] == len(tab)-sum(r["final"])
                for path in ("joint", "log"):
                    d = r[path]
                    assert d["g"] > 0 and d["v"] > 0
                    assert (d["gs"] > 0 and d["vs"] > 0) == (r["rounds"] == 2)
            for x, y, z in zip(tab, a[0], f[0]):
                assert x[:2] == y[:2] == z[:2]
                if y[2] == "OK":
                    assert x == y == z
                if z[2] == "OK":
                    assert x == z
                else:
                    assert z[8] is None and (r["fault"] == "directory" or x[9] == r["lost"])
            if r["case"] == "eight" and r["fault"] == "ok":
                assert r["first"] == ([4, 2, 2] if r["epoch"] else [8, 0, 0])
            # Compare full logical rows across backends (group encodings differ).
            k = r["case"], r["seed"], r["epoch"], r["fault"]
            assert paired.setdefault(k, r["output"]) == r["output"]
        assert not records.readline()
    assert len(paired)*2 == len(rows)
    for case, n, ne in [("eight", 12, 2), ("mirror", 16, 4)]:
        for mode in ("tree", "pp"):
            for seed in range(1 if pilot else n):
                cell = [x for x in rows if x["case"] == case and x["mode"] == mode and
                        x["seed"] == seed and x["fault"] == ("ok" if case == "eight" else "loss")]
                assert len(cell) == ne == len(set(x["J"][128:] for x in cell))
                assert len({(x["challenge"], x["lost"], x["J"][:128]) for x in cell}) == 1
    return rows


def interval(xs):
    rand = Random(2219)
    sims = sorted(median(rand.choices(xs, k=len(xs))) for _ in range(4000))
    return [round(t, 2) for t in (median(xs), sims[99], sims[3899])]


def report(rows):
    out = {}
    for case, e, fault in ([("mirror", e, "loss") for e in range(4)] +
                           [("mixed", 3, "ok"), ("mixed", 3, "loss")]):
        for mode in ("tree", "pp"):
            cell = sorted([r for r in rows if (r["case"], r["epoch"], r["fault"], r["mode"]) ==
                           (case, e, fault, mode)], key=lambda r: r["seed"])
            assert [r["seed"] for r in cell] == list(range(16) if case == "mirror" else range(100, 130))
            assert sum(r["log_first"] for r in cell)*2 == len(cell)
            val = dict(n=len(cell))
            for name in ("truth", "first", "final"):
                val[name] = [sum(r[name][i] for r in cell) for i in range(3)]
                val[name+"_n"] = sum(val[name])
            for name in ("up", "down", "retry_up", "retry_down", "rounds"):
                val[name] = median(r[name] for r in cell)
            val["retry"] = median(r["retry_up"]+r["retry_down"] for r in cell)
            val["both"] = median(sum(r[a] for a in ("up", "down", "retry_up", "retry_down")) for r in cell)
            val["zero"] = sum(r["first"][2] == 0 and r["truth"][2] > 0 for r in cell)
            for idx in (0, 1, 2):
                if not val["truth"][idx]:
                    continue
                val["gain_pp_"+str(idx)] = round(100*(val["final"][idx]-val["first"][idx])/val["truth"][idx], 2)
            if case == "mixed":
                for label, keys in [("CSP", ["g"]), ("TPA", ["v"]), ("extra_CSP", ["gs"]),
                                    ("extra_TPA", ["vs"]), ("all", ["g", "v", "gs", "vs"])]:
                    samples = [[sum(r[x][k] for k in keys)/1e6 for r in cell] for x in ("joint", "log")]
                    val[label] = [round(median(lst), 2) for lst in samples]
                    val[label+"_delta"] = interval([a-b for a, b in zip(*samples)])
            out[f"{case}-{e}-{fault}-{mode}"] = val
    return out



def secondary(folder, pairs):
    scale = [json.loads(s) for s in (folder/"scale.jsonl").read_text("utf8").splitlines()]
    cached = [json.loads(s) for s in (folder/"cached.jsonl").read_text("utf8").splitlines()]
    assert len(scale) == 120 and len(cached) == 96
    sizes = [(4096, 452), (8192, 452)]+[(16384, s) for s in (64, 128, 256, 452)]
    assert {(r["N"], r["s"], r["mode"], r["seed"]) for r in scale} == {
        (n, s, m, i) for n, s in sizes for i in range(100, 110) for m in ("tree", "pp")}
    with gzip.open(folder/"scale.json.gz", "rt") as fp:
        joined = {}
        for r in scale:
            result = json.loads(next(fp))
            assert sha(json.dumps(result, sort_keys=True, separators=(",", ":")).encode()) == r["output"]
            assert result[1] == "PASS" and len(result[0]) == r["s"] == sum(r["truth"])
            assert r["rounds"] == 1 and r["up"] == 55+34*r["s"]
            assert r["output"] == joined.setdefault((r["N"], r["s"], r["seed"]), r["output"])
        assert not fp.readline()
    ref = {(r["seed"], r["epoch"], r["mode"]): r for r in pairs if r["case"] == "mirror"}
    assert {(r["seed"], r["epoch"], r["mode"]) for r in cached} == {k for k in ref if k[1]}
    for r in cached:
        old = ref[r["seed"], r["epoch"], r["mode"]]
        assert old["truth"] == r["after"] and r["before"] == [452, 0, 0] and r["stale_rejected"]
        assert old["J"] == r["J"] and old["challenge"] == r["challenge"]
        assert r["up"] == 50+2*r["credentials"]
    out = {}
    for mode in ("tree", "pp"):
        for n, s in sizes:
            cell = [r for r in scale if (r["mode"], r["N"], r["s"]) == (mode, n, s)]
            assert sum(x["log_first"] for x in cell) == 5
            out[f"scale-{mode}-{n}-{s}"] = {
                "down_KiB": round(median(r["down"] for r in cell)/1024, 2),
                **{k: [round(median(x[r][k] for x in cell)/1e6, 2) for r in ("joint", "log")]
                   for k in ("g", "v")}}
        cell = [r for r in cached if r["mode"] == mode]
        out[f"cached-{mode}"] = {k: median(x[k] for x in cell) for k in ("up", "down", "g", "v")}
        out[f"cached-{mode}"]["both"] = median(x["up"]+x["down"] for x in cell)
    return out


def tex(rows, result, path):
    labels = ["初始", "更正一", "更正二", "更正三"]
    policy, costs = [], []
    for e, label in enumerate(labels):
        one, = [r for r in rows if r["case"] == "mirror" and r["mode"] == "pp"
                and r["seed"] == 0 and r["epoch"] == e]
        def fields(x):
            a, b, c = [x[t][2] for t in ("truth", "first", "final")]
            return [str(t) for t in (a, b, c, a-c)]
        policy.append([label]+fields(one)+fields(result[f"mirror-{e}-loss-pp"]))
    for fault, status in [("ok", "完整"), ("loss", "缺批")]:
        for m, label in [("tree", "双树"), ("pp", "PP")]:
            d = result[f"mixed-3-{fault}-{m}"]
            delta = d["all_delta"]
            for j, route in enumerate(("本文", "日志")):
                costs.append([label, status, route]+[f"{d[key][j]:.2f}" for key in
                    ("CSP", "TPA", "extra_CSP", "extra_TPA", "all")]+
                    ([f'$ {delta[0]:.2f}$', f'$[{delta[1]:.2f},{delta[2]:.2f}]$'] if j == 0 else ["", ""]))
    for name, table in [("policy22", policy), ("paired22", costs)]:
        payload = "".join(" & ".join(x)+r" \\"+"\n" for x in table)
        ref = ROOT.parent/"tables"/(name+".tex")
        if path is not None:
            path.mkdir(exist_ok=True, parents=True)
            (path/ref.name).write_bytes(payload.encode())
        else:
            assert ref.read_text("utf8") == payload, ref.name


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("enable assertions")
    folder = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT/"raw"
    if folder == ROOT/"raw":
        digests = json.loads((ROOT/"hashes.json").read_text("utf8"))
        assert {f.name: sha(f.read_bytes()) for f in folder.iterdir()} == digests
    check(folder, True)
    data = check(folder, False)
    result = report(data)
    result.update(secondary(folder, data))
    if len(sys.argv) == 1:
        assert json.loads((ROOT/"summary.json").read_text("utf8")) == result
    tex(data, result, Path(sys.argv[2]) if len(sys.argv) > 2 else None)
    print(json.dumps(result, indent=2))
